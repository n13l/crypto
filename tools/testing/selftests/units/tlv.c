/*
 * The TLV visitors (crypto/tlv.h): packets other software wrote, each read the
 * way a parser of its protocol would, every format against a decoder written
 * out a byte at a time, and what has to be refused. Every input ends against
 * an unmapped page, so a read past it is a signal.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cmocka.h>

#include <hpc/compiler.h>
#include <crypto/tlv.h>

#include "tlv-vectors.h"

enum {
	E_VERSION = TLV_E_CALLER,
	E_SUITES,
	E_MSS,
	E_ORDER,
};

static u8 *guard;
/* where the input in use begins: what a failure's offset is against */
static const u8 *base;

/* copy @len bytes so that they end at the guard page */
static u8 *
at_end(const void *p, size_t len)
{
	base = guard - len;
	return memcpy(guard - len, p, len);
}

#define COUNT(array) (sizeof(array) / sizeof(*(array)))
#define BYTES(...) ((const u8[]){ __VA_ARGS__ })
#define OPEN(doc, bytes, len) tlv_open(&doc, at_end(bytes, len), len)
#define LOAD(doc, ...) \
	OPEN(doc, BYTES(__VA_ARGS__), sizeof(BYTES(__VA_ARGS__)))
#define VISIT_VECTOR(doc, vec, ...) \
	VISIT_TLV_DOC(doc, at_end(vec, sizeof(vec)), sizeof(vec), __VA_ARGS__)

#define assert_fine(doc) do { \
	assert_int_equal((doc).err, 0); \
	assert_null((doc).at); \
} while (0)
/* failed, for this reason, at the byte @off bytes into the input */
#define assert_failed(doc, why, off) do { \
	assert_int_equal((doc).err, why); \
	assert_ptr_equal((doc).at, base + (off)); \
	assert_true(TLV_DONE(doc)); \
} while (0)
#define assert_text(ptr, size, text) do { \
	assert_int_equal(size, sizeof(text) - 1); \
	assert_memory_equal(ptr, text, sizeof(text) - 1); \
} while (0)

struct hello {
	const u8 *random, *suites, *name, *alpn, *key;
	size_t suites_len;
	u8 alpn_len;
	u16 version, key_len, group;
	unsigned int groups, exts;
	u64 max_data, streams, grease;
	const u8 *scid;
	size_t scid_len;
	size_t name_len;
};

/* the transport parameters are a document in an extension: same bytes, same
 * document, another format */
static void
read_params(struct tlv *ext, struct hello *h)
{
	VISIT_TLV_CASES(*ext, TLV_QUIC_PARAM, val, {
		TLV_CASE(0x04, TLV_VARINT(val, h->max_data));
		TLV_CASE(0x08, TLV_VARINT(val, h->streams));
		TLV_CASE(0x0f, TLV_REST(val, h->scid, h->scid_len,
		                        h->scid_len <= 20));
	});
}

static unsigned int
read_hello(const u8 *bytes, size_t len, struct hello *h)
{
	struct tlv_doc doc;
	const u8 *ptr;
	size_t size;
	u16 group;
	u8 kind;

	memset(h, 0, sizeof(*h));
	VISIT_TLV_DOC(doc, bytes, len, {
		VISIT_TLV(doc, TLV_TLS_HANDSHAKE, 1, msg, {
			TLV_BE16(msg, h->version, h->version == 0x0303,
			         E_VERSION);
			TLV_BYTES(msg, 32, h->random);
			TLV_VEC(msg, TLV_L8, ptr, size, size <= 32);
			TLV_VEC(msg, TLV_L16, h->suites, h->suites_len,
			        h->suites_len && !(h->suites_len & 1),
			        E_SUITES);
			TLV_VEC(msg, TLV_L8, ptr, size, size && !ptr[0]);
			VISIT_TLV_VEC_OPTIONAL(msg, TLV_L16, exts, {
			VISIT_TLV_EACH(exts, TLV_TLS_EXTENSION, type, ext, {
				h->exts++;
				switch (type) {
				case 0x00:
					VISIT_TLV_VEC(ext, TLV_L16, list, {
						TLV_U8(list, kind, !kind);
						TLV_VEC(list, TLV_L16, h->name,
						        h->name_len);
					});
					break;
				case 0x0a:
					VISIT_TLV_VEC(ext, TLV_L16, list, {
						while (!TLV_DONE(list) &&
						       TLV_BE16(list, group))
							h->groups++;
					});
					break;
				case 0x10:
					VISIT_TLV_VEC(ext, TLV_L16, list, {
						while (!TLV_DONE(list))
							TLV_VEC(list, TLV_L8,
							        h->alpn,
							        h->alpn_len,
							        h->alpn_len);
					});
					break;
				case 0x33:
					VISIT_TLV_VEC(ext, TLV_L16, list, {
						TLV_BE16(list, h->group);
						TLV_VEC(list, TLV_L16, h->key,
						        h->key_len);
					});
					break;
				case 0x39:
					read_params(&ext, h);
					break;
				}
			});
			});
		});
	});
	return doc.err;
}

static void
test_tls_hello(void **state)
{
	struct hello h;

	(void)state;
	assert_int_equal(read_hello(at_end(quic_hello, sizeof(quic_hello)),
	                            sizeof(quic_hello), &h), 0);
	assert_int_equal(h.version, 0x0303);
	assert_ptr_equal(h.random, base + 6);
	assert_int_equal(h.suites_len, 4);
	assert_int_equal(h.suites[1], 0x01);
	assert_int_equal(h.exts, 11);
	assert_text(h.name, h.name_len, "example.com");
	assert_text(h.alpn, h.alpn_len, "alpn");
	assert_int_equal(h.groups, 3);
	assert_int_equal(h.group, 0x1d);
	assert_int_equal(h.key_len, 32);
	assert_int_equal(h.key[31], 0x48);
	assert_true(h.max_data == 0x3fffffffffffffffull);
	assert_int_equal(h.streams, 16);
	assert_int_equal(h.scid_len, 8);
	assert_int_equal(h.scid[0], 0x83);

	/* a hello from before there were extensions, and the same one with the
	 * two bytes that say there are none */
	{
		u8 old[44] = { 1, 0, 0, 39, 3, 3 };

		old[40] = 2;
		old[41] = 0x35;
		assert_int_equal(read_hello(at_end(old, 42), 42, &h),
		                 TLV_E_TRUNCATED);
		memcpy(old + 38, BYTES(0, 0, 2, 0, 0x35, 1), 6);
		old[3] = 40;
		assert_int_equal(read_hello(at_end(old, 44), 44, &h),
		                 TLV_E_TRUNCATED);
	}
	{
		u8 old[47] = { 1, 0, 0, 41, 3, 3 };

		memcpy(old + 38, BYTES(0, 0, 2, 0, 0x35, 1, 0, 0, 0), 9);
		assert_int_equal(read_hello(at_end(old, 45), 45, &h), 0);
		assert_int_equal(h.exts, 0);
		old[3] = 43;
		assert_int_equal(read_hello(at_end(old, 47), 47, &h), 0);
		assert_int_equal(h.exts, 0);
	}
}

/* every cut of it and every bit of it: refused or read, and never past it */
static void
test_tls_damaged(void **state)
{
	struct hello h;
	u8 bad[sizeof(quic_hello)];
	unsigned int refused = 0;

	(void)state;
	for (size_t n = 0; n < sizeof(quic_hello); n++)
		assert_int_not_equal(read_hello(at_end(quic_hello, n), n, &h),
		                     0);
	for (size_t i = 0; i < 8 * sizeof(bad); i++) {
		memcpy(bad, quic_hello, sizeof(bad));
		bad[i / 8] ^= (u8)(1 << i % 8);
		refused += !!read_hello(at_end(bad, sizeof(bad)), sizeof(bad),
		                        &h);
	}
	/* most of the bits are those of names, keys and numbers */
	assert_true(refused > 100 && refused < 8 * sizeof(bad) / 2);
}

static void
test_tcp(void **state)
{
	struct tlv_doc doc;
	struct { u16 mss; unsigned int sack : 1, scale : 4; u32 ts, echo; } o;

	(void)state;
#define READ_TCP(...) \
	VISIT_TLV_DOC(doc, __VA_ARGS__, { \
		VISIT_TLV_CASES(doc, TLV_TCP_OPTION, val, { \
			TLV_CASE(2, TLV_BE16(val, o.mss, o.mss >= 536, E_MSS)); \
			TLV_CASE(3, TLV_U8(val, o.scale)); \
			TLV_CASE(4, { \
				TLV_END(val); \
				o.sack = 1; \
			}); \
			TLV_CASE(8, { \
				TLV_BE32(val, o.ts); \
				TLV_BE32(val, o.echo); \
			}); \
		}); \
	})
#define TCP(...) do { \
	memset(&o, 0, sizeof(o)); \
	READ_TCP(at_end(BYTES(__VA_ARGS__), sizeof(BYTES(__VA_ARGS__))), \
	         sizeof(BYTES(__VA_ARGS__))); \
} while (0)
	memset(&o, 0, sizeof(o));
	READ_TCP(at_end(tcp_opts, sizeof(tcp_opts)), sizeof(tcp_opts));
	assert_fine(doc);
	assert_int_equal(o.mss, 1460);
	assert_int_equal(o.sack, 1);
	assert_int_equal(o.scale, 7);
	assert_int_equal(o.ts, 0x11223344);
	assert_int_equal(o.echo, 0);

	/* the length counts the two bytes it is in: 0 would be read for ever */
	TCP(2, 4, 5, 0xb4, 99, 0, 0, 0);
	assert_failed(doc, TLV_E_LENGTH, 4);
	assert_int_equal(o.mss, 1460);
	TCP(1, 1, 99, 1);
	assert_failed(doc, TLV_E_LENGTH, 2);
	/* the end, and what is behind it is not options */
	TCP(4, 2, 0, 99);
	assert_fine(doc);
	assert_int_equal(o.sack, 1);
	TCP(1, 1, 1, 0);
	assert_fine(doc);
	/* one that has no length to read, one that runs out, one too long */
	TCP(1, 99);
	assert_failed(doc, TLV_E_TRUNCATED, 1);
	TCP(8, 10, 1, 2, 3, 4);
	assert_failed(doc, TLV_E_TRUNCATED, 0);
	TCP(8, 9, 1, 2, 3, 4, 5, 6, 7);
	assert_failed(doc, TLV_E_TRUNCATED, 6);
	TCP(4, 3, 1);
	assert_failed(doc, TLV_E_TRAILING, 2);
	TCP(3, 3, 16);
	assert_failed(doc, TLV_E_RANGE, 2);
	TCP(2, 4, 0, 1);
	assert_failed(doc, E_MSS, 2);
#undef TCP
#undef READ_TCP
}

static void
test_dhcp(void **state)
{
	struct tlv_doc doc;
	unsigned int kind = 0, seen = 0;
	s32 lease = 0;
	u32 addr = 0;
	const u8 *host = NULL;
	size_t host_len = 0;

	(void)state;
	VISIT_VECTOR(doc, dhcp, {
		VISIT_TLV_EACH(doc, TLV_DHCP_OPTION, type, val, {
			seen++;
			switch (type) {
			case 53: TLV_U8(val, kind, kind - 1 < 8); break;
			case 50: TLV_BE32(val, addr); break;
			case 51: TLV_BE32(val, lease); break;
			case 12: TLV_REST(val, host, host_len); break;
			}
		});
	});
	assert_fine(doc);
	assert_int_equal(seen, 4);
	assert_int_equal(kind, 3);
	assert_int_equal(addr, 0xc0000207);
	assert_int_equal(lease, 3600);
	assert_text(host, host_len, "host");
}

static void
test_dhcp6(void **state)
{
	struct tlv_doc doc;
	unsigned int kind, trid, elapsed = 0, num = 0, sum = 0;

	(void)state;
	VISIT_VECTOR(doc, dhcp6, {
		TLV_U8(doc, kind, kind == 1);
		TLV_BE24(doc, trid);
		VISIT_TLV(doc, TLV_DHCP6_OPTION, 8, val, {
			TLV_BE16(val, elapsed);
		});
		VISIT_TLV(doc, TLV_DHCP6_OPTION, 6, val, {
			while (!TLV_DONE(val) && TLV_BE16(val, num))
				sum += num;
		});
	});
	assert_fine(doc);
	assert_int_equal(trid, 0x123456);
	assert_int_equal(elapsed, 5);
	assert_int_equal(sum, 23 + 24);
}

/* the one whose order is given: three that have to be there, then any */
static void
test_lldp(void **state)
{
	struct tlv_doc doc;
	const u8 *id = NULL, *port = NULL, *name = NULL;
	unsigned int ttl = 0;
	size_t id_len = 0, port_len = 0, name_len = 0;

	(void)state;
	VISIT_VECTOR(doc, lldp, {
		TLV_BUF(doc, TLV_LLDP, 1, id, id_len, id_len >= 2, E_ORDER);
		TLV_BUF(doc, TLV_LLDP, 2, port, port_len, port_len >= 2,
		        E_ORDER);
		VISIT_TLV(doc, TLV_LLDP, 3, val, {
			TLV_BE16(val, ttl);
		});
		VISIT_TLV_EACH(doc, TLV_LLDP, type, val, {
			if (type == 5)
				TLV_REST(val, name, name_len);
		});
	});
	assert_fine(doc);
	assert_int_equal(id_len, 7);
	assert_int_equal(id[0], 4);
	assert_text(port, port_len, "\5eth0");
	assert_int_equal(ttl, 120);
	assert_text(name, name_len, "sw1");

	/* nine bits of length, the ninth in the type's byte */
	{
		u8 big[2 + 0x1ff] = { 5 << 1 | 1, 0xff };

		OPEN(doc, big, sizeof(big));
		assert_int_equal(TLV_BUF(doc, TLV_LLDP, 5, name, name_len), 1);
		assert_int_equal(name_len, 0x1ff);
		OPEN(doc, big, sizeof(big) - 1);
		TLV_BUF(doc, TLV_LLDP, 5, name, name_len);
		assert_failed(doc, TLV_E_TRUNCATED, 0);
	}
}

/* chunks that hold parameters, both filled up to four bytes */
static void
test_sctp(void **state)
{
	struct tlv_doc doc;
	unsigned int tag = 0, types = 0, chunks = 0, flags = 1, params = 0;
	u32 addr = 0, cookie;
	const u8 *exts = NULL;
	size_t exts_len = 0;

	(void)state;
	VISIT_VECTOR(doc, sctp, {
		TLV_SKIP_BYTES(doc, 12);
		VISIT_TLV_EACH(doc, TLV_SCTP_CHUNK, type, chunk, {
			chunks++;
			types |= (unsigned int)type;
			flags = TLV_HEAD(chunk)[1];
			TLV_BE32(chunk, tag);
			TLV_SKIP_BYTES(chunk, 12);
			VISIT_TLV_EACH(chunk, TLV_SCTP_PARAM, type, val, {
				params++;
				if (type == 5)
					TLV_BE32(val, addr);
				else if (type == 0x8008)
					TLV_REST(val, exts, exts_len);
				else
					assert_int_equal(type, 0xc000);
			});
		});
	});
	assert_fine(doc);
	assert_int_equal(chunks, 1);
	assert_int_equal(types, 1);
	assert_int_equal(flags, 0);
	assert_int_equal(tag, 0x01020304);
	assert_int_equal(params, 3);
	assert_int_equal(addr, 0xc0000201);
	assert_int_equal(exts_len, 3);
	assert_int_equal(exts[2], 0x80);

	/* what the last one is filled up with may be missing, whole or not */
	for (size_t n = 5; n <= 8; n++) {
		OPEN(doc, BYTES(11, 3, 0, 5, 9, 0xaa, 0xaa, 0xaa), n);
		VISIT_TLV(doc, TLV_SCTP_CHUNK, 11, val, {
			assert_int_equal(TLV_HEAD(val)[1], 3);
			TLV_U8(val, cookie);
		});
		assert_int_equal(cookie, 9);
		assert_int_equal(TLV_END(doc), 1);
		assert_fine(doc);
	}
}

static void
test_stun(void **state)
{
	struct tlv_doc doc;
	const u8 *name = NULL, *user = NULL, *mac = NULL, *at = NULL;
	size_t name_len = 0, user_len = 0;
	unsigned int method, size, cookie, prio = 0, crc = 0;
	u64 tie = 0;

	(void)state;
	VISIT_VECTOR(doc, stun, {
		TLV_BE16(doc, method, method == 1);
		TLV_BE16(doc, size, size == TLV_LEFT(doc) - 16);
		TLV_BE32(doc, cookie, cookie == 0x2112a442);
		TLV_SKIP_BYTES(doc, 12);
		VISIT_TLV_CASES(doc, TLV_STUN, val, {
			TLV_CASE(0x8022, TLV_REST(val, name, name_len));
			TLV_CASE(0x0024, TLV_BE32(val, prio));
			TLV_CASE(0x8029, TLV_BE64(val, tie));
			TLV_CASE(0x0006, TLV_REST(val, user, user_len));
			TLV_CASE(0x0008, {
				/* what it covers ends where it begins */
				at = TLV_HEAD(val);
				TLV_BYTES(val, 20, mac);
			});
			TLV_CASE(0x8028, TLV_BE32(val, crc));
			TLV_DEFAULT(type, TLV_FAIL(val));
		});
	});
	assert_fine(doc);
	assert_text(name, name_len, "STUN test client");
	assert_text(user, user_len, "evtj:h6vY");
	assert_int_equal(prio, 0x6e0001ff);
	assert_true(tie == 0x932ff9b151263b36ull);
	assert_ptr_equal(at, base + 76);
	assert_int_equal(mac[0], 0x9a);
	assert_int_equal(crc, 0xe57a3bcf);
}

static void
test_radius(void **state)
{
	struct tlv_doc doc;
	const u8 *user = NULL, *auth = NULL;
	size_t user_len = 0;
	u32 nas = 0, port = 0;
	u16 size;
	u8 code, id;

	(void)state;
	VISIT_VECTOR(doc, radius, {
		TLV_U8(doc, code, code == 1);
		TLV_U8(doc, id);
		TLV_BE16(doc, size, size == sizeof(radius));
		TLV_BYTES(doc, 16, auth);
		VISIT_TLV_CASES(doc, TLV_RADIUS, val, {
			TLV_CASE(1, TLV_REST(val, user, user_len));
			TLV_CASE(4, TLV_BE32(val, nas));
			TLV_CASE(5, TLV_BE32(val, port));
		});
	});
	assert_fine(doc);
	assert_text(user, user_len, "nemo");
	assert_int_equal(nas, 0xc0a80110);
	assert_int_equal(port, 3);
	assert_int_equal(auth[0], 0x0f);
}

static void
test_diameter(void **state)
{
	struct tlv_doc doc;
	const u8 *host = NULL, *realm = NULL;
	size_t host_len = 0, realm_len = 0;
	u32 vendor = ~0u;

	(void)state;
	VISIT_VECTOR(doc, diameter, {
		TLV_SKIP_BYTES(doc, 20);
		VISIT_TLV_EACH(doc, TLV_DIAMETER, code, val, {
			/* the vendor bit: the value begins with who it is of */
			assert_int_equal(TLV_HEAD(val)[4] & 0x80, 0);
			switch (code) {
			case 264: TLV_REST(val, host, host_len); break;
			case 296: TLV_REST(val, realm, realm_len); break;
			case 266: TLV_BE32(val, vendor); break;
			}
		});
	});
	assert_fine(doc);
	assert_text(host, host_len, "client.example.com");
	assert_text(realm, realm_len, "example.com");
	assert_int_equal(vendor, 0);
}

static void
test_ip6(void **state)
{
	struct tlv_doc doc;
	const u8 *mac = NULL, *prefix = NULL;
	unsigned int mtu = 0, bits = 0, alert = 1;

	(void)state;
	VISIT_VECTOR(doc, nd_ra, {
		TLV_SKIP_BYTES(doc, 16);
		VISIT_TLV_CASES(doc, TLV_ND_OPTION, val, {
			TLV_CASE(1, TLV_BYTES(val, 6, mac));
			TLV_CASE(3, {
				TLV_U8(val, bits);
				TLV_SKIP_BYTES(val, 13);
				TLV_BYTES(val, 16, prefix);
			});
			TLV_CASE(5, {
				TLV_SKIP_BYTES(val, 2);
				TLV_BE32(val, mtu);
			});
		});
	});
	assert_fine(doc);
	assert_int_equal(mac[5], 1);
	assert_int_equal(mtu, 1500);
	assert_int_equal(bits, 64);
	assert_int_equal(prefix[0], 0x20);

	/* RFC 4861: a length of 0 is to be discarded */
	LOAD(doc, 1, 0, 0, 0, 0, 0, 0, 0);
	assert_int_equal(TLV_SKIP(doc, TLV_ND_OPTION), 0);
	assert_failed(doc, TLV_E_LENGTH, 0);

	VISIT_VECTOR(doc, ip6_hbh, {
		TLV_SKIP_BYTES(doc, 2);
		VISIT_TLV(doc, TLV_IP6_OPTION, 5, val, {
			TLV_BE16(val, alert);
		});
		/* PadN, which is an element, and Pad1, which is none */
		VISIT_TLV(doc, TLV_IP6_OPTION, 1, val, { });
	});
	assert_fine(doc);
	assert_int_equal(alert, 0);
	LOAD(doc, 0, 0, 1, 1, 9, 0, 0);
	assert_int_equal(TLV_SKIP(doc, TLV_IP6_OPTION), 1);
	assert_int_equal(TLV_LEFT(doc), 2);
	assert_int_equal(TLV_SKIP(doc, TLV_IP6_OPTION), 0);
	assert_true(TLV_DONE(doc));
	assert_fine(doc);
}

/* length first, and as the machine that wrote it has it: a little one here */
static void
test_netlink(void **state)
{
	const u64 fmt = TLV_16_16 | TLV_LENGTH_FIRST | TLV_LE | TLV_WHOLE |
	                TLV_PAD(4);
	struct tlv_doc doc;
	const u8 *name = NULL, *mac = NULL;
	size_t name_len = 0;
	unsigned int mtu = 0, qlen = 0, nested = 0;

	(void)state;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	assert_true(fmt == TLV_NETLINK);
#endif
	VISIT_VECTOR(doc, netlink, {
		VISIT_TLV_EACH(doc, fmt, type, val, {
			nested += type >> 15;
			switch (type & 0x3fff) {
			case 3: TLV_REST(val, name, name_len); break;
			case 4: TLV_LE32(val, mtu); break;
			case 13: TLV_LE32(val, qlen); break;
			case 1: TLV_BYTES(val, 6, mac); break;
			}
		});
	});
	assert_fine(doc);
	assert_text(name, name_len, "lo\0");
	assert_int_equal(mtu, 65536);
	assert_int_equal(qlen, 1000);
	assert_non_null(mac);
	assert_int_equal(nested, 0);
	LOAD(doc, 3, 0, 1, 0);
	TLV_SKIP(doc, fmt);
	assert_failed(doc, TLV_E_LENGTH, 0);
}

static void
test_bluetooth(void **state)
{
	struct tlv_doc doc;
	const u8 *name = NULL;
	size_t name_len = 0;
	unsigned int flags = 0, seen = 0;

	(void)state;
	VISIT_VECTOR(doc, ble, {
		VISIT_TLV_EACH(doc, TLV_BLUETOOTH, type, val, {
			seen++;
			if (type == 1)
				TLV_U8(val, flags);
			else if (type == 9)
				TLV_REST(val, name, name_len);
		});
	});
	assert_fine(doc);
	assert_int_equal(seen, 2);
	assert_int_equal(flags, 6);
	assert_text(name, name_len, "tag");
	LOAD(doc, 1, 9, 2, 1);
	assert_int_equal(TLV_BUF(doc, TLV_BLUETOOTH, 9, name, name_len), 1);
	assert_int_equal(name_len, 0);
	TLV_SKIP(doc, TLV_BLUETOOTH);
	assert_failed(doc, TLV_E_TRUNCATED, 2);
}

/* the one no format says, a bit of the flags being how wide the length is:
 * what is in front is read, and then a length and what it counts */
static void
test_bgp(void **state)
{
	struct tlv_doc doc;
	unsigned int flags = 0, type = 0, origin = 9;
	u32 hop = 0;

	(void)state;
	VISIT_VECTOR(doc, bgp_attrs, {
		while (!TLV_DONE(doc)) {
			TLV_U8(doc, flags);
			TLV_U8(doc, type);
			VISIT_TLV_VEC(doc, flags & 0x10 ? TLV_L16 : TLV_L8,
			              val, {
				if (type == 1)
					TLV_U8(val, origin, origin <= 2);
				else if (type == 3)
					TLV_BE32(val, hop);
			});
		}
	});
	assert_fine(doc);
	assert_int_equal(origin, 0);
	assert_int_equal(hop, 0xc0000201);
}

static void
test_ber(void **state)
{
	struct tlv_doc doc;
	const u8 *name = NULL, *lang = NULL;
	size_t name_len = 0, lang_len = 0;
	unsigned int sfi = 0;

	(void)state;
	VISIT_VECTOR(doc, emv, {
		VISIT_TLV(doc, TLV_EMV, 0x6f, fci, {
			TLV_BUF(fci, TLV_EMV, 0x84, name, name_len);
			VISIT_TLV(fci, TLV_EMV, 0xa5, fci, {
				VISIT_TLV(fci, TLV_EMV, 0x88, val, {
					TLV_U8(val, sfi);
				});
				TLV_BUF_OPTIONAL(fci, TLV_EMV, 0x50, name,
				                 name_len);
				TLV_BUF(fci, TLV_EMV, 0x5f2d, lang, lang_len);
			});
		});
	});
	assert_fine(doc);
	assert_text(name, name_len, "1PAY.SYS.DDF01");
	assert_int_equal(sfi, 2);
	assert_text(lang, lang_len, "en");

#define BER(why, ...) do { \
	LOAD(doc, __VA_ARGS__); \
	assert_int_equal(TLV_SKIP(doc, TLV_BER), (why) == 0); \
	assert_int_equal(doc.err, why); \
} while (0)
	/* a length longer than it need be is BER, if not DER */
	BER(0, 0x04, 0x81, 0x01, 9);
	BER(0, 0x04, 0x84, 0, 0, 0, 1, 9);
	BER(0, 0xdf, 0x81, 0x82, 0x03, 0);
	BER(TLV_E_TYPE, 0xdf, 0x81, 0x82, 0x83, 0x04, 0);
	BER(TLV_E_TRUNCATED, 0xdf, 0x81);
	BER(TLV_E_TRUNCATED, 0x04);
	BER(TLV_E_TRUNCATED, 0x04, 0x82, 1);
	BER(TLV_E_TRUNCATED, 0x04, 0x84, 0xff, 0xff, 0xff, 0xff);
	BER(TLV_E_LENGTH, 0x04, 0x80, 0, 0);
	BER(TLV_E_LENGTH, 0x04, 0x85, 0, 0, 0, 0, 1, 9);
#undef BER
}

/* with its element next, with another one next, with none, and damaged */
static void
test_optional(void **state)
{
	struct tlv_doc doc;
	const u8 *ptr = NULL;
	size_t len = 7;
	unsigned int ran = 0;

	(void)state;
	LOAD(doc, 0, 1, 0, 0, 0, 2, 0, 1, 9);
	assert_int_equal(VISIT_TLV_OPTIONAL(doc, TLV_16_16, 2, val, {
		ran++;
	}), 0);
	assert_int_equal(TLV_BUF_OPTIONAL(doc, TLV_16_16, 2, ptr, len), 0);
	assert_int_equal(TLV_LEFT(doc), 9);
	assert_null(ptr);
	assert_int_equal(len, 7);
	assert_int_equal(VISIT_TLV_OPTIONAL(doc, TLV_16_16, 1, val, {
		ran++;
	}), 1);
	assert_int_equal(ran, 1);
	assert_int_equal(TLV_BUF_OPTIONAL(doc, TLV_16_16, 2, ptr, len), 1);
	assert_ptr_equal(ptr, base + 8);
	assert_int_equal(len, 1);
	assert_int_equal(TLV_VEC_OPTIONAL(doc, TLV_L8, ptr, len), 0);
	assert_int_equal(VISIT_TLV_VEC_OPTIONAL(doc, TLV_L8, v, { ran++; }), 0);
	assert_fine(doc);
	assert_int_equal(VISIT_TLV(doc, TLV_16_16, 3, val, { ran++; }), 0);
	assert_failed(doc, TLV_E_MISSING, 9);
	assert_int_equal(ran, 1);

	LOAD(doc, 0, 1, 0, 0);
	assert_int_equal(TLV_BUF(doc, TLV_16_16, 2, ptr, len), 0);
	assert_failed(doc, TLV_E_MISSING, 0);
	LOAD(doc, 0, 2, 0, 1);
	assert_int_equal(TLV_BUF_OPTIONAL(doc, TLV_16_16, 2, ptr, len), 0);
	assert_failed(doc, TLV_E_TRUNCATED, 0);
}

static void
test_block_end(void **state)
{
	struct tlv_doc doc;
	unsigned int num = 0, seen = 0;

	(void)state;
	/* the document, a value asked for, one begun, one left alone */
	VISIT_TLV_DOC(doc, at_end("\1\2", 2), 2, { TLV_U8(doc, num); });
	assert_failed(doc, TLV_E_TRAILING, 1);
	VISIT_TLV_DOC(doc, at_end("\1\2", 2), 2, {
		TLV_U8(doc, num);
		TLV_SKIP_REST(doc);
	});
	assert_fine(doc);
	LOAD(doc, 1, 2, 3, 4);
	VISIT_TLV(doc, TLV_8_8, 1, val, { TLV_U8(val, num); });
	assert_failed(doc, TLV_E_TRAILING, 3);
	LOAD(doc, 1, 2, 3, 4);
	VISIT_TLV(doc, TLV_8_8, 1, val, { });
	assert_failed(doc, TLV_E_TRAILING, 2);
	LOAD(doc, 1, 2, 3, 4, 2, 1, 5, 3, 0);
	VISIT_TLV_EACH(doc, TLV_8_8, type, val, { seen++; });
	assert_fine(doc);
	assert_int_equal(seen, 3);

	/* continue is an end too; after it there is no next element */
	LOAD(doc, 1, 2, 3, 4, 2, 1, 5);
	seen = 0;
	VISIT_TLV_EACH(doc, TLV_8_8, type, val, {
		seen++;
		TLV_U8(val, num);
		continue;
	});
	assert_failed(doc, TLV_E_TRAILING, 3);
	assert_int_equal(seen, 1);
	LOAD(doc, 1, 2, 3, 4, 2, 1, 5);
	VISIT_TLV_EACH(doc, TLV_8_8, type, val, {
		if (type == 1)
			break;
		seen++;
	});
	assert_fine(doc);
	assert_int_equal(seen, 1);
	assert_int_equal(TLV_LEFT(doc), 3);
}

/* a walk by cases: which one runs, and what ends it */
static void
test_cases(void **state)
{
	struct tlv_doc doc;
	unsigned int one = 0, range = 0, other = 0, inner = 0, twice = 0;

	(void)state;
#define WALK() \
	VISIT_TLV_CASES(doc, TLV_8_8, val, { \
		TLV_CASE(1, TLV_U8(val, one)); \
		TLV_CASE(0x10 ... 0x1f, { \
			unsigned int a = 0, b = 0; \
			TLV_U8(val, a); \
			TLV_U8(val, b); \
			range += a + b; \
		}); \
		TLV_CASE(2, { \
			/* the cases and the type in here are its own */ \
			VISIT_TLV_CASES(val, TLV_8_8, sub, { \
				TLV_CASE(1, TLV_U8(sub, inner)); \
				TLV_DEFAULT(type, twice = (unsigned int)type); \
			}); \
		}); \
		TLV_CASE(3, { \
			if (TLV_LEFT(val) == 1) \
				continue; \
			if (TLV_LEFT(val) == 2) \
				break; \
			TLV_FAIL(val); \
		}); \
		TLV_CASE(4); \
		TLV_DEFAULT(type, other += (unsigned int)type); \
	})
	LOAD(doc, 1, 1, 42, 2, 5, 1, 1, 7, 9, 0, 0x10, 2, 1, 2, 0x1f, 2, 3, 4,
	     3, 1, 0, 3, 2, 0, 0, 4, 1, 9, 0x20, 0, 0x21, 1, 5);
	WALK();
	assert_fine(doc);
	assert_int_equal(TLV_LEFT(doc), 0);
	assert_int_equal(one, 42);
	assert_int_equal(inner, 7);
	assert_int_equal(twice, 9);
	assert_int_equal(range, 10);
	assert_int_equal(other, 0x41);

	/* what was wrong in a case ends the walk, and is where it was */
	other = 0;
	LOAD(doc, 3, 3, 1, 2, 3, 0x20, 0);
	WALK();
	assert_failed(doc, TLV_E_REFUSED, 2);
	LOAD(doc, 1, 2, 42, 43, 0x20, 0);
	WALK();
	assert_failed(doc, TLV_E_TRAILING, 3);
	LOAD(doc, 2, 3, 1, 1, 7, 2, 2, 1, 9, 0x20, 0);
	WALK();
	assert_failed(doc, TLV_E_TRUNCATED, 7);
	assert_int_equal(other, 0);
#undef WALK

	/* without a default what has no case is passed over */
	one = 0;
	LOAD(doc, 9, 1, 1, 1, 1, 5, 9, 0);
	VISIT_TLV_CASES(doc, TLV_8_8, val, { TLV_CASE(1, TLV_U8(val, one)); });
	assert_fine(doc);
	assert_int_equal(one, 5);
}

static void
test_numbers(void **state)
{
	static const u8 run[] = {
		0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
	};
	struct tlv_doc doc;
	u64 big = 0;
	s64 wide = 0;
	u32 word = 0;
	s32 num;
	u16 half = 0;
	s8 tiny = 0;
	struct { unsigned int bits : 7; } f;
	const u8 *ptr = NULL;
	u8 len = 0;

	(void)state;
#define READS(macro, dst, size, val) do { \
	OPEN(doc, run, sizeof(run)); \
	assert_int_equal(macro(doc, dst), 1); \
	assert_true(dst == (val)); \
	assert_int_equal(TLV_LEFT(doc), sizeof(run) - (size)); \
	assert_fine(doc); \
	OPEN(doc, run, (size) - 1); \
	assert_int_equal(macro(doc, dst), 0); \
	assert_failed(doc, TLV_E_TRUNCATED, 0); \
} while (0)
#define FITS_NOT(macro, dst) do { \
	OPEN(doc, run, sizeof(run)); \
	assert_int_equal(macro(doc, dst), 0); \
	assert_failed(doc, TLV_E_RANGE, 0); \
} while (0)
	READS(TLV_U8, half, 1, 0x81);
	READS(TLV_BE16, half, 2, 0x8182);
	READS(TLV_LE16, half, 2, 0x8281);
	READS(TLV_BE24, word, 3, 0x818283);
	READS(TLV_LE24, word, 3, 0x838281);
	READS(TLV_BE32, word, 4, 0x81828384);
	READS(TLV_LE32, word, 4, 0x84838281);
	READS(TLV_BE32, wide, 4, 0x81828384);
	READS(TLV_BE64, big, 8, 0x8182838485868788ull);
	READS(TLV_LE64, big, 8, 0x8887868584838281ull);
	FITS_NOT(TLV_U8, tiny);
	FITS_NOT(TLV_U8, f.bits);
	FITS_NOT(TLV_BE16, tiny);
	FITS_NOT(TLV_BE24, half);
	FITS_NOT(TLV_BE32, num);
	FITS_NOT(TLV_BE64, wide);
	FITS_NOT(TLV_BE64, word);
#undef FITS_NOT
#undef READS

	/* RFC 9000, appendix A.1, and the last one again the long way */
	LOAD(doc, 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c, 0x9d, 0x7f,
	          0x3e, 0x7d, 0x7b, 0xbd, 0x25, 0x40, 0x25);
	assert_int_equal(TLV_VARINT(doc, big), 1);
	assert_true(big == 151288809941952652ull);
	assert_int_equal(TLV_VARINT(doc, word), 1);
	assert_int_equal(word, 494878333);
	assert_int_equal(TLV_VARINT(doc, half), 1);
	assert_int_equal(half, 15293);
	assert_int_equal(TLV_VARINT(doc, tiny), 1);
	assert_int_equal(tiny, 37);
	assert_int_equal(TLV_VARINT(doc, tiny), 1);
	assert_int_equal(tiny, 37);
	assert_true(TLV_DONE(doc));
	assert_fine(doc);
	LOAD(doc, 0x7b);
	TLV_VARINT(doc, big);
	assert_failed(doc, TLV_E_TRUNCATED, 0);

	/* a count that is the caller's may be anything */
	LOAD(doc, 1, 2);
	assert_int_equal(TLV_BYTES(doc, (size_t)-1, ptr), 0);
	assert_failed(doc, TLV_E_TRUNCATED, 0);
	LOAD(doc, 1, 2);
	assert_int_equal(TLV_BYTES(doc, 0, ptr), 1);
	assert_ptr_equal(ptr, base);
	assert_int_equal(TLV_REST(doc, ptr, len), 1);
	assert_int_equal(len, 2);
	assert_int_equal(TLV_REST(doc, ptr, len), 1);
	assert_int_equal(len, 0);
	assert_fine(doc);
	{
		u8 long_[2 + 256] = { 1, 0 };

		OPEN(doc, long_, sizeof(long_));
		assert_int_equal(TLV_VEC(doc, TLV_L16, ptr, len), 0);
		assert_failed(doc, TLV_E_RANGE, 0);
	}
}

static int
counted(unsigned int *calls, int cond)
{
	++*calls;
	return cond;
}

/* the condition that goes last and TLV_ENSURE(), what they fail with and
 * where, and that nothing of a document is read or asked after that */
static void
test_condition(void **state)
{
	struct tlv_doc doc;
	const u8 *ptr = NULL;
	size_t len = 0;
	unsigned int num = 0, calls = 0, loops = 0;

	(void)state;
#define EACH(ok, macro, ...) do { \
	LOAD(doc, 1, 2, 3, 4); \
	assert_int_equal(macro(doc, __VA_ARGS__, ok), 1); \
	LOAD(doc, 1, 2, 3, 4); \
	assert_int_equal(macro(doc, __VA_ARGS__, ok, E_ORDER), 1); \
	assert_fine(doc); \
	LOAD(doc, 1, 2, 3, 4); \
	assert_int_equal(macro(doc, __VA_ARGS__, !(ok)), 0); \
	assert_failed(doc, TLV_E_REFUSED, 0); \
	LOAD(doc, 1, 2, 3, 4); \
	assert_int_equal(macro(doc, __VA_ARGS__, !(ok), E_ORDER), 0); \
	assert_failed(doc, E_ORDER, 0); \
} while (0)
	EACH(num == 1, TLV_U8, num);
	EACH(num == 0x0102, TLV_BE16, num);
	EACH(num == 0x01020304, TLV_BE32, num);
	EACH(num == 1, TLV_VARINT, num);
	EACH(ptr[1] == 2, TLV_BYTES, 2, ptr);
	EACH(len == 4 && ptr[3] == 4, TLV_REST, ptr, len);
	EACH(len == 2 && ptr[0] == 3, TLV_BUF, TLV_8_8, 1, ptr, len);
	EACH(len == 2 && ptr[0] == 3, TLV_BUF_OPTIONAL, TLV_8_8, 1, ptr, len);
	EACH(len == 1 && ptr[0] == 2, TLV_VEC, TLV_L8, ptr, len);
	EACH(len == 1 && ptr[0] == 2, TLV_VEC_OPTIONAL, TLV_L8, ptr, len);
#undef EACH
	/* the element it is at is not what was in front of it */
	LOAD(doc, 1, 1, 2, 3, 9);
	TLV_BUF(doc, TLV_TCP_OPTION, 2, ptr, len, len > 1, E_ORDER);
	assert_failed(doc, E_ORDER, 2);

	LOAD(doc, 1, 2, 3, 4);
	assert_int_equal(TLV_ENSURE(doc, 1, E_ORDER), 1);
	TLV_U8(doc, num);
	assert_int_equal(TLV_ENSURE(doc, num > 1, E_ORDER), 0);
	assert_failed(doc, E_ORDER, 1);
	assert_int_equal(TLV_ENSURE(doc, counted(&calls, 0), E_MSS), 0);
	assert_int_equal(TLV_U8(doc, num, counted(&calls, 1), E_MSS), 0);
	assert_int_equal(TLV_REST(doc, ptr, len, counted(&calls, 1)), 0);
	assert_failed(doc, E_ORDER, 1);
	assert_int_equal(calls, 0);
	LOAD(doc, 1);
	TLV_ENSURE(doc, num > 1, 0);
	assert_failed(doc, TLV_E_REFUSED, 0);
	LOAD(doc, 1);
	TLV_FAIL(doc);
	assert_failed(doc, TLV_E_REFUSED, 0);

	/* failed in one run, and every other one of the document is at its
	 * end: no element is read after it and no loop goes on */
	LOAD(doc, 4, 1, 1, 9, 9, 1, 1, 1, 1, 9, 9);
	VISIT_TLV_VEC(doc, TLV_L8, one, {
		while (!TLV_DONE(doc)) {
			loops++;
			TLV_U8(one, num, num != 9, E_ORDER);
		}
		assert_int_equal(TLV_U8(doc, num), 0);
	});
	assert_int_equal(loops, 3);
	assert_int_equal(num, 9);
	assert_failed(doc, E_ORDER, 3);
}

/*
 * The formats again, as the sentences their specifications have about them,
 * and a decoder that follows those a byte at a time. What it makes of a run of
 * bytes is what the visitors have to.
 */
struct sentence {
	u64 fmt;
	unsigned int type, gap, len;	/* how many bytes each; VAR, TAG */
	unsigned int first, whole, with_type, unit, pad, le, split, zero;
	int nop, eol;
};

#define VAR 100
#define TAG 101

#define S(f, t, g, l, ...) \
	{ .fmt = (f), .type = (t), .gap = (g), .len = (l), .unit = 1, \
	  .pad = 1, .nop = -1, .eol = -1, __VA_ARGS__ }
_Pragma("GCC diagnostic push")
_Pragma("GCC diagnostic ignored \"-Woverride-init\"")
static const struct sentence sentences[] = {
	S(TLV_8_8, 1, 0, 1, ),
	S(TLV_8_16, 1, 0, 2, ),
	S(TLV_8_24, 1, 0, 3, ),
	S(TLV_8_32, 1, 0, 4, ),
	S(TLV_16_8, 2, 0, 1, ),
	S(TLV_16_16, 2, 0, 2, ),
	S(TLV_16_24, 2, 0, 3, ),
	S(TLV_16_32, 2, 0, 4, ),
	S(TLV_32_16, 4, 0, 2, ),
	S(TLV_32_24, 4, 0, 3, ),
	S(TLV_32_32, 4, 0, 4, ),
	S(TLV_16_16 | TLV_LE, 2, 0, 2, .le = 1),
	S(TLV_32_32 | TLV_LE, 4, 0, 4, .le = 1),
	S(TLV_16_24 | TLV_LE, 2, 0, 3, .le = 1),
	S(TLV_L8, 0, 0, 1, ),
	S(TLV_L16, 0, 0, 2, ),
	S(TLV_L24, 0, 0, 3, ),
	S(TLV_L32, 0, 0, 4, ),
	S(TLV_LVAR, 0, 0, VAR, ),
	S(TLV_QUIC_PARAM, VAR, 0, VAR, ),
	S(TLV_BER, TAG, 0, TAG, ),
	S(TLV_EMV, TAG, 0, TAG, .nop = 0),
	S(TLV_TCP_OPTION, 1, 0, 1, .whole = 1, .nop = 1, .eol = 0),
	S(TLV_IP6_OPTION, 1, 0, 1, .nop = 0),
	S(TLV_ND_OPTION, 1, 0, 1, .whole = 1, .unit = 8),
	S(TLV_DHCP_OPTION, 1, 0, 1, .nop = 0, .eol = 255),
	S(TLV_RADIUS, 1, 0, 1, .whole = 1),
	S(TLV_DIAMETER, 4, 1, 3, .whole = 1, .pad = 4),
	S(TLV_STUN, 2, 0, 2, .pad = 4),
	S(TLV_SCTP_CHUNK, 1, 1, 2, .whole = 1, .pad = 4),
	S(TLV_SCTP_PARAM, 2, 0, 2, .whole = 1, .pad = 4),
	S(TLV_LLDP, 0, 0, 2, .split = 1, .eol = 0),
	S(TLV_16_16 | TLV_LENGTH_FIRST | TLV_LE | TLV_WHOLE | TLV_PAD(4),
	  2, 0, 2, .first = 1, .le = 1, .whole = 1, .pad = 4),
	S(TLV_BLUETOOTH, 1, 0, 1, .first = 1, .with_type = 1, .zero = 1),
	S(TLV_8_8 | TLV_WITH_TYPE | TLV_ZERO_ENDS | TLV_GAP(2) | TLV_PAD(8),
	  1, 2, 1, .with_type = 1, .zero = 1, .pad = 8),
	S(TLV_16_8 | TLV_UNIT(4) | TLV_PAD(2) | TLV_NOP(3),
	  2, 0, 1, .unit = 4, .pad = 2, .nop = 3),
};
_Pragma("GCC diagnostic pop")

struct seen {
	u64 type;
	size_t from, to, head;
};

/* one number: 0 and its value, or why not */
static unsigned int
spell(const u8 *b, size_t n, size_t *i, unsigned int kind, int is_len, int le,
      u64 *num)
{
	unsigned int count = kind;

	*num = 0;
	if (!kind)
		return 0;
	if (*i == n)
		return TLV_E_TRUNCATED;
	if (kind == TAG && !is_len) {
		*num = b[(*i)++];
		if ((*num & 31) != 31)
			return 0;
		for (count = 1; ; count++) {
			if (count == 4)
				return TLV_E_TYPE;
			if (*i == n)
				return TLV_E_TRUNCATED;
			*num = *num * 256 + b[(*i)++];
			if (*num % 256 < 128)
				return 0;
		}
	}
	if (kind == TAG) {
		if (b[*i] < 128) {
			*num = b[(*i)++];
			return 0;
		}
		count = b[(*i)++] - 128u;
		if (count < 1 || count > 4)
			return TLV_E_LENGTH;
	}
	if (kind == VAR)
		count = b[*i] < 0x40 ? 1 : b[*i] < 0x80 ? 2 : b[*i] < 0xc0 ?
		        4 : 8;
	if (n - *i < count)
		return TLV_E_TRUNCATED;
	for (unsigned int k = 0; k < count; k++) {
		u64 byte = b[*i + (le ? count - 1 - k : k)];

		if (kind == VAR && !k)
			byte %= 64;
		*num = *num * 256 + byte;
	}
	*i += count;
	return 0;
}

static unsigned int
follow(const struct sentence *s, const u8 *b, size_t n, struct seen *out,
       size_t *count, size_t *at)
{
	size_t i = 0;

	*count = 0;
	while (i < n) {
		size_t start = i, from;
		u64 type = 0, len = 0;
		unsigned int why = 0;

		*at = start;
		if (s->first) {
			why = spell(b, n, &i, s->len, 1, s->le, &len);
			if (why)
				return why;
			if (s->zero && !len)
				return 0;
		}
		from = i;
		if (!s->split) {
			why = spell(b, n, &i, s->type, 0, s->le, &type);
			if (why)
				return why;
		} else {
			why = spell(b, n, &i, 2, 1, 0, &len);
			if (why)
				return why;
			type = len / 512;
			len = len % 512;
		}
		if (s->nop >= 0 && type == (u64)s->nop)
			continue;
		if (s->eol >= 0 && type == (u64)s->eol)
			return 0;
		from = i - from;
		if (n - i < s->gap)
			return TLV_E_TRUNCATED;
		i += s->gap;
		if (!s->first && !s->split) {
			why = spell(b, n, &i, s->len, 1, s->le, &len);
			if (why)
				return why;
			if (s->zero && !len)
				return 0;
		}
		len *= s->unit;
		if (s->whole)
			from = i - start;
		if (s->whole || s->with_type) {
			if (len < from)
				return TLV_E_LENGTH;
			len -= from;
		}
		if (len > n - i)
			return TLV_E_TRUNCATED;
		out[(*count)++] = (struct seen) { type, i, i + len, start };
		i += len;
		while ((i - start) % s->pad && i < n)
			i++;
	}
	return 0;
}

static u32
next_random(u32 *x)
{
	*x ^= *x << 13;
	*x ^= *x >> 17;
	*x ^= *x << 5;
	return *x;
}

static void
compare(const struct sentence *s, const u8 *b, size_t n)
{
	struct seen want[128];
	struct tlv_doc doc;
	size_t count, at = 0, i = 0;
	unsigned int why = follow(s, b, n, want, &count, &at);

	VISIT_TLV_DOC(doc, b, n, {
		VISIT_TLV_EACH(doc, s->fmt, type, val, {
			assert_true(i < count);
			assert_true(type == want[i].type);
			assert_ptr_equal(TLV_PTR(val), b + want[i].from);
			assert_int_equal(TLV_LEFT(val),
			                 want[i].to - want[i].from);
			assert_ptr_equal(TLV_HEAD(val), b + want[i].head);
			i++;
		});
	});
	assert_int_equal(i, count);
	assert_int_equal(doc.err, why);
	if (why)
		assert_ptr_equal(doc.at, b + at);

	/* and one after the other, asked for by their types */
	tlv_open(&doc, b, n);
	for (i = 0; i < count; i++) {
		const u8 *ptr = NULL;
		size_t size = 0;

		assert_int_equal(TLV_BUF_OPTIONAL(doc, s->fmt,
		                                  want[i].type ^ 1, ptr, size),
		                 0);
		assert_int_equal(TLV_BUF(doc, s->fmt, want[i].type, ptr, size),
		                 1);
		assert_ptr_equal(ptr, b + want[i].from);
		assert_int_equal(size, want[i].to - want[i].from);
	}
}

/* bytes that are small more often than not, as lengths are */
static size_t
scatter(u8 *b, size_t n, u32 *x)
{
	n = next_random(x) % (n + 1);
	for (size_t i = 0; i < n; i++) {
		u32 r = next_random(x);

		b[i] = (u8)(r >> 8);
		if (r & 3)
			b[i] &= r & 4 ? 1 : 7;
		if (r & 3 && (r & 0x70) == 0)
			b[i] |= 0x80;
	}
	return n;
}

static void
put(u8 *b, size_t *i, unsigned int kind, int le, unsigned int num)
{
	/* under 64, VAR and TAG are the one byte it is */
	unsigned int count = kind >= VAR ? 1 : kind;

	for (unsigned int k = 0; k < count; k++)
		b[*i + k] = 0;
	if (count)
		b[*i + (le ? 0 : count - 1)] = (u8)num;
	*i += count;
}

/* elements as @s has them, until there is no room, and one byte in every
 * other run that is not as it has them */
static size_t
compose(const struct sentence *s, u8 *b, size_t n, u32 *x)
{
	size_t i = 0;

	while (n - i > 32 && next_random(x) & 7) {
		unsigned int type = next_random(x) % 31;
		unsigned int size = next_random(x) % 9, len, head;
		size_t start = i;

		if (s->split) {
			b[i++] = (u8)(type << 1);
			b[i++] = (u8)size;
		} else {
			head = s->whole ? s->type + s->gap + s->len :
			       s->with_type ? s->type : 0;
			while ((size + head) % s->unit)
				size++;
			len = (size + head) / s->unit;
			if (s->first)
				put(b, &i, s->len, s->le, len);
			put(b, &i, s->type, s->le, type);
			if ((int)type == s->nop)
				continue;
			for (unsigned int k = 0; k < s->gap; k++)
				b[i++] = (u8)next_random(x);
			if (!s->first)
				put(b, &i, s->len, s->le, len);
		}
		while (size--)
			b[i++] = (u8)next_random(x);
		while ((i - start) % s->pad)
			b[i++] = (u8)next_random(x);
	}
	if (i && next_random(x) & 1)
		b[next_random(x) % i] = (u8)next_random(x);
	return i;
}

static void
test_formats(void **state)
{
	u32 x = 2463534242u;
	u8 b[128];

	(void)state;
	for (size_t f = 0; f < COUNT(sentences); f++) {
		size_t elements = 0, failed = 0;

		for (unsigned int round = 0; round < 20000; round++) {
			struct seen seen[sizeof(b)];
			size_t count, at, n;

			n = round & 1 ?
			    compose(&sentences[f], b, sizeof(b), &x) :
			    scatter(b, sizeof(b) / 2, &x);
			compare(&sentences[f], at_end(b, n), n);
			failed += !!follow(&sentences[f], b, n, seen, &count,
			                   &at);
			elements += count;
		}
		/* neither all of them refused nor all of them read */
		assert_true(elements > 10000);
		assert_true(failed > 1000 && failed < 19000);
	}
}

/* what other software wrote, by every format: cut at every byte */
static void
test_formats_cut(void **state)
{
	static const struct { const u8 *p; size_t n; } all[] = {
		{ quic_hello + 4 + 41, sizeof(quic_hello) - 4 - 41 },
		{ stun + 20, sizeof(stun) - 20 },
		{ radius + 20, sizeof(radius) - 20 },
		{ netlink, sizeof(netlink) }, { tcp_opts, sizeof(tcp_opts) },
		{ dhcp, sizeof(dhcp) }, { lldp, sizeof(lldp) },
		{ sctp + 12, sizeof(sctp) - 12 },
		{ nd_ra + 16, sizeof(nd_ra) - 16 },
		{ diameter + 20, sizeof(diameter) - 20 },
		{ ble, sizeof(ble) }, { emv, sizeof(emv) },
	};

	(void)state;
	for (size_t f = 0; f < COUNT(sentences); f++)
		for (size_t v = 0; v < COUNT(all); v++)
			for (size_t n = 0; n <= all[v].n && n <= 64; n++)
				compare(&sentences[f], at_end(all[v].p, n), n);
}

static int
setup(void **state)
{
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	u8 *p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
	             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	(void)state;
	if (p == MAP_FAILED || mprotect(p + page, page, PROT_NONE))
		return -1;
	guard = p + page;
	return 0;
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_tls_hello),
		cmocka_unit_test(test_tls_damaged),
		cmocka_unit_test(test_tcp),
		cmocka_unit_test(test_dhcp),
		cmocka_unit_test(test_dhcp6),
		cmocka_unit_test(test_lldp),
		cmocka_unit_test(test_sctp),
		cmocka_unit_test(test_stun),
		cmocka_unit_test(test_radius),
		cmocka_unit_test(test_diameter),
		cmocka_unit_test(test_ip6),
		cmocka_unit_test(test_netlink),
		cmocka_unit_test(test_bluetooth),
		cmocka_unit_test(test_bgp),
		cmocka_unit_test(test_ber),
		cmocka_unit_test(test_optional),
		cmocka_unit_test(test_block_end),
		cmocka_unit_test(test_cases),
		cmocka_unit_test(test_numbers),
		cmocka_unit_test(test_condition),
		cmocka_unit_test(test_formats),
		cmocka_unit_test(test_formats_cut),
	};

	return cmocka_run_group_tests_name("tlv", tests, setup, NULL);
}
