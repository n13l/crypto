/*
 * Tests for the X.509 visitors (crypto/x509.h, modules/transform/x509).
 *
 * Three kinds of certificate. The ones OpenSSL wrote say what is read, every
 * field of it. The ones put together here, each like the last but for the one
 * thing that is wrong with it, say what is refused and for which reason. And
 * the first kind again, cut short at every byte and with every bit of it
 * flipped, for what nobody thought of: whatever becomes of those, what is
 * handed out lies inside the certificate.
 *
 * As in the ASN.1 tests, every one of them ends against an unmapped page, and
 * reading a byte past it is a signal and not a pass.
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
#include <crypto/x509.h>

/* off by default: a build without them has the modules compiled in here */
#ifndef CONFIG_CRYPTO_TRANSFORM_ASN1
#include "../../../../../modules/transform/asn1/asn1.c"
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_X509
#include "../../../../../modules/transform/x509/x509.c"
#endif

/* CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE: where its debug1() ends, unread */
#include "../log-capture.h"
#include "asn1-vectors.h"
#include "x509-vectors.h"

#define OID_ED25519	"\x2b\x65\x70"
#define OID_EC_KEY	"\x2a\x86\x48\xce\x3d\x02\x01"
#define OID_PRIME256V1	"\x2a\x86\x48\xce\x3d\x03\x01\x07"
/* 1.2.3.4, which means nothing to anybody */
#define OID_NOBODYS	"\x2a\x03\x04"

#define ROOM	(1u << 16)

static u8 *guard;
/* the certificate in use: what a failure's offset is against */
static const u8 *base;
static size_t total;

/* copy @len bytes so that they end at the guard page */
static const u8 *
at_end(const void *bytes, size_t len)
{
	assert_true(len <= ROOM);
	if (len)
		memcpy(guard - len, bytes, len);
	base = guard - len;
	total = len;
	return base;
}

#define CERT(cert) at_end(cert, sizeof(cert)), sizeof(cert)
#define VISIT_CERT(doc, cert, ...) \
	VISIT_X509_DOC(doc, at_end(cert, sizeof(cert)), sizeof(cert), \
	               __VA_ARGS__)

#define assert_text(ptr, len, text) do { \
	assert_int_equal(len, sizeof(text) - 1); \
	assert_memory_equal(ptr, text, sizeof(text) - 1); \
} while (0)

#define assert_fine(doc) do { \
	assert_int_equal((doc).err, 0); \
	assert_null((doc).at); \
} while (0)

/* DER put together from the front, an element at a time */
struct buf {
	size_t n;
	u8 b[8192];
};

static void
add(struct buf *out, const void *p, size_t n)
{
	assert_true(out->n + n <= sizeof(out->b));
	if (n)
		memcpy(out->b + out->n, p, n);
	out->n += n;
}

static void
add_el(struct buf *out, unsigned int tag, const void *p, size_t n)
{
	u8 head[4] = { (u8)tag, (u8)n };
	size_t k = 2;

	if (n >= 0x100) {
		head[1] = 0x82;
		head[2] = (u8)(n >> 8);
		head[3] = (u8)n;
		k = 4;
	} else if (n >= 0x80) {
		head[1] = 0x81;
		head[2] = (u8)n;
		k = 3;
	}
	add(out, head, k);
	add(out, p, n);
}

struct piece {
	const void *p;
	size_t n;
};

#define PIECE(lit) ((struct piece){ "" lit, sizeof(lit) - 1 })

/* a certificate in its parts, each written as the DER it is */
struct parts {
	struct piece version, serial, alg, issuer, validity, subject, spki;
	struct piece ids, exts, tbs_tail, outer, sig, tail;
};

#define ALG	"\x30\x05\x06\x03" OID_ED25519
#define NAME	"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01" "a"
#define DATES	"\x30\x1e\x17\x0d" "260101000000Z" "\x17\x0d" "270101000000Z"

/* and one that is fine, which is what the ones below differ from */
static const struct parts good = {
	.version = { "\xa0\x03\x02\x01\x02", 5 },
	.serial = { "\x02\x01\x05", 3 },
	.alg = { ALG, sizeof(ALG) - 1 },
	.issuer = { NAME, sizeof(NAME) - 1 },
	.validity = { DATES, sizeof(DATES) - 1 },
	.subject = { NAME, sizeof(NAME) - 1 },
	.spki = { "\x30\x0c" ALG "\x03\x03\x00" "ky", 14 },
	.outer = { ALG, sizeof(ALG) - 1 },
	.sig = { "\x03\x03\x00" "sg", 5 },
};

static const u8 *
build(const struct parts *part, size_t *len)
{
	static struct buf tbs, body, cert;

	tbs.n = body.n = cert.n = 0;
	add(&tbs, part->version.p, part->version.n);
	add(&tbs, part->serial.p, part->serial.n);
	add(&tbs, part->alg.p, part->alg.n);
	add(&tbs, part->issuer.p, part->issuer.n);
	add(&tbs, part->validity.p, part->validity.n);
	add(&tbs, part->subject.p, part->subject.n);
	add(&tbs, part->spki.p, part->spki.n);
	add(&tbs, part->ids.p, part->ids.n);
	if (part->exts.p) {
		static struct buf seq;

		seq.n = 0;
		add_el(&seq, ASN1_SEQUENCE, part->exts.p, part->exts.n);
		add_el(&tbs, ASN1_CTX(3), seq.b, seq.n);
	}
	add(&tbs, part->tbs_tail.p, part->tbs_tail.n);
	add_el(&body, ASN1_SEQUENCE, tbs.b, tbs.n);
	add(&body, part->outer.p, part->outer.n);
	add(&body, part->sig.p, part->sig.n);
	add_el(&cert, ASN1_SEQUENCE, body.b, body.n);
	add(&cert, part->tail.p, part->tail.n);
	*len = cert.n;
	return at_end(cert.b, cert.n);
}

static void
add_ext(struct buf *out, struct piece oid, int critical, struct piece val)
{
	static struct buf ext;

	ext.n = 0;
	add_el(&ext, ASN1_OBJECT_IDENTIFIER, oid.p, oid.n);
	if (critical)
		add(&ext, "\x01\x01\xff", 3);
	add_el(&ext, ASN1_OCTET_STRING, val.p, val.n);
	add_el(out, ASN1_SEQUENCE, ext.b, ext.n);
}

/* what opening @part comes to, and whether the block ran to say so */
static unsigned int
opened(const struct parts *part)
{
	struct x509_doc doc;
	unsigned int ran = 0;
	size_t len;
	const u8 *der = build(part, &len);

	VISIT_X509_DOC(doc, der, len, { ran++; });
	assert_int_equal(ran, !doc.err || doc.err == X509_E_CRITICAL);
	if (doc.err)
		assert_true(doc.at >= base && doc.at <= base + total);
	else
		assert_null(doc.at);
	return doc.err;
}

/* the good one with the extension @oid, its value being @val */
static const u8 *
with_ext(struct piece oid, int critical, struct piece val, size_t *len)
{
	static struct buf exts;
	struct parts part = good;

	exts.n = 0;
	add_ext(&exts, oid, critical, val);
	part.exts = (struct piece){ exts.b, exts.n };
	return build(&part, len);
}

static void
test_leaf(void **state)
{
	static const char *const dns[] = { "leaf.example.org",
	                                   "*.leaf.example.org" };
	struct x509_doc doc;
	unsigned int ran = 0, seen = 0, ndns = 0, n = 0;
	const u8 *der = at_end(x509_leaf, sizeof(x509_leaf));
	int r;

	(void)state;
	VISIT_X509_DOC(doc, der, sizeof(x509_leaf), {
		/* in no order, and some of it twice: nothing is consumed */
		r = VISIT_X509_SERIAL(doc, num, size, {
			assert_text(num, size, "\x01\x23\x45\x67\x89");
			ran++;
		});
		assert_int_equal(r, 1);
		VISIT_X509_VERSION(doc, version, {
			assert_int_equal(version, 3);
			ran++;
		});
		VISIT_X509_VALIDITY(doc, from, until, {
			assert_int_equal(from, 1767225600);
			assert_int_equal(until, 1798761599);
			ran++;
		});
		VISIT_X509_SERIAL(doc, num, size, {
			assert_ptr_equal(num, der + 15);
			ran += size == 5;
		});
		assert_int_equal(ran, 4);

		VISIT_X509_SIG_ALG(doc, oid, size, params, {
			assert_true(ASN1_OID_IS(oid, size, OID_ED25519));
			assert_true(ASN1_DONE(params));
			ran++;
		});
		VISIT_X509_KEY_ALG(doc, oid, size, params, {
			assert_true(ASN1_OID_IS(oid, size, OID_ED25519));
			assert_true(ASN1_DONE(params));
			ran++;
		});
		VISIT_X509_KEY(doc, key, size, {
			assert_int_equal(size, 32);
			assert_memory_equal(key, "\xf9\xa1\xca\x04", 4);
			/* and it is the end of the SubjectPublicKeyInfo */
			VISIT_X509_SPKI(doc, spki, spki_len, {
				assert_int_equal(spki_len, 44);
				assert_int_equal(spki[0], ASN1_SEQUENCE);
				assert_ptr_equal(spki + spki_len, key + size);
				ran++;
			});
		});
		VISIT_X509_SIG(doc, sig, size, {
			assert_int_equal(size, 64);
			assert_ptr_equal(sig + size, guard);
			ran++;
		});
		VISIT_X509_TBS(doc, tbs, size, {
			assert_ptr_equal(tbs, der + 4);
			/* what follows is the algorithm, 7 bytes, and the
			 * header and the count of the signature, 3 */
			assert_ptr_equal(tbs + size, guard - 64 - 3 - 7);
			ran++;
		});
		assert_int_equal(ran, 9);

		r = VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, {
			assert_int_equal(ca, 0);
			assert_int_equal(pathlen, -1);
		});
		assert_int_equal(r, 1);
		r = VISIT_X509_KEY_USAGE(doc, usage, {
			assert_int_equal(usage, X509_KU_DIGITAL_SIGNATURE |
			                        X509_KU_KEY_AGREEMENT |
			                        X509_KU_DECIPHER_ONLY);
		});
		assert_int_equal(r, 1);
		r = VISIT_X509_EXT_KEY_USAGE_OPTIONAL(doc, oid, size, {
			seen |= ASN1_OID_IS(oid, size,
			                    X509_OID_SERVER_AUTH) << n;
			seen |= ASN1_OID_IS(oid, size,
			                    X509_OID_CLIENT_AUTH) << (n + 4);
			n++;
		});
		assert_int_equal(r, 1);
		assert_int_equal(n, 2);
		assert_int_equal(seen, 0x21);

		r = VISIT_X509_SUBJECT_KEY_ID_OPTIONAL(doc, id, size, {
			assert_text(id, size,
			            "\x23\x82\xe1\xed\x2e\x3f\xb5\xa9\xc0\xac"
			            "\x90\x90\x11\x5d\x1a\x1e\x4a\xb5\xcc\x0e");
		});
		assert_int_equal(r, 1);
		r = VISIT_X509_AUTHORITY_KEY_ID_OPTIONAL(doc, id, size, {
			assert_text(id, size,
			            "\x66\x68\x49\x6e\x71\x44\x19\x23\x9f\xb2"
			            "\x7f\x86\x23\x2a\x21\xfc\x64\x59\xa5\xd5");
		});
		assert_int_equal(r, 1);

		seen = 0;
		r = VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, {
			seen |= 1u << type;
			switch (type) {
			case X509_GN_DNS:
				assert_int_equal(size, strlen(dns[ndns]));
				assert_memory_equal(val, dns[ndns], size);
				ndns++;
				break;
			case X509_GN_EMAIL:
				assert_text(val, size, "admin@example.org");
				break;
			case X509_GN_URI:
				assert_text(val, size, "https://example.org/");
				break;
			case X509_GN_IP:
				assert_true(size == 4 || size == 16);
				assert_memory_equal(val, size == 4 ?
				                    "\xc0\x00\x02\x01" :
				                    "\x20\x01\x0d\xb8", 4);
				break;
			case X509_GN_RID:
				assert_true(ASN1_OID_IS(val, size,
				                        OID_NOBODYS));
				break;
			case X509_GN_DIRECTORY:
				/* DER again, and the visitors go on in it */
				VISIT_ASN1_DER(doc.der, run, val, size, {
				VISIT_ASN1_SEQ(run, name, {
					r = VISIT_X509_ATTR_OPTIONAL(name,
					      X509_OID_COMMON_NAME, tag, str,
					      len, {
						assert_text(str, len, "dir");
					});
					assert_int_equal(r, 1);
					ASN1_SKIP_REST(name);
				});
				});
				break;
			}
		});
		assert_int_equal(r, 1);
		assert_int_equal(ndns, 2);
		assert_int_equal(seen, 0x1d7);

		/* the critical one that is nobody's has to be asked for */
		r = VISIT_X509_EXT(doc, OID_NOBODYS, val, {
			VISIT_ASN1_STR(val, str, size, {
				assert_text(str, size, "known to nobody");
			});
		});
		assert_int_equal(r, 1);
		ran++;
	});
	assert_fine(doc);
	assert_int_equal(ran, 10);
}

static void
test_names(void **state)
{
	static const char *const in_order[] = {
		"org", "example", "one", "two", "first", "second",
		"admin@example.org"
	};
	struct x509_doc doc;
	unsigned int n = 0, sets = 0, ran = 0;
	char cns[32] = "";
	int r;

	(void)state;
	VISIT_CERT(doc, x509_leaf, {
		VISIT_X509_ISSUER(doc, name, {
			r = VISIT_X509_ATTR(name, X509_OID_COMMON_NAME, tag,
			                    str, size, {
				assert_int_equal(tag, ASN1_UTF8_STRING);
				assert_text(str, size, "Example CA");
			});
			assert_int_equal(r, 1);
			r = VISIT_X509_ATTR(name, X509_OID_COUNTRY, tag, str,
			                    size, {
				assert_int_equal(tag, ASN1_PRINTABLE_STRING);
				assert_text(str, size, "CZ");
			});
			assert_int_equal(r, 1);
			r = VISIT_X509_ATTR_OPTIONAL(name, X509_OID_LOCALITY,
			                             tag, str, size,
			                             { ran++; });
			assert_int_equal(r, 0);
			assert_int_equal(ran, 0);
		});
		VISIT_X509_SUBJECT(doc, name, {
			/* every one of a type, in the order written */
			r = VISIT_X509_ATTR(name, X509_OID_COMMON_NAME, tag,
			                    str, size, {
				strncat(cns, (const char *)str, size);
				strcat(cns, ";");
			});
			assert_int_equal(r, 1);
			assert_string_equal(cns, "first;second;");
			/* break and continue are the walk's */
			VISIT_X509_ATTR(name, X509_OID_COMMON_NAME, tag, str,
			                size, {
				ran++;
				break;
			});
			assert_int_equal(ran, 1);

			VISIT_X509_ATTRS(name, attr, {
				assert_int_equal(attr.val_len,
				                 strlen(in_order[n]));
				assert_memory_equal(attr.val, in_order[n],
				                    attr.val_len);
				n++;
				if (!X509_ATTR_IS(attr, X509_OID_EMAIL))
					continue;
				assert_int_equal(attr.tag, ASN1_IA5_STRING);
				ran++;
			});
			assert_int_equal(n, 7);
			assert_int_equal(ran, 2);

			/* and as the run it is, which was not consumed */
			VISIT_ASN1_ARRAY(name, ASN1_SET, rdn, {
				sets++;
				ASN1_SKIP_REST(rdn);
			});
			assert_int_equal(sets, 6);
		});
		X509_SKIP_CRITICAL(doc);
	});
	assert_fine(doc);

	/* one that has to be there, and is not */
	VISIT_CERT(doc, x509_ca, {
		VISIT_X509_SUBJECT(doc, name, {
			r = VISIT_X509_ATTR(name, X509_OID_LOCALITY, tag,
			                    str, size, { ran = 99; });
			assert_int_equal(r, 0);
		});
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_int_equal(ran, 2);
}

/* issued by: the names are the same bytes and so are the key identifiers */
static void
test_issuer(void **state)
{
	static u8 copy[sizeof(x509_ca)];
	struct x509_doc ca, leaf;
	unsigned int same = 0;

	(void)state;
	memcpy(copy, x509_ca, sizeof(copy));
	VISIT_X509_DOC(ca, copy, sizeof(copy), {
	VISIT_CERT(leaf, x509_leaf, {
		VISIT_X509_SUBJECT(ca, name, {
		VISIT_X509_ISSUER(leaf, issuer, {
			assert_int_equal(ASN1_LEFT(name), ASN1_LEFT(issuer));
			assert_memory_equal(ASN1_PTR(name), ASN1_PTR(issuer),
			                    ASN1_LEFT(name));
			same++;
		});
		});
		VISIT_X509_SUBJECT_KEY_ID_OPTIONAL(ca, id, size, {
		VISIT_X509_AUTHORITY_KEY_ID_OPTIONAL(leaf, aki, aki_len, {
			assert_int_equal(size, aki_len);
			assert_memory_equal(id, aki, size);
			same++;
		});
		});
		VISIT_X509_BASIC_CONSTRAINTS(ca, is_ca, pathlen, {
			assert_int_equal(is_ca, 1);
			assert_int_equal(pathlen, 0);
			same++;
		});
		VISIT_X509_KEY_USAGE(ca, usage, {
			assert_int_equal(usage, X509_KU_KEY_CERT_SIGN |
			                        X509_KU_CRL_SIGN);
			same++;
		});
		X509_SKIP_CRITICAL(leaf);
	});
	});
	assert_fine(ca);
	assert_fine(leaf);
	assert_int_equal(same, 4);
}

static void
test_v1(void **state)
{
	struct x509_doc doc;
	unsigned int ran = 0;
	int r;

	(void)state;
	VISIT_CERT(doc, x509_v1, {
		VISIT_X509_VERSION(doc, version, {
			assert_int_equal(version, 1);
			ran++;
		});
		VISIT_X509_VALIDITY(doc, from, until, {
			assert_int_equal(from, 0);
			assert_int_equal(until, 2556143999ll);
			ran++;
		});
		r = VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, {
			ran = 99;
		});
		assert_int_equal(r, 0);
		r = VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, {
			ran = 99;
		});
		assert_int_equal(r, 0);
		VISIT_X509_EXTS(doc, ext, { ran = 99; });
		assert_int_equal(doc.err, 0);

		/* without it the document has failed, and has nothing else */
		r = VISIT_X509_ALT_NAME(doc, type, val, size, { ran = 99; });
		assert_int_equal(r, 0);
		assert_int_equal(doc.err, ASN1_E_MISSING);
		r = VISIT_X509_VERSION(doc, version, { ran = 99; });
		assert_int_equal(r, 0);
		r = VISIT_X509_KEY(doc, key, size, { ran = 99; });
		assert_int_equal(r, 0);
		r = VISIT_X509_KEY_ALG(doc, oid, size, params, { ran = 99; });
		assert_int_equal(r, 0);
	});
	assert_int_equal(ran, 2);
	assert_int_equal(doc.err, ASN1_E_MISSING);
	/* where the extensions would have been: the end of the TBS */
	assert_ptr_equal(doc.at, doc.tbs.e);
}

/* each of the extensions, on a certificate that has none: by its plain name it
 * fails the document, and by the other nothing has happened */
static void
test_absent(void **state)
{
	struct x509_doc doc;
	unsigned int ran = 0;
	int r;

	(void)state;
#define ABSENT(visitor, ...) do { \
	VISIT_CERT(doc, x509_v1, { \
		r = visitor##_OPTIONAL(doc, __VA_ARGS__, { ran++; }); \
		assert_int_equal(r, 0); \
		assert_int_equal(doc.err, 0); \
	}); \
	assert_fine(doc); \
	VISIT_CERT(doc, x509_v1, { \
		r = visitor(doc, __VA_ARGS__, { ran++; }); \
		assert_int_equal(r, 0); \
	}); \
	assert_int_equal(doc.err, ASN1_E_MISSING); \
	assert_ptr_equal(doc.at, doc.tbs.e); \
} while (0)
	ABSENT(VISIT_X509_EXT, OID_NOBODYS, val);
	ABSENT(VISIT_X509_BASIC_CONSTRAINTS, ca, pathlen);
	ABSENT(VISIT_X509_KEY_USAGE, usage);
	ABSENT(VISIT_X509_EXT_KEY_USAGE, oid, size);
	ABSENT(VISIT_X509_ALT_NAME, type, val, size);
	ABSENT(VISIT_X509_SUBJECT_KEY_ID, id, size);
	ABSENT(VISIT_X509_AUTHORITY_KEY_ID, id, size);
#undef ABSENT
	assert_int_equal(ran, 0);
}

/* what the visitors hand out, assigned */
static void
test_assign(void **state)
{
	struct x509_doc doc;
	struct {
		u8 version;
		s64 from, until;
		const u8 *serial, *key, *spki, *sig, *tbs, *ski, *aki;
		size_t serial_len, spki_len, sig_len, tbs_len, aki_len;
		u8 key_len, ski_len;
		unsigned int ca : 1;
		s8 pathlen;
		u16 usage;
	} v = { .usage = 0xffff, .pathlen = 99 };
	unsigned int narrow = 0;
	u64 wide = 0;
	s64 when = 0;
	u8 byte = 0;
	int ids[2] = { 0, 0 }, n = 0;

	(void)state;
	VISIT_CERT(doc, x509_ca, {
		assert_int_equal(X509_VERSION(doc, v.version), 1);
		assert_int_equal(X509_VALIDITY(doc, v.from, v.until), 1);
		assert_int_equal(X509_SERIAL(doc, v.serial, v.serial_len), 1);
		assert_int_equal(X509_KEY(doc, v.key, v.key_len), 1);
		assert_int_equal(X509_SPKI(doc, v.spki, v.spki_len), 1);
		assert_int_equal(X509_SIG(doc, v.sig, v.sig_len), 1);
		assert_int_equal(X509_TBS(doc, v.tbs, v.tbs_len), 1);
		assert_int_equal(X509_BASIC_CONSTRAINTS(doc, v.ca, v.pathlen),
		                 1);
		assert_int_equal(X509_KEY_USAGE(doc, v.usage), 1);
		assert_int_equal(X509_SUBJECT_KEY_ID(doc, v.ski, v.ski_len),
		                 1);
		/* not there, and what was there before still is */
		v.aki_len = 77;
		assert_int_equal(X509_AUTHORITY_KEY_ID_OPTIONAL(doc, v.aki,
		                                                v.aki_len), 0);
		/* once for one */
		X509_VERSION(doc, ids[n++]);
	});
	/* and asked for, the critical ones, which are all it has */
	assert_fine(doc);
	assert_int_equal(v.version, 3);
	assert_int_equal(v.from, 1767225600);
	assert_int_equal(v.until, 2871763199);
	assert_text(v.serial, v.serial_len, "\x7f");
	assert_int_equal(v.key_len, 32);
	assert_ptr_equal(v.spki + v.spki_len, v.key + v.key_len);
	assert_int_equal(v.sig_len, 64);
	assert_ptr_equal(v.sig + v.sig_len, guard);
	assert_ptr_equal(v.tbs, base + 4);
	assert_int_equal(v.ca, 1);
	assert_int_equal(v.pathlen, 0);
	assert_int_equal(v.usage, X509_KU_KEY_CERT_SIGN | X509_KU_CRL_SIGN);
	assert_int_equal(v.ski_len, 20);
	assert_null(v.aki);
	assert_int_equal(v.aki_len, 77);
	assert_int_equal(n, 1);
	assert_int_equal(ids[0], 3);

#define RANGE(cert, get) do { \
	VISIT_CERT(doc, cert, { \
		X509_SKIP_CRITICAL(doc); \
		assert_int_equal(get, 0); \
	}); \
	assert_int_equal(doc.err, ASN1_E_RANGE); \
	assert_ptr_equal(doc.at, base); \
} while (0)
	/* 2060 is past the end of an int, no limit is -1 and decipherOnly is
	 * the ninth bit */
	RANGE(x509_ca, X509_VALIDITY(doc, when, ids[1]));
	RANGE(x509_leaf, X509_BASIC_CONSTRAINTS(doc, n, narrow));
	RANGE(x509_leaf, X509_BASIC_CONSTRAINTS(doc, n, wide));
	RANGE(x509_leaf, X509_KEY_USAGE(doc, byte));
#undef RANGE

#define ABSENT(macro, ...) do { \
	VISIT_CERT(doc, x509_v1, { \
		assert_int_equal(macro##_OPTIONAL(doc, __VA_ARGS__), 0); \
		assert_int_equal(doc.err, 0); \
		assert_int_equal(macro(doc, __VA_ARGS__), 0); \
		/* nothing more of a document that has failed */ \
		assert_int_equal(X509_VERSION(doc, byte), 0); \
	}); \
	assert_int_equal(doc.err, ASN1_E_MISSING); \
} while (0)
	byte = 42;
	ABSENT(X509_BASIC_CONSTRAINTS, v.ca, v.pathlen);
	ABSENT(X509_KEY_USAGE, v.usage);
	ABSENT(X509_SUBJECT_KEY_ID, v.ski, v.ski_len);
	ABSENT(X509_AUTHORITY_KEY_ID, v.aki, v.aki_len);
#undef ABSENT
	assert_int_equal(byte, 42);
	assert_int_equal(v.ca, 1);
	assert_int_equal(v.ski_len, 20);
}

/* a server's policy, and its reasons */
enum {
	E_EXPIRED = ASN1_E_CALLER,
	E_LIFETIME,
	E_KEY,
	E_USAGE,
	E_PURPOSE,
	E_NO_NAME,
};

#define DAY 86400

static unsigned int
policy(const u8 *der, size_t len, s64 now, s64 days, const u8 **at)
{
	struct x509_doc doc;
	s64 from, until;
	unsigned int usage, names = 0, server = 0;

	VISIT_X509_DOC(doc, der, len, {
		X509_VALIDITY(doc, from, until);
		X509_ENSURE(doc, now >= from && now <= until, E_EXPIRED);
		X509_ENSURE(doc, until - from <= days * DAY, E_LIFETIME);
		VISIT_X509_KEY_ALG(doc, oid, size, params, {
			X509_ENSURE(doc, ASN1_OID_IS(oid, size, OID_ED25519),
			            E_KEY);
			ASN1_SKIP_REST(params);
		});
		X509_KEY_USAGE(doc, usage);
		X509_ENSURE(doc, usage & X509_KU_DIGITAL_SIGNATURE, E_USAGE);
		VISIT_X509_EXT_KEY_USAGE_OPTIONAL(doc, oid, size, {
			server |= ASN1_OID_IS(oid, size, X509_OID_SERVER_AUTH);
		});
		X509_ENSURE(doc, server, E_PURPOSE);
		VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, {
			names += type == X509_GN_DNS;
		});
		X509_ENSURE(doc, names > 0, E_NO_NAME);
		VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, { });
		VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS, val, {
			ASN1_SKIP_REST(val);
		});
	});
	*at = doc.at;
	return doc.err;
}

static void
test_ensure(void **state)
{
	const s64 from = 1767225600, until = 1798761599;
	struct x509_doc doc;
	struct buf exts = { .n = 0 };
	struct parts part = good;
	unsigned int calls = 0;
	const u8 *der, *at;
	size_t len;

	(void)state;
	/* both ends of the year it is good for, and a second past them */
	der = at_end(x509_leaf, sizeof(x509_leaf));
	len = sizeof(x509_leaf);
	assert_int_equal(policy(der, len, from, 365, &at), 0);
	assert_null(at);
	assert_int_equal(policy(der, len, until, 365, &at), 0);
	assert_int_equal(policy(der, len, from - 1, 365, &at), E_EXPIRED);
	assert_ptr_equal(at, der);
	assert_int_equal(policy(der, len, until + 1, 365, &at), E_EXPIRED);
	assert_int_equal(policy(der, len, until, 364, &at), E_LIFETIME);
	/* of two that do not hold, the one that is written first */
	assert_int_equal(policy(der, len, until + 1, 364, &at), E_EXPIRED);

	/* an issuer is no server, whose reason is not the critical extension
	 * that was not reached */
	assert_int_equal(policy(CERT(x509_ca), from, 36500, &at), E_USAGE);
	/* an EC key, and a certificate with no extensions at all */
	assert_int_equal(policy(CERT(asn1_cert), from, 36500, &at), E_KEY);
	assert_int_equal(policy(CERT(x509_v1), from, 36500, &at),
	                 ASN1_E_MISSING);

	/* a walk over what is not there makes no check, and the one after it
	 * does: without a purpose, and with one and no name */
	for (int purpose = 0; purpose < 2; purpose++) {
		exts.n = 0;
		add_ext(&exts, PIECE(X509_OID_KEY_USAGE), 1,
		        PIECE("\x03\x02\x07\x80"));
		if (purpose)
			add_ext(&exts, PIECE(X509_OID_EXT_KEY_USAGE), 0,
			        PIECE("\x30\x0a\x06\x08"
			              X509_OID_SERVER_AUTH));
		part.exts = (struct piece){ exts.b, exts.n };
		der = build(&part, &len);
		assert_int_equal(policy(der, len, from, 365, &at),
		                 purpose ? E_NO_NAME : E_PURPOSE);
	}

	/* what is no certificate is that, whatever the policy */
	for (size_t n = 1; n < sizeof(x509_leaf); n += 13)
		assert_int_equal(policy(at_end(x509_leaf, n), n, 0, 0, &at),
		                 ASN1_E_TRUNCATED);

	/* its worth, and that nothing is evaluated after a failure */
	calls = 0;
	VISIT_CERT(doc, x509_ca, {
		assert_int_equal(X509_ENSURE(doc, ++calls, E_KEY), 1);
		assert_int_equal(X509_ENSURE(doc, !++calls, E_KEY), 0);
		assert_int_equal(X509_ENSURE(doc, ++calls, E_USAGE), 0);
		assert_int_equal(X509_VERSION(doc, calls), 0);
	});
	assert_int_equal(calls, 2);
	assert_int_equal(doc.err, E_KEY);
	assert_ptr_equal(doc.at, base);
	VISIT_CERT(doc, x509_ca, { X509_ENSURE(doc, 0, 0); });
	assert_int_equal(doc.err, ASN1_E_REFUSED);

	/* one that holds is not to know a critical extension */
	VISIT_CERT(doc, x509_ca, { X509_ENSURE(doc, 1, E_KEY); });
	assert_int_equal(doc.err, X509_E_CRITICAL);
}

/* the condition that goes last, in each of the macros and in both forms */
static void
test_condition(void **state)
{
	struct x509_doc doc;
	const u8 *ptr;
	size_t len;
	s64 from, until;
	unsigned int num = 0, calls = 0;
	int ca, pathlen;

	(void)state;
#define READ(why, get) do { \
	VISIT_CERT(doc, x509_leaf, { \
		X509_SKIP_CRITICAL(doc); \
		assert_int_equal(get, (why) == 0); \
	}); \
	assert_int_equal(doc.err, why); \
	if (why) \
		assert_ptr_equal(doc.at, base); \
	else \
		assert_null(doc.at); \
} while (0)
/* @ok holds of what @macro reads of the leaf, and its contrary does not */
#define ARGS(...) __VA_ARGS__
#define CALL(macro, ...) macro(doc, __VA_ARGS__)
#define EACH(macro, ok, args) do { \
	READ(0, CALL(macro, ARGS args, ok)); \
	READ(0, CALL(macro, ARGS args, ok, E_KEY)); \
	READ(ASN1_E_REFUSED, CALL(macro, ARGS args, !(ok))); \
	READ(E_KEY, CALL(macro, ARGS args, !(ok), E_KEY)); \
} while (0)
#define BOTH(macro, ok, args) do { \
	EACH(macro, ok, args); \
	EACH(macro##_OPTIONAL, ok, args); \
} while (0)
	EACH(X509_VERSION, num == 3, (num));
	EACH(X509_VALIDITY, until - from == 365 * DAY - 1, (from, until));
	EACH(X509_SERIAL, len == 5 && ptr[0] == 1, (ptr, len));
	EACH(X509_KEY, len == 32, (ptr, len));
	EACH(X509_SPKI, len == 44, (ptr, len));
	EACH(X509_SIG, len == 64, (ptr, len));
	EACH(X509_TBS, ptr == base + 4, (ptr, len));
	BOTH(X509_BASIC_CONSTRAINTS, !ca && pathlen == -1, (ca, pathlen));
	BOTH(X509_KEY_USAGE, num & X509_KU_KEY_AGREEMENT, (num));
	BOTH(X509_SUBJECT_KEY_ID, len == 20 && ptr[0] == 0x23, (ptr, len));
	BOTH(X509_AUTHORITY_KEY_ID, len == 20 && ptr[0] == 0x66, (ptr, len));
#undef BOTH
#undef EACH
#undef CALL
#undef ARGS
#undef READ

	/* what is not there is not held to it, and what does not fit is that */
	VISIT_CERT(doc, x509_v1, {
		X509_KEY_USAGE_OPTIONAL(doc, num, !++calls, E_USAGE);
		assert_int_equal(doc.err, 0);
		X509_KEY_USAGE(doc, num, !++calls, E_USAGE);
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	VISIT_CERT(doc, x509_ca, {
		X509_VALIDITY(doc, from, pathlen, !++calls, E_EXPIRED);
	});
	assert_int_equal(doc.err, ASN1_E_RANGE);
	assert_int_equal(calls, 0);
}

/* the certificate of the ASN.1 tests, an EC key with a curve to read */
static void
test_params(void **state)
{
	struct x509_doc doc;
	unsigned int curve = 0;

	(void)state;
	VISIT_CERT(doc, asn1_cert, {
		VISIT_X509_KEY_ALG(doc, oid, size, params, {
			assert_true(ASN1_OID_IS(oid, size, OID_EC_KEY));
			VISIT_ASN1_OID(params, id, len, {
				curve += ASN1_OID_IS(id, len, OID_PRIME256V1);
			});
		});
		VISIT_X509_KEY_ALG(doc, oid, size, params, {
			ASN1_SKIP_REST(params);
		});
		X509_SKIP_CRITICAL(doc);
	});
	assert_fine(doc);
	assert_int_equal(curve, 1);

	/* a curve that was not looked at is not an EC key read */
	VISIT_CERT(doc, asn1_cert, {
		VISIT_X509_KEY_ALG(doc, oid, size, params, { });
		X509_SKIP_CRITICAL(doc);
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_int_equal(doc.at[0], ASN1_OBJECT_IDENTIFIER);
}

/* what is critical and was not asked for */
static void
test_critical(void **state)
{
	struct x509_doc doc;
	struct buf exts;
	struct parts part = good;
	size_t len;
	const u8 *der;

	(void)state;

	/* nobody asked for anything: the first of them is the one named */
	VISIT_CERT(doc, x509_leaf, { });
	assert_int_equal(doc.err, X509_E_CRITICAL);
	VISIT_ASN1_DER(doc.der, run, doc.at, 2 + doc.at[1], {
		assert_int_equal(ASN1_TAG(run), ASN1_SEQUENCE);
		ASN1_SKIP_REST(run);
	});
	assert_memory_equal(doc.at + 2, "\x06\x03" X509_OID_BASIC_CONSTRAINTS,
	                    5);

	/* two of three */
	VISIT_CERT(doc, x509_leaf, {
		VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, { });
		VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, { });
	});
	assert_int_equal(doc.err, X509_E_CRITICAL);
	assert_memory_equal(doc.at + 2, "\x06\x03" OID_NOBODYS, 5);

	/* to be shown them is not to know them, and to say so is */
	VISIT_CERT(doc, x509_leaf, {
		VISIT_X509_EXTS(doc, ext, { });
	});
	assert_int_equal(doc.err, X509_E_CRITICAL);
	VISIT_CERT(doc, x509_leaf, {
		unsigned int n = 0, crit = 0;

		VISIT_X509_EXTS(doc, ext, {
			n++;
			crit += (unsigned int)ext.critical;
			if (!X509_EXT_IS(ext, OID_NOBODYS))
				X509_ACCEPT(doc, ext);
		});
		assert_int_equal(n, 8);
		assert_int_equal(crit, 3);
	});
	assert_int_equal(doc.err, X509_E_CRITICAL);
	assert_memory_equal(doc.at + 2, "\x06\x03" OID_NOBODYS, 5);
	VISIT_CERT(doc, x509_leaf, {
		VISIT_X509_EXTS(doc, ext, { X509_ACCEPT(doc, ext); });
	});
	assert_fine(doc);

	/* a failure that came before is the one that is kept */
	VISIT_CERT(doc, x509_leaf, { X509_FAIL(doc); });
	assert_int_equal(doc.err, ASN1_E_REFUSED);
	assert_ptr_equal(doc.at, base);

	/* the two halves, for a certificate that is not read in a block */
	assert_int_equal(x509_open(&doc, CERT(x509_ca)), 1);
	VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, { });
	assert_fine(doc);
	assert_int_equal(x509_close(&doc), 0);
	assert_int_equal(doc.err, X509_E_CRITICAL);
	assert_int_equal(x509_open(&doc, CERT(x509_ca)), 1);
	VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, { });
	VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, { });
	assert_int_equal(x509_close(&doc), 1);
	assert_fine(doc);

	/* as many as can be told apart, each asked for, and one more */
	for (unsigned int n = 64; n <= 65; n++) {
		exts.n = 0;
		for (unsigned int i = 0; i < n; i++) {
			u8 oid[2] = { 0x2a, (u8)i };

			add_ext(&exts, (struct piece){ oid, 2 }, 1,
			        PIECE("\x05\x00"));
		}
		part.exts = (struct piece){ exts.b, exts.n };
		der = build(&part, &len);
		VISIT_X509_DOC(doc, der, len, {
			unsigned int i = 0;

			VISIT_X509_EXTS(doc, ext, {
				/* all but the last */
				if (++i < 64)
					X509_ACCEPT(doc, ext);
			});
			assert_int_equal(i, 64);
			VISIT_X509_EXT(doc, "\x2a\x3f", val, {
				VISIT_ASN1_NULL(val, { });
			});
		});
		if (n == 64)
			assert_fine(doc);
		else
			assert_int_equal(doc.err, X509_E_CRITICAL);
	}
}

/* each like the good one but for one thing */
static void
test_refused(void **state)
{
	struct parts part;

	(void)state;
#define WITH(why, member, lit) do { \
	part = good; \
	part.member = PIECE(lit); \
	assert_int_equal(opened(&part), why); \
} while (0)

	assert_int_equal(opened(&good), 0);

	/* v1 is the default, which DER does not write, and there is no v4 */
	WITH(0, version, "");
	WITH(0, version, "\xa0\x03\x02\x01\x01");
	WITH(X509_E_VERSION, version, "\xa0\x03\x02\x01\x00");
	WITH(X509_E_VERSION, version, "\xa0\x03\x02\x01\x03");
	WITH(X509_E_VERSION, version, "\xa0\x03\x02\x01\xff");
	WITH(ASN1_E_MISSING, version, "\xa0\x00");
	WITH(ASN1_E_TRAILING, version, "\xa0\x05\x02\x01\x02\x05\x00");

	/* a serial number is an INTEGER, and that is all that is asked */
	WITH(0, serial, "\x02\x01\xff");
	WITH(0, serial, "\x02\x18" "aaaaaaaabbbbbbbbcccccccc");
	WITH(ASN1_E_VALUE, serial, "\x02\x00");
	WITH(ASN1_E_VALUE, serial, "\x02\x02\x00\x01");
	WITH(ASN1_E_MISSING, serial, "");

	/* signed with one algorithm, or one set of parameters, and not two */
	WITH(X509_E_ALGORITHM, outer, "\x30\x05\x06\x03\x2b\x65\x71");
	WITH(X509_E_ALGORITHM, outer, "\x30\x07\x06\x03\x2b\x65\x70\x05\x00");
	WITH(X509_E_ALGORITHM, outer, "\x30\x00");
	WITH(ASN1_E_MISSING, outer, "");
	WITH(ASN1_E_MISSING, alg, "\x30\x00");
	WITH(ASN1_E_TRAILING, alg,
	     "\x30\x09\x06\x03\x2b\x65\x70\x05\x00\x05\x00");

	/* a name may be empty, an RDN in it may not, and a pair is a pair */
	WITH(0, subject, "\x30\x00");
	WITH(0, issuer, "\x30\x00");
	WITH(ASN1_E_MISSING, subject, "\x30\x02\x31\x00");
	WITH(ASN1_E_MISSING, issuer, "\x30\x02\x30\x00");
	WITH(ASN1_E_MISSING, subject, "\x30\x04\x31\x02\x30\x00");
	WITH(ASN1_E_MISSING, subject,
	     "\x30\x09\x31\x07\x30\x05\x06\x03\x55\x04\x03");
	WITH(ASN1_E_TRAILING, subject, "\x30\x0d\x31\x0b\x30\x09\x06\x03"
	     "\x55\x04\x03\x05\x00\x05\x00");
	WITH(ASN1_E_MISSING, subject, "\x30\x0d\x31\x0b\x30\x07\x06\x03"
	     "\x55\x04\x03\x05\x00\x05\x00");
	WITH(ASN1_E_MISSING, subject, "\x30\x0d\x31\x09\x30\x07\x06\x03"
	     "\x55\x04\x03\x05\x00\x05\x00");

	WITH(ASN1_E_MISSING, validity, "\x30\x0f\x17\x0d" "260101000000Z");
	WITH(ASN1_E_VALUE, validity, "\x30\x1e\x17\x0d" "260101000000Z"
	     "\x17\x0d" "260230000000Z");

	/* keys and signatures are bytes */
	WITH(ASN1_E_VALUE, spki, "\x30\x0c" ALG "\x03\x03\x01" "kx");
	WITH(ASN1_E_VALUE, sig, "\x03\x03\x01" "sx");
	WITH(ASN1_E_MISSING, sig, "");
	WITH(ASN1_E_TRAILING, sig, "\x03\x03\x00" "sg\x05\x00");
	WITH(ASN1_E_TRAILING, tail, "\x00");
	WITH(ASN1_E_TRAILING, tbs_tail, "\x05\x00");

	/* what came with a version is not in the ones before it */
	WITH(0, ids, "\x81\x02\x00" "i");
	WITH(0, ids, "\x81\x02\x00" "i\x82\x02\x00" "s");
	WITH(ASN1_E_TRAILING, ids, "\x82\x02\x00" "s\x81\x02\x00" "i");
	part.ids = PIECE("\x81\x02\x00" "i");
	part.version = PIECE("\xa0\x03\x02\x01\x01");
	assert_int_equal(opened(&part), 0);
	part.version = PIECE("");
	assert_int_equal(opened(&part), X509_E_VERSION);

#define EXT "\x30\x09\x06\x03" OID_NOBODYS "\x04\x02\x05\x00"
	WITH(0, exts, EXT);
	part.version = PIECE("\xa0\x03\x02\x01\x01");
	assert_int_equal(opened(&part), X509_E_VERSION);
	part.version = PIECE("");
	assert_int_equal(opened(&part), X509_E_VERSION);

	/* a list of extensions has one, and each is a type and a value */
	WITH(ASN1_E_MISSING, exts, "");
	WITH(ASN1_E_MISSING, exts, "\x05\x00");
	WITH(ASN1_E_MISSING, exts, "\x30\x05\x06\x03" OID_NOBODYS);
	WITH(ASN1_E_TRAILING, exts, "\x30\x0b\x06\x03" OID_NOBODYS
	     "\x04\x02\x05\x00\x05\x00");
	WITH(ASN1_E_VALUE, exts, "\x30\x0c\x06\x03" OID_NOBODYS
	     "\x01\x01\x00\x04\x02\x05\x00");
	WITH(X509_E_CRITICAL, exts, "\x30\x0c\x06\x03" OID_NOBODYS
	     "\x01\x01\xff\x04\x02\x05\x00");
	/* twice is found by who asks for it, and by nobody else */
	WITH(0, exts, EXT EXT);
#undef WITH
}

/* asking for an extension that is there and is not what it should be */
static void
test_ext_refused(void **state)
{
	struct x509_doc doc;
	size_t len;
	const u8 *der;
	unsigned int ran, got;
	struct parts part = good;

	(void)state;
	part.exts = PIECE(EXT EXT);
	der = build(&part, &len);
	VISIT_X509_DOC(doc, der, len, {
		ran = VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS, val, {
			ASN1_SKIP_REST(val);
		});
		assert_int_equal(ran, 0);
	});
	assert_int_equal(doc.err, X509_E_DUPLICATE);
	assert_ptr_equal(doc.at, doc.exts.p + sizeof(EXT) - 1);

	/* a value is read to its end, and left where the block says so */
	part.exts = PIECE(EXT);
	der = build(&part, &len);
	VISIT_X509_DOC(doc, der, len, {
		VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS, val, { });
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	VISIT_X509_DOC(doc, der, len, {
		VISIT_X509_EXT(doc, OID_NOBODYS, val, { ASN1_SKIP_REST(val); });
		/* one that is longer, or shorter, is another */
		VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS "\x01", val, {
			X509_FAIL(doc);
		});
		VISIT_X509_EXT_OPTIONAL(doc, "\x2a\x03", val, {
			X509_FAIL(doc);
		});
	});
	assert_fine(doc);

/* the visitor of the extension @oid, when its value is @lit: how it ends, and
 * how often its block ran */
#define EXT_IS(why, runs, oid, lit, visitor, ...) do { \
	ran = 0; \
	der = with_ext(PIECE(oid), 1, PIECE(lit), &len); \
	VISIT_X509_DOC(doc, der, len, { \
		got = visitor(doc, __VA_ARGS__, { ran++; }); \
		/* the lists are there before they are known to be good */ \
		if (!doc.err) \
			assert_int_equal(got, (runs) > 0); \
	}); \
	assert_int_equal(doc.err, why); \
	assert_int_equal(ran, runs); \
} while (0)
#define BASIC(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_BASIC_CONSTRAINTS, lit, \
	       VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL, ca, pathlen)
#define USAGE(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_KEY_USAGE, lit, \
	       VISIT_X509_KEY_USAGE_OPTIONAL, usage)
#define ALT(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_SUBJECT_ALT_NAME, lit, \
	       VISIT_X509_ALT_NAME_OPTIONAL, type, val, size)
#define PURPOSE(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_EXT_KEY_USAGE, lit, \
	       VISIT_X509_EXT_KEY_USAGE_OPTIONAL, oid, size)
#define SKI(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_SUBJECT_KEY_ID, lit, \
	       VISIT_X509_SUBJECT_KEY_ID_OPTIONAL, id, size)
#define AKI(why, runs, lit) \
	EXT_IS(why, runs, X509_OID_AUTHORITY_KEY_ID, lit, \
	       VISIT_X509_AUTHORITY_KEY_ID_OPTIONAL, id, size)

	BASIC(0, 1, "\x30\x00");
	BASIC(0, 1, "\x30\x03\x01\x01\x00");
	BASIC(0, 1, "\x30\x06\x01\x01\xff\x02\x01\x00");
	BASIC(ASN1_E_REFUSED, 0, "\x30\x06\x01\x01\xff\x02\x01\xff");
	BASIC(ASN1_E_VALUE, 0, "\x30\x03\x01\x01\x01");
	BASIC(ASN1_E_TRAILING, 0, "\x30\x06\x02\x01\x00\x01\x01\xff");
	BASIC(ASN1_E_TRAILING, 0, "\x30\x00\x05\x00");
	BASIC(ASN1_E_MISSING, 0, "");

	USAGE(0, 1, "\x03\x02\x07\x80");
	USAGE(0, 1, "\x03\x05\x00\xff\xff\xff\xff");
	USAGE(0, 1, "\x03\x01\x00");
	USAGE(ASN1_E_RANGE, 0, "\x03\x06\x00\x01\x02\x03\x04\x05");
	USAGE(ASN1_E_VALUE, 0, "\x03\x02\x07\x81");
	USAGE(ASN1_E_MISSING, 0, "\x04\x01\x00");
	USAGE(ASN1_E_TRAILING, 0, "\x03\x02\x07\x80\x05\x00");

	ALT(0, 1, "\x30\x03\x82\x01" "a");
	ALT(0, 2, "\x30\x06\x82\x01" "a\x86\x01" "b");
	ALT(ASN1_E_MISSING, 0, "\x30\x00");
	ALT(ASN1_E_TRAILING, 0, "\x30\x03\x82\x01" "a\x05\x00");
	/* [9], one that is primitive and should not be, the reverse, and one
	 * that is not of the class: each after a name that is fine */
	ALT(ASN1_E_VALUE, 1, "\x30\x06\x82\x01" "a\x89\x01" "b");
	ALT(ASN1_E_VALUE, 1, "\x30\x06\x82\x01" "a\x84\x01" "b");
	ALT(ASN1_E_VALUE, 1, "\x30\x05\x82\x01" "a\xa2\x00");
	ALT(ASN1_E_VALUE, 1, "\x30\x06\x82\x01" "a\x02\x01" "b");
	ALT(ASN1_E_TRUNCATED, 1, "\x30\x06\x82\x01" "a\x82\x02" "b");

	PURPOSE(0, 1, "\x30\x0a\x06\x08" X509_OID_SERVER_AUTH);
	PURPOSE(ASN1_E_MISSING, 0, "\x30\x00");
	PURPOSE(ASN1_E_MISSING, 1, "\x30\x07\x06\x03" OID_NOBODYS "\x05\x00");
	PURPOSE(ASN1_E_VALUE, 0, "\x30\x02\x06\x00");

	SKI(0, 1, "\x04\x02" "id");
	SKI(ASN1_E_MISSING, 0, "\x30\x00");
	SKI(ASN1_E_TRAILING, 0, "\x04\x02" "id\x05\x00");

	AKI(0, 1, "\x30\x04\x80\x02" "id");
	/* by issuer and serial number, or by nothing: no identifier */
	AKI(0, 0, "\x30\x05\xa1\x00\x82\x01\x05");
	AKI(0, 0, "\x30\x00");
	AKI(ASN1_E_TRAILING, 0, "\x30\x06\x82\x01\x05\x80\x01" "i");

	/* and what is read of them */
	der = with_ext(PIECE(X509_OID_KEY_USAGE), 1,
	               PIECE("\x03\x05\x00\x80\x80\x00\x01"), &len);
	VISIT_X509_DOC(doc, der, len, {
		VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, {
			assert_int_equal(usage, X509_KU_DIGITAL_SIGNATURE |
			                 X509_KU_DECIPHER_ONLY | 1u << 31);
		});
	});
	assert_fine(doc);
	der = with_ext(PIECE(X509_OID_BASIC_CONSTRAINTS), 1,
	               PIECE("\x30\x07\x01\x01\xff\x02\x02\x01\x00"), &len);
	VISIT_X509_DOC(doc, der, len, {
		VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, {
			assert_int_equal(ca, 1);
			assert_int_equal(pathlen, 256);
		});
	});
	assert_fine(doc);
	/* with nothing to find, the one that is not _OPTIONAL says so */
	der = with_ext(PIECE(X509_OID_AUTHORITY_KEY_ID), 0,
	               PIECE("\x30\x00"), &len);
	VISIT_X509_DOC(doc, der, len, {
		VISIT_X509_AUTHORITY_KEY_ID(doc, id, size, { ran = 99; });
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_int_not_equal(ran, 99);
}

/* a block left by return: nothing to release, and the end not reached */
static int
version_of(struct x509_doc *doc, const u8 *der, size_t len)
{
	VISIT_X509_DOC(*doc, der, len, {
		VISIT_X509_VERSION(*doc, version, {
			return (int)version;
		});
	});
	return -1;
}

static struct x509_doc *
counted(struct x509_doc *doc, unsigned int *calls)
{
	++*calls;
	return doc;
}

/* a visitor captures none of the caller's names, and takes any of them */
static void
test_hygiene(void **state)
{
	int d = 1, c = 2, run = 3, got = 4, attr = 5, ext = 6, oid = 7;
	int type = 8, val = 9, size = 10, miss = 11, tag = 12, err = 13;
	struct x509_doc doc, inner;
	unsigned int ran = 0, calls = 0;
	int r, sum = 0;

	(void)state;
	assert_int_equal(version_of(&doc, CERT(x509_leaf)), 3);
	assert_fine(doc);
	assert_int_equal(version_of(&doc, guard, 0), -1);
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_int_equal(version_of(&doc, NULL, 0), -1);
	assert_int_equal(doc.err, ASN1_E_MISSING);

	VISIT_CERT(doc, x509_leaf, {
		VISIT_X509_ALT_NAME_OPTIONAL(doc, a1, a2, a3, {
			sum = d + c + run + got + attr + ext + oid + type +
			      val + size + miss + tag + err;
			if (a1 != X509_GN_DNS)
				continue;
			ran++;
			break;
		});
		assert_int_equal(sum, 91);
		assert_int_equal(ran, 1);
		VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS, v, {
			sum = d + c + run + got + attr + ext + oid + type +
			      val + size + miss + tag + err;
			ASN1_SKIP_REST(v);
		});
		assert_int_equal(sum, 91);

		/* a name asked for shadows, as in any block */
		VISIT_X509_KEY(doc, d, c, { ran += d[0] && c == 32; });
		VISIT_X509_SUBJECT(doc, c, {
			VISIT_X509_ATTR(c, X509_OID_COMMON_NAME, run, got,
			                attr, {
				ran += run == ASN1_UTF8_STRING && got[0] &&
				       attr > 4;
			});
		});
		assert_int_equal(ran, 4);

		/* the document is evaluated once */
		r = VISIT_X509_KEY_USAGE(*counted(&doc, &calls), usage, { });
		assert_int_equal(r, 1);
		r = VISIT_X509_ALT_NAME(*counted(&doc, &calls), a, b, n, { });
		assert_int_equal(r, 1);
		VISIT_X509_EXTS(*counted(&doc, &calls), e, { });
		assert_int_equal(calls, 3);

		/* a comma is a comma, one statement is a block, and a
		 * certificate in the block of another is a document */
		VISIT_X509_VERSION(doc, v, int a = 1, b = (int)v; ran = a + b);
		assert_int_equal(ran, 4);
		if (ran == 4)
			VISIT_X509_VERSION(doc, v, ran = v);
		else
			VISIT_X509_VERSION(doc, v, ran = 0);
		VISIT_X509_DOC(inner, x509_v1, sizeof(x509_v1), {
			VISIT_X509_VERSION(inner, v, { ran += 10 * v; });
			X509_FAIL(inner);
		});
		assert_int_equal(ran, 13);
		assert_int_equal(inner.err, ASN1_E_REFUSED);
		assert_int_equal(doc.err, 0);
		X509_SKIP_CRITICAL(doc);
	});
	assert_fine(doc);
}

static void
inside(const u8 *p, size_t n)
{
	assert_true(p >= base && p <= base + total);
	assert_true(n <= (size_t)(base + total - p));
}

/* what the bytes read come to, so that reading them is not for nothing */
static volatile unsigned int sink;

/* ask for everything there is, and look at every byte of the answer */
static unsigned int
read_all(const u8 *der, size_t len, unsigned int *ran)
{
	struct x509_doc doc;
	unsigned int sum = 0;

#define LOOK(p, n) do { \
	inside(p, n); \
	for (size_t i_ = 0; i_ < (n); i_++) \
		sum += (p)[i_]; \
} while (0)
	VISIT_X509_DOC(doc, der, len, {
		++*ran;
		VISIT_X509_VERSION(doc, v, { assert_true(v >= 1 && v <= 3); });
		VISIT_X509_SERIAL(doc, p, n, { LOOK(p, n); });
		VISIT_X509_SIG_ALG(doc, p, n, params, {
			LOOK(p, n);
			ASN1_SKIP_REST(params);
		});
		VISIT_X509_KEY_ALG(doc, p, n, params, {
			LOOK(p, n);
			ASN1_SKIP_REST(params);
		});
		VISIT_X509_KEY(doc, p, n, { LOOK(p, n); });
		VISIT_X509_SPKI(doc, p, n, { LOOK(p, n); });
		VISIT_X509_TBS(doc, p, n, { LOOK(p, n); });
		VISIT_X509_SIG(doc, p, n, { LOOK(p, n); });
		VISIT_X509_ISSUER(doc, name, {
			VISIT_X509_ATTRS(name, a, {
				LOOK(a.oid, a.oid_len);
				LOOK(a.val, a.val_len);
			});
		});
		VISIT_X509_SUBJECT(doc, name, {
			VISIT_X509_ATTRS(name, a, {
				LOOK(a.oid, a.oid_len);
				LOOK(a.val, a.val_len);
			});
		});
		/* what was checked when it was opened is still fine */
		assert_int_equal(doc.err, 0);
		VISIT_X509_EXTS(doc, ext, {
			LOOK(ext.oid, ext.oid_len);
			LOOK(ext.val, ext.val_len);
		});
		assert_int_equal(doc.err, 0);
		VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, n, {
			assert_true(ca == 0 || ca == 1);
			assert_true(n >= -1);
		});
		VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, { sum += usage; });
		VISIT_X509_ALT_NAME_OPTIONAL(doc, type, p, n, {
			assert_true(type <= 8);
			LOOK(p, n);
		});
		VISIT_X509_EXT_KEY_USAGE_OPTIONAL(doc, p, n, { LOOK(p, n); });
		VISIT_X509_SUBJECT_KEY_ID_OPTIONAL(doc, p, n, { LOOK(p, n); });
		VISIT_X509_AUTHORITY_KEY_ID_OPTIONAL(doc, p, n, {
			LOOK(p, n);
		});
		VISIT_X509_EXT_OPTIONAL(doc, OID_NOBODYS, val, {
			LOOK(ASN1_PTR(val), ASN1_LEFT(val));
			ASN1_SKIP_REST(val);
		});
	});
#undef LOOK
	sink = sum;
	if (doc.err)
		inside(doc.at, 0);
	else
		assert_null(doc.at);
	return doc.err;
}

static const struct {
	const u8 *der;
	size_t len;
} real[] = {
	{ x509_ca, sizeof(x509_ca) },
	{ x509_leaf, sizeof(x509_leaf) },
	{ x509_v1, sizeof(x509_v1) },
	{ asn1_cert, sizeof(asn1_cert) },
};

static void
test_prefixes(void **state)
{
	unsigned int ran;

	(void)state;
	for (size_t i = 0; i < sizeof(real) / sizeof(real[0]); i++) {
		ran = 0;
		assert_int_equal(read_all(at_end(real[i].der, real[i].len),
		                          real[i].len, &ran), 0);
		assert_int_equal(ran, 1);
		ran = 0;
		for (size_t len = 0; len < real[i].len; len++)
			assert_int_equal(read_all(at_end(real[i].der, len),
			                          len, &ran),
			                 len ? ASN1_E_TRUNCATED :
			                       ASN1_E_MISSING);
		/* and what is not whole is not a certificate */
		assert_int_equal(ran, 0);
	}
}

static void
test_damage(void **state)
{
	static u8 bad[1024];
	unsigned int ran = 0, fine = 0, tried = 0;

	(void)state;
	for (size_t i = 0; i < sizeof(real) / sizeof(real[0]); i++) {
		size_t len = real[i].len;

		assert_true(len <= sizeof(bad));
		for (size_t bit = 0; bit < len * 8; bit++) {
			memcpy(bad, real[i].der, len);
			bad[bit / 8] ^= (u8)(1u << (bit % 8));
			fine += !read_all(at_end(bad, len), len, &ran);
			tried++;
		}
	}
	/* in a name, a key or a signature it is another certificate; in an
	 * identifier or a length it is none */
	assert_true(fine >= tried / 4 && fine <= tried - tried / 8);
	assert_true(ran >= fine);
}

static int
map_guard(void **state)
{
	long page = sysconf(_SC_PAGESIZE);
	u8 *map = mmap(NULL, ROOM + (size_t)page, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	(void)state;
	if (map == MAP_FAILED || ROOM % (size_t)page ||
	    mprotect(map + ROOM, (size_t)page, PROT_NONE))
		return -1;
	guard = map + ROOM;
	return 0;
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_leaf),
		cmocka_unit_test(test_names),
		cmocka_unit_test(test_issuer),
		cmocka_unit_test(test_v1),
		cmocka_unit_test(test_absent),
		cmocka_unit_test(test_assign),
		cmocka_unit_test(test_ensure),
		cmocka_unit_test(test_condition),
		cmocka_unit_test(test_params),
		cmocka_unit_test(test_critical),
		cmocka_unit_test(test_refused),
		cmocka_unit_test(test_ext_refused),
		cmocka_unit_test(test_hygiene),
		cmocka_unit_test(test_prefixes),
		cmocka_unit_test(test_damage),
	};

	return cmocka_run_group_tests_name("x509", tests, map_guard, NULL);
}
