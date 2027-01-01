/*
 * What the ASN.1 visitors (crypto/asn1.h) are for, measured.
 *
 * The claim the visitors make is that a schema written out as nested blocks
 * costs less than the same schema recovered from a stream of events. Both
 * decode the same headers; what differs is what is done around them. A walk
 * that hands every element to a callback pays a call through a pointer per
 * element, and the callback then has to work out where in the document it is
 * from what it kept of the elements before, for every one of them, the ones
 * it has no use for included. A visitor knows where it is because of where it
 * is written, so the question is never asked: it compares one byte with a
 * constant and its block runs or does not.
 *
 * So both shapes are timed here over the same input, reading the same fields
 * out of an X.509 certificate, because that is the document this format
 * exists for and it has every shape in it: a version that may be absent, two
 * names that are lists of sets of pairs, extensions that are DER inside an
 * OCTET STRING. Both use asn1_any() to cut an element, so the header decoding
 * is the same code in both and what is left between them is the shape.
 *
 * The two do not do quite the same work, and the difference is against the
 * visitors: theirs is the walk that knows which members the schema requires
 * and refuses a certificate without them, and that every SEQUENCE it read
 * ended where its members did. The callback walk checks neither.
 *
 * asn1_check() is timed beside them: the whole certificate against DER, every
 * level of it, reading nothing out. It is what a caller pays to have that
 * answer before the first field is used rather than after the last.
 *
 * Both walks are written out here rather than linked, and the module's source
 * is compiled in, so all three are built by the same flags in every
 * configuration.
 *
 * A build that traces the visitors would be timing its log, and this tool has
 * no sink for one: the option is put aside before the header sees it.
 */

#undef CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE

#include <hpc/compiler.h>
#include <crypto/asn1.h>

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "../../../modules/transform/asn1/asn1.c"
#include "../selftests/units/transform/asn1-vectors.h"

#define OID_ECDSA_SHA256	"\x2a\x86\x48\xce\x3d\x04\x03\x02"
#define OID_EC_PUBLIC_KEY	"\x2a\x86\x48\xce\x3d\x02\x01"
#define OID_PRIME256V1		"\x2a\x86\x48\xce\x3d\x03\x01\x07"
#define OID_COMMON_NAME		"\x55\x04\x03"
#define OID_KEY_USAGE		"\x55\x1d\x0f"
#define OID_SUBJECT_ALT_NAME	"\x55\x1d\x11"
#define OID_BASIC_CONSTRAINTS	"\x55\x1d\x13"

enum { EXT_OTHER, EXT_KEY_USAGE, EXT_SUBJECT_ALT_NAME, EXT_BASIC_CONSTRAINTS };

/* what both walks read out of a certificate */
struct cert {
	const u8 *tbs, *serial, *key, *sig;
	size_t tbs_len, serial_len, key_len, sig_len;
	const char *issuer, *subject;		/* the commonName of each */
	size_t issuer_len, subject_len;
	s64 version, not_before, not_after, pathlen;
	unsigned int sigalg, keyalg, curve, outer;
	unsigned int ca, usage, names;
};

static inline unsigned int
ext_kind(const u8 *oid, size_t size)
{
	if (ASN1_OID_IS(oid, size, OID_BASIC_CONSTRAINTS))
		return EXT_BASIC_CONSTRAINTS;
	if (ASN1_OID_IS(oid, size, OID_KEY_USAGE))
		return EXT_KEY_USAGE;
	if (ASN1_OID_IS(oid, size, OID_SUBJECT_ALT_NAME))
		return EXT_SUBJECT_ALT_NAME;
	return EXT_OTHER;
}

/* ---- the visitors -------------------------------------------------------- */

/* Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY } */
static inline void
visit_name(struct asn1 *name, const char **cn, size_t *len)
{
	VISIT_ASN1_ARRAY(*name, ASN1_SET, rdn, {
		VISIT_ASN1_ARRAY(rdn, ASN1_SEQUENCE, atv, {
			VISIT_ASN1_OID(atv, oid, size, {
				if (ASN1_OID_IS(oid, size, OID_COMMON_NAME))
					VISIT_ASN1_STR_OPTIONAL(atv, str, n, {
						*cn = str;
						*len = n;
					});
			});
			/* the value of any other attribute is not read */
			ASN1_SKIP_REST(atv);
		});
	});
}

/* Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue } */
static inline void
visit_extension(struct asn1 *ext, struct cert *c)
{
	unsigned int kind = EXT_OTHER;

	VISIT_ASN1_OID(*ext, oid, size, {
		kind = ext_kind(oid, size);
	});
	VISIT_ASN1_BOOL_OPTIONAL(*ext, critical, { });
	VISIT_ASN1(*ext, ASN1_OCTET_STRING, val, {
		if (kind == EXT_BASIC_CONSTRAINTS)
			VISIT_ASN1_SEQ_OPTIONAL(val, bc, {
				VISIT_ASN1_BOOL_OPTIONAL(bc, ca, {
					c->ca = (unsigned int)ca;
				});
				VISIT_ASN1_INT_OPTIONAL(bc, n, {
					c->pathlen = n;
				});
			});
		else if (kind == EXT_KEY_USAGE)
			VISIT_ASN1_BITS_OPTIONAL(val, bits, size, unused, {
				c->usage = size ? bits[0] : 0;
			});
		else if (kind == EXT_SUBJECT_ALT_NAME)
			VISIT_ASN1_SEQ_OPTIONAL(val, names, {
				VISIT_ASN1_EACH(names, tag, gn, {
					c->names += tag == ASN1_CTX_PRIM(2) ||
					            tag == ASN1_CTX_PRIM(7);
				});
			});
	});
}

/* AlgorithmIdentifier, for an algorithm of the elliptic curves */
static inline void
visit_key_alg(struct asn1 *alg, struct cert *c)
{
	VISIT_ASN1_OID(*alg, oid, size, {
		c->keyalg = ASN1_OID_IS(oid, size, OID_EC_PUBLIC_KEY);
	});
	VISIT_ASN1_OID_OPTIONAL(*alg, oid, size, {
		c->curve = ASN1_OID_IS(oid, size, OID_PRIME256V1);
	});
}

/* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature } */
static inline void
visit_certificate(struct asn1_doc *doc, struct cert *c)
{
	VISIT_ASN1_SEQ(*doc, cert, {
		c->tbs = ASN1_PTR(cert);
		VISIT_ASN1_SEQ(cert, tbs, {
			VISIT_ASN1_CTX_OPTIONAL(tbs, 0, v, {
				VISIT_ASN1_INT(v, n, {
					c->version = n;
				});
			});
			VISIT_ASN1_BUF(tbs, ASN1_INTEGER, num, size, {
				c->serial = num;
				c->serial_len = size;
			});
			VISIT_ASN1_SEQ(tbs, alg, {
				VISIT_ASN1_OID(alg, oid, size, {
					c->sigalg = ASN1_OID_IS(oid, size,
					                OID_ECDSA_SHA256);
				});
			});
			VISIT_ASN1_SEQ(tbs, name, {
				visit_name(&name, &c->issuer, &c->issuer_len);
			});
			VISIT_ASN1_SEQ(tbs, validity, {
				VISIT_ASN1_TIME(validity, when, {
					c->not_before = when;
				});
				VISIT_ASN1_TIME(validity, when, {
					c->not_after = when;
				});
			});
			VISIT_ASN1_SEQ(tbs, name, {
				visit_name(&name, &c->subject, &c->subject_len);
			});
			VISIT_ASN1_SEQ(tbs, spki, {
				VISIT_ASN1_SEQ(spki, alg, {
					visit_key_alg(&alg, c);
				});
				VISIT_ASN1_BITS(spki, bits, size, unused, {
					c->key = bits;
					c->key_len = size;
				});
			});
			/* issuerUniqueID and subjectUniqueID: nobody's */
			VISIT_ASN1_OPTIONAL(tbs, ASN1_CTX_PRIM(1), id, { });
			VISIT_ASN1_OPTIONAL(tbs, ASN1_CTX_PRIM(2), id, { });
			VISIT_ASN1_CTX_OPTIONAL(tbs, 3, wrap, {
				VISIT_ASN1_SEQ(wrap, exts, {
					VISIT_ASN1_ARRAY(exts, ASN1_SEQUENCE,
					                 ext, {
						visit_extension(&ext, c);
					});
				});
			});
		});
		c->tbs_len = (size_t)(ASN1_PTR(cert) - c->tbs);
		VISIT_ASN1_SEQ(cert, alg, {
			VISIT_ASN1_OID(alg, oid, size, {
				c->outer = ASN1_OID_IS(oid, size,
				                       OID_ECDSA_SHA256);
			});
		});
		VISIT_ASN1_BITS(cert, bits, size, unused, {
			c->sig = bits;
			c->sig_len = size;
		});
	});
}

/*
 * The helpers above are inlined like the visitors in them, hpc making every
 * `inline` one that is: this is one function, written in five pieces.
 */
static int
walk_visit(const u8 *der, size_t len, struct cert *c)
{
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		visit_certificate(&doc, c);
	});
	return doc.err ? -1 : 0;
}

/* ---- the callback -------------------------------------------------------- */

/*
 * An element at a time, and for each of them the question a visitor never
 * has to ask: which one is this. The answer is what the walk has kept, how
 * deep it is, which member of the certificate and of the TBSCertificate it
 * is under, and what the last OID was.
 */
struct event {
	struct cert *c;
	unsigned int top;	/* members of Certificate seen          */
	unsigned int member;	/* SEQUENCEs of TBSCertificate seen     */
	unsigned int exts;	/* under [3]                            */
	unsigned int oids;	/* OIDs of this AlgorithmIdentifier     */
	unsigned int cn;	/* the last attribute type was a CN     */
	unsigned int kind;	/* the last extnID                      */
	unsigned int times;
};

typedef int (*event_fn)(struct event *ev, unsigned int depth, unsigned int tag,
                        const u8 *el, const u8 *p, size_t n);

/* read through a volatile, as a callback registered in another unit is */
static event_fn volatile on_event;

static int
walk_events(struct asn1 *c, unsigned int depth, struct event *ev)
{
	event_fn fn = on_event;
	struct asn1 v;
	unsigned int tag;
	const u8 *el;

	while (el = c->p, asn1_any(c, &tag, &v)) {
		if (fn(ev, depth, tag, el, v.p, (size_t)(v.e - v.p)))
			return -1;
		if ((tag & ASN1_CONSTRUCTED) && walk_events(&v, depth + 1, ev))
			return -1;
	}
	return 0;
}

static int
on_extension(struct event *ev, unsigned int depth, unsigned int tag,
             const u8 *el, const u8 *p, size_t n)
{
	struct cert *c = ev->c;
	struct asn1_doc own = { { NULL, NULL, NULL }, NULL, 0 };
	struct asn1 v = { el, p + n, &own };

	if (depth == 5 && tag == ASN1_OBJECT_IDENTIFIER) {
		ev->kind = ext_kind(p, n);
	} else if (depth == 5 && tag == ASN1_OCTET_STRING) {
		/* DER in the value: the walk again, from inside it */
		v.p = p;
		if (walk_events(&v, depth + 1, ev) || own.err)
			return -1;
	} else if (ev->kind == EXT_BASIC_CONSTRAINTS && depth == 7) {
		int ca;

		if (tag == ASN1_BOOLEAN && asn1_get_bool(&v, &ca))
			c->ca = (unsigned int)ca;
		else if (tag == ASN1_INTEGER)
			asn1_get_num(&v, ASN1_INTEGER, &c->pathlen);
	} else if (ev->kind == EXT_KEY_USAGE && depth == 6) {
		if (tag == ASN1_BIT_STRING && n > 1)
			c->usage = p[1];
	} else if (ev->kind == EXT_SUBJECT_ALT_NAME && depth == 7) {
		c->names += tag == ASN1_CTX_PRIM(2) || tag == ASN1_CTX_PRIM(7);
	}
	return own.err ? -1 : 0;
}

static _noinline int
on_element(struct event *ev, unsigned int depth, unsigned int tag,
           const u8 *el, const u8 *p, size_t n)
{
	struct cert *c = ev->c;
	struct asn1_doc own = { { NULL, NULL, NULL }, NULL, 0 };
	struct asn1 v = { el, p + n, &own };

	if (depth == 1) {
		ev->top++;
		ev->oids = 0;
		if (ev->top == 1) {
			c->tbs = el;
			c->tbs_len = (size_t)(p + n - el);
		} else if (tag == ASN1_BIT_STRING && n) {
			c->sig = p + 1;
			c->sig_len = n - 1;
		}
		return 0;
	}
	if (ev->top != 1) {
		if (tag == ASN1_OBJECT_IDENTIFIER)
			c->outer = ASN1_OID_IS(p, n, OID_ECDSA_SHA256);
		return 0;
	}
	if (depth == 2) {
		ev->oids = 0;
		if (tag == ASN1_SEQUENCE)
			ev->member++;
		else if (tag == ASN1_INTEGER)
			c->serial = p, c->serial_len = n;
		else if (tag == ASN1_CTX(3))
			ev->exts = 1;
		return 0;
	}
	if (ev->exts)
		return on_extension(ev, depth, tag, el, p, n);

	switch (ev->member) {
	case 0:		/* [0] version */
		if (tag == ASN1_INTEGER)
			asn1_get_num(&v, ASN1_INTEGER, &c->version);
		break;
	case 1:		/* signature */
		if (tag == ASN1_OBJECT_IDENTIFIER)
			c->sigalg = ASN1_OID_IS(p, n, OID_ECDSA_SHA256);
		break;
	case 2:		/* issuer */
	case 4:		/* subject */
		if (tag == ASN1_OBJECT_IDENTIFIER) {
			ev->cn = ASN1_OID_IS(p, n, OID_COMMON_NAME);
		} else if (depth == 5 && ev->cn) {
			const char *cn = (const char *)p;

			if (ev->member == 2)
				c->issuer = cn, c->issuer_len = n;
			else
				c->subject = cn, c->subject_len = n;
		}
		break;
	case 3:		/* validity */
		if (asn1_time(tag, p, n, ev->times++ ? &c->not_after :
		                                       &c->not_before))
			return -1;
		break;
	case 5:		/* subjectPublicKeyInfo */
		if (tag == ASN1_OBJECT_IDENTIFIER && !ev->oids++)
			c->keyalg = ASN1_OID_IS(p, n, OID_EC_PUBLIC_KEY);
		else if (tag == ASN1_OBJECT_IDENTIFIER)
			c->curve = ASN1_OID_IS(p, n, OID_PRIME256V1);
		else if (tag == ASN1_BIT_STRING && n)
			c->key = p + 1, c->key_len = n - 1;
		break;
	}
	return own.err ? -1 : 0;
}

static int
walk_callback(const u8 *der, size_t len, struct cert *c)
{
	struct event ev = { .c = c };
	struct asn1_doc doc;

	asn1_open(&doc, der, len);

	if (walk_events(&doc.cur, 0, &ev) || doc.err)
		return -1;
	return 0;
}

/* ---- the whole document -------------------------------------------------- */

static int
walk_check(const u8 *der, size_t len, struct cert *c)
{
	c->tbs_len = len;
	return asn1_check(der, len, NULL);
}

/* ---- an Ecdsa-Sig-Value: the smallest document there is a use for -------- */

static int
walk_sig(const u8 *der, size_t len, struct cert *c)
{
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_BIGNUM(seq, r, size, {
				c->key = r;
				c->key_len = size;
			});
			VISIT_ASN1_BIGNUM(seq, s, size, {
				c->sig = s;
				c->sig_len = size;
			});
		});
	});
	return doc.err ? -1 : 0;
}

/* ---- timing -------------------------------------------------------------- */

/* kept in a global so the compiler cannot fold a walk away as dead */
static volatile u64 sink;

static double
now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* everything a walk read, folded: what the two shapes have to agree on */
static u64
fold(const struct cert *c, const u8 *der)
{
	u64 h = (u64)c->version;

#define FOLD(x) (h = h * 0x100000001b3ull ^ (u64)(x))
	FOLD(c->tbs - der); FOLD(c->tbs_len);
	FOLD(c->serial - der); FOLD(c->serial_len);
	FOLD(c->key - der); FOLD(c->key_len);
	FOLD(c->sig - der); FOLD(c->sig_len);
	FOLD((const u8 *)c->issuer - der); FOLD(c->issuer_len);
	FOLD((const u8 *)c->subject - der); FOLD(c->subject_len);
	FOLD(c->not_before); FOLD(c->not_after); FOLD(c->pathlen);
	FOLD(c->sigalg); FOLD(c->keyalg); FOLD(c->curve); FOLD(c->outer);
	FOLD(c->ca); FOLD(c->usage); FOLD(c->names);
#undef FOLD
	return h;
}

/* see ../perf/wire.c: the bytes are new to the compiler at every iteration */
#define opaque(p) __asm__ volatile("" : "+r"(p) : : "memory")

static double
time_walk(int (*fn)(const u8 *, size_t, struct cert *),
          const u8 *der, size_t len, unsigned long iters)
{
	struct cert c = { 0 };
	double t0;
	u64 acc = 0;

	for (unsigned long i = 0; i < iters / 16; i++) {	/* warm */
		const u8 *q = der;

		opaque(q);
		acc += (u64)fn(q, len, &c);
	}
	t0 = now();
	for (unsigned long i = 0; i < iters; i++) {
		const u8 *q = der;

		opaque(q);
		acc += (u64)fn(q, len, &c) + c.tbs_len;
	}
	sink += acc;
	return (now() - t0) / (double)iters * 1e9;
}

int
main(int argc, char **argv)
{
	unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 0) : 2000000;
	struct cert a = { 0 }, b = { 0 };
	double visit, callback, check, sig;

	on_event = on_element;

	if (walk_visit(asn1_cert, sizeof(asn1_cert), &a) ||
	    walk_callback(asn1_cert, sizeof(asn1_cert), &b) ||
	    walk_check(asn1_cert, sizeof(asn1_cert), &b) ||
	    walk_sig(asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig), &b)) {
		fprintf(stderr, "a walk refused its document\n");
		return 1;
	}
	b = (struct cert){ 0 };
	walk_callback(asn1_cert, sizeof(asn1_cert), &b);
	if (fold(&a, asn1_cert) != fold(&b, asn1_cert) || a.version != 2 ||
	    a.names != 3 || !a.ca || a.subject_len != 16 || a.key_len != 65) {
		fprintf(stderr, "the walks disagree about the certificate\n");
		return 1;
	}

	visit = time_walk(walk_visit, asn1_cert, sizeof(asn1_cert), iters);
	callback = time_walk(walk_callback, asn1_cert, sizeof(asn1_cert),
	                     iters);
	check = time_walk(walk_check, asn1_cert, sizeof(asn1_cert), iters);
	sig = time_walk(walk_sig, asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig),
	                iters);

	printf("DER, ns per document (%lu iterations each)\n\n", iters);
	printf("  %-28s %6s %10s %10s\n", "document", "bytes", "walk", "ns");
	printf("  %-28s %6zu %10s %10.1f\n", "X.509 certificate, 21 fields",
	       sizeof(asn1_cert), "visitors", visit);
	printf("  %-28s %6zu %10s %10.1f  %+.0f%%\n", "", sizeof(asn1_cert),
	       "callback", callback, (callback - visit) / visit * 100.0);
	printf("  %-28s %6zu %10s %10.1f\n", "", sizeof(asn1_cert),
	       "check", check);
	printf("  %-28s %6zu %10s %10.1f\n", "Ecdsa-Sig-Value",
	       sizeof(asn1_ecdsa_sig), "visitors", sig);
	return 0;
}
