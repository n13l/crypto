/*
 * Tests for the ASN.1 visitors (crypto/asn1.h) and for what they do not
 * inline (modules/transform/asn1.h).
 *
 * A reader of DER is a reader of lengths that somebody else wrote, so the two
 * things worth knowing about it are the ones a test on a malloc()ed buffer
 * cannot tell apart: that it refuses what does not fit, and that refusing is
 * all it does. Every document here is therefore copied so that it ends
 * against an unmapped page. A visitor that reads one byte past what it was
 * given takes a signal instead of passing.
 *
 * What is checked by hand is checked a second way where there is one: the
 * length forms against a decoder written out the long way from X.690, the
 * calendar against the C library's, asn1_check() against a walk made of the
 * visitors, and the whole of it on documents OpenSSL wrote, then on every
 * prefix of them and on those documents with their bits flipped.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cmocka.h>

#include <hpc/compiler.h>
#include "../log-capture.h"
#include <crypto/asn1.h>

/* off by default: a build without it has the module compiled into this test */
#ifndef CONFIG_CRYPTO_TRANSFORM_ASN1
#include "../../../../../modules/transform/asn1/asn1.c"
#endif

#include "asn1-vectors.h"

#define array_len(a)	(sizeof(a) / sizeof((a)[0]))

/*
 * How deep the certificate of asn1-vectors.h nests, its values not entered:
 * Certificate, TBSCertificate, a Name, a SET of it, the SEQUENCE in that.
 */
#define CERT_DEPTH	5

/* the nesting asn1_check() follows in this build */
#ifdef CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH
#define DEPTH	CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH
#else
#define DEPTH	32
#endif

#define OID_ECDSA_SHA256	"\x2a\x86\x48\xce\x3d\x04\x03\x02"
#define OID_EC_PUBLIC_KEY	"\x2a\x86\x48\xce\x3d\x02\x01"
#define OID_PRIME256V1		"\x2a\x86\x48\xce\x3d\x03\x01\x07"
#define OID_RSA_ENCRYPTION	"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
#define OID_COUNTRY		"\x55\x04\x06"
#define OID_ORGANIZATION	"\x55\x04\x0a"
#define OID_COMMON_NAME		"\x55\x04\x03"
#define OID_SUBJECT_KEY_ID	"\x55\x1d\x0e"
#define OID_KEY_USAGE		"\x55\x1d\x0f"
#define OID_SUBJECT_ALT_NAME	"\x55\x1d\x11"
#define OID_BASIC_CONSTRAINTS	"\x55\x1d\x13"

/* ---- the log ----------------------------------------------------------- */

/*
 * With CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE the visitors write through hpc's
 * debug1(). log-capture.h is the other end: the test of the trace gives it
 * this buffer and compares what is in it. TRACED() is what a build that
 * traces is expected to have said, and "" in a build that does not; TRACES
 * is how many of the lines it was expected to say that it did.
 */
static char logged[2048];

#ifdef CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE
#define TRACED(text) text
#define TRACES 1
#else
#define TRACED(text) ""
#define TRACES 0
#endif

/* ---- documents --------------------------------------------------------- */

/* room for an element of the four-byte length form, sixteen megabytes */
#define ROOM	(1u << 25)

static u8 *guard;
/* where the document in use begins: what a failure's offset is against */
static const u8 *base;

/* @len bytes that end at the guard page, for a document written in place */
static u8 *
room(size_t len)
{
	assert_true(len <= ROOM);
	base = guard - len;
	return guard - len;
}

/* copy @len bytes so that they end at the guard page */
static const u8 *
at_end(const void *bytes, size_t len)
{
	u8 *p = room(len);

	if (len)
		memcpy(p, bytes, len);
	return p;
}

/*
 * Most of what follows reads one document after another through one cursor
 * and asserts between the visitors, which a block would be in the way of. So
 * these tests open theirs with asn1_open(), which is what VISIT_ASN1_DOC()
 * does and all that it does. The visitor itself is test_doc_visitor()'s, and
 * the certificate's.
 */
#define DOC(doc) struct asn1_doc doc
#define OPEN(doc, pdu, bytes) asn1_open(&doc, pdu, bytes)

#define BYTES(...) ((const u8[]){ __VA_ARGS__ })
#define LOAD(doc, ...) \
	OPEN(doc, at_end(BYTES(__VA_ARGS__), sizeof(BYTES(__VA_ARGS__))), \
	     sizeof(BYTES(__VA_ARGS__)))

#define assert_fine(doc) do { \
	assert_int_equal(ASN1_ERROR(doc), 0); \
	assert_null(ASN1_ERROR_AT(doc)); \
} while (0)

/* failed, for this reason, at the element @off bytes into the document */
#define assert_failed(doc, why, off) do { \
	assert_int_equal(ASN1_ERROR(doc), why); \
	assert_ptr_equal(ASN1_ERROR_AT(doc), base + (off)); \
} while (0)

/*
 * DER written backwards from the end of a buffer, which is the direction a
 * length is known in: the contents first, then the header over them.
 */
struct enc {
	u8 *b, *p, *e;
};

static void
enc_init(struct enc *w, u8 *buf, size_t size)
{
	w->b = buf;
	w->p = w->e = buf + size;
}

static void
enc_head(struct enc *w, unsigned int tag, size_t n)
{
	unsigned int k = n < 0x80 ? 0 : n < 0x100 ? 1 : n < 0x10000 ? 2 :
	                 n < 0x1000000 ? 3 : 4;

	assert_true((size_t)(w->p - w->b) >= 2 + k);
	for (unsigned int i = 0; i < k; i++)
		*--w->p = (u8)(n >> (8 * i));
	*--w->p = k ? (u8)(0x80 | k) : (u8)n;
	*--w->p = (u8)tag;
}

static u64 rnd_state = 0x9e3779b97f4a7c15ull;

static u64
rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return rnd_state;
}

/* ---- the document itself ----------------------------------------------- */

static void
test_doc(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* no bytes are a run of no elements, and nothing is wrong with one */
	OPEN(doc, NULL, 0);
	assert_true(ASN1_DONE(doc));
	assert_int_equal(ASN1_LEFT(doc), 0);
	assert_int_equal(ASN1_TAG(doc), -1);
	assert_null(ASN1_PTR(doc));
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, { ran++; });
	assert_int_equal(r, 0);
	assert_int_equal(ASN1_SKIP(doc), 0);
	VISIT_ASN1_EACH(doc, tag, obj, { ran++; });
	VISIT_ASN1_ARRAY(doc, ASN1_SEQUENCE, obj, { ran++; });
	assert_int_equal(ASN1_END(doc), 1);
	assert_int_equal(ran, 0);
	assert_fine(doc);

	/* the same with somewhere to be: nothing at the guard is read */
	OPEN(doc, guard, 0);
	assert_true(ASN1_DONE(doc));
	assert_int_equal(ASN1_TAG(doc), -1);
	r = VISIT_ASN1_INT_OPTIONAL(doc, n, { ran++; });
	assert_int_equal(r, 0);
	assert_fine(doc);

	/* SEQUENCE { INTEGER 5 } */
	LOAD(doc, 0x30, 0x03, 0x02, 0x01, 0x05);
	assert_false(ASN1_DONE(doc));
	assert_int_equal(ASN1_LEFT(doc), 5);
	assert_int_equal(ASN1_TAG(doc), ASN1_SEQUENCE);
	assert_ptr_equal(ASN1_PTR(doc), base);
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, {
		/* the parent is past the element before its block runs */
		assert_true(ASN1_DONE(doc));
		assert_int_equal(ASN1_LEFT(seq), 3);
		assert_ptr_equal(ASN1_PTR(seq), base + 2);
		assert_int_equal(ASN1_TAG(seq), ASN1_INTEGER);
		ran += VISIT_ASN1_INT_OPTIONAL(seq, n, {
			assert_int_equal(n, 5);
		});
		assert_true(ASN1_DONE(seq));
		assert_int_equal(ASN1_END(seq), 1);
	});
	assert_int_equal(r, 1);
	assert_int_equal(ran, 1);
	assert_int_equal(ASN1_END(doc), 1);
	assert_fine(doc);

	/* a document is a run: two elements, the second left unvisited */
	LOAD(doc, 0x05, 0x00, 0x05, 0x00);
	r = VISIT_ASN1_NULL_OPTIONAL(doc, { });
	assert_int_equal(r, 1);
	assert_false(ASN1_DONE(doc));
	assert_int_equal(ASN1_LEFT(doc), 2);
	assert_fine(doc);
	assert_int_equal(ASN1_END(doc), 0);
	assert_failed(doc, ASN1_E_TRAILING, 2);
}

/* ---- the document as a visitor ----------------------------------------- */

/* Ecdsa-Sig-Value, as the header's own example has it: the bytes of r and s */
static unsigned int
visit_sig(const u8 *der, size_t len, size_t *bytes)
{
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_BIGNUM(seq, r, rlen, { *bytes += rlen; });
			VISIT_ASN1_BIGNUM(seq, s, slen, { *bytes += slen; });
		});
	});
	return doc.err;
}

/* a block left by return: the document is the caller's, and says why */
static int
leading_int(struct asn1_doc *doc, const u8 *der, size_t len)
{
	VISIT_ASN1_DOC(*doc, der, len, {
		VISIT_ASN1_INT(*doc, n, {
			return (int)n;
		});
	});
	return -1;
}

/* a run, for a function that is handed one and not told which */
static s64
sum_ints(struct asn1 *c)
{
	s64 sum = 0;

	VISIT_ASN1_ARRAY(*c, ASN1_INTEGER, el, {
		VISIT_ASN1_DER(el, val, el.p - 2, 3, {
			VISIT_ASN1_INT(val, n, { sum += n; });
		});
	});
	return sum;
}

static void
test_doc_visitor(void **state)
{
	static const u8 two[] = { 0x02, 0x01, 0x05, 0x02, 0x01, 0x07 };
	struct { int before; struct asn1_doc doc; int after; } kept;
	struct asn1_doc doc, inner = { .err = 0 };
	const u8 *der, *at = NULL, *in = NULL;
	unsigned int err, i, ran = 0, opened = 0;
	size_t bytes = 0, len;
	s64 sum = 0;

	(void)state;

	/* what was wrong with a document is in the document: nothing */
	der = at_end(asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig));
	assert_int_equal(visit_sig(der, sizeof(asn1_ecdsa_sig), &bytes), 0);
	assert_true(bytes >= 62 && bytes <= 64);

	/* or the first thing that was: every prefix of it is short of it */
	for (len = 0; len < sizeof(asn1_ecdsa_sig); len++) {
		der = at_end(asn1_ecdsa_sig, len);
		err = visit_sig(der, len, &bytes);
		assert_int_equal(err, len ? ASN1_E_TRUNCATED : ASN1_E_MISSING);
	}

	/* and a byte more than it is more than ASN1_END(doc) allows */
	{
		u8 *more = room(sizeof(asn1_ecdsa_sig) + 1);

		memcpy(more, asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig));
		more[sizeof(asn1_ecdsa_sig)] = 0x00;
		err = visit_sig(more, sizeof(asn1_ecdsa_sig) + 1, &bytes);
		assert_int_equal(err, ASN1_E_TRAILING);
	}

	/* no bytes at all are a document, of no elements, and its block runs */
	memset(&doc, 0xa5, sizeof(doc));
	VISIT_ASN1_DOC(doc, NULL, 0, {
		assert_true(ASN1_DONE(doc));
		assert_null(ASN1_PTR(doc));
		assert_int_equal(ASN1_END(doc), 1);
		ran++;
	});
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);
	memset(&doc, 0xa5, sizeof(doc));
	VISIT_ASN1_DOC(doc, guard, 0, {
		assert_true(ASN1_DONE(doc));
		ran += VISIT_ASN1_INT_OPTIONAL(doc, n, { fail(); });
		ran++;
	});
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);
	assert_int_equal(ran, 2);

	/*
	 * The error is the document's. It is there as soon as it happens,
	 * for the block to see, in the document or through any run of it, and
	 * it is there when the block is over, with the element it was.
	 */
	der = at_end(BYTES(0x30, 0x03, 0x02, 0x01, 0x05), 5);
	VISIT_ASN1_DOC(doc, der, 5, {
		assert_int_equal(doc.err, 0);
		assert_null(doc.at);
		assert_int_equal(ASN1_ERROR(doc), 0);
		assert_null(ASN1_ERROR_AT(doc));
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { sum += n; });
			/* a second INTEGER, which is not there */
			VISIT_ASN1_INT(seq, n, { fail(); });
			assert_int_equal(ASN1_ERROR(seq), ASN1_E_MISSING);
			assert_int_equal(doc.err, ASN1_E_MISSING);
			in = ASN1_ERROR_AT(seq);
		});
		assert_int_equal(ASN1_ERROR(doc), ASN1_E_MISSING);
		at = ASN1_ERROR_AT(doc);
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_ptr_equal(doc.at, der + 5);
	assert_int_equal(sum, 5);
	assert_ptr_equal(at, doc.at);
	assert_ptr_equal(in, doc.at);

	/* the first error is the one kept, whatever comes after it */
	VISIT_ASN1_DOC(doc, der, 5, {
		VISIT_ASN1_NULL(doc, { fail(); });
		VISIT_ASN1_SEQ(doc, seq, { fail(); });
		ASN1_FAIL(doc);
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_ptr_equal(doc.at, der);

	/* ASN1_FAIL() is the caller's own, and is in the document like any */
	VISIT_ASN1_DOC(doc, der, 5, {
		VISIT_ASN1_SEQ(doc, seq, { ASN1_FAIL(seq); });
	});
	assert_int_equal(doc.err, ASN1_E_REFUSED);
	assert_ptr_equal(doc.at, der + 2);

	/* a document is the next one it is made: nothing is left of the last */
	VISIT_ASN1_DOC(doc, der, 5, {
		VISIT_ASN1_SEQ(doc, seq, { ASN1_SKIP_REST(seq); });
	});
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);

	/* the bytes and their number are each asked for once */
	i = ran = 0;
	VISIT_ASN1_DOC(doc, (i++, der), (ran++, (size_t)5), {
		VISIT_ASN1_SEQ(doc, seq, { ASN1_SKIP_REST(seq); });
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(i, 1);
	assert_int_equal(ran, 1);

	/*
	 * The document is a run, its own: what is asked of a run is asked of
	 * it, and ASN1_CUR() is that run for what takes a pointer to one.
	 */
	VISIT_ASN1_DOC(doc, two, sizeof(two), {
		assert_ptr_equal(ASN1_CUR(doc), &doc.cur);
		assert_ptr_equal(doc.cur.doc, &doc);
		assert_ptr_equal(ASN1_PTR(doc), two);
		assert_int_equal(ASN1_LEFT(doc), sizeof(two));
		assert_int_equal(ASN1_TAG(doc), ASN1_INTEGER);
		assert_int_equal(sum_ints(ASN1_CUR(doc)), 12);
		assert_true(ASN1_DONE(doc));
	});
	assert_int_equal(doc.err, 0);
	VISIT_ASN1_DOC(doc, der, 5, {
		VISIT_ASN1_SEQ(doc, seq, {
			assert_ptr_equal(ASN1_CUR(seq), &seq);
			assert_ptr_equal(seq.doc, &doc);
			assert_int_equal(sum_ints(ASN1_CUR(seq)), 5);
			assert_int_equal(sum_ints(&seq), 0);
		});
	});
	assert_int_equal(doc.err, 0);

	/* a block is left like any block, and the document says what it met */
	assert_int_equal(leading_int(&doc, two, sizeof(two)), 5);
	assert_int_equal(doc.err, 0);
	assert_int_equal(leading_int(&doc, two + 3, 3), 7);
	assert_int_equal(doc.err, 0);
	assert_int_equal(leading_int(&doc, two, 2), -1);
	assert_int_equal(doc.err, ASN1_E_TRUNCATED);
	assert_ptr_equal(doc.at, two);
	assert_int_equal(leading_int(&doc, der, 5), -1);
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_ptr_equal(doc.at, der);
	sum = 5;
	for (i = 0; i < 8; i++) {
		VISIT_ASN1_DOC(doc, two, sizeof(two), {
			opened++;
			if (i & 1)
				continue;
			if (i == 6)
				break;
			VISIT_ASN1_INT(doc, n, { sum += n; });
			ASN1_SKIP_REST(doc);
		});
		/* the end a block did not reach is not looked for */
		assert_int_equal(doc.err, 0);
	}
	assert_int_equal(i, 6);
	assert_int_equal(opened, 7);
	assert_int_equal(sum, 5 + 3 * 5);
	VISIT_ASN1_DOC(doc, two, sizeof(two), {
		opened++;
		goto out;
	});
	fail();
out:
	assert_int_equal(opened, 8);

	/* a document lives where the caller puts it, and in no more room */
	kept.before = kept.after = 0x5a5a5a5a;
	VISIT_ASN1_DOC(kept.doc, der, 5, {
		VISIT_ASN1_SEQ(kept.doc, seq, {
			VISIT_ASN1_NULL(seq, { fail(); });
		});
	});
	assert_int_equal(kept.doc.err, ASN1_E_MISSING);
	assert_ptr_equal(kept.doc.at, der + 2);
	assert_int_equal(kept.before, 0x5a5a5a5a);
	assert_int_equal(kept.after, 0x5a5a5a5a);

	/*
	 * A document read inside another's block is a document of its own:
	 * what is wrong with it is not wrong with the one around it. DER
	 * carried in a value is VISIT_ASN1_DER(), and that is the same one.
	 */
	der = at_end(BYTES(0x04, 0x03, 0x02, 0x01, 0x80, 0x05, 0x00), 7);
	ran = 0;
	VISIT_ASN1_DOC(doc, der, 7, {
		VISIT_ASN1_OCTETS(doc, buf, size, {
			/* INTEGER -128, where a BOOLEAN is required */
			VISIT_ASN1_DOC(inner, buf, size, {
				VISIT_ASN1_BOOL(inner, b, { fail(); });
				assert_int_equal(ASN1_ERROR(inner),
				                 ASN1_E_MISSING);
			});
			ran++;
		});
		assert_int_equal(ASN1_ERROR(doc), 0);
		VISIT_ASN1_NULL(doc, { ran++; });
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(inner.err, ASN1_E_MISSING);
	assert_ptr_equal(inner.at, der + 2);
	assert_int_equal(ran, 2);

	ran = 0;
	VISIT_ASN1_DOC(doc, der, 7, {
		VISIT_ASN1_OCTETS(doc, buf, size, {
			VISIT_ASN1_DER(doc, val, buf, size, {
				VISIT_ASN1_BOOL(val, b, { fail(); });
			});
			ran++;
		});
		/* the run that met it is empty; the one around it goes on */
		VISIT_ASN1_NULL(doc, { ran++; });
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_int_equal(ran, 2);
	assert_ptr_equal(doc.at, der + 2);

	/* a comma in the block is a comma */
	VISIT_ASN1_DOC(doc, two, sizeof(two), {
		s64 x = 0, y = 0;

		VISIT_ASN1_INT(doc, n, { x = n; });
		VISIT_ASN1_INT(doc, n, { y = n; });
		sum = x * 10 + y;
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(sum, 57);
}

/* ---- where a block ends ------------------------------------------------ */

/* a block left by return: the end it did not reach is not looked for */
static int
first_of_two(struct asn1_doc *doc, const u8 *der, size_t len)
{
	VISIT_ASN1_DOC(*doc, der, len, {
		VISIT_ASN1_SEQ(*doc, seq, {
			VISIT_ASN1_INT(seq, n, { return (int)n; });
		});
	});
	return -1;
}

/*
 * The closing brace of a block is the end of what the block was handed: the
 * visitor looks there, and what is left unread fails the document.
 */
static void
test_end(void **state)
{
	/* SEQUENCE { INTEGER 1, INTEGER 2 } NULL */
	static const u8 text[] = {
		0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00,
	};
	const u8 *der = at_end(text, sizeof(text));
	struct asn1_doc doc, inner = { .err = 0 };
	unsigned int ran = 0, i;
	s64 sum = 0;
	int r;

	(void)state;

	/* all of it read: nothing is said, and nothing had to be written */
	VISIT_ASN1_DOC(doc, der, 10, {
		r = VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { sum += n; });
			VISIT_ASN1_INT(seq, n, { sum += n; });
		});
		/* what a visitor is worth is still whether its block ran */
		assert_int_equal(r, 1);
		VISIT_ASN1_NULL(doc, { });
	});
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);
	assert_int_equal(sum, 3);

	/* a member left in a SEQUENCE: it is where the document is wrong */
	VISIT_ASN1_DOC(doc, der, 10, {
		r = VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { });
			/* not yet: the block is not over */
			assert_int_equal(doc.err, 0);
		});
		assert_int_equal(r, 1);
		assert_int_equal(doc.err, ASN1_E_TRAILING);
		VISIT_ASN1_NULL(doc, { ran++; });
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 5);
	/* the run around it went on: only what was left was left */
	assert_int_equal(ran, 1);

	/* all of them left, by a block with nothing in it */
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, { });
		VISIT_ASN1_NULL(doc, { });
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 2);

	/* an element left in the document, after the last one read */
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { });
			VISIT_ASN1_INT(seq, n, { });
		});
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 8);

	/* and the whole of it, by a document nothing was asked of */
	VISIT_ASN1_DOC(doc, der, 10, { });
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der);

	/* a document of nothing, and a SEQUENCE of nothing, have ended */
	VISIT_ASN1_DOC(doc, guard, 0, { });
	assert_int_equal(doc.err, 0);
	VISIT_ASN1_DOC(doc, at_end(BYTES(0x30, 0x00), 2), 2, {
		VISIT_ASN1_SEQ(doc, seq, { });
	});
	assert_int_equal(doc.err, 0);
	der = at_end(text, sizeof(text));

	/*
	 * ASN1_SKIP_REST() is how a block says the rest is not its own: the
	 * "..." of a type that may grow, the members it has no use for. What
	 * it skips is not looked at, so it need not be DER.
	 */
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { });
			assert_int_equal(ASN1_LEFT(seq), 3);
			ASN1_SKIP_REST(seq);
			assert_true(ASN1_DONE(seq));
			/* nothing more is there to visit, or to require */
			r = VISIT_ASN1_INT_OPTIONAL(seq, n, { fail(); });
			assert_int_equal(r, 0);
		});
		ASN1_SKIP_REST(doc);
		assert_ptr_equal(ASN1_PTR(doc), der + 10);
	});
	assert_int_equal(doc.err, 0);
	VISIT_ASN1_DOC(doc, at_end(BYTES(0x30, 0x03, 0x05, 0x7f, 0xff), 5), 5, {
		VISIT_ASN1_SEQ(doc, seq, { ASN1_SKIP_REST(seq); });
	});
	assert_int_equal(doc.err, 0);
	der = at_end(text, sizeof(text));
	/* skipping nothing is nothing, and it does not undo a failure */
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_NULL(doc, { fail(); });
		ASN1_SKIP_REST(doc);
		ASN1_SKIP_REST(doc);
	});
	assert_int_equal(doc.err, ASN1_E_MISSING);
	assert_ptr_equal(doc.at, der);

	/* the first thing wrong is the one kept: this end comes second */
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, {
			VISIT_ASN1_INT(seq, n, { });
			ASN1_FAIL(seq);
		});
		VISIT_ASN1_NULL(doc, { });
	});
	assert_int_equal(doc.err, ASN1_E_REFUSED);
	assert_ptr_equal(doc.at, der + 5);
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, { });
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 2);

	/* a member that is not there has no block, and so no end */
	VISIT_ASN1_DOC(doc, der, 10, {
		r = VISIT_ASN1_SET_OPTIONAL(doc, set, { fail(); });
		assert_int_equal(r, 0);
		assert_int_equal(doc.err, 0);
		ASN1_SKIP_REST(doc);
	});
	assert_int_equal(doc.err, 0);

	/* every visitor of what holds elements: SET, [n], and any such tag */
#define SOME(obj) { \
	for (unsigned int k = 0; k < read; k++) \
		VISIT_ASN1_NULL(obj, { ran++; }); \
}
	for (i = 0; i < 4; i++) {
		static const u8 tags[] = { 0x31, 0xa3, 0x70, 0x30 };
		u8 *p = room(6);

		memcpy(p, BYTES(0x30, 0x04, 0x05, 0x00, 0x05, 0x00), 6);
		p[0] = tags[i];
		for (unsigned int read = 0; read <= 2; read++) {
			ran = 0;
			VISIT_ASN1_DOC(doc, p, 6, {
				if (i == 0)
					VISIT_ASN1_SET(doc, el, SOME(el));
				else if (i == 1)
					VISIT_ASN1_CTX(doc, 3, el, SOME(el));
				else if (i == 2)
					VISIT_ASN1(doc, 0x70, el, SOME(el));
				else
					VISIT_ASN1_SEQ_OPTIONAL(doc, el,
					                        SOME(el));
			});
			assert_int_equal(ran, read);
			assert_int_equal(doc.err,
			                 read == 2 ? 0 : ASN1_E_TRAILING);
			if (read < 2)
				assert_ptr_equal(doc.at, p + 2 + 2 * read);
		}
	}
#undef SOME
	/* the tag says which it is, and is asked for once */
	der = at_end(text, sizeof(text));
	i = 0;
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1(doc, (i++, ASN1_SEQUENCE), seq, {
			ASN1_SKIP_REST(seq);
		});
		VISIT_ASN1(doc, (i++, ASN1_NULL), val, { });
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(i, 2);

	/*
	 * What is primitive holds bytes and not elements: the block was
	 * handed them, and there is nothing of them to have read. So with
	 * the visitors that hand out a value.
	 */
	VISIT_ASN1_DOC(doc, at_end(BYTES(0x82, 0x03, 'a', '.', 'b',
	                                 0x04, 0x02, 0x05, 0x00,
	                                 0x02, 0x01, 0x07), 12), 12, {
		VISIT_ASN1(doc, ASN1_CTX_PRIM(2), name, {
			assert_int_equal(ASN1_LEFT(name), 3);
		});
		VISIT_ASN1(doc, ASN1_OCTET_STRING, val, { });
		VISIT_ASN1_BUF(doc, ASN1_INTEGER, buf, size, { });
	});
	assert_int_equal(doc.err, 0);

	/*
	 * What was asked for whatever it is was not asked for as a SEQUENCE:
	 * VISIT_ASN1_ANY() and VISIT_ASN1_EACH() leave their block's element
	 * alone, and are how one is stepped over unread.
	 */
	der = at_end(text, sizeof(text));
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_ANY(doc, tag, obj, {
			assert_int_equal(tag, ASN1_SEQUENCE);
			assert_int_equal(ASN1_LEFT(obj), 6);
		});
		VISIT_ASN1_ANY(doc, tag, obj, { });
	});
	assert_int_equal(doc.err, 0);
	ran = 0;
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_EACH(doc, tag, obj, { ran++; });
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(ran, 2);

	/*
	 * Each element of a list ends where the block does, and where
	 * continue leaves it. break leaves the walk, with that element: it
	 * is the rest of the list that is then left in what holds the list.
	 */
	der = at_end(BYTES(0x30, 0x0f,
	                   0x30, 0x03, 0x02, 0x01, 0x01,
	                   0x30, 0x03, 0x02, 0x01, 0x02,
	                   0x30, 0x03, 0x02, 0x01, 0x03), 17);
	sum = 0;
	VISIT_ASN1_DOC(doc, der, 17, {
		VISIT_ASN1_SEQ(doc, list, {
			VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
				VISIT_ASN1_INT(item, n, { sum += n; });
			});
		});
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(sum, 6);
	ran = 0;
	VISIT_ASN1_DOC(doc, der, 17, {
		VISIT_ASN1_SEQ(doc, list, {
			VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
				/* the second one is left as it is */
				if (++ran != 2)
					ASN1_SKIP_REST(item);
			});
		});
	});
	assert_int_equal(ran, 3);
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 9);
	ran = 0;
	VISIT_ASN1_DOC(doc, der, 17, {
		VISIT_ASN1_SEQ(doc, list, {
			VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
				if (++ran == 2)
					continue;
				ASN1_SKIP_REST(item);
			});
		});
	});
	assert_int_equal(ran, 3);
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 9);
	ran = 0;
	VISIT_ASN1_DOC(doc, der, 17, {
		VISIT_ASN1_SEQ(doc, list, {
			VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
				if (++ran == 2)
					break;
				ASN1_SKIP_REST(item);
			});
			/* the one it broke out of is not held to its end */
			assert_int_equal(doc.err, 0);
			assert_ptr_equal(ASN1_PTR(list), der + 12);
		});
	});
	assert_int_equal(ran, 2);
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 12);
	/* a list of what is primitive has nothing to be held to */
	ran = 0;
	VISIT_ASN1_DOC(doc, der + 2, 15, {
		VISIT_ASN1_ARRAY(doc, ASN1_SEQUENCE, item, {
			VISIT_ASN1_ARRAY(item, ASN1_INTEGER, num, { ran++; });
		});
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(ran, 3);

	/* DER in a value is all of the value, and ends where its block does */
	der = at_end(BYTES(0x04, 0x05, 0x02, 0x01, 0x07, 0x05, 0x00), 7);
	VISIT_ASN1_DOC(doc, der, 7, {
		VISIT_ASN1_OCTETS(doc, buf, size, {
			VISIT_ASN1_DER(doc, val, buf, size, {
				VISIT_ASN1_INT(val, n, { });
				VISIT_ASN1_NULL(val, { });
			});
		});
	});
	assert_int_equal(doc.err, 0);
	VISIT_ASN1_DOC(doc, der, 7, {
		VISIT_ASN1_OCTETS(doc, buf, size, {
			VISIT_ASN1_DER(doc, val, buf, size, {
				VISIT_ASN1_INT(val, n, { });
			});
		});
	});
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 5);
	/* so does a document in one, which is wrong on its own account */
	VISIT_ASN1_DOC(doc, der, 7, {
		VISIT_ASN1_OCTETS(doc, buf, size, {
			VISIT_ASN1_DOC(inner, buf, size, {
				VISIT_ASN1_INT(inner, n, { });
			});
		});
	});
	assert_int_equal(doc.err, 0);
	assert_int_equal(inner.err, ASN1_E_TRAILING);
	assert_ptr_equal(inner.at, der + 5);

	/*
	 * A block that is left is not a block that ended: by return, break,
	 * continue or goto the caller has taken over, and the document says
	 * what it had met until then.
	 */
	der = at_end(text, sizeof(text));
	assert_int_equal(first_of_two(&doc, der, 10), 1);
	assert_int_equal(doc.err, 0);
	for (i = 0; i < 2; i++) {
		VISIT_ASN1_DOC(doc, der, 10, {
			VISIT_ASN1_SEQ(doc, seq, {
				if (i)
					break;
				continue;
			});
			fail();
		});
		fail();
	}
	assert_int_equal(i, 1);
	assert_int_equal(doc.err, 0);
	VISIT_ASN1_DOC(doc, der, 10, {
		VISIT_ASN1_SEQ(doc, seq, { goto out; });
	});
	fail();
out:
	assert_int_equal(doc.err, 0);

	/*
	 * A document made with asn1_open() is read in no block, so nothing
	 * ends it: ASN1_END() is the other half of the visitor, and is the
	 * same answer at the same place.
	 */
	asn1_open(&doc, der, 10);
	VISIT_ASN1_SEQ(doc, seq, { ASN1_SKIP_REST(seq); });
	assert_int_equal(doc.err, 0);
	assert_int_equal(ASN1_END(doc), 0);
	assert_int_equal(doc.err, ASN1_E_TRAILING);
	assert_ptr_equal(doc.at, der + 8);
	asn1_open(&doc, der, 10);
	VISIT_ASN1_SEQ(doc, seq, { ASN1_SKIP_REST(seq); });
	VISIT_ASN1_NULL(doc, { });
	assert_int_equal(ASN1_END(doc), 1);
	assert_int_equal(doc.err, 0);
}

/* ---- lengths ----------------------------------------------------------- */

/*
 * X.690 8.1.3 and 10.1 written out the long way: where the contents of the
 * element at @p begin and how many there are, or why not.
 */
static unsigned int
ref_head(const u8 *p, size_t avail, size_t *hdr, size_t *len)
{
	size_t n = 0;
	unsigned int k;

	if (avail < 2)
		return ASN1_E_TRUNCATED;
	if (p[1] < 128) {
		*hdr = 2;
		*len = p[1];
	} else {
		k = p[1] - 128u;
		if (k == 0)			/* the indefinite form */
			return ASN1_E_LENGTH;
		if (k > 4)			/* more than this reads */
			return ASN1_E_LENGTH;
		if (avail < 2 + k)
			return ASN1_E_TRUNCATED;
		for (unsigned int i = 0; i < k; i++)
			n = n * 256 + p[2 + i];
		if (p[2] == 0)			/* fewer bytes would do */
			return ASN1_E_LENGTH;
		if (n < 128)			/* the short form would */
			return ASN1_E_LENGTH;
		*hdr = 2 + k;
		*len = n;
	}
	if (*len > avail - *hdr)
		return ASN1_E_TRUNCATED;
	return 0;
}

/* the header of an element of @n bytes of contents, at @p: its size */
static size_t
header(u8 *p, unsigned int tag, size_t n)
{
	struct enc w;
	size_t hdr = n < 0x80 ? 2 : n < 0x100 ? 3 : n < 0x10000 ? 4 :
	             n < 0x1000000 ? 5 : 6;

	enc_init(&w, p, hdr);
	enc_head(&w, tag, n);
	assert_ptr_equal(w.p, p);
	return hdr;
}

static void
test_lengths(void **state)
{
	/* each side of every change of form, and the largest of the last */
	static const size_t sizes[] = { 0, 1, 2, 126, 127, 128, 129, 255, 256,
	                                257, 65535, 65536, 65537, 0xffffff,
	                                0x1000000, 0x1000001 };
	DOC(doc);

	(void)state;
	for (unsigned int i = 0; i < array_len(sizes); i++) {
		size_t n = sizes[i], hdr, total;
		u8 head[6];
		int r;

		/* the header is written; the contents are whatever is there */
		hdr = header(head, ASN1_OCTET_STRING, n);
		total = hdr + n;
		memcpy(room(total), head, hdr);

		OPEN(doc, base, total);
		r = VISIT_ASN1_OPTIONAL(doc, ASN1_OCTET_STRING, obj, {
			assert_ptr_equal(ASN1_PTR(obj), base + hdr);
			assert_int_equal(ASN1_LEFT(obj), n);
		});
		assert_int_equal(r, 1);
		assert_true(ASN1_DONE(doc));
		assert_fine(doc);

		OPEN(doc, base, total);
		r = VISIT_ASN1_BUF_OPTIONAL(doc, ASN1_OCTET_STRING, buf, size, {
			assert_ptr_equal(buf, base + hdr);
			assert_int_equal(size, n);
		});
		assert_int_equal(r, 1);
		assert_fine(doc);

		/*
		 * The same header over one byte less than it says, and then
		 * with each byte less of itself, every one of them ending at
		 * the guard: what is missing is not looked for.
		 */
		for (size_t have = 1; have <= hdr; have++) {
			size_t len = have == hdr ? total - 1 : have;

			if (have == hdr && !n)
				break;
			memcpy(room(len), head, have);
			OPEN(doc, base, len);
			r = VISIT_ASN1_OPTIONAL(doc, ASN1_OCTET_STRING, obj,
			                        { });
			assert_int_equal(r, 0);
			assert_failed(doc, ASN1_E_TRUNCATED, 0);
			assert_true(ASN1_DONE(doc));
		}
	}

	/* the same length written longer than it has to be */
	LOAD(doc, 0x04, 0x81, 0x7f);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);
	LOAD(doc, 0x04, 0x81, 0x00);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);
	LOAD(doc, 0x04, 0x82, 0x00, 0xff);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);
	LOAD(doc, 0x04, 0x83, 0x00, 0xff, 0xff);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);
	LOAD(doc, 0x04, 0x84, 0x00, 0xff, 0xff, 0xff);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);

	/* the indefinite form, with its end-of-contents */
	LOAD(doc, 0x30, 0x80, 0x05, 0x00, 0x00, 0x00);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_LENGTH, 0);

	/* five bytes of length and up, whatever is in them */
	for (unsigned int k = 5; k <= 0x7f; k++) {
		u8 *p = room(2 + 0x7f);

		memset(p, 0x01, 2 + 0x7f);
		p[0] = 0x04;
		p[1] = (u8)(0x80 | k);
		OPEN(doc, p, 2 + 0x7f);
		assert_int_equal(ASN1_SKIP(doc), 0);
		assert_failed(doc, ASN1_E_LENGTH, 0);
	}

	/* a length that is all there and says more than there is */
	LOAD(doc, 0x04, 0x03, 0xaa, 0xbb);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_TRUNCATED, 0);
	LOAD(doc, 0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00);
	assert_int_equal(ASN1_SKIP(doc), 0);
	assert_failed(doc, ASN1_E_TRUNCATED, 0);
}

/*
 * Every length octet there is, over what the bytes after it can be at their
 * edges, with every amount of document left to hold it: asn1_cut() against
 * the decoder above, in what it takes and in why it refuses.
 */
static void
test_lengths_against_reference(void **state)
{
	static const u8 edge[] = { 0x00, 0x01, 0x7f, 0x80, 0xff };
	static const unsigned int avails[] = { 0, 1, 2, 3, 4, 5, 6, 7, 129, 130,
	                                       131, 257, 258, 259, 260, 300 };
	unsigned long accepted = 0, refused = 0;

	(void)state;
	for (unsigned int b1 = 0; b1 < 256; b1++)
	for (unsigned int e = 0; e < 5 * 5 * 5 * 5; e++)
	for (unsigned int a = 0; a < array_len(avails); a++) {
		size_t avail = avails[a], hdr = 0, len = 0;
		u8 *p = room(avail);
		struct asn1_doc doc = { { NULL, NULL, NULL }, NULL, 0 };
		struct asn1 c = { p, p + avail, &doc }, v;
		u8 head[6] = { 0x04, (u8)b1, edge[e % 5], edge[e / 5 % 5],
		               edge[e / 25 % 5], edge[e / 125] };
		unsigned int want, tag = 0;
		int got;

		memcpy(p, head, avail < 6 ? avail : 6);
		want = avail ? ref_head(p, avail, &hdr, &len) : 0;
		got = asn1_any(&c, &tag, &v);

		if (!avail) {
			assert_int_equal(got, 0);
			assert_int_equal(doc.err, 0);
			continue;
		}
		assert_int_equal(tag, 0x04);
		assert_int_equal(doc.err, want);
		assert_int_equal(got, !want);
		if (want) {
			assert_ptr_equal(doc.at, p);
			assert_ptr_equal(c.p, c.e);
			refused++;
		} else {
			assert_ptr_equal(v.p, p + hdr);
			assert_ptr_equal(v.e, p + hdr + len);
			assert_ptr_equal(c.p, v.e);
			assert_ptr_equal(v.doc, &doc);
			accepted++;
		}
	}
	/* a table that never accepted, or never refused, tested nothing */
	assert_true(accepted > 10000);
	assert_true(refused > 100000);
}

/* ---- tags -------------------------------------------------------------- */

static void
test_tags(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* the tag decides, and only the tag: what is not asked for is not read,
	 * here an element whose length is past the guard page */
	LOAD(doc, 0x04);
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, { ran++; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_INT_OPTIONAL(doc, n, { ran++; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_STR_OPTIONAL(doc, str, size, { ran++; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_TIME_OPTIONAL(doc, when, { ran++; });
	assert_int_equal(r, 0);
	VISIT_ASN1_ARRAY(doc, ASN1_SET, obj, { ran++; });
	assert_int_equal(ASN1_LEFT(doc), 1);
	assert_ptr_equal(ASN1_PTR(doc), base);
	assert_fine(doc);
	/* and asked for, it is not there to read */
	r = VISIT_ASN1_OCTETS_OPTIONAL(doc, buf, size, { ran++; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_TRUNCATED, 0);
	assert_int_equal(ran, 0);

	/* primitive and constructed are different tags, and so is each class */
	LOAD(doc, 0x10, 0x00, 0x24, 0x00, 0x70, 0x00, 0xb0, 0x00, 0xf0, 0x00);
	VISIT_ASN1_EACH(doc, tag, obj, {
		VISIT_ASN1_DER(doc, one, ASN1_PTR(doc) - 2, 2, {
			r = VISIT_ASN1_SEQ_OPTIONAL(one, seq, { ran++; });
			assert_int_equal(r, 0);
			r = VISIT_ASN1_OCTETS_OPTIONAL(one, buf, size, {
				ran++;
			});
			assert_int_equal(r, 0);
			r = VISIT_ASN1_CTX_OPTIONAL(one, 16, in, { ran++; });
			assert_int_equal(r, tag == 0xb0);
			/* the other four are still there, and not wanted */
			ASN1_SKIP_REST(one);
		});
	});
	assert_int_equal(ran, 1);
	assert_fine(doc);

	/* every identifier octet a document can open with */
	for (unsigned int t = 0; t < 256; t++) {
		unsigned int high = (t & 0x1f) == 0x1f, none = (t & 0xdf) == 0;
		unsigned int seen = 0x100;

		LOAD(doc, (u8)t, 0x01, 0xff, 0x05, 0x00);
		assert_int_equal(ASN1_TAG(doc), t);
		r = VISIT_ASN1_ANY_OPTIONAL(doc, tag, obj, {
			seen = tag;
			assert_int_equal(ASN1_LEFT(obj), 1);
		});
		if (high || none) {
			assert_int_equal(r, 0);
			assert_failed(doc, ASN1_E_TAG, 0);
			assert_true(ASN1_DONE(doc));
			assert_int_equal(seen, 0x100);
		} else {
			assert_int_equal(r, 1);
			assert_int_equal(seen, t);
			assert_int_equal(ASN1_LEFT(doc), 2);
			assert_fine(doc);
		}

		/* asked for by that octet, it is the same element, and a
		 * number that would run on into more octets still is not */
		LOAD(doc, (u8)t, 0x01, 0xff, 0x05, 0x00);
		r = VISIT_ASN1_OPTIONAL(doc, t, obj, {
			assert_int_equal(ASN1_LEFT(obj), 1);
		});
		assert_int_equal(r, !high);
		if (high)
			assert_failed(doc, ASN1_E_TAG, 0);
		else if (t & ASN1_CONSTRUCTED)
			/* elements, which the block was to read: test_end() */
			assert_failed(doc, ASN1_E_TRAILING, 2);
		else
			assert_fine(doc);

		LOAD(doc, (u8)t, 0x01, 0xff, 0x05, 0x00);
		assert_int_equal(ASN1_SKIP(doc), !(high || none));
	}

	/* the tag constants are the octets X.690 gives the types */
	assert_int_equal(ASN1_CTX(0), 0xa0);
	assert_int_equal(ASN1_CTX(3), 0xa3);
	assert_int_equal(ASN1_CTX_PRIM(2), 0x82);
	assert_int_equal(ASN1_SEQUENCE, 0x10 | ASN1_CONSTRUCTED);
	assert_int_equal(ASN1_SET, 0x11 | ASN1_CONSTRUCTED);
}

/* ---- containers -------------------------------------------------------- */

static void
test_visit(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/*
	 * SEQUENCE {
	 *   [0] { INTEGER 2 },  SET { NULL },  [1] IMPLICIT 0xaabb,
	 *   OCTET STRING { SEQUENCE { BOOLEAN TRUE } }
	 * }
	 */
	LOAD(doc, 0x30, 0x14,
	          0xa0, 0x03, 0x02, 0x01, 0x02,
	          0x31, 0x02, 0x05, 0x00,
	          0x81, 0x02, 0xaa, 0xbb,
	          0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff);
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, {
		/* what is not next is not taken, and nothing has moved */
		r = VISIT_ASN1_SET_OPTIONAL(seq, set, { ran += 100; });
		assert_int_equal(r, 0);
		r = VISIT_ASN1_CTX_OPTIONAL(seq, 1, v, { ran += 100; });
		assert_int_equal(r, 0);
		assert_ptr_equal(ASN1_PTR(seq), base + 2);

		r = VISIT_ASN1_CTX_OPTIONAL(seq, 0, v, {
			assert_ptr_equal(ASN1_PTR(seq), base + 7);
			r = VISIT_ASN1_INT_OPTIONAL(v, n, {
				assert_int_equal(n, 2);
				ran++;
			});
			assert_int_equal(r, 1);
			assert_int_equal(ASN1_END(v), 1);
		});
		assert_int_equal(r, 1);
		r = VISIT_ASN1_SET_OPTIONAL(seq, set, {
			r = VISIT_ASN1_NULL_OPTIONAL(set, { ran++; });
			assert_int_equal(r, 1);
		});
		assert_int_equal(r, 1);
		r = VISIT_ASN1_BUF_OPTIONAL(seq, ASN1_CTX_PRIM(1), buf, size, {
			assert_int_equal(size, 2);
			assert_memory_equal(buf, "\xaa\xbb", 2);
			ran++;
		});
		assert_int_equal(r, 1);
		/* DER in a value is visited like any other contents */
		r = VISIT_ASN1_OPTIONAL(seq, ASN1_OCTET_STRING, val, {
			r = VISIT_ASN1_SEQ_OPTIONAL(val, inner, {
				r = VISIT_ASN1_BOOL_OPTIONAL(inner, flag, {
					assert_int_equal(flag, 1);
					ran++;
				});
				assert_int_equal(r, 1);
			});
			assert_int_equal(r, 1);
			assert_true(ASN1_DONE(val));
		});
		assert_int_equal(r, 1);
		assert_int_equal(ASN1_END(seq), 1);
	});
	assert_int_equal(r, 1);
	assert_int_equal(ran, 4);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/* a block reads what it wants and says that it leaves the rest: the
	 * parent is past the element either way */
	LOAD(doc, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00);
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, {
		r = VISIT_ASN1_INT_OPTIONAL(seq, n, {
			assert_int_equal(n, 1);
		});
		assert_int_equal(r, 1);
		assert_false(ASN1_DONE(seq));
		ASN1_SKIP_REST(seq);
		assert_true(ASN1_DONE(seq));
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_NULL_OPTIONAL(doc, { });
	assert_int_equal(r, 1);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/*
	 * An element that says it is longer than the SEQUENCE holding it. It
	 * takes the document down, and reaches nothing outside its parent:
	 * the INTEGER after the SEQUENCE is where it was.
	 */
	LOAD(doc, 0x30, 0x04, 0x04, 0x09, 0xaa, 0xbb, 0x02, 0x01, 0x07);
	ran = 0;
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, seq, {
		r = VISIT_ASN1_OCTETS_OPTIONAL(seq, buf, size, { ran += 100; });
		assert_int_equal(r, 0);
		/* the run that met it is empty from then on */
		assert_true(ASN1_DONE(seq));
		r = VISIT_ASN1_OCTETS_OPTIONAL(seq, buf, size, { ran += 100; });
		assert_int_equal(r, 0);
		assert_int_equal(ASN1_SKIP(seq), 0);
	});
	assert_int_equal(r, 1);
	assert_failed(doc, ASN1_E_TRUNCATED, 2);
	r = VISIT_ASN1_INT_OPTIONAL(doc, n, {
		assert_int_equal(n, 7);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_int_equal(ran, 1);
	/* and the first thing that went wrong is the one that is kept */
	assert_int_equal(ASN1_FAIL(doc), 0);
	assert_failed(doc, ASN1_E_TRUNCATED, 2);
}

static void
test_require(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* SEQUENCE { INTEGER 1, NULL } */
	LOAD(doc, 0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00);
	r = VISIT_ASN1_SEQ(doc, seq, {
		r = VISIT_ASN1_INT(seq, n, { ran += (unsigned int)n; });
		assert_int_equal(r, 1);
		r = VISIT_ASN1_NULL(seq, { ran += 10; });
		assert_int_equal(r, 1);
		assert_int_equal(ASN1_END(seq), 1);
	});
	assert_int_equal(r, 1);
	assert_int_equal(ran, 11);
	assert_fine(doc);

	/* something else where the member should be */
	LOAD(doc, 0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00);
	ran = 0;
	VISIT_ASN1_SEQ(doc, seq, {
		r = VISIT_ASN1_NULL(seq, { ran += 100; });
		assert_int_equal(r, 0);
		assert_true(ASN1_DONE(seq));
		r = VISIT_ASN1_INT(seq, n, { ran += 100; });
		assert_int_equal(r, 0);
	});
	assert_int_equal(ran, 0);
	assert_failed(doc, ASN1_E_MISSING, 2);

	/* nothing where the member should be */
	LOAD(doc, 0x30, 0x03, 0x02, 0x01, 0x01);
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_INT(seq, n, { ran++; });
		r = VISIT_ASN1_NULL(seq, { ran += 100; });
		assert_int_equal(r, 0);
	});
	assert_int_equal(ran, 1);
	assert_failed(doc, ASN1_E_MISSING, 5);

	/* no document at all */
	OPEN(doc, guard, 0);
	r = VISIT_ASN1_SEQ(doc, seq, { ran += 100; });
	assert_int_equal(r, 0);
	assert_int_equal(ASN1_ERROR(doc), ASN1_E_MISSING);
	assert_ptr_equal(ASN1_ERROR_AT(doc), guard);

	/* a member that is there and is not DER fails for that, not for
	 * being missing */
	LOAD(doc, 0x30, 0x02, 0x02, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		r = VISIT_ASN1_INT(seq, n, { ran += 100; });
		assert_int_equal(r, 0);
	});
	assert_failed(doc, ASN1_E_VALUE, 2);
	assert_int_equal(ran, 1);

	/* each of them, absent */
#define ABSENT(visit) do { \
	LOAD(doc, 0x30, 0x02, 0x1e, 0x00); \
	VISIT_ASN1_SEQ(doc, seq, { r = visit; }); \
	assert_int_equal(r, 0); \
	assert_failed(doc, ASN1_E_MISSING, 2); \
} while (0)
	ABSENT(VISIT_ASN1(seq, ASN1_CTX_PRIM(0), v, { ran += 100; }));
	ABSENT(VISIT_ASN1_SEQ(seq, v, { ran += 100; }));
	ABSENT(VISIT_ASN1_SET(seq, v, { ran += 100; }));
	ABSENT(VISIT_ASN1_CTX(seq, 0, v, { ran += 100; }));
	ABSENT(VISIT_ASN1_BUF(seq, ASN1_INTEGER, b, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_OCTETS(seq, b, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_INT(seq, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_ENUM(seq, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_BIGNUM(seq, b, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_BOOL(seq, v, { ran += 100; }));
	ABSENT(VISIT_ASN1_NULL(seq, { ran += 100; }));
	ABSENT(VISIT_ASN1_BITS(seq, b, n, u, { ran += 100; }));
	ABSENT(VISIT_ASN1_OID(seq, b, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_STR(seq, s, n, { ran += 100; }));
	ABSENT(VISIT_ASN1_TIME(seq, t, { ran += 100; }));
#undef ABSENT
	assert_int_equal(ran, 1);

	/* and the one that takes whatever is there, with nothing there */
	LOAD(doc, 0x30, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		r = VISIT_ASN1_ANY(seq, tag, v, { ran += 100; });
		assert_int_equal(r, 0);
	});
	assert_failed(doc, ASN1_E_MISSING, 2);
	LOAD(doc, 0x30, 0x02, 0x1e, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		r = VISIT_ASN1_ANY(seq, tag, v, {
			assert_int_equal(tag, ASN1_BMP_STRING);
		});
		assert_int_equal(r, 1);
	});
	assert_fine(doc);
}

/* a structure the caller prepared, with a member of every kind there is */
struct target {
	s8 s8;
	u8 u8;
	s16 s16;
	u16 u16;
	s32 s32;
	u32 u32;
	s64 s64;
	u64 u64;
	long l;
	unsigned long ul;
	_Bool flag;
	unsigned int one : 1;
	signed int five : 5;
	u64 forty : 40;
	enum { EN_NONE, EN_ONE, EN_TWO } en;
	const u8 *ptr;
	size_t len;
	const char *str;
	u8 small;
	unsigned int unused;
	time_t when;
};

/* a number as the INTEGER DER writes: @sign is what is above its 64 bits */
static size_t
der_int(u8 *out, u64 val, int sign)
{
	u8 b[9];
	size_t i = 0;

	b[0] = sign ? 0xff : 0;
	for (int k = 0; k < 8; k++)
		b[k + 1] = (u8)(val >> (56 - 8 * k));
	while (i < 8 && b[i] == (sign ? 0xff : 0) &&
	       (b[i + 1] & 0x80) == (sign ? 0x80 : 0))
		i++;
	out[0] = ASN1_INTEGER;
	out[1] = (u8)(9 - i);
	memcpy(out + 2, b + i, 9 - i);
	return 11 - i;
}

/* a member takes what is in its range, to the last one, and nothing else */
static void
test_assign_range(void **state)
{
	static const u8 bytes_255[3 + 255] = { 0x04, 0x81, 0xff };
	static const u8 bytes_256[4 + 256] = { 0x04, 0x82, 0x01, 0x00 };
	DOC(doc);
	struct target v;
	u8 der[11];
	size_t len;
	int r;

	(void)state;
#define PUT(member, val) do { \
	__typeof__(val) val_ = (val); \
	len = der_int(der, (u64)val_, !(val_ > 0 || val_ == 0)); \
	OPEN(doc, at_end(der, len), len); \
	memset(&v, 0, sizeof(v)); \
	r = ASN1_INT(doc, v.member); \
} while (0)
#define FITS(member, val) do { \
	PUT(member, val); \
	assert_int_equal(r, 1); \
	assert_fine(doc); \
	assert_true(v.member == (val)); \
	assert_true(ASN1_DONE(doc)); \
} while (0)
#define REFUSED(member, val) do { \
	PUT(member, val); \
	assert_int_equal(r, 0); \
	assert_failed(doc, ASN1_E_RANGE, 0); \
} while (0)
#define RANGE(member, lo, hi) do { \
	FITS(member, lo); \
	FITS(member, hi); \
	REFUSED(member, (s64)(lo) - 1); \
	REFUSED(member, (s64)(hi) + 1); \
	REFUSED(member, INT64_MAX); \
	REFUSED(member, INT64_MIN); \
} while (0)
	RANGE(s8, -128, 127);
	RANGE(u8, 0, 255);
	RANGE(s16, -32768, 32767);
	RANGE(u16, 0, 65535);
	RANGE(s32, INT32_MIN, INT32_MAX);
	RANGE(u32, 0, UINT32_MAX);
	RANGE(flag, 0, 1);
	RANGE(one, 0, 1);
	RANGE(five, -16, 15);
	RANGE(forty, 0, ((s64)1 << 40) - 1);
	FITS(en, 2);

	/* the two that are as wide as it gets, under both their names */
	FITS(s64, INT64_MAX);
	FITS(s64, INT64_MIN);
	FITS(s64, -1);
	REFUSED(s64, (u64)INT64_MAX + 1);
	REFUSED(s64, UINT64_MAX);
	FITS(u64, 0);
	FITS(u64, (u64)INT64_MAX + 1);
	FITS(u64, UINT64_MAX);
	REFUSED(u64, -1);
	REFUSED(u64, INT64_MIN);
	FITS(l, LONG_MIN);
	FITS(ul, ULONG_MAX);
	REFUSED(ul, -1);
#undef RANGE
#undef REFUSED
#undef FITS
#undef PUT

	/* 2^64, and what is not an INTEGER of DER's, into the widest */
	LOAD(doc, 0x02, 0x09, 1, 0, 0, 0, 0, 0, 0, 0, 0);
	assert_int_equal(ASN1_INT(doc, v.u64), 0);
	assert_failed(doc, ASN1_E_RANGE, 0);
	LOAD(doc, 0x02, 0x0a, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0);
	assert_int_equal(ASN1_INT(doc, v.u64), 0);
	assert_failed(doc, ASN1_E_RANGE, 0);
	LOAD(doc, 0x02, 0x02, 0x00, 0x7f);
	assert_int_equal(ASN1_INT(doc, v.u64), 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	LOAD(doc, 0x02, 0x00);
	assert_int_equal(ASN1_INT(doc, v.u64), 0);
	assert_failed(doc, ASN1_E_VALUE, 0);

	/* a date before 1970 has no unsigned number, whatever its width */
	LOAD(doc, 0x17, 0x0d, '6', '9', '1', '2', '3', '1', '2', '3', '5', '9',
	          '5', '9', 'Z');
	assert_int_equal(ASN1_TIME(doc, v.when), 1);
	assert_fine(doc);
	assert_int_equal(v.when, -1);
	OPEN(doc, base, 15);
	assert_int_equal(ASN1_TIME(doc, v.u64), 0);
	assert_failed(doc, ASN1_E_RANGE, 0);
	OPEN(doc, base, 15);
	assert_int_equal(ASN1_TIME(doc, v.u32), 0);
	assert_failed(doc, ASN1_E_RANGE, 0);

	/* the count of bytes is held to its type too */
	OPEN(doc, at_end(bytes_255, sizeof(bytes_255)), sizeof(bytes_255));
	assert_int_equal(ASN1_OCTETS(doc, v.ptr, v.small), 1);
	assert_fine(doc);
	assert_int_equal(v.small, 255);
	assert_ptr_equal(v.ptr, base + 3);
	OPEN(doc, at_end(bytes_256, sizeof(bytes_256)), sizeof(bytes_256));
	assert_int_equal(ASN1_OCTETS(doc, v.ptr, v.small), 0);
	assert_failed(doc, ASN1_E_RANGE, 0);
	OPEN(doc, base, sizeof(bytes_256));
	assert_int_equal(ASN1_OCTETS(doc, v.ptr, v.len), 1);
	assert_int_equal(v.len, 256);
}

/* each of them, there and not there, in both its forms */
static void
test_assign(void **state)
{
	DOC(doc);
	struct target v, was;
	struct target *to = &v;
	int ids[4] = { 9, 9, 9, 9 };
	unsigned int n = 0;
	int c = 0, val = 7, r;

	(void)state;
	LOAD(doc, 0x30, 0x30,
	          0x02, 0x01, 0x05,
	          0x0a, 0x01, 0x02,
	          0x01, 0x01, 0xff,
	          0x04, 0x02, 0xaa, 0xbb,
	          0x80, 0x01, 0xcc,
	          0x02, 0x02, 0x00, 0x80,
	          0x06, 0x03, 0x55, 0x04, 0x03,
	          0x0c, 0x02, 'h', 'i',
	          0x03, 0x02, 0x04, 0xf0,
	          0x17, 0x0d, '7', '0', '0', '1', '0', '1', '0', '0', '0', '0',
	          '0', '1', 'Z');
	/* what an element that is absent leaves is what was there */
	memset(&v, 0x5a, sizeof(v));
	memcpy(&was, &v, sizeof(v));
#define ABSENT(macro, ...) do { \
	r = macro##_OPTIONAL(seq, __VA_ARGS__); \
	assert_int_equal(r, 0); \
	assert_fine(doc); \
	assert_ptr_equal(ASN1_PTR(seq), base + 2); \
	assert_memory_equal(&v, &was, sizeof(v)); \
} while (0)
	VISIT_ASN1_DOC(doc, base, (size_t)(guard - base), {
	VISIT_ASN1_SEQ(doc, seq, {
		ABSENT(ASN1_ENUM, to->en);
		ABSENT(ASN1_BOOL, to->flag);
		ABSENT(ASN1_TIME, to->when);
		ABSENT(ASN1_BUF, ASN1_CTX_PRIM(0), to->ptr, to->len);
		ABSENT(ASN1_OCTETS, to->ptr, to->len);
		ABSENT(ASN1_OID, to->ptr, to->len);
		ABSENT(ASN1_STR, to->str, to->len);
		ABSENT(ASN1_BITS, to->ptr, to->len, to->unused);

		/* and there, by the one name or the other */
		assert_int_equal(ASN1_INT_OPTIONAL(seq, to->u8), 1);
		assert_int_equal(v.u8, 5);
		assert_int_equal(ASN1_INT_OPTIONAL(seq, to->u8), 0);
		assert_int_equal(ASN1_BIGNUM_OPTIONAL(seq, v.ptr, v.len), 0);
		assert_int_equal(v.u8, 5);
		assert_int_equal(ASN1_ENUM(seq, to->en), 1);
		assert_int_equal(v.en, EN_TWO);
		assert_int_equal(ASN1_BOOL(seq, v.one), 1);
		assert_int_equal(v.one, 1);
		assert_int_equal(ASN1_OCTETS(seq, to->ptr, to->len), 1);
		assert_int_equal(v.len, 2);
		assert_memory_equal(v.ptr, "\xaa\xbb", 2);
		assert_int_equal(ASN1_BUF(seq, ASN1_CTX_PRIM(0), v.ptr,
		                          v.len), 1);
		assert_int_equal(v.len, 1);
		assert_int_equal(v.ptr[0], 0xcc);
		assert_int_equal(ASN1_BIGNUM(seq, v.ptr, v.len), 1);
		assert_int_equal(v.len, 1);
		assert_int_equal(v.ptr[0], 0x80);
		assert_int_equal(ASN1_OID(seq, v.ptr, v.small), 1);
		assert_true(ASN1_OID_IS(v.ptr, v.small, OID_COMMON_NAME));
		assert_int_equal(ASN1_STR(seq, v.str, v.s32), 1);
		assert_int_equal(v.s32, 2);
		assert_memory_equal(v.str, "hi", 2);
		assert_int_equal(ASN1_BITS(seq, v.ptr, v.len, v.unused), 1);
		assert_int_equal(v.len, 1);
		assert_int_equal(v.unused, 4);
		assert_int_equal(v.ptr[0], 0xf0);
		assert_int_equal(ASN1_TIME(seq, v.when), 1);
		assert_int_equal(v.when, 1);
	});
	});
	assert_fine(doc);

#undef ABSENT

	/* the plain ones fail the document, and assign nothing */
	memcpy(&v, &was, sizeof(v));
#define MISSING(macro, ...) do { \
	LOAD(doc, 0x05, 0x00); \
	assert_int_equal(macro(doc, __VA_ARGS__), 0); \
	assert_failed(doc, ASN1_E_MISSING, 0); \
	assert_memory_equal(&v, &was, sizeof(v)); \
} while (0)
	MISSING(ASN1_INT, v.s32);
	MISSING(ASN1_ENUM, v.en);
	MISSING(ASN1_BOOL, v.flag);
	MISSING(ASN1_TIME, v.when);
	MISSING(ASN1_BUF, ASN1_CTX_PRIM(0), v.ptr, v.len);
	MISSING(ASN1_OCTETS, v.ptr, v.len);
	MISSING(ASN1_BIGNUM, v.ptr, v.len);
	MISSING(ASN1_OID, v.ptr, v.len);
	MISSING(ASN1_STR, v.str, v.len);
	MISSING(ASN1_BITS, v.ptr, v.len, v.unused);
#undef MISSING

	/* malformed is not absent: _OPTIONAL fails for it, and assigns
	 * nothing either */
	LOAD(doc, 0x01, 0x01, 0x01);
	assert_int_equal(ASN1_BOOL_OPTIONAL(doc, v.flag), 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_memory_equal(&v, &was, sizeof(v));

	/* the target is evaluated once, and only for a value */
	LOAD(doc, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04, 0x05, 0x00);
	while (ASN1_INT_OPTIONAL(doc, ids[n++]))
		c++;
	assert_int_equal(c, 2);
	assert_int_equal(n, 2);
	assert_int_equal(ids[0], 3);
	assert_int_equal(ids[1], 4);
	assert_int_equal(ids[2], 9);

	/* a variable, and names a macro might have used itself */
	LOAD(doc, 0x02, 0x01, 0x03, 0x01, 0x01, 0xff);
	if (ASN1_INT(doc, val))
		ASN1_BOOL(doc, c);
	else
		val = 0;
	assert_int_equal(val, 3);
	assert_int_equal(c, 1);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);
}

/* what the tests below hold a document to */
#define E_VERSION	(ASN1_E_CALLER + 0)
#define E_ZERO		(ASN1_E_CALLER + 1)
#define E_ORDER		(ASN1_E_CALLER + 2)

static int
counted_cond(unsigned int *calls, int cond)
{
	++*calls;
	return cond;
}

static void
test_ensure(void **state)
{
	DOC(doc);
	unsigned int calls = 0, ran = 0, code = 0;
	int a = -1, b = -1, c = 1, r;

	(void)state;
	/* what holds is worth 1, is evaluated once and changes nothing */
	LOAD(doc, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02);
	VISIT_ASN1_DOC(doc, base, 8, {
	VISIT_ASN1_SEQ(doc, seq, {
		ASN1_INT(seq, a);
		r = ASN1_ENSURE(seq, counted_cond(&calls, a == 1), E_VERSION);
		assert_int_equal(r, 1);
		assert_ptr_equal(ASN1_PTR(seq), base + 5);
		ASN1_INT(seq, b);
		ASN1_ENSURE(seq, a < b, E_ORDER);
		/* a name a macro might have used itself */
		ASN1_ENSURE(seq, c == 1, E_VERSION);
	});
	/* of the document as of a run of it */
	ASN1_ENSURE(doc, a + b == 3, E_ORDER);
	});
	assert_int_equal(calls, 1);
	assert_fine(doc);

	/* what does not is the caller's reason, and the first one stays */
	VISIT_ASN1_DOC(doc, base, 8, {
	VISIT_ASN1_SEQ(doc, seq, {
		ASN1_INT(seq, a);
		r = ASN1_ENSURE(seq, a == 2, E_VERSION);
		assert_int_equal(r, 0);
		assert_failed(doc, E_VERSION, 5);
		/* nothing is read after it, and nothing else is checked */
		b = -1;
		assert_int_equal(ASN1_INT(seq, b), 0);
		assert_int_equal(b, -1);
		calls = 0;
		r = ASN1_ENSURE(seq, counted_cond(&calls, 0), E_ORDER);
		assert_int_equal(r, 0);
		/* one that would hold does not either */
		r = ASN1_ENSURE(seq, counted_cond(&calls, 1), E_ORDER);
		assert_int_equal(r, 0);
		assert_int_equal(calls, 0);
	});
	r = ASN1_ENSURE(doc, counted_cond(&calls, 1), E_ORDER);
	assert_int_equal(r, 0);
	assert_int_equal(calls, 0);
	});
	assert_failed(doc, E_VERSION, 5);

	/* an element that was missing or malformed is the reason, and what it
	 * should have set is not looked at */
	LOAD(doc, 0x05, 0x00);
	ASN1_INT(doc, a);
	ASN1_ENSURE(doc, counted_cond(&calls, 0), E_VERSION);
	assert_failed(doc, ASN1_E_MISSING, 0);
	LOAD(doc, 0x02, 0x02, 0x00, 0x01);
	ASN1_INT_OPTIONAL(doc, a);
	ASN1_ENSURE(doc, counted_cond(&calls, 0), E_VERSION);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_int_equal(calls, 0);

	/* one that may be absent is held to it by its default */
	LOAD(doc, 0x05, 0x00);
	a = 1;
	ASN1_INT_OPTIONAL(doc, a);
	assert_int_equal(ASN1_ENSURE(doc, a == 1, E_VERSION), 1);
	assert_int_equal(ASN1_ENSURE(doc, a == 2, E_VERSION), 0);
	assert_failed(doc, E_VERSION, 0);

	/* 0 is no reason: it does not let a document through */
	LOAD(doc, 0x05, 0x00);
	assert_int_equal(ASN1_ENSURE(doc, 0, 0), 0);
	assert_failed(doc, ASN1_E_REFUSED, 0);
	LOAD(doc, 0x05, 0x00);
	assert_int_equal(ASN1_ENSURE(doc, a == 2, code), 0);
	assert_failed(doc, ASN1_E_REFUSED, 0);

	/* a pointer and a mask are conditions, and not what it is worth */
	LOAD(doc, 0x05, 0x00);
	assert_int_equal(ASN1_ENSURE(doc, a & 0x1, E_ZERO), 1);
	assert_int_equal(ASN1_ENSURE(doc, base, E_ZERO), 1);
	assert_int_equal(ASN1_ENSURE(doc, (u64)1 << 40, E_ZERO), 1);
	assert_fine(doc);

	/* in a walk it ends the walk, and a walk of nothing checks nothing */
	LOAD(doc, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05);
	VISIT_ASN1_ARRAY(doc, ASN1_INTEGER, num, {
		ran++;
		ASN1_ENSURE(doc, ASN1_PTR(num)[0] != 0, E_ZERO);
	});
	assert_int_equal(ran, 2);
	assert_failed(doc, E_ZERO, 6);
	OPEN(doc, guard, 0);
	VISIT_ASN1_ARRAY(doc, ASN1_INTEGER, num, {
		ASN1_ENSURE(doc, 0, E_ZERO);
	});
	assert_fine(doc);

	/* a statement where one goes */
	if (a == 1)
		ASN1_ENSURE(doc, a == 1, E_VERSION);
	else
		ASN1_ENSURE(doc, a == 2, E_VERSION);
	assert_fine(doc);
}

/* the condition that goes last, in each of the macros and in both forms */
static void
test_condition(void **state)
{
	DOC(doc);
	const u8 *ptr = NULL;
	const char *str = NULL;
	size_t len = 0;
	unsigned int unused = 0, calls = 0, code = 0;
	int val = 0;
	s64 when = 0;

	(void)state;
/* @der read by @macro: taken when @yes holds, and with @no the document fails
 * at the element, with the code or for want of one, in front of which there
 * is a NULL for the place to be told from the beginning */
#define EACH(macro, yes, no, args, ...) do { \
	static const u8 der_[] = { 0x05, 0x00, __VA_ARGS__ }; \
	TAKEN(macro, der_, (ARGS args, yes)); \
	TAKEN(macro, der_, (ARGS args, yes, E_VERSION)); \
	TAKEN(macro##_OPTIONAL, der_, (ARGS args, yes)); \
	TAKEN(macro##_OPTIONAL, der_, (ARGS args, yes, E_VERSION)); \
	FAILS(macro, der_, ASN1_E_REFUSED, (ARGS args, no)); \
	FAILS(macro, der_, E_VERSION, (ARGS args, no, E_VERSION)); \
	FAILS(macro, der_, ASN1_E_REFUSED, (ARGS args, no, code)); \
	FAILS(macro##_OPTIONAL, der_, ASN1_E_REFUSED, (ARGS args, no)); \
	FAILS(macro##_OPTIONAL, der_, E_VERSION, (ARGS args, no, E_VERSION)); \
} while (0)
#define ARGS(...) __VA_ARGS__
#define CALL(macro, ...) macro(doc, __VA_ARGS__)
#define READ(macro, der, args) ({ \
	OPEN(doc, at_end(der, sizeof(der)), sizeof(der)); \
	VISIT_ASN1_NULL(doc, { }); \
	CALL(macro, ARGS args); \
})
#define TAKEN(macro, der, args) do { \
	assert_int_equal(READ(macro, der, args), 1); \
	assert_fine(doc); \
	assert_true(ASN1_DONE(doc)); \
} while (0)
#define FAILS(macro, der, why, args) do { \
	assert_int_equal(READ(macro, der, args), 0); \
	assert_failed(doc, why, 2); \
} while (0)
	EACH(ASN1_INT, val == 5, val > 5, (val), 0x02, 0x01, 0x05);
	EACH(ASN1_ENUM, val == 2, val < 2, (val), 0x0a, 0x01, 0x02);
	EACH(ASN1_BOOL, val, !val, (val), 0x01, 0x01, 0xff);
	EACH(ASN1_TIME, when == 1, when != 1, (when), 0x17, 0x0d, '7', '0',
	     '0', '1', '0', '1', '0', '0', '0', '0', '0', '1', 'Z');
	EACH(ASN1_BUF, len == 2 && ptr[1] == 2, len > 2,
	     (ASN1_CTX_PRIM(0), ptr, len), 0x80, 0x02, 0x01, 0x02);
	EACH(ASN1_OCTETS, len == 2 && ptr[1] == 2, len > 2, (ptr, len),
	     0x04, 0x02, 0x01, 0x02);
	EACH(ASN1_BIGNUM, len == 1 && ptr[0] == 0x80, len > 1, (ptr, len),
	     0x02, 0x02, 0x00, 0x80);
	EACH(ASN1_OID, ASN1_OID_IS(ptr, len, OID_COMMON_NAME),
	     ASN1_OID_IS(ptr, len, OID_COUNTRY), (ptr, len),
	     0x06, 0x03, 0x55, 0x04, 0x03);
	EACH(ASN1_STR, len == 2 && str[0] == 'h', str[0] == 'i', (str, len),
	     0x0c, 0x02, 'h', 'i');
	EACH(ASN1_BITS, len == 1 && unused == 4, !unused, (ptr, len, unused),
	     0x03, 0x02, 0x04, 0xf0);
#undef FAILS
#undef TAKEN
#undef READ
#undef CALL
#undef ARGS
#undef EACH

	/* it is for a value: not evaluated without one, whatever the reason,
	 * and once with one. A default is not held to it */
	LOAD(doc, 0x05, 0x00);
	val = 7;
	assert_int_equal(ASN1_INT_OPTIONAL(doc, val, counted_cond(&calls, 0),
	                                   E_VERSION), 0);
	assert_fine(doc);
	assert_int_equal(ASN1_INT(doc, val, counted_cond(&calls, 0),
	                          E_VERSION), 0);
	assert_failed(doc, ASN1_E_MISSING, 0);
	LOAD(doc, 0x02, 0x02, 0x00, 0x01);
	ASN1_INT(doc, val, counted_cond(&calls, 0), E_VERSION);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_int_equal(calls, 0);
	{
		u8 byte;

		LOAD(doc, 0x02, 0x02, 0x01, 0x00);
		ASN1_INT(doc, byte, counted_cond(&calls, 0), E_VERSION);
		assert_failed(doc, ASN1_E_RANGE, 0);
		assert_int_equal(calls, 0);
	}
	assert_int_equal(val, 7);
	LOAD(doc, 0x02, 0x01, 0x03);
	ASN1_INT(doc, val, counted_cond(&calls, val == 3), E_VERSION);
	assert_fine(doc);
	assert_int_equal(calls, 1);

	/* what fails ends the run: nothing after it is read */
	LOAD(doc, 0x30, 0x09, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04, 0x02, 0x01,
	          0x05);
	VISIT_ASN1_SEQ(doc, seq, {
		ASN1_INT(seq, val, val < 4, E_VERSION);
		ASN1_INT(seq, val, val < 4, E_ZERO);
		ASN1_INT(seq, val, val < 4, E_ORDER);
		assert_true(ASN1_DONE(seq));
	});
	assert_int_equal(val, 4);
	assert_failed(doc, E_ZERO, 5);

	/* of the run itself: the last one has to be the last */
	LOAD(doc, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04);
	ASN1_INT(doc, val, !ASN1_DONE(doc), E_ORDER);
	assert_fine(doc);
	ASN1_INT(doc, val, !ASN1_DONE(doc), E_ORDER);
	assert_failed(doc, E_ORDER, 3);
}

/* an Ecdsa-Sig-Value whose numbers are positive, which a BIGNUM is not by
 * itself: 0 is one */
static unsigned int
sig_check(const u8 *der, size_t len)
{
	struct asn1_doc doc;
	const u8 *r, *s;
	size_t r_len, s_len;

	VISIT_ASN1_DOC(doc, der, len, {
	VISIT_ASN1_SEQ(doc, seq, {
		ASN1_BIGNUM(seq, r, r_len);
		ASN1_BIGNUM(seq, s, s_len);
		/* not set by a signature that is not one, and not read then */
		ASN1_ENSURE(seq, r_len > 1 || r[0], E_ZERO);
		ASN1_ENSURE(seq, s_len > 1 || s[0], E_ZERO);
	});
	});
	return doc.err;
}

static void
test_ensure_sig(void **state)
{
	static const u8 zero_r[] = { 0x30, 6, 2, 1, 0, 2, 1, 5 };
	static const u8 zero_s[] = { 0x30, 6, 2, 1, 5, 2, 1, 0 };
	static const u8 minus[] = { 0x30, 6, 2, 1, 0xff, 2, 1, 5 };
	static const u8 no_s[] = { 0x30, 3, 2, 1, 5 };

	(void)state;
#define CHECK(der) sig_check(at_end(der, sizeof(der)), sizeof(der))
	assert_int_equal(CHECK(asn1_ecdsa_sig), 0);
	assert_int_equal(CHECK(zero_r), E_ZERO);
	assert_int_equal(CHECK(zero_s), E_ZERO);
	assert_int_equal(CHECK(minus), ASN1_E_VALUE);
	assert_int_equal(CHECK(no_s), ASN1_E_MISSING);
#undef CHECK
	for (size_t len = 0; len < sizeof(asn1_ecdsa_sig); len++)
		assert_int_equal(sig_check(at_end(asn1_ecdsa_sig, len), len),
		                 len ? ASN1_E_TRUNCATED : ASN1_E_MISSING);
}

/* ---- INTEGER ----------------------------------------------------------- */

static void
test_int(void **state)
{
	static const struct {
		u8 der[11];
		s64 want;
	} good[] = {
		{ { 0x02, 1, 0x00 }, 0 },
		{ { 0x02, 1, 0x01 }, 1 },
		{ { 0x02, 1, 0x7f }, 127 },
		{ { 0x02, 2, 0x00, 0x80 }, 128 },
		{ { 0x02, 2, 0x00, 0xff }, 255 },
		{ { 0x02, 2, 0x01, 0x00 }, 256 },
		{ { 0x02, 2, 0x7f, 0xff }, 32767 },
		{ { 0x02, 3, 0x00, 0x80, 0x00 }, 32768 },
		{ { 0x02, 3, 0x01, 0x00, 0x01 }, 65537 },
		{ { 0x02, 1, 0xff }, -1 },
		{ { 0x02, 1, 0x80 }, -128 },
		{ { 0x02, 2, 0xff, 0x7f }, -129 },
		{ { 0x02, 2, 0x80, 0x00 }, -32768 },
		{ { 0x02, 3, 0xff, 0x7f, 0xff }, -32769 },
		{ { 0x02, 4, 0x7f, 0xff, 0xff, 0xff }, INT32_MAX },
		{ { 0x02, 4, 0x80, 0x00, 0x00, 0x00 }, INT32_MIN },
		{ { 0x02, 5, 0x00, 0x80, 0x00, 0x00, 0x00 }, 2147483648ll },
		{ { 0x02, 8, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		  INT64_MAX },
		{ { 0x02, 8, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
		  INT64_MIN },
		{ { 0x02, 8, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef },
		  0x0123456789abcdefll },
	};
	static const struct {
		u8 der[12];
		unsigned int why;
	} bad[] = {
		{ { 0x02, 0 }, ASN1_E_VALUE },
		/* longer than the value needs */
		{ { 0x02, 2, 0x00, 0x00 }, ASN1_E_VALUE },
		{ { 0x02, 2, 0x00, 0x7f }, ASN1_E_VALUE },
		{ { 0x02, 2, 0xff, 0x80 }, ASN1_E_VALUE },
		{ { 0x02, 2, 0xff, 0xff }, ASN1_E_VALUE },
		{ { 0x02, 3, 0x00, 0x00, 0x80 }, ASN1_E_VALUE },
		{ { 0x02, 9, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		    0xff }, ASN1_E_VALUE },
		/* as short as it can be and too wide to hold: 2^63, -2^63-1 */
		{ { 0x02, 9, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		    0x00 }, ASN1_E_RANGE },
		{ { 0x02, 9, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		    0xff }, ASN1_E_RANGE },
		{ { 0x02, 9, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		    0x00 }, ASN1_E_RANGE },
	};
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;
	for (unsigned int i = 0; i < array_len(good); i++) {
		size_t len = 2 + good[i].der[1];

		OPEN(doc, at_end(good[i].der, len), len);
		r = VISIT_ASN1_INT_OPTIONAL(doc, n, {
			assert_int_equal(n, good[i].want);
			ran++;
		});
		assert_int_equal(r, 1);
		assert_true(ASN1_DONE(doc));
		assert_fine(doc);
	}
	assert_int_equal(ran, array_len(good));

	for (unsigned int i = 0; i < array_len(bad); i++) {
		size_t len = 2 + bad[i].der[1];

		OPEN(doc, at_end(bad[i].der, len), len);
		r = VISIT_ASN1_INT_OPTIONAL(doc, n, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, bad[i].why, 0);
		assert_true(ASN1_DONE(doc));
	}
	assert_int_equal(ran, array_len(good));

	/* every INTEGER of one byte and of two there is */
	for (unsigned int v = 0; v < 256; v++) {
		LOAD(doc, 0x02, 0x01, (u8)v);
		r = VISIT_ASN1_INT(doc, n, {
			assert_int_equal(n, (int8_t)v);
		});
		assert_int_equal(r, 1);
	}
	for (unsigned int v = 0; v < 65536; v++) {
		unsigned int hi = v >> 8, lo = v & 0xff;
		int padded = (hi == 0x00 && lo < 0x80) ||
		             (hi == 0xff && lo >= 0x80);

		LOAD(doc, 0x02, 0x02, (u8)hi, (u8)lo);
		r = VISIT_ASN1_INT_OPTIONAL(doc, n, {
			assert_int_equal(n, (int16_t)v);
		});
		assert_int_equal(r, !padded);
		assert_int_equal(ASN1_ERROR(doc),
		                 padded ? ASN1_E_VALUE : 0);
	}

	/* ENUMERATED is the same number under another tag, and neither
	 * visitor takes the other's */
	LOAD(doc, 0x0a, 0x01, 0x03, 0x02, 0x01, 0x04);
	r = VISIT_ASN1_INT_OPTIONAL(doc, n, { ran += 100; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_ENUM_OPTIONAL(doc, n, { assert_int_equal(n, 3); });
	assert_int_equal(r, 1);
	r = VISIT_ASN1_ENUM_OPTIONAL(doc, n, { ran += 100; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_INT(doc, n, { assert_int_equal(n, 4); });
	assert_int_equal(r, 1);
	assert_fine(doc);
	LOAD(doc, 0x0a, 0x02, 0x00, 0x01);
	r = VISIT_ASN1_ENUM_OPTIONAL(doc, n, { ran += 100; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_int_equal(ran, array_len(good));
}

static void
test_bignum(void **state)
{
	static const struct {
		u8 der[6];
		u8 want[3];
		size_t size;
	} good[] = {
		{ { 0x02, 1, 0x00 }, { 0x00 }, 1 },
		{ { 0x02, 1, 0x01 }, { 0x01 }, 1 },
		{ { 0x02, 1, 0x7f }, { 0x7f }, 1 },
		{ { 0x02, 2, 0x00, 0x80 }, { 0x80 }, 1 },
		{ { 0x02, 2, 0x00, 0xff }, { 0xff }, 1 },
		{ { 0x02, 2, 0x01, 0x00 }, { 0x01, 0x00 }, 2 },
		{ { 0x02, 3, 0x00, 0xff, 0x00 }, { 0xff, 0x00 }, 2 },
		{ { 0x02, 3, 0x7f, 0x00, 0x01 }, { 0x7f, 0x00, 0x01 }, 3 },
	};
	static const u8 bad[][5] = {
		{ 0x02, 0 },			/* no value at all      */
		{ 0x02, 1, 0x80 },		/* negative             */
		{ 0x02, 1, 0xff },
		{ 0x02, 2, 0x80, 0x00 },
		{ 0x02, 2, 0xff, 0x7f },
		{ 0x02, 2, 0x00, 0x00 },	/* longer than it needs */
		{ 0x02, 2, 0x00, 0x7f },
		{ 0x02, 3, 0x00, 0x00, 0x80 },
		{ 0x02, 2, 0xff, 0xff },
	};
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;
	for (unsigned int i = 0; i < array_len(good); i++) {
		size_t len = 2 + good[i].der[1];

		OPEN(doc, at_end(good[i].der, len), len);
		r = VISIT_ASN1_BIGNUM_OPTIONAL(doc, num, size, {
			assert_int_equal(size, good[i].size);
			assert_memory_equal(num, good[i].want, size);
			/* the magnitude is the tail of the contents */
			assert_ptr_equal(num + size, guard);
			ran++;
		});
		assert_int_equal(r, 1);
		assert_fine(doc);
	}
	for (unsigned int i = 0; i < array_len(bad); i++) {
		size_t len = 2 + bad[i][1];

		OPEN(doc, at_end(bad[i], len), len);
		r = VISIT_ASN1_BIGNUM_OPTIONAL(doc, num, size, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_VALUE, 0);
	}
	assert_int_equal(ran, array_len(good));

	/* any width: what an s64 cannot hold is what this is for */
	{
		u8 *p = room(4 + 513);

		memset(p, 0xa5, 4 + 513);
		memcpy(p, "\x02\x82\x02\x01\x00", 5);
		OPEN(doc, p, 4 + 513);
		r = VISIT_ASN1_INT_OPTIONAL(doc, n, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_RANGE, 0);
		OPEN(doc, p, 4 + 513);
		r = VISIT_ASN1_BIGNUM(doc, num, size, {
			assert_int_equal(size, 512);
			assert_ptr_equal(num, p + 5);
			assert_int_equal(num[0], 0xa5);
		});
		assert_int_equal(r, 1);
		assert_fine(doc);
	}

	/* the signature OpenSSL wrote: r has a zero in front, s has not */
	OPEN(doc, at_end(asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig)),
	     sizeof(asn1_ecdsa_sig));
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_BIGNUM(seq, num, size, {
			assert_int_equal(size, 32);
			assert_ptr_equal(num, base + 5);
			assert_memory_equal(num, "\xfd\x5d\x91\x67", 4);
			ran++;
		});
		VISIT_ASN1_BIGNUM(seq, num, size, {
			assert_int_equal(size, 32);
			assert_ptr_equal(num, base + 39);
			assert_memory_equal(num, "\x57\x08\x0c\xe2", 4);
			assert_memory_equal(num + 28, "\x4a\x2c\xb3\x3f", 4);
			ran++;
		});
		ASN1_END(seq);
	});
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);
	assert_int_equal(ran, array_len(good) + 2);
}

/* ---- the other scalars -------------------------------------------------- */

static void
test_bool_null(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;
	LOAD(doc, 0x01, 0x01, 0x00, 0x01, 0x01, 0xff);
	r = VISIT_ASN1_BOOL_OPTIONAL(doc, val, {
		assert_int_equal(val, 0);
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_BOOL_OPTIONAL(doc, val, {
		assert_int_equal(val, 1);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/* DER has one TRUE: every other byte is BER's */
	for (unsigned int v = 1; v < 255; v++) {
		LOAD(doc, 0x01, 0x01, (u8)v);
		r = VISIT_ASN1_BOOL_OPTIONAL(doc, val, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_VALUE, 0);
	}
	LOAD(doc, 0x01, 0x00);
	r = VISIT_ASN1_BOOL_OPTIONAL(doc, val, { ran += 100; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	LOAD(doc, 0x01, 0x02, 0xff, 0xff);
	r = VISIT_ASN1_BOOL_OPTIONAL(doc, val, { ran += 100; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_VALUE, 0);

	LOAD(doc, 0x05, 0x00);
	r = VISIT_ASN1_NULL_OPTIONAL(doc, { ran++; });
	assert_int_equal(r, 1);
	assert_fine(doc);
	/* with nothing to run it is still an expression */
	LOAD(doc, 0x05, 0x00);
	r = VISIT_ASN1_NULL_OPTIONAL(doc);
	assert_int_equal(r, 1);
	assert_true(ASN1_DONE(doc));
	LOAD(doc, 0x05, 0x01, 0x00);
	r = VISIT_ASN1_NULL_OPTIONAL(doc, { ran += 100; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_int_equal(ran, 3);
}

static void
test_bits(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* no bits */
	LOAD(doc, 0x03, 0x01, 0x00);
	r = VISIT_ASN1_BITS_OPTIONAL(doc, bits, size, unused, {
		assert_int_equal(size, 0);
		assert_int_equal(unused, 0);
		assert_ptr_equal(bits, guard);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_fine(doc);

	/* whole bytes: a key, a signature */
	LOAD(doc, 0x03, 0x03, 0x00, 0xa5, 0x5a);
	r = VISIT_ASN1_BITS_OPTIONAL(doc, bits, size, unused, {
		assert_int_equal(size, 2);
		assert_int_equal(unused, 0);
		assert_memory_equal(bits, "\xa5\x5a", 2);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_fine(doc);

	/* every count of unused bits, with those bits clear and then set */
	for (unsigned int u = 0; u < 256; u++) {
		for (unsigned int last = 0; last < 256; last++) {
			int ok = u <= 7 && !(last & ((1u << u) - 1));

			if (u > 7 && last > 2)
				break;
			LOAD(doc, 0x03, 0x03, (u8)u, 0xff, (u8)last);
			r = VISIT_ASN1_BITS_OPTIONAL(doc, bits, size, unused, {
				assert_int_equal(size, 2);
				assert_int_equal(unused, u);
				assert_int_equal(bits[1], last);
			});
			assert_int_equal(r, ok);
			assert_int_equal(ASN1_ERROR(doc),
			                 ok ? 0 : ASN1_E_VALUE);
		}
	}

	/* bits said to be unused in a string that has no byte to have them */
	for (unsigned int u = 1; u < 256; u++) {
		LOAD(doc, 0x03, 0x01, (u8)u);
		r = VISIT_ASN1_BITS_OPTIONAL(doc, bits, size, unused, {
			ran += 100;
		});
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_VALUE, 0);
	}
	/* and not even the count */
	LOAD(doc, 0x03, 0x00);
	r = VISIT_ASN1_BITS_OPTIONAL(doc, bits, size, unused, { ran += 100; });
	assert_int_equal(r, 0);
	assert_failed(doc, ASN1_E_VALUE, 0);
	assert_int_equal(ran, 2);
}

/* every length the comparison branches on, and every byte of each */
static void
test_same(void **state)
{
	u8 lit[48];

	(void)state;
	for (unsigned int i = 0; i < sizeof(lit); i++)
		lit[i] = (u8)(i * 29 + 3);

	for (size_t n = 0; n <= sizeof(lit); n++) {
		/* against the guard: a load past the @n bytes is a signal */
		u8 *a = room(n);

		memcpy(a, lit, n);
		assert_int_equal(asn1_same(a, (const char *)lit, n), 1);
		for (size_t i = 0; i < n; i++) {
			for (unsigned int bit = 0; bit < 8; bit++) {
				a[i] ^= (u8)(1u << bit);
				assert_int_equal(asn1_same(a, (const char *)lit,
				                           n), 0);
				a[i] ^= (u8)(1u << bit);
			}
		}
		assert_int_equal(asn1_same(a, (const char *)lit, n), 1);
	}
}

static void
test_oid(void **state)
{
	static const u8 bad[][6] = {
		{ 0x06, 0 },			/* no numbers           */
		{ 0x06, 1, 0x80 },		/* one that never ends  */
		{ 0x06, 2, 0x2a, 0x86 },
		{ 0x06, 3, 0x2a, 0x86, 0xc8 },
		{ 0x06, 2, 0x80, 0x01 },	/* a leading zero       */
		{ 0x06, 3, 0x2a, 0x80, 0x01 },
		{ 0x06, 4, 0x2a, 0x86, 0x48, 0x80 },
	};
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* ecdsa-with-SHA256, then 2.5.4.3, then 0.0 */
	LOAD(doc, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
	          0x06, 0x03, 0x55, 0x04, 0x03,
	          0x06, 0x01, 0x00);
	r = VISIT_ASN1_OID_OPTIONAL(doc, oid, size, {
		assert_int_equal(size, 8);
		assert_ptr_equal(oid, base + 2);
		assert_true(ASN1_OID_IS(oid, size, OID_ECDSA_SHA256));
		assert_false(ASN1_OID_IS(oid, size, OID_PRIME256V1));
		assert_false(ASN1_OID_IS(oid, size, OID_EC_PUBLIC_KEY));
		assert_false(ASN1_OID_IS(oid, size, OID_COMMON_NAME));
		/* the same arc for as long as either lasts is not the same */
		assert_false(ASN1_OID_IS(oid, size,
		                         "\x2a\x86\x48\xce\x3d\x04\x03"));
		assert_false(ASN1_OID_IS(oid, size,
		                         OID_ECDSA_SHA256 "\x01"));
		assert_false(ASN1_OID_IS(oid, size, "\x2a"));
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_OID_OPTIONAL(doc, oid, size, {
		assert_true(ASN1_OID_IS(oid, size, OID_COMMON_NAME));
		assert_false(ASN1_OID_IS(oid, size, OID_ORGANIZATION));
		assert_false(ASN1_OID_IS(oid, size, OID_ECDSA_SHA256));
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_OID_OPTIONAL(doc, oid, size, {
		assert_true(ASN1_OID_IS(oid, size, "\x00"));
		assert_false(ASN1_OID_IS(oid, size, "\x01"));
		assert_false(ASN1_OID_IS(oid, size, "\x00\x00"));
		ran++;
	});
	assert_int_equal(r, 1);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/* a number of 0x80 in the middle of one is not a leading zero */
	LOAD(doc, 0x06, 0x03, 0x81, 0x80, 0x01);
	r = VISIT_ASN1_OID_OPTIONAL(doc, oid, size, { ran++; });
	assert_int_equal(r, 1);
	assert_fine(doc);

	for (unsigned int i = 0; i < array_len(bad); i++) {
		size_t len = 2 + bad[i][1];

		OPEN(doc, at_end(bad[i], len), len);
		r = VISIT_ASN1_OID_OPTIONAL(doc, oid, size, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_VALUE, 0);
	}
	assert_int_equal(ran, 4);
}

static void
test_buf(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* OCTET STRING, an empty one, and [2] IMPLICIT over one */
	LOAD(doc, 0x04, 0x03, 0x01, 0x02, 0x03, 0x04, 0x00,
	          0x82, 0x04, 0xc0, 0x00, 0x02, 0x01);
	r = VISIT_ASN1_OCTETS_OPTIONAL(doc, buf, size, {
		assert_int_equal(size, 3);
		assert_memory_equal(buf, "\x01\x02\x03", 3);
		assert_ptr_equal(buf, base + 2);
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_OCTETS_OPTIONAL(doc, buf, size, {
		assert_int_equal(size, 0);
		assert_ptr_equal(buf, base + 7);
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_OCTETS_OPTIONAL(doc, buf, size, { ran += 100; });
	assert_int_equal(r, 0);
	r = VISIT_ASN1_BUF_OPTIONAL(doc, ASN1_CTX_PRIM(2), buf, size, {
		assert_int_equal(size, 4);
		assert_memory_equal(buf, "\xc0\x00\x02\x01", 4);
		assert_ptr_equal(buf + size, guard);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_fine(doc);

	/* as they are: an INTEGER that is not DER's is still its bytes, which
	 * is how a serial number somebody got wrong is read */
	LOAD(doc, 0x02, 0x03, 0x00, 0x00, 0x7f, 0x02, 0x01, 0x80);
	r = VISIT_ASN1_BUF_OPTIONAL(doc, ASN1_INTEGER, buf, size, {
		assert_int_equal(size, 3);
		assert_memory_equal(buf, "\x00\x00\x7f", 3);
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_BUF_OPTIONAL(doc, ASN1_INTEGER, buf, size, {
		assert_int_equal(size, 1);
		assert_int_equal(buf[0], 0x80);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_fine(doc);
	assert_int_equal(ran, 5);
}

static void
test_str(void **state)
{
	static const u8 taken[] = { ASN1_UTF8_STRING, ASN1_NUMERIC_STRING,
	                            ASN1_PRINTABLE_STRING, ASN1_T61_STRING,
	                            ASN1_IA5_STRING, ASN1_VISIBLE_STRING };
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;
	for (unsigned int t = 0; t < 256; t++) {
		int is = 0;

		for (unsigned int i = 0; i < array_len(taken); i++)
			is |= taken[i] == t;
		/* the last byte of the text is the last byte before the
		 * guard: nothing terminates it and nothing may look */
		LOAD(doc, (u8)t, 0x05, 'h', 'e', 'l', 'l', 'o');
		r = VISIT_ASN1_STR_OPTIONAL(doc, str, size, {
			assert_int_equal(size, 5);
			assert_memory_equal(str, "hello", 5);
			assert_ptr_equal(str + size, guard);
			ran++;
		});
		assert_int_equal(r, is);
		assert_int_equal(ASN1_LEFT(doc), is ? 0 : 7);
		assert_fine(doc);
	}
	assert_int_equal(ran, array_len(taken));
	assert_int_equal(ASN1_STR_TAGS, (1u << 12) | (1u << 18) | (1u << 19) |
	                                (1u << 20) | (1u << 22) | (1u << 26));

	/* an empty one, and bytes of no alphabet: they are not looked at */
	LOAD(doc, 0x0c, 0x00, 0x13, 0x03, 0x00, 0xff, 0x80);
	r = VISIT_ASN1_STR_OPTIONAL(doc, str, size, {
		assert_int_equal(size, 0);
		ran++;
	});
	assert_int_equal(r, 1);
	r = VISIT_ASN1_STR(doc, str, size, {
		assert_int_equal(size, 3);
		assert_memory_equal(str, "\x00\xff\x80", 3);
		ran++;
	});
	assert_int_equal(r, 1);
	assert_fine(doc);
	assert_int_equal(ran, array_len(taken) + 2);
}

/* ---- time -------------------------------------------------------------- */

static void
test_time(void **state)
{
	static const struct {
		unsigned int tag;
		const char *text;
		s64 want;
	} good[] = {
		{ ASN1_UTC_TIME, "700101000000Z", 0 },
		{ ASN1_UTC_TIME, "700101000001Z", 1 },
		{ ASN1_UTC_TIME, "691231235959Z", -1 },		/* 1969 */
		{ ASN1_UTC_TIME, "260101000000Z", 1767225600 },
		{ ASN1_UTC_TIME, "491231235959Z", 2524607999ll },
		/* 50 is where the last century starts */
		{ ASN1_UTC_TIME, "500101000000Z", -631152000 },
		{ ASN1_UTC_TIME, "991231235959Z", 946684799 },
		{ ASN1_UTC_TIME, "000101000000Z", 946684800 },
		{ ASN1_UTC_TIME, "000229120000Z", 951825600 },
		{ ASN1_UTC_TIME, "240229235959Z", 1709251199 },
		{ ASN1_GENERALIZED_TIME, "19700101000000Z", 0 },
		{ ASN1_GENERALIZED_TIME, "19691231235959Z", -1 },
		{ ASN1_GENERALIZED_TIME, "20500101000000Z", 2524608000ll },
		{ ASN1_GENERALIZED_TIME, "20380119031408Z", 2147483648ll },
		{ ASN1_GENERALIZED_TIME, "19011213204552Z", -2147483648ll },
		{ ASN1_GENERALIZED_TIME, "20000229000000Z", 951782400 },
		{ ASN1_GENERALIZED_TIME, "24000229000000Z", 13574563200ll },
		{ ASN1_GENERALIZED_TIME, "99991231235959Z", 253402300799ll },
		{ ASN1_GENERALIZED_TIME, "00000101000000Z", -62167219200ll },
		{ ASN1_GENERALIZED_TIME, "00000229000000Z", -62162121600ll },
		{ ASN1_GENERALIZED_TIME, "00010101000000Z", -62135596800ll },
	};
	static const struct {
		unsigned int tag;
		const char *text;
	} bad[] = {
		{ ASN1_UTC_TIME, "" },
		{ ASN1_UTC_TIME, "Z" },
		/* forms BER has and DER has not */
		{ ASN1_UTC_TIME, "2601010000Z" },		/* no seconds */
		{ ASN1_UTC_TIME, "260101000000+0100" },		/* an offset  */
		{ ASN1_UTC_TIME, "260101000000" },		/* local      */
		{ ASN1_UTC_TIME, "260101000000z" },
		{ ASN1_UTC_TIME, "20260101000000Z" },		/* four digit */
		{ ASN1_GENERALIZED_TIME, "260101000000Z" },	/* and two    */
		{ ASN1_GENERALIZED_TIME, "20260101000000.5Z" },
		{ ASN1_GENERALIZED_TIME, "20260101000000.Z" },
		{ ASN1_GENERALIZED_TIME, "20260101000000" },
		{ ASN1_GENERALIZED_TIME, "202601010000Z" },
		{ ASN1_GENERALIZED_TIME, "20260101000000+0000" },
		{ ASN1_GENERALIZED_TIME, "2026010100000Z0" },
		/* dates the calendar has not */
		{ ASN1_UTC_TIME, "260001000000Z" },
		{ ASN1_UTC_TIME, "261301000000Z" },
		{ ASN1_UTC_TIME, "260100000000Z" },
		{ ASN1_UTC_TIME, "260132000000Z" },
		{ ASN1_UTC_TIME, "260431000000Z" },
		{ ASN1_UTC_TIME, "260229000000Z" },
		{ ASN1_UTC_TIME, "240230000000Z" },
		{ ASN1_GENERALIZED_TIME, "21000229000000Z" },
		{ ASN1_GENERALIZED_TIME, "19000229000000Z" },
		{ ASN1_GENERALIZED_TIME, "20230229000000Z" },
		/* times the clock has not */
		{ ASN1_UTC_TIME, "260101240000Z" },
		{ ASN1_UTC_TIME, "260101006000Z" },
		{ ASN1_UTC_TIME, "260101000060Z" },
		{ ASN1_GENERALIZED_TIME, "20161231235960Z" },
		/* what is not a digit, in every field */
		{ ASN1_UTC_TIME, "x60101000000Z" },
		{ ASN1_UTC_TIME, "2x0101000000Z" },
		{ ASN1_UTC_TIME, "26 101000000Z" },
		{ ASN1_UTC_TIME, "260/01000000Z" },
		{ ASN1_UTC_TIME, "2601:1000000Z" },
		{ ASN1_UTC_TIME, "26010-000000Z" },
		{ ASN1_UTC_TIME, "260101+00000Z" },
		{ ASN1_UTC_TIME, "2601010a0000Z" },
		{ ASN1_UTC_TIME, "26010100.000Z" },
		{ ASN1_UTC_TIME, "260101000 00Z" },
		{ ASN1_UTC_TIME, "2601010000-1Z" },
		{ ASN1_UTC_TIME, "26010100000\tZ" },
		{ ASN1_GENERALIZED_TIME, "+0260101000000Z" },
		{ ASN1_GENERALIZED_TIME, "2 260101000000Z" },
		{ ASN1_GENERALIZED_TIME, "20x60101000000Z" },
		{ ASN1_GENERALIZED_TIME, "202:0101000000Z" },
		{ ASN1_GENERALIZED_TIME, "-0010101000000Z" },
	};
	DOC(doc);
	unsigned int ran = 0;
	u8 der[40];
	int r;

	(void)state;
	for (unsigned int i = 0; i < array_len(good); i++) {
		size_t n = strlen(good[i].text);
		s64 when = 0x5a5a;

		der[0] = (u8)good[i].tag;
		der[1] = (u8)n;
		memcpy(der + 2, good[i].text, n);
		OPEN(doc, at_end(der, 2 + n), 2 + n);
		r = VISIT_ASN1_TIME_OPTIONAL(doc, t, {
			assert_int_equal(t, good[i].want);
			ran++;
		});
		assert_int_equal(r, 1);
		assert_true(ASN1_DONE(doc));
		assert_fine(doc);

		/* the function the visitor calls, with the text at the guard */
		assert_int_equal(asn1_time(good[i].tag, base + 2, n, &when), 0);
		assert_int_equal(when, good[i].want);
	}
	assert_int_equal(ran, array_len(good));

	for (unsigned int i = 0; i < array_len(bad); i++) {
		size_t n = strlen(bad[i].text);
		s64 when = 0x5a5a;

		der[0] = (u8)bad[i].tag;
		der[1] = (u8)n;
		memcpy(der + 2, bad[i].text, n);
		OPEN(doc, at_end(der, 2 + n), 2 + n);
		r = VISIT_ASN1_TIME_OPTIONAL(doc, t, { ran += 100; });
		assert_int_equal(r, 0);
		assert_failed(doc, ASN1_E_VALUE, 0);
		assert_int_equal(asn1_time(bad[i].tag, base + 2, n, &when), -1);
		assert_int_equal(when, 0x5a5a);
	}

	/* a time is one of the two types and no other */
	assert_int_equal(asn1_time(ASN1_UTF8_STRING,
	                           (const u8 *)"260101000000Z", 13,
	                           &(s64){ 0 }), -1);
	LOAD(doc, 0x0c, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0',
	          '0', '0', 'Z');
	r = VISIT_ASN1_TIME_OPTIONAL(doc, t, { ran += 100; });
	assert_int_equal(r, 0);
	assert_fine(doc);
	assert_int_equal(ran, array_len(good));
}

/*
 * The calendar against the C library's, from year 1 to year 9999 in steps
 * that land on every month, weekday and time of day, and through every day
 * of the two centuries a UTCTime can say.
 */
static void
test_time_against_libc(void **state)
{
	char text[32];
	unsigned long n = 0;
	struct tm tm;

	(void)state;
	for (s64 t = -62135596800ll; t <= 253402300799ll;
	     t += 86400 * 97 + 3607) {
		time_t tt = (time_t)t;
		s64 when = 0;

		if (sizeof(time_t) < 8)
			break;
		assert_non_null(gmtime_r(&tt, &tm));
		snprintf(text, sizeof(text), "%04d%02d%02d%02d%02d%02dZ",
		         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
		         tm.tm_hour, tm.tm_min, tm.tm_sec);
		assert_int_equal(asn1_time(ASN1_GENERALIZED_TIME,
		                           (const u8 *)text, 15, &when), 0);
		assert_int_equal(when, t);
		n++;
	}
	/* 1950-01-01 to 2049-12-31, a day and an odd second at a time */
	for (s64 t = -631152000; t < 2524608000ll; t += 86400 + 61) {
		time_t tt = (time_t)t;
		s64 when = 0;

		if (sizeof(time_t) < 8 && t > INT32_MAX)
			break;
		assert_non_null(gmtime_r(&tt, &tm));
		snprintf(text, sizeof(text), "%02d%02d%02d%02d%02d%02dZ",
		         tm.tm_year % 100, tm.tm_mon + 1, tm.tm_mday,
		         tm.tm_hour, tm.tm_min, tm.tm_sec);
		assert_int_equal(asn1_time(ASN1_UTC_TIME, (const u8 *)text, 13,
		                           &when), 0);
		assert_int_equal(when, t);
		n++;
	}
	assert_true(n > 30000 || sizeof(time_t) < 8);
}

/* ---- lists ------------------------------------------------------------- */

static void
test_array(void **state)
{
	DOC(doc);
	unsigned int ran = 0, sum = 0;

	(void)state;

	/* SEQUENCE { SEQUENCE { INTEGER i } x 4, NULL, SEQUENCE { } } */
	LOAD(doc, 0x30, 0x18,
	          0x30, 0x03, 0x02, 0x01, 0x01,
	          0x30, 0x03, 0x02, 0x01, 0x02,
	          0x30, 0x03, 0x02, 0x01, 0x03,
	          0x30, 0x03, 0x02, 0x01, 0x04,
	          0x05, 0x00,
	          0x30, 0x00);
	VISIT_ASN1_SEQ(doc, list, {
		VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
			VISIT_ASN1_INT(item, n, { sum += (unsigned int)n; });
			ASN1_END(item);
			ran++;
		});
		/* it stops at what is not one, and leaves it there */
		assert_int_equal(ASN1_TAG(list), ASN1_NULL);
		assert_ptr_equal(ASN1_PTR(list), base + 22);
		/* a list of none is a list */
		VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, { ran += 100; });
		VISIT_ASN1_ARRAY(list, ASN1_SET, item, { ran += 100; });
		VISIT_ASN1_NULL(list, { });
		VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
			assert_true(ASN1_DONE(item));
			ran += 10;
		});
		ASN1_END(list);
	});
	assert_int_equal(ran, 14);
	assert_int_equal(sum, 10);
	assert_fine(doc);

	/* break and continue are the walk's */
	OPEN(doc, base, 26);
	ran = sum = 0;
	VISIT_ASN1_SEQ(doc, list, {
		VISIT_ASN1_ARRAY(list, ASN1_SEQUENCE, item, {
			ran++;
			if (ran == 2) {
				ASN1_SKIP_REST(item);
				continue;
			}
			if (ran == 4)
				break;
			VISIT_ASN1_INT(item, n, { sum += (unsigned int)n; });
		});
		/* the one it broke out of was taken; the rest was not */
		assert_int_equal(ASN1_TAG(list), ASN1_NULL);
		ASN1_SKIP_REST(list);
	});
	assert_int_equal(ran, 4);
	assert_int_equal(sum, 1 + 3);
	assert_fine(doc);

	/* an element of the list that is not DER ends the walk and fails */
	LOAD(doc, 0x30, 0x03, 0x02, 0x01, 0x01,
	          0x30, 0x7f, 0x02, 0x01, 0x02,
	          0x30, 0x03, 0x02, 0x01, 0x03);
	ran = 0;
	VISIT_ASN1_ARRAY(doc, ASN1_SEQUENCE, item, {
		ASN1_SKIP_REST(item);
		ran++;
	});
	assert_int_equal(ran, 1);
	assert_failed(doc, ASN1_E_TRUNCATED, 5);
	assert_true(ASN1_DONE(doc));

	/* the tag is evaluated once */
	LOAD(doc, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00);
	ran = sum = 0;
	VISIT_ASN1_ARRAY(doc, (sum++, ASN1_NULL), item, { ran++; });
	assert_int_equal(ran, 3);
	assert_int_equal(sum, 1);
}

static void
test_each(void **state)
{
	static const u8 want[] = { 0x02, 0x04, 0x30, 0x82, 0xa1, 0x05 };
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;
	LOAD(doc, 0x02, 0x01, 0x07,
	          0x04, 0x02, 0xaa, 0xbb,
	          0x30, 0x03, 0x02, 0x01, 0x09,
	          0x82, 0x01, 0x7f,
	          0xa1, 0x02, 0x05, 0x00,
	          0x05, 0x00);
	VISIT_ASN1_EACH(doc, tag, obj, {
		assert_true(ran < array_len(want));
		assert_int_equal(tag, want[ran]);
		if (tag == ASN1_SEQUENCE)
			VISIT_ASN1_INT(obj, n, { assert_int_equal(n, 9); });
		else if (tag == ASN1_CTX(1))
			VISIT_ASN1_NULL(obj, { });
		else if (tag == ASN1_OCTET_STRING)
			assert_int_equal(ASN1_LEFT(obj), 2);
		ran++;
	});
	assert_int_equal(ran, array_len(want));
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/* one at a time, and stepping over */
	OPEN(doc, base, 21);
	r = VISIT_ASN1_ANY_OPTIONAL(doc, tag, obj, {
		assert_int_equal(tag, ASN1_INTEGER);
		assert_int_equal(ASN1_LEFT(obj), 1);
		assert_int_equal(*ASN1_PTR(obj), 7);
	});
	assert_int_equal(r, 1);
	assert_int_equal(ASN1_SKIP(doc), 1);
	assert_int_equal(ASN1_TAG(doc), ASN1_SEQUENCE);
	assert_int_equal(ASN1_SKIP(doc), 1);
	assert_int_equal(ASN1_SKIP(doc), 1);
	assert_int_equal(ASN1_SKIP(doc), 1);
	assert_int_equal(ASN1_TAG(doc), ASN1_NULL);
	assert_int_equal(ASN1_SKIP(doc), 1);
	assert_int_equal(ASN1_SKIP(doc), 0);
	r = VISIT_ASN1_ANY_OPTIONAL(doc, tag, obj, { ran += 100; });
	assert_int_equal(r, 0);
	assert_fine(doc);

	/* break leaves the rest; a bad element ends it */
	OPEN(doc, base, 21);
	ran = 0;
	VISIT_ASN1_EACH(doc, tag, obj, {
		if (++ran == 2)
			break;
	});
	assert_int_equal(ASN1_TAG(doc), ASN1_SEQUENCE);
	LOAD(doc, 0x05, 0x00, 0x1f, 0x01, 0x00, 0x05, 0x00);
	ran = 0;
	VISIT_ASN1_EACH(doc, tag, obj, { ran++; });
	assert_int_equal(ran, 1);
	assert_failed(doc, ASN1_E_TAG, 2);
	/* zero bytes after a document are not elements of it */
	LOAD(doc, 0x05, 0x00, 0x00, 0x00);
	ran = 0;
	VISIT_ASN1_EACH(doc, tag, obj, { ran++; });
	assert_int_equal(ran, 1);
	assert_failed(doc, ASN1_E_TAG, 2);
}

/* ---- failing ----------------------------------------------------------- */

static void
test_end_and_fail(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	int r;

	(void)state;

	/* a member more than the schema has */
	LOAD(doc, 0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_INT(seq, n, { ran++; });
		assert_int_equal(ASN1_END(seq), 0);
		assert_true(ASN1_DONE(seq));
		/* once failed there is nothing left to be wrong */
		assert_int_equal(ASN1_END(seq), 1);
	});
	assert_failed(doc, ASN1_E_TRAILING, 5);

	/* the caller's own objection, which is to DER that is DER */
	LOAD(doc, 0x30, 0x03, 0x02, 0x01, 0x05, 0x05, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_INT(seq, n, {
			if (n != 3)
				ASN1_FAIL(seq);
		});
		assert_true(ASN1_DONE(seq));
	});
	assert_failed(doc, ASN1_E_REFUSED, 5);
	/* the document goes on being read, to no effect on the verdict */
	r = VISIT_ASN1_NULL(doc, { ran++; });
	assert_int_equal(r, 1);
	assert_int_equal(ASN1_END(doc), 1);
	assert_failed(doc, ASN1_E_REFUSED, 5);
	assert_int_equal(ran, 2);

	/* the first failure of several, whichever run each was in */
	LOAD(doc, 0x30, 0x04, 0x01, 0x01, 0x07, 0x00,
	          0x30, 0x02, 0x02, 0x00,
	          0x05, 0x01, 0x00);
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_BOOL_OPTIONAL(seq, flag, { ran += 100; });
	});
	assert_failed(doc, ASN1_E_VALUE, 2);
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_INT_OPTIONAL(seq, n, { ran += 100; });
	});
	VISIT_ASN1_NULL_OPTIONAL(doc, { ran += 100; });
	VISIT_ASN1_NULL(doc, { ran += 100; });
	ASN1_FAIL(doc);
	assert_failed(doc, ASN1_E_VALUE, 2);
	assert_int_equal(ran, 2);

	/* a new document starts clean in the same variables */
	LOAD(doc, 0x05, 0x00);
	assert_fine(doc);
	VISIT_ASN1_NULL(doc, { ran++; });
	assert_int_equal(ASN1_END(doc), 1);
	assert_fine(doc);
	assert_int_equal(ran, 3);
}

/* ---- DER inside a value ------------------------------------------------- */

struct rsa_seen {
	const u8 *n;
	size_t n_len;
	s64 e;
	unsigned int alg, null;
};

/* a helper that is handed a run, as a parser split across functions is */
static void
visit_rsa_key(struct asn1 *key, struct rsa_seen *seen)
{
	VISIT_ASN1_SEQ(*key, seq, {
		VISIT_ASN1_BIGNUM(seq, num, size, {
			seen->n = num;
			seen->n_len = size;
		});
		VISIT_ASN1_INT(seq, n, { seen->e = n; });
	});
	ASN1_END(*key);
}

static void
test_val(void **state)
{
	struct rsa_seen seen = { 0 };
	DOC(doc);
	unsigned int ran = 0;

	(void)state;

	/* SubjectPublicKeyInfo: the RSAPublicKey is DER in a BIT STRING */
	OPEN(doc, at_end(asn1_rsa_spki, sizeof(asn1_rsa_spki)),
	     sizeof(asn1_rsa_spki));
	VISIT_ASN1_SEQ(doc, spki, {
		VISIT_ASN1_SEQ(spki, alg, {
			VISIT_ASN1_OID(alg, oid, size, {
				seen.alg = ASN1_OID_IS(oid, size,
				                       OID_RSA_ENCRYPTION);
			});
			VISIT_ASN1_NULL(alg, { seen.null = 1; });
		});
		VISIT_ASN1_BITS(spki, bits, size, unused, {
			assert_int_equal(unused, 0);
			assert_int_equal(size, 270);
			VISIT_ASN1_DER(spki, key, bits, size, {
				visit_rsa_key(&key, &seen);
			});
		});
	});
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);
	assert_int_equal(seen.alg, 1);
	assert_int_equal(seen.null, 1);
	assert_int_equal(seen.e, 65537);
	assert_int_equal(seen.n_len, 256);
	assert_ptr_equal(seen.n, base + 33);
	assert_int_equal(seen.n[0], 0xb1);
	assert_int_equal(seen.n[1], 0xd4);
	/* the exponent is the last thing in the document */
	assert_memory_equal(guard - 5, "\x02\x03\x01\x00\x01", 5);

	/* what is wrong in there is wrong with the document */
	LOAD(doc, 0x03, 0x06, 0x00, 0x30, 0x03, 0x02, 0x01, 0x80);
	VISIT_ASN1_BITS(doc, bits, size, unused, {
		/* called what the run it came out of is called */
		VISIT_ASN1_DER(doc, doc, bits, size, {
			visit_rsa_key(&doc, &seen);
		});
		ran++;
	});
	assert_int_equal(ran, 1);
	assert_failed(doc, ASN1_E_VALUE, 5);

	/* a run of nothing, in a value of nothing */
	LOAD(doc, 0x04, 0x00);
	VISIT_ASN1_OCTETS(doc, buf, size, {
		VISIT_ASN1_DER(doc, key, buf, size, {
			assert_true(ASN1_DONE(key));
			assert_int_equal(ASN1_SKIP(key), 0);
			ran++;
		});
	});
	assert_fine(doc);
	assert_int_equal(ran, 2);
}

/* ---- names ------------------------------------------------------------- */

static int
first_int(const u8 *der, size_t len)
{
	DOC(doc);

	OPEN(doc, der, len);
	VISIT_ASN1_SEQ_OPTIONAL(doc, seq, {
		VISIT_ASN1_ARRAY(seq, ASN1_SEQUENCE, item, {
			VISIT_ASN1_INT_OPTIONAL(item, n, {
				/* out of three blocks and a loop at once */
				return (int)n;
			});
		});
	});
	return -1;
}

/*
 * The visitors are macros around the caller's code, so what they declare
 * must not be able to meet what the caller declared: every name a parser
 * reaches for, used inside blocks and as the names asked for.
 */
static void
test_names(void **state)
{
	DOC(doc);
	/* what the visitors' own code calls things */
	int c = 1, p = 2, e = 3, v = 4, n = 5, i = 6, k = 7, t = 8, x = 9;
	int at = 10, err = 11, tag = 12, obj = 13, cur = 14, out = 15;
	int left = 16, why = 17, buf = 18, size = 19, num = 20, val = 21;
	int ran = 0, r;

	(void)state;

	/* SEQUENCE { SEQUENCE { SEQUENCE { SEQUENCE { INTEGER 42 } } } } */
	LOAD(doc, 0x30, 0x09, 0x30, 0x07, 0x30, 0x05, 0x30, 0x03,
	          0x02, 0x01, 0x2a);

	/* a visitor nested in itself four deep, every element called what
	 * its parent is called */
	r = VISIT_ASN1_SEQ_OPTIONAL(doc, doc, {
		r = VISIT_ASN1_SEQ_OPTIONAL(doc, doc, {
			r = VISIT_ASN1_SEQ_OPTIONAL(doc, doc, {
				r = VISIT_ASN1_SEQ_OPTIONAL(doc, doc, {
					r = VISIT_ASN1_INT_OPTIONAL(doc, doc, {
						ran = (int)doc;
					});
					assert_int_equal(r, 1);
				});
				assert_int_equal(r, 1);
				/* each level has its own again */
				assert_true(ASN1_DONE(doc));
			});
			assert_int_equal(r, 1);
		});
		assert_int_equal(r, 1);
	});
	assert_int_equal(r, 1);
	assert_int_equal(ran, 42);
	assert_true(ASN1_DONE(doc));
	assert_fine(doc);

	/* the caller's variables are the caller's inside every block */
	OPEN(doc, base, 11);
	VISIT_ASN1_EACH(doc, a1, o1, {
	VISIT_ASN1_ANY_OPTIONAL(o1, a2, o2, {
	VISIT_ASN1_ARRAY(o2, ASN1_SEQUENCE, o3, {
	VISIT_ASN1_OPTIONAL(o3, ASN1_SEQUENCE, o4, {
	VISIT_ASN1_BUF_OPTIONAL(o4, ASN1_INTEGER, b5, s5, {
		ran = c + p + e + v + n + i + k + t + x + at + err + tag +
		      obj + cur + out + left + why + buf + size + num + val +
		      (int)s5 + b5[0] + (int)a1 + (int)a2;
	});
	});
	});
	});
	});
	assert_int_equal(ran, 231 + 1 + 42 + 0x30 + 0x30);

	/* and they can be the names asked for, shadowing as any block does */
	LOAD(doc, 0x30, 0x0b, 0x02, 0x01, 0x07, 0x04, 0x01, 0x08,
	          0x03, 0x03, 0x04, 0xf0, 0xf0);
	VISIT_ASN1_SEQ_OPTIONAL(doc, c, {
		VISIT_ASN1_INT_OPTIONAL(c, p, { ran = (int)p; });
		VISIT_ASN1_OCTETS_OPTIONAL(c, e, v, { ran += e[0] + (int)v; });
		VISIT_ASN1_BITS_OPTIONAL(c, buf, size, tag, {
			ran += (int)size + (int)tag + buf[0];
		});
	});
	assert_int_equal(ran, 7 + 8 + 1 + 2 + 4 + 0xf0);
	assert_int_equal(c + p + e + v + buf + size + tag, 1 + 2 + 3 + 4 +
	                 18 + 19 + 12);

	/* a comma in a block is a comma */
	LOAD(doc, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04);
	VISIT_ASN1_INT_OPTIONAL(doc, first, {
		int a = (int)first, b = 2;
		int both[] = { a, b };

		ran = both[0] * 10 + both[1], ran += 100;
	});
	assert_int_equal(ran, 132);
	/* a block that is one statement, and a visitor under an if */
	if (ran == 132)
		VISIT_ASN1_INT_OPTIONAL(doc, second, ran = (int)second);
	else
		VISIT_ASN1_INT_OPTIONAL(doc, second, ran = -1);
	assert_int_equal(ran, 4);
	assert_true(ASN1_DONE(doc));

	/* a visitor is an expression wherever one goes */
	LOAD(doc, 0x05, 0x00, 0x05, 0x00, 0x02, 0x01, 0x09);
	ran = 0;
	while (VISIT_ASN1_NULL_OPTIONAL(doc, { ran++; }))
		ran += 10;
	assert_int_equal(ran, 22);
	ran = VISIT_ASN1_NULL_OPTIONAL(doc, { }) ? 1 :
	      VISIT_ASN1_INT_OPTIONAL(doc, second, { }) ? 2 : 3;
	assert_int_equal(ran, 2);

	/* return leaves all of it */
	LOAD(doc, 0x30, 0x0c, 0x30, 0x00, 0x30, 0x03, 0x02, 0x01, 0x11,
	          0x30, 0x03, 0x02, 0x01, 0x12);
	assert_int_equal(first_int(base, 14), 0x11);
	assert_int_equal(first_int(base, 0), -1);

	/* the run is evaluated once */
	{
		struct asn1 runs[2];
		unsigned int which = 0;

		LOAD(doc, 0x05, 0x00, 0x05, 0x00);
		runs[0] = runs[1] = doc.cur;
		r = VISIT_ASN1_NULL_OPTIONAL(runs[which++], { });
		assert_int_equal(r, 1);
		assert_int_equal(which, 1);
		assert_int_equal(ASN1_LEFT(runs[0]), 2);
		assert_int_equal(ASN1_LEFT(runs[1]), 4);
		VISIT_ASN1_EACH(runs[which++], a, o, { });
		assert_int_equal(which, 2);
		assert_true(ASN1_DONE(runs[1]));
		assert_int_equal(ASN1_SKIP(runs[--which]), 0);
		assert_int_equal(ASN1_END(runs[--which]), 0);
		assert_int_equal(which, 0);
	}
}

/* ---- a certificate ------------------------------------------------------ */

enum { EXT_OTHER, EXT_KEY_USAGE, EXT_SUBJECT_ALT_NAME, EXT_BASIC_CONSTRAINTS,
       EXT_SUBJECT_KEY_ID };

struct name_seen {
	const char *c, *o, *cn;
	size_t c_len, o_len, cn_len;
	unsigned int c_tag, o_tag, cn_tag, rdns, other;
};

struct cert_seen {
	const u8 *tbs, *serial, *key, *sig, *ski, *ip;
	size_t tbs_len, serial_len, key_len, sig_len, ski_len, ip_len;
	struct name_seen issuer, subject;
	const char *dns[4];
	size_t dns_len[4];
	s64 version, not_before, not_after, pathlen;
	unsigned int sigalg, keyalg, curve, outer, key_unused, sig_unused;
	unsigned int ca, usage, usage_unused, ndns, exts, critical, unknown;
};

/* Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY } */
static void
visit_name(struct asn1 *name, struct name_seen *seen)
{
	VISIT_ASN1_ARRAY(*name, ASN1_SET, rdn, {
		seen->rdns++;
		VISIT_ASN1_ARRAY(rdn, ASN1_SEQUENCE, atv, {
			const char **text = NULL;
			size_t *len = NULL;
			unsigned int *type = NULL;

			VISIT_ASN1_OID(atv, oid, size, {
				if (ASN1_OID_IS(oid, size, OID_COUNTRY)) {
					text = &seen->c;
					len = &seen->c_len;
					type = &seen->c_tag;
				} else if (ASN1_OID_IS(oid, size,
				                       OID_ORGANIZATION)) {
					text = &seen->o;
					len = &seen->o_len;
					type = &seen->o_tag;
				} else if (ASN1_OID_IS(oid, size,
				                       OID_COMMON_NAME)) {
					text = &seen->cn;
					len = &seen->cn_len;
					type = &seen->cn_tag;
				} else {
					seen->other++;
				}
			});
			if (text) {
				*type = (unsigned int)ASN1_TAG(atv);
				VISIT_ASN1_STR(atv, str, size, {
					*text = str;
					*len = size;
				});
			} else {
				/* a value of a type that is not ours to read */
				ASN1_SKIP_REST(atv);
			}
		});
	});
}

static unsigned int
ext_kind(const u8 *oid, size_t size)
{
	if (ASN1_OID_IS(oid, size, OID_BASIC_CONSTRAINTS))
		return EXT_BASIC_CONSTRAINTS;
	if (ASN1_OID_IS(oid, size, OID_KEY_USAGE))
		return EXT_KEY_USAGE;
	if (ASN1_OID_IS(oid, size, OID_SUBJECT_ALT_NAME))
		return EXT_SUBJECT_ALT_NAME;
	if (ASN1_OID_IS(oid, size, OID_SUBJECT_KEY_ID))
		return EXT_SUBJECT_KEY_ID;
	return EXT_OTHER;
}

static void
visit_extension(struct asn1 *ext, struct cert_seen *seen)
{
	unsigned int kind = EXT_OTHER;

	seen->exts++;
	VISIT_ASN1_OID(*ext, oid, size, { kind = ext_kind(oid, size); });
	VISIT_ASN1_BOOL_OPTIONAL(*ext, critical, {
		/* DEFAULT FALSE: DER does not write the default out */
		if (!critical)
			ASN1_FAIL(*ext);
		seen->critical |= 1u << kind;
	});
	VISIT_ASN1(*ext, ASN1_OCTET_STRING, val, {
		switch (kind) {
		case EXT_BASIC_CONSTRAINTS:
			VISIT_ASN1_SEQ(val, bc, {
				VISIT_ASN1_BOOL_OPTIONAL(bc, ca, {
					seen->ca = (unsigned int)ca;
				});
				VISIT_ASN1_INT_OPTIONAL(bc, n, {
					seen->pathlen = n;
				});
			});
			break;
		case EXT_KEY_USAGE:
			VISIT_ASN1_BITS(val, bits, size, unused, {
				seen->usage = size ? bits[0] : 0;
				seen->usage_unused = unused;
			});
			break;
		case EXT_SUBJECT_ALT_NAME:
			VISIT_ASN1_SEQ(val, names, {
				/* GeneralName is a CHOICE, [n] IMPLICIT each */
				VISIT_ASN1_EACH(names, tag, gn, {
					unsigned int i = seen->ndns;
					const u8 *at = ASN1_PTR(gn);
					size_t len = ASN1_LEFT(gn);

					if (tag == ASN1_CTX_PRIM(2) && i < 4) {
						seen->dns[i] = (const char *)at;
						seen->dns_len[i] = len;
						seen->ndns++;
					} else if (tag == ASN1_CTX_PRIM(7)) {
						seen->ip = ASN1_PTR(gn);
						seen->ip_len = ASN1_LEFT(gn);
					}
				});
			});
			break;
		case EXT_SUBJECT_KEY_ID:
			VISIT_ASN1_OCTETS(val, id, size, {
				seen->ski = id;
				seen->ski_len = size;
			});
			break;
		default:
			seen->unknown++;
			break;
		}
		if (kind != EXT_OTHER)
			ASN1_END(val);
	});
	ASN1_END(*ext);
}

/* RFC 5280 4.1, as it is written there */
static inline void
visit_certificate(struct asn1_doc *doc, struct cert_seen *seen)
{
	VISIT_ASN1_SEQ(*doc, cert, {
		seen->tbs = ASN1_PTR(cert);
		VISIT_ASN1_SEQ(cert, tbs, {
			VISIT_ASN1_CTX_OPTIONAL(tbs, 0, v, {
				VISIT_ASN1_INT(v, n, { seen->version = n; });
			});
			VISIT_ASN1_BUF(tbs, ASN1_INTEGER, num, size, {
				seen->serial = num;
				seen->serial_len = size;
			});
			VISIT_ASN1_SEQ(tbs, alg, {
				VISIT_ASN1_OID(alg, oid, size, {
					seen->sigalg = ASN1_OID_IS(oid, size,
					                OID_ECDSA_SHA256);
				});
				/* ecdsa-with-SHA256 has no parameters */
			});
			VISIT_ASN1_SEQ(tbs, name, {
				visit_name(&name, &seen->issuer);
			});
			VISIT_ASN1_SEQ(tbs, validity, {
				VISIT_ASN1_TIME(validity, when, {
					seen->not_before = when;
				});
				VISIT_ASN1_TIME(validity, when, {
					seen->not_after = when;
				});
			});
			VISIT_ASN1_SEQ(tbs, name, {
				visit_name(&name, &seen->subject);
			});
			VISIT_ASN1_SEQ(tbs, spki, {
				VISIT_ASN1_SEQ(spki, alg, {
					VISIT_ASN1_OID(alg, oid, size, {
						seen->keyalg = ASN1_OID_IS(oid,
						       size, OID_EC_PUBLIC_KEY);
					});
					VISIT_ASN1_OID_OPTIONAL(alg, oid,
					                        size, {
						seen->curve = ASN1_OID_IS(oid,
						        size, OID_PRIME256V1);
					});
				});
				VISIT_ASN1_BITS(spki, bits, size, unused, {
					seen->key = bits;
					seen->key_len = size;
					seen->key_unused = unused;
				});
			});
			/* issuerUniqueID, subjectUniqueID: stepped over */
			VISIT_ASN1_OPTIONAL(tbs, ASN1_CTX_PRIM(1), id, { });
			VISIT_ASN1_OPTIONAL(tbs, ASN1_CTX_PRIM(2), id, { });
			VISIT_ASN1_CTX_OPTIONAL(tbs, 3, wrap, {
				VISIT_ASN1_SEQ(wrap, exts, {
					VISIT_ASN1_ARRAY(exts, ASN1_SEQUENCE,
					                 ext, {
						visit_extension(&ext, seen);
					});
				});
			});
		});
		/* the TBSCertificate whole: what the signature is over */
		seen->tbs_len = (size_t)(ASN1_PTR(cert) - seen->tbs);
		VISIT_ASN1_SEQ(cert, alg, {
			VISIT_ASN1_OID(alg, oid, size, {
				seen->outer = ASN1_OID_IS(oid, size,
				                          OID_ECDSA_SHA256);
			});
		});
		VISIT_ASN1_BITS(cert, bits, size, unused, {
			seen->sig = bits;
			seen->sig_len = size;
			seen->sig_unused = unused;
		});
	});
}

/*
 * What the document came to: 0, or the ASN1_E_* it failed with, which is
 * ASN1_E_TRAILING for bytes after the certificate.
 */
static int
visit_cert(const u8 *der, size_t len, struct cert_seen *seen)
{
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		visit_certificate(&doc, seen);
	});
	return (int)doc.err;
}

#define assert_text(ptr, len, text) do { \
	assert_int_equal(len, sizeof(text) - 1); \
	assert_memory_equal(ptr, text, sizeof(text) - 1); \
} while (0)

static void
assert_name(const struct name_seen *name)
{
	assert_int_equal(name->rdns, 3);
	assert_int_equal(name->other, 0);
	assert_text(name->c, name->c_len, "CZ");
	assert_int_equal(name->c_tag, ASN1_PRINTABLE_STRING);
	assert_text(name->o, name->o_len, "Example Org");
	assert_int_equal(name->o_tag, ASN1_UTF8_STRING);
	assert_text(name->cn, name->cn_len, "unit.example.org");
	assert_int_equal(name->cn_tag, ASN1_UTF8_STRING);
}

static void
test_certificate(void **state)
{
	struct cert_seen seen = { .version = -1, .pathlen = -1 };
	const u8 *der = at_end(asn1_cert, sizeof(asn1_cert));
	struct asn1_doc sig;
	unsigned int ran = 0;

	(void)state;
	assert_int_equal(visit_cert(der, sizeof(asn1_cert), &seen), 0);

	/* the offsets are the ones `openssl asn1parse` prints for it */
	assert_ptr_equal(seen.tbs, der + 4);
	assert_int_equal(seen.tbs_len, 4 + 403);
	assert_int_equal(seen.version, 2);
	assert_ptr_equal(seen.serial, der + 15);
	assert_text(seen.serial, seen.serial_len,
	            "\x00\xc0\xff\xee\x12\x34\x56\x78\x90\xab\xcd\xef");
	assert_int_equal(seen.sigalg, 1);
	assert_int_equal(seen.outer, 1);
	assert_name(&seen.issuer);
	assert_name(&seen.subject);
	assert_ptr_equal(seen.issuer.cn, der + 87);
	assert_ptr_equal(seen.subject.cn, der + 183);
	assert_int_equal(seen.not_before, 1767225600);
	assert_int_equal(seen.not_after, 2524607999ll);
	assert_int_equal(seen.keyalg, 1);
	assert_int_equal(seen.curve, 1);
	assert_ptr_equal(seen.key, der + 225);
	assert_int_equal(seen.key_len, 65);
	assert_int_equal(seen.key_unused, 0);
	assert_memory_equal(seen.key, "\x04\x76\xbc\x20\x4f\x00\xb5\x7e", 8);

	assert_int_equal(seen.exts, 4);
	assert_int_equal(seen.unknown, 0);
	assert_int_equal(seen.critical, (1u << EXT_BASIC_CONSTRAINTS) |
	                                (1u << EXT_KEY_USAGE));
	assert_int_equal(seen.ca, 1);
	assert_int_equal(seen.pathlen, 1);
	/* digitalSignature is bit 0 and keyCertSign bit 5, from the top */
	assert_int_equal(seen.usage, 0x84);
	assert_int_equal(seen.usage_unused, 2);
	assert_int_equal(seen.ndns, 2);
	assert_text(seen.dns[0], seen.dns_len[0], "unit.example.org");
	assert_text(seen.dns[1], seen.dns_len[1], "*.example.org");
	assert_text(seen.ip, seen.ip_len, "\xc0\x00\x02\x01");
	assert_int_equal(seen.ski_len, 20);
	assert_ptr_equal(seen.ski, der + 391);
	assert_memory_equal(seen.ski, "\xe7\x4f\xa2\x3a", 4);

	/* the signature is the last thing there is, and is DER in turn */
	assert_ptr_equal(seen.sig, der + 426);
	assert_int_equal(seen.sig_len, 72);
	assert_int_equal(seen.sig_unused, 0);
	assert_ptr_equal(seen.sig + seen.sig_len, guard);
	VISIT_ASN1_DOC(sig, seen.sig, seen.sig_len, {
		VISIT_ASN1_SEQ(sig, seq, {
			VISIT_ASN1_BIGNUM(seq, num, size, {
				ran += size >= 31;
			});
			VISIT_ASN1_BIGNUM(seq, num, size, {
				ran += size >= 31;
			});
		});
	});
	assert_int_equal(sig.err, 0);
	assert_int_equal(ran, 2);

	/* bytes after it are not part of it */
	{
		u8 *more = room(sizeof(asn1_cert) + 1);

		memcpy(more, asn1_cert, sizeof(asn1_cert));
		more[sizeof(asn1_cert)] = 0x00;
		seen = (struct cert_seen){ 0 };
		assert_int_equal(visit_cert(more, sizeof(asn1_cert) + 1,
		                            &seen), ASN1_E_TRAILING);
		/* and a zero is not an element to have after it */
		if (DEPTH >= CERT_DEPTH)
			assert_int_equal(asn1_check(more, sizeof(asn1_cert) + 1,
			                            NULL), ASN1_E_TAG);
	}
}

/* every prefix of every document OpenSSL wrote, against the guard */
static void
test_prefixes(void **state)
{
	static const struct {
		const u8 *der;
		size_t len;
	} docs[] = {
		{ asn1_cert, sizeof(asn1_cert) },
		{ asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig) },
		{ asn1_rsa_spki, sizeof(asn1_rsa_spki) },
	};

	(void)state;
	for (unsigned int d = 0; d < array_len(docs); d++) {
		for (size_t len = 0; len < docs[d].len; len++) {
			const u8 *p = at_end(docs[d].der, len);
			struct cert_seen seen = { 0 };
			size_t at = ~(size_t)0;
			int r;

			/* nothing is a run of nothing; less than the whole
			 * of one element is not a run */
			r = asn1_check(p, len, &at);
			assert_int_equal(r, len ? ASN1_E_TRUNCATED : 0);
			if (len)
				assert_true(at < len);
			if (!d) {
				r = visit_cert(p, len, &seen);
				assert_true(r == ASN1_E_TRUNCATED ||
				            r == ASN1_E_MISSING);
				assert_int_equal(r == ASN1_E_MISSING, !len);
			}
		}
		if (DEPTH >= CERT_DEPTH)
			assert_int_equal(asn1_check(at_end(docs[d].der,
			                                   docs[d].len),
			                            docs[d].len, NULL), 0);
	}
}

/* ---- the whole document ------------------------------------------------- */

/*
 * What asn1_check() does, made of the visitors: every element taken by
 * VISIT_ASN1_EACH(), every constructed one entered, and every primitive of a
 * universal type read back by the visitor for that type.
 */
static void
walk_all(struct asn1 *c)
{
	const u8 *el = ASN1_PTR(*c);

	VISIT_ASN1_EACH(*c, tag, obj, {
		static const unsigned int constructed =
		        (1u << 8) | (1u << 11) | (1u << 16) | (1u << 17) |
		        (1u << 29);
		unsigned int universal = !(tag & 0xc0);
		/* the element whole, as a run of the same document */
		struct asn1 one = { el, ASN1_PTR(*c), c->doc };

		if (universal && !(tag & ASN1_CONSTRUCTED) !=
		                 !((constructed >> (tag & 0x1f)) & 1)) {
			asn1_fail(c, el, ASN1_E_TAG);
			break;
		}
		if (tag & ASN1_CONSTRUCTED) {
			walk_all(&obj);
		} else if (universal) {
			switch (tag) {
			case ASN1_BOOLEAN:
				VISIT_ASN1_BOOL(one, v, { });
				break;
			case ASN1_INTEGER:
			case ASN1_ENUMERATED:
				/* any width: the INT visitors' is an s64's */
				if (!asn1_int_ok(ASN1_PTR(obj), ASN1_LEFT(obj)))
					asn1_fail(c, el, ASN1_E_VALUE);
				break;
			case ASN1_BIT_STRING:
				VISIT_ASN1_BITS(one, b, n, u, { });
				break;
			case ASN1_NULL:
				VISIT_ASN1_NULL(one, { });
				break;
			case ASN1_OBJECT_IDENTIFIER:
				VISIT_ASN1_OID(one, o, n, { });
				break;
			case 13:
				if (!asn1_oid_ok(ASN1_PTR(obj), ASN1_LEFT(obj)))
					asn1_fail(c, el, ASN1_E_VALUE);
				break;
			case ASN1_UTC_TIME:
			case ASN1_GENERALIZED_TIME:
				VISIT_ASN1_TIME(one, t, { });
				break;
			}
		}
		if (ASN1_ERROR(*c))
			break;
		el = ASN1_PTR(*c);
	});
}

/* asn1_check() and the walk above have to say the same of any bytes */
static unsigned int
assert_agree(const u8 *der, size_t len)
{
	DOC(doc);
	size_t at = ~(size_t)0;
	int r = asn1_check(der, len, &at);

	OPEN(doc, der, len);
	walk_all(ASN1_CUR(doc));
	/* the one thing the walk has no opinion on */
	if (r == ASN1_E_DEPTH)
		return (unsigned int)r;
	assert_int_equal(r, ASN1_ERROR(doc));
	if (r)
		assert_ptr_equal(der + at, ASN1_ERROR_AT(doc));
	return (unsigned int)r;
}

static void
test_check(void **state)
{
	static const struct {
		u8 der[24];
		size_t len;
		unsigned int why;
		size_t at;
	} docs[] = {
		/* a run of elements, one of every class and form */
		{ { 0x05, 0x00, 0x30, 0x00, 0xa0, 0x02, 0x05, 0x00, 0x80, 0x01,
		    0xff, 0x60, 0x00, 0x41, 0x00, 0xe1, 0x00, 0xc1, 0x00 },
		  19, 0, 0 },
		/* the two universal types that are neither */
		{ { 0x28, 0x02, 0x05, 0x00, 0x2b, 0x00 }, 6, 0, 0 },
		/* what is in an OCTET STRING is its own business */
		{ { 0x30, 0x06, 0x04, 0x04, 0x30, 0x7f, 0xff, 0xff }, 8, 0, 0 },
		{ { 0x30, 0x05, 0x03, 0x03, 0x00, 0x30, 0x7f }, 7, 0, 0 },
		/* so is what a tag of another class holds, when primitive */
		{ { 0x80, 0x02, 0x00, 0x00, 0x81, 0x00 }, 6, 0, 0 },
		/* strings are bytes */
		{ { 0x0c, 0x02, 0xff, 0x00, 0x13, 0x01, 0x40, 0x1e, 0x01,
		    0x00 }, 10, 0, 0 },

		/* three deep, and the element that is wrong is found there */
		{ { 0x30, 0x06, 0x31, 0x04, 0xa0, 0x02, 0x02, 0x00 }, 8,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x01, 0x01, 0x01 }, 9,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x05, 0x01, 0x00 }, 9,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x06, 0x01, 0x80 }, 9,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x08, 0x31, 0x06, 0xa0, 0x04, 0x0d, 0x02, 0x80,
		    0x01 }, 10, ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x03, 0x01, 0x07 }, 9,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x08, 0x31, 0x06, 0xa0, 0x04, 0x0a, 0x02, 0x00,
		    0x01 }, 10, ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x17, 0x01, 0x5a }, 9,
		  ASN1_E_VALUE, 6 },
		{ { 0x30, 0x07, 0x31, 0x05, 0xa0, 0x03, 0x18, 0x01, 0x5a }, 9,
		  ASN1_E_VALUE, 6 },
		/* the element after a good one, at each level */
		{ { 0x30, 0x04, 0x05, 0x00, 0x05, 0x01 }, 6,
		  ASN1_E_TRUNCATED, 4 },
		{ { 0x30, 0x02, 0x05, 0x00, 0x05 }, 5, ASN1_E_TRUNCATED, 4 },
		{ { 0x30, 0x02, 0x05, 0x00, 0x04, 0x81, 0x01, 0x00 }, 8,
		  ASN1_E_LENGTH, 4 },
		{ { 0x30, 0x05, 0x30, 0x03, 0x04, 0x80, 0x00 }, 7,
		  ASN1_E_LENGTH, 4 },
		/* a child that ends after its parent does */
		{ { 0x30, 0x04, 0x30, 0x03, 0x05, 0x00, 0x00 }, 7,
		  ASN1_E_TRUNCATED, 2 },
		/* identifiers DER has not: BER's pieces of a string, a
		 * SEQUENCE that is not constructed, more octets, none */
		{ { 0x30, 0x06, 0x24, 0x04, 0x04, 0x02, 0xaa, 0xbb }, 8,
		  ASN1_E_TAG, 2 },
		{ { 0x30, 0x04, 0x2c, 0x02, 0x0c, 0x00 }, 6, ASN1_E_TAG, 2 },
		{ { 0x30, 0x02, 0x10, 0x00 }, 4, ASN1_E_TAG, 2 },
		{ { 0x30, 0x02, 0x11, 0x00 }, 4, ASN1_E_TAG, 2 },
		{ { 0x30, 0x02, 0x08, 0x00 }, 4, ASN1_E_TAG, 2 },
		{ { 0x30, 0x02, 0x21, 0x00 }, 4, ASN1_E_TAG, 2 },
		{ { 0x30, 0x04, 0x25, 0x02, 0x05, 0x00 }, 6, ASN1_E_TAG, 2 },
		{ { 0x30, 0x04, 0x1f, 0x21, 0x01, 0x00 }, 6, ASN1_E_TAG, 2 },
		{ { 0x30, 0x04, 0xbf, 0x21, 0x01, 0x00 }, 6, ASN1_E_TAG, 2 },
		{ { 0x30, 0x02, 0x00, 0x00 }, 4, ASN1_E_TAG, 2 },
		{ { 0x05, 0x00, 0x00, 0x00 }, 4, ASN1_E_TAG, 2 },
	};
	size_t at;

	(void)state;
	assert_int_equal(asn1_check(NULL, 0, NULL), 0);
	assert_int_equal(asn1_check(guard, 0, NULL), 0);

	/* none of these is more than three deep */
	for (unsigned int i = 0; DEPTH >= 3 && i < array_len(docs); i++) {
		const u8 *p = at_end(docs[i].der, docs[i].len);

		at = ~(size_t)0;
		assert_int_equal(asn1_check(p, docs[i].len, &at), docs[i].why);
		/* an offset when there is something to point at, only then */
		assert_int_equal(at, docs[i].why ? docs[i].at : ~(size_t)0);
		/* @at is the caller's to leave out */
		assert_int_equal(asn1_check(p, docs[i].len, NULL), docs[i].why);
		assert_int_equal(assert_agree(p, docs[i].len), docs[i].why);
	}

	/*
	 * Every BIT STRING of no bytes and of one, and every INTEGER of two:
	 * the same verdict as the visitors, which test_bits and test_int
	 * went through by hand.
	 */
	for (unsigned int a = 0; a < 256; a++) {
		unsigned int ok = 0;

		assert_agree(at_end(BYTES(0x03, 0x01, (u8)a), 3), 3);
		for (unsigned int b = 0; b < 256; b++) {
			ok += !assert_agree(at_end(BYTES(0x03, 0x02, (u8)a,
			                                 (u8)b), 4), 4);
			assert_agree(at_end(BYTES(0x02, 0x02, (u8)a, (u8)b), 4),
			             4);
			assert_agree(at_end(BYTES(0x0a, 0x02, (u8)a, (u8)b), 4),
			             4);
		}
		/* 2^(8-a) last bytes have the low a bits clear */
		assert_int_equal(ok, a > 7 ? 0 : 256u >> a);
	}

	assert_int_equal(assert_agree(at_end(asn1_cert, sizeof(asn1_cert)),
	                              sizeof(asn1_cert)), DEPTH < CERT_DEPTH ?
	                 ASN1_E_DEPTH : 0);
	assert_int_equal(assert_agree(at_end(asn1_ecdsa_sig,
	                                     sizeof(asn1_ecdsa_sig)),
	                              sizeof(asn1_ecdsa_sig)), 0);
	assert_int_equal(assert_agree(at_end(asn1_rsa_spki,
	                                     sizeof(asn1_rsa_spki)),
	                              sizeof(asn1_rsa_spki)), DEPTH < 2 ?
	                 ASN1_E_DEPTH : 0);
}

/* nested exactly as deep as the build follows, and one deeper */
static void
test_check_depth(void **state)
{
	static u8 nest[6 * 4100];
	static const unsigned int tags[] = { ASN1_SEQUENCE, ASN1_SET,
	                                     ASN1_CTX(0), 0x60, 0xe1 };
	struct enc w;
	size_t at;

	(void)state;
	assert_true(DEPTH >= 1 && DEPTH <= 4096);

	/* a NULL at the bottom, so that every level has something in it */
	enc_init(&w, nest, sizeof(nest));
	enc_head(&w, ASN1_NULL, 0);
	for (unsigned int d = 1; d <= DEPTH + 1; d++) {
		const u8 *p;
		size_t len;

		enc_head(&w, tags[d % array_len(tags)], (size_t)(w.e - w.p));
		len = (size_t)(w.e - w.p);
		p = at_end(w.p, len);
		at = ~(size_t)0;
		if (d <= DEPTH) {
			assert_int_equal(asn1_check(p, len, &at), 0);
			assert_int_equal(assert_agree(p, len), 0);
			continue;
		}
		/* the element refused is the one that went a level too far */
		assert_int_equal(asn1_check(p, len, &at), ASN1_E_DEPTH);
		assert_true(at > 0 && at < len);
		assert_int_equal(p[at], tags[1]);
		assert_int_equal(len - at, 2 + 2);
	}

	/* side by side is not deep: many at one level, each of them deep */
	enc_init(&w, nest, sizeof(nest));
	for (unsigned int i = 0; i < 50; i++) {
		u8 *end = w.p;

		for (unsigned int d = 0; d < (DEPTH < 20 ? DEPTH : 20); d++)
			enc_head(&w, ASN1_SEQUENCE, (size_t)(end - w.p));
	}
	assert_int_equal(asn1_check(w.p, (size_t)(w.e - w.p), NULL), 0);
	assert_int_equal(assert_agree(at_end(w.p, (size_t)(w.e - w.p)),
	                              (size_t)(w.e - w.p)), 0);
}

/*
 * The documents OpenSSL wrote with something wrong in them: each bit of each
 * flipped, and then bytes changed at random. Whatever that makes of them is
 * read against the guard, asn1_check() and the visitors have to agree on it,
 * and the certificate's own walk has to come back.
 */
static void
test_damage(void **state)
{
	static const struct {
		const u8 *der;
		size_t len;
	} docs[] = {
		{ asn1_cert, sizeof(asn1_cert) },
		{ asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig) },
		{ asn1_rsa_spki, sizeof(asn1_rsa_spki) },
	};
	unsigned long fine = 0, failed[16] = { 0 };

	(void)state;
	for (unsigned int d = 0; d < array_len(docs); d++) {
		size_t len = docs[d].len;
		u8 *p = room(len);

		for (size_t bit = 0; bit < len * 8; bit++) {
			struct cert_seen seen = { 0 };
			unsigned int r;

			memcpy(p, docs[d].der, len);
			p[bit / 8] ^= (u8)(1u << (bit % 8));
			r = assert_agree(p, len);
			assert_true(r < array_len(failed));
			failed[r]++;
			fine += !r;
			visit_cert(p, len, &seen);
		}
		for (unsigned int i = 0; i < 20000; i++) {
			struct cert_seen seen = { 0 };
			unsigned int r, n = 1 + (unsigned int)(rnd() % 3);

			memcpy(p, docs[d].der, len);
			while (n--)
				p[rnd() % len] = (u8)rnd();
			r = assert_agree(p, len);
			failed[r]++;
			fine += !r;
			visit_cert(p, len, &seen);
		}
		/* and with the end cut off what was damaged */
		for (unsigned int i = 0; i < 5000; i++) {
			struct cert_seen seen = { 0 };
			size_t cut = 1 + (size_t)(rnd() % len);
			u8 *q = room(cut);

			memcpy(q, docs[d].der, cut);
			q[rnd() % cut] ^= (u8)(1u << (rnd() % 8));
			failed[assert_agree(q, cut)]++;
			visit_cert(q, cut, &seen);
			p = room(len);
		}
	}
	/* damage that changed nothing DER minds, and each kind that did */
	if (DEPTH < CERT_DEPTH)
		return;
	assert_true(fine > 1000);
	assert_true(failed[ASN1_E_TRUNCATED] > 1000);
	assert_true(failed[ASN1_E_LENGTH] > 100);
	assert_true(failed[ASN1_E_TAG] > 100);
	assert_true(failed[ASN1_E_VALUE] > 100);
	assert_int_equal(failed[ASN1_E_RANGE] + failed[ASN1_E_TRAILING] +
	                 failed[ASN1_E_MISSING] + failed[ASN1_E_REFUSED], 0);
}

/* ---- text -------------------------------------------------------------- */

static void
test_oid_text(void **state)
{
	static const struct {
		const char *text;
		const char *oid;
		size_t len;
	} good[] = {
		{ "0.0", "\x00", 1 },
		{ "0.39", "\x27", 1 },
		{ "1.0", "\x28", 1 },
		{ "1.39", "\x4f", 1 },
		{ "2.0", "\x50", 1 },
		{ "2.47", "\x7f", 1 },
		/* the first two numbers share one, which can be a long one */
		{ "2.48", "\x81\x00", 2 },
		{ "2.999", "\x88\x37", 2 },
		{ "2.5.4.3", "\x55\x04\x03", 3 },
		{ "2.5.29.19", "\x55\x1d\x13", 3 },
		{ "1.3.101.112", "\x2b\x65\x70", 3 },
		{ "1.2.840.10045.4.3.2", OID_ECDSA_SHA256, 8 },
		{ "1.2.840.10045.2.1", OID_EC_PUBLIC_KEY, 7 },
		{ "1.2.840.10045.3.1.7", OID_PRIME256V1, 8 },
		{ "1.2.840.113549.1.1.1", OID_RSA_ENCRYPTION, 9 },
		{ "1.2.840.113549.1.1.11",
		  "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 9 },
		{ "2.16.840.1.101.3.4.4.2",
		  "\x60\x86\x48\x01\x65\x03\x04\x04\x02", 9 },
		{ "1.2.0.127.128.16383.16384",
		  "\x2a\x00\x7f\x81\x00\xff\x7f\x81\x80\x00", 10 },
		/* the largest number there is room for, sixty-four bits */
		{ "2.999.18446744073709551615",
		  "\x88\x37\x81\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 12 },
		{ "2.18446744073709551535",
		  "\x81\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 10 },
	};
	static const struct {
		const char *oid;
		size_t len;
	} bad[] = {
		{ "", 0 },
		{ "\x80", 1 },
		{ "\x2a\x86", 2 },
		{ "\x80\x01", 2 },
		{ "\x2a\x80\x01", 3 },
		/* one more than sixty-four bits holds */
		{ "\x2a\x82\x80\x80\x80\x80\x80\x80\x80\x80\x00", 11 },
		/* 2.25 and a UUID, which is a hundred and twenty-eight */
		{ "\x69\x83\xf0\x9d\xa7\xeb\xcf\xde\xe0\xc7\xa1\xa7\xb2\xc0\x94"
		  "\x8c\xc8\xf9\xd7\x76", 20 },
	};
	char text[64];

	(void)state;
	for (unsigned int i = 0; i < array_len(good); i++) {
		size_t want = strlen(good[i].text);
		const u8 *oid = at_end(good[i].oid, good[i].len);
		char *end = (char *)guard;

		/* the OID against the guard */
		assert_true(asn1_oid_ok(oid, good[i].len));
		memset(text, 0x55, sizeof(text));
		assert_int_equal(asn1_oid_text(oid, good[i].len, text,
		                               sizeof(text)), want);
		assert_string_equal(text, good[i].text);
		assert_int_equal(text[want + 1], 0x55);

		/* and then the text: exactly enough room, and a byte less */
		oid = (const u8 *)good[i].oid;
		assert_int_equal(asn1_oid_text(oid, good[i].len,
		                               end - (want + 1), want + 1),
		                 want);
		assert_string_equal(end - (want + 1), good[i].text);
		assert_int_equal(asn1_oid_text(oid, good[i].len, end - want,
		                               want), -1);
		assert_int_equal(asn1_oid_text(oid, good[i].len, end - 1, 1),
		                 -1);
		assert_int_equal(asn1_oid_text(oid, good[i].len, end, 0), -1);
	}
	for (unsigned int i = 0; i < array_len(bad); i++)
		assert_int_equal(asn1_oid_text(at_end(bad[i].oid, bad[i].len),
		                               bad[i].len, text, sizeof(text)),
		                 -1);
}

static void
test_describe(void **state)
{
	static const struct {
		u8 der[40];
		size_t len;
		const char *want;
	} lines[] = {
		{ { 0x30, 0x03, 0x02, 0x01, 0x05 }, 5, "SEQUENCE(3)" },
		{ { 0x31, 0x00 }, 2, "SET(0)" },
		{ { 0x02, 0x01, 0x02 }, 3, "INTEGER(1) 2" },
		{ { 0x02, 0x01, 0xff }, 3, "INTEGER(1) -1" },
		{ { 0x02, 0x03, 0x01, 0x00, 0x01 }, 5, "INTEGER(3) 65537" },
		{ { 0x02, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0 }, 10,
		  "INTEGER(8) -9223372036854775808" },
		{ { 0x02, 0x08, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		    0xff }, 10, "INTEGER(8) 9223372036854775807" },
		/* wider than a number is printed, or not DER: as it is */
		{ { 0x02, 0x09, 0x00, 0xc0, 0xff, 0xee, 0x12, 0x34, 0x56, 0x78,
		    0x90 }, 11, "INTEGER(9) 00c0ffee1234567890" },
		{ { 0x02, 0x02, 0x00, 0x05 }, 4, "INTEGER(2) 0005" },
		{ { 0x02, 0x00 }, 2, "INTEGER(0)" },
		{ { 0x0a, 0x01, 0x03 }, 3, "ENUMERATED(1) 3" },
		{ { 0x01, 0x01, 0xff }, 3, "BOOLEAN(1) TRUE" },
		{ { 0x01, 0x01, 0x00 }, 3, "BOOLEAN(1) FALSE" },
		{ { 0x01, 0x01, 0x01 }, 3, "BOOLEAN(1) ?" },
		{ { 0x05, 0x00 }, 2, "NULL(0)" },
		{ { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
		    0x02 }, 10, "OBJECT IDENTIFIER(8) 1.2.840.10045.4.3.2" },
		{ { 0x06, 0x02, 0x2a, 0x86 }, 4, "OBJECT IDENTIFIER(2) 2a86" },
		/* a number too wide to print, after two that were not */
		{ { 0x06, 0x0c, 0x2a, 0x03, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80,
		    0x80, 0x80, 0x80, 0x00 }, 14,
		  "OBJECT IDENTIFIER(12) 2a0382808080808080808000" },
		{ { 0x0c, 0x0b, 'E', 'x', 'a', 'm', 'p', 'l', 'e', ' ', 'O',
		    'r', 'g' }, 13, "UTF8String(11) \"Example Org\"" },
		{ { 0x13, 0x02, 'C', 'Z' }, 4, "PrintableString(2) \"CZ\"" },
		{ { 0x16, 0x05, 'a', '"', 0x00, 0x7f, 0xc3 }, 7,
		  "IA5String(5) \"a....\"" },
		{ { 0x17, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0',
		    '0', '0', '0', 'Z' }, 15,
		  "UTCTime(13) \"260101000000Z\"" },
		{ { 0x04, 0x04, 0xc0, 0x00, 0x02, 0x01 }, 6,
		  "OCTET STRING(4) c0000201" },
		{ { 0x03, 0x02, 0x02, 0x84 }, 4, "BIT STRING(2) 0284" },
		{ { 0x1e, 0x02, 0x00, 0x41 }, 4, "BMPString(2) 0041" },
		{ { 0xa0, 0x03, 0x02, 0x01, 0x02 }, 5, "[0](3)" },
		{ { 0x82, 0x04, 0xc0, 0x00, 0x02, 0x01 }, 6,
		  "[2](4) c0000201" },
		{ { 0xbe, 0x00 }, 2, "[30](0)" },
		{ { 0x65, 0x00 }, 2, "[APPLICATION 5](0)" },
		{ { 0xc1, 0x01, 0xff }, 3, "[PRIVATE 1](1) ff" },
		{ { 0x0f, 0x01, 0xff }, 3, "[UNIVERSAL 15](1) ff" },
		/* only the first element, and only if it is one */
		{ { 0x05, 0x00, 0x05, 0x00 }, 4, "NULL(0)" },
		{ { 0x05, 0x01 }, 2, "not DER" },
		{ { 0x1f, 0x01, 0x00 }, 3, "not DER" },
		{ { 0x00 }, 0, "not DER" },
	};
	static const u8 der[] = {
		0x04, 0x30, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
		0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
		0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
		0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	};
	static const char whole[] = "OCTET STRING(48) "
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"
		"1e1f202122232425262728292a2b2c2d2e2f";
	char text[ASN1_DESCRIBE_MAX];

	(void)state;
	for (unsigned int i = 0; i < array_len(lines); i++) {
		size_t n;

		memset(text, 0x55, sizeof(text));
		n = asn1_describe(lines[i].der, lines[i].len, text,
		                  sizeof(text));
		assert_string_equal(text, lines[i].want);
		assert_int_equal(n, strlen(lines[i].want));
	}

	/*
	 * Into every size of buffer there is, each ending at the guard: the
	 * line is always terminated, is the whole line when that fits with
	 * room to spare, and otherwise its start and the mark of a cut.
	 */
	for (size_t size = 0; size <= sizeof(whole) + 8; size++) {
		char *buf = (char *)guard - size;
		size_t n;

		memset(buf, 0x55, size);
		n = asn1_describe(der, sizeof(der), buf, size);
		if (!size) {
			assert_int_equal(n, 0);
			continue;
		}
		assert_true(n < size);
		assert_int_equal(buf[n], 0);
		assert_int_equal(strlen(buf), n);
		if (size >= sizeof(whole) + 2) {
			assert_string_equal(buf, whole);
		} else if (size > 3) {
			assert_int_equal(n, size - 1);
			assert_memory_equal(buf, whole, size - 3);
			assert_string_equal(buf + size - 3, "..");
		} else {
			assert_int_equal(n, 0);
		}
	}
	/* the longest line fits what the header says a line needs */
	assert_true(asn1_describe(asn1_cert, sizeof(asn1_cert), text,
	                          sizeof(text)) < ASN1_DESCRIBE_MAX);
	assert_string_equal(text, "SEQUENCE(494)");

	/* a name for each universal type, and for nothing else */
	for (unsigned int tag = 0; tag < 256; tag++) {
		const char *name = asn1_tag_name(tag);
		unsigned int num = tag & 0x1f;

		if ((tag & 0xc0) || num == 0 || num == 15 || num == 31)
			assert_null(name);
		else
			assert_non_null(name);
		/* the constructed bit is not part of the type */
		if (!(tag & 0xc0))
			assert_ptr_equal(name, asn1_tag_name(tag ^ 0x20));
	}
	assert_string_equal(asn1_tag_name(ASN1_SEQUENCE), "SEQUENCE");
	assert_string_equal(asn1_tag_name(ASN1_SET), "SET");
	assert_string_equal(asn1_tag_name(ASN1_OBJECT_IDENTIFIER),
	                    "OBJECT IDENTIFIER");
	assert_string_equal(asn1_tag_name(ASN1_GENERALIZED_TIME),
	                    "GeneralizedTime");
	assert_string_equal(asn1_tag_name(ASN1_BMP_STRING), "BMPString");
}

/* ---- the trace --------------------------------------------------------- */

/* a visitor in a function of its own: the trace says whose it is */
static _noinline void
visit_null(struct asn1 *c)
{
	VISIT_ASN1_NULL(*c, { });
}

static void
test_trace(void **state)
{
	DOC(doc);
	unsigned int ran = 0;
	const u8 *name = NULL;
	size_t name_len = 0;

	(void)state;
	log_capture(logged, sizeof(logged));
	OPEN(doc, at_end(asn1_ecdsa_sig, sizeof(asn1_ecdsa_sig)),
	     sizeof(asn1_ecdsa_sig));
	/* what is not taken is not logged */
	VISIT_ASN1_SET_OPTIONAL(doc, set, { ran += 100; });
	VISIT_ASN1_INT_OPTIONAL(doc, n, { ran += 100; });
	assert_logged("");
	VISIT_ASN1_SEQ(doc, seq, {
		VISIT_ASN1_NULL_OPTIONAL(seq, { ran += 100; });
		VISIT_ASN1_BIGNUM(seq, num, size, { ran++; });
		VISIT_ASN1_EACH(seq, tag, obj, { ran++; });
	});
	assert_int_equal(ran, 2);
	assert_fine(doc);
	assert_int_equal(log_capture_lines(), TRACES * 3);
	assert_logged(TRACED(
		"asn1 SEQUENCE(69)\n"
		"asn1 INTEGER(33) 00fd5d91676a6efc43866bdbf1bb93733eddf650cc95"
		"ada88e0155b12002bf78ce\n"
		"asn1 INTEGER(32) 57080ce264998eb13a8721dc76846273ff0d964f67d8"
		"9b606b111e9c4a2cb33f\n"));

	/* each kind of visitor, and a list an element at a time */
	LOAD(doc, 0x30, 0x1d,
	          0x06, 0x03, 0x55, 0x04, 0x03,
	          0x0c, 0x02, 'h', 'i',
	          0x01, 0x01, 0xff,
	          0x05, 0x00,
	          0x17, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0',
	          '0', '0', 'Z');
	VISIT_ASN1_SEQ(doc, seq, {
		/* an element is logged when it is taken, before its block */
		assert_logged(TRACED("asn1 SEQUENCE(29)\n"));
		ASN1_OID(seq, name, name_len);
		assert_logged(TRACED("asn1 OBJECT IDENTIFIER(3) 2.5.4.3\n"));
		assert_true(ASN1_OID_IS(name, name_len, OID_COMMON_NAME));
		VISIT_ASN1_STR(seq, str, size, { });
		VISIT_ASN1_ARRAY(seq, ASN1_BOOLEAN, flag, { });
		VISIT_ASN1_ANY(seq, tag, obj, { });
		VISIT_ASN1_TIME(seq, when, { });
	});
	assert_fine(doc);
	assert_logged(TRACED(
		"asn1 UTF8String(2) \"hi\"\n"
		"asn1 BOOLEAN(1) TRUE\n"
		"asn1 NULL(0)\n"
		"asn1 UTCTime(13) \"260101000000Z\"\n"));

	/* an element that was there and was wrong is not one that was taken */
	LOAD(doc, 0x02, 0x02, 0x00, 0x01);
	VISIT_ASN1_INT_OPTIONAL(doc, n, { });
	assert_int_equal(ASN1_ERROR(doc), ASN1_E_VALUE);
	assert_logged("");

	/* nor is one that is not _OPTIONAL and is not there */
	LOAD(doc, 0x05, 0x00);
	VISIT_ASN1_INT(doc, n, { });
	assert_int_equal(ASN1_ERROR(doc), ASN1_E_MISSING);
	assert_logged("");

	/*
	 * It is said at debug1, and from the function the visitor is written
	 * in, which is how a trace of a whole certificate is read.
	 */
	log_capture_caps(LOG_CAP_LEVEL | LOG_CAP_FN);
	LOAD(doc, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00);
	VISIT_ASN1_SEQ(doc, seq, { visit_null(&seq); });
	visit_null(ASN1_CUR(doc));
	assert_fine(doc);
	assert_logged(TRACED(
		"debug1: test_trace: asn1 SEQUENCE(2)\n"
		"debug1: visit_null: asn1 NULL(0)\n"
		"debug1: visit_null: asn1 NULL(0)\n"));

	/* a program that is not verbose, or is silent, is not told */
	log_capture_caps(0);
	log_verbose = 0;
	LOAD(doc, 0x05, 0x00);
	visit_null(ASN1_CUR(doc));
	assert_logged("");
	log_verbose = 1;
	LOAD(doc, 0x05, 0x00);
	visit_null(ASN1_CUR(doc));
	assert_logged(TRACED("asn1 NULL(0)\n"));
	log_silent = 1;
	LOAD(doc, 0x05, 0x00);
	visit_null(ASN1_CUR(doc));
	assert_fine(doc);
	assert_logged("");

	/* the document visitor is a scope, not an element: it says nothing */
	log_capture(logged, sizeof(logged));
	VISIT_ASN1_DOC(doc, guard, 0, { ASN1_END(doc); });
	assert_fine(doc);
	assert_logged("");
	log_release();
}

static int
map_guard(void **state)
{
	long page = sysconf(_SC_PAGESIZE);
	u8 *map = mmap(NULL, ROOM + (size_t)page, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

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
		cmocka_unit_test(test_doc),
		cmocka_unit_test(test_doc_visitor),
		cmocka_unit_test(test_end),
		cmocka_unit_test(test_lengths),
		cmocka_unit_test(test_lengths_against_reference),
		cmocka_unit_test(test_tags),
		cmocka_unit_test(test_visit),
		cmocka_unit_test(test_require),
		cmocka_unit_test(test_assign),
		cmocka_unit_test(test_assign_range),
		cmocka_unit_test(test_ensure),
		cmocka_unit_test(test_ensure_sig),
		cmocka_unit_test(test_condition),
		cmocka_unit_test(test_int),
		cmocka_unit_test(test_bignum),
		cmocka_unit_test(test_bool_null),
		cmocka_unit_test(test_bits),
		cmocka_unit_test(test_same),
		cmocka_unit_test(test_oid),
		cmocka_unit_test(test_buf),
		cmocka_unit_test(test_str),
		cmocka_unit_test(test_time),
		cmocka_unit_test(test_time_against_libc),
		cmocka_unit_test(test_array),
		cmocka_unit_test(test_each),
		cmocka_unit_test(test_end_and_fail),
		cmocka_unit_test(test_val),
		cmocka_unit_test(test_names),
		cmocka_unit_test(test_certificate),
		cmocka_unit_test(test_prefixes),
		cmocka_unit_test(test_check),
		cmocka_unit_test(test_check_depth),
		cmocka_unit_test(test_damage),
		cmocka_unit_test(test_oid_text),
		cmocka_unit_test(test_describe),
		cmocka_unit_test(test_trace),
	};

	return cmocka_run_group_tests_name("asn1", tests, map_guard, NULL);
}
