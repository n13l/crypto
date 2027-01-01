/*
 * The MIT License (MIT)                     ASN.1 as DER writes it, visited in
 *                                           place: no tree, no table, no call
 * Copyright (c) 2026                               Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"),to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __CRYPTO_ASN1_H__
#define __CRYPTO_ASN1_H__

#include <hpc/compiler.h>
#include <stddef.h>
#include <modules/transform/asn1.h>

/* a visited element is logged through debug1() */
#ifdef CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE
#include <hpc/log.h>
#endif

__BEGIN_DECLS

/*
 * The interface is the one <crypto/json.h> has: a document, and visitors that
 * run a block of the caller's on the part they were asked for, when it is
 * there. What differs is what "there" means. JSON is asked by name. DER has no
 * names, only an order, so a visitor is asked for a type: it takes the next
 * element when that is of the type and steps past it, and when it is not it
 * leaves the element where it is for the next visitor.
 *
 *   struct asn1_doc doc;
 *
 *   VISIT_ASN1_DOC(doc, sig, len, {
 *           VISIT_ASN1_SEQ(doc, seq, {           Ecdsa-Sig-Value ::= SEQUENCE {
 *                   VISIT_ASN1_BIGNUM(seq, r, rlen, {        r INTEGER,
 *                           ...                              s INTEGER }
 *                   });
 *                   VISIT_ASN1_BIGNUM(seq, s, slen, {
 *                           ...
 *                   });
 *           });
 *   });
 *   if (doc.err)
 *           return -EBADMSG;
 *
 * That is the whole of a schema, the document being the outermost visitor of
 * it. It reads as the one in the RFC does. A member is VISIT_ASN1_*(), and the
 * document fails without it. One that is OPTIONAL or has a DEFAULT says so,
 * VISIT_ASN1_*_OPTIONAL(), and when it is absent its block does not run. A
 * CHOICE is its alternatives one after the other, each of them _OPTIONAL, of
 * which one runs. SEQUENCE OF is VISIT_ASN1_ARRAY(). A visitor of an element is
 * also an expression, 1 when its block ran and 0 when not. The document's is
 * worth nothing: what was wrong with a document is kept in the document,
 * doc.err, 0 for nothing, and doc.at, the element it was wrong at.
 *
 * A block that would only assign what it is handed need not be written:
 * ASN1_INT(seq, key->version) and its like assign it, to a variable or a
 * member of whatever integer type, and fail the document when it does not fit.
 *
 * What it costs. Nothing is built, allocated or copied: a cursor is two
 * pointers into the caller's bytes and one to its document, and what a block
 * is handed points into those bytes too. A visitor is one byte compared with
 * a constant, a length that is one more byte in most elements, one bounds
 * test, and the block. Everything here is a static inline, so none of that is
 * a call; VISIT_ASN1_TIME() is the exception, the calendar being long enough
 * to keep in one place. The nesting of a document is the nesting of the
 * caller's source, so there is no recursion and no depth to bound.
 *
 * An element is cut out of its parent before its block runs, and the parent
 * is already past it. So an element that lies about its size can reach no
 * further than the element holding it.
 *
 * Where a block ends, what it was handed has ended too. The closing brace of
 * a SEQUENCE, of a SET, of what a tag wraps and of the document is the end of
 * it in the schema, so it is where the visitor looks: anything left unread
 * there fails the document, ASN1_E_TRAILING, and a schema is not written
 * with a check after its last member. A block that means to leave the rest,
 * the extensions of a type that has "..." in it or the members it has no use
 * for, says so with ASN1_SKIP_REST().
 *
 * What goes wrong. The tag decides whether an element is the one asked for,
 * and nothing else does: with the right tag and anything wrong after it, a
 * length that runs past the parent, a length DER would not write, contents
 * that are not a value of the type, the document has failed. A failure is
 * recorded once, the first, in the document; the cursor that met it is left
 * empty, so walks over it end; and it is asked for once, at the end, of the
 * document: doc.err. Until then the blocks may have run on a document that is
 * about to be refused, so what they collected is not to be used before. A
 * member that is absent and was not _OPTIONAL, something left where a block
 * ends, and ASN1_FAIL(), which is the caller's own objection, fail it the
 * same way.
 *
 * What is read is DER and only DER: lengths definite, in the one shortest
 * form, of at most four bytes; tag numbers up to 30. BER's other spellings of
 * the same value are refused, there being exactly one parser's worth of
 * opinion here about what a document says. What is not checked is the
 * schema's: the order of a SET OF, a DEFAULT value written out, the alphabet
 * of a string.
 */

/* universal types, as the identifier octet has them */
#define ASN1_BOOLEAN		0x01
#define ASN1_INTEGER		0x02
#define ASN1_BIT_STRING		0x03
#define ASN1_OCTET_STRING	0x04
#define ASN1_NULL		0x05
#define ASN1_OBJECT_IDENTIFIER	0x06
#define ASN1_ENUMERATED		0x0a
#define ASN1_UTF8_STRING	0x0c
#define ASN1_NUMERIC_STRING	0x12
#define ASN1_PRINTABLE_STRING	0x13
#define ASN1_T61_STRING		0x14
#define ASN1_IA5_STRING		0x16
#define ASN1_UTC_TIME		0x17
#define ASN1_GENERALIZED_TIME	0x18
#define ASN1_VISIBLE_STRING	0x1a
#define ASN1_UNIVERSAL_STRING	0x1c
#define ASN1_BMP_STRING		0x1e
#define ASN1_SEQUENCE		0x30
#define ASN1_SET		0x31

#define ASN1_CONSTRUCTED	0x20
/* [n] EXPLICIT, and [n] IMPLICIT over a SEQUENCE or a SET */
#define ASN1_CTX(n)		(0xa0u | (n))
/* [n] IMPLICIT over anything else */
#define ASN1_CTX_PRIM(n)	(0x80u | (n))

/* why a document failed: the err of a struct asn1_doc, and asn1_check() */
#define ASN1_E_TRUNCATED	1	/* an element runs past what holds it */
#define ASN1_E_LENGTH		2	/* a length DER does not write        */
#define ASN1_E_TAG		3	/* an identifier that is not DER's    */
#define ASN1_E_VALUE		4	/* contents that are not of the type  */
#define ASN1_E_RANGE		5	/* a value that does not fit          */
#define ASN1_E_TRAILING		6	/* a block ended with something left  */
#define ASN1_E_MISSING		7	/* no member, and not _OPTIONAL       */
#define ASN1_E_REFUSED		8	/* ASN1_FAIL(): the caller's reasons  */
#define ASN1_E_DEPTH		9	/* asn1_check(): nested too deep      */
#define ASN1_E_CALLER		256	/* from here on: ASN1_ENSURE()'s      */

struct asn1_doc;

/* a run of elements: a document, or the contents of one of its elements */
struct asn1 {
	const u8 *p;		/* the next element                     */
	const u8 *e;		/* one past the last byte of this run   */
	struct asn1_doc *doc;	/* the document it is a run of          */
};

/*
 * A document, which the caller declares and VISIT_ASN1_DOC() fills. It is
 * where the first thing wrong with it is kept, for every run of it, and so
 * it is where the caller looks when the visitors are done. It is pointed to
 * by those runs, its own included: a document is visited where it was
 * declared, and is not copied.
 */
struct asn1_doc {
	struct asn1 cur;	/* the run the document itself is       */
	const u8 *at;		/* the element that was wrong           */
	unsigned int err;	/* ASN1_E_*, 0 while nothing is         */
};

/*
 * What is asked of a run is asked of the document the same way, the document
 * being one: ASN1_CUR() is the run of either, for the visitors and for a
 * function of the caller's that takes a struct asn1 *.
 */
static inline struct asn1 *
asn1_run_cur(struct asn1 *c)
{
	return c;
}

static inline struct asn1 *
asn1_doc_cur(struct asn1_doc *doc)
{
	return &doc->cur;
}

#ifdef __cplusplus
extern "C++" {
static inline struct asn1 *asn1_cur(struct asn1 *c) { return c; }
static inline struct asn1 *asn1_cur(struct asn1_doc *doc) { return &doc->cur; }
}
#define ASN1_CUR(cur) asn1_cur(&(cur))
#else
#define ASN1_CUR(cur) \
	_Generic((cur), struct asn1: asn1_run_cur, \
	                struct asn1_doc: asn1_doc_cur)(&(cur))
#endif

/*
 * The first failure is the one kept. The cursor is emptied, so whatever is
 * walking it finds nothing more, and 0 is what every caller returns with.
 */
static inline int
asn1_fail(struct asn1 *c, const u8 *at, unsigned int code)
{
	struct asn1_doc *doc = c->doc;

	if (!doc->err) {
		doc->err = code;
		doc->at = at;
	}
	c->p = c->e;
	return 0;
}

/*
 * The element at the front of @c, whose identifier octet has been looked at:
 * its contents into @out, and @c past it. One byte of length in most elements;
 * the long form is the elements of 128 bytes and more, a count of the bytes
 * that follow and then the length in them, which DER writes one way.
 */
static inline int
asn1_cut(struct asn1 *c, struct asn1 *out)
{
	const u8 *p = c->p;
	size_t left = (size_t)(c->e - p), n;
	unsigned int why = ASN1_E_TRUNCATED;

	if (unlikely(left < 2))
		goto fail;
	n = p[1];
	p += 2;
	left -= 2;
	if (unlikely(n >= 0x80)) {
		unsigned int k = (unsigned int)n & 0x7f, i;

		/* 0x80 is the indefinite form; five bytes are 4 GiB and over */
		if (unlikely(k - 1 > 3))
			goto form;
		if (unlikely(left < k))
			goto fail;
		for (n = 0, i = 0; i < k; i++)
			n = n << 8 | p[i];
		/* no leading zero, and nothing the short form could hold */
		if (unlikely(p[0] == 0 || n < 0x80))
			goto form;
		p += k;
		left -= k;
	}
	if (unlikely(n > left))
		goto fail;

	out->p = p;
	out->e = p + n;
	out->doc = c->doc;
	c->p = p + n;
	return 1;
form:
	why = ASN1_E_LENGTH;
fail:
	/* one way out for all of it: this is inlined wherever an element is */
	return asn1_fail(c, c->p, why);
}

/* the next element if its identifier octet is @tag, and @c past it */
static inline int
asn1_get(struct asn1 *c, unsigned int tag, struct asn1 *out)
{
	if (c->p == c->e || c->p[0] != tag)
		return 0;
	/* a number over 30 is more octets of identifier, not a length */
	if (unlikely((tag & 0x1f) == 0x1f))
		return asn1_fail(c, c->p, ASN1_E_TAG);
	return asn1_cut(c, out);
}

/* the next element whatever it is, and what it is */
static inline int
asn1_any(struct asn1 *c, unsigned int *tag, struct asn1 *out)
{
	unsigned int t;

	if (c->p == c->e)
		return 0;
	*tag = t = c->p[0];
	/* universal 0 is what ends an indefinite length: not an element */
	if (unlikely((t & 0x1f) == 0x1f || (t & 0xdf) == 0))
		return asn1_fail(c, c->p, ASN1_E_TAG);
	return asn1_cut(c, out);
}

static inline int
asn1_skip(struct asn1 *c)
{
	struct asn1 v;
	unsigned int tag;

	return asn1_any(c, &tag, &v);
}

static inline int
asn1_done(const struct asn1 *c)
{
	return c->p == c->e;
}

static inline size_t
asn1_left(const struct asn1 *c)
{
	return (size_t)(c->e - c->p);
}

/* the identifier octet of the next element, -1 when there is none */
static inline int
asn1_tag(const struct asn1 *c)
{
	return c->p == c->e ? -1 : (int)c->p[0];
}

static inline int
asn1_refuse(struct asn1 *c)
{
	return asn1_fail(c, c->p, ASN1_E_REFUSED);
}

/* for a reason of the caller's, which has to be one: 0 would be none */
static inline int
asn1_fail_why(struct asn1 *c, const u8 *at, unsigned int code)
{
	return asn1_fail(c, at, code ? code : ASN1_E_REFUSED);
}

/* nothing may be left: a SEQUENCE that has been read to its end */
static inline int
asn1_end(struct asn1 *c)
{
	if (unlikely(c->p != c->e))
		return asn1_fail(c, c->p, ASN1_E_TRAILING);
	return 1;
}

/* what is left is not read, and is not looked at either */
static inline void
asn1_skip_rest(struct asn1 *c)
{
	c->p = c->e;
}

/*
 * Where the block of an element of @tag ends. What is constructed holds
 * elements, and those are the block's to have read; what is primitive holds
 * bytes, which the block was handed and owes nothing for.
 */
static inline void
asn1_close(struct asn1 *c, unsigned int tag)
{
	if (tag & ASN1_CONSTRUCTED)
		asn1_end(c);
}

/*
 * @n bytes at @p are a DER INTEGER: at least one, and no more than the value
 * needs, which is the first nine bits not all being the same. Of the sixteen
 * bits v those two bytes make, that is v < 0x0080 or v >= 0xff80, and adding
 * 0x80 brings both ranges under 0x100.
 */
static inline int
asn1_int_ok(const u8 *p, size_t n)
{
	if (n < 2)
		return n == 1;
	return ((((unsigned int)p[0] << 8 | p[1]) + 0x80u) & 0xffffu) >= 0x100u;
}

/* an INTEGER or an ENUMERATED that fits sixty-four bits */
static inline int
asn1_get_num(struct asn1 *c, unsigned int tag, s64 *num)
{
	const u8 *at = c->p;
	struct asn1 v;
	size_t n, i;
	u64 x;

	if (!asn1_get(c, tag, &v))
		return 0;
	n = (size_t)(v.e - v.p);
	if (unlikely(!asn1_int_ok(v.p, n)))
		return asn1_fail(c, at, ASN1_E_VALUE);
	if (unlikely(n > 8))
		return asn1_fail(c, at, ASN1_E_RANGE);
	x = (v.p[0] & 0x80) ? ~(u64)0 : 0;
	for (i = 0; i < n; i++)
		x = x << 8 | v.p[i];
	*num = (s64)x;
	return 1;
}

/* the same for a u64, which has room for what an s64 has for the sign */
static inline int
asn1_get_u64(struct asn1 *c, unsigned int tag, u64 *num)
{
	const u8 *at = c->p;
	struct asn1 v;
	u64 x = 0;

	if (!asn1_get(c, tag, &v))
		return 0;
	if (unlikely(!asn1_int_ok(v.p, (size_t)(v.e - v.p))))
		return asn1_fail(c, at, ASN1_E_VALUE);
	if (unlikely((v.p[0] & 0x80) || v.e - v.p > 8 + !v.p[0]))
		return asn1_fail(c, at, ASN1_E_RANGE);
	for (; v.p < v.e; v.p++)
		x = x << 8 | v.p[0];
	*num = x;
	return 1;
}

/*
 * An INTEGER that is not negative, as the bytes of its magnitude: the zero DER
 * puts in front of a set top bit is not among them. Never empty: 0 is one
 * byte of zero.
 */
static inline int
asn1_get_bignum(struct asn1 *c, const u8 **num, size_t *size)
{
	const u8 *at = c->p;
	struct asn1 v;
	size_t n, pad;

	if (!asn1_get(c, ASN1_INTEGER, &v))
		return 0;
	n = (size_t)(v.e - v.p);
	if (unlikely(!asn1_int_ok(v.p, n) || (v.p[0] & 0x80)))
		return asn1_fail(c, at, ASN1_E_VALUE);
	pad = n > 1 && v.p[0] == 0;
	*num = v.p + pad;
	*size = n - pad;
	return 1;
}

/* the contents of an element as they are */
static inline int
asn1_get_buf(struct asn1 *c, unsigned int tag, const u8 **buf, size_t *size)
{
	struct asn1 v;

	if (!asn1_get(c, tag, &v))
		return 0;
	*buf = v.p;
	*size = (size_t)(v.e - v.p);
	return 1;
}

/* DER has one TRUE, 0xff */
static inline int
asn1_get_bool(struct asn1 *c, int *val)
{
	const u8 *at = c->p;
	struct asn1 v;

	if (!asn1_get(c, ASN1_BOOLEAN, &v))
		return 0;
	if (unlikely(v.e - v.p != 1 || (u8)(v.p[0] + 1) > 1))
		return asn1_fail(c, at, ASN1_E_VALUE);
	*val = v.p[0] & 1;
	return 1;
}

static inline int
asn1_get_null(struct asn1 *c)
{
	const u8 *at = c->p;
	struct asn1 v;

	if (!asn1_get(c, ASN1_NULL, &v))
		return 0;
	if (unlikely(v.p != v.e))
		return asn1_fail(c, at, ASN1_E_VALUE);
	return 1;
}

/*
 * A BIT STRING: the bytes the bits are in and how many bits of the last one
 * are not part of it, 0 to 7. DER has those bits zero, and has none of them
 * in a string of no bytes: there the last byte is the count itself, which is
 * never zero under its own mask, so the one test refuses both.
 */
static inline int
asn1_get_bits(struct asn1 *c, const u8 **bits, size_t *size,
              unsigned int *unused)
{
	const u8 *at = c->p;
	struct asn1 v;
	unsigned int u;
	size_t n;

	if (!asn1_get(c, ASN1_BIT_STRING, &v))
		return 0;
	n = (size_t)(v.e - v.p);
	if (unlikely(!n || (u = v.p[0]) > 7 || (v.e[-1] & ((1u << u) - 1))))
		return asn1_fail(c, at, ASN1_E_VALUE);
	*bits = v.p + 1;
	*size = n - 1;
	*unused = u;
	return 1;
}

/*
 * @n bytes at @p are the contents of an OBJECT IDENTIFIER: a run of numbers
 * of seven bits to the byte, each ended by a byte with the top bit clear and
 * none begun by 0x80, which is a leading zero.
 */
static inline int
asn1_oid_ok(const u8 *p, size_t n)
{
	unsigned int prev = 0;

	if (!n || (p[n - 1] & 0x80))
		return 0;
	for (size_t i = 0; i < n; i++) {
		if (unlikely(p[i] == 0x80 && !(prev & 0x80)))
			return 0;
		prev = p[i];
	}
	return 1;
}

/* an OBJECT IDENTIFIER as its contents: what ASN1_OID_IS() compares */
static inline int
asn1_get_oid(struct asn1 *c, const u8 **oid, size_t *size)
{
	const u8 *at = c->p;

	if (!asn1_get_buf(c, ASN1_OBJECT_IDENTIFIER, oid, size))
		return 0;
	if (unlikely(!asn1_oid_ok(*oid, *size)))
		return asn1_fail(c, at, ASN1_E_VALUE);
	return 1;
}

/*
 * @n bytes at @a are the @n bytes at @b. memcmp() is a call for what is, with
 * @n and @b constants as ASN1_OID_IS() has them, a load or two of the document
 * against immediates: whole words, then what is left of one over two words
 * that are equal already.
 */
static inline int
asn1_same(const u8 *a, const char *b, size_t n)
{
	u64 x = 0, y = 0;
	size_t i;

	for (i = 0; n - i >= sizeof(x); i += sizeof(x)) {
		__builtin_memcpy(&x, a + i, sizeof(x));
		__builtin_memcpy(&y, b + i, sizeof(y));
		if (x != y)
			return 0;
	}
	__builtin_memcpy(&x, a + i, n - i);
	__builtin_memcpy(&y, b + i, n - i);
	return x == y;
}

/* the string types that are a byte to the character, or UTF-8 */
#define ASN1_STR_TAGS \
	((1u << ASN1_UTF8_STRING) | (1u << ASN1_NUMERIC_STRING) | \
	 (1u << ASN1_PRINTABLE_STRING) | (1u << ASN1_T61_STRING) | \
	 (1u << ASN1_IA5_STRING) | (1u << ASN1_VISIBLE_STRING))

static inline int
asn1_get_str(struct asn1 *c, const char **str, size_t *size)
{
	const u8 *buf;
	unsigned int tag;

	if (c->p == c->e)
		return 0;
	tag = c->p[0];
	if (tag > 31 || !((ASN1_STR_TAGS >> tag) & 1))
		return 0;
	if (!asn1_get_buf(c, tag, &buf, size))
		return 0;
	*str = (const char *)buf;
	return 1;
}

/* a UTCTime or a GeneralizedTime, in seconds since 1970 */
static inline int
asn1_get_time(struct asn1 *c, s64 *when)
{
	const u8 *at = c->p, *text;
	unsigned int tag;
	size_t size;

	if (c->p == c->e)
		return 0;
	tag = c->p[0];
	if (tag != ASN1_UTC_TIME && tag != ASN1_GENERALIZED_TIME)
		return 0;
	if (!asn1_get_buf(c, tag, &text, &size))
		return 0;
	if (unlikely(asn1_time(tag, text, size, when)))
		return asn1_fail(c, at, ASN1_E_VALUE);
	return 1;
}

/*
 * A document is @bytes of @pdu and nothing past them, and is not copied: what
 * the visitors hand out lives as long as @pdu does. VISIT_ASN1_DOC() is the
 * visitor of one. It makes @doc, a struct asn1_doc of the caller's, that
 * document, and runs its block, in which @doc is the run of elements those
 * bytes are, one in most uses and none in an empty one. What they must amount
 * to is the block's to say, with the visitors; where the block ends the
 * document has to have ended, like anything else a block is handed.
 *
 * The visitor is worth nothing. What it found wrong is in the document, which
 * outlives the block: doc.err is 0, or the ASN1_E_* of the first thing that
 * was not DER, or was missing, or was left over, or that a visitor was told
 * to fail, and doc.at is the element it was. There is nothing to release, so
 * a block may be left by return or goto; the end it did not reach is then
 * not looked for, and the document says what it had met until there.
 *
 * asn1_open() is the first half of the visitor, for a document that is not
 * read in one block: one kept in a structure, or opened in one function and
 * read in another. ASN1_END() is the other half, for where that reading is
 * done.
 */
static inline void
asn1_open(struct asn1_doc *doc, const void *pdu, size_t bytes)
{
	const u8 *p = (const u8 *)pdu;

	doc->cur.p = p;
	doc->cur.e = bytes ? p + bytes : p;
	doc->cur.doc = doc;
	doc->at = NULL;
	doc->err = 0;
}

#define __VISIT_ASN1_DOC(d, doc, pdu, bytes, ...) ({ \
	struct asn1_doc *d = &(doc); \
	asn1_open(d, (pdu), (bytes)); \
	__VA_ARGS__; \
	(void)asn1_end(&d->cur); \
})
#define VISIT_ASN1_DOC(doc, pdu, bytes, ...) \
	__VISIT_ASN1_DOC(__ASN1_ID(d), doc, pdu, bytes, __VA_ARGS__)

/*
 * DER carried inside a value, the key in a subjectPublicKey or the extension
 * in an extnValue: @bytes at @ptr, which a visitor of @cur handed out, as
 * @val, a run of the same document and failing with it. It is all of the
 * value, so it ends where the block does.
 */
#define __VISIT_ASN1_DER(c, cur, val, ptr, bytes, ...) ({ \
	struct asn1 c; \
	c.p = (const u8 *)(ptr); \
	c.e = c.p + (bytes); \
	c.doc = ASN1_CUR(cur)->doc; \
	({ struct asn1 val = c; __VA_ARGS__; (void)asn1_end(&val); }); \
})
#define VISIT_ASN1_DER(cur, val, ptr, bytes, ...) \
	__VISIT_ASN1_DER(__ASN1_ID(c), cur, val, ptr, bytes, __VA_ARGS__)

/*
 * What the document of @cur has failed with so far, 0 for nothing, and the
 * element it failed at, NULL when it has not: doc.err and doc.at, for where
 * there is a run of the document at hand and not the document.
 */
#define ASN1_ERROR(cur) (ASN1_CUR(cur)->doc->err)
#define ASN1_ERROR_AT(cur) (ASN1_CUR(cur)->doc->at)

/* what is left of a run, and where it has got to */
#define ASN1_DONE(cur) asn1_done(ASN1_CUR(cur))
#define ASN1_LEFT(cur) asn1_left(ASN1_CUR(cur))
/*
 * The next byte: taken before a visitor and after it, the two are the element
 * whole, identifier and length included, which is what a signature covers.
 */
#define ASN1_PTR(cur) (ASN1_CUR(cur)->p)
/* the identifier octet of the next element, -1 at the end */
#define ASN1_TAG(cur) asn1_tag(ASN1_CUR(cur))
/* step over one element whatever it is; 0 when there is none */
#define ASN1_SKIP(cur) asn1_skip(ASN1_CUR(cur))
/*
 * Fail the document unless the run has been read to its end. The visitors do
 * this where a block ends; it is for a run that is not read in a block, a
 * document made with asn1_open(), and for a block that wants to know before
 * its own end.
 */
#define ASN1_END(cur) asn1_end(ASN1_CUR(cur))
/*
 * Leave what is left of a run unread, so that where its block ends there is
 * nothing left: the "..." of a type that may grow, and the members a caller
 * does not read. What is skipped is not looked at, and may be anything.
 */
#define ASN1_SKIP_REST(cur) asn1_skip_rest(ASN1_CUR(cur))
/* fail the document for a reason of the caller's own: what it read is DER
 * and is still not acceptable */
#define ASN1_FAIL(cur) asn1_refuse(ASN1_CUR(cur))
/*
 * What has to hold of what was read, and the reason when it does not: with
 * @cond false the document fails with @code, as doc.err.
 *
 *   #define E_KEY_SIZE	(ASN1_E_CALLER + 0)
 *   #define E_EXPONENT	(ASN1_E_CALLER + 1)
 *
 *   ASN1_BIGNUM(seq, n, n_len);
 *   ASN1_INT(seq, e);
 *   ASN1_ENSURE(seq, n_len >= 256, E_KEY_SIZE);
 *   ASN1_ENSURE(seq, e >= 65537 && (e & 1), E_EXPONENT);
 *
 * It says what is accepted and not what is refused, so a case that was not
 * thought of is refused. It is an expression, 1 when @cond holds. Once the
 * document has failed @cond is not evaluated and it is 0, so what an element
 * that was missing should have set is not read, and the first reason is the
 * one kept.
 *
 * It is checked where it is written. One in the block of an _OPTIONAL visitor,
 * or of a walk, is not checked when that block does not run: what has to hold
 * of every document is written outside of them.
 *
 * ASN1_E_CALLER is the first code that is the caller's to give a meaning, the
 * ones below are this header's and <crypto/x509.h>'s. 0 is no reason, and
 * fails the document with ASN1_E_REFUSED. doc.at is the element after what was
 * read last, as it is with ASN1_FAIL().
 */
#define ASN1_ENSURE(cur, cond, code) \
	__ASN1_ENSURE(__ASN1_ID(c), cur, cond, code)

/*
 * @oid of @size bytes is the OID written as a string literal, "\x2a\x86...":
 * a length against a constant and then, the literal's bytes being constants
 * too, a word or two of the document against immediates.
 */
#define ASN1_OID_IS(oid, size, lit) \
	((size) == sizeof(lit) - 1 && asn1_same((oid), (lit), sizeof(lit) - 1))

/*
 * With CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE every element a visitor takes is
 * logged, its type, its length and what it holds: asn1_describe() writes the
 * line and debug1() carries it, from the function the visitor is in.
 */
#ifdef CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE
#define __ASN1_AT(c) const u8 *c##_at = (c)->p
#define __ASN1_TRACE(c) ({ \
	char __asn1_text[ASN1_DESCRIBE_MAX]; \
	asn1_describe(c##_at, (size_t)((c)->p - c##_at), \
	              __asn1_text, sizeof(__asn1_text)); \
	debug1("asn1 %s", __asn1_text); \
})
#else
#define __ASN1_AT(c) do { } while (0)
#define __ASN1_TRACE(c) do { } while (0)
#endif

/*
 * What a visitor declares for itself is spelled __asn1_<what>_<n>, with a
 * number of its own, so that it captures no name of the caller's and none of
 * the visitor it is nested in. The run is evaluated once, and before the
 * names the caller asked for are declared, so an element may be called what
 * its parent is called.
 *
 * The block is the rest of the argument list and not one argument, so that a
 * comma in it is a comma and not the end of it.
 */
#define __ASN1_ID(what) STR_CONCAT(__asn1_##what##_, __COUNTER__)
#define __ASN1_TAG(c) c##_tag
#define __ASN1_GOT(c) c##_got

#define __ASN1_ENSURE(c, cur, cond, code) ({ \
	struct asn1 *c = ASN1_CUR(cur); \
	c->doc->err ? 0 : (cond) ? 1 : asn1_fail_why(c, c->p, (code)); \
})

/* what a visitor is worth when its element is not there */
#define __ASN1_OPT(c) 0
#define __ASN1_REQ(c) asn1_fail(c, (c)->p, ASN1_E_MISSING)

#define __ASN1_VISIT(c, miss, cur, decl, get, end, ...) ({ \
	struct asn1 *c = ASN1_CUR(cur); \
	__ASN1_AT(c); \
	decl; \
	(get) ? ({ __ASN1_TRACE(c); __VA_ARGS__; end; 1; }) : miss(c); \
})
/* the ones that hand out a value: nothing of it is left to look for */
#define __ASN1_VISIT_VAL(c, miss, cur, decl, get, ...) \
	__ASN1_VISIT(c, miss, cur, decl, get, (void)0, __VA_ARGS__)

#define __VISIT_ASN1(c, miss, cur, tag, obj, ...) \
	__ASN1_VISIT(c, miss, cur, \
	             const unsigned int __ASN1_TAG(c) = (tag); \
	             struct asn1 obj, \
	             asn1_get(c, __ASN1_TAG(c), &obj), \
	             asn1_close(&obj, __ASN1_TAG(c)), __VA_ARGS__)
#define __VISIT_ASN1_ANY(c, miss, cur, tag, obj, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             unsigned int tag _unused; struct asn1 obj, \
	             asn1_any(c, &tag, &obj), __VA_ARGS__)
#define __VISIT_ASN1_BUF(c, miss, cur, tag, buf, size, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             const u8 *buf _unused; size_t size _unused, \
	             asn1_get_buf(c, (tag), &buf, &size), __VA_ARGS__)
#define __VISIT_ASN1_NUM(c, miss, cur, tag, num, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, s64 num _unused, \
	             asn1_get_num(c, (tag), &num), __VA_ARGS__)
#define __VISIT_ASN1_BIGNUM(c, miss, cur, num, size, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             const u8 *num _unused; size_t size _unused, \
	             asn1_get_bignum(c, &num, &size), __VA_ARGS__)
#define __VISIT_ASN1_BOOL(c, miss, cur, val, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, int val _unused, \
	             asn1_get_bool(c, &val), __VA_ARGS__)
#define __VISIT_ASN1_NULL(c, miss, cur, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, do { } while (0), \
	             asn1_get_null(c), __VA_ARGS__)
#define __VISIT_ASN1_BITS(c, miss, cur, bits, size, unused, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             const u8 *bits _unused; size_t size _unused; \
	             unsigned int unused _unused, \
	             asn1_get_bits(c, &bits, &size, &unused), __VA_ARGS__)
#define __VISIT_ASN1_OID(c, miss, cur, oid, size, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             const u8 *oid _unused; size_t size _unused, \
	             asn1_get_oid(c, &oid, &size), __VA_ARGS__)
#define __VISIT_ASN1_STR(c, miss, cur, str, size, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, \
	             const char *str _unused; size_t size _unused, \
	             asn1_get_str(c, &str, &size), __VA_ARGS__)
#define __VISIT_ASN1_TIME(c, miss, cur, when, ...) \
	__ASN1_VISIT_VAL(c, miss, cur, s64 when _unused, \
	             asn1_get_time(c, &when), __VA_ARGS__)

/*
 * The ones that assign. What an assignment is worth is what its target holds
 * after it, in the target's type, so comparing that with what was assigned is
 * the range check of every type, a bit-field's too, and names the target once.
 * It leaves the top bit of sixty-four to tell: a target that is unsigned and
 * that wide is read for with asn1_get_u64().
 */
#define __ASN1_FROM(c) c##_from
#define __ASN1_VAL(c) c##_val
#define __ASN1_LEN(c) c##_len
#define __ASN1_CNT(c) c##_cnt
#define __ASN1_STORE(dst, val) ((u64)((dst) = (val)) == (u64)(val))
#define __ASN1_IS_U64(dst) \
	(sizeof((dst) + 0) == sizeof(u64) && (__typeof__((dst) + 0))-1 > 0)

/*
 * The condition a caller may add to an assignment, and the code to fail with:
 * nothing, or the one, or both. @fail is who fails, @on what and @at where.
 * A condition by itself that is a constant is a code whose condition was
 * forgotten, and would hold for every document: it does not compile.
 */
#ifdef __cplusplus
#define __ASN1_VARIES(cond) \
	static_assert(!__builtin_constant_p(cond), \
	              "a code needs a condition before it")
#else
/* gcc puts off __builtin_constant_p() until it optimizes, so this is told by
 * type: 0 times a constant is a null pointer, and of no type of its own */
#define __ASN1_VARIES(cond) \
	_Static_assert(sizeof(*(1 ? (void *)((long)!(cond) * 0l) : \
	                            (int *)0)) != sizeof(int), \
	               "a code needs a condition before it")
#endif
#define __ASN1_NTH(a, b, c, n, ...) n
#define __ASN1_HOLDS(fail, on, at, ...) \
	STR_CONCAT(__ASN1_HOLDS_, __ASN1_NTH(0, ##__VA_ARGS__, 2, 1, 0, 0)) \
		(fail, on, at, ##__VA_ARGS__)
#define __ASN1_HOLDS_0(fail, on, at) 1
#define __ASN1_HOLDS_1(fail, on, at, cond) ({ \
	__ASN1_VARIES(cond); \
	(cond) ? 1 : fail(on, at, ASN1_E_REFUSED); \
})
#define __ASN1_HOLDS_2(fail, on, at, cond, code) \
	((cond) ? 1 : fail(on, at, (code)))

#define __ASN1_ASSIGN(c, miss, cur, decl, get, store, ...) ({ \
	struct asn1 *c = ASN1_CUR(cur); \
	const u8 *__ASN1_FROM(c) = c->p; \
	__ASN1_AT(c); \
	decl; \
	(get) ? ({ \
		__ASN1_TRACE(c); \
		(store) ? __ASN1_HOLDS(asn1_fail_why, c, __ASN1_FROM(c), \
		                       ##__VA_ARGS__) : \
		          asn1_fail(c, __ASN1_FROM(c), ASN1_E_RANGE); \
	}) : miss(c); \
})
#define __ASN1_ASSIGN_NUM(c, miss, cur, tag, dst, ...) \
	__ASN1_ASSIGN(c, miss, cur, s64 __ASN1_VAL(c), \
	              __ASN1_IS_U64(dst) ? \
	              asn1_get_u64(c, (tag), (u64 *)&__ASN1_VAL(c)) : \
	              asn1_get_num(c, (tag), &__ASN1_VAL(c)), \
	              __ASN1_STORE(dst, __ASN1_VAL(c)), ##__VA_ARGS__)
#define __ASN1_ASSIGN_BOOL(c, miss, cur, dst, ...) \
	__ASN1_ASSIGN(c, miss, cur, int __ASN1_VAL(c), \
	              asn1_get_bool(c, &__ASN1_VAL(c)), \
	              __ASN1_STORE(dst, __ASN1_VAL(c)), ##__VA_ARGS__)
#define __ASN1_ASSIGN_TIME(c, miss, cur, dst, ...) \
	__ASN1_ASSIGN(c, miss, cur, s64 __ASN1_VAL(c), \
	              asn1_get_time(c, &__ASN1_VAL(c)) && \
	              (!__ASN1_IS_U64(dst) || __ASN1_VAL(c) >= 0 || \
	               asn1_fail(c, __ASN1_FROM(c), ASN1_E_RANGE)), \
	              __ASN1_STORE(dst, __ASN1_VAL(c)), ##__VA_ARGS__)
#define __ASN1_ASSIGN_RUN(c, miss, cur, type, get, ptr, size, ...) \
	__ASN1_ASSIGN(c, miss, cur, \
	              type *__ASN1_VAL(c); size_t __ASN1_LEN(c), get, \
	              ((ptr) = __ASN1_VAL(c), \
	               __ASN1_STORE(size, __ASN1_LEN(c))), ##__VA_ARGS__)
#define __ASN1_ASSIGN_BUF(c, miss, cur, tag, ptr, size, ...) \
	__ASN1_ASSIGN_RUN(c, miss, cur, const u8, \
	                  asn1_get_buf(c, (tag), &__ASN1_VAL(c), \
	                               &__ASN1_LEN(c)), \
	                  ptr, size, ##__VA_ARGS__)
#define __ASN1_ASSIGN_BIGNUM(c, miss, cur, ptr, size, ...) \
	__ASN1_ASSIGN_RUN(c, miss, cur, const u8, \
	                  asn1_get_bignum(c, &__ASN1_VAL(c), &__ASN1_LEN(c)), \
	                  ptr, size, ##__VA_ARGS__)
#define __ASN1_ASSIGN_OID(c, miss, cur, ptr, size, ...) \
	__ASN1_ASSIGN_RUN(c, miss, cur, const u8, \
	                  asn1_get_oid(c, &__ASN1_VAL(c), &__ASN1_LEN(c)), \
	                  ptr, size, ##__VA_ARGS__)
#define __ASN1_ASSIGN_STR(c, miss, cur, ptr, size, ...) \
	__ASN1_ASSIGN_RUN(c, miss, cur, const char, \
	                  asn1_get_str(c, &__ASN1_VAL(c), &__ASN1_LEN(c)), \
	                  ptr, size, ##__VA_ARGS__)
#define __ASN1_ASSIGN_BITS(c, miss, cur, ptr, size, unused, ...) \
	__ASN1_ASSIGN(c, miss, cur, \
	              const u8 *__ASN1_VAL(c); size_t __ASN1_LEN(c); \
	              unsigned int __ASN1_CNT(c), \
	              asn1_get_bits(c, &__ASN1_VAL(c), &__ASN1_LEN(c), \
	                            &__ASN1_CNT(c)), \
	              ((ptr) = __ASN1_VAL(c), \
	               __ASN1_STORE(size, __ASN1_LEN(c)) && \
	               __ASN1_STORE(unused, __ASN1_CNT(c))), ##__VA_ARGS__)

/* an element ends in the step of the loop, where continue ends it too */
#define __VISIT_ASN1_ARRAY(c, cur, tag, obj, ...) ({ \
	struct asn1 *c = ASN1_CUR(cur); \
	const unsigned int __ASN1_TAG(c) = (tag); \
	for (struct asn1 obj; ({ \
		__ASN1_AT(c); \
		int __ASN1_GOT(c) = asn1_get(c, __ASN1_TAG(c), &obj); \
		if (__ASN1_GOT(c)) \
			__ASN1_TRACE(c); \
		__ASN1_GOT(c); \
	}); asn1_close(&obj, __ASN1_TAG(c))) { \
		__VA_ARGS__; \
	} \
})

#define __VISIT_ASN1_EACH(c, cur, tag, obj, ...) ({ \
	struct asn1 *c = ASN1_CUR(cur); \
	for (;;) { \
		unsigned int tag _unused; \
		struct asn1 obj; \
		__ASN1_AT(c); \
		if (!asn1_any(c, &tag, &obj)) \
			break; \
		__ASN1_TRACE(c); \
		__VA_ARGS__; \
	} \
})

/*
 * Every visitor of one element comes twice. VISIT_ASN1_*() is the member the
 * schema says is there: with another element next, or none, the document
 * fails, ASN1_E_MISSING. VISIT_ASN1_*_OPTIONAL() is the one that may be
 * absent: its block does not run and nothing has happened. What is there and
 * is not a value of its type fails the document with either. Both are
 * expressions, 1 when the block ran and 0 when it did not.
 */

/*
 * The next element of @cur when its identifier octet is @tag: the block runs
 * with @obj, a run of its own over the contents, to visit in turn. That is
 * any tag there is, [n] included: ASN1_CTX(n), ASN1_CTX_PRIM(n).
 *
 * Where the block ends, @obj has to have been read to its end, or the
 * document fails: see ASN1_SKIP_REST(). That is for a tag that is
 * constructed, SEQUENCE, SET and ASN1_CTX(n), whose contents are elements.
 * The contents of a primitive one are bytes, ASN1_PTR(obj) and
 * ASN1_LEFT(obj) of them, and nothing is asked about those.
 */
#define VISIT_ASN1(cur, tag, obj, ...) \
	__VISIT_ASN1(__ASN1_ID(c), __ASN1_REQ, cur, tag, obj, __VA_ARGS__)
#define VISIT_ASN1_OPTIONAL(cur, tag, obj, ...) \
	__VISIT_ASN1(__ASN1_ID(c), __ASN1_OPT, cur, tag, obj, __VA_ARGS__)

#define VISIT_ASN1_SEQ(cur, obj, ...) \
	VISIT_ASN1(cur, ASN1_SEQUENCE, obj, __VA_ARGS__)
#define VISIT_ASN1_SEQ_OPTIONAL(cur, obj, ...) \
	VISIT_ASN1_OPTIONAL(cur, ASN1_SEQUENCE, obj, __VA_ARGS__)
#define VISIT_ASN1_SET(cur, obj, ...) \
	VISIT_ASN1(cur, ASN1_SET, obj, __VA_ARGS__)
#define VISIT_ASN1_SET_OPTIONAL(cur, obj, ...) \
	VISIT_ASN1_OPTIONAL(cur, ASN1_SET, obj, __VA_ARGS__)

/* [n] EXPLICIT: what it wraps is in @obj */
#define VISIT_ASN1_CTX(cur, n, obj, ...) \
	VISIT_ASN1(cur, ASN1_CTX(n), obj, __VA_ARGS__)
#define VISIT_ASN1_CTX_OPTIONAL(cur, n, obj, ...) \
	VISIT_ASN1_OPTIONAL(cur, ASN1_CTX(n), obj, __VA_ARGS__)

/*
 * The next element whatever it is: @tag is declared too, and says. What was
 * not asked for by type is not held to one: nothing looks at what the block
 * left of @obj. That goes for VISIT_ASN1_EACH() below too.
 */
#define VISIT_ASN1_ANY(cur, tag, obj, ...) \
	__VISIT_ASN1_ANY(__ASN1_ID(c), __ASN1_REQ, cur, tag, obj, __VA_ARGS__)
#define VISIT_ASN1_ANY_OPTIONAL(cur, tag, obj, ...) \
	__VISIT_ASN1_ANY(__ASN1_ID(c), __ASN1_OPT, cur, tag, obj, __VA_ARGS__)

/*
 * The elements of @cur from here on while their identifier octet is @tag,
 * SEQUENCE OF and SET OF, and with VISIT_ASN1_EACH() every one that is left
 * whatever it is. The block is the body of the walk: break and continue are
 * the walk's. Neither is an expression, nor has it an _OPTIONAL form: a list
 * may be empty. An element of VISIT_ASN1_ARRAY() ends where the block does,
 * as one of VISIT_ASN1() does, and where continue leaves it; break leaves
 * the walk, and that element with it.
 */
#define VISIT_ASN1_ARRAY(cur, tag, obj, ...) \
	__VISIT_ASN1_ARRAY(__ASN1_ID(c), cur, tag, obj, __VA_ARGS__)
#define VISIT_ASN1_EACH(cur, tag, obj, ...) \
	__VISIT_ASN1_EACH(__ASN1_ID(c), cur, tag, obj, __VA_ARGS__)

/* the contents of an element of @tag as they are, @size bytes at @buf */
#define VISIT_ASN1_BUF(cur, tag, buf, size, ...) \
	__VISIT_ASN1_BUF(__ASN1_ID(c), __ASN1_REQ, cur, tag, buf, size, \
	                 __VA_ARGS__)
#define VISIT_ASN1_BUF_OPTIONAL(cur, tag, buf, size, ...) \
	__VISIT_ASN1_BUF(__ASN1_ID(c), __ASN1_OPT, cur, tag, buf, size, \
	                 __VA_ARGS__)
#define VISIT_ASN1_OCTETS(cur, buf, size, ...) \
	VISIT_ASN1_BUF(cur, ASN1_OCTET_STRING, buf, size, __VA_ARGS__)
#define VISIT_ASN1_OCTETS_OPTIONAL(cur, buf, size, ...) \
	VISIT_ASN1_BUF_OPTIONAL(cur, ASN1_OCTET_STRING, buf, size, __VA_ARGS__)

/*
 * An INTEGER, an s64. One that is wider fails the document, ASN1_E_RANGE: it
 * is VISIT_ASN1_BIGNUM() that reads a modulus, and VISIT_ASN1_BUF() with
 * ASN1_INTEGER a serial number, which may be anything.
 */
#define VISIT_ASN1_INT(cur, num, ...) \
	__VISIT_ASN1_NUM(__ASN1_ID(c), __ASN1_REQ, cur, ASN1_INTEGER, num, \
	                 __VA_ARGS__)
#define VISIT_ASN1_INT_OPTIONAL(cur, num, ...) \
	__VISIT_ASN1_NUM(__ASN1_ID(c), __ASN1_OPT, cur, ASN1_INTEGER, num, \
	                 __VA_ARGS__)
#define VISIT_ASN1_ENUM(cur, num, ...) \
	__VISIT_ASN1_NUM(__ASN1_ID(c), __ASN1_REQ, cur, ASN1_ENUMERATED, num, \
	                 __VA_ARGS__)
#define VISIT_ASN1_ENUM_OPTIONAL(cur, num, ...) \
	__VISIT_ASN1_NUM(__ASN1_ID(c), __ASN1_OPT, cur, ASN1_ENUMERATED, num, \
	                 __VA_ARGS__)

/*
 * An INTEGER that is not negative, as the @size bytes of its magnitude at
 * @num, most significant first and at least one. A negative one fails the
 * document.
 */
#define VISIT_ASN1_BIGNUM(cur, num, size, ...) \
	__VISIT_ASN1_BIGNUM(__ASN1_ID(c), __ASN1_REQ, cur, num, size, \
	                    __VA_ARGS__)
#define VISIT_ASN1_BIGNUM_OPTIONAL(cur, num, size, ...) \
	__VISIT_ASN1_BIGNUM(__ASN1_ID(c), __ASN1_OPT, cur, num, size, \
	                    __VA_ARGS__)

/* @val is an int, 0 or 1 */
#define VISIT_ASN1_BOOL(cur, val, ...) \
	__VISIT_ASN1_BOOL(__ASN1_ID(c), __ASN1_REQ, cur, val, __VA_ARGS__)
#define VISIT_ASN1_BOOL_OPTIONAL(cur, val, ...) \
	__VISIT_ASN1_BOOL(__ASN1_ID(c), __ASN1_OPT, cur, val, __VA_ARGS__)
#define VISIT_ASN1_NULL(cur, ...) \
	__VISIT_ASN1_NULL(__ASN1_ID(c), __ASN1_REQ, cur, __VA_ARGS__)
#define VISIT_ASN1_NULL_OPTIONAL(cur, ...) \
	__VISIT_ASN1_NULL(__ASN1_ID(c), __ASN1_OPT, cur, __VA_ARGS__)

/* @size bytes at @bits, of which the last @unused bits, 0 to 7, are not it */
#define VISIT_ASN1_BITS(cur, bits, size, unused, ...) \
	__VISIT_ASN1_BITS(__ASN1_ID(c), __ASN1_REQ, cur, bits, size, unused, \
	                  __VA_ARGS__)
#define VISIT_ASN1_BITS_OPTIONAL(cur, bits, size, unused, ...) \
	__VISIT_ASN1_BITS(__ASN1_ID(c), __ASN1_OPT, cur, bits, size, unused, \
	                  __VA_ARGS__)

/* the contents, to compare: ASN1_OID_IS(oid, size, "\x2a\x86\x48...") */
#define VISIT_ASN1_OID(cur, oid, size, ...) \
	__VISIT_ASN1_OID(__ASN1_ID(c), __ASN1_REQ, cur, oid, size, __VA_ARGS__)
#define VISIT_ASN1_OID_OPTIONAL(cur, oid, size, ...) \
	__VISIT_ASN1_OID(__ASN1_ID(c), __ASN1_OPT, cur, oid, size, __VA_ARGS__)

/*
 * A string of any of the types of ASN1_STR_TAGS, @size bytes at @str. They
 * are the document's own bytes: nothing terminates them, and nothing has
 * checked that they are of the alphabet their type allows.
 */
#define VISIT_ASN1_STR(cur, str, size, ...) \
	__VISIT_ASN1_STR(__ASN1_ID(c), __ASN1_REQ, cur, str, size, __VA_ARGS__)
#define VISIT_ASN1_STR_OPTIONAL(cur, str, size, ...) \
	__VISIT_ASN1_STR(__ASN1_ID(c), __ASN1_OPT, cur, str, size, __VA_ARGS__)

/*
 * A UTCTime or a GeneralizedTime as an s64 of seconds since 1970, in the
 * forms DER and RFC 5280 have them: to the second, and in Z. This one calls
 * asn1_time(), which CONFIG_CRYPTO_TRANSFORM_ASN1 builds.
 */
#define VISIT_ASN1_TIME(cur, when, ...) \
	__VISIT_ASN1_TIME(__ASN1_ID(c), __ASN1_REQ, cur, when, __VA_ARGS__)
#define VISIT_ASN1_TIME_OPTIONAL(cur, when, ...) \
	__VISIT_ASN1_TIME(__ASN1_ID(c), __ASN1_OPT, cur, when, __VA_ARGS__)

/*
 * The same without a block, for when all it would do is assign: where
 * VISIT_ASN1_INT() hands the value to a block, ASN1_INT(seq, n) puts it into
 * @n, which is a variable, a member of a structure, a bit-field or ids[i++],
 * and is evaluated once, when there is a value for it.
 *
 *   key->version = 1;
 *   ASN1_INT_OPTIONAL(seq, key->version);
 *   ASN1_BIGNUM(seq, key->n, key->n_len);
 *
 * They come in the same two forms and are worth the same. A plain one fails
 * the document when the element is absent. An _OPTIONAL one leaves what it
 * was given alone, so what is in there before is the DEFAULT of the schema.
 *
 * What is assigned to is of the caller's type, any integer there is, and what
 * it can hold is the range: a value that does not fit it fails the document,
 * ASN1_E_RANGE, and is not cut short. A u64 takes all of its range, and no
 * unsigned type takes a negative number. That holds for the @size of bytes
 * too. Like anything a block collects it is good when doc.err is 0, and not
 * before.
 *
 * Bytes are not copied: a pointer into the document is what is assigned, and
 * it lives as long as the document's bytes do.
 *
 * What the value has to be besides goes last, a condition and the reason when
 * it does not hold, as the schema has its (1..MAX):
 *
 *   ASN1_INT(seq, key->version, key->version <= 2, E_VERSION);
 *   ASN1_BIGNUM(seq, r, r_len, r_len > 1 || r[0]);
 *
 * The condition is evaluated after the assignment, and when it is false the
 * document fails at that element, with the code, or with ASN1_E_REFUSED where
 * none is given. It is ASN1_ENSURE() for one element, with the codes that has;
 * but it is about the element, so the default that an absent _OPTIONAL one
 * leaves in place is not held to it, and with ASN1_ENSURE() after it is.
 */
#define ASN1_INT(cur, dst, ...) \
	__ASN1_ASSIGN_NUM(__ASN1_ID(c), __ASN1_REQ, cur, ASN1_INTEGER, dst, \
	                  ##__VA_ARGS__)
#define ASN1_INT_OPTIONAL(cur, dst, ...) \
	__ASN1_ASSIGN_NUM(__ASN1_ID(c), __ASN1_OPT, cur, ASN1_INTEGER, dst, \
	                  ##__VA_ARGS__)
#define ASN1_ENUM(cur, dst, ...) \
	__ASN1_ASSIGN_NUM(__ASN1_ID(c), __ASN1_REQ, cur, ASN1_ENUMERATED, dst, \
	                  ##__VA_ARGS__)
#define ASN1_ENUM_OPTIONAL(cur, dst, ...) \
	__ASN1_ASSIGN_NUM(__ASN1_ID(c), __ASN1_OPT, cur, ASN1_ENUMERATED, dst, \
	                  ##__VA_ARGS__)
/* 0 or 1 */
#define ASN1_BOOL(cur, dst, ...) \
	__ASN1_ASSIGN_BOOL(__ASN1_ID(c), __ASN1_REQ, cur, dst, ##__VA_ARGS__)
#define ASN1_BOOL_OPTIONAL(cur, dst, ...) \
	__ASN1_ASSIGN_BOOL(__ASN1_ID(c), __ASN1_OPT, cur, dst, ##__VA_ARGS__)
/* seconds since 1970, a time_t or an s64 */
#define ASN1_TIME(cur, dst, ...) \
	__ASN1_ASSIGN_TIME(__ASN1_ID(c), __ASN1_REQ, cur, dst, ##__VA_ARGS__)
#define ASN1_TIME_OPTIONAL(cur, dst, ...) \
	__ASN1_ASSIGN_TIME(__ASN1_ID(c), __ASN1_OPT, cur, dst, ##__VA_ARGS__)
/* @ptr to the bytes and @size of them, as the visitors hand them out */
#define ASN1_BUF(cur, tag, ptr, size, ...) \
	__ASN1_ASSIGN_BUF(__ASN1_ID(c), __ASN1_REQ, cur, tag, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_BUF_OPTIONAL(cur, tag, ptr, size, ...) \
	__ASN1_ASSIGN_BUF(__ASN1_ID(c), __ASN1_OPT, cur, tag, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_OCTETS(cur, ptr, size, ...) \
	ASN1_BUF(cur, ASN1_OCTET_STRING, ptr, size, ##__VA_ARGS__)
#define ASN1_OCTETS_OPTIONAL(cur, ptr, size, ...) \
	ASN1_BUF_OPTIONAL(cur, ASN1_OCTET_STRING, ptr, size, ##__VA_ARGS__)
#define ASN1_BIGNUM(cur, ptr, size, ...) \
	__ASN1_ASSIGN_BIGNUM(__ASN1_ID(c), __ASN1_REQ, cur, ptr, size, \
	                     ##__VA_ARGS__)
#define ASN1_BIGNUM_OPTIONAL(cur, ptr, size, ...) \
	__ASN1_ASSIGN_BIGNUM(__ASN1_ID(c), __ASN1_OPT, cur, ptr, size, \
	                     ##__VA_ARGS__)
#define ASN1_OID(cur, ptr, size, ...) \
	__ASN1_ASSIGN_OID(__ASN1_ID(c), __ASN1_REQ, cur, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_OID_OPTIONAL(cur, ptr, size, ...) \
	__ASN1_ASSIGN_OID(__ASN1_ID(c), __ASN1_OPT, cur, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_STR(cur, ptr, size, ...) \
	__ASN1_ASSIGN_STR(__ASN1_ID(c), __ASN1_REQ, cur, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_STR_OPTIONAL(cur, ptr, size, ...) \
	__ASN1_ASSIGN_STR(__ASN1_ID(c), __ASN1_OPT, cur, ptr, size, \
	                  ##__VA_ARGS__)
#define ASN1_BITS(cur, ptr, size, unused, ...) \
	__ASN1_ASSIGN_BITS(__ASN1_ID(c), __ASN1_REQ, cur, ptr, size, unused, \
	                   ##__VA_ARGS__)
#define ASN1_BITS_OPTIONAL(cur, ptr, size, unused, ...) \
	__ASN1_ASSIGN_BITS(__ASN1_ID(c), __ASN1_OPT, cur, ptr, size, unused, \
	                   ##__VA_ARGS__)

__END_DECLS

#endif
