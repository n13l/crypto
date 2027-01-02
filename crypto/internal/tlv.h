/*
 * The MIT License (MIT)                    What the visitors of <crypto/tlv.h>
 *                                                                    expand to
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

#ifndef __CRYPTO_INTERNAL_TLV_H__
#define __CRYPTO_INTERNAL_TLV_H__

#ifndef __CRYPTO_TLV_H__
#error "include <crypto/tlv.h>"
#endif

#include <mem/unaligned.h>
#include <crypto/internal/visit.h>

/*
 * A format: how the type is written in the low four bits, and the length in
 * the next, as a number of bytes or one of the two below; then four bits each
 * of TLV_GAP(), TLV_UNIT() and TLV_PAD(), the types of TLV_NOP() and TLV_EOL()
 * from bits 24 and 32, and from 40 what is there or not.
 */
#define __TLV_VAR	5
#define __TLV_TAG	6
#define __TLV_FMT(t, l)	((u64)(t) | (u64)(l) << 4)
#define __TLV_7_9	((u64)1 << 47)
#define __TLV_HAS_NOP	((u64)1 << 44)
#define __TLV_HAS_EOL	((u64)1 << 45)

static inline struct tlv *
tlv_run_cur(struct tlv *c)
{
	return c;
}

static inline struct tlv *
tlv_doc_cur(struct tlv_doc *doc)
{
	return &doc->cur;
}

/* the run of either: what a visitor is given, or a caller's function takes */
#ifdef __cplusplus
extern "C++" {
static inline struct tlv *tlv_cur(struct tlv *c) { return c; }
static inline struct tlv *tlv_cur(struct tlv_doc *doc) { return &doc->cur; }
}
#define TLV_CUR(cur) tlv_cur(&(cur))
#else
#define TLV_CUR(cur) \
	_Generic((cur), struct tlv: tlv_run_cur, \
	                struct tlv_doc: tlv_doc_cur)(&(cur))
#endif

static inline void
tlv_open(struct tlv_doc *doc, const void *pdu, size_t bytes)
{
	const u8 *p = (const u8 *)pdu;

	doc->cur.p = doc->cur.head = p;
	doc->cur.e = bytes ? p + bytes : p;
	doc->cur.doc = doc;
	doc->at = NULL;
	doc->err = 0;
}

/* the first failure is the one kept; 0 is no reason, and is the caller's own */
static inline int
tlv_fail(struct tlv *c, const u8 *at, unsigned int code)
{
	struct tlv_doc *doc = c->doc;

	if (!doc->err) {
		doc->err = code ? code : TLV_E_REFUSED;
		doc->at = at;
	}
	c->p = c->e;
	return 0;
}

/* whether there is anything to read for, the document not having failed in
 * another of its runs: if it has, this one ends too */
static inline int
tlv_live(struct tlv *c)
{
	if (likely(!c->doc->err))
		return 1;
	c->p = c->e;
	return 0;
}

static inline int
tlv_done(const struct tlv *c)
{
	return c->p == c->e || c->doc->err;
}

static inline size_t
tlv_left(const struct tlv *c)
{
	return (size_t)(c->e - c->p);
}

static inline void
tlv_skip_rest(struct tlv *c)
{
	c->p = c->e;
}

static inline int
tlv_end(struct tlv *c)
{
	if (unlikely(c->p != c->e))
		return tlv_fail(c, c->p, TLV_E_TRAILING);
	return !c->doc->err;
}

/* @n bytes as a number, which are there */
static inline u64
tlv_load(const u8 *p, unsigned int n, int le)
{
	switch (n) {
	case 1:
		return p[0];
	case 2:
		return le ? get_u16_le(p) : get_u16_be(p);
	case 3:
		return le ? (u32)p[2] << 16 | (u32)p[1] << 8 | p[0] :
		            (u32)p[0] << 16 | (u32)p[1] << 8 | p[2];
	case 4:
		return le ? get_u32_le(p) : get_u32_be(p);
	case 8:
		return le ? get_u64_le(p) : get_u64_be(p);
	default:
		return 0;
	}
}

/*
 * A number of @kind bytes, or an integer of RFC 9000: the two top bits of the
 * first byte are how many bytes there are, 1, 2, 4 or 8, and the others the
 * number. @at is past it, and what is returned is the TLV_E_* or 0.
 */
static inline unsigned int
tlv_num(const u8 **at, const u8 *e, unsigned int kind, int le, u64 *num)
{
	const u8 *p = *at;
	size_t left = (size_t)(e - p);
	unsigned int n = kind;

	if (kind == __TLV_VAR) {
		if (unlikely(!left))
			return TLV_E_TRUNCATED;
		n = 1u << (p[0] >> 6);
	}
	if (unlikely(left < n))
		return TLV_E_TRUNCATED;
	*num = tlv_load(p, n, le);
	if (kind == __TLV_VAR)
		*num &= ((u64)1 << (8 * n - 2)) - 1;
	*at = p + n;
	return 0;
}

/* a tag of BER: five bits all set say that there is more of it, and the top
 * bit of each byte after that whether it is the last */
static inline unsigned int
tlv_ber_tag(const u8 **at, const u8 *e, u64 *tag)
{
	const u8 *p = *at;
	size_t left = (size_t)(e - p), i = 1;
	u32 t;

	if (unlikely(!left))
		return TLV_E_TRUNCATED;
	t = p[0];
	if ((t & 0x1f) == 0x1f) {
		do {
			if (unlikely(i == 4))
				return TLV_E_TYPE;
			if (unlikely(i == left))
				return TLV_E_TRUNCATED;
			t = t << 8 | p[i];
		} while (p[i++] & 0x80);
	}
	*tag = t;
	*at = p + i;
	return 0;
}

/* and a length: a byte, or how many bytes it is in, one to four */
static inline unsigned int
tlv_ber_len(const u8 **at, const u8 *e, u64 *len)
{
	const u8 *p = *at;
	size_t left = (size_t)(e - p);
	unsigned int k, i;
	u64 n;

	if (unlikely(!left))
		return TLV_E_TRUNCATED;
	n = p[0];
	k = 0;
	if (n >= 0x80) {
		k = (unsigned int)n & 0x7f;
		if (unlikely(k - 1 > 3))
			return TLV_E_LENGTH;
		if (unlikely(left - 1 < k))
			return TLV_E_TRUNCATED;
		for (n = 0, i = 1; i <= k; i++)
			n = n << 8 | p[i];
	}
	*len = n;
	*at = p + 1 + k;
	return 0;
}

/*
 * The next element of @c, which has to be of type @want unless @any will do:
 * its type and its value, and @c past it and what it is filled up with. 0 when
 * there is none, or not that one, which is then still the next; or the
 * document has failed. @fmt is a constant wherever this is inlined, and with
 * it every test here that is not of the bytes.
 */
static inline int
tlv_next(struct tlv *c, const u64 fmt, const int any, const u64 want,
         u64 *type, struct tlv *val)
{
	const unsigned int tk = fmt & 15, lk = fmt >> 4 & 15;
	const unsigned int gap = fmt >> 8 & 15, unit = fmt >> 12 & 15;
	const unsigned int pad = fmt >> 16 & 15;
	const int le = !!(fmt & TLV_LE);
	const u8 *p, *from, *e = c->e;
	unsigned int why;
	u64 t = 0, n = 0;
	size_t head = 0, fill;

	if (!tlv_live(c))
		return 0;
again:
	p = c->p;
	if (p == e)
		return 0;
	if (fmt & TLV_LENGTH_FIRST) {
		why = tlv_num(&p, e, lk, le, &n);
		if (unlikely(why))
			goto fail;
		if ((fmt & TLV_ZERO_ENDS) && !n)
			goto end;
	}
	from = p;
	if (fmt & __TLV_7_9) {
		why = tlv_num(&p, e, 2, le, &n);
		t = n >> 9;
		n &= 0x1ff;
	} else if (tk == __TLV_TAG) {
		why = tlv_ber_tag(&p, e, &t);
	} else {
		why = tlv_num(&p, e, tk, le, &t);
	}
	if (unlikely(why))
		goto fail;
	if ((fmt & __TLV_HAS_NOP) && t == (fmt >> 24 & 0xff)) {
		c->p = p;
		goto again;
	}
	if ((fmt & __TLV_HAS_EOL) && t == (fmt >> 32 & 0xff))
		goto end;
	if (!any && t != want)
		return 0;
	if (fmt & TLV_WITH_TYPE)
		head = (size_t)(p - from);
	why = TLV_E_TRUNCATED;
	if (unlikely((size_t)(e - p) < gap))
		goto fail;
	p += gap;
	if (!(fmt & (TLV_LENGTH_FIRST | __TLV_7_9))) {
		why = lk == __TLV_TAG ? tlv_ber_len(&p, e, &n) :
		                        tlv_num(&p, e, lk, le, &n);
		if (unlikely(why))
			goto fail;
		if ((fmt & TLV_ZERO_ENDS) && !n)
			goto end;
	}

	if (unit)
		n *= unit;
	if (fmt & TLV_WHOLE)
		head = (size_t)(p - c->p);
	if (fmt & (TLV_WHOLE | TLV_WITH_TYPE)) {
		why = TLV_E_LENGTH;
		if (unlikely(n < head))
			goto fail;
		n -= head;
	}
	why = TLV_E_TRUNCATED;
	if (unlikely(n > (size_t)(e - p)))
		goto fail;

	*type = t;
	val->p = p;
	val->e = p + n;
	val->head = c->p;
	val->doc = c->doc;
	p += n;
	if (pad) {
		fill = -(size_t)(p - c->p) & (pad - 1);
		p += fill < (size_t)(e - p) ? fill : (size_t)(e - p);
	}
	c->p = p;
	return 1;
end:
	c->p = e;
	return 0;
fail:
	return tlv_fail(c, c->p, why);
}

static inline int
tlv_get_num(struct tlv *c, unsigned int kind, int le, u64 *num)
{
	unsigned int why;

	if (!tlv_live(c))
		return 0;
	why = tlv_num(&c->p, c->e, kind, le, num);
	return likely(!why) ? 1 : tlv_fail(c, c->p, why);
}

static inline int
tlv_get_bytes(struct tlv *c, size_t n, const u8 **ptr)
{
	if (!tlv_live(c))
		return 0;
	if (unlikely(n > tlv_left(c)))
		return tlv_fail(c, c->p, TLV_E_TRUNCATED);
	*ptr = c->p;
	c->p += n;
	return 1;
}

static inline int
tlv_skip_bytes(struct tlv *c, size_t n)
{
	const u8 *skipped;

	return tlv_get_bytes(c, n, &skipped);
}

static inline int
tlv_get_rest(struct tlv *c, const u8 **ptr, size_t *size)
{
	*size = tlv_left(c);
	return tlv_get_bytes(c, *size, ptr);
}

/*
 * What a visitor declares for itself is spelled __tlv_<what>_<n>, so that it
 * captures no name of the caller's and none of the visitor it is nested in.
 * The run, the format and the type are evaluated once, and before the names
 * the caller asked for are declared, so a value may be called what its parent
 * is called.
 */
#define __TLV_ID(what) STR_CONCAT(__tlv_##what##_, __COUNTER__)
#define __TLV_F(c) c##_fmt
#define __TLV_TYPE(c) c##_type
#define __TLV_WANT(c) c##_want
#define __TLV_FROM(c) c##_from
#define __TLV_VAL(c) c##_val
#define __TLV_LEN(c) c##_len

/* what a visitor is worth when its element is not there: a document that has
 * failed keeps the reason it has */
#define __TLV_OPT(c) 0
#define __TLV_REQ(c) tlv_fail(c, (c)->p, TLV_E_MISSING)

#define __VISIT_TLV_DOC(d, doc, pdu, bytes, ...) ({ \
	struct tlv_doc *d = &(doc); \
	tlv_open(d, (pdu), (bytes)); \
	__VA_ARGS__; \
	(void)tlv_end(&d->cur); \
})

#define __VISIT_TLV(c, miss, cur, fmt, want, val, ...) ({ \
	struct tlv *c = TLV_CUR(cur); \
	const u64 __TLV_F(c) = (fmt), __TLV_WANT(c) = (want); \
	u64 __TLV_TYPE(c); \
	struct tlv val; \
	tlv_next(c, __TLV_F(c), 0, __TLV_WANT(c), &__TLV_TYPE(c), &val) ? \
		({ __VA_ARGS__; (void)tlv_end(&val); 1; }) : miss(c); \
})

/* a value ends in the step of the loop, where continue ends it too: one that
 * is where it was has not been begun */
#define __VISIT_TLV_EACH(c, cur, fmt, type, val, ...) ({ \
	struct tlv *c = TLV_CUR(cur); \
	const u64 __TLV_F(c) = (fmt); \
	u64 __TLV_TYPE(c); \
	const u8 *__TLV_FROM(c); \
	for (struct tlv val; \
	     tlv_next(c, __TLV_F(c), 1, 0, &__TLV_TYPE(c), &val) && \
	     (__TLV_FROM(c) = val.p, 1); \
	     (void)(val.p == __TLV_FROM(c) || tlv_end(&val))) { \
		const u64 type _unused = __TLV_TYPE(c); \
		__VA_ARGS__; \
	} \
})

/*
 * The type of a walk by cases has the one name, which a walk inside it hides:
 * a case is of the walk it is written in. The label is not in parentheses, for
 * a range is none that could be.
 */
#define __VISIT_TLV_CASES(cur, fmt, val, ...) \
	VISIT_TLV_EACH(cur, fmt, __tlv_case, val, \
	               switch (__tlv_case) { __VA_ARGS__ })
#define __TLV_CASE(want, ...) \
	case want: { \
		__VA_ARGS__; \
	} break
#define __TLV_DEFAULT(type, ...) \
	default: { \
		const u64 type _unused = __tlv_case; \
		__VA_ARGS__; \
	} break

#define __TLV_SKIP(c, cur, fmt) ({ \
	struct tlv *c = TLV_CUR(cur), __TLV_VAL(c); \
	u64 __TLV_TYPE(c); \
	tlv_next(c, (fmt), 1, 0, &__TLV_TYPE(c), &__TLV_VAL(c)); \
})

/* the ones that assign: <crypto/internal/visit.h> has how */
#define __TLV_ASSIGN(c, miss, cur, decl, get, store, ...) ({ \
	struct tlv *c = TLV_CUR(cur); \
	const u8 *__TLV_FROM(c) = c->p; \
	decl; \
	(get) ? (store) ? __VISIT_HOLDS(tlv_fail, c, __TLV_FROM(c), \
	                                ##__VA_ARGS__) : \
	                  tlv_fail(c, __TLV_FROM(c), TLV_E_RANGE) : \
	        miss(c); \
})
#define __TLV_BUF(c, miss, cur, fmt, want, ptr, size, ...) \
	__TLV_ASSIGN(c, miss, cur, struct tlv __TLV_VAL(c); u64 __TLV_TYPE(c), \
	             tlv_next(c, (fmt), 0, (want), &__TLV_TYPE(c), \
	                      &__TLV_VAL(c)) && \
	             (__TLV_FROM(c) = __TLV_VAL(c).head, 1), \
	             ((ptr) = __TLV_VAL(c).p, \
	              __VISIT_STORE(size, tlv_left(&__TLV_VAL(c)))), \
	             ##__VA_ARGS__)
#define __TLV_NUM(c, cur, kind, le, dst, ...) \
	__TLV_ASSIGN(c, __TLV_OPT, cur, u64 __TLV_VAL(c), \
	             tlv_get_num(c, kind, le, &__TLV_VAL(c)), \
	             __VISIT_STORE(dst, __TLV_VAL(c)) && \
	             (__VISIT_IS_U64(dst) || !(__TLV_VAL(c) >> 63)), \
	             ##__VA_ARGS__)
#define __TLV_BYTES(c, cur, n, ptr, ...) \
	__TLV_ASSIGN(c, __TLV_OPT, cur, const u8 *__TLV_VAL(c), \
	             tlv_get_bytes(c, (n), &__TLV_VAL(c)), \
	             ((ptr) = __TLV_VAL(c), 1), ##__VA_ARGS__)
#define __TLV_REST(c, cur, ptr, size, ...) \
	__TLV_ASSIGN(c, __TLV_OPT, cur, \
	             const u8 *__TLV_VAL(c); size_t __TLV_LEN(c), \
	             tlv_get_rest(c, &__TLV_VAL(c), &__TLV_LEN(c)), \
	             ((ptr) = __TLV_VAL(c), \
	              __VISIT_STORE(size, __TLV_LEN(c))), ##__VA_ARGS__)

#define __TLV_ENSURE(c, cur, cond, code) ({ \
	struct tlv *c = TLV_CUR(cur); \
	!tlv_live(c) ? 0 : (cond) ? 1 : tlv_fail(c, c->p, (code)); \
})

#endif
