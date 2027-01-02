/*
 * The MIT License (MIT)                      Type, length, value: the visitors
 *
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

#ifndef __CRYPTO_TLV_H__
#define __CRYPTO_TLV_H__

#include <hpc/compiler.h>
#include <stddef.h>

__BEGIN_DECLS

/*
 * DER is one format. Type, length and value are in every other protocol, and
 * no two write them the same way, so here the visitor is told the format: a
 * constant, one of the TLV_* below, which says how wide the type and the
 * length are, what the length counts, and what comes between two elements.
 *
 *   struct tlv_doc doc;
 *
 *   VISIT_TLV_DOC(doc, body, len, {
 *           TLV_BE16(doc, version);
 *           TLV_BYTES(doc, 32, random);
 *           TLV_VEC(doc, TLV_L8, session, session_len);
 *           TLV_VEC(doc, TLV_L16, suites, suites_len);
 *           TLV_VEC(doc, TLV_L8, methods, methods_len);
 *           VISIT_TLV_VEC_OPTIONAL(doc, TLV_L16, exts, {
 *                   VISIT_TLV_CASES(exts, TLV_TLS_EXTENSION, ext, {
 *                           TLV_CASE(0x0010, VISIT_TLV_VEC(ext, TLV_L16, names, {
 *                                   ...
 *                           }));
 *                   });
 *           });
 *   });
 *   if (doc.err)
 *           return -EBADMSG;
 *
 * An element is cut out of what holds it before its block runs, and what holds
 * it is already past it. So one that lies about its size can reach no further
 * than its parent, and the next one does not depend on how much of this one
 * was read.
 *
 * Where a block ends, what it was handed has to have ended too, or the
 * document fails, TLV_E_TRAILING; TLV_SKIP_REST() says that the rest is left
 * on purpose. A walk is where a reader meets what it does not know, and is to
 * pass over it: VISIT_TLV_EACH() asks it only of a value that was begun.
 *
 * Once a document has failed nothing more of it is read: every visitor and
 * every assignment is 0 and every run of it is at its end, so loops end too.
 * The blocks that are running still finish, on what they had: what they
 * collected is not to be used before doc.err has been looked at.
 *
 * Nothing is allocated or copied, what is handed out points into the caller's
 * bytes, and all of it is inline: the format is a constant, so what is left of
 * it is the loads and the bounds tests a reader of that one format would have,
 * and with each of them the one of whether the document has failed.
 */

/*
 * The widths of the type and of the length, in bits, both big endian and the
 * length counting the value and nothing else. A format is one of these, and
 * what it does differently or'ed to it.
 */
#define TLV_8_8		__TLV_FMT(1, 1)
#define TLV_8_16	__TLV_FMT(1, 2)
#define TLV_8_24	__TLV_FMT(1, 3)
#define TLV_8_32	__TLV_FMT(1, 4)
#define TLV_16_8	__TLV_FMT(2, 1)
#define TLV_16_16	__TLV_FMT(2, 2)
#define TLV_16_24	__TLV_FMT(2, 3)
#define TLV_16_32	__TLV_FMT(2, 4)
#define TLV_32_16	__TLV_FMT(4, 2)
#define TLV_32_24	__TLV_FMT(4, 3)
#define TLV_32_32	__TLV_FMT(4, 4)
/* seven bits and nine, in two bytes */
#define TLV_7_9		__TLV_7_9
/* both are the integers of RFC 9000, one, two, four or eight bytes */
#define TLV_VAR_VAR	__TLV_FMT(__TLV_VAR, __TLV_VAR)
/*
 * The tag and the length of BER, and not of DER: a length may be written
 * longer than it need be, and the type is the tag as specifications print it,
 * 0x9f02, up to four bytes. The indefinite length is not read.
 */
#define TLV_BER		__TLV_FMT(__TLV_TAG, __TLV_TAG)

/* no type: a length and what it counts, for VISIT_TLV_VEC() and TLV_VEC() */
#define TLV_L8		__TLV_FMT(0, 1)
#define TLV_L16		__TLV_FMT(0, 2)
#define TLV_L24		__TLV_FMT(0, 3)
#define TLV_L32		__TLV_FMT(0, 4)
#define TLV_LVAR	__TLV_FMT(0, __TLV_VAR)

/* the type and the length are little endian, or as this machine has them */
#define TLV_LE		((u64)1 << 40)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define TLV_NATIVE	TLV_LE
#else
#define TLV_NATIVE	((u64)0)
#endif
/* the length is in front of the type */
#define TLV_LENGTH_FIRST ((u64)1 << 41)
/* the length counts the element whole, or the value and the type */
#define TLV_WHOLE	((u64)1 << 42)
#define TLV_WITH_TYPE	((u64)1 << 43)
/* the length is in units of @n bytes, up to 15 */
#define TLV_UNIT(n)	((u64)(n) << 12)
/* @n bytes between the type and the length, flags mostly: see TLV_HEAD() */
#define TLV_GAP(n)	((u64)(n) << 8)
/*
 * Every element takes up a multiple of @n bytes, 2, 4 or 8, which its length
 * does not count. What it is filled up with is not looked at, and after the
 * last one of a run it may be missing.
 */
#define TLV_PAD(n)	((u64)(n) << 16)
/* the type @t is an element by itself, without a length, and is no element:
 * visitors step over it */
#define TLV_NOP(t)	((u64)1 << 44 | (u64)(t) << 24)
/* the type @t, or a length of 0, is the end, whatever follows it */
#define TLV_EOL(t)	((u64)1 << 45 | (u64)(t) << 32)
#define TLV_ZERO_ENDS	((u64)1 << 46)

/* the ones that are in use */
#define TLV_TLS_EXTENSION TLV_16_16			/* RFC 8446 4.2    */
#define TLV_TLS_HANDSHAKE TLV_8_24			/* RFC 8446 4      */
#define TLV_QUIC_PARAM	TLV_VAR_VAR			/* RFC 9000 18     */
#define TLV_HTTP3_FRAME	TLV_VAR_VAR			/* RFC 9114 7.1    */
#define TLV_PROXY2	TLV_8_16			/* PROXY protocol  */
#define TLV_IP_OPTION	(TLV_8_8 | TLV_WHOLE | TLV_NOP(1) | TLV_EOL(0))
#define TLV_TCP_OPTION	TLV_IP_OPTION			/* RFC 9293 3.1    */
#define TLV_IP6_OPTION	(TLV_8_8 | TLV_NOP(0))		/* RFC 8200 4.2    */
#define TLV_ND_OPTION	(TLV_8_8 | TLV_WHOLE | TLV_UNIT(8)) /* RFC 4861 4.6 */
#define TLV_DHCP_OPTION	(TLV_8_8 | TLV_NOP(0) | TLV_EOL(255)) /* RFC 2132 2 */
#define TLV_DHCP6_OPTION TLV_16_16			/* RFC 8415 21.1   */
#define TLV_EDNS_OPTION	TLV_16_16			/* RFC 6891 6.1.2  */
#define TLV_RADIUS	(TLV_8_8 | TLV_WHOLE)		/* RFC 2865 5      */
#define TLV_DIAMETER \
	(TLV_32_24 | TLV_GAP(1) | TLV_WHOLE | TLV_PAD(4)) /* RFC 6733 4.1  */
#define TLV_STUN	(TLV_16_16 | TLV_PAD(4))	/* RFC 8489 14     */
#define TLV_SCTP_CHUNK \
	(TLV_8_16 | TLV_GAP(1) | TLV_WHOLE | TLV_PAD(4)) /* RFC 9260 3.2   */
#define TLV_SCTP_PARAM	(TLV_16_16 | TLV_WHOLE | TLV_PAD(4)) /* and 3.2.1  */
#define TLV_LLDP	(TLV_7_9 | TLV_EOL(0))		/* IEEE 802.1AB    */
/* struct nlattr and struct rtattr: the type has NLA_F_* in it */
#define TLV_NETLINK \
	(TLV_16_16 | TLV_LENGTH_FIRST | TLV_NATIVE | TLV_WHOLE | TLV_PAD(4))
/* advertising data: a length of 0 ends it early */
#define TLV_BLUETOOTH \
	(TLV_8_8 | TLV_LENGTH_FIRST | TLV_WITH_TYPE | TLV_ZERO_ENDS)
/* payment cards, where bytes of 0 may be between two elements */
#define TLV_EMV		(TLV_BER | TLV_NOP(0))

/* why a document failed: the err of a struct tlv_doc. The ones <crypto/asn1.h>
 * has too are the same numbers */
#define TLV_E_TRUNCATED	1	/* an element runs past what holds it   */
#define TLV_E_LENGTH	2	/* a length that cannot be one          */
#define TLV_E_TYPE	3	/* a tag of more than four bytes        */
#define TLV_E_RANGE	5	/* a value that does not fit            */
#define TLV_E_TRAILING	6	/* a block ended with something left    */
#define TLV_E_MISSING	7	/* no element, and not _OPTIONAL        */
#define TLV_E_REFUSED	8	/* TLV_FAIL(): the caller's reasons     */
#define TLV_E_CALLER	256	/* from here on: the caller's own codes */

struct tlv_doc;

/* a run of bytes: a document, or the value of one of its elements */
struct tlv {
	const u8 *p;		/* the next byte                        */
	const u8 *e;		/* one past the last byte of this run   */
	const u8 *head;		/* the element it is the value of       */
	struct tlv_doc *doc;	/* the document it is a run of          */
};

/*
 * A document, which the caller declares and VISIT_TLV_DOC() fills. Its runs
 * point to it: it is visited where it was declared, and is not copied.
 */
struct tlv_doc {
	struct tlv cur;		/* the run the document itself is       */
	const u8 *at;		/* where it was wrong                   */
	unsigned int err;	/* TLV_E_*, 0 while nothing is          */
};

/* what the macros below are made of */
#include <crypto/internal/tlv.h>

/*
 * A document is @bytes of @pdu. The block runs with @doc as the run of them,
 * to read with what follows, and where it ends all of them have to have been
 * read. The visitor is worth nothing: what was wrong is doc.err, 0 for
 * nothing, and doc.at, the element it was. There is nothing to release, so the
 * block may be left by return or goto, and the end is then not looked for.
 *
 * tlv_open() is the first half of it, for a document that is not read in one
 * block, and TLV_END() the other.
 */
#define VISIT_TLV_DOC(doc, pdu, bytes, ...) \
	__VISIT_TLV_DOC(__TLV_ID(d), doc, pdu, bytes, __VA_ARGS__)

/*
 * Every element of @cur, which is a run or a document, to the end of it, in
 * the order they are in: @type is its type, a u64, and @val a run over its
 * value. break and continue are the walk's, and inside a switch break is the
 * switch's.
 *
 * A value the block does not touch is passed over. One it has begun to read it
 * has to have read to the end, or said TLV_SKIP_REST(val); one that has to be
 * empty is TLV_END(val).
 */
#define VISIT_TLV_EACH(cur, fmt, type, val, ...) \
	__VISIT_TLV_EACH(__TLV_ID(c), cur, fmt, type, val, __VA_ARGS__)

/*
 * The same walk, for when all there is to do depends on the type:
 *
 *   VISIT_TLV_CASES(doc, TLV_TCP_OPTION, val, {
 *           TLV_CASE(2, TLV_BE16(val, mss, mss >= 536, E_MSS));
 *           TLV_CASE(3, TLV_U8(val, scale, scale <= 14, E_SCALE));
 *           TLV_CASE(4, {
 *                   TLV_END(val);
 *                   sack = 1;
 *           });
 *   });
 *
 * It is a switch, and the block has nothing in it but cases: one type twice
 * does not compile, and what is to be done for every element needs
 * VISIT_TLV_EACH(). @want is a constant, or a range of them, 0x10 ... 0x1f. An
 * element without a case is passed over, or is TLV_DEFAULT()'s, which has its
 * type in @type.
 *
 * A case does not run on into the next one. break leaves it, and continue goes
 * on to the next element, which after a case is the same thing.
 */
#define VISIT_TLV_CASES(cur, fmt, val, ...) \
	__VISIT_TLV_CASES(cur, fmt, val, __VA_ARGS__)
#define TLV_CASE(want, ...)	__TLV_CASE(want, __VA_ARGS__)
#define TLV_DEFAULT(type, ...)	__TLV_DEFAULT(type, __VA_ARGS__)

/*
 * The next element of @cur, when it is of type @want: for a format whose order
 * is given. With another one next, or none, the document fails, TLV_E_MISSING,
 * or with _OPTIONAL the block does not run and the element is left for the
 * visitor after it. An expression, 1 when the block ran and 0 when not.
 */
#define VISIT_TLV(cur, fmt, want, val, ...) \
	__VISIT_TLV(__TLV_ID(c), __TLV_REQ, cur, fmt, want, val, __VA_ARGS__)
#define VISIT_TLV_OPTIONAL(cur, fmt, want, val, ...) \
	__VISIT_TLV(__TLV_ID(c), __TLV_OPT, cur, fmt, want, val, __VA_ARGS__)

/*
 * A length and what it counts, without a type: @fmt is one of TLV_L*. It is
 * absent when @cur is at its end. A list of them is a loop,
 *
 *   while (!TLV_DONE(names))
 *           VISIT_TLV_VEC(names, TLV_L8, name, { ... });
 */
#define VISIT_TLV_VEC(cur, fmt, val, ...) \
	VISIT_TLV(cur, fmt, 0, val, __VA_ARGS__)
#define VISIT_TLV_VEC_OPTIONAL(cur, fmt, val, ...) \
	VISIT_TLV_OPTIONAL(cur, fmt, 0, val, __VA_ARGS__)

/*
 * The same two without a block, for when all it would do is assign: @ptr is
 * pointed at the value, and @size is how much of it there is, in whatever
 * integer type, TLV_E_RANGE when it does not fit. An _OPTIONAL one leaves both
 * alone when there is no element.
 *
 * A condition may go last, and after it the code to fail with when it does not
 * hold, at that element; without a code it is TLV_E_REFUSED:
 *
 *   TLV_BUF(doc, TLV_LLDP, 1, id, id_len, id_len >= 2, E_CHASSIS);
 */
#define TLV_BUF(cur, fmt, want, ptr, size, ...) \
	__TLV_BUF(__TLV_ID(c), __TLV_REQ, cur, fmt, want, ptr, size, \
	          ##__VA_ARGS__)
#define TLV_BUF_OPTIONAL(cur, fmt, want, ptr, size, ...) \
	__TLV_BUF(__TLV_ID(c), __TLV_OPT, cur, fmt, want, ptr, size, \
	          ##__VA_ARGS__)
#define TLV_VEC(cur, fmt, ptr, size, ...) \
	TLV_BUF(cur, fmt, 0, ptr, size, ##__VA_ARGS__)
#define TLV_VEC_OPTIONAL(cur, fmt, ptr, size, ...) \
	TLV_BUF_OPTIONAL(cur, fmt, 0, ptr, size, ##__VA_ARGS__)

/*
 * What is not an element: the next bytes of a run as a number, into a variable
 * or a member of whatever integer type, TLV_E_RANGE when it does not fit. A
 * value is read with these, and so is what is in front of the elements. The
 * document fails when the bytes are not there; for what may be absent, ask
 * TLV_DONE() first. A condition and a code may go last, as above:
 *
 *   TLV_BE16(val, mss, mss >= 536, E_MSS);
 *
 * Each is an expression, 1 when it assigned, and a list of numbers is a loop
 * that asks: without it the one that failed would be used as if it had not.
 *
 *   while (!TLV_DONE(groups) && TLV_BE16(groups, group))
 *           offered |= group_bit(group);
 */
#define TLV_U8(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 1, 0, dst, ##__VA_ARGS__)
#define TLV_BE16(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 2, 0, dst, ##__VA_ARGS__)
#define TLV_BE24(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 3, 0, dst, ##__VA_ARGS__)
#define TLV_BE32(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 4, 0, dst, ##__VA_ARGS__)
#define TLV_BE64(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 8, 0, dst, ##__VA_ARGS__)
#define TLV_LE16(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 2, 1, dst, ##__VA_ARGS__)
#define TLV_LE24(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 3, 1, dst, ##__VA_ARGS__)
#define TLV_LE32(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 4, 1, dst, ##__VA_ARGS__)
#define TLV_LE64(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, 8, 1, dst, ##__VA_ARGS__)
/* the integer of RFC 9000 */
#define TLV_VARINT(cur, dst, ...) \
	__TLV_NUM(__TLV_ID(c), cur, __TLV_VAR, 0, dst, ##__VA_ARGS__)
/* the next @n bytes, and all that are left, which may be none */
#define TLV_BYTES(cur, n, ptr, ...) \
	__TLV_BYTES(__TLV_ID(c), cur, n, ptr, ##__VA_ARGS__)
#define TLV_REST(cur, ptr, size, ...) \
	__TLV_REST(__TLV_ID(c), cur, ptr, size, ##__VA_ARGS__)

/* step over @n bytes, which have to be there: a header nobody asks about */
#define TLV_SKIP_BYTES(cur, n) tlv_skip_bytes(TLV_CUR(cur), (n))
/* step over one element whatever its type; 0 when there is none */
#define TLV_SKIP(cur, fmt) \
	__TLV_SKIP(__TLV_ID(c), cur, fmt)
/* leave what is left of a run unread, and unlooked at */
#define TLV_SKIP_REST(cur) tlv_skip_rest(TLV_CUR(cur))
/* fail the document unless the run is at its end: what a block that ends does,
 * for a value that has to be empty and for a run that is not read in a block */
#define TLV_END(cur) tlv_end(TLV_CUR(cur))

/* nothing is left of the run, or the document has failed */
#define TLV_DONE(cur) tlv_done(TLV_CUR(cur))
/* what is left: how many bytes, and where */
#define TLV_LEFT(cur) tlv_left(TLV_CUR(cur))
#define TLV_PTR(cur) (TLV_CUR(cur)->p)
/*
 * The first byte of the element @val is the value of: the flags of a TLV_GAP()
 * are behind the type there, and from it to the end of the value is what is
 * hashed when an element is.
 */
#define TLV_HEAD(val) (TLV_CUR(val)->head)

/* doc.err and doc.at, for where there is a run and not the document */
#define TLV_ERROR(cur) (TLV_CUR(cur)->doc->err)
#define TLV_ERROR_AT(cur) (TLV_CUR(cur)->doc->at)

/* fail the document for a reason of the caller's own */
#define TLV_FAIL(cur) tlv_fail(TLV_CUR(cur), TLV_CUR(cur)->p, TLV_E_REFUSED)
/*
 * What has to hold of what was read, and the code to fail with when it does
 * not, TLV_E_CALLER and up: for what takes more than one element to tell, or
 * is about one that may be absent. It is 1 when @cond holds, and once the
 * document has failed @cond is not evaluated.
 *
 *   TLV_ENSURE(exts, seen & SEEN_KEY_SHARE, E_NO_KEY_SHARE);
 */
#define TLV_ENSURE(cur, cond, code) \
	__TLV_ENSURE(__TLV_ID(c), cur, cond, code)

__END_DECLS

#endif
