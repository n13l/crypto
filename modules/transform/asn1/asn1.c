/*
 * ASN.1 in DER: the out-of-line half of <crypto/asn1.h>.
 *
 * Everything that reads an element here does it with the header's own
 * inlines, so what asn1_check() calls DER and what a visitor takes are the
 * same test and not two that have to be kept alike.
 */
#include <hpc/compiler.h>
#include <crypto/asn1.h>

/* a tree that compiles this in without configuring it: the Kconfig default */
#ifndef CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH
#define CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH 32
#endif

/* ---- the calendar ------------------------------------------------------- */

/* two decimal digits; anything else is remembered in *@bad */
static unsigned int
two(const u8 *p, unsigned int *bad)
{
	unsigned int a = (unsigned int)p[0] - '0', b = (unsigned int)p[1] - '0';

	*bad |= (a > 9) | (b > 9);
	return a * 10 + b;
}

/*
 * Days from 1970-01-01 to a date of the Gregorian calendar, run back as far
 * as year 0. Years are counted from March, so that the day a leap year adds
 * is the last of one; 400 of them are 146097 days whichever they are.
 */
static s64
days(unsigned int year, unsigned int mon, unsigned int day)
{
	s64 y = (s64)year - (mon <= 2);
	s64 era = (y >= 0 ? y : y - 399) / 400;
	unsigned int yoe = (unsigned int)(y - era * 400);
	unsigned int doy = (153 * (mon > 2 ? mon - 3 : mon + 9) + 2) / 5 +
	                   day - 1;
	unsigned int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;

	return era * 146097 + (s64)doe - 719468;
}

int
asn1_time(unsigned int tag, const u8 *text, size_t len, s64 *when)
{
	static const u8 mdays[] = { 31, 28, 31, 30, 31, 30,
	                            31, 31, 30, 31, 30, 31 };
	unsigned int year, mon, day, hour, min, sec, last, bad = 0;

	if (tag == ASN1_UTC_TIME && len == 13) {
		year = two(text, &bad);
		/* RFC 5280 4.1.2.5.1: 50 to 99 are the last century's */
		year += year < 50 ? 2000 : 1900;
		text += 2;
	} else if (tag == ASN1_GENERALIZED_TIME && len == 15) {
		year = two(text, &bad) * 100 + two(text + 2, &bad);
		text += 4;
	} else {
		return -1;
	}
	mon = two(text, &bad);
	day = two(text + 2, &bad);
	hour = two(text + 4, &bad);
	min = two(text + 6, &bad);
	sec = two(text + 8, &bad);

	if (bad || mon - 1 > 11 || hour > 23 || min > 59 || sec > 59 ||
	    text[10] != 'Z')
		return -1;
	last = mdays[mon - 1];
	if (mon == 2 && !(year % 4) && (year % 100 || !(year % 400)))
		last = 29;
	if (day - 1 >= last)
		return -1;

	*when = days(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec;
	return 0;
}

/* ---- text --------------------------------------------------------------- */

/* text into a buffer of fixed size: what does not fit is dropped, and said */
struct text {
	char *p, *e;
	int cut;
};

static void
put(struct text *t, char ch)
{
	if (t->p < t->e)
		*t->p++ = ch;
	else
		t->cut = 1;
}

static void
put_str(struct text *t, const char *s)
{
	while (*s)
		put(t, *s++);
}

static void
put_dec(struct text *t, u64 v)
{
	char digits[20];
	unsigned int n = 0;

	do {
		digits[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	while (n)
		put(t, digits[--n]);
}

static void
put_hex(struct text *t, const u8 *p, size_t n)
{
	static const char hex[] = "0123456789abcdef";

	for (; n; n--, p++) {
		put(t, hex[*p >> 4]);
		put(t, hex[*p & 15]);
	}
}

/*
 * The numbers of an OID, seven bits to the byte. The first byte's worth is
 * two of them: 40 times the first, which is 0, 1 or 2, plus the second, which
 * is under 40 unless the first is 2.
 */
static int
put_oid(struct text *t, const u8 *oid, size_t len)
{
	u64 v = 0;
	size_t i;
	int first = 1;

	if (!asn1_oid_ok(oid, len))
		return -1;
	for (i = 0; i < len; i++) {
		if (v >> 57)
			return -1;
		v = v << 7 | (oid[i] & 0x7f);
		if (oid[i] & 0x80)
			continue;
		if (first) {
			unsigned int arc = v < 80 ? (unsigned int)(v / 40) : 2;

			put(t, (char)('0' + arc));
			v -= arc * 40;
			first = 0;
		}
		put(t, '.');
		put_dec(t, v);
		v = 0;
	}
	return 0;
}

int
asn1_oid_text(const u8 *oid, size_t len, char *buf, size_t size)
{
	struct text t = { buf, buf + size, 0 };

	if (put_oid(&t, oid, len))
		return -1;
	put(&t, 0);
	if (t.cut)
		return -1;
	return (int)(t.p - buf) - 1;
}

const char *
asn1_tag_name(unsigned int tag)
{
	static const char *const names[32] = {
		[1] = "BOOLEAN", [2] = "INTEGER", [3] = "BIT STRING",
		[4] = "OCTET STRING", [5] = "NULL", [6] = "OBJECT IDENTIFIER",
		[7] = "ObjectDescriptor", [8] = "EXTERNAL", [9] = "REAL",
		[10] = "ENUMERATED", [11] = "EMBEDDED PDV",
		[12] = "UTF8String", [13] = "RELATIVE-OID", [14] = "TIME",
		[16] = "SEQUENCE", [17] = "SET", [18] = "NumericString",
		[19] = "PrintableString", [20] = "T61String",
		[21] = "VideotexString", [22] = "IA5String", [23] = "UTCTime",
		[24] = "GeneralizedTime", [25] = "GraphicString",
		[26] = "VisibleString", [27] = "GeneralString",
		[28] = "UniversalString", [29] = "CHARACTER STRING",
		[30] = "BMPString",
	};

	return tag & ~0x3fu ? NULL : names[tag & 0x1f];
}

/* an INTEGER of up to eight bytes in decimal, a longer one as it is */
static void
put_int(struct text *t, const u8 *p, size_t n)
{
	u64 x;
	size_t i;

	if (!asn1_int_ok(p, n) || n > 8) {
		put_hex(t, p, n);
		return;
	}
	x = (p[0] & 0x80) ? ~(u64)0 : 0;
	for (i = 0; i < n; i++)
		x = x << 8 | p[i];
	if (x >> 63) {
		put(t, '-');
		x = ~x + 1;
	}
	put_dec(t, x);
}

size_t
asn1_describe(const u8 *der, size_t len, char *buf, size_t size)
{
	struct asn1_doc doc = { { NULL, NULL, NULL }, NULL, 0 };
	struct asn1 c = { der, der + len, &doc }, v;
	struct text t = { buf, buf + size, 0 };
	const char *name;
	unsigned int tag;
	const u8 *p;
	size_t n;

	if (!size)
		return 0;
	/* room is kept for the terminator, and for the mark of a cut */
	t.e = size > 3 ? buf + size - 3 : buf;

	if (!asn1_any(&c, &tag, &v)) {
		put_str(&t, "not DER");
		goto out;
	}
	p = v.p;
	n = (size_t)(v.e - v.p);

	name = asn1_tag_name(tag);
	if (name) {
		put_str(&t, name);
	} else {
		static const char *const cls[4] = { "[UNIVERSAL ",
		                                    "[APPLICATION ", "[",
		                                    "[PRIVATE " };

		put_str(&t, cls[tag >> 6]);
		put_dec(&t, tag & 0x1f);
		put(&t, ']');
	}
	put(&t, '(');
	put_dec(&t, n);
	put(&t, ')');
	if ((tag & ASN1_CONSTRUCTED) || !n)
		goto out;

	put(&t, ' ');
	if (tag == ASN1_OBJECT_IDENTIFIER) {
		struct text was = t;

		if (put_oid(&t, p, n)) {
			t = was;
			put_hex(&t, p, n);
		}
	} else if (tag == ASN1_INTEGER || tag == ASN1_ENUMERATED) {
		put_int(&t, p, n);
	} else if (tag == ASN1_BOOLEAN) {
		put_str(&t, n == 1 && p[0] == 0xff ? "TRUE" :
		            n == 1 && p[0] == 0x00 ? "FALSE" : "?");
	} else if ((tag < 32 && ((ASN1_STR_TAGS >> tag) & 1)) ||
	           tag == ASN1_UTC_TIME || tag == ASN1_GENERALIZED_TIME) {
		put(&t, '"');
		for (; n; n--, p++)
			put(&t, *p >= 0x20 && *p < 0x7f && *p != '"' ?
			        (char)*p : '.');
		put(&t, '"');
	} else {
		put_hex(&t, p, n);
	}
out:
	if (t.cut && size > 3) {
		*t.p++ = '.';
		*t.p++ = '.';
	}
	*t.p = 0;
	return (size_t)(t.p - buf);
}

/* ---- the whole document ------------------------------------------------- */

/*
 * The universal types that are constructed. DER has every other one
 * primitive, the strings included, whose pieces are BER's.
 */
#define CONSTRUCTED_TYPES \
	((1u << 8) | (1u << 11) | (1u << 16) | (1u << 17) | (1u << 29))

/*
 * The contents of a universal primitive are a value of its type. @tag is the
 * whole identifier, so one of another class is none of these and passes.
 */
static int
value_ok(unsigned int tag, const u8 *p, size_t n)
{
	s64 when;

	switch (tag) {
	case ASN1_BOOLEAN:
		return n == 1 && (u8)(p[0] + 1) <= 1;
	case ASN1_INTEGER:
	case ASN1_ENUMERATED:
		return asn1_int_ok(p, n);
	case ASN1_BIT_STRING:
		/* unused bits of no bytes fail on the count: see the header */
		return n && p[0] <= 7 && !(p[n - 1] & ((1u << p[0]) - 1));
	case ASN1_NULL:
		return !n;
	case ASN1_OBJECT_IDENTIFIER:
	case 13:	/* RELATIVE-OID: the same numbers, none of them split */
		return asn1_oid_ok(p, n);
	case ASN1_UTC_TIME:
	case ASN1_GENERALIZED_TIME:
		return !asn1_time(tag, p, n, &when);
	}
	return 1;
}

/*
 * A constructed element is entered by remembering where its parent ends and
 * narrowing the run to it; the end of a run pops back. The elements are cut
 * by asn1_any(), so a child cannot end past its parent and the ends that are
 * stacked only ever grow.
 */
int
asn1_check(const u8 *der, size_t bytes, size_t *at)
{
	const u8 *ends[CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH];
	struct asn1_doc doc = { { NULL, NULL, NULL }, NULL, 0 };
	struct asn1 c = { der, bytes ? der + bytes : der, &doc }, v;
	unsigned int depth = 0, tag;
	const u8 *el;

	for (;;) {
		while (c.p == c.e) {
			if (!depth)
				return 0;
			c.e = ends[--depth];
		}
		el = c.p;
		if (!asn1_any(&c, &tag, &v))
			break;
		if (!(tag & 0xc0) && !(tag & ASN1_CONSTRUCTED) !=
		    !((CONSTRUCTED_TYPES >> (tag & 0x1f)) & 1)) {
			asn1_fail(&c, el, ASN1_E_TAG);
			break;
		}
		if (tag & ASN1_CONSTRUCTED) {
			if (depth == array_size(ends)) {
				asn1_fail(&c, el, ASN1_E_DEPTH);
				break;
			}
			ends[depth++] = c.e;
			c.p = v.p;
			c.e = v.e;
		} else if (!value_ok(tag, v.p, (size_t)(v.e - v.p))) {
			asn1_fail(&c, el, ASN1_E_VALUE);
			break;
		}
	}
	if (at)
		*at = (size_t)(doc.at - der);
	return (int)doc.err;
}
