/*
 * CBS, the reader BoringSSL and AWS-LC parse everything with, from the
 * vendored aws-lc: the closest thing there is to <crypto/asn1.h> in another
 * library. It reads in place and allocates nothing, as the visitors do, but
 * every step is a call into cbs.c and every failure is tested where it
 * happens.
 *
 * Only crypto/bytestring/cbs.c and crypto/asn1/posix_time.c are built, not
 * the library: run.sh compiles the two with -ffunction-sections and links
 * with --gc-sections, which leaves the handful of functions used here and
 * the three small things at the bottom of this file that they call.
 *
 * asn1-cbs-names.h is put in front of all three by run.sh. This program may
 * also be linked with OpenSSL, which has functions of the same names.
 */
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/posix_time.h>

#include "asn1-tasks.h"

#define CTX(n)		(CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | (n))
#define CTX_PRIM(n)	(CBS_ASN1_CONTEXT_SPECIFIC | (n))

static int
name_cn(CBS *name, const char **cn, size_t *len)
{
	CBS rdn, atv, oid, val;
	CBS_ASN1_TAG tag;

	while (CBS_len(name)) {
		if (!CBS_get_asn1(name, &rdn, CBS_ASN1_SET))
			return 0;
		while (CBS_len(&rdn)) {
			if (!CBS_get_asn1(&rdn, &atv, CBS_ASN1_SEQUENCE) ||
			    !CBS_get_asn1(&atv, &oid, CBS_ASN1_OBJECT) ||
			    !CBS_get_any_asn1(&atv, &val, &tag))
				return 0;
			if (CBS_mem_equal(&oid, (const uint8_t *)
			                  OID_COMMON_NAME, 3)) {
				*cn = (const char *)CBS_data(&val);
				*len = CBS_len(&val);
			}
		}
	}
	return 1;
}

static int
get_time(CBS *from, int64_t *when)
{
	CBS_ASN1_TAG tag;
	struct tm tm;
	CBS text;

	if (!CBS_get_any_asn1(from, &text, &tag))
		return 0;
	if (tag == CBS_ASN1_UTCTIME) {
		if (!CBS_parse_utc_time(&text, &tm, 0))
			return 0;
	} else if (tag != CBS_ASN1_GENERALIZEDTIME ||
	           !CBS_parse_generalized_time(&text, &tm, 0)) {
		return 0;
	}
	return OPENSSL_tm_to_posix(&tm, when);
}

/* a BIT STRING as its bytes, the count of unused bits taken off the front */
static int
get_bits(CBS *from, const unsigned char **bits, size_t *len)
{
	uint8_t unused;
	CBS val;

	if (!CBS_get_asn1(from, &val, CBS_ASN1_BITSTRING) ||
	    !CBS_is_valid_asn1_bitstring(&val) || !CBS_get_u8(&val, &unused))
		return 0;
	*bits = CBS_data(&val);
	*len = CBS_len(&val);
	return 1;
}

static int
extension(CBS *ext, struct cert_fields *f)
{
	CBS oid, val, seq, name;
	const unsigned char *bits;
	CBS_ASN1_TAG tag;
	int critical, ca;
	uint64_t num;
	size_t len;

	if (!CBS_get_asn1(ext, &oid, CBS_ASN1_OBJECT))
		return 0;
	if (CBS_peek_asn1_tag(ext, CBS_ASN1_BOOLEAN) &&
	    !CBS_get_asn1_bool(ext, &critical))
		return 0;
	if (!CBS_get_asn1(ext, &val, CBS_ASN1_OCTETSTRING))
		return 0;

	if (CBS_mem_equal(&oid, (const uint8_t *)OID_BASIC_CONSTRAINTS, 3)) {
		if (!CBS_get_asn1(&val, &seq, CBS_ASN1_SEQUENCE))
			return 0;
		if (CBS_peek_asn1_tag(&seq, CBS_ASN1_BOOLEAN)) {
			if (!CBS_get_asn1_bool(&seq, &ca))
				return 0;
			f->ca = (unsigned int)ca;
		}
		if (CBS_peek_asn1_tag(&seq, CBS_ASN1_INTEGER)) {
			if (!CBS_get_asn1_uint64(&seq, &num))
				return 0;
			f->pathlen = (int64_t)num;
		}
	} else if (CBS_mem_equal(&oid, (const uint8_t *)OID_KEY_USAGE, 3)) {
		if (!get_bits(&val, &bits, &len))
			return 0;
		f->usage = len ? bits[0] : 0;
	} else if (CBS_mem_equal(&oid, (const uint8_t *)
	                         OID_SUBJECT_ALT_NAME, 3)) {
		if (!CBS_get_asn1(&val, &seq, CBS_ASN1_SEQUENCE))
			return 0;
		while (CBS_len(&seq)) {
			if (!CBS_get_any_asn1(&seq, &name, &tag))
				return 0;
			f->names += tag == CTX_PRIM(2) || tag == CTX_PRIM(7);
		}
	}
	return 1;
}

static int
certificate(CBS *doc, struct cert_fields *f)
{
	CBS cert, tbs, wrap, serial, alg, name, validity, spki, exts, ext;
	uint64_t version;
	int present;

	if (!CBS_get_asn1(doc, &cert, CBS_ASN1_SEQUENCE) || CBS_len(doc) ||
	    !CBS_get_asn1(&cert, &tbs, CBS_ASN1_SEQUENCE))
		return 0;

	if (!CBS_get_optional_asn1(&tbs, &wrap, &present, CTX(0)))
		return 0;
	if (present) {
		if (!CBS_get_asn1_uint64(&wrap, &version) || CBS_len(&wrap))
			return 0;
		f->version = (int64_t)version;
	}
	if (!CBS_get_asn1(&tbs, &serial, CBS_ASN1_INTEGER) ||
	    !CBS_len(&serial))
		return 0;
	if (CBS_len(&serial) > 1 && !CBS_data(&serial)[0])
		CBS_skip(&serial, 1);
	f->serial = CBS_data(&serial);
	f->serial_len = CBS_len(&serial);

	if (!CBS_get_asn1(&tbs, &alg, CBS_ASN1_SEQUENCE) ||
	    !CBS_get_asn1(&tbs, &name, CBS_ASN1_SEQUENCE) ||
	    !name_cn(&name, &f->issuer, &f->issuer_len) ||
	    !CBS_get_asn1(&tbs, &validity, CBS_ASN1_SEQUENCE) ||
	    !get_time(&validity, &f->not_before) ||
	    !get_time(&validity, &f->not_after) || CBS_len(&validity) ||
	    !CBS_get_asn1(&tbs, &name, CBS_ASN1_SEQUENCE) ||
	    !name_cn(&name, &f->subject, &f->subject_len) ||
	    !CBS_get_asn1(&tbs, &spki, CBS_ASN1_SEQUENCE) ||
	    !CBS_get_asn1(&spki, &alg, CBS_ASN1_SEQUENCE) ||
	    !get_bits(&spki, &f->key, &f->key_len) || CBS_len(&spki))
		return 0;

	if (!CBS_get_optional_asn1(&tbs, NULL, NULL, CTX_PRIM(1)) ||
	    !CBS_get_optional_asn1(&tbs, NULL, NULL, CTX_PRIM(2)) ||
	    !CBS_get_optional_asn1(&tbs, &wrap, &present, CTX(3)) ||
	    CBS_len(&tbs))
		return 0;
	if (present) {
		if (!CBS_get_asn1(&wrap, &exts, CBS_ASN1_SEQUENCE) ||
		    CBS_len(&wrap))
			return 0;
		while (CBS_len(&exts)) {
			if (!CBS_get_asn1(&exts, &ext, CBS_ASN1_SEQUENCE) ||
			    !extension(&ext, f))
				return 0;
		}
	}
	return CBS_get_asn1(&cert, &alg, CBS_ASN1_SEQUENCE) &&
	       get_bits(&cert, &f->sig, &f->sig_len) && !CBS_len(&cert);
}

static uint64_t
cbs_cert(const unsigned char *der, size_t len)
{
	struct cert_fields f = CERT_FIELDS_INIT;
	CBS doc;

	CBS_init(&doc, der, len);
	return certificate(&doc, &f) ? cert_fold(&f) : 0;
}

/* an INTEGER that is not negative, without the zero that says so */
static int
get_magnitude(CBS *from, CBS *num)
{
	if (!CBS_get_asn1(from, num, CBS_ASN1_INTEGER) ||
	    !CBS_is_unsigned_asn1_integer(num))
		return 0;
	if (CBS_len(num) > 1 && !CBS_data(num)[0])
		CBS_skip(num, 1);
	return 1;
}

static uint64_t
cbs_sig(const unsigned char *der, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	CBS doc, seq, r, s;

	CBS_init(&doc, der, len);
	if (!CBS_get_asn1(&doc, &seq, CBS_ASN1_SEQUENCE) || CBS_len(&doc) ||
	    !get_magnitude(&seq, &r) || !get_magnitude(&seq, &s) ||
	    CBS_len(&seq))
		return 0;
	h = cmp_fold(h, CBS_data(&r), CBS_len(&r));
	return cmp_fold(h, CBS_data(&s), CBS_len(&s));
}

static int
walk(CBS *run, uint64_t *elements, uint64_t *bytes)
{
	CBS_ASN1_TAG tag;
	CBS obj;

	while (CBS_len(run)) {
		if (!CBS_get_any_asn1(run, &obj, &tag))
			return 0;
		++*elements;
		if (!(tag & CBS_ASN1_CONSTRUCTED))
			*bytes += CBS_len(&obj);
		else if (!walk(&obj, elements, bytes))
			return 0;
	}
	return 1;
}

static uint64_t
cbs_walk(const unsigned char *der, size_t len)
{
	uint64_t elements = 0, bytes = 0;
	CBS doc;

	CBS_init(&doc, der, len);
	return walk(&doc, &elements, &bytes) ? walk_fold(elements, bytes) : 0;
}

static const struct contestant all[] = {
	{ "cert", "aws-lc CBS", "CBS_get_asn1() and the rest", cbs_cert, 0 },
	{ "sig", "aws-lc CBS", "CBS_get_asn1()", cbs_sig, 0 },
	{ "walk", "aws-lc CBS", "CBS_get_any_asn1(), recursing", cbs_walk,
	  0 },
};

const struct contestants asn1_cbs = {
	all, sizeof(all) / sizeof(all[0]),
	"aws-lc " AWSLC_VERSION_NUMBER_STRING " (cbs.c alone)",
};

/*
 * What cbs.c and posix_time.c want from the rest of the library. Nothing
 * here is on a path that is timed, except the comparison of an OID, and that
 * one is the library's own in everything but where it lives.
 */
int
CRYPTO_memcmp(const void *a, const void *b, size_t len)
{
	const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
	uint8_t diff = 0;

	for (size_t i = 0; i < len; i++)
		diff |= x[i] ^ y[i];
	return diff;
}

int
OPENSSL_isdigit(int c)
{
	return c >= '0' && c <= '9';
}

void
ERR_put_error(int library, int unused, int reason, const char *file,
              unsigned line)
{
	(void)library, (void)unused, (void)reason, (void)file, (void)line;
}
