/*
 * OpenSSL, as it is installed on this machine.
 *
 * It has no reader like <crypto/asn1.h> to put beside it, and that is the
 * comparison: asked what is in a certificate, it builds the certificate,
 * an X509 with every name, time and extension allocated and its public key
 * decoded, and is then asked for the fields. That is what a program that
 * uses OpenSSL pays to know a certificate's notAfter, so it is what is
 * timed, the freeing included. Each extension read here is decoded once
 * more, by X509_get_ext_d2i(), as it would be for any caller.
 *
 * Its one primitive that only reads, ASN1_get_object(), does the walk.
 */
#include <time.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "asn1-tasks.h"

static int
name_cn(const X509_NAME *name, const char **cn, size_t *len)
{
	const ASN1_STRING *str;
	int at = -1, last = -1;

	while ((at = X509_NAME_get_index_by_NID(name, NID_commonName,
	                                        at)) >= 0)
		last = at;
	if (last < 0)
		return 1;
	str = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, last));
	if (!str)
		return 0;
	*cn = (const char *)ASN1_STRING_get0_data(str);
	*len = (size_t)ASN1_STRING_length(str);
	return 1;
}

static int
get_time(const ASN1_TIME *time, int64_t *when)
{
	struct tm tm;

	if (!ASN1_TIME_to_tm(time, &tm))
		return 0;
	*when = (int64_t)timegm(&tm);
	return 1;
}

static uint64_t
ossl_cert(const unsigned char *der, size_t len)
{
	struct cert_fields f = CERT_FIELDS_INIT;
	const ASN1_BIT_STRING *bits;
	const unsigned char *p = der;
	const ASN1_INTEGER *serial;
	BASIC_CONSTRAINTS *bc;
	ASN1_BIT_STRING *usage;
	GENERAL_NAMES *names;
	uint64_t sum = 0;
	X509 *x;

	x = d2i_X509(NULL, &p, (long)len);
	if (!x || p != der + len)
		goto out;

	f.version = X509_get_version(x);
	serial = X509_get0_serialNumber(x);
	f.serial = ASN1_STRING_get0_data(serial);
	f.serial_len = (size_t)ASN1_STRING_length(serial);
	if (!name_cn(X509_get_issuer_name(x), &f.issuer, &f.issuer_len) ||
	    !name_cn(X509_get_subject_name(x), &f.subject, &f.subject_len) ||
	    !get_time(X509_get0_notBefore(x), &f.not_before) ||
	    !get_time(X509_get0_notAfter(x), &f.not_after))
		goto out;
	bits = X509_get0_pubkey_bitstr(x);
	f.key = ASN1_STRING_get0_data(bits);
	f.key_len = (size_t)ASN1_STRING_length(bits);

	bc = X509_get_ext_d2i(x, NID_basic_constraints, NULL, NULL);
	if (bc) {
		f.ca = bc->ca ? 1 : 0;
		if (bc->pathlen)
			f.pathlen = ASN1_INTEGER_get(bc->pathlen);
	}
	usage = X509_get_ext_d2i(x, NID_key_usage, NULL, NULL);
	if (usage)
		f.usage = ASN1_STRING_length(usage) ?
		          ASN1_STRING_get0_data(usage)[0] : 0;
	names = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
	for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
		int type = sk_GENERAL_NAME_value(names, i)->type;

		f.names += type == GEN_DNS || type == GEN_IPADD;
	}

	X509_get0_signature(&bits, NULL, x);
	f.sig = ASN1_STRING_get0_data(bits);
	f.sig_len = (size_t)ASN1_STRING_length(bits);

	/* folded before anything is freed: the fields point into it */
	sum = cert_fold(&f);
	GENERAL_NAMES_free(names);
	ASN1_BIT_STRING_free(usage);
	BASIC_CONSTRAINTS_free(bc);
out:
	if (!sum)
		ERR_clear_error();
	X509_free(x);
	return sum;
}

/* d2i_X509() and X509_free() alone: what building the object costs */
static uint64_t
ossl_d2i(const unsigned char *der, size_t len)
{
	const unsigned char *p = der;
	X509 *x = d2i_X509(NULL, &p, (long)len);
	uint64_t ok = x && p == der + len;

	if (!ok)
		ERR_clear_error();
	X509_free(x);
	return ok;
}

static uint64_t
ossl_sig(const unsigned char *der, size_t len)
{
	const unsigned char *p = der;
	unsigned char num[2][256];
	uint64_t h = CMP_FOLD_INIT;
	const BIGNUM *r, *s;
	ECDSA_SIG *sig;

	sig = d2i_ECDSA_SIG(NULL, &p, (long)len);
	if (!sig || p != der + len) {
		ERR_clear_error();
		ECDSA_SIG_free(sig);
		return 0;
	}
	ECDSA_SIG_get0(sig, &r, &s);
	if (BN_num_bytes(r) > 256 || BN_num_bytes(s) > 256) {
		ECDSA_SIG_free(sig);
		return 0;
	}
	h = cmp_fold(h, num[0], (size_t)BN_bn2bin(r, num[0]));
	h = cmp_fold(h, num[1], (size_t)BN_bn2bin(s, num[1]));
	ECDSA_SIG_free(sig);
	return h;
}

static int
walk(const unsigned char *p, long len, uint64_t *elements, uint64_t *bytes)
{
	const unsigned char *end = p + len;
	int tag, class, kind;
	long size;

	while (p < end) {
		kind = ASN1_get_object(&p, &size, &tag, &class, end - p);
		/* 0x80 is an error, and 1 a length DER does not have */
		if (kind & 0x81)
			return 0;
		++*elements;
		if (!(kind & V_ASN1_CONSTRUCTED))
			*bytes += (uint64_t)size;
		else if (!walk(p, size, elements, bytes))
			return 0;
		p += size;
	}
	return 1;
}

static uint64_t
ossl_walk(const unsigned char *der, size_t len)
{
	uint64_t elements = 0, bytes = 0;

	if (!walk(der, (long)len, &elements, &bytes)) {
		ERR_clear_error();
		return 0;
	}
	return walk_fold(elements, bytes);
}

static const struct contestant all[] = {
	{ "cert", "OpenSSL", "d2i_X509() and its getters", ossl_cert, 0 },
	{ "cert", "OpenSSL", "d2i_X509() alone", ossl_d2i, CMP_PART },
	{ "sig", "OpenSSL", "d2i_ECDSA_SIG()", ossl_sig, 0 },
	{ "walk", "OpenSSL", "ASN1_get_object(), recursing", ossl_walk, 0 },
};

const struct contestants asn1_openssl = {
	all, sizeof(all) / sizeof(all[0]), OPENSSL_VERSION_TEXT,
};
