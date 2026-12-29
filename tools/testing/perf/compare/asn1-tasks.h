/*
 * What the ASN.1 contestants are asked, and the answer they have to agree on.
 *
 *   cert   an X.509 certificate (RFC 5280): the fields below, each of them
 *          something a TLS stack looks at before it trusts one
 *   sig    an Ecdsa-Sig-Value: r and s, as magnitudes
 *   walk   any DER at all: every element of it, to the bottom, counted
 *
 * A library that builds a tree out of a certificate and one that reads it in
 * place do very different amounts of work to answer "cert". That difference
 * is the thing measured, so the task is put as what a caller needs to know
 * and not as how to find it out.
 */
#ifndef __CRYPTO_PERF_ASN1_TASKS_H__
#define __CRYPTO_PERF_ASN1_TASKS_H__

#include "compare.h"

struct cert_fields {
	int64_t version;		/* 0 for v1, as it is encoded      */
	const unsigned char *serial;	/* the magnitude: no leading zero  */
	size_t serial_len;
	const char *issuer, *subject;	/* the commonName of each, the     */
	size_t issuer_len, subject_len;	/* last if there are several       */
	int64_t not_before, not_after;	/* seconds since 1970              */
	const unsigned char *key;	/* subjectPublicKey, the bits      */
	size_t key_len;
	unsigned int names;		/* dNSName and iPAddress in the SAN */
	unsigned int ca;		/* basicConstraints                */
	int64_t pathlen;		/* -1 where there is none          */
	unsigned int usage;		/* the first byte of keyUsage      */
	const unsigned char *sig;	/* signatureValue, the bits        */
	size_t sig_len;
};

#define CERT_FIELDS_INIT { .pathlen = -1 }

static inline uint64_t
cert_fold(const struct cert_fields *f)
{
	uint64_t h = CMP_FOLD_INIT;

	h = cmp_fold_u64(h, (uint64_t)f->version);
	h = cmp_fold(h, f->serial, f->serial_len);
	h = cmp_fold(h, f->issuer, f->issuer_len);
	h = cmp_fold(h, f->subject, f->subject_len);
	h = cmp_fold_u64(h, (uint64_t)f->not_before);
	h = cmp_fold_u64(h, (uint64_t)f->not_after);
	h = cmp_fold(h, f->key, f->key_len);
	h = cmp_fold_u64(h, f->names);
	h = cmp_fold_u64(h, f->ca);
	h = cmp_fold_u64(h, (uint64_t)f->pathlen);
	h = cmp_fold_u64(h, f->usage);
	return cmp_fold(h, f->sig, f->sig_len);
}

/* the answer to "walk": how many elements, and the bytes in the primitive */
static inline uint64_t
walk_fold(uint64_t elements, uint64_t bytes)
{
	return cmp_fold_u64(cmp_fold_u64(CMP_FOLD_INIT, elements), bytes);
}

/* the OIDs the tasks tell apart, as their contents are encoded */
#define OID_COMMON_NAME		"\x55\x04\x03"
#define OID_KEY_USAGE		"\x55\x1d\x0f"
#define OID_SUBJECT_ALT_NAME	"\x55\x1d\x11"
#define OID_BASIC_CONSTRAINTS	"\x55\x1d\x13"

#endif
