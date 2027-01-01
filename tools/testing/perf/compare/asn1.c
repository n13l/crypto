/*
 * ASN.1: <crypto/asn1.h> beside the readers a program could use instead.
 *
 *   asn1 [-t seconds] [-r rounds] [-o word]... [file.der]...
 *
 * The documents are the ones the unit tests keep, written by OpenSSL: a
 * certificate, an ECDSA signature and an RSA public key. Any DER file named
 * on the command line is measured after them (`openssl x509 -outform DER`
 * makes one of a certificate).
 *
 * This file is the harness and this tree's own line in each table. The
 * others are in asn1-*.c, and which of them are in the build is run.sh's
 * business.
 */
#define CMP_MAIN
#include "compare.h"

#include <hpc/compiler.h>
#include <crypto/asn1.h>

#include "asn1-tasks.h"
#include "../../selftests/units/transform/asn1-vectors.h"

/* ---- the visitors ------------------------------------------------------ */

enum { EXT_OTHER, EXT_KEY_USAGE, EXT_SUBJECT_ALT_NAME, EXT_BASIC_CONSTRAINTS };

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

/* Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY } */
static inline void
visit_name(struct asn1 *name, const char **cn, size_t *len)
{
	VISIT_ASN1_ARRAY(*name, ASN1_SET, rdn, {
		VISIT_ASN1_ARRAY(rdn, ASN1_SEQUENCE, atv, {
			REQUIRE_ASN1_OID(atv, oid, size, {
				if (ASN1_OID_IS(oid, size, OID_COMMON_NAME))
					VISIT_ASN1_STR(atv, str, n, {
						*cn = str;
						*len = n;
					});
			});
		});
		ASN1_END(rdn);
	});
	ASN1_END(*name);
}

/* Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue } */
static inline void
visit_extension(struct asn1 *ext, struct cert_fields *f)
{
	unsigned int kind = EXT_OTHER;

	REQUIRE_ASN1_OID(*ext, oid, size, {
		kind = ext_kind(oid, size);
	});
	VISIT_ASN1_BOOL(*ext, critical, { });
	REQUIRE_ASN1(*ext, ASN1_OCTET_STRING, val, {
		if (kind == EXT_BASIC_CONSTRAINTS)
			VISIT_ASN1_SEQ(val, bc, {
				VISIT_ASN1_BOOL(bc, ca, {
					f->ca = (unsigned int)ca;
				});
				VISIT_ASN1_INT(bc, n, {
					f->pathlen = n;
				});
			});
		else if (kind == EXT_KEY_USAGE)
			VISIT_ASN1_BITS(val, bits, size, unused, {
				f->usage = size ? bits[0] : 0;
			});
		else if (kind == EXT_SUBJECT_ALT_NAME)
			VISIT_ASN1_SEQ(val, names, {
				VISIT_ASN1_EACH(names, tag, gn, {
					f->names += tag == ASN1_CTX_PRIM(2) ||
					            tag == ASN1_CTX_PRIM(7);
				});
			});
	});
}

/* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature } */
static inline void
visit_certificate(struct asn1_doc *doc, struct cert_fields *f)
{
	REQUIRE_ASN1_SEQ(*doc, cert, {
		REQUIRE_ASN1_SEQ(cert, tbs, {
			VISIT_ASN1_CTX(tbs, 0, v, {
				REQUIRE_ASN1_INT(v, n, {
					f->version = n;
				});
				ASN1_END(v);
			});
			REQUIRE_ASN1_BUF(tbs, ASN1_INTEGER, num, size, {
				if (size > 1 && !num[0])
					num++, size--;
				f->serial = num;
				f->serial_len = size;
			});
			REQUIRE_ASN1_SEQ(tbs, alg, { });
			REQUIRE_ASN1_SEQ(tbs, name, {
				visit_name(&name, &f->issuer, &f->issuer_len);
			});
			REQUIRE_ASN1_SEQ(tbs, validity, {
				REQUIRE_ASN1_TIME(validity, when, {
					f->not_before = when;
				});
				REQUIRE_ASN1_TIME(validity, when, {
					f->not_after = when;
				});
				ASN1_END(validity);
			});
			REQUIRE_ASN1_SEQ(tbs, name, {
				visit_name(&name, &f->subject, &f->subject_len);
			});
			REQUIRE_ASN1_SEQ(tbs, spki, {
				REQUIRE_ASN1_SEQ(spki, alg, { });
				REQUIRE_ASN1_BITS(spki, bits, size, unused, {
					f->key = bits;
					f->key_len = size;
				});
				ASN1_END(spki);
			});
			/* issuerUniqueID and subjectUniqueID: nobody's */
			VISIT_ASN1(tbs, ASN1_CTX_PRIM(1), id, { });
			VISIT_ASN1(tbs, ASN1_CTX_PRIM(2), id, { });
			VISIT_ASN1_CTX(tbs, 3, wrap, {
				REQUIRE_ASN1_SEQ(wrap, exts, {
					VISIT_ASN1_ARRAY(exts, ASN1_SEQUENCE,
					                 ext, {
						visit_extension(&ext, f);
					});
					ASN1_END(exts);
				});
			});
			ASN1_END(tbs);
		});
		REQUIRE_ASN1_SEQ(cert, alg, { });
		REQUIRE_ASN1_BITS(cert, bits, size, unused, {
			f->sig = bits;
			f->sig_len = size;
		});
		ASN1_END(cert);
	});
}

static uint64_t
visit_cert(const unsigned char *der, size_t len)
{
	struct cert_fields f = CERT_FIELDS_INIT;
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		visit_certificate(&doc, &f);
		ASN1_END(doc);
	});
	if (doc.err)
		return 0;
	return cert_fold(&f);
}

static uint64_t
visit_sig(const unsigned char *der, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, {
		REQUIRE_ASN1_SEQ(doc, seq, {
			REQUIRE_ASN1_BIGNUM(seq, r, size, {
				h = cmp_fold(h, r, size);
			});
			REQUIRE_ASN1_BIGNUM(seq, s, size, {
				h = cmp_fold(h, s, size);
			});
			ASN1_END(seq);
		});
		ASN1_END(doc);
	});
	if (doc.err)
		return 0;
	return h;
}

struct walked {
	uint64_t elements, bytes;
};

/* no schema to write the nesting out with, so this one does recurse */
static _noinline void
walk(struct asn1 *run, struct walked *w)
{
	VISIT_ASN1_EACH(*run, tag, obj, {
		w->elements++;
		if (tag & ASN1_CONSTRUCTED)
			walk(&obj, w);
		else
			w->bytes += ASN1_LEFT(obj);
	});
}

static uint64_t
visit_walk(const unsigned char *der, size_t len)
{
	struct walked w = { 0, 0 };
	struct asn1_doc doc;

	VISIT_ASN1_DOC(doc, der, len, { walk(ASN1_CUR(doc), &w); });
	if (doc.err)
		return 0;
	return walk_fold(w.elements, w.bytes);
}

/* what the walk does not: that every value is one DER would write */
static uint64_t
check_walk(const unsigned char *der, size_t len)
{
	return !asn1_check(der, len, NULL);
}

static const struct contestant ours[] = {
	{ "cert", "crypto/asn1.h", "visitors", visit_cert, CMP_OURS },
	{ "sig", "crypto/asn1.h", "visitors", visit_sig, CMP_OURS },
	{ "walk", "crypto/asn1.h", "visitors, recursing", visit_walk,
	  CMP_OURS },
	{ "walk", "crypto/asn1.h", "asn1_check(): values too, no count",
	  check_walk, CMP_PART },
};

static const struct contestants asn1_ours = {
	ours, sizeof(ours) / sizeof(ours[0]), NULL,
};

#ifdef HAVE_OPENSSL
extern const struct contestants asn1_openssl;
#endif
#ifdef HAVE_AWSLC_CBS
extern const struct contestants asn1_cbs;
#endif

static const struct contestants *const sets[] = {
	&asn1_ours,
#ifdef HAVE_AWSLC_CBS
	&asn1_cbs,
#endif
#ifdef HAVE_OPENSSL
	&asn1_openssl,
#endif
};
#define NUM_SETS	(sizeof(sets) / sizeof(sets[0]))

static const char *const tasks[] = { "cert", "sig", "walk" };

static void
vector(struct cmp_doc *doc, const char *name, const u8 *der, size_t len)
{
	doc->name = name;
	doc->bytes = cmp_padded(der, len);
	doc->len = len;
	if (!doc->bytes)
		exit(1);
}

int
main(int argc, char **argv)
{
	const char *files[64];
	struct cmp_doc docs[3 + 64];
	unsigned int ndocs = 0, first = 1;
	int nfiles = cmp_options(argc, argv, files, 64);

	if (nfiles < 0) {
		fprintf(stderr, "usage: %s [-t seconds] [-r rounds] "
		        "[-o word]... [file.der]...\n", argv[0]);
		return 2;
	}
	vector(&docs[ndocs++], "X.509 certificate, ECDSA P-256", asn1_cert,
	       sizeof(asn1_cert));
	vector(&docs[ndocs++], "Ecdsa-Sig-Value", asn1_ecdsa_sig,
	       sizeof(asn1_ecdsa_sig));
	vector(&docs[ndocs++], "SubjectPublicKeyInfo, RSA-2048", asn1_rsa_spki,
	       sizeof(asn1_rsa_spki));
	for (int i = 0; i < nfiles; i++) {
		if (cmp_load(files[i], &docs[ndocs])) {
			fprintf(stderr, "%s: cannot read %s\n", argv[0],
			        files[i]);
			return 2;
		}
		ndocs++;
	}

	printf("DER: ns per document, best of %u rounds of %.2f s\n",
	       cmp_rounds, cmp_secs);
	printf("built with:");
	for (unsigned int s = 0; s < NUM_SETS; s++) {
		if (!sets[s]->version)
			continue;
		printf("%s %s", first ? "" : ",", sets[s]->version);
		first = 0;
	}
	printf("\n");

	for (unsigned int d = 0; d < ndocs; d++) {
		printf("\n%s (%zu bytes)\n", docs[d].name, docs[d].len);
		for (unsigned int t = 0; t < sizeof(tasks) / sizeof(tasks[0]);
		     t++)
			cmp_task(tasks[t], &docs[d], sets, NUM_SETS);
		free(docs[d].bytes);
	}
	if (cmp_failed)
		printf("\n%u contestant(s) gave a different answer: their "
		       "times are not comparable\n", cmp_failed);
	return cmp_failed ? 1 : 0;
}
