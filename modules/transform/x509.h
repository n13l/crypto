#ifndef __CRYPTO_TRANSFORM_X509_H__
#define __CRYPTO_TRANSFORM_X509_H__

#include <hpc/compiler.h>
#include <crypto/asn1.h>

/*
 * The out-of-line half of <crypto/x509.h>, which is how it is meant to be
 * called: what the visitors there ask, and CONFIG_CRYPTO_TRANSFORM_X509
 * builds.
 *
 * Every function here is worth 1 when it found what it is named for and 0
 * when not. What is there and is malformed is not found, and fails the
 * document too. None finds anything in a document that has failed.
 */

__BEGIN_DECLS

struct x509_doc;
struct x509_ext;
struct x509_attr;

/* where a walk over the attributes of a name has got to */
struct x509_rdns {
	struct asn1 name;	/* the RDNs that are left               */
	struct asn1 rdn;	/* what is left of the one it is in     */
};

/* the certificate that @bytes of @pdu are, into @doc, checked */
int x509_open(struct x509_doc *doc, const void *pdu, size_t bytes);
/* fails the document over a critical extension that was not asked for */
int x509_close(struct x509_doc *doc);

/* the extension of the type @oid: its value, and that it was asked for */
int x509_ext_find(struct x509_doc *doc, const u8 *oid, size_t size,
             struct asn1 *val);
/* one that is a SEQUENCE OF: its contents, not empty */
int x509_list(struct x509_doc *doc, const u8 *oid, size_t size,
              struct asn1 *list);
int x509_basic_constraints(struct x509_doc *doc, int *ca, s64 *pathlen);
int x509_key_usage(struct x509_doc *doc, unsigned int *usage);
int x509_subject_id(struct x509_doc *doc, const u8 **id, size_t *size);
int x509_authority_id(struct x509_doc *doc, const u8 **id, size_t *size);

/* the next of a list: an Extension, a GeneralName, a KeyPurposeId */
int x509_ext_next(struct asn1 *exts, struct x509_ext *ext);
int x509_general_name(struct asn1 *names, unsigned int *type, const u8 **val,
                      size_t *size);
int x509_purpose(struct asn1 *purposes, const u8 **oid, size_t *size);

/* the next attribute of a name, and the next of the type @oid */
int x509_attr_next(struct x509_rdns *rdns, struct x509_attr *attr);
int x509_attr_find(struct x509_rdns *rdns, const u8 *oid, size_t size,
                   struct x509_attr *attr);

__END_DECLS

#endif
