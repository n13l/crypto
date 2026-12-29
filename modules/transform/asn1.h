/*
 * ASN.1 (X.680) in DER (X.690): what <crypto/asn1.h> does not inline.
 *
 * The reader is that header, and it is complete without this: a document, its
 * visitors, and no function behind any of them but asn1_time(). What is here
 * is the part that is long, or cold, or both, built by
 * CONFIG_CRYPTO_TRANSFORM_ASN1 into the module archive:
 *
 *   asn1_check()      a whole document against DER, every level of it, before
 *                     anything acts on any of it
 *   asn1_time()       UTCTime and GeneralizedTime as seconds since 1970
 *   asn1_oid_text()   an OBJECT IDENTIFIER the way it is written down
 *   asn1_describe()   one element as a line of text, which is what
 *                     CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE logs
 *
 * Nothing here allocates, reads a file or keeps state, and none of it needs a
 * C library.
 */
#ifndef __CRYPTO_TRANSFORM_ASN1_H__
#define __CRYPTO_TRANSFORM_ASN1_H__

#include <hpc/compiler.h>
#include <stddef.h>

__BEGIN_DECLS

/* the longest line asn1_describe() writes, its terminator included */
#define ASN1_DESCRIBE_MAX	96

/*
 * Whether @bytes of @der are DER all the way down: a run of elements, each
 * constructed one a run in turn, and each universal type the visitors read a
 * value they would take. 0 when they are; otherwise the ASN1_E_* of the first
 * thing that is not, with its offset in *@at when @at is not NULL. *@at is
 * left alone when there is nothing to point at.
 *
 * What it accepts no visitor finds malformed, apart from an INTEGER too wide
 * for the variable it is read into, which is the reader's limit and not the
 * document's. It walks without recursion, and a document nested deeper than
 * CONFIG_CRYPTO_TRANSFORM_ASN1_DEPTH is refused with ASN1_E_DEPTH.
 *
 * DER inside an OCTET STRING or a BIT STRING is contents to it and is not
 * entered: whether an extnValue holds DER is the extension's to say.
 */
int asn1_check(const u8 *der, size_t bytes, size_t *at);

/*
 * The @len bytes of a UTCTime or a GeneralizedTime, which @tag says, as
 * seconds since 1970-01-01T00:00:00Z in *@when. 0, or -1 for what DER and
 * RFC 5280 do not write: YYMMDDHHMMSSZ and YYYYMMDDHHMMSSZ are the two forms
 * there are, so no fraction, no offset and no missing seconds, and the date
 * has to be one the calendar has. A two-digit year below 50 is 20YY.
 */
int asn1_time(unsigned int tag, const u8 *text, size_t len, s64 *when);

/*
 * The contents of an OBJECT IDENTIFIER as dotted decimal, "1.2.840.113549",
 * terminated, in @buf of @size. The length written, or -1 when the contents
 * are not an OID, when the text does not fit, or when one of the numbers is
 * over sixty-four bits.
 */
int asn1_oid_text(const u8 *oid, size_t len, char *buf, size_t size);

/* "SEQUENCE", "INTEGER", ...: NULL for what is not a universal type */
const char *asn1_tag_name(unsigned int tag);

/*
 * The element at @der, identifier and length included, as one line in @buf:
 * its type, the length of its contents and, for what is not constructed,
 * what they are — a number, an OID, a string, or the first of the bytes. Cut
 * to fit and always terminated; the length written.
 */
size_t asn1_describe(const u8 *der, size_t len, char *buf, size_t size);

__END_DECLS

#endif
