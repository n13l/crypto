/*
 * The MIT License (MIT)                     X.509 certificates, visited
 *                                           in place over <crypto/asn1.h>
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

#ifndef __CRYPTO_X509_H__
#define __CRYPTO_X509_H__

#include <hpc/compiler.h>
#include <stddef.h>
#include <crypto/asn1.h>

__BEGIN_DECLS

/*
 * A certificate is DER, and what a block is handed is a struct asn1 wherever
 * there is more DER in it, to go on in with the visitors of <crypto/asn1.h>.
 * Its parts have names, so it is asked by name, as JSON is: in any order, as
 * often as it takes, and nothing is consumed.
 *
 *   enum { E_EXPIRED = ASN1_E_CALLER, E_LIFETIME, E_USAGE, E_CA };
 *
 *   struct x509_doc doc;
 *
 *   VISIT_X509_DOC(doc, der, len, {
 *           X509_VALIDITY(doc, from, until, now >= from && now <= until,
 *                         E_EXPIRED);
 *           X509_ENSURE(doc, until - from <= 398 * 86400, E_LIFETIME);
 *           X509_KEY_USAGE(doc, usage, usage & X509_KU_DIGITAL_SIGNATURE,
 *                          E_USAGE);
 *           X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, !ca, E_CA);
 *           X509_KEY(doc, peer->key, peer->key_len);
 *           VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, {
 *                   if (type == X509_GN_DNS)
 *                           ...
 *           });
 *   });
 *   if (doc.err)
 *           return -EBADMSG;
 *
 * What a caller accepts goes last: a condition on what was just assigned, and
 * the code that doc.err is when it is false. Every assignment has a VISIT_
 * form with a block, for what takes more than one condition, and X509_FAIL()
 * is how a block refuses.
 *
 * The document is checked before the block runs, and the block does not run
 * on what is not a certificate: RFC 5280 4.1 from the first byte to the last,
 * both names down to their attributes, and the list of extensions. What is
 * left for the block to find wrong is inside the values of the extensions it
 * asks for, and whatever it objects to itself.
 *
 * A certificate says which of its extensions may not be ignored, and a reader
 * that does not know one of those is to refuse the certificate (RFC 5280
 * 4.2). Here the visitors a block uses are what it knows. So where the block
 * ends, a critical extension that it did not ask for fails the document,
 * X509_E_CRITICAL, the way an element left unread does in <crypto/asn1.h>. A
 * block that means to leave them, because it is not the one that decides
 * whether the certificate is good, says so with X509_SKIP_CRITICAL().
 *
 * The visitor is worth nothing. What was wrong is in the document, which
 * outlives the block: doc.err is 0, or the ASN1_E_* or X509_E_* of the first
 * thing that was, and doc.at is the element it was. Once a document has
 * failed its visitors find nothing more in it. What the blocks collected
 * before that is not to be used: doc.err is looked at first.
 *
 * Nothing is allocated or copied. What a block is handed points into the
 * caller's bytes, lives as long as they do, and is terminated by nothing: a
 * name with a zero byte in it is that, and @size says so.
 *
 * What this does not do is decide. No signature is verified, no chain is
 * followed, no name is matched and no clock is read. Nor does it look at what
 * RFC 5280 asks of an issuer and not of the encoding: how long a serial
 * number is, which of the two time types a date is in, the alphabet of a
 * string, cA FALSE written out though it is the default. It does look at that
 * default where the list of extensions is read: a critical FALSE written out is
 * not DER and is refused, which some readers do not do.
 *
 * It is x509_open() and its like that do the work, in modules/transform/x509,
 * which CONFIG_CRYPTO_TRANSFORM_X509 builds.
 */

/* why a document failed, beside the ASN1_E_* */
#define X509_E_VERSION		32	/* not v1 to v3, or a field too new   */
#define X509_E_ALGORITHM	33	/* the two it is signed with differ   */
#define X509_E_DUPLICATE	34	/* an extension that is there twice   */
#define X509_E_CRITICAL		35	/* a critical one nobody asked for    */

/* extensions, as VISIT_X509_EXT() and X509_EXT_IS() take them */
#define X509_OID_SUBJECT_KEY_ID		"\x55\x1d\x0e"
#define X509_OID_KEY_USAGE		"\x55\x1d\x0f"
#define X509_OID_SUBJECT_ALT_NAME	"\x55\x1d\x11"
#define X509_OID_ISSUER_ALT_NAME	"\x55\x1d\x12"
#define X509_OID_BASIC_CONSTRAINTS	"\x55\x1d\x13"
#define X509_OID_NAME_CONSTRAINTS	"\x55\x1d\x1e"
#define X509_OID_CRL_DISTRIBUTION	"\x55\x1d\x1f"
#define X509_OID_POLICIES		"\x55\x1d\x20"
#define X509_OID_POLICY_MAPPINGS	"\x55\x1d\x21"
#define X509_OID_AUTHORITY_KEY_ID	"\x55\x1d\x23"
#define X509_OID_POLICY_CONSTRAINTS	"\x55\x1d\x24"
#define X509_OID_EXT_KEY_USAGE		"\x55\x1d\x25"
#define X509_OID_INHIBIT_ANY_POLICY	"\x55\x1d\x36"
#define X509_OID_AUTHORITY_INFO		"\x2b\x06\x01\x05\x05\x07\x01\x01"

/* attributes of a name, as VISIT_X509_ATTR() and X509_ATTR_IS() take them */
#define X509_OID_COMMON_NAME		"\x55\x04\x03"
#define X509_OID_SERIAL_NUMBER		"\x55\x04\x05"
#define X509_OID_COUNTRY		"\x55\x04\x06"
#define X509_OID_LOCALITY		"\x55\x04\x07"
#define X509_OID_STATE			"\x55\x04\x08"
#define X509_OID_ORGANIZATION		"\x55\x04\x0a"
#define X509_OID_ORGANIZATIONAL_UNIT	"\x55\x04\x0b"
#define X509_OID_DOMAIN_COMPONENT \
	"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19"
#define X509_OID_EMAIL			"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01"

/* purposes, which VISIT_X509_EXT_KEY_USAGE() hands out, for ASN1_OID_IS() */
#define X509_OID_ANY_PURPOSE		"\x55\x1d\x25\x00"
#define X509_OID_SERVER_AUTH		"\x2b\x06\x01\x05\x05\x07\x03\x01"
#define X509_OID_CLIENT_AUTH		"\x2b\x06\x01\x05\x05\x07\x03\x02"
#define X509_OID_CODE_SIGNING		"\x2b\x06\x01\x05\x05\x07\x03\x03"
#define X509_OID_EMAIL_PROTECTION	"\x2b\x06\x01\x05\x05\x07\x03\x04"
#define X509_OID_TIME_STAMPING		"\x2b\x06\x01\x05\x05\x07\x03\x08"
#define X509_OID_OCSP_SIGNING		"\x2b\x06\x01\x05\x05\x07\x03\x09"

/* keyUsage: bit n of the BIT STRING is bit n here */
#define X509_KU_DIGITAL_SIGNATURE	(1u << 0)
#define X509_KU_NON_REPUDIATION		(1u << 1)
#define X509_KU_KEY_ENCIPHERMENT	(1u << 2)
#define X509_KU_DATA_ENCIPHERMENT	(1u << 3)
#define X509_KU_KEY_AGREEMENT		(1u << 4)
#define X509_KU_KEY_CERT_SIGN		(1u << 5)
#define X509_KU_CRL_SIGN		(1u << 6)
#define X509_KU_ENCIPHER_ONLY		(1u << 7)
#define X509_KU_DECIPHER_ONLY		(1u << 8)

/* GeneralName: which of the alternatives it is */
#define X509_GN_OTHER			0	/* OtherName, DER            */
#define X509_GN_EMAIL			1
#define X509_GN_DNS			2
#define X509_GN_X400			3	/* ORAddress, DER            */
#define X509_GN_DIRECTORY		4	/* a Name, DER               */
#define X509_GN_EDI			5	/* EDIPartyName, DER         */
#define X509_GN_URI			6
#define X509_GN_IP			7	/* 4 bytes or 16             */
#define X509_GN_RID			8	/* an OID, for ASN1_OID_IS() */

/*
 * A certificate, which the caller declares and VISIT_X509_DOC() fills. Like
 * the document of <crypto/asn1.h> it is pointed to by the runs in it: it is
 * visited where it was declared, and is not copied.
 */
struct x509_doc {
	union {
		struct asn1_doc der;	/* the DER it is, which fails for it */
		struct {		/* and that again, by its own names  */
			struct asn1 cur;
			const u8 *at;		/* the element that was wrong */
			unsigned int err;	/* ASN1_E_*, X509_E_* or 0    */
		};
	};
	/* what the visitors hand out, and are the way to ask for */
	unsigned int version;
	s64 from, until;
	struct asn1 tbs, serial, sigalg, issuer, subject, spki, keyalg, key;
	struct asn1 exts, sig;
	u64 critical;			/* the n-th critical one: not asked  */
};

/* an extension: what VISIT_X509_EXTS() hands out */
struct x509_ext {
	const u8 *oid;			/* its type, for X509_EXT_IS()       */
	size_t oid_len;
	const u8 *val;			/* the DER in its extnValue          */
	size_t val_len;
	int critical;
	const u8 *at;			/* the Extension itself              */
	u64 mark, next;			/* its bit of critical, and the next */
};

/* an attribute of a name: what VISIT_X509_ATTRS() hands out */
struct x509_attr {
	const u8 *oid;			/* its type, for X509_ATTR_IS()      */
	size_t oid_len;
	unsigned int tag;		/* the ASN1_* type of its value      */
	const u8 *val;			/* the contents of that              */
	size_t val_len;
};

#include <crypto/internal/x509.h>

/*
 * The visitor of a certificate: @bytes of @pdu and nothing past them. It makes
 * @doc, a struct x509_doc of the caller's, that certificate, and runs its
 * block when it is one. A block may be left by return or goto, there being
 * nothing to release; the critical extensions are then not looked at, and the
 * document says what it had met until there.
 *
 * x509_open() and x509_close() are the two halves of it, for a certificate
 * that is not read in one block. Both are worth 1 when nothing is wrong so
 * far and 0 when something is.
 */
#define VISIT_X509_DOC(doc, pdu, bytes, ...) \
	__VISIT_X509_DOC(__X509_ID(d), doc, pdu, bytes, __VA_ARGS__)

/* fail the document for a reason of the caller's own, ASN1_E_REFUSED: doc.at
 * is the certificate */
#define X509_FAIL(doc) asn1_refuse(&(doc).der.cur)
/*
 * What a certificate has to be for the caller to take it, its policy: with
 * @cond false the document fails with @code, one of the caller's own from
 * ASN1_E_CALLER on, and doc.at is the certificate.
 *
 *   X509_VALIDITY(doc, from, until);
 *   X509_ENSURE(doc, now >= from && now <= until, E_EXPIRED);
 *   X509_ENSURE(doc, until - from <= 398 * 86400, E_LIFETIME);
 *
 *   VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, {
 *           names += type == X509_GN_DNS;
 *   });
 *   X509_ENSURE(doc, names > 0, E_NO_NAME);
 *
 * It is ASN1_ENSURE() of <crypto/asn1.h>, and what is said there holds: @cond
 * is not evaluated once the document has failed, and a check in a block that
 * does not run is not made, which is why the one above is after the walk.
 */
#define X509_ENSURE(doc, cond, code) \
	__X509_ENSURE(__X509_ID(d), doc, cond, code)
/* leave the critical extensions that were not asked for to somebody else */
#define X509_SKIP_CRITICAL(doc) ((void)((doc).critical = 0))

/*
 * What every certificate has. These are expressions as the visitors of
 * <crypto/asn1.h> are, 1 when the block ran; it does unless the document has
 * failed, so none of them has an _OPTIONAL form.
 */

/* @version is 1, 2 or 3: what the certificate calls itself, not the number
 * it writes for that, which is one less */
#define VISIT_X509_VERSION(doc, version, ...) \
	__VISIT_X509_VERSION(__X509_ID(d), doc, version, __VA_ARGS__)

/*
 * The serial number as the @size bytes of the INTEGER at @num, its sign
 * included, which is the form two of them are compared in. It may be longer
 * than the twenty bytes there are to be, and negative.
 */
#define VISIT_X509_SERIAL(doc, num, size, ...) \
	__VISIT_X509_BUF(__X509_ID(d), doc, serial, num, size, __VA_ARGS__)

/* good from @from to @until, both included: s64, in seconds since 1970 */
#define VISIT_X509_VALIDITY(doc, from, until, ...) \
	__VISIT_X509_VALIDITY(__X509_ID(d), doc, from, until, __VA_ARGS__)

/*
 * A name, as @name, a struct asn1 over its RDNSequence, for the visitors of
 * attributes below. ASN1_PTR(name) and ASN1_LEFT(name) are its bytes: a
 * certificate was issued by the one whose subject has the same.
 */
#define VISIT_X509_ISSUER(doc, name, ...) \
	__VISIT_X509_RUN(__X509_ID(d), doc, issuer, name, __VA_ARGS__)
#define VISIT_X509_SUBJECT(doc, name, ...) \
	__VISIT_X509_RUN(__X509_ID(d), doc, subject, name, __VA_ARGS__)

/*
 * The algorithm the certificate is signed with, and the one its key is for:
 * @oid of @size bytes, for ASN1_OID_IS(), and @params, a struct asn1 over
 * what follows it, one element or none. That has to have been read where the
 * block ends, or the document fails, as with any run of <crypto/asn1.h>: the
 * parameters of an EC key are the curve it is on. ASN1_SKIP_REST(params)
 * leaves them.
 */
#define VISIT_X509_SIG_ALG(doc, oid, size, params, ...) \
	__VISIT_X509_ALG(__X509_ID(d), doc, sigalg, oid, size, params, \
	                 __VA_ARGS__)
#define VISIT_X509_KEY_ALG(doc, oid, size, params, ...) \
	__VISIT_X509_ALG(__X509_ID(d), doc, keyalg, oid, size, params, \
	                 __VA_ARGS__)

/* the public key: the contents of subjectPublicKey, and then the whole
 * SubjectPublicKeyInfo as it is written, which is what a pin is a hash of */
#define VISIT_X509_KEY(doc, bits, size, ...) \
	__VISIT_X509_BUF(__X509_ID(d), doc, key, bits, size, __VA_ARGS__)
#define VISIT_X509_SPKI(doc, der, size, ...) \
	__VISIT_X509_BUF(__X509_ID(d), doc, spki, der, size, __VA_ARGS__)

/* the signature, and the bytes it is over: the TBSCertificate, its
 * identifier and length included */
#define VISIT_X509_SIG(doc, bits, size, ...) \
	__VISIT_X509_BUF(__X509_ID(d), doc, sig, bits, size, __VA_ARGS__)
#define VISIT_X509_TBS(doc, der, size, ...) \
	__VISIT_X509_BUF(__X509_ID(d), doc, tbs, der, size, __VA_ARGS__)

/*
 * The attributes of @name of the type @type, one of the X509_OID_* above or
 * any OID written as they are: @tag is the ASN1_* type of the value and @str
 * the @size bytes of it. Which type matters: an ASN1_BMP_STRING is two bytes
 * to the character. There may be several of one type, and the block runs for
 * each, in the order they are written, which is the general one first. It is
 * the body of a walk: break and continue are the walk's. VISIT_X509_ATTRS()
 * is the same for all of them, @attr a struct x509_attr.
 *
 * @name is a struct asn1 and not the document, and is not consumed. Which
 * attributes share an RDN is not said here; the visitors of <crypto/asn1.h>
 * read that out of @name.
 */
#define VISIT_X509_ATTR(name, type, tag, str, size, ...) \
	__VISIT_X509_ATTR(__X509_ID(c), __X509_REQ_RUN, name, type, tag, str, \
	                  size, __VA_ARGS__)
#define VISIT_X509_ATTR_OPTIONAL(name, type, tag, str, size, ...) \
	__VISIT_X509_ATTR(__X509_ID(c), __X509_OPT_RUN, name, type, tag, str, \
	                  size, __VA_ARGS__)
#define VISIT_X509_ATTRS(name, attr, ...) \
	__VISIT_X509_ATTRS(__X509_ID(c), name, attr, __VA_ARGS__)
#define X509_ATTR_IS(attr, type) \
	ASN1_OID_IS((attr).oid, (attr).oid_len, type)

/*
 * What a certificate may have. Every visitor of an extension comes twice, as
 * the ones of <crypto/asn1.h> do: with VISIT_X509_*() a certificate without it
 * fails the document, ASN1_E_MISSING, and with VISIT_X509_*_OPTIONAL() the
 * block does not run and nothing has happened. One that is there and malformed
 * fails the document with either. Both are worth 1 when it was there and 0
 * when not.
 *
 * So a block that is to decide something by an extension, and not only to note
 * it, asks for it by the plain name: what is absent is refused, and not a
 * check that did not run.
 *
 * To ask for an extension is to know it: it is one the block took into
 * account, should it be critical. One that is there twice fails the document
 * when it is asked for, X509_E_DUPLICATE, whichever of the two was meant.
 */

/*
 * The extension of the type @type: the block runs with @val, a struct asn1
 * over the DER that is its value, to read with the visitors of
 * <crypto/asn1.h>. Where the block ends it has to have been read to its end.
 * The ones below are this with the schema written already.
 */
#define VISIT_X509_EXT(doc, type, val, ...) \
	__VISIT_X509_EXT(__X509_ID(d), __X509_REQ, doc, type, val, __VA_ARGS__)
#define VISIT_X509_EXT_OPTIONAL(doc, type, val, ...) \
	__VISIT_X509_EXT(__X509_ID(d), __X509_OPT, doc, type, val, __VA_ARGS__)

/*
 * Every extension there is, as @ext, a struct x509_ext: the body of a walk,
 * and worth nothing. To be shown one is not to know it. A block that takes a
 * critical one into account here says so, X509_ACCEPT(doc, ext).
 */
#define VISIT_X509_EXTS(doc, ext, ...) \
	__VISIT_X509_EXTS(__X509_ID(d), doc, ext, __VA_ARGS__)
#define X509_EXT_IS(ext, type) \
	ASN1_OID_IS((ext).oid, (ext).oid_len, type)
#define X509_ACCEPT(doc, ext) ((void)((doc).critical &= ~(ext).mark))

/* @ca is an int, 0 or 1, and @pathlen an s64, -1 when there is no limit */
#define VISIT_X509_BASIC_CONSTRAINTS(doc, ca, pathlen, ...) \
	__VISIT_X509_BASIC(__X509_ID(d), __X509_REQ, doc, ca, pathlen, \
	                   __VA_ARGS__)
#define VISIT_X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, ...) \
	__VISIT_X509_BASIC(__X509_ID(d), __X509_OPT, doc, ca, pathlen, \
	                   __VA_ARGS__)

/* @usage is an unsigned int of X509_KU_* */
#define VISIT_X509_KEY_USAGE(doc, usage, ...) \
	__VISIT_X509_USAGE(__X509_ID(d), __X509_REQ, doc, usage, __VA_ARGS__)
#define VISIT_X509_KEY_USAGE_OPTIONAL(doc, usage, ...) \
	__VISIT_X509_USAGE(__X509_ID(d), __X509_OPT, doc, usage, __VA_ARGS__)

/* the @size bytes at @id. An authorityKeyIdentifier that names the key by its
 * issuer and serial number alone has none, which is the same as not there */
#define VISIT_X509_SUBJECT_KEY_ID(doc, id, size, ...) \
	__VISIT_X509_KEY_ID(__X509_ID(d), __X509_REQ, doc, x509_subject_id, \
	                    id, size, __VA_ARGS__)
#define VISIT_X509_SUBJECT_KEY_ID_OPTIONAL(doc, id, size, ...) \
	__VISIT_X509_KEY_ID(__X509_ID(d), __X509_OPT, doc, x509_subject_id, \
	                    id, size, __VA_ARGS__)
#define VISIT_X509_AUTHORITY_KEY_ID(doc, id, size, ...) \
	__VISIT_X509_KEY_ID(__X509_ID(d), __X509_REQ, doc, x509_authority_id, \
	                    id, size, __VA_ARGS__)
#define VISIT_X509_AUTHORITY_KEY_ID_OPTIONAL(doc, id, size, ...) \
	__VISIT_X509_KEY_ID(__X509_ID(d), __X509_OPT, doc, x509_authority_id, \
	                    id, size, __VA_ARGS__)

/*
 * The two that are lists. The block is the body of a walk over the names of
 * subjectAltName, @type one of X509_GN_* and @val the @size bytes of it, or
 * over the purposes of extKeyUsage, @oid of @size bytes: break and continue
 * are the walk's. What the visitor is worth is whether there is a list, and
 * one that is there has something in it.
 */
#define VISIT_X509_ALT_NAME(doc, type, val, size, ...) \
	__VISIT_X509_ALT_NAME(__X509_ID(d), __X509_REQ, doc, type, val, size, \
	                      __VA_ARGS__)
#define VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, ...) \
	__VISIT_X509_ALT_NAME(__X509_ID(d), __X509_OPT, doc, type, val, size, \
	                      __VA_ARGS__)
#define VISIT_X509_EXT_KEY_USAGE(doc, oid, size, ...) \
	__VISIT_X509_PURPOSE(__X509_ID(d), __X509_REQ, doc, oid, size, \
	                     __VA_ARGS__)
#define VISIT_X509_EXT_KEY_USAGE_OPTIONAL(doc, oid, size, ...) \
	__VISIT_X509_PURPOSE(__X509_ID(d), __X509_OPT, doc, oid, size, \
	                     __VA_ARGS__)

/*
 * The same without a block, for when all it would do is assign, as the ones of
 * <crypto/asn1.h>: to a variable or a member of whatever integer type, which
 * is evaluated once, and a value that does not fit it fails the document,
 * ASN1_E_RANGE. Bytes are not copied, a pointer to them is what is assigned.
 *
 *   X509_VALIDITY(doc, peer->from, peer->until);
 *   X509_KEY(doc, peer->key, peer->key_len);
 *   peer->usage = ~0u;
 *   X509_KEY_USAGE_OPTIONAL(doc, peer->usage);
 *
 * An _OPTIONAL one leaves what it was given alone when the extension is not
 * there. To be asked for this way is to be asked for: a critical extension is
 * taken into account by it.
 *
 * A condition may go last, and the reason after it, as there:
 *
 *   X509_VALIDITY(doc, from, until, now >= from && now <= until, E_EXPIRED);
 *   X509_KEY_USAGE_OPTIONAL(doc, usage, usage & X509_KU_DIGITAL_SIGNATURE,
 *                           E_USAGE);
 *
 * The second accepts a certificate without the extension, and refuses one
 * whose extension does not allow it, which is what RFC 5280 has it mean.
 */
#define X509_VERSION(doc, dst, ...) \
	__X509_ASSIGN_VERSION(__X509_ID(d), doc, dst, ##__VA_ARGS__)
#define X509_VALIDITY(doc, from, until, ...) \
	__X509_ASSIGN_VALIDITY(__X509_ID(d), doc, from, until, ##__VA_ARGS__)
#define X509_SERIAL(doc, ptr, size, ...) \
	__X509_ASSIGN_BUF(__X509_ID(d), doc, serial, ptr, size, ##__VA_ARGS__)
#define X509_KEY(doc, ptr, size, ...) \
	__X509_ASSIGN_BUF(__X509_ID(d), doc, key, ptr, size, ##__VA_ARGS__)
#define X509_SPKI(doc, ptr, size, ...) \
	__X509_ASSIGN_BUF(__X509_ID(d), doc, spki, ptr, size, ##__VA_ARGS__)
#define X509_SIG(doc, ptr, size, ...) \
	__X509_ASSIGN_BUF(__X509_ID(d), doc, sig, ptr, size, ##__VA_ARGS__)
#define X509_TBS(doc, ptr, size, ...) \
	__X509_ASSIGN_BUF(__X509_ID(d), doc, tbs, ptr, size, ##__VA_ARGS__)
/* @pathlen is -1 when there is no limit: its type is to be a signed one */
#define X509_BASIC_CONSTRAINTS(doc, ca, pathlen, ...) \
	__X509_ASSIGN_BASIC(__X509_ID(d), __X509_REQ, doc, ca, pathlen, \
	                    ##__VA_ARGS__)
#define X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, ...) \
	__X509_ASSIGN_BASIC(__X509_ID(d), __X509_OPT, doc, ca, pathlen, \
	                    ##__VA_ARGS__)
#define X509_KEY_USAGE(doc, usage, ...) \
	__X509_ASSIGN_USAGE(__X509_ID(d), __X509_REQ, doc, usage, ##__VA_ARGS__)
#define X509_KEY_USAGE_OPTIONAL(doc, usage, ...) \
	__X509_ASSIGN_USAGE(__X509_ID(d), __X509_OPT, doc, usage, ##__VA_ARGS__)
#define X509_SUBJECT_KEY_ID(doc, ptr, size, ...) \
	__X509_ASSIGN_KEY_ID(__X509_ID(d), __X509_REQ, doc, \
	                     x509_subject_id, ptr, size, ##__VA_ARGS__)
#define X509_SUBJECT_KEY_ID_OPTIONAL(doc, ptr, size, ...) \
	__X509_ASSIGN_KEY_ID(__X509_ID(d), __X509_OPT, doc, \
	                     x509_subject_id, ptr, size, ##__VA_ARGS__)
#define X509_AUTHORITY_KEY_ID(doc, ptr, size, ...) \
	__X509_ASSIGN_KEY_ID(__X509_ID(d), __X509_REQ, doc, \
	                     x509_authority_id, ptr, size, ##__VA_ARGS__)
#define X509_AUTHORITY_KEY_ID_OPTIONAL(doc, ptr, size, ...) \
	__X509_ASSIGN_KEY_ID(__X509_ID(d), __X509_OPT, doc, \
	                     x509_authority_id, ptr, size, ##__VA_ARGS__)

__END_DECLS

#endif
