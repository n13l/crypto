#ifndef __CRYPTO_INTERNAL_X509_H__
#define __CRYPTO_INTERNAL_X509_H__

/*
 * What the visitors of <crypto/x509.h> expand to. What a visitor declares for
 * itself is spelled __x509_<what>_<n>, as the ones of <crypto/asn1.h> do it
 * and for the same reasons: it captures no name of the caller's, and the
 * document is evaluated once, before the names the caller asked for are
 * declared.
 */
#ifndef __CRYPTO_X509_H__
#error "include <crypto/x509.h>"
#endif

#include <modules/transform/x509.h>

#define __X509_ID(what) STR_CONCAT(__x509_##what##_, __COUNTER__)
#define __X509_RUN(d) d##_run
#define __X509_GOT(d) d##_got
#define __X509_LEN(d) d##_len
#define __X509_ATTR(c) c##_attr

/* an OID written as a literal: its bytes, and how many */
#define __X509_LIT(oid) (const u8 *)("" oid), sizeof(oid) - 1

/*
 * asn1_fail() for the document itself. A run knows its document by a pointer,
 * and the compiler does not know that it is this one: failing @doc by its own
 * name is what lets it see that nothing is read after that, and not warn of
 * variables that were not set.
 */
static inline int
x509_fail(struct x509_doc *doc, const u8 *at, unsigned int code)
{
	if (!doc->err) {
		doc->err = code ? code : ASN1_E_REFUSED;
		doc->at = at;
	}
	return 0;
}

/* what a visitor is worth when what it was asked for is not there: of a
 * document, and of a name */
#define __X509_OPT(d) 0
#define __X509_REQ(d) x509_fail(d, (d)->exts.p, ASN1_E_MISSING)
#define __X509_OPT_RUN(c) 0
#define __X509_REQ_RUN(c) asn1_fail(c, (c)->p, ASN1_E_MISSING)

/* an AlgorithmIdentifier of the document, which x509_open() has checked */
static inline int
x509_alg(const struct x509_doc *doc, const struct asn1 *alg, const u8 **oid,
         size_t *size, struct asn1 *params)
{
	*params = *alg;
	return !doc->err && asn1_get_oid(params, oid, size);
}

#define __VISIT_X509_DOC(d, doc, pdu, bytes, ...) ({ \
	struct x509_doc *d = &(doc); \
	if (x509_open(d, (pdu), (bytes))) { \
		__VA_ARGS__; \
		x509_close(d); \
	} \
	(void)0; \
})

#define __X509_VISIT(d, miss, doc, decl, get, end, ...) ({ \
	struct x509_doc *d = &(doc); \
	decl; \
	(get) ? ({ __VA_ARGS__; end; 1; }) : miss(d); \
})

#define __VISIT_X509_VERSION(d, doc, version_, ...) \
	__X509_VISIT(d, __X509_OPT, doc, \
	             unsigned int version_ _unused = d->version, \
	             !d->err, (void)0, __VA_ARGS__)
#define __VISIT_X509_VALIDITY(d, doc, from_, until_, ...) \
	__X509_VISIT(d, __X509_OPT, doc, \
	             s64 from_ _unused = d->from; \
	             s64 until_ _unused = d->until, \
	             !d->err, (void)0, __VA_ARGS__)
#define __VISIT_X509_RUN(d, doc, member, obj, ...) \
	__X509_VISIT(d, __X509_OPT, doc, struct asn1 obj = d->member, \
	             !d->err, (void)0, __VA_ARGS__)
#define __VISIT_X509_BUF(d, doc, member, buf, size, ...) \
	__X509_VISIT(d, __X509_OPT, doc, \
	             const u8 *buf _unused = d->member.p; \
	             size_t size _unused = asn1_left(&d->member), \
	             !d->err, (void)0, __VA_ARGS__)
#define __VISIT_X509_ALG(d, doc, member, oid, size, params, ...) \
	__X509_VISIT(d, __X509_OPT, doc, \
	             const u8 *oid _unused; size_t size _unused; \
	             struct asn1 params, \
	             x509_alg(d, &d->member, &oid, &size, &params), \
	             (void)asn1_end(&params), __VA_ARGS__)

#define __VISIT_X509_EXT(d, miss, doc, type, val, ...) \
	__X509_VISIT(d, miss, doc, struct asn1 val, \
	             x509_ext_find(d, __X509_LIT(type), &val), \
	             (void)asn1_end(&val), __VA_ARGS__)
#define __VISIT_X509_BASIC(d, miss, doc, ca, pathlen, ...) \
	__X509_VISIT(d, miss, doc, \
	             int ca _unused; s64 pathlen _unused, \
	             x509_basic_constraints(d, &ca, &pathlen), (void)0, \
	             __VA_ARGS__)
#define __VISIT_X509_USAGE(d, miss, doc, usage, ...) \
	__X509_VISIT(d, miss, doc, unsigned int usage _unused, \
	             x509_key_usage(d, &usage), (void)0, __VA_ARGS__)
#define __VISIT_X509_KEY_ID(d, miss, doc, which, id, size, ...) \
	__X509_VISIT(d, miss, doc, \
	             const u8 *id _unused; size_t size _unused, \
	             which(d, &id, &size), (void)0, __VA_ARGS__)

/*
 * The ones that assign, with the range check of <crypto/asn1.h>. What they
 * assign was read when the certificate was opened or has just been found, so
 * there is no element at hand to name: doc.at is the certificate.
 */
#define __X509_STORE(dst, val) \
	((!__VISIT_IS_U64(dst) || (val) >= 0) && __VISIT_STORE(dst, val))
#define __X509_ASSIGN(d, miss, doc, decl, get, store, ...) ({ \
	struct x509_doc *d = &(doc); \
	decl; \
	(get) ? ((store) ? __VISIT_HOLDS(x509_fail, d, d->cur.p, \
	                                 ##__VA_ARGS__) : \
	                   x509_fail(d, d->cur.p, ASN1_E_RANGE)) : miss(d); \
})
#define __X509_ASSIGN_VERSION(d, doc, dst, ...) \
	__X509_ASSIGN(d, __X509_OPT, doc, (void)0, !d->err, \
	              __VISIT_STORE(dst, d->version), ##__VA_ARGS__)
#define __X509_ASSIGN_VALIDITY(d, doc, from_, until_, ...) \
	__X509_ASSIGN(d, __X509_OPT, doc, (void)0, !d->err, \
	              __X509_STORE(from_, d->from) && \
	              __X509_STORE(until_, d->until), ##__VA_ARGS__)
#define __X509_ASSIGN_BUF(d, doc, member, ptr, size, ...) \
	__X509_ASSIGN(d, __X509_OPT, doc, (void)0, !d->err, \
	              ((ptr) = d->member.p, \
	               __VISIT_STORE(size, asn1_left(&d->member))), \
	              ##__VA_ARGS__)
#define __X509_ASSIGN_BASIC(d, miss, doc, ca, pathlen, ...) \
	__X509_ASSIGN(d, miss, doc, \
	              int __X509_GOT(d); s64 __X509_LEN(d), \
	              x509_basic_constraints(d, &__X509_GOT(d), \
	                                     &__X509_LEN(d)), \
	              __VISIT_STORE(ca, __X509_GOT(d)) && \
	              __X509_STORE(pathlen, __X509_LEN(d)), \
	              ##__VA_ARGS__)
#define __X509_ASSIGN_USAGE(d, miss, doc, usage, ...) \
	__X509_ASSIGN(d, miss, doc, unsigned int __X509_GOT(d), \
	              x509_key_usage(d, &__X509_GOT(d)), \
	              __VISIT_STORE(usage, __X509_GOT(d)), \
	              ##__VA_ARGS__)
#define __X509_ASSIGN_KEY_ID(d, miss, doc, which, ptr, size, ...) \
	__X509_ASSIGN(d, miss, doc, \
	              const u8 *__X509_GOT(d); size_t __X509_LEN(d), \
	              which(d, &__X509_GOT(d), &__X509_LEN(d)), \
	              ((ptr) = __X509_GOT(d), \
	               __VISIT_STORE(size, __X509_LEN(d))), \
	              ##__VA_ARGS__)

#define __X509_ENSURE(d, doc, cond, code) ({ \
	struct x509_doc *d = &(doc); \
	d->err ? 0 : (cond) ? 1 : x509_fail(d, d->cur.p, (code)); \
})

/* before the first: written out, C++ being particular about what is not */
#define __X509_EXT_FIRST { NULL, 0, NULL, 0, 0, NULL, 0, 1 }
#define __VISIT_X509_EXTS(d, doc, ext, ...) ({ \
	struct x509_doc *d = &(doc); \
	struct asn1 __X509_RUN(d) = d->exts; \
	for (struct x509_ext ext = __X509_EXT_FIRST; \
	     !d->err && x509_ext_next(&__X509_RUN(d), &ext); ) { \
		__VA_ARGS__; \
	} \
})

/* a list that is the whole of an extension: an empty run when not there */
#define __X509_LIST(d, miss, doc, type, decl, next, ...) ({ \
	struct x509_doc *d = &(doc); \
	struct asn1 __X509_RUN(d); \
	const int __X509_GOT(d) = \
		x509_list(d, __X509_LIT(type), &__X509_RUN(d)); \
	for (;;) { \
		decl; \
		if (d->err || !(next)) \
			break; \
		__VA_ARGS__; \
	} \
	__X509_GOT(d) ? 1 : miss(d); \
})
#define __VISIT_X509_ALT_NAME(d, miss, doc, type, val, size, ...) \
	__X509_LIST(d, miss, doc, X509_OID_SUBJECT_ALT_NAME, \
	            unsigned int type _unused; const u8 *val _unused; \
	            size_t size _unused, \
	            x509_general_name(&__X509_RUN(d), &type, &val, &size), \
	            __VA_ARGS__)
#define __VISIT_X509_PURPOSE(d, miss, doc, oid, size, ...) \
	__X509_LIST(d, miss, doc, X509_OID_EXT_KEY_USAGE, \
	            const u8 *oid _unused; size_t size _unused, \
	            x509_purpose(&__X509_RUN(d), &oid, &size), __VA_ARGS__)

#define __VISIT_X509_ATTR(c, miss, name, type, tag_, str, size, ...) ({ \
	struct asn1 *c = &(name); \
	struct x509_rdns __X509_RUN(c) = { *c, { NULL, NULL, c->doc } }; \
	int __X509_GOT(c) = 0; \
	for (struct x509_attr __X509_ATTR(c); \
	     x509_attr_find(&__X509_RUN(c), __X509_LIT(type), \
	                    &__X509_ATTR(c)); ) { \
		unsigned int tag_ _unused = __X509_ATTR(c).tag; \
		const u8 *str _unused = __X509_ATTR(c).val; \
		size_t size _unused = __X509_ATTR(c).val_len; \
		__X509_GOT(c) = 1; \
		__VA_ARGS__; \
	} \
	__X509_GOT(c) ? 1 : miss(c); \
})
#define __VISIT_X509_ATTRS(c, name, attr, ...) ({ \
	struct asn1 *c = &(name); \
	struct x509_rdns __X509_RUN(c) = { *c, { NULL, NULL, c->doc } }; \
	for (struct x509_attr attr; \
	     x509_attr_next(&__X509_RUN(c), &attr); ) { \
		__VA_ARGS__; \
	} \
})

#endif
