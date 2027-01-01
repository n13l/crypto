/*
 * X.509 certificates: the out-of-line half of <crypto/x509.h>.
 *
 * RFC 5280 4.1 and 4.2 written out with the visitors of <crypto/asn1.h>. The
 * lists, the attributes of a name and the extensions, are read by the same
 * function when the certificate is opened and when a visitor walks them, so
 * what passed the one is what the other finds. Those are kept out of line: they
 * are called from a dozen places, and the visitors in them are not small.
 */
#include <hpc/compiler.h>
/*
 * A trace is of what the caller's visitors take. The ones in here take the
 * whole certificate again for everything it is asked, and would make whatever
 * links the archive link hpc's log as well.
 */
#undef CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE
#include <crypto/x509.h>

/* doc.err and doc.at are those of the ASN.1 document */
_Static_assert(offsetof(struct x509_doc, cur) ==
               offsetof(struct x509_doc, der.cur) &&
               offsetof(struct x509_doc, at) ==
               offsetof(struct x509_doc, der.at) &&
               offsetof(struct x509_doc, err) ==
               offsetof(struct x509_doc, der.err),
               "struct x509_doc: der by two names");

static int
same(const u8 *a, size_t alen, const u8 *b, size_t blen)
{
	if (alen != blen)
		return 0;
	while (alen && a[alen - 1] == b[alen - 1])
		alen--;
	return !alen;
}

/* what @c has gone past since it was at @from, as a run */
static struct asn1
passed(const struct asn1 *c, const u8 *from)
{
	struct asn1 run = { from, c->p, c->doc };

	return run;
}

_noinline int
x509_attr_next(struct x509_rdns *rdns, struct x509_attr *attr)
{
	struct asn1_doc *doc = rdns->name.doc;

	if (doc->err)
		return 0;
	/* RelativeDistinguishedName ::= SET SIZE (1..MAX) OF */
	if (asn1_done(&rdns->rdn)) {
		if (asn1_done(&rdns->name))
			return 0;
		VISIT_ASN1(rdns->name, ASN1_SET, rdn, {
			if (asn1_done(&rdn))
				asn1_fail(&rdn, rdn.p, ASN1_E_MISSING);
			rdns->rdn = rdn;
			ASN1_SKIP_REST(rdn);
		});
		if (doc->err)
			return 0;
	}
	VISIT_ASN1_SEQ(rdns->rdn, atv, {
		ASN1_OID(atv, attr->oid, attr->oid_len);
		VISIT_ASN1_ANY(atv, tag, val, {
			attr->tag = tag;
			attr->val = ASN1_PTR(val);
			attr->val_len = ASN1_LEFT(val);
		});
	});
	return !doc->err;
}

int
x509_attr_find(struct x509_rdns *rdns, const u8 *oid, size_t size,
               struct x509_attr *attr)
{
	while (x509_attr_next(rdns, attr)) {
		if (same(attr->oid, attr->oid_len, oid, size))
			return 1;
	}
	return 0;
}

static void
check_name(const struct asn1 *name)
{
	struct x509_rdns rdns = { *name, { NULL, NULL, name->doc } };
	struct x509_attr attr;

	while (x509_attr_next(&rdns, &attr))
		;
}

/* AlgorithmIdentifier ::= SEQUENCE { algorithm, parameters ANY OPTIONAL } */
static void
check_alg(struct asn1 *alg)
{
	VISIT_ASN1_OID(*alg, oid, size, { });
	ASN1_SKIP(*alg);
}

/*
 * ext->next is the bit the next critical extension gets, and is 1 before the
 * first. There are sixty-four of them, and a certificate with more is refused
 * for the ones that could not be told apart.
 */
_noinline int
x509_ext_next(struct asn1 *exts, struct x509_ext *ext)
{
	struct asn1_doc *doc = exts->doc;

	if (doc->err || asn1_done(exts))
		return 0;
	ext->at = exts->p;
	ext->critical = 0;
	ext->mark = 0;
	VISIT_ASN1_SEQ(*exts, seq, {
		ASN1_OID(seq, ext->oid, ext->oid_len);
		VISIT_ASN1_BOOL_OPTIONAL(seq, critical, {
			/* DEFAULT FALSE: DER does not write the default out */
			if (!critical)
				asn1_fail(&seq, ext->at, ASN1_E_VALUE);
			ext->critical = critical;
		});
		ASN1_OCTETS(seq, ext->val, ext->val_len);
	});
	if (ext->critical && !doc->err) {
		if (!ext->next)
			return asn1_fail(exts, ext->at, X509_E_CRITICAL);
		ext->mark = ext->next;
		ext->next <<= 1;
	}
	return !doc->err;
}

static void
open_tbs(struct x509_doc *doc, struct asn1 *tbs)
{
	const u8 *at = ASN1_PTR(*tbs);

	/* where the extensions of a certificate that has none would be */
	doc->exts.p = doc->exts.e = tbs->e;

	/* DEFAULT v1, so what is written is v2 or v3 */
	VISIT_ASN1_CTX_OPTIONAL(*tbs, 0, wrap, {
		VISIT_ASN1_INT(wrap, n, {
			if (n != 1 && n != 2)
				asn1_fail(&wrap, at, X509_E_VERSION);
			else
				doc->version = (unsigned int)n + 1;
		});
	});
	at = ASN1_PTR(*tbs);
	VISIT_ASN1(*tbs, ASN1_INTEGER, num, {
		if (!asn1_int_ok(ASN1_PTR(num), ASN1_LEFT(num)))
			asn1_fail(&num, at, ASN1_E_VALUE);
		doc->serial = num;
	});
	VISIT_ASN1_SEQ(*tbs, alg, {
		doc->sigalg = alg;
		check_alg(&alg);
	});
	VISIT_ASN1_SEQ(*tbs, name, {
		doc->issuer = name;
		check_name(&name);
		ASN1_SKIP_REST(name);
	});
	VISIT_ASN1_SEQ(*tbs, validity, {
		ASN1_TIME(validity, doc->from);
		ASN1_TIME(validity, doc->until);
	});
	VISIT_ASN1_SEQ(*tbs, name, {
		doc->subject = name;
		check_name(&name);
		ASN1_SKIP_REST(name);
	});
	at = ASN1_PTR(*tbs);
	VISIT_ASN1_SEQ(*tbs, spki, {
		VISIT_ASN1_SEQ(spki, alg, {
			doc->keyalg = alg;
			check_alg(&alg);
		});
		VISIT_ASN1_BITS(spki, bits, size, unused, {
			/* every key there is is a string of bytes */
			if (unused)
				asn1_fail(&spki, at, ASN1_E_VALUE);
			doc->key.p = bits;
			doc->key.e = bits + size;
		});
	});
	doc->spki = passed(tbs, at);

	/* issuerUniqueID and subjectUniqueID, which came with v2 */
	at = ASN1_PTR(*tbs);
	VISIT_ASN1_OPTIONAL(*tbs, ASN1_CTX_PRIM(1), id, { });
	VISIT_ASN1_OPTIONAL(*tbs, ASN1_CTX_PRIM(2), id, { });
	if (ASN1_PTR(*tbs) != at && doc->version < 2)
		asn1_fail(tbs, at, X509_E_VERSION);

	/* Extensions ::= SEQUENCE SIZE (1..MAX) OF, and they came with v3 */
	at = ASN1_PTR(*tbs);
	VISIT_ASN1_CTX_OPTIONAL(*tbs, 3, wrap, {
		if (doc->version < 3)
			asn1_fail(&wrap, at, X509_E_VERSION);
		VISIT_ASN1_SEQ(wrap, exts, {
			struct x509_ext ext = __X509_EXT_FIRST;

			if (ASN1_DONE(exts))
				asn1_fail(&exts, at, ASN1_E_MISSING);
			doc->exts = exts;
			while (x509_ext_next(&exts, &ext))
				doc->critical |= ext.mark;
			ASN1_SKIP_REST(exts);
		});
	});
}

int
x509_open(struct x509_doc *doc, const void *pdu, size_t bytes)
{
	const struct asn1 none = { NULL, NULL, &doc->der };

	doc->version = 1;
	doc->from = doc->until = 0;
	doc->critical = 0;
	doc->tbs = doc->serial = doc->sigalg = doc->issuer = none;
	doc->subject = doc->spki = doc->keyalg = doc->key = none;
	doc->exts = doc->sig = none;

	VISIT_ASN1_DOC(doc->der, pdu, bytes, {
		VISIT_ASN1_SEQ(doc->der, cert, {
			const u8 *at = ASN1_PTR(cert);

			VISIT_ASN1_SEQ(cert, tbs, { open_tbs(doc, &tbs); });
			doc->tbs = passed(&cert, at);

			/* 4.1.1.2: the one in the TBSCertificate, again */
			at = ASN1_PTR(cert);
			VISIT_ASN1_SEQ(cert, alg, {
				if (!same(ASN1_PTR(alg), ASN1_LEFT(alg),
				          ASN1_PTR(doc->sigalg),
				          ASN1_LEFT(doc->sigalg)))
					asn1_fail(&alg, at, X509_E_ALGORITHM);
				ASN1_SKIP_REST(alg);
			});
			at = ASN1_PTR(cert);
			VISIT_ASN1_BITS(cert, bits, size, unused, {
				if (unused)
					asn1_fail(&cert, at, ASN1_E_VALUE);
				doc->sig.p = bits;
				doc->sig.e = bits + size;
			});
		});
	});
	/* nothing of it is consumed by what is asked of it from here on */
	if (!doc->err)
		doc->cur.p = (const u8 *)pdu;
	return !doc->err;
}

int
x509_close(struct x509_doc *doc)
{
	struct asn1 exts = doc->exts;
	struct x509_ext ext = __X509_EXT_FIRST;

	while (doc->critical && x509_ext_next(&exts, &ext)) {
		if (doc->critical & ext.mark)
			asn1_fail(&exts, ext.at, X509_E_CRITICAL);
	}
	return !doc->err;
}

_noinline int
x509_ext_find(struct x509_doc *doc, const u8 *oid, size_t size,
              struct asn1 *val)
{
	struct asn1 exts = doc->exts;
	struct x509_ext ext = __X509_EXT_FIRST;
	int found = 0;

	val->p = val->e = NULL;
	val->doc = &doc->der;
	while (x509_ext_next(&exts, &ext)) {
		if (!same(ext.oid, ext.oid_len, oid, size))
			continue;
		if (found)
			return asn1_fail(val, ext.at, X509_E_DUPLICATE);
		found = 1;
		val->p = ext.val;
		val->e = ext.val + ext.val_len;
		doc->critical &= ~ext.mark;
	}
	return found;
}

int
x509_list(struct x509_doc *doc, const u8 *oid, size_t size, struct asn1 *list)
{
	struct asn1 val;

	list->p = list->e = NULL;
	list->doc = &doc->der;
	if (!x509_ext_find(doc, oid, size, &val))
		return 0;
	VISIT_ASN1_SEQ(val, seq, {
		if (ASN1_DONE(seq))
			asn1_fail(&seq, seq.p, ASN1_E_MISSING);
		*list = seq;
		ASN1_SKIP_REST(seq);
	});
	ASN1_END(val);
	return !doc->err;
}

/* SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint (0..MAX) OPTIONAL } */
int
x509_basic_constraints(struct x509_doc *doc, int *ca, s64 *pathlen)
{
	struct asn1 val;

	*ca = 0;
	*pathlen = -1;
	if (!x509_ext_find(doc, __X509_LIT(X509_OID_BASIC_CONSTRAINTS), &val))
		return 0;
	VISIT_ASN1_SEQ(val, seq, {
		ASN1_BOOL_OPTIONAL(seq, *ca);
		ASN1_INT_OPTIONAL(seq, *pathlen, *pathlen >= 0);
	});
	ASN1_END(val);
	return !doc->err;
}

/* bit 0 of a BIT STRING is the top one of its first byte */
int
x509_key_usage(struct x509_doc *doc, unsigned int *usage)
{
	struct asn1 val;

	*usage = 0;
	if (!x509_ext_find(doc, __X509_LIT(X509_OID_KEY_USAGE), &val))
		return 0;
	VISIT_ASN1_BITS(val, bits, size, unused, {
		/* nine are defined, and there is room for a few more */
		if (size > sizeof(*usage))
			asn1_fail(&val, bits, ASN1_E_RANGE);
		for (size_t i = 0; i < size * 8 && !doc->err; i++)
			*usage |= (bits[i / 8] >> (7 - i % 8) & 1u) << i;
	});
	ASN1_END(val);
	return !doc->err;
}

int
x509_subject_id(struct x509_doc *doc, const u8 **id, size_t *size)
{
	struct asn1 val;

	*id = NULL;
	*size = 0;
	if (!x509_ext_find(doc, __X509_LIT(X509_OID_SUBJECT_KEY_ID), &val))
		return 0;
	ASN1_OCTETS(val, *id, *size);
	ASN1_END(val);
	return !doc->err;
}

/* SEQUENCE { [0] KeyIdentifier, [1] GeneralNames, [2] INTEGER }, each of them
 * OPTIONAL */
int
x509_authority_id(struct x509_doc *doc, const u8 **id, size_t *size)
{
	struct asn1 val;
	int found = 0;

	*id = NULL;
	*size = 0;
	if (!x509_ext_find(doc, __X509_LIT(X509_OID_AUTHORITY_KEY_ID), &val))
		return 0;
	VISIT_ASN1_SEQ(val, seq, {
		found = ASN1_BUF_OPTIONAL(seq, ASN1_CTX_PRIM(0), *id, *size);
		VISIT_ASN1_CTX_OPTIONAL(seq, 1, names, {
			ASN1_SKIP_REST(names);
		});
		VISIT_ASN1_OPTIONAL(seq, ASN1_CTX_PRIM(2), serial, { });
	});
	ASN1_END(val);
	return found && !doc->err;
}

/*
 * A GeneralName is a CHOICE of [0] to [8], IMPLICIT but for directoryName,
 * whose Name is a CHOICE itself. Those four of them that are constructed are
 * otherName, x400Address, directoryName and ediPartyName.
 */
int
x509_general_name(struct asn1 *names, unsigned int *type, const u8 **val,
                  size_t *size)
{
	const unsigned int constructed = 1u << X509_GN_OTHER |
	                                 1u << X509_GN_X400 |
	                                 1u << X509_GN_DIRECTORY |
	                                 1u << X509_GN_EDI;
	const u8 *at = names->p;
	struct asn1 name;
	unsigned int tag, n;

	if (!asn1_any(names, &tag, &name))
		return 0;
	n = tag & 0x1f;
	if (n > X509_GN_RID ||
	    tag != (constructed >> n & 1 ? ASN1_CTX(n) : ASN1_CTX_PRIM(n)))
		return asn1_fail(names, at, ASN1_E_VALUE);
	*type = n;
	*val = name.p;
	*size = asn1_left(&name);
	return 1;
}

int
x509_purpose(struct asn1 *purposes, const u8 **oid, size_t *size)
{
	return !asn1_done(purposes) &&
	       ASN1_OID(*purposes, *oid, *size);
}
