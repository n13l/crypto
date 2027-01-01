#ifndef __CRYPTO_INTERNAL_DIGEST_H__
#define __CRYPTO_INTERNAL_DIGEST_H__

/*
 * The built-in half of <crypto/digest.h>, which says what each call here does:
 * the backend of each family the build has, the calls that name their digest,
 * and the calls by id over both the built-in backends and the registry.
 */
#ifndef __CRYPTO_DIGEST_H__
#error "include <crypto/digest.h>"
#endif

#include <hpc/array.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <crypto/cleanse.h>

/*
 * The backends the build has, each with its context and its arch_*
 * functions. The source of a digest module is a backend itself and reads its
 * own: it defines __CRYPTO_DIGEST_MODULE__ and gets none of this but the
 * contexts below.
 */
#ifndef __CRYPTO_DIGEST_MODULE__
#include <modules/built-in.h>
#endif

/* the contexts and sizes of the families the build has no backend of */
#include <modules/digest/sha1.h>
#include <modules/digest/sha2.h>
#include <modules/digest/sha3.h>
#include <modules/digest/md5.h>
#include <modules/digest/sm3.h>

#ifndef __CRYPTO_DIGEST_MODULE__

/* a family by name; the generic backends bring the same names themselves */

#ifdef HAVE_DIGEST_SHA1_BUILT_IN

static inline void
sha1_160_init(struct sha1 *ctx)
{
	arch_sha1_160_init(ctx);
}

static inline void
sha1_160_update(struct sha1 *ctx, const u8 *data, unsigned int len)
{
	arch_sha1_160_update(ctx, data, len);
}

static inline void
sha1_160_final(struct sha1 *ctx, u8 *out)
{
	arch_sha1_160_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SHA2_BUILT_IN) && !defined(__CRYPTO_DIGEST_SHA2_H__)

static inline void
sha224_init(struct sha256 *ctx)
{
	arch_sha2_224_init(ctx);
}

static inline void
sha256_init(struct sha256 *ctx)
{
	arch_sha2_256_init(ctx);
}

static inline void
sha256_update(struct sha256 *ctx, const u8 *data, unsigned int len)
{
	arch_sha2_256_update(ctx, data, len);
}

static inline void
sha256_final(struct sha256 *ctx, u8 *out)
{
	arch_sha2_256_final(ctx, out);
}

static inline void
sha384_init(struct sha512 *ctx)
{
	arch_sha2_384_init(ctx);
}

static inline void
sha512_init(struct sha512 *ctx)
{
	arch_sha2_512_init(ctx);
}

static inline void
sha512_update(struct sha512 *ctx, const u8 *data, unsigned int len)
{
	arch_sha2_512_update(ctx, data, len);
}

static inline void
sha512_final(struct sha512 *ctx, u8 *out)
{
	arch_sha2_512_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SHA3_BUILT_IN) && !defined(__CRYPTO_DIGEST_SHA3_H__)

static inline void
sha3_224_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_224_DIGEST_SIZE);
}

static inline void
sha3_256_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_256_DIGEST_SIZE);
}

static inline void
sha3_384_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_384_DIGEST_SIZE);
}

static inline void
sha3_512_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_512_DIGEST_SIZE);
}

static inline void
sha3_update(struct sha3 *sha3, const u8 *data, unsigned int len)
{
	arch_sha3_256_update(sha3, data, len);
}

static inline void
sha3_final(struct sha3 *sha3, u8 *out)
{
	arch_sha3_256_final(sha3, out);
}

#endif

#if defined(HAVE_DIGEST_MD5_BUILT_IN) && !defined(__CRYPTO_DIGEST_MD5_H__)

static inline void
md5_init(struct md5 *ctx)
{
	arch_md5_init(ctx);
}

static inline void
md5_update(struct md5 *ctx, const u8 *data, unsigned int len)
{
	arch_md5_update(ctx, data, len);
}

static inline void
md5_final(struct md5 *ctx, u8 *out)
{
	arch_md5_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SM3_BUILT_IN) && !defined(__CRYPTO_DIGEST_SM3_H__)

static inline void
sm3_init(struct sm3 *ctx)
{
	arch_sm3_init(ctx);
}

static inline void
sm3_update(struct sm3 *ctx, const u8 *data, unsigned int len)
{
	arch_sm3_update(ctx, data, len);
}

static inline void
sm3_final(struct sm3 *ctx, u8 *out)
{
	arch_sm3_final(ctx, out);
}

#endif

/*
 * What is not built in, through the registry. A build without loadable
 * modules has no registry to ask and these are the refusal alone.
 */
#ifdef CONFIG_MODULES

static inline int
digest_module_available(enum algorithm_digest algo)
{
	const struct digest_algorithm *alg = crypto_digest_by_id(algo);

	return alg && alg->init && alg->ctx_size <= DIGEST_CTXT_SIZE_MAX;
}

static inline int
digest_module_init(struct digest *d, enum algorithm_digest algo)
{
	const struct digest_algorithm *alg = crypto_digest_by_id(algo);

	/* one that computes, in a context that is room enough for it */
	if (!alg || !alg->init || alg->ctx_size > sizeof(d->data)) {
		d->algo = (enum algorithm_digest)0;
		d->module = NULL;
		return -1;
	}
	d->algo = algo;
	d->module = alg;
	alg->init(d);
	return 0;
}

static inline int
digest_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	if (!d->module)
		return -1;
	d->module->update(d, data, len);
	return 0;
}

static inline int
digest_module_final(struct digest *d, u8 *out)
{
	if (!d->module)
		return -1;
	d->module->digest(d, out);
	return 0;
}

#else

static inline int
digest_module_available(enum algorithm_digest algo)
{
	(void)algo;
	return 0;
}

static inline int
digest_module_init(struct digest *d, enum algorithm_digest algo)
{
	(void)algo;
	d->algo = (enum algorithm_digest)0;
	d->module = NULL;
	return -1;
}

static inline int
digest_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	(void)d; (void)data; (void)len;
	return -1;
}

static inline int
digest_module_final(struct digest *d, u8 *out)
{
	(void)d; (void)out;
	return -1;
}

#endif

/* Whether |algo| can be computed: built in, or registered now. */
static inline int
digest_available(enum algorithm_digest algo)
{
	switch (algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: return 1;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224:
	case ALGORITHM_SHA2_256:
	case ALGORITHM_SHA2_384:
	case ALGORITHM_SHA2_512: return 1;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: return 1;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      return 1;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      return 1;
#endif
	default: return digest_module_available(algo);
	}
}

static inline int
digest_init(struct digest *d, enum algorithm_digest algo)
{
	d->algo = algo;
	switch (algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_init((struct sha1 *)d);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224: arch_sha2_224_init((struct sha256 *)d); return 0;
	case ALGORITHM_SHA2_256: arch_sha2_256_init((struct sha256 *)d); return 0;
	case ALGORITHM_SHA2_384: arch_sha2_384_init((struct sha512 *)d); return 0;
	case ALGORITHM_SHA2_512: arch_sha2_512_init((struct sha512 *)d); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224: arch_sha3_init((struct sha3 *)d, SHA3_224_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_256: arch_sha3_init((struct sha3 *)d, SHA3_256_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_384: arch_sha3_init((struct sha3 *)d, SHA3_384_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_512: arch_sha3_init((struct sha3 *)d, SHA3_512_DIGEST_SIZE); return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_init((struct md5 *)d);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_init((struct sm3 *)d);         return 0;
#endif
	default: return digest_module_init(d, algo);
	}
}

static inline int
digest_update(struct digest *d, const u8 *data, unsigned int len)
{
	switch (d->algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_update((struct sha1 *)d, data, len);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224:
	case ALGORITHM_SHA2_256: arch_sha2_256_update((struct sha256 *)d, data, len); return 0;
	case ALGORITHM_SHA2_384:
	case ALGORITHM_SHA2_512: arch_sha2_512_update((struct sha512 *)d, data, len); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: arch_sha3_256_update((struct sha3 *)d, data, len);   return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_update((struct md5 *)d, data, len);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_update((struct sm3 *)d, data, len);         return 0;
#endif
	default: return digest_module_update(d, data, len);
	}
}

static inline int
digest_final(struct digest *d, u8 *out)
{
	switch (d->algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_final((struct sha1 *)d, out);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224: arch_sha2_224_final((struct sha256 *)d, out); return 0;
	case ALGORITHM_SHA2_256: arch_sha2_256_final((struct sha256 *)d, out); return 0;
	case ALGORITHM_SHA2_384: arch_sha2_384_final((struct sha512 *)d, out); return 0;
	case ALGORITHM_SHA2_512: arch_sha2_512_final((struct sha512 *)d, out); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: arch_sha3_256_final((struct sha3 *)d, out);   return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_final((struct md5 *)d, out);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_final((struct sm3 *)d, out);         return 0;
#endif
	default: return digest_module_final(d, out);
	}
}

/*
 * The _ct macros of <crypto/digest.h>. They use GNU labels-as-values (&&label +
 * computed goto), which is only valid inside the scope that defines the labels
 * and cannot live in a static inline (address-of-label breaks under inlining).
 */

#define digest_init_ct(_digest, _algo) do { \
	__label__ _sha1, _sha224, _sha256, _sha384, _sha512, \
	          _sha3_224, _sha3_256, _sha3_384, _sha3_512, _md5, _sm3, \
	          _undef; \
	struct digest *_d = (_digest); \
	enum algorithm_digest _a = (_algo); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha224, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha384, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3_224, \
		[ALGORITHM_SHA3_256] = &&_sha3_256, \
		[ALGORITHM_SHA3_384] = &&_sha3_384, \
		[ALGORITHM_SHA3_512] = &&_sha3_512, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	_d->algo = _a; \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _a); \
	_sha1:     arch_sha1_160_init((struct sha1 *)_d); break; \
	_sha224:   arch_sha2_224_init((struct sha256 *)_d); break; \
	_sha256:   arch_sha2_256_init((struct sha256 *)_d); break; \
	_sha384:   arch_sha2_384_init((struct sha512 *)_d); break; \
	_sha512:   arch_sha2_512_init((struct sha512 *)_d); break; \
	_sha3_224: arch_sha3_init((struct sha3 *)_d, SHA3_224_DIGEST_SIZE); break; \
	_sha3_256: arch_sha3_init((struct sha3 *)_d, SHA3_256_DIGEST_SIZE); break; \
	_sha3_384: arch_sha3_init((struct sha3 *)_d, SHA3_384_DIGEST_SIZE); break; \
	_sha3_512: arch_sha3_init((struct sha3 *)_d, SHA3_512_DIGEST_SIZE); break; \
	_md5:      arch_md5_init((struct md5 *)_d); break; \
	_sm3:      arch_sm3_init((struct sm3 *)_d); break; \
	_undef: break; \
} while (0)

#define digest_update_ct(_digest, _data, _len) do { \
	__label__ _sha1, _sha256, _sha512, _sha3, _md5, _sm3, _undef; \
	struct digest *_d = (_digest); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha256, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha512, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3, \
		[ALGORITHM_SHA3_256] = &&_sha3, \
		[ALGORITHM_SHA3_384] = &&_sha3, \
		[ALGORITHM_SHA3_512] = &&_sha3, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _d->algo); \
	_sha1:   arch_sha1_160_update((struct sha1 *)_d, (_data), (_len)); break; \
	_sha256: arch_sha2_256_update((struct sha256 *)_d, (_data), (_len)); break; \
	_sha512: arch_sha2_512_update((struct sha512 *)_d, (_data), (_len)); break; \
	_sha3:   arch_sha3_256_update((struct sha3 *)_d, (_data), (_len)); break; \
	_md5:    arch_md5_update((struct md5 *)_d, (_data), (_len)); break; \
	_sm3:    arch_sm3_update((struct sm3 *)_d, (_data), (_len)); break; \
	_undef:  break; \
} while (0)

#define digest_final_ct(_digest, _out) do { \
	__label__ _sha1, _sha224, _sha256, _sha384, _sha512, _sha3, _md5, \
	          _sm3, _undef; \
	struct digest *_d = (_digest); \
	u8 *_o = (_out); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha224, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha384, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3, \
		[ALGORITHM_SHA3_256] = &&_sha3, \
		[ALGORITHM_SHA3_384] = &&_sha3, \
		[ALGORITHM_SHA3_512] = &&_sha3, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _d->algo); \
	_sha1:   arch_sha1_160_final((struct sha1 *)_d, _o); break; \
	_sha224: arch_sha2_224_final((struct sha256 *)_d, _o); break; \
	_sha256: arch_sha2_256_final((struct sha256 *)_d, _o); break; \
	_sha384: arch_sha2_384_final((struct sha512 *)_d, _o); break; \
	_sha512: arch_sha2_512_final((struct sha512 *)_d, _o); break; \
	_sha3:   arch_sha3_256_final((struct sha3 *)_d, _o); break; \
	_md5:    arch_md5_final((struct md5 *)_d, _o); break; \
	_sm3:    arch_sm3_final((struct sm3 *)_d, _o); break; \
	_undef:  break; \
} while (0)

#endif /* !__CRYPTO_DIGEST_MODULE__ */

#endif
