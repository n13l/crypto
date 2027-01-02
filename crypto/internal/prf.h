#ifndef __CRYPTO_INTERNAL_PRF_H__
#define __CRYPTO_INTERNAL_PRF_H__

/*
 * The built-in half of <crypto/prf.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of a PRF module
 * defines __CRYPTO_PRF_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_PRF_H__
#error "include <crypto/prf.h>"
#endif

#ifndef __CRYPTO_PRF_MODULE__
#define __CRYPTO_PRF_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_PRF_SHA1) || defined(CONFIG_CRYPTO_PRF_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/prf/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SHA2) || defined(CONFIG_CRYPTO_PRF_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/prf/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SHA3) || defined(CONFIG_CRYPTO_PRF_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/prf/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_TLS1) || defined(CONFIG_CRYPTO_PRF_TLS1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN) && defined(HAVE_DIGEST_MD5_BUILT_IN)
#include <modules/prf/tls1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SM3) || defined(CONFIG_CRYPTO_PRF_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/prf/sm3/built-in.h>
#endif
#undef __CRYPTO_PRF_BUILT_IN_READY__

/* the cases of a switch over the ids: @_call is given each that is built in */
#ifdef HAVE_PRF_SHA1_BUILT_IN
#define __PRF_SHA1_CASES(_call) \
	_call(PRF_SHA1, "prf-sha1", prf_sha1, SHA1_DIGEST_SIZE)
#else
#define __PRF_SHA1_CASES(_call)
#endif
#ifdef HAVE_PRF_SHA2_BUILT_IN
#define __PRF_SHA2_CASES(_call) \
	_call(PRF_SHA224, "prf-sha2-224", prf_sha224, SHA224_DIGEST_SIZE) \
	_call(PRF_SHA256, "prf-sha2-256", prf_sha256, SHA256_DIGEST_SIZE) \
	_call(PRF_SHA384, "prf-sha2-384", prf_sha384, SHA384_DIGEST_SIZE) \
	_call(PRF_SHA512, "prf-sha2-512", prf_sha512, SHA512_DIGEST_SIZE)
#else
#define __PRF_SHA2_CASES(_call)
#endif
#ifdef HAVE_PRF_SHA3_BUILT_IN
#define __PRF_SHA3_CASES(_call) \
	_call(PRF_SHA3_224, "prf-sha3-224", prf_sha3_224, SHA3_224_DIGEST_SIZE) \
	_call(PRF_SHA3_256, "prf-sha3-256", prf_sha3_256, SHA3_256_DIGEST_SIZE) \
	_call(PRF_SHA3_384, "prf-sha3-384", prf_sha3_384, SHA3_384_DIGEST_SIZE) \
	_call(PRF_SHA3_512, "prf-sha3-512", prf_sha3_512, SHA3_512_DIGEST_SIZE)
#else
#define __PRF_SHA3_CASES(_call)
#endif
#ifdef HAVE_PRF_TLS1_BUILT_IN
#define __PRF_TLS1_CASES(_call) \
	_call(PRF_TLS1, "prf-tls1", prf_tls1, SHA1_DIGEST_SIZE)
#else
#define __PRF_TLS1_CASES(_call)
#endif
#ifdef HAVE_PRF_SM3_BUILT_IN
#define __PRF_SM3_CASES(_call) \
	_call(PRF_SM3, "prf-sm3", prf_sm3, SM3_DIGEST_SIZE)
#else
#define __PRF_SM3_CASES(_call)
#endif
#define __PRF_CASES(_call) \
	__PRF_SHA1_CASES(_call) \
	__PRF_SHA2_CASES(_call) \
	__PRF_SHA3_CASES(_call) \
	__PRF_TLS1_CASES(_call) \
	__PRF_SM3_CASES(_call)

#ifndef CONFIG_MODULES
/*
 * Nothing can be loaded and there is no registry: what the build has is all
 * there is to find, and a structure says which it is and of what sizes. It has
 * no functions, for nothing would call them.
 */
static inline struct prf_algorithm *
prf_built_in_by_id(unsigned int id)
{
#define __PRF_CALL(_id, _name, _fn, _size) \
	case _id: { \
		static const struct prf_algorithm algorithm = { \
			.msg_size = _size, \
			.ctx_size = _size, \
			.name = _name, \
			.desc = _name, \
			.id = _id, \
			.built_in = 1, \
		}; \
		return (struct prf_algorithm *)&algorithm; \
	}
	switch (id) {
	__PRF_CASES(__PRF_CALL)
	default: return NULL;
	}
#undef __PRF_CALL
}
#define crypto_prf_by_id(_id) prf_built_in_by_id(_id)
#define crypto_prf_get(_id) prf_built_in_by_id(_id)
#define crypto_prf_put(_alg) ((void)(_alg))
#endif

static inline int
crypto_prf(const struct prf_algorithm *algo, struct prf_context *ctx,
           const u8 *secret, unsigned int secret_len,
           const u8 *seed1, unsigned int seed1_len,
           const u8 *seed2, unsigned int seed2_len,
           u8 *out, unsigned int len)
{
#define __PRF_CALL(_id, _name, _fn, _size) case _id: \
	_fn(ctx, secret, secret_len, seed1, seed1_len, seed2, seed2_len, out, \
	    len); \
	return 0;
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__PRF_CASES(__PRF_CALL)
	default: break;
	}
#undef __PRF_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->derive && algo->ctx_size <= sizeof(ctx->data)) {
		algo->derive(ctx, secret, secret_len, seed1, seed1_len, seed2,
		             seed2_len, out, len);
		return 0;
	}
#endif
	return -1;
}
#endif

#endif
