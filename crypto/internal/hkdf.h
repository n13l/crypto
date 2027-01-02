#ifndef __CRYPTO_INTERNAL_HKDF_H__
#define __CRYPTO_INTERNAL_HKDF_H__

/*
 * The built-in half of <crypto/hkdf.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of an HKDF module
 * defines __CRYPTO_HKDF_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_HKDF_H__
#error "include <crypto/hkdf.h>"
#endif

#ifndef __CRYPTO_HKDF_MODULE__
#define __CRYPTO_HKDF_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_HKDF_SHA1) || defined(CONFIG_CRYPTO_HKDF_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/hkdf/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SHA2) || defined(CONFIG_CRYPTO_HKDF_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/hkdf/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SHA3) || defined(CONFIG_CRYPTO_HKDF_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/hkdf/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SM3) || defined(CONFIG_CRYPTO_HKDF_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/hkdf/sm3/built-in.h>
#endif
#undef __CRYPTO_HKDF_BUILT_IN_READY__

/* the cases of a switch over the ids: @_call is given each that is built in */
#ifdef HAVE_HKDF_SHA1_BUILT_IN
#define __HKDF_SHA1_CASES(_call) \
	_call(HKDF_SHA1, "hkdf-sha1-160", hkdf_sha1_160, SHA1_DIGEST_SIZE)
#else
#define __HKDF_SHA1_CASES(_call)
#endif
#ifdef HAVE_HKDF_SHA2_BUILT_IN
#define __HKDF_SHA2_CASES(_call) \
	_call(HKDF_SHA224, "hkdf-sha2-224", hkdf_sha224, SHA224_DIGEST_SIZE) \
	_call(HKDF_SHA256, "hkdf-sha2-256", hkdf_sha256, SHA256_DIGEST_SIZE) \
	_call(HKDF_SHA384, "hkdf-sha2-384", hkdf_sha384, SHA384_DIGEST_SIZE) \
	_call(HKDF_SHA512, "hkdf-sha2-512", hkdf_sha512, SHA512_DIGEST_SIZE)
#else
#define __HKDF_SHA2_CASES(_call)
#endif
#ifdef HAVE_HKDF_SHA3_BUILT_IN
#define __HKDF_SHA3_CASES(_call) \
	_call(HKDF_SHA3_224, "hkdf-sha3-224", hkdf_sha3_224, SHA3_224_DIGEST_SIZE) \
	_call(HKDF_SHA3_256, "hkdf-sha3-256", hkdf_sha3_256, SHA3_256_DIGEST_SIZE) \
	_call(HKDF_SHA3_384, "hkdf-sha3-384", hkdf_sha3_384, SHA3_384_DIGEST_SIZE) \
	_call(HKDF_SHA3_512, "hkdf-sha3-512", hkdf_sha3_512, SHA3_512_DIGEST_SIZE)
#else
#define __HKDF_SHA3_CASES(_call)
#endif
#ifdef HAVE_HKDF_SM3_BUILT_IN
#define __HKDF_SM3_CASES(_call) \
	_call(HKDF_SM3, "hkdf-sm3", hkdf_sm3, SM3_DIGEST_SIZE)
#else
#define __HKDF_SM3_CASES(_call)
#endif
#define __HKDF_CASES(_call) \
	__HKDF_SHA1_CASES(_call) \
	__HKDF_SHA2_CASES(_call) \
	__HKDF_SHA3_CASES(_call) \
	__HKDF_SM3_CASES(_call)

#ifndef CONFIG_MODULES
/*
 * Nothing can be loaded and there is no registry: what the build has is all
 * there is to find, and a structure says which it is and of what sizes. It has
 * no functions, for nothing would call them.
 */
static inline struct hkdf_algorithm *
hkdf_built_in_by_id(unsigned int id)
{
#define __HKDF_CALL(_id, _name, _fn, _size) \
	case _id: { \
		static const struct hkdf_algorithm algorithm = { \
			.prk_size = _size, \
			.max_output_size = 255 * (_size), \
			.name = _name, \
			.desc = _name, \
			.id = _id, \
			.built_in = 1, \
		}; \
		return (struct hkdf_algorithm *)&algorithm; \
	}
	switch (id) {
	__HKDF_CASES(__HKDF_CALL)
	default: return NULL;
	}
#undef __HKDF_CALL
}
#define crypto_hkdf_by_id(_id) hkdf_built_in_by_id(_id)
#define crypto_hkdf_get(_id) hkdf_built_in_by_id(_id)
#define crypto_hkdf_put(_alg) ((void)(_alg))
#endif

static inline int
crypto_hkdf_extract(const struct hkdf_algorithm *algo, u8 *prk,
                    unsigned int prk_len, const u8 *salt,
                    unsigned int salt_len, const u8 *ikm, unsigned int ikm_len)
{
#define __HKDF_CALL(_id, _name, _fn, _size) case _id: \
	_fn##_extract(prk, prk_len, salt, salt_len, ikm, ikm_len); \
	return 0;
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__HKDF_CASES(__HKDF_CALL)
	default: break;
	}
#undef __HKDF_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->extract) {
		algo->extract(prk, prk_len, salt, salt_len, ikm, ikm_len);
		return 0;
	}
#endif
	return -1;
}

static inline int
crypto_hkdf_expand(const struct hkdf_algorithm *algo, u8 *out,
                   unsigned int len, const u8 *prk, unsigned int prk_len,
                   const u8 *info, unsigned int info_len)
{
#define __HKDF_CALL(_id, _name, _fn, _size) case _id: \
	return _fn##_expand(out, len, prk, prk_len, info, info_len);
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__HKDF_CASES(__HKDF_CALL)
	default: break;
	}
#undef __HKDF_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->expand)
		return algo->expand(out, len, prk, prk_len, info, info_len);
#endif
	return -1;
}

static inline int
crypto_hkdf(const struct hkdf_algorithm *algo, u8 *out, unsigned int len,
            const u8 *ikm, unsigned int ikm_len,
            const u8 *salt, unsigned int salt_len,
            const u8 *info, unsigned int info_len)
{
#define __HKDF_CALL(_id, _name, _fn, _size) case _id: \
	return _fn(out, len, ikm, ikm_len, salt, salt_len, info, \
	           info_len);
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__HKDF_CASES(__HKDF_CALL)
	default: break;
	}
#undef __HKDF_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->hkdf)
		return algo->hkdf(out, len, ikm, ikm_len, salt, salt_len, info,
		                  info_len);
#endif
	return -1;
}
#endif

#endif
