#ifndef __CRYPTO_INTERNAL_HMAC_H__
#define __CRYPTO_INTERNAL_HMAC_H__

/*
 * The built-in half of <crypto/hmac.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of an HMAC module
 * defines __CRYPTO_HMAC_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_HMAC_H__
#error "include <crypto/hmac.h>"
#endif

#ifndef __CRYPTO_HMAC_MODULE__
#define __CRYPTO_HMAC_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_HMAC_SHA1) || defined(CONFIG_CRYPTO_HMAC_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/hmac/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SHA2) || defined(CONFIG_CRYPTO_HMAC_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/hmac/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SHA3) || defined(CONFIG_CRYPTO_HMAC_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/hmac/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_MD5) || defined(CONFIG_CRYPTO_HMAC_MD5_DYN)) \
    && defined(HAVE_DIGEST_MD5_BUILT_IN)
#include <modules/hmac/md5/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SM3) || defined(CONFIG_CRYPTO_HMAC_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/hmac/sm3/built-in.h>
#endif
#undef __CRYPTO_HMAC_BUILT_IN_READY__

/*
 * The cases of a switch over the ids: @_call is given each that is built in,
 * with its name, its function, its context and the sizes of its digest.
 */
#ifdef HAVE_HMAC_SHA1_BUILT_IN
#define __HMAC_SHA1_CASES(_call) \
	_call(HMAC_SHA1, "hmac-sha1-160", hmac_sha1_160, hmac_sha1_ctx, \
	      SHA1_DIGEST_SIZE, SHA1_BLOCK_SIZE)
#else
#define __HMAC_SHA1_CASES(_call)
#endif
#ifdef HAVE_HMAC_SHA2_BUILT_IN
#define __HMAC_SHA2_CASES(_call) \
	_call(HMAC_SHA224, "hmac-sha2-224", hmac_sha224, hmac_sha224_ctx, \
	      SHA224_DIGEST_SIZE, SHA224_BLOCK_SIZE) \
	_call(HMAC_SHA256, "hmac-sha2-256", hmac_sha256, hmac_sha256_ctx, \
	      SHA256_DIGEST_SIZE, SHA256_BLOCK_SIZE) \
	_call(HMAC_SHA384, "hmac-sha2-384", hmac_sha384, hmac_sha384_ctx, \
	      SHA384_DIGEST_SIZE, SHA384_BLOCK_SIZE) \
	_call(HMAC_SHA512, "hmac-sha2-512", hmac_sha512, hmac_sha512_ctx, \
	      SHA512_DIGEST_SIZE, SHA512_BLOCK_SIZE)
#else
#define __HMAC_SHA2_CASES(_call)
#endif
#ifdef HAVE_HMAC_SHA3_BUILT_IN
#define __HMAC_SHA3_CASES(_call) \
	_call(HMAC_SHA3_224, "hmac-sha3-224", hmac_sha3_224, hmac_sha3_224_ctx, \
	      SHA3_224_DIGEST_SIZE, SHA3_224_BLOCK_SIZE) \
	_call(HMAC_SHA3_256, "hmac-sha3-256", hmac_sha3_256, hmac_sha3_256_ctx, \
	      SHA3_256_DIGEST_SIZE, SHA3_256_BLOCK_SIZE) \
	_call(HMAC_SHA3_384, "hmac-sha3-384", hmac_sha3_384, hmac_sha3_384_ctx, \
	      SHA3_384_DIGEST_SIZE, SHA3_384_BLOCK_SIZE) \
	_call(HMAC_SHA3_512, "hmac-sha3-512", hmac_sha3_512, hmac_sha3_512_ctx, \
	      SHA3_512_DIGEST_SIZE, SHA3_512_BLOCK_SIZE)
#else
#define __HMAC_SHA3_CASES(_call)
#endif
#ifdef HAVE_HMAC_MD5_BUILT_IN
#define __HMAC_MD5_CASES(_call) \
	_call(HMAC_MD5, "hmac-md5", hmac_md5, hmac_md5_ctx, \
	      MD5_DIGEST_SIZE, MD5_BLOCK_SIZE)
#else
#define __HMAC_MD5_CASES(_call)
#endif
#ifdef HAVE_HMAC_SM3_BUILT_IN
#define __HMAC_SM3_CASES(_call) \
	_call(HMAC_SM3, "hmac-sm3", hmac_sm3, hmac_sm3_ctx, \
	      SM3_DIGEST_SIZE, SM3_BLOCK_SIZE)
#else
#define __HMAC_SM3_CASES(_call)
#endif
#define __HMAC_CASES(_call) \
	__HMAC_SHA1_CASES(_call) \
	__HMAC_SHA2_CASES(_call) \
	__HMAC_SHA3_CASES(_call) \
	__HMAC_MD5_CASES(_call) \
	__HMAC_SM3_CASES(_call)

#ifndef CONFIG_MODULES
/*
 * Nothing can be loaded and there is no registry: what the build has is all
 * there is to find, and a structure says which it is and of what sizes. It has
 * no functions, for nothing would call them.
 */
static inline struct hmac_algorithm *
hmac_built_in_by_id(unsigned int id)
{
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: { \
		static const struct hmac_algorithm algorithm = { \
			.msg_size = _size, \
			.blk_size = _blk, \
			.mac_size = _size, \
			.ctx_size = sizeof(_ctx), \
			.name = _name, \
			.desc = _name, \
			.id = _id, \
			.built_in = 1, \
		}; \
		return (struct hmac_algorithm *)&algorithm; \
	}
	switch (id) {
	__HMAC_CASES(__HMAC_CALL)
	default: return NULL;
	}
#undef __HMAC_CALL
}
#define crypto_hmac_by_id(_id) hmac_built_in_by_id(_id)
#define crypto_hmac_get(_id) hmac_built_in_by_id(_id)
#define crypto_hmac_put(_alg) ((void)(_alg))
#endif

static inline int
crypto_hmac(const struct hmac_algorithm *algo, const u8 *key,
            unsigned int key_len, const u8 *msg, unsigned int len, u8 *mac,
            unsigned int mac_len)
{
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: _fn(key, key_len, msg, len, mac, mac_len); return 0;
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__HMAC_CASES(__HMAC_CALL)
	default: break;
	}
#undef __HMAC_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->hmac && algo->ctx_size <= HMAC_CTXT_SIZE_MAX) {
		struct hmac_context c;

		algo->hmac(&c, key, key_len, msg, len, mac, mac_len);
		crypto_cleanse(&c, algo->ctx_size);
		return 0;
	}
#endif
	return -1;
}

static inline int
hmac_init(struct hmac_context *c, const struct hmac_algorithm *algo,
          const u8 *key, unsigned int key_len)
{
	c->algorithm = algo;
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: _fn##_init((_ctx *)c->data, key, key_len); return 0;
	switch (__CRYPTO_BUILT_IN(algo, id)) {
	__HMAC_CASES(__HMAC_CALL)
	default: break;
	}
#undef __HMAC_CALL
#ifdef CONFIG_MODULES
	if (algo && algo->init && algo->ctx_size <= HMAC_CTXT_SIZE_MAX) {
		algo->init(c, key, key_len);
		return 0;
	}
#endif
	c->algorithm = NULL;
	return -1;
}

static inline int
hmac_reinit(struct hmac_context *c)
{
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: _fn##_reinit((_ctx *)c->data); return 0;
	switch (__CRYPTO_BUILT_IN(c->algorithm, id)) {
	__HMAC_CASES(__HMAC_CALL)
	default: break;
	}
#undef __HMAC_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm) {
		c->algorithm->reinit(c);
		return 0;
	}
#endif
	return -1;
}

static inline int
hmac_update(struct hmac_context *c, const u8 *msg, unsigned int len)
{
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: _fn##_update((_ctx *)c->data, msg, len); return 0;
	switch (__CRYPTO_BUILT_IN(c->algorithm, id)) {
	__HMAC_CASES(__HMAC_CALL)
	default: break;
	}
#undef __HMAC_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm) {
		c->algorithm->update(c, msg, len);
		return 0;
	}
#endif
	return -1;
}

static inline int
hmac_final(struct hmac_context *c, u8 *mac, unsigned int mac_len)
{
#define __HMAC_CALL(_id, _name, _fn, _ctx, _size, _blk) \
	case _id: _fn##_final((_ctx *)c->data, mac, mac_len); return 0;
	switch (__CRYPTO_BUILT_IN(c->algorithm, id)) {
	__HMAC_CASES(__HMAC_CALL)
	default: break;
	}
#undef __HMAC_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm) {
		c->algorithm->final(c, mac, mac_len);
		return 0;
	}
#endif
	return -1;
}
#endif

#endif
