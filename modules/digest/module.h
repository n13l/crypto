/*
 * For the source of a module that is built over a digest: an HMAC, an HKDF,
 * a PRF. It has no digest of its own. It asks the digests' registry
 * (<crypto/digest.h>) for one each time a context is begun, and so runs over
 * the best that is registered then, built in or loaded, and keeps that one
 * beside the context until the context is done.
 *
 * For there to be one to ask for, such a module holds an implementation of
 * its digest from the moment it registers until it is withdrawn, and does
 * not register without: CRYPTO_MODULE_OVER_DIGEST() below. What it holds is
 * not unloaded under it (crypto_module_unload() is refused), and a better
 * implementation that comes later is still the one its next context gets.
 *
 * Such a source defines __CRYPTO_DIGEST_MODULE__ before <crypto/digest.h>,
 * as a digest module's does: the backend the build may have built in is not
 * its business, and it is compiled the same over any of them.
 */
#ifndef __MODULES_DIGEST_MODULE_H__
#define __MODULES_DIGEST_MODULE_H__

#include <assert.h>
#include <crypto/digest.h>
#include <crypto/module.h>

struct module_digest {
	struct digest context _align_max;
	struct digest_algorithm *algorithm;
};

static void
module_digest_init(struct module_digest *ctx, unsigned int id)
{
	ctx->algorithm = crypto_digest_by_id(id);
	assert(ctx->algorithm != NULL);
	assert(ctx->algorithm->ctx_size <= sizeof(ctx->context.data));
	assert(ctx->algorithm->init != NULL);
	assert(ctx->algorithm->update != NULL);
	assert(ctx->algorithm->digest != NULL);
	ctx->algorithm->init(&ctx->context);
}

static void
module_digest_update(struct module_digest *ctx, const u8 *msg,
		     unsigned int msg_len)
{
	ctx->algorithm->update(&ctx->context, msg, msg_len);
}

static void
module_digest_final(struct module_digest *ctx, u8 *digest)
{
	ctx->algorithm->digest(&ctx->context, digest);
}

/* the most digests one algorithm is built over: the TLS 1.0 PRF's two */
#define MODULE_DIGESTS_MAX 2

static inline void
module_digest_drop(struct digest_algorithm **held)
{
	unsigned int i;

	for (i = 0; i < MODULE_DIGESTS_MAX; i++) {
		if (held[i])
			crypto_digest_put(held[i]);
		held[i] = NULL;
	}
}

/* hold an implementation of each of @id, or none and say so */
static inline int
module_digest_hold(const unsigned int *id, struct digest_algorithm **held)
{
	unsigned int i;

	for (i = 0; i < MODULE_DIGESTS_MAX && id[i]; i++) {
		held[i] = crypto_digest_get(id[i]);
		if (!held[i] || !held[i]->init) {
			module_digest_drop(held);
			return -1;
		}
	}
	return 0;
}

/*
 * What the source of such a module ends with, in the place of
 * CRYPTO_MODULE(): each algorithm with the digests it is built over.
 *
 *   CRYPTO_MODULE_OVER_DIGEST(hmac, hmac_sha2,
 *           { &hmac_sha256_algorithm, { ALGORITHM_SHA2_256 } },
 *           { &hmac_sha512_algorithm, { ALGORITHM_SHA2_512 } },
 *   );
 *
 * An algorithm whose digest is not registered is left out, the others
 * register. A module with none left registers nothing, and loading it
 * answers -CRYPTO_E_EMPTY: load the digest first.
 */
#define CRYPTO_MODULE_OVER_DIGEST(_family, _name, ...) \
static struct { \
	struct _family##_algorithm *alg; \
	unsigned int digest[MODULE_DIGESTS_MAX]; \
	struct digest_algorithm *held[MODULE_DIGESTS_MAX]; \
	unsigned int registered; \
} _name##_module[] = { __VA_ARGS__ }; \
\
static void __attribute__((constructor(CRYPTO_MODULE_INIT_LATE))) \
_name##_module_init(void) \
{ \
	unsigned int i, n = sizeof(_name##_module) / sizeof(*_name##_module); \
\
	for (i = 0; i < n; i++) { \
		if (module_digest_hold(_name##_module[i].digest, \
		                       _name##_module[i].held)) \
			continue; \
		__CRYPTO_MODULE_MARK(_name##_module[i].alg); \
		if (crypto_##_family##_register(_name##_module[i].alg)) \
			module_digest_drop(_name##_module[i].held); \
		else \
			_name##_module[i].registered = 1; \
	} \
} \
__CRYPTO_MODULE_EXIT(CRYPTO_MODULE_INIT_LATE, _name, \
	unsigned int i = sizeof(_name##_module) / sizeof(*_name##_module); \
\
	while (i--) { \
		if (!_name##_module[i].registered) \
			continue; \
		crypto_##_family##_unregister(_name##_module[i].alg); \
		module_digest_drop(_name##_module[i].held); \
		_name##_module[i].registered = 0; \
	})

#endif
