#define __CRYPTO_DIGEST_SM3_H__
#include "decl.h"
#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

#define SM3_SCOPE static
#include "sm3.c"

#define DIGEST_MODULE_DESC "generic"

static void
sm3_module_init(struct digest *d)
{
	sm3_init((struct sm3 *)d);
}

static void
sm3_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	sm3_update((struct sm3 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sm3_module_digest(struct digest *d, u8 *out)
{
	struct sm3 c = *(struct sm3 *)d;

	sm3_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sm3_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sm3));
}

static struct digest_algorithm sm3_algorithm = {
	.msg_size = SM3_MSG_SIZE,
	.blk_size = SM3_BLK_SIZE,
	.mac_size = SM3_MSG_SIZE,
	.ctx_size = sizeof(struct sm3),
	.name = "sm3",
	.desc = "sm3 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SM3,
	.priority = CRYPTO_PRIORITY_GENERIC,
	.init = sm3_module_init,
	.update = sm3_module_update,
	.digest = sm3_module_digest,
	.copy = sm3_module_copy,
	.hash = sm3_hash,
};

CRYPTO_MODULE(digest, digest_sm3, &sm3_algorithm);
