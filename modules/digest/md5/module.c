#define __CRYPTO_DIGEST_MD5_H__
#include "decl.h"
#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

#define MD5_SCOPE static
#include "md5.c"

#define DIGEST_MODULE_DESC "generic"

static void
md5_module_init(struct digest *d)
{
	md5_init((struct md5 *)d);
}

static void
md5_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	md5_update((struct md5 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
md5_module_digest(struct digest *d, u8 *out)
{
	struct md5 c = *(struct md5 *)d;

	md5_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
md5_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct md5));
}

static struct digest_algorithm md5_algorithm = {
	.msg_size = MD5_MSG_SIZE,
	.blk_size = MD5_BLK_SIZE,
	.mac_size = MD5_MSG_SIZE,
	.ctx_size = sizeof(struct md5),
	.name = "md5",
	.desc = "md5 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_MD5,
	.priority = CRYPTO_PRIORITY_GENERIC,
	.init = md5_module_init,
	.update = md5_module_update,
	.digest = md5_module_digest,
	.copy = md5_module_copy,
	.hash = md5_hash,
};

CRYPTO_MODULE(digest, digest_md5, &md5_algorithm);
