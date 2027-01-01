/*
 * The SHA-1 entry points of a loadable module, written once for every backend.
 *
 * The including module.c has read its backend's built-in.h, which provides the
 * context type and the arch_* functions, and <crypto/digest.h>; it defines
 * DIGEST_MODULE_DESC and includes this. The host loading the module provides
 * crypto_digest_register().
 */
#ifndef __MODULES_DIGEST_SHA1_MODULE_H__
#define __MODULES_DIGEST_SHA1_MODULE_H__

/* assembly that picks as it runs, unless the backend says otherwise */
#ifndef DIGEST_MODULE_PRIORITY
#define DIGEST_MODULE_PRIORITY CRYPTO_PRIORITY_ASM
#endif

static void
sha1_module_init(struct digest *d)
{
	arch_sha1_160_init((struct sha1 *)d);
}

static void
sha1_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha1_160_update((struct sha1 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha1_module_digest(struct digest *d, u8 *out)
{
	struct sha1 c = *(struct sha1 *)d;

	arch_sha1_160_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha1_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha1));
}

static void
sha1_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha1 c;

	arch_sha1_160_init(&c);
	arch_sha1_160_update(&c, data, len);
	arch_sha1_160_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha1_algorithm = {
	.msg_size = SHA1_DIGEST_SIZE,
	.blk_size = SHA1_BLOCK_SIZE,
	.mac_size = SHA1_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha1),
	.name = "sha1-160",
	.desc = "sha1-160 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA1_160,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha1_module_init,
	.update = sha1_module_update,
	.digest = sha1_module_digest,
	.copy = sha1_module_copy,
	.hash = sha1_module_hash,
};

/* a backend for one kind of CPU says which: <crypto/module.h> */
#ifndef DIGEST_MODULE_USABLE
#define DIGEST_MODULE_USABLE() 1
#endif

CRYPTO_MODULE_IF(DIGEST_MODULE_USABLE(), digest, digest_sha1, &sha1_algorithm);

#endif
