/*
 * The SHA-3 entry points of a loadable module, written once for every backend.
 *
 * The including module.c has read its backend's built-in.h, which provides the
 * context type and the arch_* functions, and <crypto/digest.h>; it defines
 * DIGEST_MODULE_DESC and includes this. The host loading the module provides
 * crypto_digest_register().
 */
#ifndef __MODULES_DIGEST_SHA3_MODULE_H__
#define __MODULES_DIGEST_SHA3_MODULE_H__

/* assembly that picks as it runs, unless the backend says otherwise */
#ifndef DIGEST_MODULE_PRIORITY
#define DIGEST_MODULE_PRIORITY CRYPTO_PRIORITY_ASM
#endif

static void
sha3_224_module_init(struct digest *d)
{
	arch_sha3_init((struct sha3 *)d, SHA3_224_DIGEST_SIZE);
}

static void
sha3_224_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha3_256_update((struct sha3 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha3_224_module_digest(struct digest *d, u8 *out)
{
	struct sha3 c = *(struct sha3 *)d;

	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha3_224_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha3));
}

static void
sha3_224_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha3 c;

	arch_sha3_init(&c, SHA3_224_DIGEST_SIZE);
	arch_sha3_256_update(&c, data, len);
	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha3_224_algorithm = {
	.msg_size = SHA3_224_DIGEST_SIZE,
	.blk_size = SHA3_224_BLOCK_SIZE,
	.mac_size = SHA3_224_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha3),
	.name = "sha3-224",
	.desc = "sha3-224 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA3_224,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha3_224_module_init,
	.update = sha3_224_module_update,
	.digest = sha3_224_module_digest,
	.copy = sha3_224_module_copy,
	.hash = sha3_224_module_hash,
};

static void
sha3_256_module_init(struct digest *d)
{
	arch_sha3_init((struct sha3 *)d, SHA3_256_DIGEST_SIZE);
}

static void
sha3_256_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha3_256_update((struct sha3 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha3_256_module_digest(struct digest *d, u8 *out)
{
	struct sha3 c = *(struct sha3 *)d;

	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha3_256_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha3));
}

static void
sha3_256_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha3 c;

	arch_sha3_init(&c, SHA3_256_DIGEST_SIZE);
	arch_sha3_256_update(&c, data, len);
	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha3_256_algorithm = {
	.msg_size = SHA3_256_DIGEST_SIZE,
	.blk_size = SHA3_256_BLOCK_SIZE,
	.mac_size = SHA3_256_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha3),
	.name = "sha3-256",
	.desc = "sha3-256 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA3_256,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha3_256_module_init,
	.update = sha3_256_module_update,
	.digest = sha3_256_module_digest,
	.copy = sha3_256_module_copy,
	.hash = sha3_256_module_hash,
};

static void
sha3_384_module_init(struct digest *d)
{
	arch_sha3_init((struct sha3 *)d, SHA3_384_DIGEST_SIZE);
}

static void
sha3_384_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha3_256_update((struct sha3 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha3_384_module_digest(struct digest *d, u8 *out)
{
	struct sha3 c = *(struct sha3 *)d;

	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha3_384_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha3));
}

static void
sha3_384_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha3 c;

	arch_sha3_init(&c, SHA3_384_DIGEST_SIZE);
	arch_sha3_256_update(&c, data, len);
	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha3_384_algorithm = {
	.msg_size = SHA3_384_DIGEST_SIZE,
	.blk_size = SHA3_384_BLOCK_SIZE,
	.mac_size = SHA3_384_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha3),
	.name = "sha3-384",
	.desc = "sha3-384 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA3_384,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha3_384_module_init,
	.update = sha3_384_module_update,
	.digest = sha3_384_module_digest,
	.copy = sha3_384_module_copy,
	.hash = sha3_384_module_hash,
};

static void
sha3_512_module_init(struct digest *d)
{
	arch_sha3_init((struct sha3 *)d, SHA3_512_DIGEST_SIZE);
}

static void
sha3_512_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha3_256_update((struct sha3 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha3_512_module_digest(struct digest *d, u8 *out)
{
	struct sha3 c = *(struct sha3 *)d;

	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha3_512_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha3));
}

static void
sha3_512_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha3 c;

	arch_sha3_init(&c, SHA3_512_DIGEST_SIZE);
	arch_sha3_256_update(&c, data, len);
	arch_sha3_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha3_512_algorithm = {
	.msg_size = SHA3_512_DIGEST_SIZE,
	.blk_size = SHA3_512_BLOCK_SIZE,
	.mac_size = SHA3_512_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha3),
	.name = "sha3-512",
	.desc = "sha3-512 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA3_512,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha3_512_module_init,
	.update = sha3_512_module_update,
	.digest = sha3_512_module_digest,
	.copy = sha3_512_module_copy,
	.hash = sha3_512_module_hash,
};

/* a backend for one kind of CPU says which: <crypto/module.h> */
#ifndef DIGEST_MODULE_USABLE
#define DIGEST_MODULE_USABLE() 1
#endif

CRYPTO_MODULE_IF(DIGEST_MODULE_USABLE(), digest, digest_sha3,
              &sha3_224_algorithm,
              &sha3_256_algorithm,
              &sha3_384_algorithm,
              &sha3_512_algorithm);

#endif
