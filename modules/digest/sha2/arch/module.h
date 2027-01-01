/*
 * The SHA-2 entry points of a loadable module, written once for every backend.
 *
 * The including module.c has read its backend's built-in.h, which provides the
 * context type and the arch_* functions, and <crypto/digest.h>; it defines
 * DIGEST_MODULE_DESC and includes this. The host loading the module provides
 * crypto_digest_register().
 */
#ifndef __MODULES_DIGEST_SHA2_MODULE_H__
#define __MODULES_DIGEST_SHA2_MODULE_H__

/* assembly that picks as it runs, unless the backend says otherwise */
#ifndef DIGEST_MODULE_PRIORITY
#define DIGEST_MODULE_PRIORITY CRYPTO_PRIORITY_ASM
#endif

static void
sha2_224_module_init(struct digest *d)
{
	arch_sha2_224_init((struct sha256 *)d);
}

static void
sha2_224_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha2_224_update((struct sha256 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha2_224_module_digest(struct digest *d, u8 *out)
{
	struct sha256 c = *(struct sha256 *)d;

	arch_sha2_224_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha2_224_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha256));
}

static void
sha2_224_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha256 c;

	arch_sha2_224_init(&c);
	arch_sha2_224_update(&c, data, len);
	arch_sha2_224_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha2_224_algorithm = {
	.msg_size = SHA224_DIGEST_SIZE,
	.blk_size = SHA224_BLOCK_SIZE,
	.mac_size = SHA224_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha256),
	.name = "sha2-224",
	.desc = "sha2-224 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA2_224,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha2_224_module_init,
	.update = sha2_224_module_update,
	.digest = sha2_224_module_digest,
	.copy = sha2_224_module_copy,
	.hash = sha2_224_module_hash,
};

static void
sha2_256_module_init(struct digest *d)
{
	arch_sha2_256_init((struct sha256 *)d);
}

static void
sha2_256_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha2_256_update((struct sha256 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha2_256_module_digest(struct digest *d, u8 *out)
{
	struct sha256 c = *(struct sha256 *)d;

	arch_sha2_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha2_256_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha256));
}

static void
sha2_256_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha256 c;

	arch_sha2_256_init(&c);
	arch_sha2_256_update(&c, data, len);
	arch_sha2_256_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha2_256_algorithm = {
	.msg_size = SHA256_DIGEST_SIZE,
	.blk_size = SHA256_BLOCK_SIZE,
	.mac_size = SHA256_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha256),
	.name = "sha2-256",
	.desc = "sha2-256 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA2_256,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha2_256_module_init,
	.update = sha2_256_module_update,
	.digest = sha2_256_module_digest,
	.copy = sha2_256_module_copy,
	.hash = sha2_256_module_hash,
};

static void
sha2_384_module_init(struct digest *d)
{
	arch_sha2_384_init((struct sha512 *)d);
}

static void
sha2_384_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha2_384_update((struct sha512 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha2_384_module_digest(struct digest *d, u8 *out)
{
	struct sha512 c = *(struct sha512 *)d;

	arch_sha2_384_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha2_384_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha512));
}

static void
sha2_384_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha512 c;

	arch_sha2_384_init(&c);
	arch_sha2_384_update(&c, data, len);
	arch_sha2_384_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha2_384_algorithm = {
	.msg_size = SHA384_DIGEST_SIZE,
	.blk_size = SHA384_BLOCK_SIZE,
	.mac_size = SHA384_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha512),
	.name = "sha2-384",
	.desc = "sha2-384 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA2_384,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha2_384_module_init,
	.update = sha2_384_module_update,
	.digest = sha2_384_module_digest,
	.copy = sha2_384_module_copy,
	.hash = sha2_384_module_hash,
};

static void
sha2_512_module_init(struct digest *d)
{
	arch_sha2_512_init((struct sha512 *)d);
}

static void
sha2_512_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	arch_sha2_512_update((struct sha512 *)d, data, len);
}

/* non-destructive: the running state stays usable */
static void
sha2_512_module_digest(struct digest *d, u8 *out)
{
	struct sha512 c = *(struct sha512 *)d;

	arch_sha2_512_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static void
sha2_512_module_copy(struct digest *dst, struct digest *src)
{
	memcpy(dst, src, sizeof(struct sha512));
}

static void
sha2_512_module_hash(const u8 *data, unsigned int len, u8 *out)
{
	struct sha512 c;

	arch_sha2_512_init(&c);
	arch_sha2_512_update(&c, data, len);
	arch_sha2_512_final(&c, out);
	crypto_memzero(&c, sizeof(c));
}

static struct digest_algorithm sha2_512_algorithm = {
	.msg_size = SHA512_DIGEST_SIZE,
	.blk_size = SHA512_BLOCK_SIZE,
	.mac_size = SHA512_DIGEST_SIZE,
	.ctx_size = sizeof(struct sha512),
	.name = "sha2-512",
	.desc = "sha2-512 (" DIGEST_MODULE_DESC ")",
	.id = ALGORITHM_SHA2_512,
	.priority = DIGEST_MODULE_PRIORITY,
	.init = sha2_512_module_init,
	.update = sha2_512_module_update,
	.digest = sha2_512_module_digest,
	.copy = sha2_512_module_copy,
	.hash = sha2_512_module_hash,
};

/* a backend for one kind of CPU says which: <crypto/module.h> */
#ifndef DIGEST_MODULE_USABLE
#define DIGEST_MODULE_USABLE() 1
#endif

CRYPTO_MODULE_IF(DIGEST_MODULE_USABLE(), digest, digest_sha2,
              &sha2_224_algorithm,
              &sha2_256_algorithm,
              &sha2_384_algorithm,
              &sha2_512_algorithm);

#endif
