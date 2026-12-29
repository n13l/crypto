/*
 * The AES and GHASH an accelerated build runs on a CPU without the
 * instructions: aws-lc's aes_nohw.c and gcm_nohw.c, bitsliced C whose timing
 * does not depend on the key or the data. A table-based AES is faster on short
 * messages and leaks the key through the cache, which is not something to fall
 * back to in a build that was asked for the assembly.
 *
 * The vendored files are compiled from here, unmodified. Their headers pull in
 * the rest of aws-lc (threads, the service indicator, libcrypto's allocator),
 * so the include guards are taken first and the little the two files use from
 * those headers is given below.
 */
#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>
#include <stdalign.h>
#include <string.h>
#include <crypto/cleanse.h>
#include "internal.h"

#define OPENSSL_HEADER_AES_H
#define OPENSSL_HEADER_BASE_H
#define OPENSSL_HEADER_CRYPTO_INTERNAL_H
#define OPENSSL_HEADER_AES_INTERNAL_H
#define OPENSSL_HEADER_MODES_INTERNAL_H

#define AES_MAXNR AES_AWS_MAXNR
#define OPENSSL_STATIC_ASSERT(cond, msg) _Static_assert(cond, #msg);

#if defined(__LP64__)
#define OPENSSL_64_BIT
#endif
#if defined(__SSE2__)
#define OPENSSL_SSE2
#endif
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define OPENSSL_BIG_ENDIAN
#endif
#if defined(__SIZEOF_INT128__)
#define BORINGSSL_HAS_UINT128
typedef __uint128_t uint128_t;
#endif

#define CRYPTO_load_u32_be	get_u32_be
#define CRYPTO_load_u32_le	get_u32_le
#define CRYPTO_load_u64_be	get_u64_be
#define CRYPTO_load_u64_le	get_u64_le
#define CRYPTO_store_u32_be	put_u32_be
#define CRYPTO_store_u32_le	put_u32_le
#define CRYPTO_store_u64_be	put_u64_be
#define CRYPTO_store_u64_le	put_u64_le

/*
 * Kept out of line, so that what they leave in their frames is below the
 * callers here and nohw_cleanse() finds it. Hidden, like the assembly.
 */
#define NOHW __attribute__((noinline, visibility("hidden")))

NOHW int aes_nohw_set_encrypt_key(const uint8_t *key, unsigned bits,
				  AES_KEY *aeskey);
NOHW int aes_nohw_set_decrypt_key(const uint8_t *key, unsigned bits,
				  AES_KEY *aeskey);
NOHW void aes_nohw_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key);
NOHW void aes_nohw_decrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key);
NOHW void aes_nohw_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out,
					size_t blocks, const AES_KEY *key,
					const uint8_t ivec[16]);
NOHW void aes_nohw_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t len,
			       const AES_KEY *key, uint8_t *ivec, const int enc);
NOHW void gcm_init_nohw(u128 Htable[16], const uint64_t Xi[2]);
NOHW void gcm_gmult_nohw(uint8_t Xi[16], const u128 Htable[16]);
NOHW void gcm_ghash_nohw(uint8_t Xi[16], const u128 Htable[16],
			 const uint8_t *inp, size_t len);

/* their assertions restate what internal.h's callers already hold to, and a
 * build without a C library has nothing to report one with */
#ifndef NDEBUG
#define NDEBUG
#endif
#include <aes/aes_nohw.c>
#include <modes/gcm_nohw.c>

/*
 * Every call spreads the key schedule over the stack in bitsliced form: 15
 * round keys of up to 128 bytes, and two batches of blocks beside them. That
 * is more than crypto_cleanse_stack() reaches.
 */
#ifdef CONFIG_CRYPTO_CLEANSE
static __attribute__((noinline)) void
nohw_cleanse(void)
{
	u8 frame[4096];

	crypto_clear(frame, sizeof(frame));
}
#else
static inline void
nohw_cleanse(void)
{
}
#endif

int
aes_soft_set_key(const uint8_t *user_key, int bits, AES_KEY *key)
{
	/* one schedule serves both directions */
	int rv = aes_nohw_set_encrypt_key(user_key, (unsigned int)bits, key);

	nohw_cleanse();
	return rv;
}

void
aes_soft_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key)
{
	aes_nohw_encrypt(in, out, key);
	nohw_cleanse();
}

void
aes_soft_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t length,
		     const AES_KEY *key, uint8_t *ivec, int enc)
{
	aes_nohw_cbc_encrypt(in, out, length, key, ivec, enc);
	nohw_cleanse();
}

void
aes_soft_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t blocks,
			      const AES_KEY *key, const uint8_t ivec[16])
{
	aes_nohw_ctr32_encrypt_blocks(in, out, blocks, key, ivec);
	nohw_cleanse();
}

void
aes_soft_ghash_init(u128 Htable[16], const uint64_t H[2])
{
	gcm_init_nohw(Htable, H);
	nohw_cleanse();
}

void
aes_soft_ghash(uint8_t Xi[16], const u128 Htable[16], const uint8_t *inp,
	       size_t len)
{
	gcm_ghash_nohw(Xi, Htable, inp, len);
	nohw_cleanse();
}
