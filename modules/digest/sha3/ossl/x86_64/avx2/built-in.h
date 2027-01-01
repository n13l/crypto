#ifndef __OSS_CRYPTO_SHA3_OSSL_X86_64_AVX2_BUILT_IN_H__
#define __OSS_CRYPTO_SHA3_OSSL_X86_64_AVX2_BUILT_IN_H__

#define __MODULES_DIGEST_SHA3_H__
#define __CRYPTO_ARCH_SHA3_H__

/* one backend of a digest is built in: another is a loadable module */
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
#error "SHA-3: one backend is built in (=y); the others are modules (=m)"
#endif
#define HAVE_DIGEST_SHA3_BUILT_IN 1

#ifndef CONFIG_SILENT
#define DIGEST_SHA3_IMPL_DESC "OpenSSL, x86_64, AVX2"
#endif

#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <crypto/cleanse.h>

#define SHA3_224_DIGEST_SIZE	(224 / 8)
#define SHA3_224_BLOCK_SIZE	(200 - 2 * SHA3_224_DIGEST_SIZE)
#define SHA3_256_DIGEST_SIZE	(256 / 8)
#define SHA3_256_BLOCK_SIZE	(200 - 2 * SHA3_256_DIGEST_SIZE)
#define SHA3_384_DIGEST_SIZE	(384 / 8)
#define SHA3_384_BLOCK_SIZE	(200 - 2 * SHA3_384_DIGEST_SIZE)
#define SHA3_512_DIGEST_SIZE	(512 / 8)
#define SHA3_512_BLOCK_SIZE	(200 - 2 * SHA3_512_DIGEST_SIZE)

struct sha3 {
	u64             st[25];
	unsigned int    md_len;
	unsigned int    rsiz;
	unsigned int    rsizw;
	unsigned int    partial;
	u8              buf[SHA3_224_BLOCK_SIZE];
};

/*
 * The sponge, and the permutation it calls, which goes in the same object as
 * the sponge. The declarations are the family's - every SHA-3 backend has these
 * seven entry points - and <modules/digest/sha3/arch/decl.h> says which build
 * compiles the bodies where, and why.
 *
 * The bodies are this backend's own, and are the reason it does not include
 * <modules/digest/sha3/arch/arch.h> like the other four: OpenSSL's AVX2 code
 * absorbs whole rate blocks itself, so SHA3_absorb() takes the buffer and the
 * rate and returns what is left over, and SHA3_squeeze() reads the digest out.
 * The shared sponge xors and permutes a block at a time around a permutation
 * that does neither, which is a different shape, not a slower one.
 */
#include <modules/digest/sha3/arch/decl.h>

#if !defined(CONFIG_CC_OPTIMIZE_FOR_SIZE) || \
    defined(__CRYPTO_DIGEST_SHA3_ARCH__)

#include "keccakf1600.c"

/*
 * crypto_clear() and not memset() or an initializer, for its barrier. Where the
 * compiler can see that the state is zero, the xor of the first block becomes a
 * copy of it; in an HMAC that block is the key pad, and gcc -O3 then keeps it in
 * registers across the permutation and spills it to a stack slot nobody wipes.
 */
CC_SZ_DECLARE(void arch_sha3_init(struct sha3 *sha3, unsigned int digest_sz))
{
	/* the capacity is twice the digest, and the rate is what that leaves */
	const unsigned int rate = sizeof(sha3->st) - 2 * digest_sz;

	crypto_clear(sha3, sizeof(*sha3));
	sha3->md_len = digest_sz;
	sha3->rsiz = rate;
	sha3->rsizw = rate / sizeof(sha3->st[0]);
	sha3->partial = 0;	/* again, where the compiler can see it */
}

CC_SZ_DECLARE(void arch_sha3_224_init(struct sha3 *sha3))
{
	arch_sha3_init(sha3, SHA3_224_DIGEST_SIZE);
}

CC_SZ_DECLARE(void arch_sha3_256_init(struct sha3 *sha3))
{
	arch_sha3_init(sha3, SHA3_256_DIGEST_SIZE);
}

CC_SZ_DECLARE(void arch_sha3_384_init(struct sha3 *sha3))
{
	arch_sha3_init(sha3, SHA3_384_DIGEST_SIZE);
}

CC_SZ_DECLARE(void arch_sha3_512_init(struct sha3 *sha3))
{
	arch_sha3_init(sha3, SHA3_512_DIGEST_SIZE);
}

#ifdef HAVE_DIGEST_SHA3_BUILT_IN

CC_SZ_DECLARE(int arch_sha3_update(struct sha3 *sha3, const u8 *data,
                                   unsigned int len))
{
	if (sha3->partial) {
		unsigned int n = sha3->rsiz - sha3->partial;
		if (len < n) {
			for (unsigned int i = 0; i < len; i++)
				sha3->buf[sha3->partial + i] = data[i];
			sha3->partial += len;
			return 0;
		}
		for (unsigned int i = 0; i < n; i++)
			sha3->buf[sha3->partial + i] = data[i];
		SHA3_absorb((uint64_t (*)[5])sha3->st, sha3->buf, sha3->rsiz, sha3->rsiz);
		data += n;
		len -= n;
		sha3->partial = 0;
	}

	if (len >= sha3->rsiz) {
		unsigned int rem = SHA3_absorb((uint64_t (*)[5])sha3->st,
		                              data, len, sha3->rsiz);
		data += len - rem;
		len = rem;
	}

	if (len) {
		for (unsigned int i = 0; i < len; i++)
			sha3->buf[i] = data[i];
		sha3->partial = len;
	}

	return 0;
}

CC_SZ_DECLARE(void arch_sha3_final(struct sha3 *sha3, u8 *out))
{
	/* the domain bits "01" and pad10*1 (FIPS 202 sections 5.1 and 6.1): 0x06
	 * after the message, the top bit of the block set at the end of it */
	memset(sha3->buf + sha3->partial, 0, sha3->rsiz - sha3->partial);
	sha3->buf[sha3->partial] = 0x06;
	sha3->buf[sha3->rsiz - 1] ^= 0x80;
	SHA3_absorb((uint64_t (*)[5])sha3->st, sha3->buf, sha3->rsiz, sha3->rsiz);
	SHA3_squeeze((uint64_t (*)[5])sha3->st, out, sha3->md_len, sha3->rsiz, 0);
}

#else

CC_SZ_DECLARE(int arch_sha3_update(struct sha3 *sha3, const u8 *data,
                                   unsigned int len))
{
	return 0;
}

CC_SZ_DECLARE(void arch_sha3_final(struct sha3 *sha3, u8 *out))
{
}

#endif

#endif /* the block glue */

#define arch_sha3_256_update   arch_sha3_update
#define arch_sha3_256_final    arch_sha3_final

#endif
