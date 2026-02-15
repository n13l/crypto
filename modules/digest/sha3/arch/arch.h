/*
 * The SHA-3 sponge, written once for the backends whose assembly is the
 * permutation and nothing more.
 *
 * Keccak has no compression function to buffer around: absorbing is xor a rate
 * block into the state and permute, squeezing is read the first md_len bytes
 * back out. The assembly in sha3/aws/armv8, sha3/aws/x86_64, sha3/ossl/armv8
 * and sha3/ossl/x86_64 is that permutation - keccakf1600() - so the sponge
 * around it was the same C in all four.
 *
 * sha3/ossl/x86_64/avx2 is not one of them and does not include this file: the
 * AVX2 code absorbs whole blocks itself (OpenSSL's SHA3_absorb/SHA3_squeeze
 * take the buffer and the rate), so its glue is a different shape and stays in
 * its own built-in.h. A backend shares this file by having only a permutation
 * to offer, and the moment it offers more it stops sharing it.
 *
 * What a backend provides before the include:
 *
 *   struct sha3                the state, the rate and the partial block
 *   SHA3_*_DIGEST_SIZE         the four digest sizes
 *   keccakf1600(st)            one permutation of the 25-word state
 *
 * On the two builds this file exists for, see
 * <modules/digest/sha3/arch/decl.h>: a speed build takes the bodies below
 * into every caller, a size build compiles them once through arch.c.
 * Nothing here decides that - the guard around this include does, in the
 * backend's built-in.h, and it guards the permutation's own include with
 * it - and nothing here has to know which build it is in: CC_SZ_DECLARE
 * is the linkage either way.
 */
#ifndef __CRYPTO_DIGEST_SHA3_ARCH_H__
#define __CRYPTO_DIGEST_SHA3_ARCH_H__

#include <hpc/compiler.h>
#include <string.h>
#include <crypto/cleanse.h>
#include <hpc/mem/unaligned.h>

/* the caller's data has no alignment, so it is not read through a u64 * */
static inline void
arch_sha3_xor_block(struct sha3 *sha3, const u8 *src)
{
	unsigned int i;

	for (i = 0; i < sha3->rsizw; i++) {
		u64 w;

		memcpy(&w, src + 8 * i, sizeof(w));
		sha3->st[i] ^= w;
	}
}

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

CC_SZ_DECLARE(int arch_sha3_update(struct sha3 *sha3, const u8 *data,
                                   unsigned int len))
{
	unsigned int i;

	if (sha3->partial) {
		unsigned int n = sha3->rsiz - sha3->partial;

		/* holds by construction; lets the compiler bound the copies below */
		if (sha3->partial >= sizeof(sha3->buf) ||
		    n > sizeof(sha3->buf) - sha3->partial)
			__builtin_unreachable();

		if (len < n) {
			for (i = 0; i < len; i++)
				sha3->buf[sha3->partial + i] = data[i];
			sha3->partial += len;
			return 0;
		}
		for (i = 0; i < n; i++)
			sha3->buf[sha3->partial + i] = data[i];
		arch_sha3_xor_block(sha3, sha3->buf);
		keccakf1600(sha3->st);
		data += n;
		len -= n;
		sha3->partial = 0;
	}

	while (len >= sha3->rsiz) {
		arch_sha3_xor_block(sha3, data);
		keccakf1600(sha3->st);
		data += sha3->rsiz;
		len -= sha3->rsiz;
	}

	for (i = 0; i < len; i++)
		sha3->buf[i] = data[i];
	sha3->partial = len;

	return 0;
}

CC_SZ_DECLARE(void arch_sha3_final(struct sha3 *sha3, u8 *out))
{
	unsigned int lane;

	/* the domain bits "01" and pad10*1 (FIPS 202 sections 5.1 and 6.1): 0x06
	 * after the message, the top bit of the block set at the end of it */
	memset(sha3->buf + sha3->partial, 0, sha3->rsiz - sha3->partial);
	sha3->buf[sha3->partial] = 0x06;
	sha3->buf[sha3->rsiz - 1] ^= 0x80;
	arch_sha3_xor_block(sha3, sha3->buf);
	keccakf1600(sha3->st);

	/* whole lanes, and for SHA3-224 the half of one its digest ends in */
	for (lane = 0; lane < sha3->md_len / 8; lane++)
		put_u64_le(out + 8 * lane, sha3->st[lane]);
	if (sha3->md_len % 8)
		put_u32_le(out + 8 * lane, (u32)sha3->st[lane]);
}

#endif
