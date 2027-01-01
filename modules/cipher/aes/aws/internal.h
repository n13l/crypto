/*
 * Shared prototypes for the aws-lc AES-NI / ARMv8 assembly primitives used by
 * the accelerated AES cipher glue. These match the entry points exported by
 * vendor/aws-lc/.../aesni-x86_64.S + ghash-x86_64.S (x86_64) and
 * aesv8-armx.S + ghashv8-armx.S (ARMv8).
 */
#ifndef __OSS_CRYPTO_CIPHER_AES_AWS_INTERNAL_H__
#define __OSS_CRYPTO_CIPHER_AES_AWS_INTERNAL_H__

#include <hpc/compiler.h>
#include <stddef.h>
#include <stdint.h>
#if defined(__x86_64__)
#include <cpuid.h>
#endif

/* aws-lc AES_KEY: rd_key[4 * (AES_MAXNR + 1)] + rounds, AES_MAXNR == 14. */
#define AES_AWS_MAXNR 14
struct aes_key_st {
	uint32_t rd_key[4 * (AES_AWS_MAXNR + 1)];
	unsigned int rounds;
};
typedef struct aes_key_st AES_KEY;

/* 128-bit GHASH table element (see aws-lc modes/internal.h). */
typedef struct {
	uint64_t hi, lo;
} u128;

/* AES-NI / ARMv8 block-cipher primitives. Both architectures export the same
 * aes_hw_* names. set_*_key return 0 on success. */
#if defined(__x86_64__)
/*
 * Two routines for the same schedule: "base" uses aeskeygenassist, "alt"
 * aesenclast and pshufb, which is faster on a CPU with AVX that is not one of
 * the AMD XOP ones. Choosing is the caller's job, and the choice here is the
 * one aws-lc makes (crypto/fipsmodule/aes/internal.h).
 */
int aes_hw_set_encrypt_key_base(const uint8_t *user_key, int bits,
				AES_KEY *key);
int aes_hw_set_encrypt_key_alt(const uint8_t *user_key, int bits, AES_KEY *key);
void aes_hw_encrypt_key_to_decrypt_key(AES_KEY *key);

/* modules/cpu/x86/ossl/cap.c; word 1 is CPUID leaf 1 ECX, with bit 11 for XOP */
extern unsigned int OPENSSL_ia32cap_P[8];

static inline int
aes_hw_set_encrypt_key(const uint8_t *user_key, int bits, AES_KEY *key)
{
	const unsigned int avx = 1u << 28, xop = 1u << 11;

	if ((OPENSSL_ia32cap_P[1] & (avx | xop)) == avx)
		return aes_hw_set_encrypt_key_alt(user_key, bits, key);
	return aes_hw_set_encrypt_key_base(user_key, bits, key);
}

static inline int
aes_hw_set_decrypt_key(const uint8_t *user_key, int bits, AES_KEY *key)
{
	int rv = aes_hw_set_encrypt_key(user_key, bits, key);

	if (rv == 0)
		aes_hw_encrypt_key_to_decrypt_key(key);
	return rv;
}
#else
int aes_hw_set_encrypt_key(const uint8_t *user_key, int bits, AES_KEY *key);
int aes_hw_set_decrypt_key(const uint8_t *user_key, int bits, AES_KEY *key);
#endif
void aes_hw_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key);
void aes_hw_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t length,
			const AES_KEY *key, uint8_t *ivec, int enc);
void aes_hw_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t len,
				 const AES_KEY *key, const uint8_t ivec[16]);

/*
 * GHASH primitives. The concrete flavour (CLMUL for x86_64, PMULL/v8 for
 * ARMv8) is selected by the per-architecture Kbuild via -D. |H| is passed as a
 * pair of big-endian-loaded 64-bit words (see CRYPTO_ghash_init in aws-lc).
 */
#ifndef AES_AWS_GHASH_INIT
#define AES_AWS_GHASH_INIT  gcm_init_clmul
#define AES_AWS_GHASH_GMULT gcm_gmult_clmul
#define AES_AWS_GHASH_GHASH gcm_ghash_clmul
#endif

void AES_AWS_GHASH_INIT(u128 Htable[16], const uint64_t H[2]);
void AES_AWS_GHASH_GMULT(uint8_t Xi[16], const u128 Htable[16]);
void AES_AWS_GHASH_GHASH(uint8_t Xi[16], const u128 Htable[16],
			 const uint8_t *inp, size_t len);

/*
 * Whether this CPU has what the assembly uses: AES-NI, PCLMULQDQ and SSSE3, or
 * the ARMv8 AES and PMULL instructions. The wrappers below ask, and run the
 * constant-time C of aes-nohw.c when the answer is no - a runtime-accelerated
 * build promises to work on any CPU of the architecture. A build whose target
 * already guarantees the instructions answers at compile time; one compiled
 * with -DAES_AWS_FORCE_SOFT always runs the C, which is how it is tested on a
 * machine that has the instructions.
 */
static inline int
aes_aws_usable(void)
{
#if defined(AES_AWS_FORCE_SOFT)
	return 0;
#elif defined(__x86_64__) && defined(__AES__) && defined(__PCLMUL__)
	return 1;
#elif defined(__aarch64__) && defined(__ARM_FEATURE_AES)
	return 1;
#else
	static int cached;	/* 0 unknown, 1 yes, -1 no */

	if (!cached) {
#if defined(__x86_64__)
		unsigned int a, b, c = 0, d;
		const unsigned int want = (1u << 25) | (1u << 9) | (1u << 1);

		cached = __get_cpuid(1, &a, &b, &c, &d) &&
			 (c & want) == want ? 1 : -1;
#else
		uint64_t isar0;

		/* Linux traps and answers this for user space */
		__asm__ __volatile__("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
		cached = ((isar0 >> 4) & 0xf) >= 2 ? 1 : -1;
#endif
	}
	return cached > 0;
#endif
}

/* The same primitives in constant-time C (aes-nohw.c). */
int aes_soft_set_key(const uint8_t *user_key, int bits, AES_KEY *key);
void aes_soft_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key);
void aes_soft_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t length,
			  const AES_KEY *key, uint8_t *ivec, int enc);
void aes_soft_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out,
				   size_t blocks, const AES_KEY *key,
				   const uint8_t ivec[16]);
void aes_soft_ghash_init(u128 Htable[16], const uint64_t H[2]);
void aes_soft_ghash(uint8_t Xi[16], const u128 Htable[16], const uint8_t *inp,
		    size_t len);

/*
 * What the glue calls: the assembly, or the C on a CPU without it. A schedule
 * or an Htable is only good for the implementation that made it, and both come
 * from here, so the two never mix.
 */
static inline int
aes_aws_set_encrypt_key(const uint8_t *user_key, int bits, AES_KEY *key)
{
	return aes_aws_usable() ? aes_hw_set_encrypt_key(user_key, bits, key)
				: aes_soft_set_key(user_key, bits, key);
}

static inline int
aes_aws_set_decrypt_key(const uint8_t *user_key, int bits, AES_KEY *key)
{
	return aes_aws_usable() ? aes_hw_set_decrypt_key(user_key, bits, key)
				: aes_soft_set_key(user_key, bits, key);
}

static inline void
aes_aws_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key)
{
	if (aes_aws_usable())
		aes_hw_encrypt(in, out, key);
	else
		aes_soft_encrypt(in, out, key);
}

/* whole blocks only; |ivec| is advanced */
static inline void
aes_aws_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t length,
		    const AES_KEY *key, uint8_t *ivec, int enc)
{
	if (aes_aws_usable())
		aes_hw_cbc_encrypt(in, out, length, key, ivec, enc);
	else
		aes_soft_cbc_encrypt(in, out, length, key, ivec, enc);
}

/* |ivec| is not advanced */
static inline void
aes_aws_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t blocks,
			     const AES_KEY *key, const uint8_t ivec[16])
{
	if (aes_aws_usable())
		aes_hw_ctr32_encrypt_blocks(in, out, blocks, key, ivec);
	else
		aes_soft_ctr32_encrypt_blocks(in, out, blocks, key, ivec);
}

static inline void
aes_aws_ghash_init(u128 Htable[16], const uint64_t H[2])
{
	if (aes_aws_usable())
		AES_AWS_GHASH_INIT(Htable, H);
	else
		aes_soft_ghash_init(Htable, H);
}

/* Xi = Xi * H */
static inline void
aes_aws_gmult(uint8_t Xi[16], const u128 Htable[16])
{
	static const uint8_t zero[16];

	if (aes_aws_usable())
		AES_AWS_GHASH_GMULT(Xi, Htable);
	else
		aes_soft_ghash(Xi, Htable, zero, sizeof(zero));
}

/* ...and over whole blocks of input */
static inline void
aes_aws_ghash(uint8_t Xi[16], const u128 Htable[16], const uint8_t *inp,
	      size_t len)
{
	if (aes_aws_usable())
		AES_AWS_GHASH_GHASH(Xi, Htable, inp, len);
	else
		aes_soft_ghash(Xi, Htable, inp, len);
}

#endif
