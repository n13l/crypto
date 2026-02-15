#ifndef __MODULES_KECCAK_H__
#define __MODULES_KECCAK_H__

#include <hpc/compiler.h>
#include <inttypes.h>

#if defined(CONFIG_CRYPTO_SHA3_ASM)

#if defined(__aarch64__)
extern void KeccakF1600_hw(u64 st[25]);

static inline void
keccakf1600(u64 st[25])
{
	KeccakF1600_hw(st);
}
#elif defined(__x86_64__)
extern void sha3_keccak_f1600(u64 a[25], const u64 rc[24]);

static const u64 keccakf1600_rndc[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
	0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
	0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
	0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
	0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
	0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
	0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static inline void
keccakf1600(u64 st[25])
{
	sha3_keccak_f1600(st, keccakf1600_rndc);
}
#else
#error "CONFIG_CRYPTO_SHA3_ASM: unsupported architecture"
#endif

#elif defined(CONFIG_CRYPTO_SHA3_OSSL_X86_64) || defined(CONFIG_CRYPTO_SHA3_OSSL_ARMV8)

#define OSSL_NELEM(x) (sizeof(x) / sizeof((x)[0]))

#include <stddef.h>
#include <stdint.h>


#define NDEBUG
#define KeccakF1600 ossl_KeccakF1600_internal
#define SHA3_absorb ossl_SHA3_absorb_unused
#define SHA3_squeeze ossl_SHA3_squeeze_unused

static _unused size_t ossl_SHA3_absorb_unused(u64 A[5][5],
	const unsigned char *inp, size_t len, size_t r);
static _unused void ossl_SHA3_squeeze_unused(u64 A[5][5],
	unsigned char *out, size_t len, size_t r, int next);

#include "../vendor/openssl/crypto/sha/keccak1600.c"
#undef KeccakF1600
#undef SHA3_absorb
#undef SHA3_squeeze

static inline void
keccakf1600(u64 st[25])
{
	ossl_KeccakF1600_internal((u64 (*)[5])st);
}

#elif defined(CONFIG_CRYPTO_SHA3_OSSL_X86_64_AVX2)

#include <stddef.h>
#include <stdint.h>

extern size_t SHA3_absorb(uint64_t A[5][5], const unsigned char *inp,
                          size_t len, size_t r);
extern void SHA3_squeeze(uint64_t A[5][5], unsigned char *out,
                         size_t len, size_t r, int next);

static inline void
keccakf1600(u64 st[25])
{
	(void)st;
}

#elif defined(CONFIG_CRYPTO_SHA3)

#include <modules/digest/sha3/keccakf1600.h>

static inline void
keccakf1600(u64 st[25])
{
	keccakf1600_c(st);
}

#else

static inline void
keccakf1600(u64 st[25])
{
	(void)st;
}

#endif
#endif
