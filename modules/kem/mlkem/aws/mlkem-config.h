/*
 * mlkem-native configuration (MLK_CONFIG_FILE) for this tree.
 *
 * The sources are aws-lc's import of mlkem-native (vendor/aws-lc/crypto/
 * fipsmodule/ml_kem/mlkem), used unmodified. aws-lc's own configuration ties
 * them to its FIPS module - its SHA-3, its CPU capability word, its RNG and
 * OPENSSL_cleanse - so it is replaced here by one that ties them to ours:
 *
 *   FIPS 202       mlkem-fips202.h, a sponge over the Keccak permutation that
 *                  the backend directory supplies (portable C, or s2n-bignum
 *                  assembly), independent of which SHA-3 the digest menu chose
 *   capabilities   CPUID at run time, or the configured processor family
 *   zeroization    crypto_cleanse(), so CONFIG_CRYPTO_CLEANSE governs it
 *   randomness     the groups' entropy source; only the randomized entry points
 *                  use it, and the API in <crypto/mlkem.h> exposes none of them
 *
 * Built as one translation unit (mlkem.c), so every mlkem-native symbol has
 * internal linkage. The namespace prefix has to stay "mlkem": the assembly
 * names its functions mlkem_ntt_avx2_asm, mlkem_ntt_aarch64_asm and so on.
 */
#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#define MLK_CONFIG_NAMESPACE_PREFIX mlkem

#define MLK_CONFIG_FIPS202_CUSTOM_HEADER   "mlkem-fips202.h"
#define MLK_CONFIG_FIPS202X4_CUSTOM_HEADER "mlkem-fips202x4.h"

#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
/* the randomized keypair/enc are compiled and never called */
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static __attribute__((unused))

/*
 * Arithmetic backend, chosen by the directory that compiles mlkem.c. The file
 * names are relative to mlkem/common.h, which includes them.
 */
#if defined(MLKEM_NATIVE_X86_64)
#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLK_CONFIG_ARITH_BACKEND_FILE "native/x86_64/meta.h"
#elif defined(MLKEM_NATIVE_AARCH64)
#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLK_CONFIG_ARITH_BACKEND_FILE "native/aarch64/meta.h"
#endif

/* the three below; sys.h, included next, must see the first */
#define MLK_CONFIG_CUSTOM_CAPABILITY_FUNC
#define MLK_CONFIG_CUSTOM_ZEROIZE
#define MLK_CONFIG_CUSTOM_RANDOMBYTES

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "mlkem/sys.h"
#include <crypto/cleanse.h>
#include "../../../group/random.h"

/*
 * mlkem-native asks before each call into its assembly and runs portable C for
 * what is declined here, without a word: a capability it starts to ask about
 * has to be added. NEON is in every ARMv8-A core.
 *
 * The x86_64 backend is AVX2 code that also uses pext and popcnt (the
 * rejection sampler), so it asks for AVX2, BMI2 and POPCNT, and for the OS to
 * save the ymm registers. Everything it declines runs in portable C.
 */

/* fixed at build time only when the configured processor family has it */
#if defined(MLKEM_NATIVE_X86_64) && \
    (defined(CONFIG_CC_CPU_ACCEL_RUNTIME) || !defined(CONFIG_X86_HAS_AVX2))
#define MLKEM_X86_CPUID
#include <cpuid.h>

static inline int
mlkem_x86_avx2(void)
{
	static int cached = -1;
	int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);

	if (v < 0) {
		unsigned int a, b = 0, c = 0, d, lo = 0, hi = 0;

		/* AVX, OSXSAVE, POPCNT; then XCR0 saves xmm and ymm; then
		 * AVX2 and BMI2 */
		v = 0;
		if (__get_cpuid(1, &a, &b, &c, &d) &&
		    (c & (1u << 28)) && (c & (1u << 27)) && (c & (1u << 23))) {
			__asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
			if ((lo & 6) == 6 &&
			    __get_cpuid_count(7, 0, &a, &b, &c, &d))
				v = (b & (1u << 5)) && (b & (1u << 8));
		}
		__atomic_store_n(&cached, v, __ATOMIC_RELAXED);
	}
	return v;
}
#endif

static MLK_INLINE int
mlk_sys_check_capability(mlk_sys_cap cap)
{
#if defined(MLKEM_NATIVE_X86_64)
	if (cap == MLK_SYS_CAP_X86_64_AVX2) {
#if defined(MLKEM_X86_CPUID)
		return mlkem_x86_avx2();
#else
		return 1;
#endif
	}
#elif defined(MLKEM_NATIVE_AARCH64)
	if (cap == MLK_SYS_CAP_AARCH64_NEON)
		return 1;
#endif
	(void)cap;
	return 0;
}

static MLK_INLINE void
mlk_zeroize(void *ptr, size_t len)
{
	crypto_cleanse(ptr, len);
}

/* nonzero, and no key or encapsulation is made, where there is no entropy */
static MLK_INLINE int
mlk_randombytes(void *ptr, size_t len)
{
	return group_random((u8 *)ptr, (unsigned int)len) ? -1 : 0;
}
#endif /* !__ASSEMBLER__ */

#endif
