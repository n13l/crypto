/*
 * What of an x86 CPU a digest backend is written for, for the backends that
 * are one routine and not a choice among several: the AVX, AVX2 and SHA-NI
 * ones. A module of one of them registers where this says it can run
 * (CRYPTO_MODULE_IF(), <crypto/module.h>).
 *
 * CPUID alone is not the answer for AVX: the registers are usable where the
 * operating system saves them, which is XCR0.
 */

#ifndef __CRYPTO_DIGEST_X86_CPU_H__
#define __CRYPTO_DIGEST_X86_CPU_H__

#include <cpuid.h>

/* AVX: the instructions, and the YMM state enabled */
static inline int
digest_x86_has_avx(void)
{
	unsigned int a, b, c = 0, d, lo, hi;

	if (!__get_cpuid(1, &a, &b, &c, &d))
		return 0;
	if (!(c & (1u << 27)) || !(c & (1u << 28)))	/* OSXSAVE, AVX */
		return 0;
	__asm__ volatile ("xgetbv" : "=a" (lo), "=d" (hi) : "c" (0));
	return (lo & 6) == 6;
}

/* AVX2 with BMI1 and BMI2, which the AVX2 routines are written with */
static inline int
digest_x86_has_avx2(void)
{
	unsigned int a, b = 0, c, d;

	if (!digest_x86_has_avx() || !__get_cpuid_count(7, 0, &a, &b, &c, &d))
		return 0;
	return (b & (1u << 5)) && (b & (1u << 3)) && (b & (1u << 8));
}

/* the SHA extensions, with the SSSE3 and SSE4.1 their routines shuffle by */
static inline int
digest_x86_has_shani(void)
{
	unsigned int a, b = 0, c = 0, d;

	if (!__get_cpuid(1, &a, &b, &c, &d) ||
	    !(c & (1u << 9)) || !(c & (1u << 19)))
		return 0;
	return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 29));
}

#endif
