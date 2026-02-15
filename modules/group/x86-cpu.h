/*
 * The s2n-bignum x86_64 routines come in two builds: the default one uses
 * MULX (BMI2) and ADCX/ADOX (ADX), the _alt one only baseline instructions.
 * Which to call is decided by CPUID once and cached.
 */

#ifndef __CRYPTO_GROUP_X86_CPU_H__
#define __CRYPTO_GROUP_X86_CPU_H__

#include <cpuid.h>

static inline int
group_x86_has_bmi2_adx(void)
{
	static int cached = -1;
	int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);

	if (v < 0) {
		unsigned int a, b = 0, c, d;

		v = __get_cpuid_count(7, 0, &a, &b, &c, &d) &&
		    (b & (1u << 8)) && (b & (1u << 19));
		__atomic_store_n(&cached, v, __ATOMIC_RELAXED);
	}
	return v;
}

#endif
