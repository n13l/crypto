#ifndef __OSS_CRYPTO_ARM64_IDREGS_H__
#define __OSS_CRYPTO_ARM64_IDREGS_H__

/*
 * The crypto bits of AT_HWCAP for a build without libc, which has no
 * getauxval(): Linux (4.11 on) emulates reads of the ID registers from user
 * space. Each read traps into the kernel, so the answer is kept; racing first
 * calls all store the same value.
 */
#define CRYPTO_HWCAP_AES	(1UL << 3)
#define CRYPTO_HWCAP_PMULL	(1UL << 4)
#define CRYPTO_HWCAP_SHA1	(1UL << 5)
#define CRYPTO_HWCAP_SHA2	(1UL << 6)
#define CRYPTO_HWCAP_SHA3	(1UL << 17)
#define CRYPTO_HWCAP_SHA512	(1UL << 21)

static inline unsigned long
crypto_arm64_idreg_hwcap(void)
{
	/* bit 63 marks the cache as filled: no HWCAP above uses it */
	static unsigned long cache;
	unsigned long isar0, hwcap;

	hwcap = __atomic_load_n(&cache, __ATOMIC_RELAXED);
	if (hwcap)
		return hwcap;

	__asm__ __volatile__("mrs %0, ID_AA64ISAR0_EL1" : "=r"(isar0));

	hwcap = 1UL << 63;
	if (((isar0 >> 4) & 0xf) >= 1)
		hwcap |= CRYPTO_HWCAP_AES;
	if (((isar0 >> 4) & 0xf) >= 2)
		hwcap |= CRYPTO_HWCAP_PMULL;
	if ((isar0 >> 8) & 0xf)
		hwcap |= CRYPTO_HWCAP_SHA1;
	if (((isar0 >> 12) & 0xf) >= 1)
		hwcap |= CRYPTO_HWCAP_SHA2;
	if (((isar0 >> 12) & 0xf) >= 2)
		hwcap |= CRYPTO_HWCAP_SHA512;
	if ((isar0 >> 32) & 0xf)
		hwcap |= CRYPTO_HWCAP_SHA3;

	__atomic_store_n(&cache, hwcap, __ATOMIC_RELAXED);
	return hwcap;
}

#endif
