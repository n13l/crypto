/*
 * Whether the ARMv8 cryptographic instructions may be used.
 *
 * They are optional: a Raspberry Pi 4 has none, and SHA-512 is missing from
 * most ARMv8.0 and 8.2 cores (Cortex-A72, Neoverse N1). Calling the _hw
 * assembly on such a core is SIGILL, so it is taken only where the compiler
 * was told the target has the extension, or the kernel says the CPU does.
 * Everything else gets the _nohw assembly. A freestanding Linux build asks the
 * ID registers instead; any other relies on -march alone.
 */
#ifndef __MODULES_DIGEST_ARM64_HWCAP_H__
#define __MODULES_DIGEST_ARM64_HWCAP_H__

#if defined(CONFIG_CC_CLIB) && defined(__linux__)
#include <sys/auxv.h>
#define ARM64_HAS_HWCAP(bit) ((getauxval(AT_HWCAP) & (bit)) != 0)
#elif defined(__linux__)
#include <crypto/internal/arm64-idregs.h>
#define ARM64_HAS_HWCAP(bit) ((crypto_arm64_idreg_hwcap() & (bit)) != 0)
#else
#define ARM64_HAS_HWCAP(bit) 0
#endif

/* HWCAP_SHA1, HWCAP_SHA2, HWCAP_SHA512 of <asm/hwcap.h> */
#if defined(__APPLE__) || defined(__ARM_FEATURE_SHA2) || \
    defined(__ARM_FEATURE_CRYPTO)
#define ARM64_HAS_SHA1()   1
#define ARM64_HAS_SHA256() 1
#else
#define ARM64_HAS_SHA1()   ARM64_HAS_HWCAP(1UL << 5)
#define ARM64_HAS_SHA256() ARM64_HAS_HWCAP(1UL << 6)
#endif

#if defined(__ARM_FEATURE_SHA512)
#define ARM64_HAS_SHA512() 1
#else
#define ARM64_HAS_SHA512() ARM64_HAS_HWCAP(1UL << 21)
#endif

#endif
