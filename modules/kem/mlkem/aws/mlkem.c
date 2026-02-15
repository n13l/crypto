/*
 * ML-KEM-512/768/1024 (FIPS 203) from aws-lc's import of mlkem-native.
 *
 * mlkem-native is built here the way aws-lc builds it (crypto/fipsmodule/
 * ml_kem/ml_kem.c): one translation unit that includes the whole of it once per
 * parameter set, the level-independent code only the first time. What differs
 * is the configuration (mlkem-config.h) and that the functions below are the
 * interface, not aws-lc's length-checking wrappers.
 *
 * The same file is the portable backend and, compiled from the x86_64 and armv8
 * directories with MLKEM_NATIVE_* defined, the C half of the accelerated ones.
 * The vendored mlkem-native C carries CBMC proofs of memory and type safety;
 * of its assembly, the parts proved in HOL Light are listed upstream.
 */
#include <hpc/compiler.h>
#include <crypto/mlkem.h>

#define MLK_CONFIG_FILE "mlkem-config.h"
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 512
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#include "mlkem/mlkem_native_bcm.c"
#undef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#include "mlkem/mlkem_native_bcm.c"
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#undef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem/mlkem_native_bcm.c"

#define ML_KEM_API(k) \
int ml_kem_##k##_keygen(u8 *ek, u8 *dk, const u8 *seed) \
{ \
	return mlkem##k##_keypair_derand(ek, dk, seed) ? -1 : 0; \
} \
int ml_kem_##k##_encaps(u8 *ct, u8 *ss, const u8 *ek, const u8 *m) \
{ \
	return mlkem##k##_enc_derand(ct, ss, ek, m) ? -1 : 0; \
} \
int ml_kem_##k##_decaps(u8 *ss, const u8 *ct, const u8 *dk) \
{ \
	return mlkem##k##_dec(ss, ct, dk) ? -1 : 0; \
}

ML_KEM_API(512)
ML_KEM_API(768)
ML_KEM_API(1024)

const char ml_kem_impl_desc[] =
#if defined(MLKEM_NATIVE_X86_64)
	"mlkem-native (aws-lc), x86_64 AVX2"
#elif defined(MLKEM_NATIVE_AARCH64)
	"mlkem-native (aws-lc), ARMv8 NEON"
#else
	"mlkem-native (aws-lc), portable C"
#endif
#if defined(MLKEM_KECCAK_S2N)
	", s2n-bignum Keccak";
#else
	"";
#endif
