/*
 * secp256r1 (NIST P-256) aws-lc accelerated ECDHE backend, x86_64.
 * See ../secp256r1-aws.h; the s2n-bignum assembly leaves p256_scalarmul.S /
 * bignum_mod_n256_4.S are compiled alongside.
 */

#define __CRYPTO_GROUP_MODULE__
#define SECP256R1_DESC    "secp256r1 (aws-lc s2n-bignum, x86_64)"
#define SECP256R1_INIT_FN group_secp256r1_aws_x86_64_init
#include <hpc/compiler.h>
#include "../../../x86-cpu.h"

extern void p256_scalarmul(u64 res[8], const u64 scalar[4], const u64 point[8]);
extern void p256_scalarmul_alt(u64 res[8], const u64 scalar[4], const u64 point[8]);
static void
p256_scalarmul_x86(u64 res[8], const u64 scalar[4], const u64 point[8])
{
	if (group_x86_has_bmi2_adx())
		p256_scalarmul(res, scalar, point);
	else
		p256_scalarmul_alt(res, scalar, point);
}
#define P256_SCALARMUL p256_scalarmul_x86

#include "../secp256r1-aws.h"
