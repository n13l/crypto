/*
 * secp384r1 (NIST P-384) aws-lc accelerated ECDHE backend, x86_64.
 * See ../secp384r1-aws.h; the s2n-bignum assembly leaves are compiled
 * alongside.
 */

#define __CRYPTO_GROUP_MODULE__
#define SECP384R1_DESC    "secp384r1 (aws-lc s2n-bignum, x86_64)"
#define SECP384R1_INIT_FN group_secp384r1_aws_x86_64_init
#include <hpc/compiler.h>
#include "../../../x86-cpu.h"

extern void p384_montjscalarmul(u64 res[18], const u64 scalar[6], const u64 point[18]);
extern void p384_montjscalarmul_alt(u64 res[18], const u64 scalar[6], const u64 point[18]);
static void
p384_montjscalarmul_x86(u64 res[18], const u64 scalar[6], const u64 point[18])
{
	if (group_x86_has_bmi2_adx())
		p384_montjscalarmul(res, scalar, point);
	else
		p384_montjscalarmul_alt(res, scalar, point);
}
extern void bignum_tomont_p384(u64 z[6], const u64 x[6]);
extern void bignum_tomont_p384_alt(u64 z[6], const u64 x[6]);
static void
bignum_tomont_p384_x86(u64 z[6], const u64 x[6])
{
	if (group_x86_has_bmi2_adx())
		bignum_tomont_p384(z, x);
	else
		bignum_tomont_p384_alt(z, x);
}
extern void bignum_demont_p384(u64 z[6], const u64 x[6]);
extern void bignum_demont_p384_alt(u64 z[6], const u64 x[6]);
static void
bignum_demont_p384_x86(u64 z[6], const u64 x[6])
{
	if (group_x86_has_bmi2_adx())
		bignum_demont_p384(z, x);
	else
		bignum_demont_p384_alt(z, x);
}
extern void bignum_montmul_p384(u64 z[6], const u64 x[6], const u64 y[6]);
extern void bignum_montmul_p384_alt(u64 z[6], const u64 x[6], const u64 y[6]);
static void
bignum_montmul_p384_x86(u64 z[6], const u64 x[6], const u64 y[6])
{
	if (group_x86_has_bmi2_adx())
		bignum_montmul_p384(z, x, y);
	else
		bignum_montmul_p384_alt(z, x, y);
}
#define P384_MONTJSCALARMUL p384_montjscalarmul_x86
#define P384_TOMONT         bignum_tomont_p384_x86
#define P384_DEMONT         bignum_demont_p384_x86
#define P384_MONTMUL        bignum_montmul_p384_x86

#include "../secp384r1-aws.h"
