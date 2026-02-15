/*
 * X25519 aws-lc accelerated backend, x86_64 (s2n-bignum assembly).
 * See ../x25519-aws.h for the shared glue; the assembly leaves
 * curve25519_x25519.S / curve25519_x25519base.S are compiled alongside.
 */

#define __CRYPTO_GROUP_MODULE__
#define X25519_DESC    "X25519 (aws-lc s2n-bignum, x86_64)"
#define X25519_INIT_FN group_x25519_aws_x86_64_init
#include <hpc/compiler.h>
#include "../../../x86-cpu.h"

extern void curve25519_x25519_byte(u8 res[32], const u8 scalar[32], const u8 point[32]);
extern void curve25519_x25519_byte_alt(u8 res[32], const u8 scalar[32], const u8 point[32]);
static void
curve25519_x25519_byte_x86(u8 res[32], const u8 scalar[32], const u8 point[32])
{
	if (group_x86_has_bmi2_adx())
		curve25519_x25519_byte(res, scalar, point);
	else
		curve25519_x25519_byte_alt(res, scalar, point);
}
extern void curve25519_x25519base_byte(u8 res[32], const u8 scalar[32]);
extern void curve25519_x25519base_byte_alt(u8 res[32], const u8 scalar[32]);
static void
curve25519_x25519base_byte_x86(u8 res[32], const u8 scalar[32])
{
	if (group_x86_has_bmi2_adx())
		curve25519_x25519base_byte(res, scalar);
	else
		curve25519_x25519base_byte_alt(res, scalar);
}
#define X25519_ASM      curve25519_x25519_byte_x86
#define X25519_ASM_BASE curve25519_x25519base_byte_x86

#include "../x25519-aws.h"
