/*
 * Shared glue for the aws-lc accelerated X25519 backends. The scalar
 * multiplication is s2n-bignum assembly (bundled with aws-lc under
 * third_party/s2n-bignum), copied per-arch into the x25519/aws/x86_64 /
 * x25519/aws/armv8 module directories and linked here through its clean C ABI.
 * No OpenSSL / libcrypto dependency.
 *
 * The s2n-bignum primitives mangle the scalar/point per RFC 7748 internally
 * (they set the low three bits of the scalar to zero, etc.), so the glue does
 * no clamping of its own.
 *
 * An arch module.c defines X25519_DESC and X25519_INIT_FN, then includes this.
 */

#ifndef __CRYPTO_GROUP_X25519_AWS_H__
#define __CRYPTO_GROUP_X25519_AWS_H__

#include <crypto/ecc.h>
#include "../../pcurve.h"

#define X25519_KEY_LEN 32

/*
 * s2n-bignum, byte-array ABI (identical on x86_64 and ARMv8). An arch module
 * may route the calls elsewhere by defining the X25519_ASM* names.
 *   curve25519_x25519_byte(res[32], scalar[32], point[32])  res = scalar*point
 *   curve25519_x25519base_byte(res[32], scalar[32])         res = scalar*base
 */
#ifndef X25519_ASM
extern void curve25519_x25519_byte(u8 res[32], const u8 scalar[32],
                                   const u8 point[32]);
extern void curve25519_x25519base_byte(u8 res[32], const u8 scalar[32]);
#define X25519_ASM      curve25519_x25519_byte
#define X25519_ASM_BASE curve25519_x25519base_byte
#endif

static int
x25519_aws_derive(const struct group_algorithm *g, const u8 *priv,
                  const u8 *peer, unsigned int peer_len, u8 *ss)
{
	(void)g;
	if (peer_len != X25519_KEY_LEN)
		return -1;
	X25519_ASM(ss, priv, peer);
	/* the result is assembled in the routine's own frame */
	crypto_cleanse_stack();
	/* a low-order peer value gives all zeros (RFC 8446 7.4.2) */
	return group_is_zero(ss, X25519_KEY_LEN) ? -1 : 0;
}

static int
x25519_aws_keygen(const struct group_algorithm *g, u8 *priv, u8 *pub)
{
	(void)g;
	if (group_random(priv, X25519_KEY_LEN) != 0)
		return -1;
	X25519_ASM_BASE(pub, priv);
	crypto_cleanse_stack();
	return 0;
}

#define X25519_KEYGEN x25519_aws_keygen
#define X25519_DERIVE x25519_aws_derive
#define X25519_PRIORITY CRYPTO_PRIORITY_ASM
#include "../../x25519.h"

#endif
