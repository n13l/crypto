/*
 * The four-way FIPS 202 calls of mlkem-native, as four one-way calls. A batched
 * permutation (s2n-bignum has a NEON one, sha3_keccak4_f1600_alt) would slot in
 * here without touching anything else.
 */
#ifndef MLKEM_FIPS202X4_H
#define MLKEM_FIPS202X4_H

#include <stddef.h>
#include <stdint.h>
#include "mlkem-fips202.h"

typedef struct {
	mlk_shake128ctx ctx[4];
} mlk_shake128x4ctx;

static MLK_INLINE void
mlk_shake128x4_init(mlk_shake128x4ctx *state)
{
	(void)state;
}

static MLK_INLINE void
mlk_shake128x4_release(mlk_shake128x4ctx *state)
{
	mlk_zeroize(state, sizeof(*state));
}

static MLK_INLINE void
mlk_shake128x4_absorb_once(mlk_shake128x4ctx *state, const uint8_t *in0,
                           const uint8_t *in1, const uint8_t *in2,
                           const uint8_t *in3, size_t inlen)
{
	mlk_shake128_absorb_once(&state->ctx[0], in0, inlen);
	mlk_shake128_absorb_once(&state->ctx[1], in1, inlen);
	mlk_shake128_absorb_once(&state->ctx[2], in2, inlen);
	mlk_shake128_absorb_once(&state->ctx[3], in3, inlen);
}

static MLK_INLINE void
mlk_shake128x4_squeezeblocks(uint8_t *out0, uint8_t *out1, uint8_t *out2,
                             uint8_t *out3, size_t nblocks,
                             mlk_shake128x4ctx *state)
{
	mlk_shake128_squeezeblocks(out0, nblocks, &state->ctx[0]);
	mlk_shake128_squeezeblocks(out1, nblocks, &state->ctx[1]);
	mlk_shake128_squeezeblocks(out2, nblocks, &state->ctx[2]);
	mlk_shake128_squeezeblocks(out3, nblocks, &state->ctx[3]);
}

static MLK_INLINE void
mlk_shake256x4(uint8_t *out0, uint8_t *out1, uint8_t *out2, uint8_t *out3,
               size_t outlen, uint8_t *in0, uint8_t *in1, uint8_t *in2,
               uint8_t *in3, size_t inlen)
{
	mlk_shake256(out0, outlen, in0, inlen);
	mlk_shake256(out1, outlen, in1, inlen);
	mlk_shake256(out2, outlen, in2, inlen);
	mlk_shake256(out3, outlen, in3, inlen);
}

#endif
