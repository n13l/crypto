/*
 * FIPS 202 for mlkem-native: SHA3-256, SHA3-512, SHAKE128 and SHAKE256 as one
 * sponge over Keccak-f[1600].
 *
 * ML-KEM carries its own sponge rather than calling the digest family because
 * the two are configured apart: SHA-3 may be "None", the selected SHA-3 backend
 * may hide its permutation inside a whole-block absorb (the OpenSSL AVX2 one),
 * and in a CONFIG_MODULES build no digest is linked into the base at all. What
 * the two may share is the permutation's code, and they do: the x86_64 and
 * armv8 directories assemble s2n-bignum's sha3_keccak_f1600, the routine the
 * aws-lc SHA-3 digest backend on x86_64 uses, under a name of its own
 * (mlkem_keccak_f1600) so that both can be linked into one image. The
 * portable build includes the permutation of the generic SHA-3 backend,
 * keccakf1600.h, which is a header and needs no digest configured.
 *
 * The sponge reads and writes the state a byte at a time through shifts, so it
 * does not depend on the host's byte order; the permutation dominates the cost.
 */
#ifndef MLKEM_FIPS202_H
#define MLKEM_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_384_RATE 104
#define SHA3_512_RATE 72

#if defined(MLKEM_KECCAK_S2N)
/* s2n-bignum sha3_keccak_f1600, assembled under this name */
extern void mlkem_keccak_f1600(uint64_t a[25], const uint64_t rc[24]);

static const uint64_t mlkem_keccak_rc[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
	0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
	0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
	0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
	0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
	0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
	0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static MLK_INLINE void
mlkem_keccakf(uint64_t st[25])
{
	mlkem_keccak_f1600(st, mlkem_keccak_rc);
}
#else
#include <modules/digest/sha3/keccakf1600.h>

static MLK_INLINE void
mlkem_keccakf(uint64_t st[25])
{
	keccakf1600_c(st);
}
#endif

static MLK_INLINE void
mlkem_keccak_xor(uint64_t st[25], unsigned int pos, uint8_t b)
{
	st[pos >> 3] ^= (uint64_t)b << (8 * (pos & 7));
}

static MLK_INLINE uint8_t
mlkem_keccak_get(const uint64_t st[25], unsigned int pos)
{
	return (uint8_t)(st[pos >> 3] >> (8 * (pos & 7)));
}

/* absorb all of in and pad with the domain byte; the last permute is left to
 * the squeeze, which starts with one */
static void
mlkem_keccak_absorb(uint64_t st[25], unsigned int rate, const uint8_t *in,
                    size_t inlen, uint8_t dom)
{
	unsigned int i;

	for (i = 0; i < 25; i++)
		st[i] = 0;
	while (inlen >= rate) {
		for (i = 0; i < rate; i++)
			mlkem_keccak_xor(st, i, in[i]);
		mlkem_keccakf(st);
		in += rate;
		inlen -= rate;
	}
	for (i = 0; i < inlen; i++)
		mlkem_keccak_xor(st, i, in[i]);
	mlkem_keccak_xor(st, (unsigned int)inlen, dom);
	mlkem_keccak_xor(st, rate - 1, 0x80);
}

static void
mlkem_keccak_squeeze(uint8_t *out, size_t outlen, uint64_t st[25],
                     unsigned int rate)
{
	unsigned int i, n;

	while (outlen) {
		mlkem_keccakf(st);
		n = outlen < rate ? (unsigned int)outlen : rate;
		for (i = 0; i < n; i++)
			out[i] = mlkem_keccak_get(st, i);
		out += n;
		outlen -= n;
	}
}

static void
mlkem_keccak_hash(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen,
                  unsigned int rate, uint8_t dom)
{
	uint64_t st[25];

	mlkem_keccak_absorb(st, rate, in, inlen, dom);
	mlkem_keccak_squeeze(out, outlen, st, rate);
	mlk_zeroize(st, sizeof(st));
}

/* SHAKE128 for the matrix: absorb once, then squeeze whole blocks */
typedef struct {
	uint64_t st[25];
} mlk_shake128ctx;

static MLK_INLINE void
mlk_shake128_init(mlk_shake128ctx *state)
{
	(void)state;
}

static MLK_INLINE void
mlk_shake128_release(mlk_shake128ctx *state)
{
	mlk_zeroize(state, sizeof(*state));
}

static MLK_INLINE void
mlk_shake128_absorb_once(mlk_shake128ctx *state, const uint8_t *input,
                         size_t inlen)
{
	mlkem_keccak_absorb(state->st, SHAKE128_RATE, input, inlen, 0x1f);
}

static MLK_INLINE void
mlk_shake128_squeezeblocks(uint8_t *output, size_t nblocks,
                           mlk_shake128ctx *state)
{
	mlkem_keccak_squeeze(output, nblocks * SHAKE128_RATE, state->st,
	                     SHAKE128_RATE);
}

static MLK_INLINE void
mlk_shake256(uint8_t *output, size_t outlen, const uint8_t *input,
             size_t inlen)
{
	mlkem_keccak_hash(output, outlen, input, inlen, SHAKE256_RATE, 0x1f);
}

static MLK_INLINE void
mlk_sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)
{
	mlkem_keccak_hash(output, 32, input, inlen, SHA3_256_RATE, 0x06);
}

static MLK_INLINE void
mlk_sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)
{
	mlkem_keccak_hash(output, 64, input, inlen, SHA3_512_RATE, 0x06);
}

#endif
