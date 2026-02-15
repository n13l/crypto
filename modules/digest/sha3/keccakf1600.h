/*
 * Keccak-f[1600], the permutation under SHA-3 and SHAKE, in portable C.
 *
 * Written from FIPS 202 (August 2015), section 3. The lane the standard calls
 * A[x, y] is a[x + 5 * y] here.
 *
 * The MIT License (MIT)         Copyright (c) 2026 Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"),to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __MODULES_DIGEST_SHA3_KECCAKF1600_H__
#define __MODULES_DIGEST_SHA3_KECCAKF1600_H__

#include <stdint.h>
#include <crypto/cleanse.h>

/* iota: the round constants RC[ir] of section 3.2.5 */
static const uint64_t keccakf1600_c_rc[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL,
	0x800000000000808aULL, 0x8000000080008000ULL,
	0x000000000000808bULL, 0x0000000080000001ULL,
	0x8000000080008081ULL, 0x8000000000008009ULL,
	0x000000000000008aULL, 0x0000000000000088ULL,
	0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL,
	0x8000000000008089ULL, 0x8000000000008003ULL,
	0x8000000000008002ULL, 0x8000000000000080ULL,
	0x000000000000800aULL, 0x800000008000000aULL,
	0x8000000080008081ULL, 0x8000000000008080ULL,
	0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* the masked shift keeps a rotation by zero, which lane (0, 0) has, defined */
#define KECCAK_ROL(v, n) (((v) << (n)) | ((v) >> (-(n) & 63)))

/* theta and rho on one lane: add the column parity, rotate by the lane's
 * offset (table 2) */
#define KECCAK_LANE(x, y, n) KECCAK_ROL(in[(x) + 5 * (y)] ^ d[x], n)

/*
 * One output plane. pi moves lane (x + 3y, x) to (x, y), so the five lanes of a
 * plane come from five different input planes; chi then mixes them.
 */
#define KECCAK_PLANE(y, l0, l1, l2, l3, l4) do { \
	const uint64_t b0 = l0, b1 = l1, b2 = l2, b3 = l3, b4 = l4; \
	out[5 * (y) + 0] = b0 ^ (~b1 & b2); \
	out[5 * (y) + 1] = b1 ^ (~b2 & b3); \
	out[5 * (y) + 2] = b2 ^ (~b3 & b4); \
	out[5 * (y) + 3] = b3 ^ (~b4 & b0); \
	out[5 * (y) + 4] = b4 ^ (~b0 & b1); \
} while (0)

static inline void
keccakf1600_c_round(uint64_t out[25], const uint64_t in[25], uint64_t rc)
{
	const uint64_t c0 = in[0] ^ in[5] ^ in[10] ^ in[15] ^ in[20];
	const uint64_t c1 = in[1] ^ in[6] ^ in[11] ^ in[16] ^ in[21];
	const uint64_t c2 = in[2] ^ in[7] ^ in[12] ^ in[17] ^ in[22];
	const uint64_t c3 = in[3] ^ in[8] ^ in[13] ^ in[18] ^ in[23];
	const uint64_t c4 = in[4] ^ in[9] ^ in[14] ^ in[19] ^ in[24];
	const uint64_t d[5] = {
		c4 ^ KECCAK_ROL(c1, 1),
		c0 ^ KECCAK_ROL(c2, 1),
		c1 ^ KECCAK_ROL(c3, 1),
		c2 ^ KECCAK_ROL(c4, 1),
		c3 ^ KECCAK_ROL(c0, 1),
	};

	KECCAK_PLANE(0, KECCAK_LANE(0, 0,  0), KECCAK_LANE(1, 1, 44),
	                KECCAK_LANE(2, 2, 43), KECCAK_LANE(3, 3, 21),
	                KECCAK_LANE(4, 4, 14));
	KECCAK_PLANE(1, KECCAK_LANE(3, 0, 28), KECCAK_LANE(4, 1, 20),
	                KECCAK_LANE(0, 2,  3), KECCAK_LANE(1, 3, 45),
	                KECCAK_LANE(2, 4, 61));
	KECCAK_PLANE(2, KECCAK_LANE(1, 0,  1), KECCAK_LANE(2, 1,  6),
	                KECCAK_LANE(3, 2, 25), KECCAK_LANE(4, 3,  8),
	                KECCAK_LANE(0, 4, 18));
	KECCAK_PLANE(3, KECCAK_LANE(4, 0, 27), KECCAK_LANE(0, 1, 36),
	                KECCAK_LANE(1, 2, 10), KECCAK_LANE(2, 3, 15),
	                KECCAK_LANE(3, 4, 56));
	KECCAK_PLANE(4, KECCAK_LANE(2, 0, 62), KECCAK_LANE(3, 1, 55),
	                KECCAK_LANE(4, 2, 39), KECCAK_LANE(0, 3, 41),
	                KECCAK_LANE(1, 4,  2));
	out[0] ^= rc;
}

#undef KECCAK_PLANE
#undef KECCAK_LANE
#undef KECCAK_ROL

/* not "inline", which <hpc/compiler.h> makes always_inline: one copy per user */
static void __attribute__((unused))
keccakf1600_c(uint64_t a[25])
{
	uint64_t t[25];

	/* two rounds a turn, there and back, so that no round copies the state */
	for (unsigned int ir = 0; ir < 24; ir += 2) {
		keccakf1600_c_round(t, a, keccakf1600_c_rc[ir]);
		keccakf1600_c_round(a, t, keccakf1600_c_rc[ir + 1]);
	}

	/* the state one round before the end, and each round can be undone */
	crypto_cleanse(t, sizeof(t));
}

#endif
