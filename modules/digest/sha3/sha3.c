/*
 * SHA3-224, SHA3-256, SHA3-384 and SHA3-512 in portable C.
 *
 * Written from FIPS 202 (August 2015): the sponge of section 4 over the
 * permutation in keccakf1600.h, with the padding of sections 5.1 and 6.1.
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

#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <inttypes.h>
#include <crypto/cleanse.h>
#include "keccakf1600.h"

#ifndef SHA3_SCOPE
#define SHA3_SCOPE
#endif

/* the capacity is twice the digest, and a block is what that leaves of the
 * 200 byte state */
#define SHA3_224_DIGEST_SIZE	(224 / 8)
#define SHA3_224_BLOCK_SIZE	(200 - 2 * SHA3_224_DIGEST_SIZE)
#define SHA3_256_DIGEST_SIZE	(256 / 8)
#define SHA3_256_BLOCK_SIZE	(200 - 2 * SHA3_256_DIGEST_SIZE)
#define SHA3_384_DIGEST_SIZE	(384 / 8)
#define SHA3_384_BLOCK_SIZE	(200 - 2 * SHA3_384_DIGEST_SIZE)
#define SHA3_512_DIGEST_SIZE	(512 / 8)
#define SHA3_512_BLOCK_SIZE	(200 - 2 * SHA3_512_DIGEST_SIZE)

/* struct sha3 in built-in.h mirrors this field for field */
struct sha3_ctx {
	uint64_t	st[25];		/* the state                          */
	unsigned int	md_len;		/* digest size, in bytes              */
	unsigned int	rsiz;		/* block size (the rate), in bytes    */
	unsigned int	rsizw;		/* and in 64-bit lanes                */
	unsigned int	partial;	/* bytes waiting in buf, below rsiz   */
	u8		buf[SHA3_224_BLOCK_SIZE];
	u8		*sha;		/* where sha3_final() puts the digest */
};

/* a lane is eight bytes, least significant first (FIPS 202 section B.1) */
static inline uint64_t
sha3_lane_le(uint64_t lane)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	lane = __builtin_bswap64(lane);
#endif
	return lane;
}

static inline void
sha3_absorb(struct sha3_ctx *ctx, const u8 *block)
{
	for (unsigned int i = 0; i < ctx->rsizw; i++, block += 8) {
		uint64_t lane;

		memcpy(&lane, block, sizeof(lane));
		ctx->st[i] ^= sha3_lane_le(lane);
	}
	keccakf1600_c(ctx->st);
}

/*
 * crypto_clear() and not memset() or an initializer, for its barrier. Where the
 * compiler can see that the state is zero, the xor of the first block becomes a
 * copy of it; in an HMAC that block is the key pad, and gcc -O3 then keeps it in
 * registers across the permutation and spills it to a stack slot nobody wipes.
 */
SHA3_SCOPE void
sha3_init(struct sha3_ctx *ctx, unsigned int digest_sz)
{
	crypto_clear(ctx, sizeof(*ctx));
	ctx->md_len = digest_sz;
	ctx->rsiz = 200 - 2 * digest_sz;
	ctx->rsizw = ctx->rsiz / 8;
	ctx->partial = 0;	/* again, where the compiler can see it */
}

SHA3_SCOPE void
sha3_224_init(struct sha3_ctx *ctx)
{
	sha3_init(ctx, SHA3_224_DIGEST_SIZE);
}

SHA3_SCOPE void
sha3_256_init(struct sha3_ctx *ctx)
{
	sha3_init(ctx, SHA3_256_DIGEST_SIZE);
}

SHA3_SCOPE void
sha3_384_init(struct sha3_ctx *ctx)
{
	sha3_init(ctx, SHA3_384_DIGEST_SIZE);
}

SHA3_SCOPE void
sha3_512_init(struct sha3_ctx *ctx)
{
	sha3_init(ctx, SHA3_512_DIGEST_SIZE);
}

SHA3_SCOPE int
sha3_update(struct sha3_ctx *ctx, const u8 *data, unsigned int len)
{
	/* finish the block an earlier call began. What it lacks is compared with
	 * len, never added to it: len may be anything up to 4 GiB */
	if (ctx->partial) {
		unsigned int lacks = ctx->rsiz - ctx->partial;
		unsigned int take = len < lacks ? len : lacks;

		if (take)
			memcpy(ctx->buf + ctx->partial, data, take);
		ctx->partial += take;
		if (take < lacks)
			return 0;
		sha3_absorb(ctx, ctx->buf);
		ctx->partial = 0;
		data += take;
		len -= take;
	}

	for (; len >= ctx->rsiz; data += ctx->rsiz, len -= ctx->rsiz)
		sha3_absorb(ctx, data);

	if (len)
		memcpy(ctx->buf, data, len);
	ctx->partial = len;
	return 0;
}

SHA3_SCOPE void
sha3_final(struct sha3_ctx *ctx)
{
	unsigned int off;

	/*
	 * The two domain bits "01" and the first 1 of pad10*1 make the byte 0x06
	 * after the message; its last 1 is the top bit of the block. One byte
	 * short of a full block the two land in the same byte.
	 */
	memset(ctx->buf + ctx->partial, 0, ctx->rsiz - ctx->partial);
	ctx->buf[ctx->partial] = 0x06;
	ctx->buf[ctx->rsiz - 1] ^= 0x80;
	sha3_absorb(ctx, ctx->buf);

	/* a digest is shorter than a block, so one squeeze is all of it */
	for (off = 0; off + 8 <= ctx->md_len; off += 8) {
		uint64_t lane = sha3_lane_le(ctx->st[off / 8]);

		memcpy(ctx->sha + off, &lane, sizeof(lane));
	}
	/* SHA3-224 ends half way through a lane */
	if (off < ctx->md_len) {
		uint64_t lane = sha3_lane_le(ctx->st[off / 8]);

		memcpy(ctx->sha + off, &lane, 4);
	}
}
