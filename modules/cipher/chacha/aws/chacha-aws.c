/*
 * ChaCha20 glue over the aws-lc ChaCha20_ctr32 assembly. Provides the same
 * chacha_keysetup / chacha_ivsetup / chacha_encrypt_bytes free-function API as
 * the generic implementation (<crypto/cipher/chacha.h>); Poly1305 and the
 * AEAD wrapper stay in portable C. The backend is chosen at build time by
 * Kconfig.
 *
 * The nonce/counter layout follows RFC 7539 (32-bit block counter + 96-bit
 * nonce), matching how chachapoly.c drives the primitives.
 */
#include <string.h>
#include <crypto/cipher/chacha.h>
#include "internal.h"

struct aws_chacha {
	uint32_t key[8];
	uint32_t counter[4];	/* [0]=block counter, [1..3]=96-bit nonce */
	uint8_t  ks[CHACHA_BLOCKLEN];
	unsigned int ks_used;	/* consumed bytes of ks; == BLOCKLEN if empty */
	unsigned int key128;	/* the assembly knows 256-bit keys only */
};

_Static_assert(sizeof(struct aws_chacha) <= sizeof(struct chacha_ctx),
	       "aws ChaCha20 state does not fit in struct chacha_ctx");

static inline uint32_t
load_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

#if defined(__x86_64__)
extern unsigned int OPENSSL_ia32cap_P[4];

static int have_avx2(void)
{
#if defined(CONFIG_X86_HAS_AVX2)
	return 1;
#else
	/* leaf7 EBX bit 5 (AVX2) with leaf1 ECX bit 28 (AVX/OS-enabled YMM). */
	return (OPENSSL_ia32cap_P[2] & (1u << 5)) &&
	       (OPENSSL_ia32cap_P[1] & (1u << 28));
#endif
}

static int have_ssse3(void)
{
#if defined(CONFIG_X86_HAS_AVX)
	return 1;	/* AVX-capable parts all provide SSSE3 */
#else
	return OPENSSL_ia32cap_P[1] & (1u << 9);	/* leaf1 ECX bit 9 */
#endif
}

static void
chacha20_ctr32(uint8_t *out, const uint8_t *in, size_t len,
	       const uint32_t key[8], const uint32_t counter[4])
{
	if (len == 0)
		return;
	if (len > 128 && have_avx2())
		ChaCha20_ctr32_avx2(out, in, len, key, counter);
	else if (len > 128 && have_ssse3())
		ChaCha20_ctr32_ssse3_4x(out, in, len, key, counter);
	else
		ChaCha20_ctr32_nohw(out, in, len, key, counter);
}
#elif defined(__aarch64__)
extern unsigned int OPENSSL_armcap_P;

static int have_neon(void)
{
#if defined(CONFIG_NEON)
	return 1;	/* AArch64 always has Advanced SIMD */
#else
	/* ARMV7_NEON == bit 0; only ever populated under runtime accel
	 * (modules/cpu/arm/ossl/cap.c), so a build-time config that never calls
	 * crypto_init() would otherwise be pinned to the scalar path. */
	return OPENSSL_armcap_P & 1u;
#endif
}

static void
chacha20_ctr32(uint8_t *out, const uint8_t *in, size_t len,
	       const uint32_t key[8], const uint32_t counter[4])
{
	if (len == 0)
		return;
	/* The neon path wants >= 192B. */
	if (len >= 192 && have_neon())
		ChaCha20_ctr32_neon(out, in, len, key, counter);
	else
		ChaCha20_ctr32_nohw(out, in, len, key, counter);
}
#else
#error "unsupported architecture for aws-lc ChaCha20 glue"
#endif

#define QR(a, b, c, d) do {						\
	a += b; d ^= a; d = (d << 16) | (d >> 16);			\
	c += d; b ^= c; b = (b << 12) | (b >> 20);			\
	a += b; d ^= a; d = (d << 8) | (d >> 24);			\
	c += d; b ^= c; b = (b << 7) | (b >> 25);			\
} while (0)

/*
 * A 128-bit key is not the 256-bit one repeated: the constants differ too
 * ("expand 16-byte k"), and the assembly has those for 256 bits built in. No
 * RFC 8439 user takes this path, so it is a plain C block function.
 */
static void
chacha20_ctr32_128(uint8_t *out, const uint8_t *in, size_t len,
		   const uint32_t key[8], const uint32_t counter[4])
{
	uint32_t s[16], x[16], block = counter[0];
	unsigned int i;

	s[0] = 0x61707865; s[1] = 0x3120646e;
	s[2] = 0x79622d36; s[3] = 0x6b206574;
	memcpy(&s[4], key, 8 * sizeof(uint32_t));
	memcpy(&s[13], &counter[1], 3 * sizeof(uint32_t));

	while (len) {
		size_t n = len < CHACHA_BLOCKLEN ? len : CHACHA_BLOCKLEN;

		s[12] = block++;
		memcpy(x, s, sizeof(x));
		for (i = 0; i < 10; i++) {
			QR(x[0], x[4], x[8], x[12]);
			QR(x[1], x[5], x[9], x[13]);
			QR(x[2], x[6], x[10], x[14]);
			QR(x[3], x[7], x[11], x[15]);
			QR(x[0], x[5], x[10], x[15]);
			QR(x[1], x[6], x[11], x[12]);
			QR(x[2], x[7], x[8], x[13]);
			QR(x[3], x[4], x[9], x[14]);
		}
		for (i = 0; i < n; i++)
			out[i] = in[i] ^ (uint8_t)((x[i / 4] + s[i / 4]) >>
						   (8 * (i % 4)));
		in += n;
		out += n;
		len -= n;
	}
}

static void
chacha_blocks(struct aws_chacha *c, uint8_t *out, const uint8_t *in, size_t len)
{
	if (c->key128)
		chacha20_ctr32_128(out, in, len, c->key, c->counter);
	else
		chacha20_ctr32(out, in, len, c->key, c->counter);
}

void
chacha_keysetup(struct chacha_ctx *x, const u8 *k, u32 kbits)
{
	struct aws_chacha *c = (struct aws_chacha *)x;
	unsigned int i;

	memset(c, 0, sizeof(*c));
	if (kbits == 128) {
		/* a 128-bit key fills both halves (djb's ChaCha) */
		c->key128 = 1;
		for (i = 0; i < 4; i++) {
			c->key[i] = load_le32(k + 4 * i);
			c->key[i + 4] = c->key[i];
		}
	} else {
		for (i = 0; i < 8; i++)
			c->key[i] = load_le32(k + 4 * i);
	}
	c->ks_used = CHACHA_BLOCKLEN;
}

void
chacha_ivsetup(struct chacha_ctx *x, const u8 *iv, const u8 *ctr)
{
	struct aws_chacha *c = (struct aws_chacha *)x;

	c->counter[0] = ctr ? load_le32(ctr) : 0;
	c->counter[1] = load_le32(iv + 0);
	c->counter[2] = load_le32(iv + 4);
	c->counter[3] = load_le32(iv + 8);
	c->ks_used = CHACHA_BLOCKLEN;
}

void
chacha_encrypt_bytes(struct chacha_ctx *x, const u8 *m, u8 *c_out, u32 bytes)
{
	struct aws_chacha *c = (struct aws_chacha *)x;
	size_t full;

	/* 1. Drain any keystream left over from a previous partial block. */
	while (c->ks_used < CHACHA_BLOCKLEN && bytes) {
		*c_out++ = *m++ ^ c->ks[c->ks_used++];
		bytes--;
	}

	/* 2. Bulk whole blocks with the fused assembly (picks the SIMD path). */
	full = (size_t)bytes & ~(size_t)(CHACHA_BLOCKLEN - 1);
	if (full) {
		chacha_blocks(c, c_out, m, full);
		c->counter[0] += (uint32_t)(full / CHACHA_BLOCKLEN);
		c_out += full;
		m += full;
		bytes -= (u32)full;
	}

	/* 3. Trailing partial block: generate one keystream block, XOR, and keep
	 * the remainder buffered for a possible continuation. */
	if (bytes) {
		static const uint8_t zero[CHACHA_BLOCKLEN] = {0};
		unsigned int i;

		chacha_blocks(c, c->ks, zero, CHACHA_BLOCKLEN);
		c->counter[0]++;
		for (i = 0; i < bytes; i++)
			c_out[i] = m[i] ^ c->ks[i];
		c->ks_used = bytes;
	}
}
