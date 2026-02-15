/*
 * Shared helpers for the NIST prime-curve (secp*r1) aws-lc backends.
 *
 * s2n-bignum operates on little-endian 64-bit limb arrays; TLS/SEC1 point and
 * scalar encodings are big-endian byte strings. These helpers convert between
 * the two. No OpenSSL / libcrypto dependency.
 */

#ifndef __CRYPTO_GROUP_PCURVE_H__
#define __CRYPTO_GROUP_PCURVE_H__

#include <hpc/compiler.h>
#include <string.h>
#include <crypto/cleanse.h>
#include "random.h"

#define PCURVE_MAX_LIMBS 6

/* big-endian byte string (nlimbs*8 bytes) -> little-endian limb array */
static inline void
be_to_limbs(u64 *limbs, const u8 *be, unsigned int nlimbs)
{
	unsigned int i, j;

	for (i = 0; i < nlimbs; i++) {
		const u8 *p = be + (nlimbs - 1 - i) * 8;
		u64 v = 0;

		for (j = 0; j < 8; j++)
			v = (v << 8) | p[j];
		limbs[i] = v;
	}
}

/* little-endian limb array -> big-endian byte string (nlimbs*8 bytes) */
static inline void
limbs_to_be(u8 *be, const u64 *limbs, unsigned int nlimbs)
{
	unsigned int i, j;

	for (i = 0; i < nlimbs; i++) {
		u8 *p = be + (nlimbs - 1 - i) * 8;
		u64 v = limbs[i];

		for (j = 0; j < 8; j++)
			p[7 - j] = (u8)(v >> (8 * j));
	}
}

/* Scrub a dead secret; a no-op under CONFIG_CRYPTO_CLEANSE=n. */
static inline void
group_wipe(void *p, unsigned long len)
{
	crypto_cleanse(p, len);
}

/* 1 if every byte is zero, in time that depends on len only */
static inline int
group_is_zero(const u8 *p, unsigned int len)
{
	unsigned int i, acc = 0;

	for (i = 0; i < len; i++)
		acc |= p[i];
	return (int)(((acc - 1) >> 8) & 1);
}

/*
 * The field and scalar arithmetic below needs a 128-bit product. Its users are
 * 64-bit only; the helpers above also serve X25519 on 32-bit targets.
 */
#ifdef __SIZEOF_INT128__

/* r = a - b, the borrow returned */
static inline u64
pcurve_sub(u64 *r, const u64 *a, const u64 *b, unsigned int nl)
{
	u64 borrow = 0;
	unsigned int i;

	for (i = 0; i < nl; i++) {
		unsigned __int128 d = (unsigned __int128)a[i] - b[i] - borrow;

		r[i] = (u64)d;
		borrow = (u64)(d >> 64) & 1;
	}
	return borrow;
}

/*
 * 1 <= d < n, the range a private scalar must be in. Constant time in d; only
 * the yes/no answer is revealed.
 */
static inline int
pcurve_scalar_valid(const u64 *d, const u64 *n, unsigned int nl)
{
	u64 t[PCURVE_MAX_LIMBS], acc = 0, borrow;
	unsigned int i;

	borrow = pcurve_sub(t, d, n, nl);
	for (i = 0; i < nl; i++)
		acc |= d[i];
	group_wipe(t, sizeof(t));
	return (int)(borrow & ((acc | (0 - acc)) >> 63));
}

/*
 * A uniform scalar in [1, n) by rejection. Every curve here has n within
 * 2^-32 of 2^(64 * nl), so a second draw is already a rarity; the bound only
 * stops a broken random source from looping forever.
 */
static inline int
pcurve_random_scalar(u64 *d, const u64 *n, unsigned int nl)
{
	u8 raw[PCURVE_MAX_LIMBS * 8];
	int tries, rc = -1;

	for (tries = 0; tries < 64; tries++) {
		if (group_random(raw, nl * 8) != 0)
			break;
		be_to_limbs(d, raw, nl);
		if (pcurve_scalar_valid(d, n, nl)) {
			rc = 0;
			break;
		}
	}
	group_wipe(raw, sizeof(raw));
	return rc;
}

/*
 * Peer point validation. Everything below handles public data only and is
 * deliberately plain: variable time, no assembly.
 */

/* r = (a + b) mod p, for a, b < p */
static inline void
pcurve_add_mod(u64 *r, const u64 *a, const u64 *b, const u64 *p,
               unsigned int nl)
{
	u64 t[PCURVE_MAX_LIMBS], u[PCURVE_MAX_LIMBS], borrow;
	unsigned __int128 c = 0;
	unsigned int i;

	for (i = 0; i < nl; i++) {
		c += (unsigned __int128)a[i] + b[i];
		t[i] = (u64)c;
		c >>= 64;
	}
	borrow = pcurve_sub(u, t, p, nl);
	memcpy(r, (c || !borrow) ? u : t, nl * 8);
}

/* r = a * b * 2^(-64 nl) mod p (CIOS Montgomery), n0 = -p^-1 mod 2^64 */
static inline void
pcurve_mont_mul(u64 *r, const u64 *a, const u64 *b, const u64 *p, u64 n0,
                unsigned int nl)
{
	u64 t[PCURVE_MAX_LIMBS + 2] = { 0 }, u[PCURVE_MAX_LIMBS], borrow;
	unsigned int i, j;

	for (i = 0; i < nl; i++) {
		unsigned __int128 c = 0;
		u64 m;

		for (j = 0; j < nl; j++) {
			c += (unsigned __int128)a[j] * b[i] + t[j];
			t[j] = (u64)c;
			c >>= 64;
		}
		c += t[nl];
		t[nl] = (u64)c;
		t[nl + 1] = (u64)(c >> 64);

		m = t[0] * n0;
		c = (unsigned __int128)m * p[0] + t[0];
		c >>= 64;
		for (j = 1; j < nl; j++) {
			c += (unsigned __int128)m * p[j] + t[j];
			t[j - 1] = (u64)c;
			c >>= 64;
		}
		c += t[nl];
		t[nl - 1] = (u64)c;
		t[nl] = t[nl + 1] + (u64)(c >> 64);
	}
	borrow = pcurve_sub(u, t, p, nl);
	memcpy(r, (t[nl] || !borrow) ? u : t, nl * 8);
}

/*
 * 0 if the affine point (x, y) has both coordinates below p and satisfies
 * y^2 = x^3 - 3x + b, else -1. Both NIST curves here have cofactor 1, so a
 * point that passes is in the prime-order group. (0, 0) fails since b != 0.
 */
static inline int
pcurve_on_curve(const u64 *x, const u64 *y, const u64 *b, const u64 *p,
                unsigned int nl)
{
	u64 t[PCURVE_MAX_LIMBS], r2[PCURVE_MAX_LIMBS];
	u64 mx[PCURVE_MAX_LIMBS], my[PCURVE_MAX_LIMBS], mb[PCURVE_MAX_LIMBS];
	u64 lhs[PCURVE_MAX_LIMBS], rhs[PCURVE_MAX_LIMBS];
	u64 n0, inv = 1;
	unsigned int i;

	if (!pcurve_sub(t, x, p, nl) || !pcurve_sub(t, y, p, nl))
		return -1;

	for (i = 0; i < 6; i++)
		inv *= 2 - p[0] * inv;
	n0 = 0 - inv;

	memset(r2, 0, sizeof(r2));
	r2[0] = 1;
	for (i = 0; i < 128 * nl; i++)
		pcurve_add_mod(r2, r2, r2, p, nl);

	pcurve_mont_mul(mx, x, r2, p, n0, nl);
	pcurve_mont_mul(my, y, r2, p, n0, nl);
	pcurve_mont_mul(mb, b, r2, p, n0, nl);

	pcurve_mont_mul(lhs, my, my, p, n0, nl);		/* y^2 */
	pcurve_mont_mul(rhs, mx, mx, p, n0, nl);
	pcurve_mont_mul(rhs, rhs, mx, p, n0, nl);		/* x^3 */
	pcurve_add_mod(t, mx, mx, p, nl);
	pcurve_add_mod(t, t, mx, p, nl);			/* 3x  */
	pcurve_add_mod(lhs, lhs, t, p, nl);			/* y^2 + 3x */
	pcurve_add_mod(rhs, rhs, mb, p, nl);			/* x^3 + b  */

	n0 = 0;				/* no memcmp without a C library */
	for (i = 0; i < nl; i++)
		n0 |= lhs[i] ^ rhs[i];
	return n0 ? -1 : 0;
}

#endif /* __SIZEOF_INT128__ */

#endif
