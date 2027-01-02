/*
 * The MIT License (MIT)         Copyright (c) 2015 Daniel Kubec <niel@rtfm.cz>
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
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __CRYPTO_INTERNAL_ECC_H__
#define __CRYPTO_INTERNAL_ECC_H__

/*
 * The built-in half of <crypto/ecc.h>, which says what each call here does: the
 * groups this build has, and the calls that are given a struct group_algorithm.
 * A loadable module has no built-in groups.
 */
#ifndef __CRYPTO_ECC_H__
#error "include <crypto/ecc.h>"
#endif

/* the most private_key_size of a Diffie-Hellman group (P-521's 66 bytes) */
#define GROUP_DH_PRIVATE_MAX 72

#if !defined(MODULE) && defined(CONFIG_CRYPTO_GROUP)
#define __CRYPTO_GROUP_BUILT_IN_READY__
#include <modules/group/built-in.h>
#undef __CRYPTO_GROUP_BUILT_IN_READY__
#endif

/*
 * @_call is given each group that is built in. A Diffie-Hellman group: its id,
 * what its functions begin with, its name, and the sizes of the private key,
 * the key_share and the secret. A hybrid: its id, what its functions begin
 * with, and the id of its curve.
 */
#ifdef HAVE_GROUP_X25519_BUILT_IN
#define __GROUP_X25519_CASES(_call) \
	_call(GROUP_X25519, x25519, "x25519", 32, 32, 32)
#else
#define __GROUP_X25519_CASES(_call)
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
#define __GROUP_SECP256R1_CASES(_call) \
	_call(GROUP_SECP256R1, secp256r1, "secp256r1", 32, 65, 32)
#else
#define __GROUP_SECP256R1_CASES(_call)
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
#define __GROUP_SECP384R1_CASES(_call) \
	_call(GROUP_SECP384R1, secp384r1, "secp384r1", 48, 97, 48)
#else
#define __GROUP_SECP384R1_CASES(_call)
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
#define __GROUP_SM2_CASES(_call) \
	_call(GROUP_CURVESM2, sm2, "curveSM2", 32, 65, 32)
#else
#define __GROUP_SM2_CASES(_call)
#endif
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
#define __GROUP_X25519MLKEM768_CASES(_call) \
	_call(GROUP_X25519MLKEM768, x25519mlkem768, GROUP_X25519)
#else
#define __GROUP_X25519MLKEM768_CASES(_call)
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
#define __GROUP_SECP256R1MLKEM768_CASES(_call) \
	_call(GROUP_SECP256R1MLKEM768, secp256r1mlkem768, GROUP_SECP256R1)
#else
#define __GROUP_SECP256R1MLKEM768_CASES(_call)
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
#define __GROUP_SECP384R1MLKEM1024_CASES(_call) \
	_call(GROUP_SECP384R1MLKEM1024, secp384r1mlkem1024, GROUP_SECP384R1)
#else
#define __GROUP_SECP384R1MLKEM1024_CASES(_call)
#endif
#define __GROUP_DH_CASES(_call) \
	__GROUP_X25519_CASES(_call) \
	__GROUP_SECP256R1_CASES(_call) \
	__GROUP_SECP384R1_CASES(_call) \
	__GROUP_SM2_CASES(_call)
#define __GROUP_HYBRID_CASES(_call) \
	__GROUP_X25519MLKEM768_CASES(_call) \
	__GROUP_SECP256R1MLKEM768_CASES(_call) \
	__GROUP_SECP384R1MLKEM1024_CASES(_call)
#define __GROUP_CASES(_call) \
	__GROUP_DH_CASES(_call) \
	__GROUP_HYBRID_CASES(_call)

/*
 * A Diffie-Hellman group of the build, or NULL: a constant that says which it
 * is and of what sizes, and has no functions. It is for what is built over a
 * curve and is bound to the one of the build, whatever registers beside it.
 * Everyone else asks crypto_group_by_id(), which in this family is the
 * registry in every build, for the groups that only have a name.
 */
static inline const struct group_algorithm *
group_dh_built_in_by_id(unsigned int id)
{
#define __GROUP_CALL(_id, _fn, _name, _priv, _pub, _ss) \
	case _id: { \
		static const struct group_algorithm algorithm = { \
			.id = _id, \
			.category = GROUP_CAT_ECDHE, \
			.private_key_size = _priv, \
			.public_key_size = _pub, \
			.shared_secret_size = _ss, \
			.tls12 = 1, \
			.tls13 = 1, \
			.name = _name, \
			.desc = _name, \
			.built_in = 1, \
		}; \
		return &algorithm; \
	}
	switch (id) {
	__GROUP_DH_CASES(__GROUP_CALL)
	default: return NULL;
	}
#undef __GROUP_CALL
}

/* the curve under a hybrid: that of the build, or else what is registered */
static inline const struct group_algorithm *
group_curve_by_id(unsigned int id)
{
	const struct group_algorithm *g = group_dh_built_in_by_id(id);

	return g ? g : crypto_group_by_id(id);
}

/* whether @g computes through its functions, which only a loaded one does */
static inline int
group_computes_through(const struct group_algorithm *g)
{
#ifdef CONFIG_MODULES
	return g && g->keygen && g->derive;
#else
	return 0;
#endif
}

static inline int
crypto_group_available(const struct group_algorithm *g)
{
	switch (__CRYPTO_BUILT_IN(g, id)) {
#define __GROUP_CALL(_id, ...) \
	case _id: return 1;
	__GROUP_DH_CASES(__GROUP_CALL)
#undef __GROUP_CALL
	/* a hybrid computes where its curve does */
#define __GROUP_CALL(_id, _fn, _curve) \
	case _id: return group_dh_built_in_by_id(_curve) || \
	                 group_computes_through(crypto_group_by_id(_curve));
	__GROUP_HYBRID_CASES(__GROUP_CALL)
#undef __GROUP_CALL
	default: break;
	}
	return group_computes_through(g);
}

static inline int
crypto_group_keygen(const struct group_algorithm *g, u8 *priv, u8 *pub)
{
#define __GROUP_CALL(_id, _fn, ...) \
	case _id: return _fn##_keygen(priv, pub);
	switch (__CRYPTO_BUILT_IN(g, id)) {
	__GROUP_CASES(__GROUP_CALL)
	default: break;
	}
#undef __GROUP_CALL
#ifdef CONFIG_MODULES
	if (g && g->keygen)
		return g->keygen(g, priv, pub);
#endif
	return -1;
}

static inline int
crypto_group_derive(const struct group_algorithm *g, const u8 *priv,
                    const u8 *peer, unsigned int peer_len, u8 *ss)
{
#define __GROUP_CALL(_id, _fn, ...) \
	case _id: return _fn##_derive(priv, peer, peer_len, ss);
	switch (__CRYPTO_BUILT_IN(g, id)) {
	__GROUP_CASES(__GROUP_CALL)
	default: break;
	}
#undef __GROUP_CALL
#ifdef CONFIG_MODULES
	if (g && g->derive)
		return g->derive(g, priv, peer, peer_len, ss);
#endif
	return -1;
}

static inline int
crypto_group_encaps(const struct group_algorithm *g, const u8 *peer,
                    unsigned int peer_len, u8 *share, u8 *ss)
{
	u8 priv[GROUP_DH_PRIVATE_MAX];
	volatile u8 *wipe = priv;
	unsigned int i;
	int rc;

#define __GROUP_CALL(_id, _fn, ...) \
	case _id: return _fn##_encaps(peer, peer_len, share, ss);
	switch (__CRYPTO_BUILT_IN(g, id)) {
	__GROUP_HYBRID_CASES(__GROUP_CALL)
	default: break;
	}
#undef __GROUP_CALL
#ifdef CONFIG_MODULES
	if (g && g->encaps)
		return g->encaps(g, peer, peer_len, share, ss);
#endif
	/* a Diffie-Hellman group, built in or loaded */
	if (!crypto_group_available(g) || g->private_key_size > sizeof(priv))
		return -1;
	rc = crypto_group_keygen(g, priv, share);
	if (!rc)
		rc = crypto_group_derive(g, priv, peer, peer_len, ss);
	for (i = 0; i < sizeof(priv); i++)
		wipe[i] = 0;
	return rc;
}

#endif
