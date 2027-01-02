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
 * groups this build has, and the calls by code point over both them and the
 * registry. A loadable module has no built-in groups.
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

#ifdef CONFIG_MODULES
/* the responder's side through the functions of a group that was loaded */
static inline int
group_encaps_through(const struct group_algorithm *g, const u8 *peer,
                     unsigned int peer_len, u8 *share, u8 *ss)
{
	u8 priv[GROUP_DH_PRIVATE_MAX];
	volatile u8 *wipe = priv;
	unsigned int i;
	int rc;

	if (g && g->encaps)
		return g->encaps(g, peer, peer_len, share, ss);
	if (!g || !g->keygen || !g->derive ||
	    g->private_key_size > sizeof(priv))
		return -1;
	rc = g->keygen(g, priv, share);
	if (!rc)
		rc = g->derive(g, priv, peer, peer_len, ss);
	for (i = 0; i < sizeof(priv); i++)
		wipe[i] = 0;
	return rc;
}

static inline int
group_module_available(unsigned int id)
{
	const struct group_algorithm *g = crypto_group_by_id(id);

	return g && g->keygen && g->derive;
}

static inline int
group_module_keygen(unsigned int id, u8 *priv, u8 *pub)
{
	const struct group_algorithm *g = crypto_group_by_id(id);

	return g && g->keygen ? g->keygen(g, priv, pub) : -1;
}

static inline int
group_module_derive(unsigned int id, const u8 *priv, const u8 *peer,
                    unsigned int peer_len, u8 *ss)
{
	const struct group_algorithm *g = crypto_group_by_id(id);

	return g && g->derive ? g->derive(g, priv, peer, peer_len, ss) : -1;
}

static inline int
group_module_encaps(unsigned int id, const u8 *peer, unsigned int peer_len,
                    u8 *share, u8 *ss)
{
	const struct group_algorithm *g = crypto_group_by_id(id);

	return group_encaps_through(g, peer, peer_len, share, ss);
}
#else
static inline int
group_module_available(unsigned int id)
{
	return 0;
}

static inline int
group_module_keygen(unsigned int id, u8 *priv, u8 *pub)
{
	return -1;
}

static inline int
group_module_derive(unsigned int id, const u8 *priv, const u8 *peer,
                    unsigned int peer_len, u8 *ss)
{
	return -1;
}

static inline int
group_module_encaps(unsigned int id, const u8 *peer, unsigned int peer_len,
                    u8 *share, u8 *ss)
{
	return -1;
}
#endif

/* a Diffie-Hellman group of the build: keygen and derive are its own */
static inline int
group_built_in_dh(unsigned int id)
{
	switch (id) {
#ifdef HAVE_GROUP_X25519_BUILT_IN
	case GROUP_X25519:
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
	case GROUP_SECP256R1:
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
	case GROUP_SECP384R1:
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
	case GROUP_CURVESM2:
#endif
	case GROUP_CAT_NONE:		/* no group: a label for the cases */
		return id != GROUP_CAT_NONE;
	default:
		return 0;
	}
}

static inline int
group_available(unsigned int id)
{
	if (group_built_in_dh(id))
		return 1;
	switch (id) {
	/* a hybrid computes where its curve does */
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	case GROUP_X25519MLKEM768:
		return group_built_in_dh(GROUP_X25519) ||
		       group_module_available(GROUP_X25519);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	case GROUP_SECP256R1MLKEM768:
		return group_built_in_dh(GROUP_SECP256R1) ||
		       group_module_available(GROUP_SECP256R1);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	case GROUP_SECP384R1MLKEM1024:
		return group_built_in_dh(GROUP_SECP384R1) ||
		       group_module_available(GROUP_SECP384R1);
#endif
	default:
		return group_module_available(id);
	}
}

static inline int
group_keygen(unsigned int id, u8 *priv, u8 *pub)
{
	switch (id) {
#ifdef HAVE_GROUP_X25519_BUILT_IN
	case GROUP_X25519:
		return x25519_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
	case GROUP_SECP256R1:
		return secp256r1_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
	case GROUP_SECP384R1:
		return secp384r1_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
	case GROUP_CURVESM2:
		return sm2_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	case GROUP_X25519MLKEM768:
		return x25519mlkem768_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	case GROUP_SECP256R1MLKEM768:
		return secp256r1mlkem768_keygen(priv, pub);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	case GROUP_SECP384R1MLKEM1024:
		return secp384r1mlkem1024_keygen(priv, pub);
#endif
	default:
		return group_module_keygen(id, priv, pub);
	}
}

static inline int
group_derive(unsigned int id, const u8 *priv, const u8 *peer,
             unsigned int peer_len, u8 *ss)
{
	switch (id) {
#ifdef HAVE_GROUP_X25519_BUILT_IN
	case GROUP_X25519:
		return x25519_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
	case GROUP_SECP256R1:
		return secp256r1_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
	case GROUP_SECP384R1:
		return secp384r1_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
	case GROUP_CURVESM2:
		return sm2_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	case GROUP_X25519MLKEM768:
		return x25519mlkem768_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	case GROUP_SECP256R1MLKEM768:
		return secp256r1mlkem768_derive(priv, peer, peer_len, ss);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	case GROUP_SECP384R1MLKEM1024:
		return secp384r1mlkem1024_derive(priv, peer, peer_len, ss);
#endif
	default:
		return group_module_derive(id, priv, peer, peer_len, ss);
	}
}

static inline int
group_encaps(unsigned int id, const u8 *peer, unsigned int peer_len,
             u8 *share, u8 *ss)
{
	u8 priv[GROUP_DH_PRIVATE_MAX];
	volatile u8 *wipe = priv;
	unsigned int i;
	int rc;

	switch (id) {
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	case GROUP_X25519MLKEM768:
		return x25519mlkem768_encaps(peer, peer_len, share, ss);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	case GROUP_SECP256R1MLKEM768:
		return secp256r1mlkem768_encaps(peer, peer_len, share, ss);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	case GROUP_SECP384R1MLKEM1024:
		return secp384r1mlkem1024_encaps(peer, peer_len, share, ss);
#endif
	default:
		break;
	}
	if (!group_built_in_dh(id))
		return group_module_encaps(id, peer, peer_len, share, ss);
	rc = group_keygen(id, priv, share);
	if (!rc)
		rc = group_derive(id, priv, peer, peer_len, ss);
	for (i = 0; i < sizeof(priv); i++)
		wipe[i] = 0;
	return rc;
}

/* whether @g is a group of the build: then the calls above have a case for it */
static inline int
group_built_in(const struct group_algorithm *g)
{
	unsigned int id = __CRYPTO_BUILT_IN(g, id);

	switch (id) {
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	case GROUP_X25519MLKEM768:
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	case GROUP_SECP256R1MLKEM768:
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	case GROUP_SECP384R1MLKEM1024:
#endif
	case GROUP_CAT_NONE:		/* no group: a label for the cases */
		return id != GROUP_CAT_NONE;
	default:
		return group_built_in_dh(id);
	}
}

static inline int
crypto_group_keygen(const struct group_algorithm *g, u8 *priv, u8 *pub)
{
	if (group_built_in(g))
		return group_keygen(g->id, priv, pub);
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
	if (group_built_in(g))
		return group_derive(g->id, priv, peer, peer_len, ss);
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
	if (group_built_in(g))
		return group_encaps(g->id, peer, peer_len, share, ss);
#ifdef CONFIG_MODULES
	return group_encaps_through(g, peer, peer_len, share, ss);
#else
	return -1;
#endif
}

#endif
