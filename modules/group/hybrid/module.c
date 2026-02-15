/*
 * The ML-KEM hybrid TLS groups (draft-ietf-tls-ecdhe-mlkem): X25519MLKEM768,
 * SecP256r1MLKEM768 and SecP384r1MLKEM1024.
 *
 * Each is an ML-KEM encapsulation and an ECDH exchange side by side, and the
 * shared secret is the concatenation of the two. The ML-KEM half is
 * <crypto/mlkem.h>; the ECDH half is whichever backend registered the curve,
 * looked up through the registry at the time of the call, so a hybrid computes
 * exactly when its curve does, with the curve's own implementation.
 *
 * The order of the halves is that of the draft: X25519MLKEM768 puts ML-KEM
 * first in both key_shares and in the secret, the two NIST pairs put the curve
 * first.
 *
 *   client key_share   ek || X25519 (1216)    P-256 || ek (1249)
 *                                             P-384 || ek (1665)
 *   server key_share   ct || X25519 (1120)    P-256 || ct (1153)
 *                                             P-384 || ct (1665)
 *   shared secret      K  || X25519 (64)      P-256 || K  (64)
 *                                             P-384 || K  (80)
 *
 * The private key is the expanded ML-KEM decapsulation key followed by the
 * ECDH scalar (2432, 2432, 3216 bytes): the client keeps it between its keygen
 * and its derive, the server never has one (encaps).
 */
#define __CRYPTO_GROUP_MODULE__
#include <crypto/ecc.h>
#include <crypto/mlkem.h>
#include <crypto/cleanse.h>
#include "../random.h"

struct hybrid {
	struct group_algorithm alg;	/* first: the registry's pointer */
	unsigned int ec_id;
	unsigned int ec_priv, ec_pub, ec_ss;
	unsigned int ek, dk, ct;	/* the ML-KEM sizes */
	unsigned int kem_first;
	int (*kem_keygen)(u8 *, u8 *, const u8 *);
	int (*kem_encaps)(u8 *, u8 *, const u8 *, const u8 *);
	int (*kem_decaps)(u8 *, const u8 *, const u8 *);
};

/* the curve, if it computes in this image and is the one the sizes assume */
static const struct group_algorithm *
hybrid_curve(const struct hybrid *h)
{
	const struct group_algorithm *ec = crypto_group_by_id(h->ec_id);

	if (!ec || !ec->keygen || !ec->derive ||
	    ec->private_key_size != h->ec_priv ||
	    ec->public_key_size != h->ec_pub ||
	    ec->shared_secret_size != h->ec_ss)
		return NULL;
	return ec;
}

static int
hybrid_keygen(const struct group_algorithm *g, u8 *priv, u8 *pub)
{
	const struct hybrid *h = (const struct hybrid *)g;
	const struct group_algorithm *ec = hybrid_curve(h);
	u8 *ek = h->kem_first ? pub : pub + h->ec_pub;
	u8 *ecp = h->kem_first ? pub + h->ek : pub;
	u8 seed[ML_KEM_SEED_SIZE];
	int rc = -1;

	if (!ec)
		return -1;
	if (!group_random(seed, sizeof(seed)) &&
	    !h->kem_keygen(ek, priv, seed) &&
	    !ec->keygen(ec, priv + h->dk, ecp))
		rc = 0;
	crypto_cleanse(seed, sizeof(seed));
	if (rc)
		crypto_cleanse(priv, g->private_key_size);
	return rc;
}

static int
hybrid_encaps(const struct group_algorithm *g, const u8 *peer,
              unsigned int peer_len, u8 *share, u8 *ss)
{
	const struct hybrid *h = (const struct hybrid *)g;
	const struct group_algorithm *ec = hybrid_curve(h);
	const u8 *ek = h->kem_first ? peer : peer + h->ec_pub;
	const u8 *ecp = h->kem_first ? peer + h->ek : peer;
	u8 *ct = h->kem_first ? share : share + h->ec_pub;
	u8 *ecs = h->kem_first ? share + h->ct : share;
	u8 *k = h->kem_first ? ss : ss + h->ec_ss;
	u8 *e = h->kem_first ? ss + ML_KEM_SHARED_SECRET_SIZE : ss;
	u8 m[ML_KEM_ENCAPS_SEED_SIZE];
	int rc = -1;

	if (!ec || peer_len != g->public_key_size)
		return -1;
	if (!group_random(m, sizeof(m)) &&
	    !h->kem_encaps(ct, k, ek, m) &&
	    !crypto_group_encaps(ec, ecp, h->ec_pub, ecs, e))
		rc = 0;
	crypto_cleanse(m, sizeof(m));
	if (rc)
		crypto_cleanse(ss, g->shared_secret_size);
	return rc;
}

static int
hybrid_derive(const struct group_algorithm *g, const u8 *priv,
              const u8 *peer, unsigned int peer_len, u8 *ss)
{
	const struct hybrid *h = (const struct hybrid *)g;
	const struct group_algorithm *ec = hybrid_curve(h);
	const u8 *ct = h->kem_first ? peer : peer + h->ec_pub;
	const u8 *ecp = h->kem_first ? peer + h->ct : peer;
	u8 *k = h->kem_first ? ss : ss + h->ec_ss;
	u8 *e = h->kem_first ? ss + ML_KEM_SHARED_SECRET_SIZE : ss;

	if (!ec || peer_len != g->response_size)
		return -1;
	if (h->kem_decaps(k, ct, priv) ||
	    ec->derive(ec, priv + h->dk, ecp, h->ec_pub, e)) {
		crypto_cleanse(ss, g->shared_secret_size);
		return -1;
	}
	return 0;
}

#define HYBRID(gid, nm, ds, curve, cpriv, cpub, css, lvl, first) { \
	.alg = { \
		.id                 = (gid), \
		.category           = GROUP_CAT_HYBRID, \
		.private_key_size   = ML_KEM_##lvl##_PRIVATE_KEY_SIZE + (cpriv), \
		.public_key_size    = ML_KEM_##lvl##_PUBLIC_KEY_SIZE + (cpub), \
		.response_size      = ML_KEM_##lvl##_CIPHERTEXT_SIZE + (cpub), \
		.shared_secret_size = ML_KEM_SHARED_SECRET_SIZE + (css), \
		.tls12              = 0, \
		.tls13              = 1, \
		.name               = (nm), \
		.desc               = (ds), \
		.keygen             = hybrid_keygen, \
		.derive             = hybrid_derive, \
		.encaps             = hybrid_encaps, \
	}, \
	.ec_id = (curve), .ec_priv = (cpriv), .ec_pub = (cpub), .ec_ss = (css), \
	.ek = ML_KEM_##lvl##_PUBLIC_KEY_SIZE, \
	.dk = ML_KEM_##lvl##_PRIVATE_KEY_SIZE, \
	.ct = ML_KEM_##lvl##_CIPHERTEXT_SIZE, \
	.kem_first = (first), \
	.kem_keygen = ml_kem_##lvl##_keygen, \
	.kem_encaps = ml_kem_##lvl##_encaps, \
	.kem_decaps = ml_kem_##lvl##_decaps, \
}

/*
 * Built in, a hybrid is registered only if its curve computes in the image,
 * so that every entry that claims to compute does. A loadable module cannot
 * know which curve modules the host will load and registers all three; one
 * whose curve is missing refuses every call.
 */
#if defined(CONFIG_MODULES) || defined(CONFIG_CRYPTO_GROUP_X25519)
#define HYBRID_X25519 1
#endif
#if defined(CONFIG_MODULES) || defined(CONFIG_CRYPTO_GROUP_SECP256R1)
#define HYBRID_P256 1
#endif
#if defined(CONFIG_MODULES) || defined(CONFIG_CRYPTO_GROUP_SECP384R1)
#define HYBRID_P384 1
#endif

static struct hybrid hybrids[] = {
#ifdef HYBRID_X25519
	HYBRID(GROUP_X25519MLKEM768, "x25519mlkem768",
	       "X25519 + ML-KEM-768 hybrid", GROUP_X25519, 32, 32, 32, 768, 1),
#endif
#ifdef HYBRID_P256
	HYBRID(GROUP_SECP256R1MLKEM768, "secp256r1mlkem768",
	       "NIST P-256 + ML-KEM-768 hybrid", GROUP_SECP256R1, 32, 65, 32,
	       768, 0),
#endif
#ifdef HYBRID_P384
	HYBRID(GROUP_SECP384R1MLKEM1024, "secp384r1mlkem1024",
	       "NIST P-384 + ML-KEM-1024 hybrid", GROUP_SECP384R1, 48, 97, 48,
	       1024, 0),
#endif
};

static void __init__ group_hybrid_init(void)
{
	unsigned int i;

	for (i = 0; i < sizeof(hybrids) / sizeof(hybrids[0]); i++)
		crypto_group_register(&hybrids[i].alg);
}
