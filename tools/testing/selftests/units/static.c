/*
 * What is built in is called where it is named (<crypto/module.h>): the
 * functions below use the public headers the way a caller does, and
 * tools/testing/bats/units.bats disassembles them.
 *
 *   static_*    over what the build has. No instruction in them, nor in the
 *               library they call into, calls or jumps through a register:
 *               the digest or the group of a constant id is the code of that
 *               one, and of an id known only as the program runs it is a
 *               switch over the ones the build has.
 *
 *   dispatch_*  by an id, in a build that can load what it does not have: the
 *               one place a call goes through a pointer, and the disassembly
 *               has to show that one too, or the test above would hold of
 *               anything.
 *
 * They are compiled without jump tables and without tail calls (Kbuild), so
 * that a switch is compares and branches and a call through a pointer cannot
 * hide as a jump. Here they are run, against known answers: a probe that
 * computed nothing would have nothing in it to call.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/digest.h>
#include <crypto/hmac.h>
#include <crypto/hkdf.h>
#include <crypto/prf.h>
#include <crypto/cipher.h>
#include <crypto/ecc.h>

#define PROBE __attribute__((noinline, used))

/* ---- the probes -------------------------------------------------------- */

/*
 * A digest by its id. digest_update() and digest_final() are handed a
 * context, and where modules can be loaded any context may be one that a
 * module began: there they keep the registry's case, also after an init of
 * a digest that is built in, and the probe is one of dispatch. A caller that
 * wants the digest bound where it is written, in every build, names it.
 */
#ifdef CONFIG_MODULES
#define BY_ID(_name) dispatch_##_name
#else
#define BY_ID(_name) static_##_name
#endif

#define STATIC_DIGEST(_name, _id) STATIC_DIGEST_AS(BY_ID(digest_##_name), _id)
#define STATIC_DIGEST_AS(_probe, _id) STATIC_DIGEST_FN(_probe, _id)
#define STATIC_DIGEST_FN(_probe, _id) \
int _probe(const u8 *in, unsigned int len, u8 *out); \
PROBE int \
_probe(const u8 *in, unsigned int len, u8 *out) \
{ \
	struct digest d; \
\
	if (!digest_available(_id) || digest_init(&d, _id)) \
		return -1; \
	if (digest_update(&d, in, len / 2) || \
	    digest_update(&d, in + len / 2, len - len / 2)) \
		return -1; \
	return digest_final(&d, out); \
}

/*
 * All of it in one call, by the structure of a constant id. Where modules can
 * be loaded the one that is found may be a module's, and is called through its
 * functions; where not, there is no such call.
 */
#define STATIC_HASH(_name, _id) STATIC_HASH_AS(BY_ID(hash_##_name), _id)
#define STATIC_HASH_AS(_probe, _id) STATIC_HASH_FN(_probe, _id)
#define STATIC_HASH_FN(_probe, _id) \
int _probe(const u8 *in, unsigned int len, u8 *out); \
PROBE int \
_probe(const u8 *in, unsigned int len, u8 *out) \
{ \
	return crypto_digest_hash(crypto_digest_by_id(_id), in, len, out); \
}

#ifdef HAVE_DIGEST_SHA1_BUILT_IN
STATIC_HASH(sha1_160, ALGORITHM_SHA1_160)
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
STATIC_HASH(sha2_224, ALGORITHM_SHA2_224)
STATIC_HASH(sha2_256, ALGORITHM_SHA2_256)
STATIC_HASH(sha2_384, ALGORITHM_SHA2_384)
STATIC_HASH(sha2_512, ALGORITHM_SHA2_512)
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
STATIC_HASH(sha3_224, ALGORITHM_SHA3_224)
STATIC_HASH(sha3_256, ALGORITHM_SHA3_256)
STATIC_HASH(sha3_384, ALGORITHM_SHA3_384)
STATIC_HASH(sha3_512, ALGORITHM_SHA3_512)
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
STATIC_HASH(md5, ALGORITHM_MD5)
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
STATIC_HASH(sm3, ALGORITHM_SM3)
#endif

#ifdef HAVE_DIGEST_SHA1_BUILT_IN
STATIC_DIGEST(sha1_160, ALGORITHM_SHA1_160)

void static_sha1_160(const u8 *in, unsigned int len, u8 *out);
PROBE void
static_sha1_160(const u8 *in, unsigned int len, u8 *out)
{
	struct sha1 c;

	sha1_160_init(&c);
	sha1_160_update(&c, in, len);
	sha1_160_final(&c, out);
}
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
void static_sha2_256(const u8 *in, unsigned int len, u8 *out);
PROBE void
static_sha2_256(const u8 *in, unsigned int len, u8 *out)
{
	struct sha256 c;

	arch_sha2_256_init(&c);
	arch_sha2_256_update(&c, in, len);
	arch_sha2_256_final(&c, out);
}

STATIC_DIGEST(sha2_224, ALGORITHM_SHA2_224)
STATIC_DIGEST(sha2_256, ALGORITHM_SHA2_256)
STATIC_DIGEST(sha2_384, ALGORITHM_SHA2_384)
STATIC_DIGEST(sha2_512, ALGORITHM_SHA2_512)
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
void static_sha3_256(const u8 *in, unsigned int len, u8 *out);
PROBE void
static_sha3_256(const u8 *in, unsigned int len, u8 *out)
{
	struct sha3 c;

	arch_sha3_init(&c, SHA3_256_DIGEST_SIZE);
	arch_sha3_256_update(&c, in, len);
	arch_sha3_256_final(&c, out);
}

STATIC_DIGEST(sha3_224, ALGORITHM_SHA3_224)
STATIC_DIGEST(sha3_256, ALGORITHM_SHA3_256)
STATIC_DIGEST(sha3_384, ALGORITHM_SHA3_384)
STATIC_DIGEST(sha3_512, ALGORITHM_SHA3_512)
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
STATIC_DIGEST(md5, ALGORITHM_MD5)
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
STATIC_DIGEST(sm3, ALGORITHM_SM3)
#endif

/*
 * An id that is not known until the program runs. Where nothing can be
 * loaded this is a switch over what the build has and still calls through no
 * pointer; where modules can be loaded the ids the build does not have go to
 * the registry, and the same source is the probe of that.
 */
#define digest_by_id BY_ID(digest_by_id)

int digest_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out);
PROBE int
digest_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out)
{
	struct digest d;

	if (digest_init(&d, (enum algorithm_digest)id))
		return -1;
	if (digest_update(&d, in, len))
		return -1;
	return digest_final(&d, out);
}

#define hash_by_id BY_ID(hash_by_id)
#define hmac_by_id BY_ID(hmac_by_id)
#define extract_by_id BY_ID(extract_by_id)
#define expand_by_id BY_ID(expand_by_id)
#define hkdf_by_id BY_ID(hkdf_by_id)
#define prf_by_id BY_ID(prf_by_id)

int hash_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out);
PROBE int
hash_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out)
{
	return crypto_digest_hash(crypto_digest_by_id(id), in, len, out);
}

/* in parts, over the structure: @id is found, and what is found is begun */
#define parts_by_id BY_ID(parts_by_id)
int parts_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out);
PROBE int
parts_by_id(unsigned int id, const u8 *in, unsigned int len, u8 *out)
{
	struct digest d;

	if (crypto_digest_init(&d, crypto_digest_by_id(id)))
		return digest_update(&d, in, len) == -1 &&
		       digest_final(&d, out) == -1 ? -1 : -2;
	if (digest_update(&d, in, len / 3) ||
	    digest_update(&d, in + len / 3, len - len / 3))
		return -2;
	return digest_final(&d, out);
}

int hmac_by_id(unsigned int id, const u8 *key, unsigned int key_len,
               const u8 *in, unsigned int len, u8 *out, unsigned int out_len);
PROBE int
hmac_by_id(unsigned int id, const u8 *key, unsigned int key_len, const u8 *in,
           unsigned int len, u8 *out, unsigned int out_len)
{
	return crypto_hmac(crypto_hmac_by_id(id), key, key_len, in, len, out,
	                   out_len);
}

int extract_by_id(unsigned int id, u8 *prk, unsigned int prk_len,
                  const u8 *salt, const u8 *ikm);
PROBE int
extract_by_id(unsigned int id, u8 *prk, unsigned int prk_len, const u8 *salt,
              const u8 *ikm)
{
	return crypto_hkdf_extract(crypto_hkdf_by_id(id), prk, prk_len, salt,
	                           20, ikm, 32);
}

int expand_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *prk,
                 unsigned int prk_len, const u8 *info);
PROBE int
expand_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *prk,
             unsigned int prk_len, const u8 *info)
{
	return crypto_hkdf_expand(crypto_hkdf_by_id(id), out, len, prk, prk_len,
	                          info, 10);
}

int hkdf_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *ikm,
               const u8 *salt, const u8 *info);
PROBE int
hkdf_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *ikm,
           const u8 *salt, const u8 *info)
{
	return crypto_hkdf(crypto_hkdf_by_id(id), out, len, ikm, 32, salt, 20,
	                   info, 10);
}

int prf_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *secret,
              const u8 *seed1, const u8 *seed2);
PROBE int
prf_by_id(unsigned int id, u8 *out, unsigned int len, const u8 *secret,
          const u8 *seed1, const u8 *seed2)
{
	static struct prf_context c;

	return crypto_prf(crypto_prf_by_id(id), &c, secret, 48, seed1, 13,
	                  seed2, 64, out, len);
}

/* and by an id that is a constant */
#define hmac_id_sha256 BY_ID(hmac_id_sha256)
#define hkdf_id_sha256 BY_ID(hkdf_id_sha256)
#define prf_id_sha256 BY_ID(prf_id_sha256)
#ifdef HAVE_HMAC_SHA2_BUILT_IN
int hmac_id_sha256(const u8 *key, const u8 *in, unsigned int len,
                          u8 *out);
PROBE int
hmac_id_sha256(const u8 *key, const u8 *in, unsigned int len, u8 *out)
{
	return crypto_hmac(crypto_hmac_by_id(HMAC_SHA256), key, 32, in, len,
	                   out, 32);
}
#endif
#ifdef HAVE_HKDF_SHA2_BUILT_IN
int hkdf_id_sha256(u8 *out, unsigned int len, const u8 *ikm,
                          const u8 *salt, const u8 *info);
PROBE int
hkdf_id_sha256(u8 *out, unsigned int len, const u8 *ikm, const u8 *salt,
                      const u8 *info)
{
	const struct hkdf_algorithm *algo = crypto_hkdf_by_id(HKDF_SHA256);
	u8 prk[32];

	if (crypto_hkdf(algo, out, len, ikm, 32, salt, 20, info, 10) ||
	    crypto_hkdf_extract(algo, prk, 32, salt, 20, ikm, 32))
		return -1;
	return crypto_hkdf_expand(algo, out, len, prk, 32, info, 10);
}
#endif
#ifdef HAVE_PRF_SHA2_BUILT_IN
int prf_id_sha256(struct prf_context *c, u8 *out, unsigned int len,
                         const u8 *secret, const u8 *seed1, const u8 *seed2);
PROBE int
prf_id_sha256(struct prf_context *c, u8 *out, unsigned int len,
                     const u8 *secret, const u8 *seed1, const u8 *seed2)
{
	return crypto_prf(crypto_prf_by_id(PRF_SHA256), c, secret, 48, seed1,
	                  13, seed2, 64, out, len);
}
#endif

#ifdef HAVE_HMAC_SHA2_BUILT_IN
void static_hmac_sha256(const u8 *key, unsigned int key_len, const u8 *in,
                        unsigned int len, u8 *out);
PROBE void
static_hmac_sha256(const u8 *key, unsigned int key_len, const u8 *in,
                   unsigned int len, u8 *out)
{
	hmac_sha256_ctx c;

	hmac_sha256_init(&c, key, key_len);
	hmac_sha256_update(&c, in, len / 2);
	hmac_sha256_update(&c, in + len / 2, len - len / 2);
	hmac_sha256_final(&c, out, SHA256_DIGEST_SIZE);
}
#endif

#ifdef HAVE_HKDF_SHA2_BUILT_IN
int static_hkdf_sha256(u8 *out, unsigned int len, const u8 *ikm,
                       const u8 *salt, const u8 *info);
PROBE int
static_hkdf_sha256(u8 *out, unsigned int len, const u8 *ikm, const u8 *salt,
                   const u8 *info)
{
	return hkdf_sha256(out, len, ikm, 32, salt, 20, info, 10);
}
#endif

#ifdef HAVE_PRF_SHA2_BUILT_IN
void static_prf_sha256(u8 *out, unsigned int len, const u8 *secret,
                       const u8 *seed1, const u8 *seed2);
PROBE void
static_prf_sha256(u8 *out, unsigned int len, const u8 *secret, const u8 *seed1,
                  const u8 *seed2)
{
	static struct prf_context c;

	prf_sha256(&c, secret, 48, seed1, 13, seed2, 64, out, len);
}
#endif

#ifdef HAVE_CIPHER_AES_BUILT_IN
int static_aes_gcm(u8 *out, u8 *back, const u8 *in, int len, const u8 *key,
                   const u8 *iv);
PROBE int
static_aes_gcm(u8 *out, u8 *back, const u8 *in, int len, const u8 *key,
               const u8 *iv)
{
	/* the tag follows the text: 16 bytes more out than went in */
	if (aes_gcm_encrypt(out, in, len, key, 16, iv, 12))
		return -1;
	return aes_gcm_decrypt(back, out, len + 16, key, 16, iv, 12);
}
#endif

/* a cipher by the structure of a constant id, there and back */
#define STATIC_CIPHER(_name, _cipher, _mode) \
	STATIC_CIPHER_AS(BY_ID(cipher_##_name), _cipher, _mode)
#define STATIC_CIPHER_AS(_probe, _cipher, _mode) \
	STATIC_CIPHER_FN(_probe, _cipher, _mode)
#define STATIC_CIPHER_FN(_probe, _cipher, _mode) \
int _probe(const u8 *key, unsigned int key_len, const u8 *iv, \
           unsigned int iv_len, const u8 *aad, unsigned int aad_len, \
           const u8 *in, unsigned int len, u8 *out, u8 *back); \
PROBE int \
_probe(const u8 *key, unsigned int key_len, const u8 *iv, \
       unsigned int iv_len, const u8 *aad, unsigned int aad_len, \
       const u8 *in, unsigned int len, u8 *out, u8 *back) \
{ \
	const struct cipher_algorithm *algo = crypto_cipher_by_id( \
		crypto_cipher_mkid(_cipher, _mode, C_DIALECT_NONE)); \
	unsigned int n; \
\
	if (crypto_cipher_encrypt(algo, key, key_len, iv, iv_len, aad, aad_len, \
	                          in, len, out, &n) || \
	    crypto_cipher_decrypt(algo, key, key_len, iv, iv_len, aad, aad_len, \
	                          out, n, back, &n)) \
		return -1; \
	return (int)n; \
}

#ifdef HAVE_CIPHER_AES_BUILT_IN
STATIC_CIPHER(aes128_gcm, C_AES128, M_GCM)
STATIC_CIPHER(aes256_ccm, C_AES256, M_CCM)
STATIC_CIPHER(aes128_cbc, C_AES128, M_CBC)
#endif
#ifdef HAVE_CIPHER_CHACHA20_BUILT_IN
STATIC_CIPHER(chacha20, C_CHACHA20, M_POLY1305)
#endif
#ifdef HAVE_CIPHER_SM4_BUILT_IN
STATIC_CIPHER(sm4_gcm, C_SM4, M_GCM)
#endif
#ifdef HAVE_CIPHER_RC4_BUILT_IN
STATIC_CIPHER(rc4, C_RC4128, M_NA)
#endif

/* and by one that is not known until the program runs */
#define cipher_once BY_ID(cipher_once)
#define ctx_init BY_ID(ctx_init)
#define ctx_set_iv BY_ID(ctx_set_iv)
#define ctx_encrypt BY_ID(ctx_encrypt)
#define ctx_decrypt BY_ID(ctx_decrypt)

int cipher_once(const struct cipher_algorithm *algo, int enc, const u8 *key,
            unsigned int key_len,
                const u8 *iv, unsigned int iv_len, const u8 *aad,
                unsigned int aad_len, const u8 *in, unsigned int len, u8 *out,
                unsigned int *out_len);
PROBE int
cipher_once(const struct cipher_algorithm *algo, int enc, const u8 *key,
            unsigned int key_len,
            const u8 *iv, unsigned int iv_len, const u8 *aad,
            unsigned int aad_len, const u8 *in, unsigned int len, u8 *out,
            unsigned int *out_len)
{
	if (enc)
		return crypto_cipher_encrypt(algo, key, key_len, iv, iv_len,
		                             aad, aad_len, in, len, out, out_len);
	return crypto_cipher_decrypt(algo, key, key_len, iv, iv_len, aad,
	                             aad_len, in, len, out, out_len);
}

int ctx_init(struct cipher *c, const struct cipher_algorithm *algo, const u8 *key,
             unsigned int key_len, const u8 *iv, unsigned int iv_len);
PROBE int
ctx_init(struct cipher *c, const struct cipher_algorithm *algo, const u8 *key,
         unsigned int key_len, const u8 *iv, unsigned int iv_len)
{
	return cipher_init(c, algo, key, key_len, iv, iv_len);
}

int ctx_set_iv(struct cipher *c, const u8 *iv, unsigned int iv_len);
PROBE int
ctx_set_iv(struct cipher *c, const u8 *iv, unsigned int iv_len)
{
	return cipher_set_iv(c, iv, iv_len);
}

int ctx_encrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
                const u8 *in, unsigned int len, u8 *out, unsigned int *out_len);
PROBE int
ctx_encrypt(struct cipher *c, const u8 *aad, unsigned int aad_len, const u8 *in,
            unsigned int len, u8 *out, unsigned int *out_len)
{
	return cipher_encrypt(c, aad, aad_len, in, len, out, out_len);
}

int ctx_decrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
                const u8 *in, unsigned int len, u8 *out, unsigned int *out_len);
PROBE int
ctx_decrypt(struct cipher *c, const u8 *aad, unsigned int aad_len, const u8 *in,
            unsigned int len, u8 *out, unsigned int *out_len)
{
	return cipher_decrypt(c, aad, aad_len, in, len, out, out_len);
}

/* an HMAC in parts, two messages under one key */
#define hmac_parts BY_ID(hmac_parts)

int hmac_parts(unsigned int id, const u8 *key, unsigned int key_len,
               const u8 *in, unsigned int len, u8 *out, unsigned int out_len);
PROBE int
hmac_parts(unsigned int id, const u8 *key, unsigned int key_len, const u8 *in,
           unsigned int len, u8 *out, unsigned int out_len)
{
	struct hmac_context c;

	if (hmac_init(&c, crypto_hmac_by_id(id), key, key_len)) {
		/* and then nothing else is done with it */
		if (hmac_update(&c, in, len) != -1 || hmac_reinit(&c) != -1 ||
		    hmac_final(&c, out, out_len) != -1)
			return 0;
		return -1;
	}
	if (hmac_update(&c, in, 7) || hmac_final(&c, out, out_len) ||
	    hmac_reinit(&c) || hmac_update(&c, in, len / 3) ||
	    hmac_update(&c, in + len / 3, len - len / 3))
		return -2;
	return hmac_final(&c, out, out_len);
}

/*
 * The groups: one that is named, each of the build by the structure of a
 * constant code point, and any by that of a code point off the wire.
 */
#ifdef HAVE_GROUP_X25519_BUILT_IN
int static_x25519(u8 *ss, const u8 *priv, const u8 *peer);
PROBE int
static_x25519(u8 *ss, const u8 *priv, const u8 *peer)
{
	return x25519_derive(priv, peer, 32, ss);
}
#endif

/* the most of any group: SecP384r1MLKEM1024 */
#define PRIV_MAX  3216
#define SHARE_MAX 1665

/* both sides of one exchange: @ours and @theirs are to come out the same */
#define EXCHANGE(_id, _pub_len, _share_len) do { \
	const struct group_algorithm *g = crypto_group_by_id(_id); \
	u8 priv[PRIV_MAX], pub[SHARE_MAX]; \
\
	if (!crypto_group_available(g) || crypto_group_keygen(g, priv, pub)) \
		return -1; \
	if (crypto_group_encaps(g, pub, _pub_len, share, theirs)) \
		return -1; \
	return crypto_group_derive(g, priv, share, _share_len, ours); \
} while (0)

#define STATIC_GROUP(_name, _id, _pub_len, _share_len) \
	STATIC_GROUP_AS(BY_ID(group_##_name), _id, _pub_len, _share_len)
#define STATIC_GROUP_AS(_probe, _id, _pub_len, _share_len) \
	STATIC_GROUP_FN(_probe, _id, _pub_len, _share_len)
#define STATIC_GROUP_FN(_probe, _id, _pub_len, _share_len) \
int _probe(u8 *share, u8 *ours, u8 *theirs); \
PROBE int \
_probe(u8 *share, u8 *ours, u8 *theirs) \
{ \
	EXCHANGE(_id, _pub_len, _share_len); \
}

#ifdef HAVE_GROUP_X25519_BUILT_IN
STATIC_GROUP(x25519, GROUP_X25519, 32, 32)
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
STATIC_GROUP(secp256r1, GROUP_SECP256R1, 65, 65)
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
STATIC_GROUP(secp384r1, GROUP_SECP384R1, 97, 97)
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
STATIC_GROUP(sm2, GROUP_CURVESM2, 65, 65)
#endif
/*
 * A hybrid that is built in is called directly like the rest, and calls its
 * ML-KEM so. Its curve it calls by its structure: that of the build where the
 * curve is built in too, and where it would have to be loaded, what the
 * registry has - inside the library, which these probes call into.
 */
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
STATIC_GROUP(x25519mlkem768, GROUP_X25519MLKEM768, 1216, 1120)
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
STATIC_GROUP(secp256r1mlkem768, GROUP_SECP256R1MLKEM768, 1249, 1153)
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
STATIC_GROUP(secp384r1mlkem1024, GROUP_SECP384R1MLKEM1024, 1665, 1665)
#endif

#if defined(CONFIG_CRYPTO_GROUP) || defined(CONFIG_MODULES)
/* the same by a structure that is given */
#define group_by_struct BY_ID(group_by_struct)

int group_by_struct(const struct group_algorithm *g, u8 *share, u8 *ours,
                    u8 *theirs);
PROBE int
group_by_struct(const struct group_algorithm *g, u8 *share, u8 *ours,
                u8 *theirs)
{
	u8 priv[PRIV_MAX], pub[SHARE_MAX];

	if (crypto_group_keygen(g, priv, pub) ||
	    crypto_group_encaps(g, pub, g->public_key_size, share, theirs))
		return -1;
	return crypto_group_derive(g, priv, share,
	                           crypto_group_response_size(g), ours);
}

#define group_by_id BY_ID(group_by_id)

int group_by_id(unsigned int id, unsigned int pub_len, unsigned int share_len,
                u8 *share, u8 *ours, u8 *theirs);
PROBE int
group_by_id(unsigned int id, unsigned int pub_len, unsigned int share_len,
            u8 *share, u8 *ours, u8 *theirs)
{
	EXCHANGE(id, pub_len, share_len);
}
#endif

/* ---- and that they compute --------------------------------------------- */

/* data[i] = i * 7 + 1, as in modules.c, and the same known answers */
static u8 data[1000];

static int
fill(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(data); i++)
		data[i] = (u8)(i * 7 + 1);
	return 0;
}

static void
is(const u8 *got, const char *hex)
{
	static const char digits[] = "0123456789abcdef";
	unsigned int n;

	for (n = 0; hex[0]; hex += 2, n++)
		assert_int_equal(got[n],
		                 (strchr(digits, hex[0]) - digits) << 4 |
		                 (strchr(digits, hex[1]) - digits));
}

/* nothing was written from @from on: a digest is as long as it is */
static void
untouched(const u8 *out, unsigned int size, unsigned int from)
{
	for (; from < size; from++)
		assert_int_equal(out[from], 0x5a);
}

static const char *const digest_of_data[ALGORITHM_DIGEST_LAST] = {
	[ALGORITHM_SHA1_160] = "f50d11c8ae2b20fe2598e99a6a2cb859e302615c",
	[ALGORITHM_SHA2_224] =
	  "f29deaba7538401ba78d6a6662541c471383958d8422ac14f8cbc7ac",
	[ALGORITHM_SHA2_256] =
	  "095ecb62e30793ab4b954cd6a0586d0cc91f7ea5b1332694d8da780e98676d78",
	[ALGORITHM_SHA2_384] =
	  "99c9fbd113c67535e7bf9477f22e2a23d183b767efb57bf4f239cb591d8ba50a"
	  "cf80764dfd9eeb2ed0f1aeb769955f74",
	[ALGORITHM_SHA2_512] =
	  "76f1e766ac03deff8c614780dc1f26825ad762f92fbba09e2552cd70b2d63338"
	  "16e7edec5d8820e8460601ea18d55b4fb154528db99a0bf17670f15f74c82cb7",
	[ALGORITHM_SHA3_224] =
	  "583cc0d0af52e7f93e83a23c4c9b62929d53dca54c5fee78f3058818",
	[ALGORITHM_SHA3_256] =
	  "f52bb9a061de5033072addecb5d5087c4025b22d80f64829998ac8254f59fa81",
	[ALGORITHM_SHA3_384] =
	  "d0698ca8b7e95de2cf50f2e1235f4605a178cf41e1b582128ff2e2bcdbad6166"
	  "5cd1064ebb2c350acdb806d63f711ed8",
	[ALGORITHM_SHA3_512] =
	  "5a2579e04d14f237802922f8cbe47bcbd98bf2124dcd79b83f9250d8b5f082da"
	  "995f3d72f3288873628cef5df802b32505ff4c6fd06bd5ae3f29abdcf3c8f7b1",
	[ALGORITHM_MD5] = "7874d3c13d4ed33f057def947e0621ef",
	[ALGORITHM_SM3] =
	  "b14db1f539abd7f43d9f103ab4a13840ddeae02bc2dbce143b734c874f020486",
};

#define CHECK_DIGEST(_name, _id) do { \
	u8 out[64]; \
\
	assert_int_equal(BY_ID(digest_##_name)(data, sizeof(data), out), 0); \
	is(out, digest_of_data[_id]); \
	memset(out, 0x5a, sizeof(out)); \
	assert_int_equal(BY_ID(hash_##_name)(data, sizeof(data), out), 0); \
	is(out, digest_of_data[_id]); \
	untouched(out, sizeof(out), strlen(digest_of_data[_id]) / 2); \
	checked++; \
} while (0)

static void
test_digest_by_name(void **state)
{
	unsigned int checked = 0;

	(void)state;
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	CHECK_DIGEST(sha1_160, ALGORITHM_SHA1_160);
	{
		u8 out[20];

		static_sha1_160(data, sizeof(data), out);
		is(out, digest_of_data[ALGORITHM_SHA1_160]);
	}
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	{
		u8 out[32];

		static_sha2_256(data, sizeof(data), out);
		is(out, digest_of_data[ALGORITHM_SHA2_256]);
	}
	CHECK_DIGEST(sha2_224, ALGORITHM_SHA2_224);
	CHECK_DIGEST(sha2_256, ALGORITHM_SHA2_256);
	CHECK_DIGEST(sha2_384, ALGORITHM_SHA2_384);
	CHECK_DIGEST(sha2_512, ALGORITHM_SHA2_512);
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	{
		u8 out[32];

		static_sha3_256(data, sizeof(data), out);
		is(out, digest_of_data[ALGORITHM_SHA3_256]);
	}
	CHECK_DIGEST(sha3_224, ALGORITHM_SHA3_224);
	CHECK_DIGEST(sha3_256, ALGORITHM_SHA3_256);
	CHECK_DIGEST(sha3_384, ALGORITHM_SHA3_384);
	CHECK_DIGEST(sha3_512, ALGORITHM_SHA3_512);
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	CHECK_DIGEST(md5, ALGORITHM_MD5);
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	CHECK_DIGEST(sm3, ALGORITHM_SM3);
#endif
	if (!checked)
		skip();
}

/*
 * Every id there is, and some there are not. What the build has computes;
 * the rest is refused where nothing can be loaded, and here, where nothing
 * was.
 */
static void
test_digest_by_id(void **state)
{
	const struct digest_algorithm *algo;
	unsigned int id;
	u8 out[64];

	(void)state;
	for (id = 0; id < ALGORITHM_DIGEST_LAST + 3; id++) {
		int have = digest_available((enum algorithm_digest)id);

		memset(out, 0x5a, sizeof(out));
		assert_int_equal(digest_by_id(id, data, sizeof(data), out),
		                 have ? 0 : -1);
		if (have)
			is(out, digest_of_data[id]);
		else
			assert_int_equal(out[0], 0x5a);

		memset(out, 0x5a, sizeof(out));
		assert_int_equal(hash_by_id(id, data, sizeof(data), out),
		                 have ? 0 : -1);
		if (have)
			is(out, digest_of_data[id]);
		untouched(out, sizeof(out),
		          have ? strlen(digest_of_data[id]) / 2 : 0);

		memset(out, 0x5a, sizeof(out));
		assert_int_equal(parts_by_id(id, data, sizeof(data), out),
		                 have ? 0 : -1);
		if (have)
			is(out, digest_of_data[id]);
		untouched(out, sizeof(out),
		          have ? strlen(digest_of_data[id]) / 2 : 0);

		algo = crypto_digest_by_id(id);
		assert_int_equal(algo != NULL, have);
		if (!algo)
			continue;
		assert_int_equal(algo->id, id);
		assert_int_equal(algo->msg_size,
		                 strlen(digest_of_data[id]) / 2);
		assert_ptr_equal(crypto_digest_get(id), algo);
		crypto_digest_put((struct digest_algorithm *)algo);
#ifndef CONFIG_MODULES
		/* there is nothing in it to call */
		assert_null(algo->hash);
		assert_null(algo->init);
#endif
	}
}

/*
 * What is built over a digest, by its id, against the RFC that defines it
 * written out over crypto_digest_hash(): an id that is bound to another
 * digest's function does not agree with it.
 */
static const struct over {
	unsigned int digest, size, block, hmac, hkdf, prf;
} overs[] = {
	{ ALGORITHM_SHA1_160, 20, 64, HMAC_SHA1, HKDF_SHA1, PRF_SHA1 },
	{ ALGORITHM_SHA2_224, 28, 64, HMAC_SHA224, HKDF_SHA224, PRF_SHA224 },
	{ ALGORITHM_SHA2_256, 32, 64, HMAC_SHA256, HKDF_SHA256, PRF_SHA256 },
	{ ALGORITHM_SHA2_384, 48, 128, HMAC_SHA384, HKDF_SHA384, PRF_SHA384 },
	{ ALGORITHM_SHA2_512, 64, 128, HMAC_SHA512, HKDF_SHA512, PRF_SHA512 },
	{ ALGORITHM_SHA3_224, 28, 144, HMAC_SHA3_224, HKDF_SHA3_224,
	  PRF_SHA3_224 },
	{ ALGORITHM_SHA3_256, 32, 136, HMAC_SHA3_256, HKDF_SHA3_256,
	  PRF_SHA3_256 },
	{ ALGORITHM_SHA3_384, 48, 104, HMAC_SHA3_384, HKDF_SHA3_384,
	  PRF_SHA3_384 },
	{ ALGORITHM_SHA3_512, 64, 72, HMAC_SHA3_512, HKDF_SHA3_512,
	  PRF_SHA3_512 },
	{ ALGORITHM_MD5, 16, 64, HMAC_MD5, HKDF_NONE, PRF_NONE },
	{ ALGORITHM_SM3, 32, 64, HMAC_SM3, HKDF_SM3, PRF_SM3 },
};

/* RFC 2104, for a key no longer than a block */
static void
rfc_hmac(const struct over *o, const u8 *key, unsigned int key_len,
         const u8 *in, unsigned int len, u8 *out)
{
	u8 inner[144 + sizeof(data)], outer[144 + 64];
	unsigned int i;

	assert_true(key_len <= o->block && len <= sizeof(data));
	for (i = 0; i < o->block; i++) {
		inner[i] = (i < key_len ? key[i] : 0) ^ 0x36;
		outer[i] = (i < key_len ? key[i] : 0) ^ 0x5c;
	}
	memcpy(inner + o->block, in, len);
	assert_int_equal(hash_by_id(o->digest, inner, o->block + len,
	                            outer + o->block), 0);
	assert_int_equal(hash_by_id(o->digest, outer, o->block + o->size, out),
	                 0);
}

/* RFC 5869 2.3: T(n) = HMAC(prk, T(n - 1) | info | n) */
static void
rfc_expand(const struct over *o, const u8 *prk, const u8 *info, u8 *out,
           unsigned int len)
{
	u8 t[64 + 10 + 1], mac[64];
	unsigned int at, had = 0;
	u8 n = 1;

	for (at = 0; at < len; at += o->size, n++, had = o->size) {
		memcpy(t + had, info, 10);
		t[had + 10] = n;
		rfc_hmac(o, prk, o->size, t, had + 11, mac);
		memcpy(t, mac, o->size);
		memcpy(out + at, mac, len - at < o->size ? len - at : o->size);
	}
}

/* RFC 5246 5: P_hash(secret, seed1 + seed2) */
static void
rfc_prf(const struct over *o, const u8 *secret, unsigned int secret_len,
        const u8 *seed1, const u8 *seed2, u8 *out, unsigned int len)
{
	u8 a[64 + 77], mac[64];
	unsigned int at;

	memcpy(a + 64, seed1, 13);
	memcpy(a + 64 + 13, seed2, 64);
	rfc_hmac(o, secret, secret_len, a + 64, 77, mac);		/* A(1) */
	for (at = 0; at < len; at += o->size) {
		u8 *p = a + 64 - o->size, block[64];

		memcpy(p, mac, o->size);
		rfc_hmac(o, secret, secret_len, p, o->size + 77, block);
		memcpy(out + at, block, len - at < o->size ? len - at : o->size);
		rfc_hmac(o, secret, secret_len, p, o->size, block);
		memcpy(mac, block, o->size);
	}
}

static void
test_over_digest_by_id(void **state)
{
	const u8 *salt = data + 40, *info = data + 70, *ikm = data;
	const u8 *seed1 = data + 60, *seed2 = data + 100;
	unsigned int i, checked = 0;
	u8 want[200], got[200], prk[64];

	(void)state;
	assert_null(crypto_hmac_by_id(HMAC_NONE));
	assert_null(crypto_hkdf_by_id(HKDF_NONE));
	assert_null(crypto_prf_by_id(PRF_NONE));
	for (i = 0; i < sizeof(overs) / sizeof(*overs); i++) {
		const struct over *o = &overs[i];
		const struct hmac_algorithm *hmac = crypto_hmac_by_id(o->hmac);
		const struct hkdf_algorithm *hkdf = crypto_hkdf_by_id(o->hkdf);
		const struct prf_algorithm *prf = crypto_prf_by_id(o->prf);

		if (hmac) {
			assert_int_equal(hmac->id, o->hmac);
			assert_int_equal(hmac->mac_size, o->size);
			assert_int_equal(hmac->blk_size, o->block);
		}
		if (hkdf) {
			assert_int_equal(hkdf->id, o->hkdf);
			assert_int_equal(hkdf->prk_size, o->size);
			assert_int_equal(hkdf->max_output_size, 255 * o->size);
		}
		if (prf) {
			assert_int_equal(prf->id, o->prf);
			assert_int_equal(prf->msg_size, o->size);
		}
#ifndef CONFIG_MODULES
		/* there is nothing in it to call */
		assert_true(!hmac || (!hmac->hmac && !hmac->init));
		assert_true(!hkdf || !hkdf->hkdf);
		assert_true(!prf || !prf->derive);
#endif
		memset(got, 0x5a, sizeof(got));
		if (!hmac_by_id(o->hmac, data, 32, data, sizeof(data), got,
		                o->size)) {
			rfc_hmac(o, data, 32, data, sizeof(data), want);
			assert_memory_equal(got, want, o->size);
			checked++;
		} else {
			assert_null(hmac);
		}
		assert_int_equal(got[o->size], 0x5a);
		memset(got, 0x5a, sizeof(got));
		if (hmac) {
			assert_int_equal(hmac_parts(o->hmac, data, 32, data,
			                            sizeof(data), got, o->size),
			                 0);
			assert_memory_equal(got, want, o->size);
		} else {
			assert_int_equal(hmac_parts(o->hmac, data, 32, data,
			                            sizeof(data), got, o->size),
			                 -1);
			assert_int_equal(got[0], 0x5a);
		}
		assert_int_equal(got[o->size], 0x5a);

		assert_int_equal(hkdf != NULL,
		                 !hkdf_by_id(o->hkdf, got, 16, ikm, salt,
		                             info));
		assert_int_equal(prf != NULL,
		                 !prf_by_id(o->prf, got, 16, data, seed1,
		                            seed2));
		memset(got, 0x5a, sizeof(got));
		if (!hkdf_by_id(o->hkdf, got, 150, ikm, salt, info)) {
			rfc_hmac(o, salt, 20, ikm, 32, prk);
			rfc_expand(o, prk, info, want, 150);
			assert_memory_equal(got, want, 150);
			assert_int_equal(extract_by_id(o->hkdf, got, o->size,
			                               salt, ikm), 0);
			assert_memory_equal(got, prk, o->size);
			assert_int_equal(expand_by_id(o->hkdf, got, 150, prk,
			                              o->size, info), 0);
			assert_memory_equal(got, want, 150);
			/* 255 blocks is all there is, and no more is said so */
			assert_int_equal(expand_by_id(o->hkdf, got,
			                              255 * o->size + 1, prk,
			                              o->size, info), -1);
			assert_memory_equal(got, want, 150);
			checked++;
		} else {
			assert_int_equal(extract_by_id(o->hkdf, got, o->size,
			                               salt, ikm), -1);
			assert_int_equal(expand_by_id(o->hkdf, got, 150, prk,
			                              o->size, info), -1);
			assert_int_equal(got[0], 0x5a);
		}
		assert_int_equal(got[150], 0x5a);

		memset(got, 0x5a, sizeof(got));
		if (!prf_by_id(o->prf, got, 150, data, seed1, seed2)) {
			rfc_prf(o, data, 48, seed1, seed2, want, 150);
			assert_memory_equal(got, want, 150);
			checked++;
		}
		assert_int_equal(got[150], 0x5a);
	}

	/* RFC 2246 5: P_MD5 of half the secret over P_SHA1 of the other */
	if (!prf_by_id(PRF_TLS1, got, 150, data, seed1, seed2) &&
	    digest_available(ALGORITHM_MD5)) {
		u8 sha1[150];

		rfc_prf(&overs[9], data, 24, seed1, seed2, want, 150);
		rfc_prf(&overs[0], data + 24, 24, seed1, seed2, sha1, 150);
		for (i = 0; i < 150; i++)
			want[i] ^= sha1[i];
		assert_memory_equal(got, want, 150);
		checked++;
	}

	/* no id, and ids there are not */
	memset(got, 0x5a, sizeof(got));
	assert_int_equal(hmac_by_id(HMAC_NONE, data, 32, data, 9, got, 16), -1);
	assert_int_equal(hmac_by_id(HMAC_LAST, data, 32, data, 9, got, 16), -1);
	assert_int_equal(hkdf_by_id(HKDF_NONE, got, 16, ikm, salt, info), -1);
	assert_int_equal(hkdf_by_id(HKDF_LAST, got, 16, ikm, salt, info), -1);
	assert_int_equal(prf_by_id(PRF_NONE, got, 16, data, seed1, seed2), -1);
	assert_int_equal(prf_by_id(PRF_LAST, got, 16, data, seed1, seed2), -1);
	assert_int_equal(got[0], 0x5a);

	/* what the build has by name it has by id */
#ifdef HAVE_HMAC_SHA2_BUILT_IN
	assert_int_equal(hmac_id_sha256(data, data, 1000, got), 0);
	static_hmac_sha256(data, 32, data, 1000, want);
	assert_memory_equal(got, want, 32);
#endif
#ifdef HAVE_HKDF_SHA2_BUILT_IN
	assert_int_equal(hkdf_id_sha256(got, 80, ikm, salt, info), 0);
	assert_int_equal(static_hkdf_sha256(want, 80, ikm, salt, info), 0);
	assert_memory_equal(got, want, 80);
#endif
#ifdef HAVE_PRF_SHA2_BUILT_IN
	{
		static struct prf_context c;

		assert_int_equal(prf_id_sha256(&c, got, 80, data, seed1,
		                                      seed2), 0);
		static_prf_sha256(want, 80, data, seed1, seed2);
		assert_memory_equal(got, want, 80);
	}
#endif
	if (!checked)
		skip();
}

static void
test_over_digest(void **state)
{
	unsigned int checked = 0;
	u8 out[80];

	(void)state;
	(void)out;
#ifdef HAVE_HMAC_SHA2_BUILT_IN
	static_hmac_sha256(data, 32, data, sizeof(data), out);
	is(out, "e44b5e16b2fc7f6c98e2dd448d25ffcc"
	        "48bd7bdfa8ab7e61c0a3a4a0a26b910b");
	checked++;
#endif
#ifdef HAVE_HKDF_SHA2_BUILT_IN
	assert_int_equal(static_hkdf_sha256(out, 80, data, data + 40,
	                                    data + 70), 0);
	is(out,
	   "0b2eba480bf39a3c61204fedad3ef784c53b6507bfd66435a9dce1349bf43c81"
	   "8e8ca3d10d1af9939c8803bd3e137aa019d7bcea203693b0188815d2ea582144"
	   "df998fabf8808dec82a21cd28ee7df5f");
	checked++;
#endif
#ifdef HAVE_PRF_SHA2_BUILT_IN
	static_prf_sha256(out, 80, data, data + 60, data + 100);
	is(out,
	   "443699544c46b78202f9bc37fdbff956af893b045c6e8e1a4e2b8ee8eba2d3f4"
	   "c70dba4f5759bba18d614e1309fab1de3ee1bb84c44180063eae0e73ad999204"
	   "d928c6b4d320ee9f95cd41a8d3d5425c");
	checked++;
#endif
	if (!checked)
		skip();
}

static void
test_cipher(void **state)
{
	(void)state;
#ifdef HAVE_CIPHER_AES_BUILT_IN
	{
		u8 out[64 + 16], back[64 + 16];

		assert_int_equal(static_aes_gcm(out, back, data, 64, data + 100,
		                                data + 200), 0);
		assert_memory_equal(back, data, 64);
		assert_memory_not_equal(out, data, 64);
#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
		/* and a tag that is not the one is refused, by the same code */
		out[70] ^= 1;
		assert_int_not_equal(aes_gcm_decrypt(back, out, 80, data + 100,
		                                     16, data + 200, 12), 0);
#endif
	}
#else
	skip();
#endif
}

#include "cipher/by-id.h"

#define CHECK_STATIC_CIPHER(_name, _key_len, _iv_len, _aad_len, _tag) do { \
	u8 out[64 + 17], back[64 + 17]; \
\
	memset(back, 0, sizeof(back)); \
	out[64 + (_tag)] = 0x5a; \
	assert_int_equal(BY_ID(cipher_##_name)(data, _key_len, data + 40, \
	                                       _iv_len, data + 60, _aad_len, \
	                                       data, 64, out, back), 64); \
	assert_memory_equal(back, data, 64); \
	assert_memory_not_equal(out, data, 64); \
	assert_int_equal(out[64 + (_tag)], 0x5a); \
} while (0)

static void
test_cipher_by_id(void **state)
{
	unsigned int have = check_ciphers_by_id();

	(void)state;
	print_message("%u ciphers by id\n", have);
#ifdef HAVE_CIPHER_AES_BUILT_IN
	CHECK_STATIC_CIPHER(aes128_gcm, 16, 12, 13, 16);
	CHECK_STATIC_CIPHER(aes256_ccm, 32, 12, 13, 16);
	CHECK_STATIC_CIPHER(aes128_cbc, 16, 16, 0, 0);
	assert_true(have >= 8);
#endif
#ifdef HAVE_CIPHER_CHACHA20_BUILT_IN
	CHECK_STATIC_CIPHER(chacha20, 32, 12, 13, 16);
#endif
#ifdef HAVE_CIPHER_SM4_BUILT_IN
	CHECK_STATIC_CIPHER(sm4_gcm, 16, 12, 13, 16);
#endif
#ifdef HAVE_CIPHER_RC4_BUILT_IN
	CHECK_STATIC_CIPHER(rc4, 16, 0, 0, 0);
#endif
}

#if defined(CONFIG_CRYPTO_GROUP) || defined(CONFIG_MODULES)
static u8 share[SHARE_MAX], ours[80], theirs[80];

/*
 * An exchange by the probe, and again between the calls and the functions of
 * the entry itself: the two are one implementation.
 */
static void
exchanged(unsigned int id, unsigned int share_len)
{
	const struct group_algorithm *g = crypto_group_by_id(id);
	const struct group_algorithm *own = group_dh_built_in_by_id(id);
	static u8 priv[PRIV_MAX], pub[SHARE_MAX], again[80];
	unsigned int len;

	assert_non_null(g);
	len = g->shared_secret_size;
	assert_int_equal(crypto_group_response_size(g), share_len);
	/* what a hybrid is given of its curve is what the entry says */
	if (own) {
		assert_int_equal(own->id, g->id);
		assert_int_equal(own->category, g->category);
		assert_int_equal(own->private_key_size, g->private_key_size);
		assert_int_equal(own->public_key_size, g->public_key_size);
		assert_int_equal(own->shared_secret_size, len);
		assert_string_equal(own->name, g->name);
	}
	assert_memory_equal(ours, theirs, len);
	/* a secret, and not what was in the buffer */
	memset(again, 0, sizeof(again));
	assert_memory_not_equal(ours, again, len);

	/* the calls to the entry's own functions, and those to the calls */
	assert_int_equal(crypto_group_keygen(g, priv, pub), 0);
	assert_int_equal(g->encaps ?
	                 g->encaps(g, pub, g->public_key_size, share, theirs) :
	                 crypto_group_encaps(g, pub, g->public_key_size, share,
	                                     theirs), 0);
	assert_int_equal(crypto_group_derive(g, priv, share, share_len, ours),
	                 0);
	assert_memory_equal(ours, theirs, len);
	assert_int_equal(g->keygen(g, priv, pub), 0);
	assert_int_equal(crypto_group_encaps(g, pub, g->public_key_size, share,
	                                     theirs), 0);
	assert_int_equal(g->derive(g, priv, share, share_len, again), 0);
	assert_memory_equal(again, theirs, len);

	/* both sides in one probe, and no structure */
	memset(ours, 0, sizeof(ours));
	assert_int_equal(group_by_struct(g, share, ours, theirs), 0);
	assert_memory_equal(ours, theirs, len);
	assert_memory_not_equal(ours, again, len);
	assert_false(crypto_group_available(NULL));
	assert_int_equal(crypto_group_keygen(NULL, priv, pub), -1);
	assert_int_equal(crypto_group_derive(NULL, priv, share, share_len,
	                                     ours), -1);
	assert_int_equal(crypto_group_encaps(NULL, pub, 32, share, ours), -1);

	/* and a share of the wrong length is refused */
	assert_int_equal(crypto_group_derive(g, priv, share, share_len - 1,
	                                     ours), -1);
	assert_int_equal(crypto_group_encaps(g, pub, g->public_key_size + 1,
	                                     share, theirs), -1);
}

/* a hybrid is there with its curve, which may be one that is not loaded */
#define CHECK_GROUP(_probe, _id, _share_len) do { \
	memset(ours, 0, sizeof(ours)); \
	memset(theirs, 0xff, sizeof(theirs)); \
	if (crypto_group_available(crypto_group_by_id(_id))) { \
		assert_int_equal(_probe(share, ours, theirs), 0); \
		exchanged(_id, _share_len); \
		checked++; \
	} else { \
		assert_int_equal(_probe(share, ours, theirs), -1); \
	} \
} while (0)

static void
test_group_by_name(void **state)
{
	unsigned int checked = 0;

	(void)state;
#ifdef HAVE_GROUP_X25519_BUILT_IN
	{
		/* RFC 7748 section 6.1 */
		static const u8 a[32] = {
			0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
			0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
			0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
			0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
		};
		static const u8 b_pub[32] = {
			0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
			0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
			0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
			0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
		};
		u8 k[32];

		assert_int_equal(static_x25519(k, a, b_pub), 0);
		is(k, "4a5d9d5ba4ce2de1728e3bf480350f25"
		      "e07e21c947d19e3376f09b3c1e161742");
	}
	CHECK_GROUP(BY_ID(group_x25519), GROUP_X25519, 32);
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
	CHECK_GROUP(BY_ID(group_secp256r1), GROUP_SECP256R1, 65);
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
	CHECK_GROUP(BY_ID(group_secp384r1), GROUP_SECP384R1, 97);
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
	CHECK_GROUP(BY_ID(group_sm2), GROUP_CURVESM2, 65);
#endif
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	CHECK_GROUP(BY_ID(group_x25519mlkem768), GROUP_X25519MLKEM768, 1120);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	CHECK_GROUP(BY_ID(group_secp256r1mlkem768), GROUP_SECP256R1MLKEM768,
	            1153);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	CHECK_GROUP(BY_ID(group_secp384r1mlkem1024),
	            GROUP_SECP384R1MLKEM1024, 1665);
#endif
	if (!checked)
		skip();
}

static unsigned int nr_groups, nr_computing;

static int
each_group(struct group_algorithm *g)
{
	unsigned int share_len = crypto_group_response_size(g);
	int rc;

	if (crypto_group_by_id(g->id) != g)
		return 0;	/* passed over for another of its code point */
	memset(ours, 0, sizeof(ours));
	memset(theirs, 0xff, sizeof(theirs));
	rc = group_by_id(g->id, g->public_key_size, share_len, share, ours,
	                 theirs);
	/*
	 * The ones that compute and no more: the rest only has a name, or is
	 * a hybrid of a curve that would have to be loaded first.
	 */
	assert_int_equal(rc, crypto_group_available(g) ? 0 : -1);
	if (!g->keygen)
		assert_false(crypto_group_available(g));
#ifndef CONFIG_MODULES
	assert_int_equal(crypto_group_available(g), g->keygen != NULL);
#endif
	if (!rc) {
		exchanged(g->id, share_len);
		nr_computing++;
	}
	nr_groups++;
	return 0;
}

/* every group the registry has a name for, and a code point it has not */
static void
test_group_by_id(void **state)
{
	(void)state;
	crypto_group_enum(each_group);
	print_message("%u groups, %u of them computing\n", nr_groups,
	              nr_computing);
	assert_null(crypto_group_by_id(0));
	assert_null(crypto_group_by_id(0xffff));
	assert_int_equal(group_by_id(0xffff, 32, 32, share, ours, theirs), -1);
	if (!nr_groups)
		skip();
}
#else
static void
test_group_by_name(void **state)
{
	(void)state;
	skip();
}

static void
test_group_by_id(void **state)
{
	(void)state;
	skip();
}
#endif

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_digest_by_name),
		cmocka_unit_test(test_digest_by_id),
		cmocka_unit_test(test_over_digest),
		cmocka_unit_test(test_over_digest_by_id),
		cmocka_unit_test(test_cipher),
		cmocka_unit_test(test_cipher_by_id),
		cmocka_unit_test(test_group_by_name),
		cmocka_unit_test(test_group_by_id),
	};

	return cmocka_run_group_tests_name("static", tests, fill, NULL);
}
