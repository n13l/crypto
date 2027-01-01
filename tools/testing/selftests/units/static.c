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

/*
 * The groups: one that is named, each of the build by a constant code point,
 * and any by a code point off the wire.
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
	u8 priv[PRIV_MAX], pub[SHARE_MAX]; \
\
	if (!group_available(_id) || group_keygen(_id, priv, pub)) \
		return -1; \
	if (group_encaps(_id, pub, _pub_len, share, theirs)) \
		return -1; \
	return group_derive(_id, priv, share, _share_len, ours); \
} while (0)

#define STATIC_GROUP(_name, _id, _pub_len, _share_len) \
int static_group_##_name(u8 *share, u8 *ours, u8 *theirs); \
PROBE int \
static_group_##_name(u8 *share, u8 *ours, u8 *theirs) \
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
 * A hybrid that is built in is called by name like the rest, and calls its
 * ML-KEM so. Its curve it calls by code point: the curve's own code where
 * that is built in too, and where it would have to be loaded, what the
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

#define group_by_id BY_ID(group_by_id)

int group_by_id(unsigned int id, unsigned int pub_len, unsigned int share_len,
                u8 *share, u8 *ours, u8 *theirs);
PROBE int
group_by_id(unsigned int id, unsigned int pub_len, unsigned int share_len,
            u8 *share, u8 *ours, u8 *theirs)
{
	EXCHANGE(id, pub_len, share_len);
}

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
	}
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
		/* and a tag that is not the one is refused, by the same code */
		out[70] ^= 1;
		assert_int_not_equal(aes_gcm_decrypt(back, out, 80, data + 100,
		                                     16, data + 200, 12), 0);
	}
#else
	skip();
#endif
}

#if defined(CONFIG_CRYPTO_GROUP) || defined(CONFIG_MODULES)
static u8 share[SHARE_MAX], ours[80], theirs[80];

/*
 * An exchange by the probe, and the same secret again from the entry the
 * registry has of that group: the two interfaces are one implementation.
 */
static void
exchanged(unsigned int id, unsigned int share_len)
{
	const struct group_algorithm *g = crypto_group_by_id(id);
	static u8 priv[PRIV_MAX], pub[SHARE_MAX], again[80];
	unsigned int len;

	assert_non_null(g);
	len = g->shared_secret_size;
	assert_int_equal(crypto_group_response_size(g), share_len);
	assert_memory_equal(ours, theirs, len);
	/* a secret, and not what was in the buffer */
	memset(again, 0, sizeof(again));
	assert_memory_not_equal(ours, again, len);

	/* named to the registry's, and the registry's to named */
	assert_int_equal(group_keygen(id, priv, pub), 0);
	assert_int_equal(crypto_group_encaps(g, pub, g->public_key_size,
	                                     share, theirs), 0);
	assert_int_equal(group_derive(id, priv, share, share_len, ours), 0);
	assert_memory_equal(ours, theirs, len);
	assert_int_equal(g->keygen(g, priv, pub), 0);
	assert_int_equal(group_encaps(id, pub, g->public_key_size, share,
	                              theirs), 0);
	assert_int_equal(g->derive(g, priv, share, share_len, again), 0);
	assert_memory_equal(again, theirs, len);

	/* and a share of the wrong length is refused by either */
	assert_int_equal(group_derive(id, priv, share, share_len - 1, ours),
	                 -1);
	assert_int_equal(group_encaps(id, pub, g->public_key_size + 1, share,
	                              theirs), -1);
}

/* a hybrid is there with its curve, which may be one that is not loaded */
#define CHECK_GROUP(_probe, _id, _share_len) do { \
	memset(ours, 0, sizeof(ours)); \
	memset(theirs, 0xff, sizeof(theirs)); \
	if (group_available(_id)) { \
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
	CHECK_GROUP(static_group_x25519, GROUP_X25519, 32);
#endif
#ifdef HAVE_GROUP_SECP256R1_BUILT_IN
	CHECK_GROUP(static_group_secp256r1, GROUP_SECP256R1, 65);
#endif
#ifdef HAVE_GROUP_SECP384R1_BUILT_IN
	CHECK_GROUP(static_group_secp384r1, GROUP_SECP384R1, 97);
#endif
#ifdef HAVE_GROUP_SM2_BUILT_IN
	CHECK_GROUP(static_group_sm2, GROUP_CURVESM2, 65);
#endif
#ifdef HAVE_GROUP_X25519MLKEM768_BUILT_IN
	CHECK_GROUP(static_group_x25519mlkem768, GROUP_X25519MLKEM768, 1120);
#endif
#ifdef HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN
	CHECK_GROUP(static_group_secp256r1mlkem768, GROUP_SECP256R1MLKEM768,
	            1153);
#endif
#ifdef HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN
	CHECK_GROUP(static_group_secp384r1mlkem1024,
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
	assert_int_equal(rc, group_available(g->id) ? 0 : -1);
	if (!g->keygen)
		assert_false(group_available(g->id));
#ifndef CONFIG_MODULES
	assert_int_equal(group_available(g->id), g->keygen != NULL);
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
	assert_false(group_available(0));
	assert_false(group_available(0xffff));
	assert_int_equal(group_by_id(0xffff, 32, 32, share, ours, theirs), -1);
	assert_int_equal(group_keygen(0xffff, share, share), -1);
	assert_int_equal(group_derive(0xffff, share, share, 32, ours), -1);
	assert_int_equal(group_encaps(0xffff, share, 32, share, ours), -1);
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
		cmocka_unit_test(test_cipher),
		cmocka_unit_test(test_group_by_name),
		cmocka_unit_test(test_group_by_id),
	};

	return cmocka_run_group_tests_name("static", tests, fill, NULL);
}
