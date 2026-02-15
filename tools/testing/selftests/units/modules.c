/*
 * The loadable modules, opened the way a host program opens them. This test is
 * the host: it exports the registration calls the modules import, loads each
 * one it finds in the build tree and checks every entry the module registers.
 *
 * An entry is held to a known answer, and where several backends offer the
 * same algorithm, to each other at every length: the first one seen sets the
 * reference. The expected values are those of Python's hashlib, hmac and
 * cryptography; SM2 is affine arithmetic in Python, checked on the NIST curves
 * against cryptography.
 *
 * Modules are linked by "make modules" and not by a plain make. Without any the
 * test is skipped, or fails if CRYPTO_TEST_MODULES is set in the environment.
 */
#include <dlfcn.h>
#include <ftw.h>
#include <stdio.h>
#include <unistd.h>

#include "cipher/registry.h"

#include <crypto/digest.h>
#include <crypto/ecc.h>
#include <crypto/hkdf.h>
#include <crypto/hmac.h>
#include <crypto/prf.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

#define NR(a) (sizeof(a) / sizeof((a)[0]))

struct want {
	unsigned int id;
	const char *hex;
};

/* data[i] = i * 7 + 1; the digests are of all 1000 bytes of it */
static u8 data[1000];

static const struct want want_digest[] = {
	{ ALGORITHM_SHA1_160,
	  "f50d11c8ae2b20fe2598e99a6a2cb859e302615c" },
	{ ALGORITHM_SHA2_224,
	  "f29deaba7538401ba78d6a6662541c471383958d8422ac14f8cbc7ac" },
	{ ALGORITHM_SHA2_256,
	  "095ecb62e30793ab4b954cd6a0586d0cc91f7ea5b1332694d8da780e98676d78" },
	{ ALGORITHM_SHA2_384,
	  "99c9fbd113c67535e7bf9477f22e2a23d183b767efb57bf4f239cb591d8ba50a"
	  "cf80764dfd9eeb2ed0f1aeb769955f74" },
	{ ALGORITHM_SHA2_512,
	  "76f1e766ac03deff8c614780dc1f26825ad762f92fbba09e2552cd70b2d63338"
	  "16e7edec5d8820e8460601ea18d55b4fb154528db99a0bf17670f15f74c82cb7" },
	{ ALGORITHM_SHA3_224,
	  "583cc0d0af52e7f93e83a23c4c9b62929d53dca54c5fee78f3058818" },
	{ ALGORITHM_SHA3_256,
	  "f52bb9a061de5033072addecb5d5087c4025b22d80f64829998ac8254f59fa81" },
	{ ALGORITHM_SHA3_384,
	  "d0698ca8b7e95de2cf50f2e1235f4605a178cf41e1b582128ff2e2bcdbad6166"
	  "5cd1064ebb2c350acdb806d63f711ed8" },
	{ ALGORITHM_SHA3_512,
	  "5a2579e04d14f237802922f8cbe47bcbd98bf2124dcd79b83f9250d8b5f082da"
	  "995f3d72f3288873628cef5df802b32505ff4c6fd06bd5ae3f29abdcf3c8f7b1" },
	{ ALGORITHM_MD5,
	  "7874d3c13d4ed33f057def947e0621ef" },
	{ ALGORITHM_SM3,
	  "b14db1f539abd7f43d9f103ab4a13840ddeae02bc2dbce143b734c874f020486" },
};

/* key data[0..32), message data[0..1000) */
static const struct want want_hmac[] = {
	{ HMAC_SHA1,
	  "44b785955b118f4bf979ef5b4d10ee9b2cac6e71" },
	{ HMAC_SHA224,
	  "510d282a54ac1385559db8b57ff06f61964af13d4353b4c2298a2120" },
	{ HMAC_SHA256,
	  "e44b5e16b2fc7f6c98e2dd448d25ffcc48bd7bdfa8ab7e61c0a3a4a0a26b910b" },
	{ HMAC_SHA384,
	  "acc1080f4fcf59558e2258cafb5d4ea84e336537c93e5b8fed11a5dc3fa915dd"
	  "e45dd6e354e79ee5e0ee819e393084d6" },
	{ HMAC_SHA512,
	  "be196db4da2a77209dbd11b228304bc7f34c2db84f565eb126cfaf2ef12263ef"
	  "6885fede1e400b49d62dc4c8df268a085c2df8b27f86138f114e56760650b41e" },
	{ HMAC_SHA3_224,
	  "bd92a4aedef0611186a6967a94b56be24820f988c5c3501255359b1d" },
	{ HMAC_SHA3_256,
	  "276057e751f7889aaf37ff2519e06f064ccf9432cb8b22a5b7ec9e7a2e04a2db" },
	{ HMAC_SHA3_384,
	  "341195cf6f216b59c55dc6b1c8ba96832811e343368b0b333e73179c9cf071d4"
	  "0dbbfe22d9b83bb17d7de37fd4bda2b0" },
	{ HMAC_SHA3_512,
	  "4bd61148d38151958954ba924dd7be772374828eeed79452a70038e9b227ad1e"
	  "faeafe182b445a2fbed3f345b552e1b816b039cccc01b87da206516e7959d6fe" },
	{ HMAC_MD5,
	  "858aa35ff8bf51f8cf2d4a230f248b64" },
	{ HMAC_SM3,
	  "04aea561b180d28716bf837d299ae31df6e7057891ec51d3a3821d648302b2e5" },
};

/* ikm data[0..32), salt data[40..60), info data[70..80) */
static const struct want want_hkdf[] = {
	{ HKDF_SHA1,
	  "fe3c561988e457e0675320f76e5042153267a0192867bb2ed9f5601759051bea"
	  "4a10301b3dff2f27bcc34e9375117d3699684f2123e7ce49385b56a688785e81"
	  "7f7a767c01079b7e2f1497cb0aff4ac2" },
	{ HKDF_SHA224,
	  "579ec5ba7f39bb13ed951fb9c460a9b16467fe762a76a4dd6c7c354e22532a59"
	  "d8b6ccafd1c6e07b2ab8da7cbf0780a8f7a1a27c045edbf9af629912ac60e22c"
	  "d890b407f08e233547c21f3e85a72f6f" },
	{ HKDF_SHA256,
	  "0b2eba480bf39a3c61204fedad3ef784c53b6507bfd66435a9dce1349bf43c81"
	  "8e8ca3d10d1af9939c8803bd3e137aa019d7bcea203693b0188815d2ea582144"
	  "df998fabf8808dec82a21cd28ee7df5f" },
	{ HKDF_SHA384,
	  "a1b16e1cd7c561ec016ad9bca0b5c2d426f48c4343b957b4691c43b96d16b52f"
	  "2e246befa75717259b31dc3b98f900d8041871e71fc17e7d8dd71a01589f1faa"
	  "c53f3596da7bd1ac2665f14a3657a4d3" },
	{ HKDF_SHA512,
	  "e03ed52e524da268feff95d0f53c3c63e4c5bed19f373497960da85291cbcf6e"
	  "ca08f5f8c0b44fdfdb5effccf3da309ffc04b4e44fac77b327e0ded6f247258f"
	  "4c81025486bdc090273545a1628ebe3d" },
	{ HKDF_SHA3_224,
	  "e4b1bf98cf888acffb2856c98ffade9b98d89c92a184df3a4115fdd0a6964f23"
	  "a2ca152d0fa955ff4c068edde5ab9af0db270cdda0e97162f804178f9a7a7cc0"
	  "4301206111d4ffe27405153f98cae0e3" },
	{ HKDF_SHA3_256,
	  "6c46cb15710cbec0cf2d8d8d508e4b07c2b195a086bb2cfe5f6a937d28b9262a"
	  "0b160bd8073cd820307a9d935d29db9d7b0c7a11693f8362f7e7a68374cb016b"
	  "9bb6083ca170f8b5bec7a0693685963b" },
	{ HKDF_SHA3_384,
	  "9a192a35761978e436c4e50d95d7575cee28139300c4556f5185b60a1e80275b"
	  "47511a65e80b647e6e58be9a3ce5e811c811ef809595c12fe1d849f14af8f4d7"
	  "bdab4ac7afb9a8b1a877bb8467e520e7" },
	{ HKDF_SHA3_512,
	  "3eaccba8ce51aa105b84f2167e300b976e601dadc460f13ad23096bbea5be6cd"
	  "bfe07a24bc33f3aa923a54703a1176b76bf2084c4ff42a57eba25b0b835af2da"
	  "581c08c1abdafe8ea5f8c5f275f4a40a" },
	{ HKDF_SM3,
	  "d25e52766094bc7966108b857296c86212a7e04e617a91d948cbc7fa68fbebb4"
	  "ff8ce2fd28a3511537ca8ea64b7d642294e366884e6b4c1ede79eea1bfbb5fe8"
	  "b90346c589465ea719bec88ea2006575" },
};

/* secret data[0..48), seeds data[60..73) and data[100..164) */
static const struct want want_prf[] = {
	{ PRF_SHA1,
	  "96710f9e283546952fcc49b6b0d530f2e15264af98c6664412642a05b6c65cef"
	  "fd6ee44c03dd0691f72ea108bae52e4d3353db2eb494920e35c209969d861be5"
	  "bed8459b89d9b964f6c2b98b3c738cf8" },
	{ PRF_SHA224,
	  "156594103c93b9222693ec8b6c3fdd142f66d214cda859751125009f68c7f5db"
	  "487e31f5a5e7f17ddea0055d243b94fde50f2dd7284fc4bccd488f5db3349cfa"
	  "4bdbfc65123040c872535fe5e7d93d4f" },
	{ PRF_SHA256,
	  "443699544c46b78202f9bc37fdbff956af893b045c6e8e1a4e2b8ee8eba2d3f4"
	  "c70dba4f5759bba18d614e1309fab1de3ee1bb84c44180063eae0e73ad999204"
	  "d928c6b4d320ee9f95cd41a8d3d5425c" },
	{ PRF_SHA384,
	  "235f8bd6866e87d182f36fb7eea5cc58ae2389e651b062c090a24b486e4b11c3"
	  "05664fac1d9961229f616f9a4bad58866781fa6eb606bb49f41abd183302e250"
	  "8b53d6f736ad22d613477555cff4c020" },
	{ PRF_SHA512,
	  "f49cf07ecc0a908aaf88914457557335c12a95d9f61d0754b5fc5bc38c03edd1"
	  "faa495c8e44a249f56cdc832d4a315aacac4e34e96c072d663238f6f8dd53345"
	  "e5d6e29d8e2595180a8207c180575942" },
	{ PRF_SHA3_224,
	  "374dcff2b348df841bd86235c266faa78b051cbc1986c7d7928a2ca9c906e04e"
	  "230e8d504b574052371b8c1238c6b46852b52885d75c833ca7d84d6d45e3d974"
	  "6e0117b46a39e3f5646e907c2254319f" },
	{ PRF_SHA3_256,
	  "ad222293250e49a68f44d8e366ce3c681a1fefd1fd18cc3f8a4f414d039dce1b"
	  "917f511d32f97b52329764f20827df5f8f1b0a433cab55fda1ae43933e04cfd2"
	  "827c48dd75f8ef8c873d0c7d6ebe5910" },
	{ PRF_SHA3_384,
	  "206d23fa6c13da94bc2cdf883c9baf846d2b046016710c1a116558b921b46fb1"
	  "543e780146b974a532c21f75996234d0fd89e17d41be2f66c4a2a8e2b8ace198"
	  "11bf1a9ace175043d498e0b5e87bb7e7" },
	{ PRF_SHA3_512,
	  "d7347c5ddffcdb1cdd1a6be50e1b93c4976ef732e92485fa0c5373947702d05b"
	  "8714f02a3bc4a4da2a1f79864f8760eaf18295633de29595acde54ee67350523"
	  "1af432576b9c638a8d7bf917ec874d8c" },
	{ PRF_SM3,
	  "7c7eeee5ad591246d1cf9de8e91f2f67c5de53a48e2ae96e48b5a3dec04df9a3"
	  "4b191b3c6ee8e922f5d3ff966ed98bc38f2c6fdc8a8bf5b3ca0c14f8a40bfba3"
	  "6fe64da6c439cbf0a8f0235bb7a1a461" },
	{ PRF_TLS1,
	  "0cab12c657c5a539fd6fc9bdce3e1baded39daa5160e4a984403adc4bd9adb5c"
	  "cf8efb79d6382816882080f36709268ea1e1f68d60232db8cb034cd2b70e2ba5"
	  "04b6bf01eae004fbcb9b917cb29f6ab6" },
};

static const struct {
	unsigned int id;
	const char *priv, *peer, *secret;
} want_group[] = {
	{ GROUP_X25519,
	  "080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1",
	  "f8de550c7578eaec0b1aad53dae99fd20b225169e6afbe2601dd0f03aaaa2866",
	  "f5eb122baed1e6a1840c02158ff96c86d6a646a3b4d3d983a712aa11fab1f45c" },
	{ GROUP_SECP256R1,
	  "04078b0e9215991ca023a72aae31b538bc3fc346ca4dd154d85bdf62e669ed70",
	  "04eece093080532e60c1958cd96b935244cef768427e0841eee8274a2d83bdcd"
	  "6b7cbd0271577a5e5bdacc05f5b147adf906bdedd310a1d39383381c12d72dbe"
	  "a4",
	  "df6c81a9e844d699891caa614e71ec1ccb8ed3b4b4cee6f15241565cf45d4295" },
	{ GROUP_SECP384R1,
	  "04078b0e9215991ca023a72aae31b538bc3fc346ca4dd154d85bdf62e669ed70"
	  "f477fb7e8205890c9013971a9e21a528",
	  "047e79608d8cff7c4a9b7f76373e621623dce31b67b97c9cdc84e0a8546ba0aa"
	  "fbc594d812a76a622c351085c2830c1790573e2e5683990f9dd690e0d57b561a"
	  "0bbca6e1a9f94bdc918fc9ff22a293dc544e372715a52404aaf91eb7b107e403"
	  "33",
	  "eacc183cbd58c34236112e843a90ded971eda11764a8940af7138ffdf43c9154"
	  "2ee20a11a2c33de33069bde1e2378003" },
	{ GROUP_CURVESM2,
	  "04078b0e9215991ca023a72aae31b538bc3fc346ca4dd154d85bdf62e669ed70",
	  "04bc7cdc1afde477b72698da50b487c30644b24bad94efa42ddd71e06130afaf"
	  "7032863f08b559da406607c78b7ee5d362a8c81d118be0ffa8a0444872435730"
	  "f8",
	  "879bb96fef225613756b4c2067184542c0522445100edbc609ae22a5b5036aa4" },
};


/* ---- the host's side --------------------------------------------------- */

#define REGISTRY(_type) \
static struct _type##_algorithm *_type##s[64]; \
static unsigned int nr_##_type; \
\
void \
crypto_##_type##_register(struct _type##_algorithm *a) \
{ \
	assert_true(nr_##_type < NR(_type##s)); \
	_type##s[nr_##_type++] = a; \
}

REGISTRY(digest)
REGISTRY(hmac)
REGISTRY(hkdf)
REGISTRY(prf)
REGISTRY(group)

/* which of the backends of a digest the key derivations are given */
static unsigned int backend;

struct digest_algorithm *
crypto_digest_by_id(unsigned int id)
{
	struct digest_algorithm *found = NULL;
	unsigned int i, n = 0;

	for (i = 0; i < nr_digest; i++)
		if (digests[i]->id == id && (!found || n <= backend)) {
			found = digests[i];
			n++;
		}
	return found;
}

/* what the hybrid groups compose their curve from: the first that computes */
struct group_algorithm *
crypto_group_by_id(unsigned int id)
{
	unsigned int i;

	for (i = 0; i < nr_group; i++)
		if (groups[i]->id == id && groups[i]->derive)
			return groups[i];
	return NULL;
}

/* ---- loading ----------------------------------------------------------- */

static char paths[128][1024];
static unsigned int nr_paths;

static int
collect_path(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
	size_t len = strlen(path);

	(void)st; (void)ftw;
	if (type == FTW_F && len > 3 && len < sizeof(paths[0]) &&
	    !strcmp(path + len - 3, ".so")) {
		assert_true(nr_paths < NR(paths));
		strcpy(paths[nr_paths++], path);
	}
	return 0;
}

/* loading is safe anywhere; running needs what the module was written for */
static int
runs_here(const char *path)
{
	if (strstr(path, "-null"))
		return 0;	/* computes nothing, by design */
#if defined(__x86_64__) || defined(__i386__)
	if (strstr(path, "-shani")) {
		unsigned int a, b = 0, c, d;

		return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 29 & 1);
	}
	if (strstr(path, "-avx2"))
		return __builtin_cpu_supports("avx2") &&
		       __builtin_cpu_supports("bmi2");
	if (strstr(path, "-avx"))
		return __builtin_cpu_supports("avx");
#endif
	return 1;
}

static void check_ciphers(const char *path);

static int
load_all(void **state)
{
	char root[1024];
	ssize_t n;
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(data); i++)
		data[i] = (u8)(i * 7 + 1);

	/* <objects>/tools/testing/selftests/units/test_modules */
	n = readlink("/proc/self/exe", root, sizeof(root) - 16);
	if (n < 0)
		return -1;
	root[n] = 0;
	for (i = 0; i < 5; i++) {
		char *slash = strrchr(root, '/');

		if (!slash)
			return -1;
		*slash = 0;
	}
	strcat(root, "/modules");
	nftw(root, collect_path, 16, FTW_PHYS);
	return 0;
}

static void
test_load(void **state)
{
	unsigned int i, before;

	(void)state;
	if (!nr_paths) {
		if (getenv("CRYPTO_TEST_MODULES"))
			fail_msg("no modules: run make modules");
		skip();
	}
	for (i = 0; i < nr_paths; i++) {
		if (!runs_here(paths[i])) {
			print_message("not for this CPU: %s\n", paths[i]);
			continue;
		}
		before = nr_digest + nr_hmac + nr_hkdf + nr_prf + nr_group;
		nr_registered = 0;
		if (!dlopen(paths[i], RTLD_NOW | RTLD_LOCAL))
			fail_msg("%s", dlerror());
		/* a module that registers nothing is of no use to a host */
		if (nr_digest + nr_hmac + nr_hkdf + nr_prf + nr_group +
		    nr_registered == before)
			fail_msg("%s registers nothing", paths[i]);
		check_ciphers(paths[i]);
	}
}

/* ---- checks ------------------------------------------------------------ */

static unsigned int
unhex(u8 *out, const char *hex)
{
	static const char digits[] = "0123456789abcdef";
	unsigned int n = 0;

	for (; hex[0]; hex += 2)
		out[n++] = (u8)((strchr(digits, hex[0]) - digits) << 4 |
		                (strchr(digits, hex[1]) - digits));
	return n;
}

static unsigned int
wanted(const struct want *w, unsigned int nr, unsigned int id, const char *name,
       u8 *out)
{
	unsigned int i;

	for (i = 0; i < nr; i++)
		if (w[i].id == id)
			return unhex(out, w[i].hex);
	fail_msg("no known answer for %s", name);
	return 0;
}

static void
same(const char *name, const char *desc, const u8 *got, const u8 *want,
     unsigned int len)
{
	if (memcmp(got, want, len))
		fail_msg("%s (%s): wrong output", name, desc ? desc : "");
}

#define SWEEP 1100	/* past where any backend changes its stride */

static void
test_digests(void **state)
{
	static u8 ref[ALGORITHM_DIGEST_LAST][SWEEP][64], in[SWEEP];
	static u8 have[ALGORITHM_DIGEST_LAST];
	unsigned int i, n;

	(void)state;
	if (!nr_digest)
		skip();
	for (i = 0; i < sizeof(in); i++)
		in[i] = (u8)(i * 13 + 5);
	for (i = 0; i < nr_digest; i++) {
		struct digest_algorithm *a = digests[i];
		struct digest d _align_max, e _align_max;
		u8 want[64], got[64];
		unsigned int len = wanted(want_digest, NR(want_digest), a->id,
		                          a->name, want);

		assert_int_equal(a->msg_size, len);
		assert_true(a->ctx_size <= sizeof(d.data));
		assert_non_null(a->copy);
		a->hash(data, sizeof(data), got);
		same(a->name, a->desc, got, want, len);

		/* the state survives .digest, and a copy goes its own way */
		a->init(&d);
		a->update(&d, data, 333);
		a->digest(&d, got);
		a->copy(&e, &d);
		a->update(&d, data, 77);
		a->update(&e, data + 333, sizeof(data) - 333);
		a->digest(&e, got);
		same(a->name, a->desc, got, want, len);

		for (n = 0; n < SWEEP; n++) {
			a->init(&d);
			a->update(&d, in, n / 3);
			a->update(&d, in + n / 3, n - n / 3);
			a->digest(&d, got);
			if (!have[a->id])
				memcpy(ref[a->id][n], got, len);
			same(a->name, a->desc, got, ref[a->id][n], len);
		}
		have[a->id] = 1;
	}
}

static void
test_hmacs(void **state)
{
	unsigned int i;

	(void)state;
	if (!nr_hmac || !nr_digest)
		skip();
	for (backend = 0; backend < 4; backend++)
	for (i = 0; i < nr_hmac; i++) {
		struct hmac_algorithm *a = hmacs[i];
		struct hmac_context c;
		u8 want[64], got[64];
		unsigned int len = wanted(want_hmac, NR(want_hmac), a->id,
		                          a->name, want);

		assert_int_equal(a->mac_size, len);
		assert_true(a->ctx_size <= sizeof(c.data));
		a->hmac(&c, data, 32, data, sizeof(data), got, len);
		same(a->name, "one shot", got, want, len);
		a->init(&c, data, 32);
		a->update(&c, data, 5);
		a->reinit(&c);
		a->update(&c, data, 333);
		a->update(&c, data + 333, sizeof(data) - 333);
		a->final(&c, got, len);
		same(a->name, "in parts", got, want, len);
	}
}

static void
test_hkdfs(void **state)
{
	unsigned int i;

	(void)state;
	if (!nr_hkdf || !nr_digest)
		skip();
	for (backend = 0; backend < 4; backend++)
	for (i = 0; i < nr_hkdf; i++) {
		struct hkdf_algorithm *a = hkdfs[i];
		u8 want[80], got[80], prk[64];
		unsigned int len = wanted(want_hkdf, NR(want_hkdf), a->id,
		                          a->name, want);

		assert_int_equal(a->hkdf(got, len, data, 32, data + 40, 20,
		                         data + 70, 10), 0);
		same(a->name, "one shot", got, want, len);
		memset(got, 0, sizeof(got));
		a->extract(prk, a->prk_size, data + 40, 20, data, 32);
		assert_int_equal(a->expand(got, len, prk, a->prk_size,
		                           data + 70, 10), 0);
		same(a->name, "in two steps", got, want, len);
	}
}

static void
test_prfs(void **state)
{
	static struct prf_context c;
	unsigned int i;

	(void)state;
	if (!nr_prf || !nr_digest)
		skip();
	for (backend = 0; backend < 4; backend++)
	for (i = 0; i < nr_prf; i++) {
		u8 want[80], got[80];
		unsigned int len = wanted(want_prf, NR(want_prf), prfs[i]->id,
		                          prfs[i]->name, want);

		assert_true(prfs[i]->ctx_size <= sizeof(c.data));
		prfs[i]->derive(&c, data, 48, data + 60, 13, data + 100, 64,
		                got, len);
		same(prfs[i]->name, prfs[i]->desc, got, want, len);
	}
}

static void
test_groups(void **state)
{
	unsigned int i, k, computing = 0;

	(void)state;
	for (i = 0; i < nr_group; i++) {
		struct group_algorithm *g = groups[i];
		u8 priv[48], peer[97], want[48], got[48], back[48];
		u8 pa[48], qa[97], pb[48], qb[97];

		if (!g->derive)
			continue;	/* identifies the group and no more */
		if (g->encaps)
			continue;	/* a KEM: test_hybrids */
		computing++;
		for (k = 0; k < NR(want_group); k++)
			if (want_group[k].id == g->id)
				break;
		if (k == NR(want_group))
			fail_msg("no known answer for %s", g->name);
		assert_int_equal(unhex(priv, want_group[k].priv),
		                 g->private_key_size);
		assert_int_equal(unhex(peer, want_group[k].peer),
		                 g->public_key_size);
		assert_int_equal(unhex(want, want_group[k].secret),
		                 g->shared_secret_size);
		assert_int_equal(g->derive(g, priv, peer, g->public_key_size,
		                           got), 0);
		same(g->name, g->desc, got, want, g->shared_secret_size);

		assert_int_equal(g->keygen(g, pa, qa), 0);
		assert_int_equal(g->keygen(g, pb, qb), 0);
		assert_int_equal(g->derive(g, pa, qb, g->public_key_size, got),
		                 0);
		assert_int_equal(g->derive(g, pb, qa, g->public_key_size, back),
		                 0);
		same(g->name, "agreement", got, back, g->shared_secret_size);
		assert_int_not_equal(g->derive(g, pa, qb,
		                               g->public_key_size - 1, got), 0);
	}
	if (!computing)
		skip();
}

/*
 * The ML-KEM hybrids, against themselves: their halves have known answers of
 * their own (ML-KEM in test_mlkem, the curves above). Client keygen, server
 * encaps, client derive; each hybrid whose curve module is loaded computes.
 */
static void
test_hybrids(void **state)
{
	static u8 priv[3216], cpub[1665], spub[1665];
	unsigned int i, computing = 0;
	u8 ss_c[80], ss_s[80];

	(void)state;
	for (i = 0; i < nr_group; i++) {
		struct group_algorithm *g = groups[i];
		unsigned int resp = crypto_group_response_size(g);

		if (!g->encaps)
			continue;
		assert_int_equal(g->category, GROUP_CAT_HYBRID);
		assert_true(g->private_key_size <= sizeof(priv));
		assert_true(g->public_key_size <= sizeof(cpub));
		assert_true(resp <= sizeof(spub));
		assert_true(g->shared_secret_size <= sizeof(ss_c));
		if (g->keygen(g, priv, cpub))
			continue;	/* its curve is not loaded */
		computing++;
		assert_int_equal(g->encaps(g, cpub, g->public_key_size, spub,
		                           ss_s), 0);
		assert_int_equal(g->derive(g, priv, spub, resp, ss_c), 0);
		same(g->name, "hybrid", ss_c, ss_s, g->shared_secret_size);
		spub[resp / 2] ^= 1;
		assert_int_equal(g->derive(g, priv, spub, resp, ss_c), 0);
		assert_memory_not_equal(ss_c, ss_s, g->shared_secret_size);
	}
	if (!computing)
		skip();
}

/* ---- ciphers, a module at a time --------------------------------------- */

/* the end of the output, which in every mode here hangs on all before it */
static struct {
	const char *name;
	u8 tail[SWEEP][16];
} cipher_ref[32];

static void
sweep_cipher(struct cipher_algorithm *a)
{
	static u8 in[SWEEP], out[SWEEP + 16], back[SWEEP + 16];
	unsigned int aead = a->type == C_TYPE_AEAD, step, len, n, r, fresh;
	struct cipher c;

	for (r = 0; cipher_ref[r].name; r++)
		if (!strcmp(cipher_ref[r].name, a->name))
			break;
	assert_true(r < NR(cipher_ref) - 1);
	fresh = !cipher_ref[r].name;
	cipher_ref[r].name = a->name;

	for (n = 0; n < SWEEP; n++)
		in[n] = (u8)(n * 13 + 5);
	step = aead || !a->iv_size ? 1 : a->block_size;
	for (len = step; len < SWEEP; len += step) {
		unsigned int want = len + (aead ? a->mac_size : 0);
		unsigned int tail = want < 16 ? want : 16;

		a->init(&c, rkey, a->key_size, riv, a->iv_size, NULL, 0);
		a->encrypt(&c, in, len, out, &n);
		assert_int_equal(n, want);
		if (fresh)
			memcpy(cipher_ref[r].tail[len], out + want - tail, tail);
		same(a->name, a->desc, out + want - tail,
		     cipher_ref[r].tail[len], tail);

		a->init(&c, rkey, a->key_size, riv, a->iv_size, NULL, 0);
		a->decrypt(&c, out, want, back, &n);
		assert_int_equal(n, len);
		same(a->name, "decrypted", back, in, len);
#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
		if (aead) {
			out[want - 1] ^= 1;
			a->decrypt(&c, out, want, back, &n);
			assert_int_equal(n, 0);
		}
#endif
	}
}

static void
check_ciphers(const char *path)
{
	unsigned int i;

	if (!nr_registered)
		return;
	print_message("%s\n", strrchr(path, '/') + 1);
	check_known_answers();
	for (i = 0; i < nr_registered; i++) {
		struct cipher_algorithm *a = registered[i];

		assert_true(a->ctx_size <= sizeof(struct cipher));
		if (a->type == C_TYPE_AEAD)
			check_aead(a->name);
		else if (a->iv_size)
			check_cbc(a->name);
		sweep_cipher(a);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_load),	/* and the ciphers */
		cmocka_unit_test(test_digests),
		cmocka_unit_test(test_hmacs),
		cmocka_unit_test(test_hkdfs),
		cmocka_unit_test(test_prfs),
		cmocka_unit_test(test_groups),
		cmocka_unit_test(test_hybrids),
	};

	return cmocka_run_group_tests_name("modules", tests, load_all, NULL);
}
