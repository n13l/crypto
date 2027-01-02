/*
 * The loadable modules, loaded the way a host program loads them. This test
 * is the host: it links the library, whose registries the modules register
 * with (<crypto/module.h>), loads each module it finds in the build tree and
 * checks every entry the module registers. Then it takes them out again: what
 * unloading withdraws and what it refuses, what a lookup answers when a
 * built-in implementation and a loaded one are both there, and what is left
 * of a module when it is gone.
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
#include "cipher/by-id.h"

#include <crypto/digest.h>
#include <crypto/ecc.h>
#include <crypto/hkdf.h>
#include <crypto/hmac.h>
#include <crypto/module.h>
#include <crypto/prf.h>
#include <modules/registry.h>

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

/*
 * Every implementation a family has registered, built in and loaded, as the
 * registry enumerates it. The known-answer tests go over these.
 */
#define REGISTERED(_type) \
static struct _type##_algorithm *_type##s[CRYPTO_REGISTRY_SLOTS]; \
static unsigned int nr_##_type; \
\
static int \
collect_##_type(struct _type##_algorithm *a) \
{ \
	assert_true(nr_##_type < NR(_type##s)); \
	_type##s[nr_##_type++] = a; \
	return 0; \
} \
\
static unsigned int \
registered_##_type##s(void) \
{ \
	nr_##_type = 0; \
	crypto_##_type##_enum(collect_##_type); \
	return nr_##_type; \
}

REGISTERED(digest)
REGISTERED(hmac)
REGISTERED(hkdf)
REGISTERED(prf)
REGISTERED(group)
REGISTERED(cipher)

static unsigned int
registered_all(void)
{
	return registered_digests() + registered_hmacs() + registered_hkdfs() +
	       registered_prfs() + registered_groups() + registered_ciphers();
}

/*
 * Which implementation of a digest the key derivations run over: they ask
 * the registry for the best, so the one under test is made that, by a copy
 * of its entry that outranks every real one.
 */
static struct digest_algorithm preferred;

static int
prefer(struct digest_algorithm *a)
{
	if (!a->init)
		return 0;	/* names its digest and computes nothing */
	preferred = *a;
	preferred.priority = CRYPTO_PRIORITY_CPU + 1000;
	assert_int_equal(crypto_digest_register(&preferred), 0);
	assert_ptr_equal(crypto_digest_by_id(a->id), &preferred);
	return 1;
}

static void
prefer_none(int preferring)
{
	if (preferring)
		assert_int_equal(crypto_digest_unregister(&preferred), 0);
}

/* ---- loading ----------------------------------------------------------- */

static struct {
	char path[1024];
	struct crypto_module *mod;
	unsigned int order;	/* of loading, from 1 */
	unsigned int algorithms;
} modules[128];
static unsigned int nr_modules, nr_loaded;
/* modules this build has nothing to load under: an HMAC of no digest */
static unsigned int nr_without;
/* what was registered before anything was loaded: the built-in ones */
static unsigned int built_in;

static int
collect_path(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
	size_t len = strlen(path);

	(void)st; (void)ftw;
	if (type == FTW_F && len > 3 && len < sizeof(modules[0].path) &&
	    !strcmp(path + len - 3, ".so")) {
		assert_true(nr_modules < NR(modules));
		strcpy(modules[nr_modules++].path, path);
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
	/* as modules/digest/x86-cpu.h has it, asked of the compiler instead */
	if (strstr(path, "-shani")) {
		unsigned int a, b = 0, c, d;

		return __builtin_cpu_supports("ssse3") &&
		       __builtin_cpu_supports("sse4.1") &&
		       __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 29 & 1);
	}
	if (strstr(path, "-avx2"))
		return __builtin_cpu_supports("avx2") &&
		       __builtin_cpu_supports("bmi") &&
		       __builtin_cpu_supports("bmi2");
	if (strstr(path, "-avx"))
		return __builtin_cpu_supports("avx");
#endif
	return 1;
}

static const char *
base(const char *path)
{
	return strrchr(path, '/') + 1;
}

static int
mapped(const char *path)
{
	void *h = dlopen(path, RTLD_NOW | RTLD_NOLOAD);

	if (h)
		dlclose(h);
	return h != NULL;
}

static void check_ciphers(const char *path);

static int
find_modules(void **state)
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
	built_in = registered_all();
	return 0;
}

/*
 * Load what is not loaded, in as many passes as it takes: a module built
 * over a digest registers nothing until its digest is there, and the tree is
 * walked in no such order. Returns how many could not be loaded at all.
 */
static unsigned int
load_all(void (*loaded)(const char *path))
{
	unsigned int i, progress, left;
	int rc;

	do {
		progress = 0;
		left = 0;
		for (i = 0; i < nr_modules; i++) {
			if (modules[i].mod || !runs_here(modules[i].path))
				continue;
			rc = crypto_module_load(modules[i].path,
			                        &modules[i].mod);
			if (rc == -CRYPTO_E_EMPTY) {
				/* offered nothing, and is not left mapped */
				assert_null(modules[i].mod);
				assert_false(mapped(modules[i].path));
				left++;
				continue;
			}
			if (rc)
				fail_msg("%s: %d %s", modules[i].path, rc,
				         rc == -CRYPTO_E_LOAD ? dlerror() : "");
			assert_non_null(modules[i].mod);
			modules[i].order = ++nr_loaded;
			modules[i].algorithms =
				crypto_module_algorithms(modules[i].mod);
			assert_true(modules[i].algorithms > 0);
			progress++;
			if (loaded)
				loaded(modules[i].path);
		}
	} while (progress);
	return left;
}

/*
 * Unload what is loaded, last loaded first: what is built over a digest was
 * loaded after it and goes before it. Returns how many refused.
 */
static unsigned int
unload_all(void)
{
	unsigned int i, order, busy = 0;

	for (order = nr_loaded; order; order--)
		for (i = 0; i < nr_modules; i++) {
			if (!modules[i].mod || modules[i].order != order)
				continue;
			if (crypto_module_unload(modules[i].mod)) {
				busy++;
				continue;
			}
			modules[i].mod = NULL;
			modules[i].order = 0;
			/* gone: its code is not in the process any more */
			assert_false(mapped(modules[i].path));
		}
	if (!busy)
		nr_loaded = 0;
	return busy;
}

static void
test_load(void **state)
{
	unsigned int i, sum = 0;

	(void)state;
	if (!nr_modules) {
		if (getenv("CRYPTO_TEST_MODULES"))
			fail_msg("no modules: run make modules");
		skip();
	}
	/*
	 * Every one of them finds what it is built over, in some order. What
	 * is left is what the build has no digest for at all, built in or as
	 * a module: it loads when there is one, and not before.
	 */
	nr_without = load_all(check_ciphers);
	for (i = 0; i < nr_modules; i++) {
		if (!runs_here(modules[i].path)) {
			print_message("not for this CPU: %s\n",
			              modules[i].path);
			continue;
		}
		if (!modules[i].mod) {
			assert_true(strstr(modules[i].path, "/modules/hmac/") ||
			            strstr(modules[i].path, "/modules/hkdf/") ||
			            strstr(modules[i].path, "/modules/prf/"));
			print_message("no digest to load it over: %s\n",
			              modules[i].path);
			continue;
		}
		assert_true(mapped(modules[i].path));
		sum += modules[i].algorithms;
	}
	/* and what is registered is theirs and the built-in ones, no more */
	assert_int_equal(registered_all(), built_in + sum);
	registered_digests();
	registered_hmacs();
	registered_hkdfs();
	registered_prfs();
	registered_groups();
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
		memset(got, 0, sizeof(got));
		assert_int_equal(crypto_digest_hash(a, data, sizeof(data),
		                                    got), 0);
		same(a->name, "by its structure", got, want, len);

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
	unsigned int i, backend;
	int preferring;

	(void)state;
	if (!nr_hmac || !nr_digest)
		skip();
	for (backend = 0; backend <= nr_digest; backend++) {
	/* over each digest in turn, then over the registry's own choice */
	preferring = backend < nr_digest && prefer(digests[backend]);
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
		memset(got, 0, sizeof(got));
		assert_int_equal(crypto_hmac(a, data, 32, data,
		                             sizeof(data), got, len), 0);
		same(a->name, "by its structure", got, want, len);
		a->init(&c, data, 32);
		a->update(&c, data, 5);
		a->reinit(&c);
		a->update(&c, data, 333);
		a->update(&c, data + 333, sizeof(data) - 333);
		a->final(&c, got, len);
		same(a->name, "in parts", got, want, len);
		memset(got, 0, sizeof(got));
		assert_int_equal(hmac_init(&c, a, data, 32), 0);
		assert_int_equal(hmac_update(&c, data, 5), 0);
		assert_int_equal(hmac_reinit(&c), 0);
		assert_int_equal(hmac_update(&c, data, 333), 0);
		assert_int_equal(hmac_update(&c, data + 333,
		                             sizeof(data) - 333), 0);
		assert_int_equal(hmac_final(&c, got, len), 0);
		same(a->name, "by its structure in parts", got, want, len);
	}
	prefer_none(preferring);
	}
}

static void
test_hkdfs(void **state)
{
	unsigned int i, backend;
	int preferring;

	(void)state;
	if (!nr_hkdf || !nr_digest)
		skip();
	for (backend = 0; backend <= nr_digest; backend++) {
	preferring = backend < nr_digest && prefer(digests[backend]);
	for (i = 0; i < nr_hkdf; i++) {
		struct hkdf_algorithm *a = hkdfs[i];
		u8 want[80], got[80], prk[64];
		unsigned int prk_len = a->prk_size < sizeof(prk) ?
		                       a->prk_size : sizeof(prk);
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
		memset(got, 0, sizeof(got));
		assert_int_equal(crypto_hkdf(a, got, len, data, 32,
		                             data + 40, 20, data + 70, 10), 0);
		same(a->name, "by its structure", got, want, len);
		memset(got, 0, sizeof(got));
		memset(prk, 0, sizeof(prk));
		assert_int_equal(crypto_hkdf_extract(a, prk, prk_len,
		                                     data + 40, 20, data, 32),
		                 0);
		assert_int_equal(crypto_hkdf_expand(a, got, len, prk,
		                                    prk_len, data + 70, 10),
		                 0);
		same(a->name, "by its structure in two steps", got, want, len);
	}
	prefer_none(preferring);
	}
}

static void
test_prfs(void **state)
{
	static struct prf_context c;
	unsigned int i, backend;
	int preferring;

	(void)state;
	if (!nr_prf || !nr_digest)
		skip();
	for (backend = 0; backend <= nr_digest; backend++) {
	preferring = backend < nr_digest && prefer(digests[backend]);
	for (i = 0; i < nr_prf; i++) {
		u8 want[80], got[80];
		unsigned int len = wanted(want_prf, NR(want_prf), prfs[i]->id,
		                          prfs[i]->name, want);

		assert_true(prfs[i]->ctx_size <= sizeof(c.data));
		prfs[i]->derive(&c, data, 48, data + 60, 13, data + 100, 64,
		                got, len);
		same(prfs[i]->name, prfs[i]->desc, got, want, len);
		memset(got, 0, sizeof(got));
		assert_int_equal(crypto_prf(prfs[i], &c, data, 48,
		                            data + 60, 13, data + 100, 64, got,
		                            len), 0);
		same(prfs[i]->name, "by its structure", got, want, len);
	}
	prefer_none(preferring);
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
	char name[48];		/* a copy: the module's own goes with it */
	u8 tail[SWEEP][16];
} cipher_ref[32];

static void
sweep_cipher(struct cipher_algorithm *a)
{
	static u8 in[SWEEP], out[SWEEP + 16], back[SWEEP + 16];
	unsigned int aead = a->type == C_TYPE_AEAD, step, len, n, r, fresh;
	struct cipher c;

	for (r = 0; cipher_ref[r].name[0]; r++)
		if (!strcmp(cipher_ref[r].name, a->name))
			break;
	assert_true(r < NR(cipher_ref) - 1);
	fresh = !cipher_ref[r].name[0];
	assert_true(strlen(a->name) < sizeof(cipher_ref[r].name));
	strcpy(cipher_ref[r].name, a->name);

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

/*
 * The ciphers of the module that was just loaded: while nothing is unloaded
 * the registry enumerates in the order of registering, so they are the ones
 * past those seen before.
 */
static void
check_ciphers(const char *path)
{
	static unsigned int seen;
	unsigned int i;

	nr_registered = 0;
	for (i = seen; i < registered_ciphers(); i++)
		registered[nr_registered++] = ciphers[i];
	seen = nr_cipher;
	if (!nr_registered)
		return;
	print_message("%s\n", base(path));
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
	check_ciphers_by_id();
}

/* ---- coming and going -------------------------------------------------- */

/* which module an implementation is from: -1 for what is built in */
static int
module_of(const void *alg)
{
	Dl_info info;
	unsigned int i;

	if (!dladdr(alg, &info) || !info.dli_fname)
		return -1;
	for (i = 0; i < nr_modules; i++)
		if (!strcmp(info.dli_fname, modules[i].path))
			return (int)i;
	return -1;
}

static unsigned int
mapped_modules(void)
{
	unsigned int i, n = 0;

	for (i = 0; i < nr_modules; i++)
		n += mapped(modules[i].path);
	return n;
}

static void
load(unsigned int i)
{
	int rc = crypto_module_load(modules[i].path, &modules[i].mod);

	if (rc)
		fail_msg("%s: %d", modules[i].path, rc);
	modules[i].order = ++nr_loaded;
	assert_int_equal(crypto_module_algorithms(modules[i].mod),
	                 modules[i].algorithms);
}

static void
unload(unsigned int i)
{
	int rc = crypto_module_unload(modules[i].mod);

	if (rc)
		fail_msg("%s: %d", modules[i].path, rc);
	modules[i].mod = NULL;
	modules[i].order = 0;
	assert_false(mapped(modules[i].path));
}

/* the digest a module's name says it is, or is built over */
static unsigned int
digest_of(const char *path)
{
	const char *name = base(path);

	if (strstr(name, "sha1"))
		return ALGORITHM_SHA1_160;
	if (strstr(name, "sha2"))
		return ALGORITHM_SHA2_256;
	if (strstr(name, "sha3"))
		return ALGORITHM_SHA3_256;
	if (strstr(name, "md5"))
		return ALGORITHM_MD5;
	if (strstr(name, "sm3"))
		return ALGORITHM_SM3;
	return 0;
}

/* a digest module, as against one built over a digest */
static int
is_digest(const char *path)
{
	return strstr(path, "/modules/digest/") && runs_here(path);
}

static int
over_digest(const char *path)
{
	return (strstr(path, "/modules/hmac/") ||
	        strstr(path, "/modules/hkdf/") ||
	        strstr(path, "/modules/prf/")) && digest_of(path) &&
	       !strstr(path, "tls1");
}

static void
computes(struct digest_algorithm *a)
{
	u8 want[64], got[64];
	unsigned int len = wanted(want_digest, NR(want_digest), a->id,
	                          a->name, want);

	a->hash(data, sizeof(data), got);
	same(a->name, a->desc, got, want, len);
}

/* what the build itself has of a digest: what digest_init() is bound to */
static int
built_in_digest(unsigned int id)
{
	switch (id) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: return 1;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224:
	case ALGORITHM_SHA2_256:
	case ALGORITHM_SHA2_384:
	case ALGORITHM_SHA2_512: return 1;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: return 1;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      return 1;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      return 1;
#endif
	default: return 0;
	}
}

/* what the loader refuses, and that refusing leaves everything as it was */
static void
test_refused(void **state)
{
	struct crypto_module *m = (struct crypto_module *)state;
	unsigned int i, before = registered_all();

	if (!nr_loaded)
		skip();
	assert_int_equal(crypto_module_load(NULL, &m), -CRYPTO_E_INVALID);
	assert_null(m);
	assert_int_equal(crypto_module_load(modules[0].path, NULL),
	                 -CRYPTO_E_INVALID);
	m = (struct crypto_module *)state;
	assert_int_equal(crypto_module_load("/nowhere/sha1-generic.so", &m),
	                 -CRYPTO_E_LOAD);
	assert_null(m);
	assert_int_equal(crypto_module_unload(NULL), -CRYPTO_E_UNKNOWN);
	assert_int_equal(crypto_module_algorithms(NULL), 0);

	/*
	 * A module for a CPU that this is not has nothing to register here,
	 * and is told apart from one that does not load.
	 */
	for (i = 0; i < nr_modules; i++) {
		if (runs_here(modules[i].path) ||
		    strstr(modules[i].path, "-null"))
			continue;
		m = (struct crypto_module *)state;
		assert_int_equal(crypto_module_load(modules[i].path, &m),
		                 -CRYPTO_E_EMPTY);
		assert_null(m);
		assert_false(mapped(modules[i].path));
	}

	/* a module is loaded once: the second is told, and the first stays */
	for (i = 0; i < nr_modules; i++) {
		if (!modules[i].mod)
			continue;
		m = (struct crypto_module *)state;
		assert_int_equal(crypto_module_load(modules[i].path, &m),
		                 -CRYPTO_E_EXISTS);
		assert_null(m);
		assert_true(mapped(modules[i].path));
		assert_int_equal(crypto_module_algorithms(modules[i].mod),
		                 modules[i].algorithms);
	}
	assert_int_equal(registered_all(), before);
}

/*
 * What is held is not unloaded, and being refused changes nothing: the
 * module stays where it is, registered, and goes on computing. Once for
 * every get there is a put, and then it goes.
 */
static void
test_held(void **state)
{
	unsigned int i, n, tried = 0, before = registered_all();

	(void)state;
	registered_ciphers();
	for (n = 0; n < nr_cipher; n++) {
		struct cipher_algorithm *a = ciphers[n], *b, *c;
		unsigned int index = a->index;
		int at = module_of(a);

		if (at < 0 || crypto_cipher_by_id(index) != a)
			continue;
		i = (unsigned int)at;
		b = crypto_cipher_get(index);
		c = crypto_cipher_get(index);
		assert_ptr_equal(b, a);
		assert_ptr_equal(c, a);
		assert_int_equal(crypto_module_unload(modules[i].mod),
		                 -CRYPTO_E_BUSY);
		crypto_cipher_put(b);
		assert_int_equal(crypto_module_unload(modules[i].mod),
		                 -CRYPTO_E_BUSY);
		assert_true(mapped(modules[i].path));
		assert_int_equal(registered_all(), before);
		assert_ptr_equal(crypto_cipher_by_id(index), a);
		nr_registered = 0;
		registered[nr_registered++] = a;
		sweep_cipher(a);

		crypto_cipher_put(c);
		unload(i);
		assert_int_equal(registered_all(),
		                 before - modules[i].algorithms);
		/* the next best of that cipher answers now, if there is one */
		b = crypto_cipher_by_id(index);
		if (b)
			assert_int_not_equal(module_of(b), at);
		/* a put too many, of what is gone: nothing to count */
		crypto_cipher_put(c);
		load(i);
		assert_int_equal(registered_all(), before);
		tried++;
		/* loaded again it may be elsewhere: look again */
		registered_ciphers();
		n = 0;
		if (tried == 4)
			break;
	}
	if (!tried)
		skip();
}

/*
 * Everything out, last loaded first, and the program is as it was before
 * anything was loaded: the built-in algorithms registered and no others,
 * none of the modules' code mapped.
 */
static void
test_unload(void **state)
{
	unsigned int id;

	(void)state;
	if (!nr_loaded)
		skip();
	assert_int_equal(unload_all(), 0);
	assert_int_equal(registered_all(), built_in);
	assert_int_equal(mapped_modules(), 0);
	/* what is registered now is the program's own, and computes */
	for (id = 1; id < ALGORITHM_DIGEST_LAST; id++) {
		struct digest_algorithm *a = crypto_digest_by_id(id);
		struct digest d;
		u8 got[64];

		if (a) {
			assert_int_equal(module_of(a), -1);
			if (a->init)
				computes(a);
		}
		/* and with no module digest_init() has what is built in */
		assert_int_equal(digest_available(id), a && a->init);
		assert_int_equal(digest_init(&d, id), a && a->init ? 0 : -1);
		if (!a || !a->init) {
			assert_int_equal(digest_update(&d, data, 1), -1);
			assert_int_equal(digest_final(&d, got), -1);
		}
	}
}

/*
 * What is built over a digest waits for it. Without one it registers
 * nothing, which the loader answers by not keeping it; with one it holds
 * what it found, and that module is not unloaded under it.
 */
static void
test_needs_digest(void **state)
{
	unsigned int i, k, id, tried = 0;

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (i = 0; i < nr_modules; i++) {
		struct crypto_module *m = (struct crypto_module *)state;
		unsigned int first = nr_modules;

		if (!over_digest(modules[i].path))
			continue;
		id = digest_of(modules[i].path);
		if (crypto_digest_by_id(id))
			continue;	/* built in: test_built_in_and_loaded */
		for (k = 0; k < nr_modules; k++)
			if (first == nr_modules && is_digest(modules[k].path) &&
			    digest_of(modules[k].path) == id)
				first = k;
		if (first == nr_modules)
			continue;

		assert_int_equal(crypto_module_load(modules[i].path, &m),
		                 -CRYPTO_E_EMPTY);
		assert_null(m);
		assert_false(mapped(modules[i].path));
		assert_int_equal(registered_all(), built_in);

		load(first);
		load(i);
		/* held by what is built over it */
		assert_int_equal(crypto_module_unload(modules[first].mod),
		                 -CRYPTO_E_BUSY);
		assert_true(mapped(modules[first].path));
		assert_non_null(crypto_digest_by_id(id));
		unload(i);
		unload(first);
		assert_int_equal(registered_all(), built_in);
		tried++;
	}
	if (!tried)
		skip();
}

/*
 * A digest that is built in, and a module of the same digest loaded beside
 * it: the case <crypto/module.h> is written around.
 *
 * The registry answers with the better of the two, so whoever dispatches gets
 * the module while it is loaded and the built-in one again when it is gone.
 * digest_init() was bound to the built-in one when this test was compiled,
 * and stays with it: it loads no pointer, and the context says so by not
 * having been given a module.
 */
static void
test_built_in_and_loaded(void **state)
{
	static struct digest_algorithm untouched;
	unsigned int i, n, tried = 0;

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (i = 0; i < nr_modules; i++) {
		unsigned int id = digest_of(modules[i].path);
		struct digest_algorithm *own, *best, *theirs = NULL;
		struct digest d, e;
		u8 want[64], got[64];
		unsigned int len;

		if (!is_digest(modules[i].path) || !id)
			continue;
		own = crypto_digest_by_id(id);
		if (!own || !own->init)
			continue;	/* no built-in one to be beside */
		assert_int_equal(module_of(own), -1);
		assert_true(built_in_digest(id));

		load(i);
		registered_digests();
		for (n = 0; n < nr_digest; n++)
			if (digests[n]->id == id &&
			    module_of(digests[n]) == (int)i)
				theirs = digests[n];
		assert_non_null(theirs);
		/* both are there, and both compute */
		computes(own);
		computes(theirs);
		/* the better answers, and of two as good the one loaded */
		best = crypto_digest_by_id(id);
		assert_ptr_equal(best, theirs->priority >= own->priority ?
		                       theirs : own);
		print_message("%s: %s (%u) beside the built-in %s (%u): "
		              "a lookup is answered with %s\n",
		              base(modules[i].path), theirs->desc,
		              theirs->priority, own->desc, own->priority,
		              best == theirs ? "the module" : "the built-in");

		/* digest_init() is the built-in code, whatever is loaded */
		d.module = &untouched;
		assert_int_equal(digest_init(&d, id), 0);
		assert_ptr_equal(d.module, &untouched);
		assert_int_equal(digest_update(&d, data, 333), 0);
		assert_int_equal(digest_update(&d, data + 333,
		                               sizeof(data) - 333), 0);
		assert_int_equal(digest_final(&d, got), 0);
		assert_ptr_equal(d.module, &untouched);
		len = wanted(want_digest, NR(want_digest), id, own->name,
		             want);
		same(own->name, "digest_init()", got, want, len);

		/* and by the structure it is the one that is given, two at
		 * once of one id */
		assert_int_equal(own->built_in, 1);
		assert_int_equal(theirs->built_in, 0);
		assert_int_equal(crypto_digest_init(&d, own), 0);
		assert_int_equal(crypto_digest_init(&e, theirs), 0);
		assert_null(d.module);
		assert_ptr_equal(e.module, theirs);
		assert_int_equal(digest_update(&d, data, 333), 0);
		assert_int_equal(digest_update(&e, data, 444), 0);
		assert_int_equal(digest_update(&d, data + 333,
		                               sizeof(data) - 333), 0);
		assert_int_equal(digest_update(&e, data + 444,
		                               sizeof(data) - 444), 0);
		assert_int_equal(digest_final(&d, got), 0);
		same(own->name, "the built-in one's", got, want, len);
		assert_int_equal(digest_final(&e, got), 0);
		same(own->name, "the module's", got, want, len);
		memset(got, 0, sizeof(got));
		assert_int_equal(crypto_digest_hash(theirs, data, sizeof(data),
		                                    got), 0);
		same(own->name, "the module's hash", got, want, len);

		/* gone, and the built-in one is the answer again */
		unload(i);
		assert_ptr_equal(crypto_digest_by_id(id), own);
		assert_int_equal(registered_all(), built_in);
		tried++;
	}
	if (!tried)
		skip();
}

/* the hybrid that is made with a curve, or 0 */
static unsigned int
hybrid_of(unsigned int curve)
{
	switch (curve) {
	case GROUP_X25519:    return GROUP_X25519MLKEM768;
	case GROUP_SECP256R1: return GROUP_SECP256R1MLKEM768;
	case GROUP_SECP384R1: return GROUP_SECP384R1MLKEM1024;
	default:              return 0;
	}
}

/* one exchange with what the lookup answers, both sides: 0 if they came to one secret */
static int
exchange(unsigned int id)
{
	static u8 priv[3216], pub[1665], share[1665];
	const struct group_algorithm *g = crypto_group_by_id(id);
	u8 ours[80], theirs[80];

	if (crypto_group_keygen(g, priv, pub) ||
	    crypto_group_encaps(g, pub, g->public_key_size, share, theirs) ||
	    crypto_group_derive(g, priv, share, crypto_group_response_size(g),
	                        ours))
		return -1;
	return memcmp(ours, theirs, g->shared_secret_size) ? 1 : 0;
}

/*
 * The same of the groups. A module's computes through its structure, beside the
 * build's own where the build has the group too, and is gone with the module.
 * A hybrid that is built in over a curve that is not computes while the curve
 * is loaded.
 */
static void
test_groups_built_in_and_loaded(void **state)
{
	static u8 priv[GROUP_DH_PRIVATE_MAX], pub[200], share[200];
	unsigned int i, n, tried = 0;
	u8 ours[80], theirs[80];

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (i = 0; i < nr_modules; i++) {
		struct group_algorithm *g = NULL, *own, *hybrid;
		unsigned int id, built, resp, len;

		if (!strstr(modules[i].path, "/modules/group/") ||
		    strstr(modules[i].path, "/hybrid/") ||
		    !runs_here(modules[i].path))
			continue;
		load(i);
		registered_groups();
		for (n = 0; n < nr_group; n++)
			if (module_of(groups[n]) == (int)i && groups[n]->keygen)
				g = groups[n];
		if (!g) {
			unload(i);	/* the names of groups, and no curve */
			continue;
		}
		id = g->id;
		resp = crypto_group_response_size(g);
		len = g->shared_secret_size;
		built = group_dh_built_in_by_id(id) != NULL;
		own = NULL;
		for (n = 0; n < nr_group; n++)
			if (groups[n]->id == id && module_of(groups[n]) < 0 &&
			    groups[n]->keygen)
				own = groups[n];
		assert_int_equal(built, own != NULL);
		/* the better answers a lookup, and of two as good the loaded */
		assert_ptr_equal(crypto_group_by_id(id),
		                 !own || g->priority >= own->priority ?
		                 g : own);
		assert_true(crypto_group_available(g));
		assert_true(crypto_group_available(crypto_group_by_id(id)));
		print_message("%s: %s (%u) %s\n", base(modules[i].path),
		              g->desc, g->priority, built ?
		              "beside the one that is built in" :
		              "and none built in");

		/* by the module's own structure, both sides */
		assert_int_equal(g->built_in, 0);
		assert_int_equal(crypto_group_keygen(g, priv, pub), 0);
		assert_int_equal(crypto_group_encaps(g, pub, g->public_key_size,
		                                     share, theirs), 0);
		assert_int_equal(crypto_group_derive(g, priv, share, resp,
		                                     ours), 0);
		same(g->name, "by its structure", ours, theirs, len);

		/* one side by the build's own, the other by the module's */
		if (own) {
			assert_int_equal(crypto_group_keygen(own, priv, pub),
			                 0);
			assert_int_equal(crypto_group_encaps(g, pub,
			                 g->public_key_size, share, theirs), 0);
			assert_int_equal(crypto_group_derive(own, priv, share,
			                 resp, ours), 0);
			same(g->name, g->desc, ours, theirs, len);
		}
		assert_int_equal(exchange(id), 0);

		/* a hybrid of the build, over this curve */
		hybrid = crypto_group_by_id(hybrid_of(id));
		if (hybrid && hybrid->keygen && module_of(hybrid) < 0) {
			assert_true(crypto_group_available(hybrid));
			assert_int_equal(exchange(hybrid->id), 0);
		}

		unload(i);
		assert_int_equal(registered_all(), built_in);
		/* gone: what is left is what the build has */
		assert_ptr_equal(crypto_group_by_id(id) &&
		                 crypto_group_by_id(id)->keygen ?
		                 crypto_group_by_id(id) : NULL, own);
		assert_int_equal(
			crypto_group_available(crypto_group_by_id(id)), built);
		assert_int_equal(exchange(id), built ? 0 : -1);
		hybrid = crypto_group_by_id(hybrid_of(id));
		if (hybrid && hybrid->keygen && module_of(hybrid) < 0) {
			assert_int_equal(crypto_group_available(hybrid),
			                 built);
			assert_int_equal(exchange(hybrid->id), built ? 0 : -1);
		}
		tried++;
	}
	if (!tried)
		skip();
}

/*
 * A digest that is not built in is reached through digest_init() all the
 * same, by the registry, and a context stays with the implementation that
 * began it: a better one that is loaded while it runs gets the next context
 * and not this one, whose state it could not read.
 */
static void
test_context(void **state)
{
	unsigned int id, i, n, tried = 0;

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (id = 1; id < ALGORITHM_DIGEST_LAST; id++) {
		struct digest_algorithm *first = NULL, *second, *found;
		struct digest d, e;
		u8 want[64], got[64];
		unsigned int len, lo = nr_modules, hi = nr_modules;
		unsigned int lo_priority = 0;

		if (crypto_digest_by_id(id))
			continue;
		assert_false(built_in_digest(id));
		assert_false(digest_available(id));

		/* two modules of it, the second at least as good */
		for (i = 0; i < nr_modules; i++) {
			if (!is_digest(modules[i].path))
				continue;
			load(i);
			found = crypto_digest_by_id(id);
			if (found && !found->init)
				found = NULL;
			if (found && module_of(found) == (int)i) {
				/* by value: the entry goes with its module */
				if (lo == nr_modules ||
				    found->priority < lo_priority) {
					hi = lo;
					lo = i;
					lo_priority = found->priority;
				} else if (hi == nr_modules) {
					hi = i;
				}
			}
			unload(i);
			if (lo != nr_modules && hi != nr_modules &&
			    hi != lo)
				break;
		}
		if (lo == nr_modules)
			continue;
		len = wanted(want_digest, NR(want_digest), id, "digest", want);

		load(lo);
		first = crypto_digest_by_id(id);
		assert_int_equal(module_of(first), (int)lo);
		assert_true(digest_available(id));
		assert_int_equal(digest_init(&d, id), 0);
		assert_ptr_equal(d.module, first);
		assert_int_equal(digest_update(&d, data, 333), 0);

		if (hi != nr_modules) {
			load(hi);
			second = crypto_digest_by_id(id);
			assert_int_equal(module_of(second), (int)hi);
			/* the next context is the newcomer's */
			assert_int_equal(digest_init(&e, id), 0);
			assert_ptr_equal(e.module, second);
			for (n = 0; n < sizeof(data); n += 100)
				assert_int_equal(digest_update(&e, data + n,
				                               100), 0);
			assert_int_equal(digest_final(&e, got), 0);
			same(second->name, second->desc, got, want, len);
		}
		/* and the one that was running runs on where it began */
		assert_ptr_equal(d.module, first);
		assert_int_equal(digest_update(&d, data + 333,
		                               sizeof(data) - 333), 0);
		assert_int_equal(digest_final(&d, got), 0);
		same(first->name, first->desc, got, want, len);

		if (hi != nr_modules)
			unload(hi);
		unload(lo);
		assert_false(digest_available(id));
		assert_int_equal(digest_init(&d, id), -1);
		assert_null(d.module);
		tried++;
	}
	assert_int_equal(registered_all(), built_in);
	if (!tried)
		skip();
}

static unsigned int began;

static void
begin(struct digest *d)
{
	(void)d;
	began++;
}

/*
 * An entry that names a digest and computes nothing (the null backends are
 * such) is an answer of the registry and not a digest to begin: digest_init()
 * refuses it, and does not call what is not there. Nor does it begin a digest
 * whose state the context has no room for.
 */
static void
test_names_only(void **state)
{
	static struct digest_algorithm names = { .name = "names it",
	                                         .desc = "and computes nothing",
	                                         .ctx_size = 8 };
	static struct digest_algorithm wide = {
		.name = "wide", .desc = "a state larger than a context",
		.ctx_size = DIGEST_CTXT_SIZE_MAX + 1, .init = begin,
	};
	unsigned int id, tried = 0;
	struct digest d;
	u8 got[64];

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (id = 1; id < ALGORITHM_DIGEST_LAST; id++) {
		if (crypto_digest_by_id(id))
			continue;
		names.id = id;
		assert_int_equal(crypto_digest_register(&names), 0);
		assert_ptr_equal(crypto_digest_by_id(id), &names);
		assert_false(digest_available(id));
		assert_int_equal(digest_init(&d, id), -1);
		assert_null(d.module);
		assert_int_equal(digest_update(&d, data, 1), -1);
		assert_int_equal(digest_final(&d, got), -1);
		assert_int_equal(crypto_digest_unregister(&names), 0);

		wide.id = id;
		assert_int_equal(crypto_digest_register(&wide), 0);
		assert_ptr_equal(crypto_digest_by_id(id), &wide);
		assert_false(digest_available(id));
		assert_int_equal(digest_init(&d, id), -1);
		assert_null(d.module);
		assert_int_equal(began, 0);
		/* and one that fits is begun, by the same call */
		wide.ctx_size = DIGEST_CTXT_SIZE_MAX;
		assert_true(digest_available(id));
		assert_int_equal(digest_init(&d, id), 0);
		assert_ptr_equal(d.module, &wide);
		assert_int_equal(began, 1);
		began = 0;
		wide.ctx_size = DIGEST_CTXT_SIZE_MAX + 1;
		assert_int_equal(crypto_digest_unregister(&wide), 0);
		tried++;
	}
	if (!tried)
		skip();
}

static unsigned int hashed;

static void
count_hash(const u8 *in, unsigned int len, u8 *out)
{
	(void)in; (void)len;
	out[0] = 0xa5;
	hashed++;
}

/*
 * What the calls do with the structure they are given: of a built-in one they
 * use the id and none of the functions, and of any other the functions, also
 * beside a digest of the same id that is built in.
 */
static void
test_digest_structures(void **state)
{
	static struct digest_algorithm counts = {
		.name = "counts", .desc = "what calls it",
		.hash = count_hash, .priority = ~0u,
	};
	struct digest_algorithm *own, marked;
	unsigned int id, len;
	struct digest d;
	u8 want[64], got[64];

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (id = 1; id < ALGORITHM_DIGEST_LAST; id++) {
		own = crypto_digest_by_id(id);
		assert_int_equal(own && own->built_in, built_in_digest(id));
		memset(got, 0, sizeof(got));
		if (own && own->built_in) {
			len = wanted(want_digest, NR(want_digest), id,
			             "digest", want);
			marked = *own;
			marked.hash = count_hash;
			marked.init = NULL;
			marked.update = NULL;
			marked.digest = NULL;
			hashed = 0;
			assert_int_equal(crypto_digest_hash(&marked, data,
			                                    sizeof(data), got),
			                 0);
			same("built in", "by its id", got, want, len);
			memset(got, 0, sizeof(got));
			assert_int_equal(crypto_digest_init(&d, &marked), 0);
			assert_null(d.module);
			assert_int_equal(digest_update(&d, data, sizeof(data)),
			                 0);
			assert_int_equal(digest_final(&d, got), 0);
			same("built in", "in parts", got, want, len);
			assert_int_equal(hashed, 0);
		} else {
			assert_int_equal(crypto_digest_hash(own, data,
			                                    sizeof(data), got),
			                 -1);
			assert_int_equal(crypto_digest_init(&d, own), -1);
			assert_int_equal(digest_update(&d, data, 1), -1);
			assert_int_equal(digest_final(&d, got), -1);
			assert_int_equal(got[0], 0);
		}

		counts.id = id;
		hashed = 0;
		assert_int_equal(crypto_digest_register(&counts), 0);
		assert_ptr_equal(crypto_digest_by_id(id), &counts);
		assert_int_equal(counts.built_in, 0);
		assert_int_equal(crypto_digest_hash(crypto_digest_by_id(id),
		                                    data, sizeof(data), got),
		                 0);
		assert_int_equal(hashed, 1);
		assert_int_equal(got[0], 0xa5);

		/* one that registers from the program, and that the calls
		 * have no case for: an HMAC over a digest that is loaded */
		if (!built_in_digest(id)) {
			counts.built_in = 1;
			assert_int_equal(crypto_digest_hash(&counts, data,
			                 sizeof(data), got), 0);
			assert_int_equal(hashed, 2);
			counts.built_in = 0;
		}

		/* an entry that has no such function is none to call */
		counts.hash = NULL;
		assert_int_equal(crypto_digest_hash(&counts, data, sizeof(data),
		                                    got), -1);
		assert_int_equal(crypto_digest_init(&d, &counts), -1);
		counts.hash = count_hash;
		assert_int_equal(crypto_digest_unregister(&counts), 0);
	}
}

static int
count_crypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
            const u8 *msg, unsigned int len, u8 *out, unsigned int *out_len)
{
	(void)c; (void)aad; (void)msg; (void)out;
	assert_int_equal(aad_len, 13);
	hashed++;
	*out_len = len;
	return 0;
}

static void
no_init(struct cipher *c, const u8 *key, unsigned int key_len, const u8 *iv,
        unsigned int iv_len, const u8 *mac, unsigned int mac_len)
{
	(void)key; (void)key_len; (void)iv; (void)iv_len;
	(void)mac; (void)mac_len;
	c->data[0] = 0;
}

/* the same of a cipher */
static void
test_cipher_structures(void **state)
{
	static struct cipher_algorithm counts = {
		.name = "counts", .desc = "what calls it", .ctx_size = 1,
		.type = C_TYPE_AEAD, .init = no_init, .priority = 1u << 20,
	};
	struct cipher_algorithm *own, marked;
	unsigned int i, n;
	struct cipher c;
	u8 out[96], msg[64] = { 0 };

	(void)state;
	assert_int_equal(registered_all(), built_in);
	check_ciphers_by_id();
	for (i = 0; i < NR(cipher_kats); i++) {
		const struct cipher_kat *k = &cipher_kats[i];

		own = cipher_of(k);
		hashed = 0;
		if (own) {
			/* nothing was loaded, and so it is built in */
			assert_int_equal(own->built_in, 1);
			marked = *own;
			marked.init = NULL;
			marked.set_iv = NULL;
			marked.encrypt_aad = marked.decrypt_aad = count_crypt;
			check_cipher(k, &marked);
			assert_int_equal(hashed, 0);
		}
		counts.id = k->cipher;
		counts.mode = k->mode;
		counts.encrypt_aad = counts.decrypt_aad = count_crypt;
		assert_int_equal(crypto_cipher_register(&counts), 0);
		assert_ptr_equal(cipher_of(k), &counts);
		assert_int_equal(crypto_cipher_encrypt(&counts, rkey, 16, riv,
		                 12, kat_aad, 13, msg, 21, out, &n), 0);
		assert_int_equal(n, 21);
		assert_int_equal(crypto_cipher_decrypt(&counts, rkey, 16, riv,
		                 12, kat_aad, 13, msg, 21, out, &n), 0);
		assert_int_equal(cipher_init(&c, &counts, rkey, 16, riv, 12),
		                 0);
		assert_ptr_equal(c.algorithm, &counts);
		assert_int_equal(cipher_encrypt(&c, kat_aad, 13, msg, 5, out,
		                                &n), 0);
		assert_int_equal(cipher_decrypt(&c, kat_aad, 13, msg, 5, out,
		                                &n), 0);
		assert_int_equal(hashed, 4);
		/* it has no such function, which is not called */
		assert_int_equal(cipher_set_iv(&c, riv, 12), -1);

		/* without the two there is nothing to compute with, nor
		 * where it asks for more room than there is */
		counts.encrypt_aad = NULL;
		check_cipher(k, &counts);
		counts.encrypt_aad = count_crypt;
		counts.ctx_size = CIPHER_CTXT_SIZE_MAX + 1;
		check_cipher(k, &counts);
		counts.ctx_size = 1;
		assert_int_equal(hashed, 4);
		assert_int_equal(crypto_cipher_unregister(&counts), 0);
		assert_ptr_equal(cipher_of(k), own);
		if (own)
			check_cipher(k, own);
	}
}

/*
 * A host that opens a module itself, with dlopen() and no loader: the module
 * registers all the same, and when it is closed its own destructors withdraw
 * what it registered, in time for the code to go.
 */
static void
test_dlopen(void **state)
{
	unsigned int i, tried = 0;

	(void)state;
	assert_int_equal(registered_all(), built_in);
	for (i = 0; i < nr_modules; i++) {
		void *handle, *over = NULL;
		unsigned int k, n;

		if (!is_digest(modules[i].path) || !modules[i].algorithms)
			continue;
		handle = dlopen(modules[i].path, RTLD_NOW | RTLD_LOCAL);
		assert_non_null(handle);
		assert_int_equal(registered_all(),
		                 built_in + modules[i].algorithms);
		registered_digests();
		for (n = 0; n < nr_digest; n++)
			if (module_of(digests[n]) == (int)i && digests[n]->init)
				computes(digests[n]);

		/* and one that is built over it, closed before it */
		for (k = 0; k < nr_modules && !over; k++) {
			if (!over_digest(modules[k].path) ||
			    digest_of(modules[k].path) !=
			    digest_of(modules[i].path))
				continue;
			over = dlopen(modules[k].path, RTLD_NOW | RTLD_LOCAL);
			assert_non_null(over);
			assert_int_equal(registered_all(), built_in +
			                 modules[i].algorithms +
			                 modules[k].algorithms);
			assert_int_equal(dlclose(over), 0);
			assert_false(mapped(modules[k].path));
		}
		assert_int_equal(registered_all(),
		                 built_in + modules[i].algorithms);

		assert_int_equal(dlclose(handle), 0);
		assert_false(mapped(modules[i].path));
		assert_int_equal(registered_all(), built_in);
		/* nothing of it is left to be found, and called */
		registered_digests();
		for (n = 0; n < nr_digest; n++)
			assert_int_equal(module_of(digests[n]), -1);
		tried++;
	}
	if (!tried)
		skip();
}

/* in and out, over and over: nothing is left behind, and nothing is lost */
static void
test_cycles(void **state)
{
	unsigned int round, i, sum = 0;

	(void)state;
	if (!nr_modules)
		skip();
	for (i = 0; i < nr_modules; i++)
		sum += modules[i].algorithms;
	for (round = 0; round < 24; round++) {
		assert_int_equal(registered_all(), built_in);
		assert_int_equal(load_all(NULL), nr_without);
		assert_int_equal(registered_all(), built_in + sum);
		registered_digests();
		for (i = 0; i < nr_digest; i++)
			if (digests[i]->init)
				computes(digests[i]);
		assert_int_equal(unload_all(), 0);
		assert_int_equal(mapped_modules(), 0);
	}
	assert_int_equal(registered_all(), built_in);
	/*
	 * Left loaded: what is still registered when the program ends is
	 * withdrawn by the modules' destructors, with the registry there.
	 */
	assert_int_equal(load_all(NULL), nr_without);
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
		cmocka_unit_test(test_refused),
		cmocka_unit_test(test_held),
		cmocka_unit_test(test_unload),
		cmocka_unit_test(test_needs_digest),
		cmocka_unit_test(test_built_in_and_loaded),
		cmocka_unit_test(test_groups_built_in_and_loaded),
		cmocka_unit_test(test_context),
		cmocka_unit_test(test_names_only),
		cmocka_unit_test(test_digest_structures),
		cmocka_unit_test(test_cipher_structures),
		cmocka_unit_test(test_dlopen),
		cmocka_unit_test(test_cycles),
	};

	return cmocka_run_group_tests_name("modules", tests, find_modules,
	                                   NULL);
}
