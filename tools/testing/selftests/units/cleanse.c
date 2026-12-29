/*
 * Unit tests for CONFIG_CRYPTO_CLEANSE (crypto/cleanse.h): an operation is run
 * on a stack of our own, which is then searched for the secrets it handled.
 *
 * With the option on there must be none. With it off nothing is promised, and
 * the operations are only run; what has to hold in either build is that
 * crypto_clear() clears.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <cmocka.h>

#include <crypto/cleanse.h>
#include <crypto/ecc.h>
#include <crypto/hmac.h>
#include <crypto/hkdf.h>
#include <crypto/prf.h>
#include <crypto/cipher.h>
#include <crypto/cipher/aes/gcm.h>
#include <crypto/cipher/aes/ccm.h>
#include <crypto/cipher/chachapoly.h>

/* AddressSanitizer moves locals off the stack: nothing there to search for */
#if defined(CONFIG_CRYPTO_CLEANSE) && !defined(__SANITIZE_ADDRESS__)
#define SEARCHES 1
#else
#define SEARCHES 0
#endif

#define STACK_SIZE (1u << 20)
/* a piece of a secret long enough not to turn up by chance */
#define PIECE 16
/*
 * What run_deep() keeps between the thread's own frames and those of the
 * operation. Only the stack below it is searched: a new thread starts with the
 * vector registers of its parent, which has just been comparing secrets, and
 * glibc's start_thread() may store them before the operation has begun.
 */
#define GAP 32768u
#define SEARCH_SIZE (STACK_SIZE - GAP)

static u8 *stack;

/*
 * |fn| runs well below the frames of the thread's own start and exit, which
 * would otherwise overwrite the first of what it leaves.
 */
struct run {
	void *(*fn)(void *);
};

static __attribute__((noinline)) void *
run_deep(void *arg)
{
	volatile u8 gap[GAP];
	void *ret;

	gap[0] = gap[sizeof(gap) - 1] = 0;
	ret = ((struct run *)arg)->fn(arg);
	__asm__ __volatile__("" : : "r"(gap) : "memory");
	return ret;
}

static void
on_stack(void *(*fn)(void *))
{
	struct run run = { fn };
	pthread_attr_t attr;
	pthread_t thread;

	if (!stack)
		assert_int_equal(posix_memalign((void **)&stack, 65536,
		                                STACK_SIZE), 0);
	memset(stack, 0, STACK_SIZE);
	assert_int_equal(pthread_attr_init(&attr), 0);
	assert_int_equal(pthread_attr_setstack(&attr, stack, STACK_SIZE), 0);
	assert_int_equal(pthread_create(&thread, &attr, run_deep, &run), 0);
	assert_int_equal(pthread_join(thread, NULL), 0);
	pthread_attr_destroy(&attr);
}

static unsigned int
copies_of(const u8 *piece)
{
	unsigned int i, n = 0;

	for (i = 0; i + PIECE <= SEARCH_SIZE; i++)
		if (stack[i] == piece[0] && !memcmp(stack + i, piece, PIECE))
			n++;
	return n;
}

/*
 * Either end of the secret, in every form the code here holds one: as bytes,
 * and as an array of 32 or 64-bit words on a machine of either byte order,
 * with the most significant word first (a hash) or last (a field element;
 * swapped, that is all the bytes in reverse, whatever the word).
 * Searching for all of them on every machine means a leak that reads as plain
 * bytes on one only is found on the others too.
 */
static unsigned int
copies(const u8 *secret, unsigned int len)
{
	static const struct { unsigned int word, swap, last; } forms[] = {
		{ 1, 0, 0 }, { 4, 1, 0 }, { 8, 1, 0 },
		{ 8, 1, 1 }, { 4, 0, 1 }, { 8, 0, 1 } };
	u8 form[64];
	unsigned int f, i, n = 0;

	for (f = 0; f < sizeof(forms) / sizeof(forms[0]); f++) {
		unsigned int w = forms[f].word;

		for (i = 0; i < len; i++) {
			unsigned int word = i / w, byte = i % w;

			if (forms[f].last)
				word = len / w - 1 - word;
			if (forms[f].swap)
				byte = w - 1 - byte;
			form[i] = secret[word * w + byte];
		}
		n += copies_of(form) + copies_of(form + len - PIECE);
	}
	return n;
}

static void
none_left(const char *what, const u8 *secret, unsigned int len)
{
	unsigned int n = copies(secret, len);

	if (SEARCHES && n)
		fail_msg("%s: %u left on the stack", what, n);
}

/* outside the stack that is searched */
static u8 key[32], msg[256], out[512];

/* ---- the search itself, and the two primitives ------------------------- */

enum { LEAVE, CLEANSE, CLEAR };
static int how;

static void *
leave_key(void *arg)
{
	u8 local[sizeof(key)];

	memcpy(local, key, sizeof(local));
	__asm__ __volatile__("" : : "r"(local) : "memory");
	if (how == CLEANSE)
		crypto_cleanse(local, sizeof(local));
	else if (how == CLEAR)
		crypto_clear(local, sizeof(local));
	return arg;
}

static void
test_primitives(void **state)
{
	(void)state;
#ifdef __SANITIZE_ADDRESS__
	skip();
#endif
	how = LEAVE;
	on_stack(leave_key);
	assert_true(copies(key, sizeof(key)) > 0);

	how = CLEAR;
	on_stack(leave_key);
	assert_int_equal(copies(key, sizeof(key)), 0);

	how = CLEANSE;
	on_stack(leave_key);
#ifdef CONFIG_CRYPTO_CLEANSE
	assert_int_equal(copies(key, sizeof(key)), 0);
#else
	assert_true(copies(key, sizeof(key)) > 0);
#endif
}

/* ---- key exchange ------------------------------------------------------ */

static const struct group_algorithm *group;
static u8 priv[64], pub[160], peer_priv[64], peer[160], ss[64];
static int rc;

static void *
do_keygen(void *arg)
{
	rc = group->keygen(group, priv, pub);
	return arg;
}

static void *
do_derive(void *arg)
{
	rc = group->derive(group, priv, peer, group->public_key_size, ss);
	return arg;
}

static void
check_group(unsigned int id)
{
	group = crypto_group_by_id(id);
	if (!group || !group->derive)
		skip();
	assert_int_equal(group->keygen(group, peer_priv, peer), 0);

	on_stack(do_keygen);
	assert_int_equal(rc, 0);
	none_left("keygen: private key", priv, group->private_key_size);

	on_stack(do_derive);
	assert_int_equal(rc, 0);
	none_left("derive: private key", priv, group->private_key_size);
	none_left("derive: shared secret", ss, group->shared_secret_size);
}

static void test_x25519(void **state) { (void)state; check_group(GROUP_X25519); }
static void test_p256(void **state) { (void)state; check_group(GROUP_SECP256R1); }
static void test_p384(void **state) { (void)state; check_group(GROUP_SECP384R1); }
static void test_sm2(void **state) { (void)state; check_group(GROUP_CURVESM2); }

/* ---- keyed primitives -------------------------------------------------- */

static const u8 iv[12] = { 1 };

static void *
do_gcm(void *arg)
{
	rc = aes_gcm_encrypt(out, msg, sizeof(msg), key, sizeof(key), iv, 12);
	rc |= aes_gcm_decrypt(msg, out, sizeof(msg) + 16, key, sizeof(key),
	                      iv, 12);
	return arg;
}

static void *
do_ccm(void *arg)
{
	rc = aes_ccm_encrypt_aad(out, msg, sizeof(msg), iv, 3, key,
	                         sizeof(key), iv, 12, 16);
	rc |= aes_ccm_decrypt_aad(msg, out, sizeof(msg) + 16, iv, 3, key,
	                          sizeof(key), iv, 12, 16);
	return arg;
}

static struct chachapoly_ctx chacha;

static void *
do_chachapoly(void *arg)
{
	static u8 tag[16];

	rc = chachapoly_init(&chacha, key, 256);
	rc |= chachapoly_crypt(&chacha, iv, iv, 3, msg, sizeof(msg), out, tag,
	                       16, 1);
	rc |= chachapoly_crypt(&chacha, iv, iv, 3, out, sizeof(msg), msg, tag,
	                       16, 0);
	return arg;
}

static void
test_aead(void **state)
{
	(void)state;
	on_stack(do_gcm);
	assert_int_equal(rc, 0);
	none_left("aes-gcm", key, sizeof(key));
	on_stack(do_ccm);
	assert_int_equal(rc, 0);
	none_left("aes-ccm", key, sizeof(key));
	on_stack(do_chachapoly);
	assert_int_equal(rc, 0);
	none_left("chacha20-poly1305", key, sizeof(key));
}

#ifdef CONFIG_CRYPTO_HMAC_SHA2
static void *
do_hmac(void *arg)
{
	hmac_sha256(key, sizeof(key), msg, sizeof(msg), out, 32);
	return arg;
}
#endif

#ifdef CONFIG_CRYPTO_HKDF_SHA2
static u8 prk[32];

static void *
do_hkdf(void *arg)
{
	rc = hkdf_sha256(out, 64, key, sizeof(key), iv, 12, iv, 12);
	return arg;
}
#endif

#ifdef CONFIG_CRYPTO_PRF_SHA2
static struct prf_context prf;

static void *
do_prf(void *arg)
{
	prf_sha256(&prf, key, sizeof(key), iv, 12, msg, 64, out, 64);
	return arg;
}
#endif

/* the key, and the pads an HMAC makes of it */
static void _unused
none_left_hmac(const char *what, const u8 *k)
{
	u8 pad[32];
	unsigned int i;

	none_left(what, k, 32);
	for (i = 0; i < sizeof(pad); i++)
		pad[i] = k[i] ^ 0x36;
	none_left(what, pad, 32);
	for (i = 0; i < sizeof(pad); i++)
		pad[i] = k[i] ^ 0x5c;
	none_left(what, pad, 32);
}

/* HMAC over each of the other digests: their compression functions see the key */
#define HMACS(X) HMAC_1(X) HMAC_3(X) HMAC_5(X) HMAC_M(X)
#ifdef CONFIG_CRYPTO_HMAC_SHA1
#define HMAC_1(X) X(hmac_sha1_160, 20)
#else
#define HMAC_1(X)
#endif
#ifdef CONFIG_CRYPTO_HMAC_SHA2
#define HMAC_5(X) X(hmac_sha512, 64)
#else
#define HMAC_5(X)
#endif
#ifdef CONFIG_CRYPTO_HMAC_SHA3
#define HMAC_3(X) X(hmac_sha3_256, 32)
#else
#define HMAC_3(X)
#endif
#ifdef CONFIG_CRYPTO_HMAC_SM3
#define HMAC_S(X) X(hmac_sm3, 32)
#else
#define HMAC_S(X)
#endif
#ifdef CONFIG_CRYPTO_HMAC_MD5
#define HMAC_M(X) X(hmac_md5, 16) HMAC_S(X)
#else
#define HMAC_M(X) HMAC_S(X)
#endif

#define HMAC_RUN(fn, size) \
static void * \
do_##fn(void *arg) \
{ \
	fn(key, sizeof(key), msg, sizeof(msg), out, size); \
	return arg; \
}
HMACS(HMAC_RUN)

static void
test_hmacs(void **state)
{
	(void)state;
#define HMAC_CHECK(fn, size) \
	on_stack(do_##fn); \
	none_left_hmac(#fn, key);
	HMACS(HMAC_CHECK)
}

static void
test_kdf(void **state)
{
	(void)state;
#ifdef CONFIG_CRYPTO_HMAC_SHA2
	on_stack(do_hmac);
	none_left_hmac("hmac", key);
#endif
#ifdef CONFIG_CRYPTO_HKDF_SHA2
	hkdf_sha256_extract(prk, 32, iv, 12, key, sizeof(key));
	on_stack(do_hkdf);
	assert_int_equal(rc, 0);
	none_left("hkdf: ikm", key, sizeof(key));
	none_left_hmac("hkdf: prk", prk);
	none_left("hkdf: okm", out, 32);
	none_left("hkdf: okm", out + 32, 32);
#endif
#ifdef CONFIG_CRYPTO_PRF_SHA2
	on_stack(do_prf);
	none_left_hmac("prf", key);
	none_left("prf: output", out, 32);
	none_left("prf: output", out + 32, 32);
#endif
}

static int
setup(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(key); i++)
		key[i] = (u8)(i * 37 + 11);
	for (i = 0; i < sizeof(msg); i++)
		msg[i] = (u8)(i * 7 + 1);
	return 0;
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_primitives),
		cmocka_unit_test(test_x25519),
		cmocka_unit_test(test_p256),
		cmocka_unit_test(test_p384),
		cmocka_unit_test(test_sm2),
		cmocka_unit_test(test_aead),
		cmocka_unit_test(test_hmacs),
		cmocka_unit_test(test_kdf),
	};

	return cmocka_run_group_tests_name("cleanse", tests, setup, NULL);
}
