/*
 * Regression tests for the AES entry points, against whichever backend the
 * build selected: IVs that are not 96 bits, in-place GCM, refused parameters,
 * what a failed tag leaves behind and CBC on a partial block.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/cipher/aes.h>
#include <crypto/cipher/aes/gcm.h>
#include <crypto/cipher/aes/ccm.h>

#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
#define VERIFIES 1
#else
#define VERIFIES 0
#endif

#define PT_LEN 48

static u8 key[32], pt[PT_LEN];

/* AES-128-GCM of pt under key and iv[i] = 0xa0 + i, ciphertext then tag, as
 * produced by OpenSSL */
static const u8 ct_iv8[PT_LEN + 16] = {
	0x6f,0x0b,0x24,0x8d,0x10,0xe0,0xc0,0xb9,0x8d,0x4d,0xb3,0x6d,0x21,0x33,0x06,0xd7,
	0x93,0x2d,0x6c,0x1a,0x72,0xc9,0x8e,0x23,0x3d,0x96,0x1b,0xde,0xde,0xd0,0x05,0xdb,
	0x88,0x05,0x25,0x9a,0xb0,0xc0,0xd4,0x25,0x07,0xcc,0x3f,0x74,0x68,0xd8,0x34,0x39,
	0xa4,0xdd,0x14,0xca,0x38,0x7e,0x47,0x32,0xac,0x3f,0x5f,0x28,0xaa,0xd3,0x04,0x09 };
static const u8 ct_iv16[PT_LEN + 16] = {
	0x3f,0x51,0x59,0x5b,0xaa,0x21,0xfd,0x67,0x2a,0x24,0x72,0x9b,0x50,0x0d,0x03,0x7e,
	0xa0,0x1a,0x3f,0xb0,0x53,0x39,0x24,0x8b,0xe5,0xa0,0x8e,0x65,0x46,0xdf,0x5a,0x80,
	0x5a,0x7b,0xb4,0xb0,0xdf,0x5a,0x97,0x7e,0xa6,0x08,0x22,0x7f,0xd5,0x26,0xa5,0xbd,
	0xd9,0x3d,0x05,0xc9,0x0f,0x94,0x85,0x79,0x19,0x28,0xe9,0x07,0x18,0x91,0xbc,0x88 };

static int
setup(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(key); i++)
		key[i] = (u8)i;
	for (i = 0; i < PT_LEN; i++)
		pt[i] = (u8)(i * 7 + 1);
	return 0;
}

static void
kat_iv(size_t iv_len, const u8 *want)
{
	u8 iv[16], out[PT_LEN + 16], back[PT_LEN];
	unsigned int i;
	u8 *exact;

	for (i = 0; i < iv_len; i++)
		iv[i] = (u8)(0xa0 + i);
	/* an allocation of exactly iv_len, so that a sanitizer sees an over-read */
	exact = malloc(iv_len);
	memcpy(exact, iv, iv_len);

	assert_int_equal(aes_gcm_encrypt(out, pt, PT_LEN, key, 16,
					 exact, iv_len), 0);
	assert_memory_equal(out, want, sizeof(out));
	assert_int_equal(aes_gcm_decrypt(back, out, sizeof(out), key, 16,
					 exact, iv_len), 0);
	assert_memory_equal(back, pt, PT_LEN);
	free(exact);
}

static void
test_gcm_short_and_long_iv(void **state)
{
	(void)state;
	kat_iv(8, ct_iv8);
	kat_iv(16, ct_iv16);
}

static void
test_gcm_in_place(void **state)
{
	static const u8 iv[12] = { 9 };
	static const u8 aad[5] = { 1, 2, 3 };
	static const int lens[] = { 0, 1, 16, 17, 48 };
	u8 buf[PT_LEN + 16];
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		int n = lens[i];

		memcpy(buf, pt, PT_LEN);
		assert_int_equal(aes_gcm_encrypt(buf, buf, n, key, 32, iv, 12), 0);
		assert_int_equal(aes_gcm_decrypt(buf, buf, n + 16, key, 32,
						 iv, 12), 0);
		assert_memory_equal(buf, pt, n);

		memcpy(buf, pt, PT_LEN);
		assert_int_equal(aes_gcm_encrypt_aad(buf, buf, n, aad, 5, key,
						     16, iv, 12), 0);
		assert_int_equal(aes_gcm_decrypt_aad(buf, buf, n + 16, aad, 5,
						     key, 16, iv, 12), 0);
		assert_memory_equal(buf, pt, n);
	}
}

static void
test_gcm_refuses(void **state)
{
	static const u8 iv[12] = { 9 };
	u8 out[PT_LEN + 16], want[PT_LEN + 16];

	(void)state;
	memset(out, 0x55, sizeof(out));
	memset(want, 0x55, sizeof(want));
	/* no key of such a length, no IV: nothing is written */
	assert_int_not_equal(aes_gcm_encrypt(out, pt, PT_LEN, key, 5, iv, 12), 0);
	assert_int_not_equal(aes_gcm_encrypt(out, pt, PT_LEN, key, 0, iv, 12), 0);
	assert_int_not_equal(aes_gcm_encrypt(out, pt, PT_LEN, key, 16, iv, 0), 0);
	assert_int_not_equal(aes_gcm_encrypt(out, pt, -1, key, 16, iv, 12), 0);
	assert_int_not_equal(aes_gcm_decrypt(out, pt, PT_LEN, key, 16, iv, 0), 0);
	assert_int_not_equal(aes_gcm_decrypt(out, pt, PT_LEN, key, 5, iv, 12), 0);
	assert_memory_equal(out, want, sizeof(out));
}

static void
test_bad_tag_leaves_no_plaintext(void **state)
{
	static const u8 iv[12] = { 9 };
	static const u8 zero[PT_LEN];
	u8 ct[PT_LEN + 16], out[PT_LEN];

	(void)state;
	if (!VERIFIES)
		skip();

	assert_int_equal(aes_gcm_encrypt_aad(ct, pt, PT_LEN, iv, 3, key, 16,
					     iv, 12), 0);
	ct[PT_LEN] ^= 1;
	memset(out, 0x55, sizeof(out));
	assert_int_not_equal(aes_gcm_decrypt_aad(out, ct, sizeof(ct), iv, 3,
						 key, 16, iv, 12), 0);
	assert_memory_equal(out, zero, PT_LEN);

	assert_int_equal(aes_ccm_encrypt_aad(ct, pt, PT_LEN, iv, 3, key, 16,
					     iv, 12, 16), 0);
	ct[PT_LEN] ^= 1;
	memset(out, 0x55, sizeof(out));
	assert_int_not_equal(aes_ccm_decrypt_aad(out, ct, sizeof(ct), iv, 3,
						 key, 16, iv, 12, 16), 0);
	assert_memory_equal(out, zero, PT_LEN);
}

static void
test_cbc_partial_block_stays_in_bounds(void **state)
{
	static const u8 iv[16] = { 7 };
	struct aes128_ctx c128;
	struct aes256_ctx c256;
	u8 buf[48];
	unsigned int i;

	(void)state;
	memset(buf, 0x41, sizeof(buf));
	aes128_cbc_init_ctx_iv(&c128, key, iv);
	aes128_cbc_encrypt(&c128, buf, 20);
	aes128_cbc_init_ctx_iv(&c128, key, iv);
	aes128_cbc_decrypt(&c128, buf, 20);
	for (i = 0; i < sizeof(buf); i++)
		assert_int_equal(buf[i], 0x41);

	aes256_cbc_init_ctx_iv(&c256, key, iv);
	aes256_cbc_encrypt(&c256, buf, 20);
	for (i = 16; i < sizeof(buf); i++)
		assert_int_equal(buf[i], 0x41);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_gcm_short_and_long_iv),
		cmocka_unit_test(test_gcm_in_place),
		cmocka_unit_test(test_gcm_refuses),
		cmocka_unit_test(test_bad_tag_leaves_no_plaintext),
		cmocka_unit_test(test_cbc_partial_block_stays_in_bounds),
	};

	return cmocka_run_group_tests_name("cipher_aes", tests, setup, NULL);
}
