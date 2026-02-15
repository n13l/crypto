/*
 * Regression tests for ChaCha20 and ChaCha20-Poly1305, against whichever
 * backend the build selected.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/cipher/chachapoly.h>

static u8 key[32];

static int
setup(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < sizeof(key); i++)
		key[i] = (u8)i;
	return 0;
}

/* a 128-bit key selects the "expand 16-byte k" constants in every backend */
static void
test_128_bit_key(void **state)
{
	static const u8 want[32] = {
		0xe5,0x96,0x5a,0xaa,0x64,0x0d,0xb5,0x6c,0x8f,0xd2,0x15,0x6f,0x97,0x48,0x87,0xd7,
		0x2b,0x51,0x78,0x6a,0xb4,0xf6,0x42,0x49,0xa6,0x37,0xee,0x86,0x60,0x3b,0x61,0x0d };
	static const u8 nonce[12];
	struct chacha_ctx c;
	u8 buf[32] = { 0 };

	(void)state;
	chacha_keysetup(&c, key, 128);
	chacha_ivsetup(&c, nonce, NULL);
	chacha_encrypt_bytes(&c, buf, buf, sizeof(buf));
	assert_memory_equal(buf, want, sizeof(want));
}

/* cutting a stream into calls must not change it */
static void
test_streaming_splits(void **state)
{
	static const u8 nonce[12] = { 1, 2, 3 };
	static const unsigned int cuts[] = { 1, 10, 54, 63, 64, 65, 130, 200 };
	static const unsigned int bits[] = { 128, 256 };
	static u8 in[700], whole[700], parts[700];
	struct chacha_ctx c;
	unsigned int i, k, off, n;

	(void)state;
	for (i = 0; i < sizeof(in); i++)
		in[i] = (u8)(i * 13);
	for (k = 0; k < 2; k++) {
		chacha_keysetup(&c, key, bits[k]);
		chacha_ivsetup(&c, nonce, NULL);
		chacha_encrypt_bytes(&c, in, whole, sizeof(in));

		for (i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
			chacha_ivsetup(&c, nonce, NULL);
			for (off = 0; off < sizeof(in); off += n) {
				n = sizeof(in) - off < cuts[i] ?
				    (unsigned int)sizeof(in) - off : cuts[i];
				chacha_encrypt_bytes(&c, in + off, parts + off, n);
			}
			assert_memory_equal(parts, whole, sizeof(in));
		}
	}
}

/* a bad key length is an error, not an abort, and leaves nothing usable */
static void
test_bad_key_is_refused(void **state)
{
	static const u8 nonce[12];
	struct chachapoly_ctx c;
	u8 in[16] = { 0 }, out[16], tag[16], same[16];

	(void)state;
	assert_int_equal(chachapoly_init(&c, key, 192), CHACHAPOLY_BAD_KEY);
	assert_int_equal(chachapoly_init(&c, key, 512), CHACHAPOLY_BAD_KEY);
	memset(out, 0x55, sizeof(out));
	memset(same, 0x55, sizeof(same));
	assert_int_not_equal(chachapoly_crypt(&c, nonce, NULL, 0, in, 16, out,
					      tag, 16, 1), CHACHAPOLY_OK);
	assert_memory_equal(out, same, sizeof(out));
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_128_bit_key),
		cmocka_unit_test(test_streaming_splits),
		cmocka_unit_test(test_bad_key_is_refused),
	};

	return cmocka_run_group_tests_name("cipher_chacha", tests, setup, NULL);
}
