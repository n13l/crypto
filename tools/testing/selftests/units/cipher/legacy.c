/*
 * The 3DES and RC4 registry entries. Both are off by default, so a build
 * without them has the implementation compiled into this test.
 */
#include "catch.h"
#include "../../../../../modules/cipher/des3/module.c"
#include "../../../../../modules/cipher/rc4/module.c"
#include "registry.h"

#if !defined(CONFIG_CRYPTO_CIPHER_DES3) && \
    !defined(CONFIG_CRYPTO_CIPHER_DES3_DYN)
#include "../../../../../modules/cipher/des3/des3.c"
#endif
#if !defined(CONFIG_CRYPTO_CIPHER_RC4) && \
    !defined(CONFIG_CRYPTO_CIPHER_RC4_DYN)
#include "../../../../../modules/cipher/rc4/rc4.c"
#endif

static void
test_des3(void **state)
{
	(void)state;
	check_cbc("3des-ede-cbc");
}

/* an RC4 state with no key is the identity: it must not be used */
static void
test_rc4_unkeyed(void **state)
{
	struct cipher_algorithm *a;
	struct cipher c;
	u8 out[128], buf[16];
	unsigned int i;

	(void)state;
	a = by_name("rc4-128");
	a->init(&c, NULL, 0, NULL, 0, NULL, 0);
	refused(a, &c, 16);
	a->init(&c, rkey, RC4_KEYLEN_MAX + 1, NULL, 0, NULL, 0);
	refused(a, &c, 16);
	memset(buf, 'A', sizeof(buf));
	a->encrypt_inplace(&c, buf, sizeof(buf));
	for (i = 0; i < sizeof(buf); i++)
		assert_int_equal(buf[i], 0);

	a->init(&c, rkey, 16, NULL, 0, NULL, 0);
	assert_int_equal(seal(a, &c, 16, out), 16);
	a->set_key(&c, rkey, 0);
	refused(a, &c, 16);
}

static void
test_known_answers(void **state)
{
	(void)state;
	check_known_answers();
}

/* RFC 6229, the 128-bit key: the keystream at 0 and at 4096 */
static const u8 rc4_0[16] = {
	0x9a,0xc7,0xcc,0x9a,0x60,0x9d,0x1e,0xf7,0xb2,0x93,0x28,0x99,
	0xcd,0xe4,0x1b,0x97 };
static const u8 rc4_4096[16] = {
	0xa3,0x6a,0x4c,0x30,0x1a,0xe8,0xac,0x13,0x61,0x0c,0xcb,0xc1,
	0x22,0x56,0xca,0xcc };

static void
test_rc4_keystream(void **state)
{
	struct cipher_algorithm *a;
	struct cipher c;
	static u8 buf[4112];
	unsigned int i, step;
	u8 key[16];

	(void)state;
	a = by_name("rc4-128");
	for (i = 0; i < sizeof(key); i++)
		key[i] = (u8)(i + 1);
	/* in one call, and carried across calls of an odd size */
	for (step = sizeof(buf); step; step = step == 7 ? 0 : 7) {
		memset(buf, 0, sizeof(buf));
		a->init(&c, key, sizeof(key), NULL, 0, NULL, 0);
		for (i = 0; i < sizeof(buf); i += step)
			a->encrypt_inplace(&c, buf + i, sizeof(buf) - i < step ?
					   (unsigned int)sizeof(buf) - i : step);
		assert_memory_equal(buf, rc4_0, 16);
		assert_memory_equal(buf + 4096, rc4_4096, 16);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_known_answers),
		cmocka_unit_test(test_rc4_keystream),
		cmocka_unit_test(test_des3),
		cmocka_unit_test(test_rc4_unkeyed),
	};

	return cmocka_run_group_tests_name("cipher_legacy", tests, NULL, NULL);
}
