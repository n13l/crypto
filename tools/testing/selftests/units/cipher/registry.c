/*
 * The AES and ChaCha20-Poly1305 registry entries (modules/cipher/), over the
 * backends the build selected.
 */
#include "catch.h"
#include "../../../../../modules/cipher/aes/module.c"
#include "../../../../../modules/cipher/chacha/module.c"
#include "registry.h"

static void
test_aes(void **state)
{
	(void)state;
	check_cbc("aes-128-cbc");
	check_cbc("aes-256-cbc");
	check_aead("aes-128-gcm");
	check_aead("aes-256-gcm");
	check_aead("aes-128-ccm");
	check_aead("aes-256-ccm");
	check_aead("aes-128-ccm-8");
	check_aead("aes-256-ccm-8");
}

static void
test_chacha(void **state)
{
	struct cipher_algorithm *a;
	struct cipher c;

	(void)state;
	a = by_name("chacha20-poly1305");
	check_aead("chacha20-poly1305");
	a->init(&c, rkey, 24, riv, 12, NULL, 0);
	refused(a, &c, 16);
	a->init(&c, rkey, 32, riv, 12, NULL, 0);
	a->set_key(&c, rkey, 48);
	refused(a, &c, 16);
}

static void
test_known_answers(void **state)
{
	(void)state;
	check_known_answers();
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_known_answers),
		cmocka_unit_test(test_aes),
		cmocka_unit_test(test_chacha),
	};

	return cmocka_run_group_tests_name("cipher_registry", tests, NULL, NULL);
}
