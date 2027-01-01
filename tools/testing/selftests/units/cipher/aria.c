/*
 * The ARIA registry entries. ARIA is off by default, so a build without it has the
 * implementation compiled into this test.
 */
#include "catch.h"
#include "../../../../../modules/cipher/aria/module.c"
#include "registry.h"

#if !defined(CONFIG_CRYPTO_CIPHER_ARIA) && \
    !defined(CONFIG_CRYPTO_CIPHER_ARIA_DYN)
#include "../../../../../modules/cipher/aria/aria.c"
#include "../../../../../modules/cipher/aria/gcm-backend.h"
#define GCM_ENCRYPT_AAD aria_gcm_encrypt_aad
#define GCM_DECRYPT_AAD aria_gcm_decrypt_aad
#define GCM_ENCRYPT aria_gcm_encrypt
#define GCM_DECRYPT aria_gcm_decrypt
#include "../../../../../modules/cipher/gcm/gcm.c"
#endif

static void
test_keying(void **state)
{
	(void)state;
	check_cbc("aria-128-cbc");
	check_aead("aria-128-gcm");
	check_cbc("aria-256-cbc");
	check_aead("aria-256-gcm");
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
		cmocka_unit_test(test_keying),
	};

	return cmocka_run_group_tests_name("cipher_aria", tests, NULL, NULL);
}
