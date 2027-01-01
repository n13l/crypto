/*
 * The CAMELLIA registry entries. CAMELLIA is off by default, so a build without it has the
 * implementation compiled into this test.
 */
#include "catch.h"
#include "../../../../../modules/cipher/camellia/module.c"
#include "registry.h"

#if !defined(CONFIG_CRYPTO_CIPHER_CAMELLIA) && \
    !defined(CONFIG_CRYPTO_CIPHER_CAMELLIA_DYN)
#include "../../../../../modules/cipher/camellia/camellia.c"
#include "../../../../../modules/cipher/camellia/gcm-backend.h"
#define GCM_ENCRYPT_AAD camellia_gcm_encrypt_aad
#define GCM_DECRYPT_AAD camellia_gcm_decrypt_aad
#define GCM_ENCRYPT camellia_gcm_encrypt
#define GCM_DECRYPT camellia_gcm_decrypt
#include "../../../../../modules/cipher/gcm/gcm.c"
#endif

static void
test_keying(void **state)
{
	(void)state;
	check_cbc("camellia-128-cbc");
	check_aead("camellia-128-gcm");
	check_cbc("camellia-256-cbc");
	check_aead("camellia-256-gcm");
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

	return cmocka_run_group_tests_name("cipher_camellia", tests, NULL, NULL);
}
