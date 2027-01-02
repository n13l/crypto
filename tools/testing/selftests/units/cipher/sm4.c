/*
 * The SM4 registry entries. SM4 is off by default, so a build without it has the
 * implementation compiled into this test.
 */
#include "catch.h"
#include "../../../../../modules/cipher/sm4/module.c"
#include "registry.h"

#if !defined(CONFIG_CRYPTO_CIPHER_SM4) && \
    !defined(CONFIG_CRYPTO_CIPHER_SM4_DYN)
#include "../../../../../modules/cipher/sm4/sm4.c"
#include "../../../../../modules/cipher/sm4/gcm-backend.h"
#define GCM_ENCRYPT_AAD sm4_gcm_encrypt_aad
#define GCM_DECRYPT_AAD sm4_gcm_decrypt_aad
#define GCM_ENCRYPT sm4_gcm_encrypt
#define GCM_DECRYPT sm4_gcm_decrypt
#include "../../../../../modules/cipher/gcm/gcm.c"
#include "../../../../../modules/cipher/sm4/ccm-backend.h"
#define CCM_ENCRYPT_AAD sm4_ccm_encrypt_aad
#define CCM_DECRYPT_AAD sm4_ccm_decrypt_aad
#include "../../../../../modules/cipher/ccm/ccm.c"
#endif

static void
test_keying(void **state)
{
	(void)state;
	check_cbc("sm4-cbc");
	check_aead("sm4-gcm");
	check_aead("sm4-ccm");
	check_aead("sm4-ccm-8");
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

	return cmocka_run_group_tests_name("cipher_sm4", tests, NULL, NULL);
}
