/*
 * The portable AES, linked into the accelerated backends as the fallback for a
 * CPU without the instructions they use. This header is force-included when
 * those sources (.., ../../ccm) are compiled for that purpose, and by the
 * glue that calls them, so that both sets of symbols can live in one image.
 */
#ifndef __OSS_CRYPTO_CIPHER_AES_SOFT_NAMES_H__
#define __OSS_CRYPTO_CIPHER_AES_SOFT_NAMES_H__

#define aes128_cbc_init          aes128_cbc_init_soft
#define aes128_cbc_init_ctx_iv   aes128_cbc_init_ctx_iv_soft
#define aes128_cbc_encrypt       aes128_cbc_encrypt_soft
#define aes128_cbc_decrypt       aes128_cbc_decrypt_soft
#define aes128_set_iv            aes128_set_iv_soft
#define aes256_cbc_init          aes256_cbc_init_soft
#define aes256_cbc_init_ctx_iv   aes256_cbc_init_ctx_iv_soft
#define aes256_cbc_encrypt       aes256_cbc_encrypt_soft
#define aes256_cbc_decrypt       aes256_cbc_decrypt_soft
#define aes256_cbc_set_iv        aes256_cbc_set_iv_soft
#define aes_init_keygen_tables   aes_init_keygen_tables_soft
#define aes_set_encryption_key   aes_set_encryption_key_soft
#define aes_set_decryption_key   aes_set_decryption_key_soft
#define aes_setkey               aes_setkey_soft
#define aes_cipher               aes_cipher_soft
#define gcm_initialize           gcm_initialize_soft
#define gcm_setkey               gcm_setkey_soft
#define gcm_start                gcm_start_soft
#define gcm_update               gcm_update_soft
#define gcm_finish               gcm_finish_soft
#define gcm_crypt_and_tag        gcm_crypt_and_tag_soft
#define gcm_auth_decrypt         gcm_auth_decrypt_soft
#define gcm_zero_ctx             gcm_zero_ctx_soft
#define aes_gcm_encrypt          aes_gcm_encrypt_soft
#define aes_gcm_decrypt          aes_gcm_decrypt_soft
#define aes_gcm_encrypt_aad      aes_gcm_encrypt_aad_soft
#define aes_gcm_decrypt_aad      aes_gcm_decrypt_aad_soft
#define aes_ccm_encrypt_aad      aes_ccm_encrypt_aad_soft
#define aes_ccm_decrypt_aad      aes_ccm_decrypt_aad_soft

#endif
