#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm aes128_cbc_algorithm = {
	.name = "aes-128-cbc",
	.desc = "AES-128-CBC",
	.id = C_AES128,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct aes128_cbc_entry_state),
	.key_size = AES128_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = AES_BLOCKLEN,
	.init = aes128_cbc_entry_init,
	.set_key = aes128_cbc_entry_set_key,
	.set_iv = aes128_cbc_entry_set_iv,
	.decrypt = aes128_cbc_entry_decrypt,
	.encrypt = aes128_cbc_entry_encrypt,
	.decrypt_aad = aes128_cbc_entry_decrypt_aad,
	.encrypt_aad = aes128_cbc_entry_encrypt_aad,
	.decrypt_inplace = aes128_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aes128_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm aes256_cbc_algorithm = {
	.name = "aes-256-cbc",
	.desc = "AES-256-CBC",
	.id = C_AES256,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct aes256_cbc_entry_state),
	.key_size = AES256_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = AES_BLOCKLEN,
	.init = aes256_cbc_entry_init,
	.set_key = aes256_cbc_entry_set_key,
	.set_iv = aes256_cbc_entry_set_iv,
	.decrypt = aes256_cbc_entry_decrypt,
	.encrypt = aes256_cbc_entry_encrypt,
	.decrypt_aad = aes256_cbc_entry_decrypt_aad,
	.encrypt_aad = aes256_cbc_entry_encrypt_aad,
	.decrypt_inplace = aes256_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aes256_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm aes128_gcm_algorithm = {
	.name = "aes-128-gcm",
	.desc = "AES-128-GCM",
	.id = C_AES128,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES128_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = aes128_aead_init,
	.set_key = aes128_aead_set_key,
	.set_iv = aes128_aead_set_iv,
	.decrypt = aes_gcm_entry_decrypt,
	.encrypt = aes_gcm_entry_encrypt,
	.decrypt_aad = aes_gcm_entry_decrypt_aad,
	.encrypt_aad = aes_gcm_entry_encrypt_aad,
};

static struct cipher_algorithm aes256_gcm_algorithm = {
	.name = "aes-256-gcm",
	.desc = "AES-256-GCM",
	.id = C_AES256,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES256_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = aes256_aead_init,
	.set_key = aes256_aead_set_key,
	.set_iv = aes256_aead_set_iv,
	.decrypt = aes_gcm_entry_decrypt,
	.encrypt = aes_gcm_entry_encrypt,
	.decrypt_aad = aes_gcm_entry_decrypt_aad,
	.encrypt_aad = aes_gcm_entry_encrypt_aad,
};

static struct cipher_algorithm aes128_ccm_algorithm = {
	.name = "aes-128-ccm",
	.desc = "AES-128-CCM",
	.id = C_AES128,
	.mode = M_CCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES128_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = AES_CCM_TAG_LEN,
	.init = aes128_aead_init,
	.set_key = aes128_aead_set_key,
	.set_iv = aes128_aead_set_iv,
	.decrypt = aes_ccm_entry_decrypt,
	.encrypt = aes_ccm_entry_encrypt,
	.decrypt_aad = aes_ccm_entry_decrypt_aad,
	.encrypt_aad = aes_ccm_entry_encrypt_aad,
};

static struct cipher_algorithm aes128_ccm_8_algorithm = {
	.name = "aes-128-ccm-8",
	.desc = "AES-128-CCM-8",
	.id = C_AES128,
	.mode = M_CCM8,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES128_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = AES_CCM_8_TAG_LEN,
	.init = aes128_aead_init,
	.set_key = aes128_aead_set_key,
	.set_iv = aes128_aead_set_iv,
	.decrypt = aes_ccm_8_entry_decrypt,
	.encrypt = aes_ccm_8_entry_encrypt,
	.decrypt_aad = aes_ccm_8_entry_decrypt_aad,
	.encrypt_aad = aes_ccm_8_entry_encrypt_aad,
};

static struct cipher_algorithm aes256_ccm_algorithm = {
	.name = "aes-256-ccm",
	.desc = "AES-256-CCM",
	.id = C_AES256,
	.mode = M_CCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES256_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = AES_CCM_TAG_LEN,
	.init = aes256_aead_init,
	.set_key = aes256_aead_set_key,
	.set_iv = aes256_aead_set_iv,
	.decrypt = aes_ccm_entry_decrypt,
	.encrypt = aes_ccm_entry_encrypt,
	.decrypt_aad = aes_ccm_entry_decrypt_aad,
	.encrypt_aad = aes_ccm_entry_encrypt_aad,
};

static struct cipher_algorithm aes256_ccm_8_algorithm = {
	.name = "aes-256-ccm-8",
	.desc = "AES-256-CCM-8",
	.id = C_AES256,
	.mode = M_CCM8,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = AES256_KEYLEN,
	.block_size = AES_BLOCKLEN,
	.iv_size = 12,
	.mac_size = AES_CCM_8_TAG_LEN,
	.init = aes256_aead_init,
	.set_key = aes256_aead_set_key,
	.set_iv = aes256_aead_set_iv,
	.decrypt = aes_ccm_8_entry_decrypt,
	.encrypt = aes_ccm_8_entry_encrypt,
	.decrypt_aad = aes_ccm_8_entry_decrypt_aad,
	.encrypt_aad = aes_ccm_8_entry_encrypt_aad,
};

static void __init__priority__(CRYPTO_MODULE_SETUP) cipher_aes_setup(void)
{
	aes_init_keygen_tables();
}

CRYPTO_MODULE(cipher, cipher_aes,
              &aes128_cbc_algorithm, &aes256_cbc_algorithm,
              &aes128_gcm_algorithm, &aes256_gcm_algorithm,
              &aes128_ccm_algorithm, &aes256_ccm_algorithm,
              &aes128_ccm_8_algorithm, &aes256_ccm_8_algorithm);
