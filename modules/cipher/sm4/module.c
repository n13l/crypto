#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm sm4_cbc_algorithm = {
	.name = "sm4-cbc",
	.desc = "SM4-CBC",
	.id = C_SM4,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct sm4_cbc_entry_state),
	.key_size = SM4_KEYLEN,
	.block_size = SM4_BLOCKLEN,
	.iv_size = SM4_BLOCKLEN,
	.init = sm4_cbc_entry_init,
	.set_key = sm4_cbc_entry_set_key,
	.set_iv = sm4_cbc_entry_set_iv,
	.decrypt = sm4_cbc_entry_decrypt,
	.encrypt = sm4_cbc_entry_encrypt,
	.decrypt_aad = sm4_cbc_entry_decrypt_aad,
	.encrypt_aad = sm4_cbc_entry_encrypt_aad,
	.decrypt_inplace = sm4_cbc_entry_decrypt_inplace,
	.encrypt_inplace = sm4_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm sm4_gcm_algorithm = {
	.name = "sm4-gcm",
	.desc = "SM4-GCM",
	.id = C_SM4,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = SM4_KEYLEN,
	.block_size = SM4_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = sm4_aead_init,
	.set_key = sm4_aead_set_key,
	.set_iv = sm4_aead_set_iv,
	.decrypt = sm4_gcm_entry_decrypt,
	.encrypt = sm4_gcm_entry_encrypt,
	.decrypt_aad = sm4_gcm_entry_decrypt_aad,
	.encrypt_aad = sm4_gcm_entry_encrypt_aad,
};

static struct cipher_algorithm sm4_ccm_algorithm = {
	.name = "sm4-ccm",
	.desc = "SM4-CCM",
	.id = C_SM4,
	.mode = M_CCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = SM4_KEYLEN,
	.block_size = SM4_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = sm4_aead_init,
	.set_key = sm4_aead_set_key,
	.set_iv = sm4_aead_set_iv,
	.decrypt = sm4_ccm_entry_decrypt,
	.encrypt = sm4_ccm_entry_encrypt,
	.decrypt_aad = sm4_ccm_entry_decrypt_aad,
	.encrypt_aad = sm4_ccm_entry_encrypt_aad,
};

static struct cipher_algorithm sm4_ccm_8_algorithm = {
	.name = "sm4-ccm-8",
	.desc = "SM4-CCM-8",
	.id = C_SM4,
	.mode = M_CCM8,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = SM4_KEYLEN,
	.block_size = SM4_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 8,
	.init = sm4_aead_init,
	.set_key = sm4_aead_set_key,
	.set_iv = sm4_aead_set_iv,
	.decrypt = sm4_ccm_8_entry_decrypt,
	.encrypt = sm4_ccm_8_entry_encrypt,
	.decrypt_aad = sm4_ccm_8_entry_decrypt_aad,
	.encrypt_aad = sm4_ccm_8_entry_encrypt_aad,
};

CRYPTO_MODULE(cipher, cipher_sm4,
              &sm4_cbc_algorithm,
              &sm4_gcm_algorithm,
              &sm4_ccm_algorithm,
              &sm4_ccm_8_algorithm);
