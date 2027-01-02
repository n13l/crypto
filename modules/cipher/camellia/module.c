#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm camellia128_cbc_algorithm = {
	.name = "camellia-128-cbc",
	.desc = "Camellia-128-CBC",
	.id = C_CAMELLIA128,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct camellia128_cbc_entry_state),
	.key_size = CAMELLIA128_KEYLEN,
	.block_size = CAMELLIA_BLOCKLEN,
	.iv_size = CAMELLIA_BLOCKLEN,
	.init = camellia128_cbc_entry_init,
	.set_key = camellia128_cbc_entry_set_key,
	.set_iv = camellia128_cbc_entry_set_iv,
	.decrypt = camellia128_cbc_entry_decrypt,
	.encrypt = camellia128_cbc_entry_encrypt,
	.decrypt_aad = camellia128_cbc_entry_decrypt_aad,
	.encrypt_aad = camellia128_cbc_entry_encrypt_aad,
	.decrypt_inplace = camellia128_cbc_entry_decrypt_inplace,
	.encrypt_inplace = camellia128_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm camellia256_cbc_algorithm = {
	.name = "camellia-256-cbc",
	.desc = "Camellia-256-CBC",
	.id = C_CAMELLIA256,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct camellia256_cbc_entry_state),
	.key_size = CAMELLIA256_KEYLEN,
	.block_size = CAMELLIA_BLOCKLEN,
	.iv_size = CAMELLIA_BLOCKLEN,
	.init = camellia256_cbc_entry_init,
	.set_key = camellia256_cbc_entry_set_key,
	.set_iv = camellia256_cbc_entry_set_iv,
	.decrypt = camellia256_cbc_entry_decrypt,
	.encrypt = camellia256_cbc_entry_encrypt,
	.decrypt_aad = camellia256_cbc_entry_decrypt_aad,
	.encrypt_aad = camellia256_cbc_entry_encrypt_aad,
	.decrypt_inplace = camellia256_cbc_entry_decrypt_inplace,
	.encrypt_inplace = camellia256_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm camellia128_gcm_algorithm = {
	.name = "camellia-128-gcm",
	.desc = "Camellia-128-GCM",
	.id = C_CAMELLIA128,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = CAMELLIA128_KEYLEN,
	.block_size = CAMELLIA_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = camellia128_aead_init,
	.set_key = camellia128_aead_set_key,
	.set_iv = camellia128_aead_set_iv,
	.decrypt = camellia_gcm_entry_decrypt,
	.encrypt = camellia_gcm_entry_encrypt,
	.decrypt_aad = camellia_gcm_entry_decrypt_aad,
	.encrypt_aad = camellia_gcm_entry_encrypt_aad,
};

static struct cipher_algorithm camellia256_gcm_algorithm = {
	.name = "camellia-256-gcm",
	.desc = "Camellia-256-GCM",
	.id = C_CAMELLIA256,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = CAMELLIA256_KEYLEN,
	.block_size = CAMELLIA_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = camellia256_aead_init,
	.set_key = camellia256_aead_set_key,
	.set_iv = camellia256_aead_set_iv,
	.decrypt = camellia_gcm_entry_decrypt,
	.encrypt = camellia_gcm_entry_encrypt,
	.decrypt_aad = camellia_gcm_entry_decrypt_aad,
	.encrypt_aad = camellia_gcm_entry_encrypt_aad,
};

CRYPTO_MODULE(cipher, cipher_camellia,
              &camellia128_cbc_algorithm,
              &camellia256_cbc_algorithm,
              &camellia128_gcm_algorithm,
              &camellia256_gcm_algorithm);
