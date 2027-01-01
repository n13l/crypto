#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include <crypto/cipher/camellia.h>
#include "../registry.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

/*
 * The registry entries for the loadable-module build: Camellia in CBC and GCM
 * at the two key widths TLS names.
 */

#define CAMELLIA128_KEY_OK(len) ((len) == CAMELLIA128_KEYLEN)
CIPHER_CBC_REGISTRY(camellia128_cbc_entry, struct camellia_ctx, CAMELLIA128_KEYLEN, CAMELLIA_BLOCKLEN,
		    CAMELLIA128_KEY_OK, camellia_cbc_init_ctx_iv,
		    camellia_cbc_encrypt, camellia_cbc_decrypt)
CIPHER_AEAD_KEYING(camellia128_gcm_keying, CAMELLIA128_KEYLEN)
#define CAMELLIA256_KEY_OK(len) ((len) == CAMELLIA256_KEYLEN)
CIPHER_CBC_REGISTRY(camellia256_cbc_entry, struct camellia_ctx, CAMELLIA256_KEYLEN, CAMELLIA_BLOCKLEN,
		    CAMELLIA256_KEY_OK, camellia_cbc_init_ctx_iv,
		    camellia_cbc_encrypt, camellia_cbc_decrypt)
CIPHER_AEAD_KEYING(camellia256_gcm_keying, CAMELLIA256_KEYLEN)
CIPHER_AEAD_CRYPT(camellia_gcm_entry,
		  camellia_gcm_encrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len),
		  camellia_gcm_decrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len))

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
	.init = camellia128_gcm_keying_init,
	.set_key = camellia128_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = camellia_gcm_entry_decrypt,
	.encrypt = camellia_gcm_entry_encrypt,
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
	.init = camellia256_gcm_keying_init,
	.set_key = camellia256_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = camellia_gcm_entry_decrypt,
	.encrypt = camellia_gcm_entry_encrypt,
};

CRYPTO_MODULE(cipher, cipher_camellia,
              &camellia128_cbc_algorithm,
              &camellia256_cbc_algorithm,
              &camellia128_gcm_algorithm,
              &camellia256_gcm_algorithm);
