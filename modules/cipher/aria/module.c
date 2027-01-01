#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include <crypto/cipher/aria.h>
#include "../registry.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

/*
 * The registry entries for the loadable-module build: ARIA in CBC and GCM
 * at the two key widths TLS names.
 */

#define ARIA128_KEY_OK(len) ((len) == ARIA128_KEYLEN)
CIPHER_CBC_REGISTRY(aria128_cbc_entry, struct aria_ctx, ARIA128_KEYLEN, ARIA_BLOCKLEN,
		    ARIA128_KEY_OK, aria_cbc_init_ctx_iv,
		    aria_cbc_encrypt, aria_cbc_decrypt)
CIPHER_AEAD_KEYING(aria128_gcm_keying, ARIA128_KEYLEN)
#define ARIA256_KEY_OK(len) ((len) == ARIA256_KEYLEN)
CIPHER_CBC_REGISTRY(aria256_cbc_entry, struct aria_ctx, ARIA256_KEYLEN, ARIA_BLOCKLEN,
		    ARIA256_KEY_OK, aria_cbc_init_ctx_iv,
		    aria_cbc_encrypt, aria_cbc_decrypt)
CIPHER_AEAD_KEYING(aria256_gcm_keying, ARIA256_KEYLEN)
CIPHER_AEAD_CRYPT(aria_gcm_entry,
		  aria_gcm_encrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len),
		  aria_gcm_decrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len))

static struct cipher_algorithm aria128_cbc_algorithm = {
	.name = "aria-128-cbc",
	.desc = "ARIA-128-CBC",
	.id = C_ARIA128,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct aria128_cbc_entry_state),
	.key_size = ARIA128_KEYLEN,
	.block_size = ARIA_BLOCKLEN,
	.iv_size = ARIA_BLOCKLEN,
	.init = aria128_cbc_entry_init,
	.set_key = aria128_cbc_entry_set_key,
	.set_iv = aria128_cbc_entry_set_iv,
	.decrypt = aria128_cbc_entry_decrypt,
	.encrypt = aria128_cbc_entry_encrypt,
	.decrypt_inplace = aria128_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aria128_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm aria256_cbc_algorithm = {
	.name = "aria-256-cbc",
	.desc = "ARIA-256-CBC",
	.id = C_ARIA256,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct aria256_cbc_entry_state),
	.key_size = ARIA256_KEYLEN,
	.block_size = ARIA_BLOCKLEN,
	.iv_size = ARIA_BLOCKLEN,
	.init = aria256_cbc_entry_init,
	.set_key = aria256_cbc_entry_set_key,
	.set_iv = aria256_cbc_entry_set_iv,
	.decrypt = aria256_cbc_entry_decrypt,
	.encrypt = aria256_cbc_entry_encrypt,
	.decrypt_inplace = aria256_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aria256_cbc_entry_encrypt_inplace,
};

static struct cipher_algorithm aria128_gcm_algorithm = {
	.name = "aria-128-gcm",
	.desc = "ARIA-128-GCM",
	.id = C_ARIA128,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = ARIA128_KEYLEN,
	.block_size = ARIA_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = aria128_gcm_keying_init,
	.set_key = aria128_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = aria_gcm_entry_decrypt,
	.encrypt = aria_gcm_entry_encrypt,
};

static struct cipher_algorithm aria256_gcm_algorithm = {
	.name = "aria-256-gcm",
	.desc = "ARIA-256-GCM",
	.id = C_ARIA256,
	.mode = M_GCM,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_aead_state),
	.key_size = ARIA256_KEYLEN,
	.block_size = ARIA_BLOCKLEN,
	.iv_size = 12,
	.mac_size = 16,
	.init = aria256_gcm_keying_init,
	.set_key = aria256_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = aria_gcm_entry_decrypt,
	.encrypt = aria_gcm_entry_encrypt,
};

CRYPTO_MODULE(cipher, cipher_aria,
              &aria128_cbc_algorithm,
              &aria256_cbc_algorithm,
              &aria128_gcm_algorithm,
              &aria256_gcm_algorithm);
