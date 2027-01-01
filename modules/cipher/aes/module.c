#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include <crypto/cipher/aes.h>
#include <crypto/cipher/aes/gcm.h>
#include "../registry.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

/* AES-128/256-CBC */

#define AES128_KEY_OK(len) ((len) == AES128_KEYLEN)
#define AES128_SCHED(ctx, key, len, iv) aes128_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(aes128_cbc_entry, struct aes128_ctx, AES128_KEYLEN, AES_BLOCKLEN,
		    AES128_KEY_OK, AES128_SCHED,
		    aes128_cbc_encrypt, aes128_cbc_decrypt)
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
	.decrypt_inplace = aes128_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aes128_cbc_entry_encrypt_inplace,
};

#define AES256_KEY_OK(len) ((len) == AES256_KEYLEN)
#define AES256_SCHED(ctx, key, len, iv) aes256_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(aes256_cbc_entry, struct aes256_ctx, AES256_KEYLEN, AES_BLOCKLEN,
		    AES256_KEY_OK, AES256_SCHED,
		    aes256_cbc_encrypt, aes256_cbc_decrypt)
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
	.decrypt_inplace = aes256_cbc_entry_decrypt_inplace,
	.encrypt_inplace = aes256_cbc_entry_encrypt_inplace,
};

/* AES-128/256-GCM AEAD (RFC 5116): encrypt appends the 16-byte tag to the
 * ciphertext, decrypt expects the tag trailing the ciphertext and verifies
 * it. No associated data is authenticated. */

CIPHER_AEAD_KEYING(aes128_gcm_keying, AES128_KEYLEN)
CIPHER_AEAD_KEYING(aes256_gcm_keying, AES256_KEYLEN)
CIPHER_AEAD_CRYPT(aes_gcm_entry,
		  aes_gcm_encrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len),
		  aes_gcm_decrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len))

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
	.init = aes128_gcm_keying_init,
	.set_key = aes128_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = aes_gcm_entry_decrypt,
	.encrypt = aes_gcm_entry_encrypt,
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
	.init = aes256_gcm_keying_init,
	.set_key = aes256_gcm_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = aes_gcm_entry_decrypt,
	.encrypt = aes_gcm_entry_encrypt,
};

static void __init__priority__(CRYPTO_MODULE_SETUP) cipher_aes_setup(void)
{
	aes_init_keygen_tables();
}

CRYPTO_MODULE(cipher, cipher_aes,
              &aes128_cbc_algorithm, &aes256_cbc_algorithm,
              &aes128_gcm_algorithm, &aes256_gcm_algorithm);
