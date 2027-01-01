#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include <crypto/cipher/sm4.h>
#include "../registry.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

/* SM4-CBC */

#define SM4_KEY_OK(len) ((len) == SM4_KEYLEN)
#define SM4_SCHED(ctx, key, len, iv) sm4_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(sm4_cbc_entry, struct sm4_ctx, SM4_KEYLEN, SM4_BLOCKLEN,
		    SM4_KEY_OK, SM4_SCHED, sm4_cbc_encrypt, sm4_cbc_decrypt)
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
	.decrypt_inplace = sm4_cbc_entry_decrypt_inplace,
	.encrypt_inplace = sm4_cbc_entry_encrypt_inplace,
};

/* SM4-GCM and SM4-CCM AEAD (RFC 8998): encrypt appends the 16-byte tag,
 * decrypt expects it trailing the ciphertext and verifies it. No associated
 * data through this interface, as with the AES entries beside it. */

CIPHER_AEAD_KEYING(sm4_keying, SM4_KEYLEN)
CIPHER_AEAD_CRYPT(sm4_gcm_entry,
		  sm4_gcm_encrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len),
		  sm4_gcm_decrypt(out, msg, (int)len, c->key, c->key_len,
				  c->iv, c->iv_len))
CIPHER_AEAD_CRYPT(sm4_ccm_entry,
		  sm4_ccm_encrypt_aad(out, msg, (int)len, NULL, 0, c->key,
				      c->key_len, c->iv, c->iv_len,
				      CIPHER_AEAD_TAG_LEN),
		  sm4_ccm_decrypt_aad(out, msg, (int)len, NULL, 0, c->key,
				      c->key_len, c->iv, c->iv_len,
				      CIPHER_AEAD_TAG_LEN))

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
	.init = sm4_keying_init,
	.set_key = sm4_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = sm4_gcm_entry_decrypt,
	.encrypt = sm4_gcm_entry_encrypt,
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
	.init = sm4_keying_init,
	.set_key = sm4_keying_set_key,
	.set_iv = cipher_aead_set_iv,
	.decrypt = sm4_ccm_entry_decrypt,
	.encrypt = sm4_ccm_entry_encrypt,
};

CRYPTO_MODULE(cipher, cipher_sm4,
              &sm4_cbc_algorithm,
              &sm4_gcm_algorithm,
              &sm4_ccm_algorithm);
