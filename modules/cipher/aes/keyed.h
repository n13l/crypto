/*
 * AES in CBC, GCM and CCM:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_AES_KEYED_H__
#define __OSS_CRYPTO_CIPHER_AES_KEYED_H__

#include <crypto/cipher/aes.h>
#include <crypto/cipher/aes/gcm.h>
#include <crypto/cipher/aes/ccm.h>
#include <modules/cipher/registry.h>

#define AES128_KEY_OK(len) ((len) == AES128_KEYLEN)
#define AES128_SCHED(ctx, key, len, iv) aes128_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(aes128_cbc_entry, struct aes128_ctx, AES128_KEYLEN, AES_BLOCKLEN,
		    AES128_KEY_OK, AES128_SCHED,
		    aes128_cbc_encrypt, aes128_cbc_decrypt)

#define AES256_KEY_OK(len) ((len) == AES256_KEYLEN)
#define AES256_SCHED(ctx, key, len, iv) aes256_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(aes256_cbc_entry, struct aes256_ctx, AES256_KEYLEN, AES_BLOCKLEN,
		    AES256_KEY_OK, AES256_SCHED,
		    aes256_cbc_encrypt, aes256_cbc_decrypt)

/* RFC 5116: the tag follows the ciphertext, 8 bytes of it in CCM_8 (RFC 6655) */
CIPHER_AEAD_KEYING(aes128_aead, AES128_KEYLEN)
CIPHER_AEAD_KEYING(aes256_aead, AES256_KEYLEN)
CIPHER_AEAD_CRYPT(aes_gcm_entry, 16,
		  aes_gcm_encrypt_aad(out, msg, (int)len, aad, aad_len, c->key,
				      c->key_len, c->iv, c->iv_len),
		  aes_gcm_decrypt_aad(out, msg, (int)len, aad, aad_len, c->key,
				      c->key_len, c->iv, c->iv_len))
#define AES_CCM_CRYPT(_p, _tag) \
CIPHER_AEAD_CRYPT(_p, _tag, \
		  aes_ccm_encrypt_aad(out, msg, (int)len, aad, aad_len, \
				      c->key, c->key_len, c->iv, c->iv_len, \
				      _tag), \
		  aes_ccm_decrypt_aad(out, msg, (int)len, aad, aad_len, \
				      c->key, c->key_len, c->iv, c->iv_len, \
				      _tag))
AES_CCM_CRYPT(aes_ccm_entry, AES_CCM_TAG_LEN)
AES_CCM_CRYPT(aes_ccm_8_entry, AES_CCM_8_TAG_LEN)
#undef AES_CCM_CRYPT

#undef AES128_KEY_OK
#undef AES128_SCHED
#undef AES256_KEY_OK
#undef AES256_SCHED

#endif
