/*
 * SM4 in CBC, GCM and CCM:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_SM4_KEYED_H__
#define __OSS_CRYPTO_CIPHER_SM4_KEYED_H__

#include <crypto/cipher/sm4.h>
#include <modules/cipher/registry.h>

#define SM4_KEY_OK(len) ((len) == SM4_KEYLEN)
#define SM4_SCHED(ctx, key, len, iv) sm4_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(sm4_cbc_entry, struct sm4_ctx, SM4_KEYLEN, SM4_BLOCKLEN,
		    SM4_KEY_OK, SM4_SCHED, sm4_cbc_encrypt, sm4_cbc_decrypt)

/* RFC 8998: the tag follows the ciphertext */
CIPHER_AEAD_KEYING(sm4_aead, SM4_KEYLEN)
CIPHER_AEAD_CRYPT(sm4_gcm_entry, 16,
		  sm4_gcm_encrypt_aad(out, msg, (int)len, aad, aad_len, c->key,
				      c->key_len, c->iv, c->iv_len),
		  sm4_gcm_decrypt_aad(out, msg, (int)len, aad, aad_len, c->key,
				      c->key_len, c->iv, c->iv_len))
#define SM4_CCM_CRYPT(_p, _tag) \
CIPHER_AEAD_CRYPT(_p, _tag, \
		  sm4_ccm_encrypt_aad(out, msg, (int)len, aad, aad_len, \
				      c->key, c->key_len, c->iv, c->iv_len, \
				      _tag), \
		  sm4_ccm_decrypt_aad(out, msg, (int)len, aad, aad_len, \
				      c->key, c->key_len, c->iv, c->iv_len, \
				      _tag))
SM4_CCM_CRYPT(sm4_ccm_entry, 16)
SM4_CCM_CRYPT(sm4_ccm_8_entry, 8)
#undef SM4_CCM_CRYPT

#undef SM4_KEY_OK
#undef SM4_SCHED

#endif
