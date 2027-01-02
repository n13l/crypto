/*
 * ARIA in CBC and GCM, at the two key widths TLS names:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_ARIA_KEYED_H__
#define __OSS_CRYPTO_CIPHER_ARIA_KEYED_H__

#include <crypto/cipher/aria.h>
#include <modules/cipher/registry.h>

#define ARIA128_KEY_OK(len) ((len) == ARIA128_KEYLEN)
CIPHER_CBC_REGISTRY(aria128_cbc_entry, struct aria_ctx, ARIA128_KEYLEN, ARIA_BLOCKLEN,
		    ARIA128_KEY_OK, aria_cbc_init_ctx_iv,
		    aria_cbc_encrypt, aria_cbc_decrypt)
CIPHER_AEAD_KEYING(aria128_aead, ARIA128_KEYLEN)
#define ARIA256_KEY_OK(len) ((len) == ARIA256_KEYLEN)
CIPHER_CBC_REGISTRY(aria256_cbc_entry, struct aria_ctx, ARIA256_KEYLEN, ARIA_BLOCKLEN,
		    ARIA256_KEY_OK, aria_cbc_init_ctx_iv,
		    aria_cbc_encrypt, aria_cbc_decrypt)
CIPHER_AEAD_KEYING(aria256_aead, ARIA256_KEYLEN)

/* RFC 6209: the tag follows the ciphertext */
CIPHER_AEAD_CRYPT(aria_gcm_entry, 16,
		  aria_gcm_encrypt_aad(out, msg, (int)len, aad, aad_len,
				      c->key, c->key_len, c->iv, c->iv_len),
		  aria_gcm_decrypt_aad(out, msg, (int)len, aad, aad_len,
				      c->key, c->key_len, c->iv, c->iv_len))

#undef ARIA128_KEY_OK
#undef ARIA256_KEY_OK

#endif
