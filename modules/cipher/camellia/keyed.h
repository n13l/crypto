/*
 * Camellia in CBC and GCM, at the two key widths TLS names:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_CAMELLIA_KEYED_H__
#define __OSS_CRYPTO_CIPHER_CAMELLIA_KEYED_H__

#include <crypto/cipher/camellia.h>
#include <modules/cipher/registry.h>

#define CAMELLIA128_KEY_OK(len) ((len) == CAMELLIA128_KEYLEN)
CIPHER_CBC_REGISTRY(camellia128_cbc_entry, struct camellia_ctx, CAMELLIA128_KEYLEN, CAMELLIA_BLOCKLEN,
		    CAMELLIA128_KEY_OK, camellia_cbc_init_ctx_iv,
		    camellia_cbc_encrypt, camellia_cbc_decrypt)
CIPHER_AEAD_KEYING(camellia128_aead, CAMELLIA128_KEYLEN)
#define CAMELLIA256_KEY_OK(len) ((len) == CAMELLIA256_KEYLEN)
CIPHER_CBC_REGISTRY(camellia256_cbc_entry, struct camellia_ctx, CAMELLIA256_KEYLEN, CAMELLIA_BLOCKLEN,
		    CAMELLIA256_KEY_OK, camellia_cbc_init_ctx_iv,
		    camellia_cbc_encrypt, camellia_cbc_decrypt)
CIPHER_AEAD_KEYING(camellia256_aead, CAMELLIA256_KEYLEN)

/* RFC 6367: the tag follows the ciphertext */
CIPHER_AEAD_CRYPT(camellia_gcm_entry, 16,
		  camellia_gcm_encrypt_aad(out, msg, (int)len, aad, aad_len,
				      c->key, c->key_len, c->iv, c->iv_len),
		  camellia_gcm_decrypt_aad(out, msg, (int)len, aad, aad_len,
				      c->key, c->key_len, c->iv, c->iv_len))

#undef CAMELLIA128_KEY_OK
#undef CAMELLIA256_KEY_OK

#endif
