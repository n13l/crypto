/*
 * ChaCha20-Poly1305:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_CHACHA_KEYED_H__
#define __OSS_CRYPTO_CIPHER_CHACHA_KEYED_H__

#include <crypto/cipher/chachapoly.h>
#include <modules/cipher/registry.h>

/* ChaCha20-Poly1305 AEAD (RFC 7539): decrypt expects the 16-byte tag
 * appended to the ciphertext, encrypt appends it to the output. */

#define CHACHAPOLY_NONCE_LEN 12

struct cipher_chachapoly {
	struct chachapoly_ctx ctx;
	u8 iv[CHACHAPOLY_NONCE_LEN];
	unsigned int iv_len;
	unsigned int iv_spent;	/* encrypted under already, see ../registry.h */
};

STATIC_ASSERT(sizeof(struct cipher_chachapoly) <= CIPHER_CTXT_SIZE_MAX,
	       "ChaCha20-Poly1305 context is too large");

static inline void
chachapoly_algorithm_init(struct cipher *cipher,
			  const u8 *key, unsigned int key_len,
			  const u8 *iv, unsigned int iv_len,
			  const u8 *mac, unsigned int mac_len)
{
	struct cipher_chachapoly *c = (struct cipher_chachapoly *)cipher;

	(void)mac; (void)mac_len;
	memset(c, 0, sizeof(*c));
	/* a context left unkeyed has key_bits 0 and refuses to run */
	if (key && key_len == CHACHA_MAXKEYLEN)
		chachapoly_init(&c->ctx, key, key_len * 8);
	if (iv && iv_len == CHACHAPOLY_NONCE_LEN) {
		memcpy(c->iv, iv, iv_len);
		c->iv_len = iv_len;
	}
}

static inline void
chachapoly_algorithm_set_key(struct cipher *cipher, const u8 *key,
			     unsigned int len)
{
	struct cipher_chachapoly *c = (struct cipher_chachapoly *)cipher;

	crypto_clear(&c->ctx, sizeof(c->ctx));
	if (key && len == CHACHA_MAXKEYLEN)
		chachapoly_init(&c->ctx, key, len * 8);
}

static inline void
chachapoly_algorithm_set_iv(struct cipher *cipher, const u8 *iv,
			    unsigned int len)
{
	struct cipher_chachapoly *c = (struct cipher_chachapoly *)cipher;

	c->iv_len = 0;
	if (!iv || len != CHACHAPOLY_NONCE_LEN)
		return;
	memcpy(c->iv, iv, len);
	c->iv_len = len;
	c->iv_spent = 0;
}

static inline int
chachapoly_algorithm_decrypt_aad(struct cipher *cipher, const u8 *aad,
				 unsigned int aad_len, const u8 *msg,
				 unsigned int len, u8 *out,
				 unsigned int *out_len)
{
	struct cipher_chachapoly *c = (struct cipher_chachapoly *)cipher;

	*out_len = 0;
	if (!c->ctx.key_bits || !c->iv_len || len < POLY1305_TAGLEN ||
	    len > INT32_MAX || aad_len > INT32_MAX)
		return -1;
	len -= POLY1305_TAGLEN;
	if (chachapoly_crypt(&c->ctx, c->iv, aad, (int)aad_len, (void *)msg,
			     (int)len, out, (void *)(msg + len),
			     POLY1305_TAGLEN, 0))
		return -1;
	*out_len = len;
	return 0;
}

static inline int
chachapoly_algorithm_encrypt_aad(struct cipher *cipher, const u8 *aad,
				 unsigned int aad_len, const u8 *msg,
				 unsigned int len, u8 *out,
				 unsigned int *out_len)
{
	struct cipher_chachapoly *c = (struct cipher_chachapoly *)cipher;

	*out_len = 0;
	if (!c->ctx.key_bits || !c->iv_len || c->iv_spent ||
	    len > INT32_MAX - POLY1305_TAGLEN || aad_len > INT32_MAX)
		return -1;
	c->iv_spent = 1;
	if (chachapoly_crypt(&c->ctx, c->iv, aad, (int)aad_len, (void *)msg,
			     (int)len, out, out + len, POLY1305_TAGLEN, 1))
		return -1;
	*out_len = len + POLY1305_TAGLEN;
	return 0;
}

CIPHER_AEAD_VOID(chachapoly_algorithm)

#endif
