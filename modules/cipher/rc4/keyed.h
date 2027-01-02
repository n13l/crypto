/*
 * RC4:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_RC4_KEYED_H__
#define __OSS_CRYPTO_CIPHER_RC4_KEYED_H__

#include <crypto/cipher/rc4.h>
#include <modules/cipher/registry.h>

/*
 * RC4-128. The registered algorithm keeps the keystream state of one
 * direction, so init() is the only place a key may be set: RC4 has no IV to
 * re-seed from and re-keying mid-stream would silently rewind the keystream.
 * set_iv is therefore absent rather than a no-op.
 */

struct cipher_rc4 {
	struct rc4_ctx ctx;
	unsigned int keyed;	/* an unkeyed state would pass plaintext */
};

STATIC_ASSERT(sizeof(struct cipher_rc4) <= CIPHER_CTXT_SIZE_MAX,
	       "RC4 context is too large");

static inline void
rc4_algorithm_init(struct cipher *cipher, const u8 *key, unsigned int key_len,
		   const u8 *iv, unsigned int iv_len,
		   const u8 *mac, unsigned int mac_len)
{
	struct cipher_rc4 *c = (struct cipher_rc4 *)cipher;

	(void)iv; (void)iv_len; (void)mac; (void)mac_len;
	memset(c, 0, sizeof(*c));
	if (key && key_len && key_len <= RC4_KEYLEN_MAX) {
		rc4_init(&c->ctx, key, key_len);
		c->keyed = 1;
	}
}

static inline void
rc4_algorithm_set_key(struct cipher *cipher, const u8 *key, unsigned int len)
{
	struct cipher_rc4 *c = (struct cipher_rc4 *)cipher;

	crypto_clear(c, sizeof(*c));
	if (!key || !len || len > RC4_KEYLEN_MAX)
		return;
	rc4_init(&c->ctx, key, len);
	c->keyed = 1;
}

static inline void
rc4_algorithm_crypt(struct cipher *cipher, const u8 *msg, unsigned int len,
		    u8 *out, unsigned int *out_len)
{
	struct cipher_rc4 *c = (struct cipher_rc4 *)cipher;

	*out_len = 0;
	if (!c->keyed)
		return;
	memmove(out, msg, len);
	rc4_crypt(&c->ctx, out, len);
	*out_len = len;
}

static inline void
rc4_algorithm_crypt_inplace(struct cipher *cipher, u8 *msg, unsigned int len)
{
	struct cipher_rc4 *c = (struct cipher_rc4 *)cipher;

	if (!c->keyed) {
		crypto_clear(msg, len);
		return;
	}
	rc4_crypt(&c->ctx, msg, len);
}

static inline void
rc4_algorithm_encrypt(struct cipher *cipher, const u8 *msg, unsigned int len,
		      u8 *out, unsigned int *out_len)
{
	rc4_algorithm_crypt(cipher, msg, len, out, out_len);
}

/* one function each way, because RC4 is its own inverse */
static inline void
rc4_algorithm_decrypt(struct cipher *cipher, const u8 *msg, unsigned int len,
		      u8 *out, unsigned int *out_len)
{
	rc4_algorithm_crypt(cipher, msg, len, out, out_len);
}

CIPHER_NO_AAD(rc4_algorithm, struct cipher_rc4, c->keyed)

#endif
