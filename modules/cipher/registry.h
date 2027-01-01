/*
 * The keying rules shared by the registry entries of the loadable modules.
 *
 * All of them fail closed. A context that has not been given a key and an IV
 * of exactly the right size produces no output: *out_len is 0 and |out| is not
 * written. The in-place forms have no way to report that, so they wipe the
 * buffer rather than hand back what may be plaintext about to be sent. A key
 * or an IV of the wrong size drops the one held before, so that a rejected
 * set_iv() cannot lead to the previous nonce being used again.
 *
 * An AEAD nonce encrypts once: the next encrypt is refused the same way until
 * set_iv() or init() gives another. Decrypting neither spends a nonce nor
 * needs an unspent one.
 *
 * CBC takes whole blocks only; the record layer owns the padding.
 */
#ifndef __OSS_CRYPTO_CIPHER_REGISTRY_H__
#define __OSS_CRYPTO_CIPHER_REGISTRY_H__

#include <string.h>
#include <crypto/cipher.h>
#include <crypto/internal/cipher/wipe.h>

/*
 * |_keyok| says whether a key length belongs to this entry, |_sched| rebuilds
 * the block cipher context from a key and an IV.
 */
#define CIPHER_CBC_REGISTRY(_p, _ctx, _keymax, _blk, _keyok, _sched, _enc, _dec)\
struct _p##_state {							\
	_ctx ctx;							\
	u8 key[_keymax];						\
	u8 iv[_blk];							\
	unsigned int key_len;						\
	unsigned int iv_len;						\
};									\
_Static_assert(sizeof(struct _p##_state) <= CIPHER_CTXT_SIZE_MAX,	\
	       "CBC context is too large");				\
static int								\
_p##_ready(const struct _p##_state *c)					\
{									\
	return c->key_len && c->iv_len;					\
}									\
static void								\
_p##_set_key(struct cipher *cipher, const u8 *key, unsigned int len)	\
{									\
	struct _p##_state *c = (struct _p##_state *)cipher;		\
									\
	crypto_clear(c->key, sizeof(c->key));				\
	crypto_clear(&c->ctx, sizeof(c->ctx));				\
	c->key_len = 0;							\
	if (!key || !_keyok(len))					\
		return;							\
	memcpy(c->key, key, len);					\
	c->key_len = len;						\
	if (_p##_ready(c))						\
		_sched(&c->ctx, c->key, c->key_len, c->iv);		\
}									\
static void								\
_p##_set_iv(struct cipher *cipher, const u8 *iv, unsigned int len)	\
{									\
	struct _p##_state *c = (struct _p##_state *)cipher;		\
									\
	c->iv_len = 0;							\
	if (!iv || len != (_blk))					\
		return;							\
	memcpy(c->iv, iv, len);						\
	c->iv_len = len;						\
	if (_p##_ready(c))						\
		_sched(&c->ctx, c->key, c->key_len, c->iv);		\
}									\
static void								\
_p##_init(struct cipher *cipher, const u8 *key, unsigned int key_len,	\
	  const u8 *iv, unsigned int iv_len,				\
	  const u8 *mac, unsigned int mac_len)				\
{									\
	(void)mac; (void)mac_len;					\
	memset(cipher, 0, sizeof(struct _p##_state));			\
	_p##_set_key(cipher, key, key_len);				\
	_p##_set_iv(cipher, iv, iv_len);				\
}									\
static void								\
_p##_crypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	   u8 *out, unsigned int *out_len, int enc)			\
{									\
	struct _p##_state *c = (struct _p##_state *)cipher;		\
									\
	*out_len = 0;							\
	if (!_p##_ready(c) || len % (_blk))				\
		return;							\
	memmove(out, msg, len);						\
	if (enc)							\
		_enc(&c->ctx, out, len);				\
	else								\
		_dec(&c->ctx, out, len);				\
	*out_len = len;							\
}									\
static void								\
_p##_encrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_crypt(cipher, msg, len, out, out_len, 1);			\
}									\
static void								\
_p##_decrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_crypt(cipher, msg, len, out, out_len, 0);			\
}									\
static void								\
_p##_encrypt_inplace(struct cipher *cipher, u8 *msg, unsigned int len)	\
{									\
	unsigned int n;							\
									\
	_p##_crypt(cipher, msg, len, msg, &n, 1);			\
	if (n != len)							\
		crypto_clear(msg, len);					\
}									\
static void								\
_p##_decrypt_inplace(struct cipher *cipher, u8 *msg, unsigned int len)	\
{									\
	unsigned int n;							\
									\
	_p##_crypt(cipher, msg, len, msg, &n, 0);			\
	if (n != len)							\
		crypto_clear(msg, len);					\
}

#define CIPHER_AEAD_NONCE_MAX 16
#define CIPHER_AEAD_TAG_LEN   16

struct cipher_aead_state {
	u8 key[32];
	u8 iv[CIPHER_AEAD_NONCE_MAX];
	unsigned int key_len;
	unsigned int iv_len;
	unsigned int iv_spent;	/* encrypted under already */
};

_Static_assert(sizeof(struct cipher_aead_state) <= CIPHER_CTXT_SIZE_MAX,
	       "AEAD context is too large");

static inline void
cipher_aead_key(struct cipher *cipher, const u8 *key, unsigned int len,
		unsigned int want)
{
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;

	crypto_clear(c->key, sizeof(c->key));
	c->key_len = 0;
	if (!key || len != want)
		return;
	memcpy(c->key, key, len);
	c->key_len = len;
}

static inline void
cipher_aead_set_iv(struct cipher *cipher, const u8 *iv, unsigned int len)
{
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;

	c->iv_len = 0;
	if (!iv || !len || len > CIPHER_AEAD_NONCE_MAX)
		return;
	memcpy(c->iv, iv, len);
	c->iv_len = len;
	c->iv_spent = 0;
}

/* the init and set_key of one key width */
#define CIPHER_AEAD_KEYING(_p, _klen)					\
static void								\
_p##_set_key(struct cipher *cipher, const u8 *key, unsigned int len)	\
{									\
	cipher_aead_key(cipher, key, len, _klen);			\
}									\
static void								\
_p##_init(struct cipher *cipher, const u8 *key, unsigned int key_len,	\
	  const u8 *iv, unsigned int iv_len,				\
	  const u8 *mac, unsigned int mac_len)				\
{									\
	(void)mac; (void)mac_len;					\
	memset(cipher, 0, sizeof(struct cipher_aead_state));		\
	cipher_aead_key(cipher, key, key_len, _klen);			\
	cipher_aead_set_iv(cipher, iv, iv_len);				\
}

/*
 * The encrypt and decrypt of one mode. |_call_enc| and |_call_dec| are
 * expressions over c, out, msg and len that return 0 on success.
 */
#define CIPHER_AEAD_CRYPT(_p, _call_enc, _call_dec)			\
static void								\
_p##_encrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;\
									\
	*out_len = 0;							\
	if (!c->key_len || !c->iv_len || c->iv_spent ||			\
	    len > INT32_MAX - CIPHER_AEAD_TAG_LEN)			\
		return;							\
	c->iv_spent = 1;						\
	if (!(_call_enc))						\
		*out_len = len + CIPHER_AEAD_TAG_LEN;			\
}									\
static void								\
_p##_decrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;\
									\
	*out_len = 0;							\
	if (!c->key_len || !c->iv_len || len < CIPHER_AEAD_TAG_LEN ||	\
	    len > INT32_MAX)						\
		return;							\
	if (!(_call_dec))						\
		*out_len = len - CIPHER_AEAD_TAG_LEN;			\
}

#endif
