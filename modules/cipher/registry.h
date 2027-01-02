/*
 * The keying rules of struct cipher, for every cipher, whether it is reached by
 * its id where it is built in (<crypto/internal/cipher.h>) or through the
 * registry as a module's. Each cipher has them applied to its functions in a
 * keyed.h beside its source, which both include.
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
 *
 * The _aad functions are the ones that answer, 0 or -1, and with that tell an
 * empty message from a refusal. Associated data is for an AEAD, and with any
 * other cipher it is refused and not ignored.
 */
#ifndef __OSS_CRYPTO_CIPHER_REGISTRY_H__
#define __OSS_CRYPTO_CIPHER_REGISTRY_H__

#include <stdint.h>
#include <string.h>
#include <crypto/cipher.h>
#include <crypto/internal/cipher/wipe.h>

/*
 * The _aad functions of a cipher that has no use for associated data. |_ready|
 * is an expression over c, its state: whether it was keyed.
 */
#define CIPHER_NO_AAD_ONE(_p, _state, _ready, _dir)			\
static inline int							\
_p##_##_dir##_aad(struct cipher *cipher, const u8 *aad,			\
		  unsigned int aad_len, const u8 *msg, unsigned int len,	\
		  u8 *out, unsigned int *out_len)			\
{									\
	_state *c = (_state *)cipher;					\
									\
	(void)aad;							\
	*out_len = 0;							\
	if (aad_len || !(_ready))					\
		return -1;						\
	_p##_##_dir(cipher, msg, len, out, out_len);			\
	return *out_len == len ? 0 : -1;				\
}
#define CIPHER_NO_AAD(_p, _state, _ready) \
	CIPHER_NO_AAD_ONE(_p, _state, _ready, encrypt) \
	CIPHER_NO_AAD_ONE(_p, _state, _ready, decrypt)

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
STATIC_ASSERT(sizeof(struct _p##_state) <= CIPHER_CTXT_SIZE_MAX,	\
	       "CBC context is too large");				\
static inline int							\
_p##_ready(const struct _p##_state *c)					\
{									\
	return c->key_len && c->iv_len;					\
}									\
static inline void							\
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
static inline void							\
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
static inline void							\
_p##_init(struct cipher *cipher, const u8 *key, unsigned int key_len,	\
	  const u8 *iv, unsigned int iv_len,				\
	  const u8 *mac, unsigned int mac_len)				\
{									\
	(void)mac; (void)mac_len;					\
	memset(cipher, 0, sizeof(struct _p##_state));			\
	_p##_set_key(cipher, key, key_len);				\
	_p##_set_iv(cipher, iv, iv_len);				\
}									\
static inline void							\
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
static inline void							\
_p##_encrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_crypt(cipher, msg, len, out, out_len, 1);			\
}									\
static inline void							\
_p##_decrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_crypt(cipher, msg, len, out, out_len, 0);			\
}									\
static inline void							\
_p##_encrypt_inplace(struct cipher *cipher, u8 *msg, unsigned int len)	\
{									\
	unsigned int n;							\
									\
	_p##_crypt(cipher, msg, len, msg, &n, 1);			\
	if (n != len)							\
		crypto_clear(msg, len);					\
}									\
static inline void							\
_p##_decrypt_inplace(struct cipher *cipher, u8 *msg, unsigned int len)	\
{									\
	unsigned int n;							\
									\
	_p##_crypt(cipher, msg, len, msg, &n, 0);			\
	if (n != len)							\
		crypto_clear(msg, len);					\
}									\
CIPHER_NO_AAD(_p, struct _p##_state, _p##_ready(c))

#define CIPHER_AEAD_NONCE_MAX 16
#define CIPHER_AEAD_TAG_LEN   16

struct cipher_aead_state {
	u8 key[32];
	u8 iv[CIPHER_AEAD_NONCE_MAX];
	unsigned int key_len;
	unsigned int iv_len;
	unsigned int iv_spent;	/* encrypted under already */
};

STATIC_ASSERT(sizeof(struct cipher_aead_state) <= CIPHER_CTXT_SIZE_MAX,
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

/* the init, set_key and set_iv of one key width */
#define CIPHER_AEAD_KEYING(_p, _klen)					\
static inline void							\
_p##_set_key(struct cipher *cipher, const u8 *key, unsigned int len)	\
{									\
	cipher_aead_key(cipher, key, len, _klen);			\
}									\
static inline void							\
_p##_set_iv(struct cipher *cipher, const u8 *iv, unsigned int len)	\
{									\
	cipher_aead_set_iv(cipher, iv, len);				\
}									\
static inline void							\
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
 * The encrypt and decrypt of one mode, with a tag of |_tag| bytes. |_call_enc|
 * and |_call_dec| are expressions over c, aad, aad_len, out, msg and len that
 * return 0 on success.
 */
#define CIPHER_AEAD_CRYPT(_p, _tag, _call_enc, _call_dec)		\
static inline int							\
_p##_encrypt_aad(struct cipher *cipher, const u8 *aad,			\
		 unsigned int aad_len, const u8 *msg, unsigned int len,	\
		 u8 *out, unsigned int *out_len)			\
{									\
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;	\
									\
	*out_len = 0;							\
	if (!c->key_len || !c->iv_len || c->iv_spent ||			\
	    len > INT32_MAX - (_tag))					\
		return -1;						\
	c->iv_spent = 1;						\
	if (_call_enc)							\
		return -1;						\
	*out_len = len + (_tag);					\
	return 0;							\
}									\
static inline int							\
_p##_decrypt_aad(struct cipher *cipher, const u8 *aad,			\
		 unsigned int aad_len, const u8 *msg, unsigned int len,	\
		 u8 *out, unsigned int *out_len)			\
{									\
	struct cipher_aead_state *c = (struct cipher_aead_state *)cipher;	\
									\
	*out_len = 0;							\
	if (!c->key_len || !c->iv_len || len < (_tag) || len > INT32_MAX)	\
		return -1;						\
	if (_call_dec)							\
		return -1;						\
	*out_len = len - (_tag);					\
	return 0;							\
}									\
CIPHER_AEAD_VOID(_p)

/* the same without associated data, which *out_len alone answers for */
#define CIPHER_AEAD_VOID(_p)						\
static inline void							\
_p##_encrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_encrypt_aad(cipher, NULL, 0, msg, len, out, out_len);	\
}									\
static inline void							\
_p##_decrypt(struct cipher *cipher, const u8 *msg, unsigned int len,	\
	     u8 *out, unsigned int *out_len)				\
{									\
	_p##_decrypt_aad(cipher, NULL, 0, msg, len, out, out_len);	\
}

#endif
