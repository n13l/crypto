/*
 * Every cipher there is a known answer for, by the structure its id finds:
 * crypto_cipher_encrypt() and _decrypt(), and cipher_init() and the rest. The
 * same has to hold of one that is built in and one that was loaded, and where
 * it is neither all of it is refused. test_static and test_modules both run it.
 */
#ifndef __CRYPTO_UNIT_CIPHER_BY_ID_H__
#define __CRYPTO_UNIT_CIPHER_BY_ID_H__

#include "kat.h"

/* test_static has probes of its own, which it looks at the code of */
#ifndef cipher_once
#define cipher_once(_algo, _enc, ...) \
	((_enc) ? crypto_cipher_encrypt(_algo, __VA_ARGS__) : \
	          crypto_cipher_decrypt(_algo, __VA_ARGS__))
#define ctx_init cipher_init
#define ctx_set_iv cipher_set_iv
#define ctx_encrypt cipher_encrypt
#define ctx_decrypt cipher_decrypt
#endif

static int
only(const u8 *p, u8 c, unsigned int from, unsigned int to)
{
	for (; from < to; from++)
		if (p[from] != c)
			return 0;
	return 1;
}

static unsigned int
kat_key_len(const struct cipher_kat *k)
{
	switch (k->cipher) {
	case C_AES256: case C_ARIA256: case C_CAMELLIA256: case C_CHACHA20:
		return 32;
	case C_3DESEDE:
		return 24;
	default:
		return 16;
	}
}

/* refused: -1, no length, and nothing written */
#define REFUSED(_call) do { \
	memset(out, 0x55, sizeof(out)); \
	n = 12345; \
	assert_int_equal(_call, -1); \
	assert_int_equal(n, 0); \
	assert_true(only(out, 0x55, 0, sizeof(out))); \
} while (0)

/* done: 0, and @_len bytes of @_want and not one more */
#define DONE(_call, _want, _len) do { \
	memset(out, 0x55, sizeof(out)); \
	n = 12345; \
	assert_int_equal(_call, 0); \
	assert_int_equal(n, _len); \
	assert_memory_equal(out, _want, _len); \
	assert_true(only(out, 0x55, _len, sizeof(out))); \
} while (0)

/* whether the calls can compute with what a lookup answered */
static int
computes_cipher(const struct cipher_algorithm *a)
{
	return a && (a->built_in || (a->init && a->encrypt_aad &&
	             a->decrypt_aad && a->ctx_size <= CIPHER_CTXT_SIZE_MAX));
}

static struct cipher_algorithm *
cipher_of(const struct cipher_kat *k)
{
	return crypto_cipher_by_id(crypto_cipher_mkid(k->cipher, k->mode,
	                                              C_DIALECT_NONE));
}

static void
check_cipher(const struct cipher_kat *k, const struct cipher_algorithm *algo)
{
	const unsigned int aead = k->want_aad != NULL, kl = kat_key_len(k);
	const unsigned int tag = k->mode == M_CCM8 ? 8 : aead ? 16 : 0;
	const unsigned int blk = k->cipher == C_3DESEDE ? 8 : 16;
	const unsigned int ivl = aead ? 12 : k->mode == M_CBC ? blk : 0;
	const unsigned int len = k->len - tag, aadl = sizeof(kat_aad);
	u8 msg[64], out[96], sealed[16], bad[64];
	struct cipher c;
	unsigned int n;

	memset(msg, 'A', sizeof(msg));
	if (!computes_cipher(algo)) {
		REFUSED(cipher_once(algo, 1, rkey, kl, riv, ivl, NULL, 0, msg,
		                    len, out, &n));
		REFUSED(cipher_once(algo, 0, rkey, kl, riv, ivl, NULL, 0, k->want,
		                    k->len, out, &n));
		assert_int_equal(ctx_init(&c, algo, rkey, kl, riv, ivl), -1);
		assert_int_equal(ctx_set_iv(&c, riv, ivl), -1);
		REFUSED(ctx_encrypt(&c, NULL, 0, msg, len, out, &n));
		REFUSED(ctx_decrypt(&c, NULL, 0, k->want, k->len, out, &n));
		return;
	}

	/* the structure says which it is, whichever it came from */
	assert_string_equal(algo->name, k->name);
	assert_int_equal(algo->id, k->cipher);
	assert_int_equal(algo->mode, k->mode);
	assert_int_equal(algo->index, crypto_cipher_mkid(k->cipher, k->mode,
	                                                 C_DIALECT_NONE));
	assert_int_equal(algo->key_size, kl);
	assert_int_equal(algo->iv_size, ivl);
	assert_int_equal(algo->mac_size, tag);
	assert_int_equal(algo->type == C_TYPE_AEAD, aead);
#ifndef CONFIG_MODULES
	assert_null(algo->encrypt_aad);
	assert_null(algo->init);
#endif

	DONE(cipher_once(algo, 1, rkey, kl, riv, ivl, NULL, 0, msg, len, out, &n),
	     k->want, k->len);
	DONE(cipher_once(algo, 0, rkey, kl, riv, ivl, NULL, 0, k->want, k->len,
	                 out, &n), msg, len);

	/* a key that is not one of its, and where there is one, an IV */
	REFUSED(cipher_once(algo, 1, NULL, 0, riv, ivl, NULL, 0, msg, len, out,
	                    &n));
	REFUSED(cipher_once(algo, 0, NULL, 0, riv, ivl, NULL, 0, k->want, k->len,
	                    out, &n));
	if (ivl) {
		REFUSED(cipher_once(algo, 1, rkey, kl - 1, riv, ivl, NULL, 0, msg,
		                    len, out, &n));
		REFUSED(cipher_once(algo, 1, rkey, kl, NULL, 0, NULL, 0, msg, len,
		                    out, &n));
	}

	if (aead) {
		DONE(cipher_once(algo, 1, rkey, kl, riv, ivl, kat_aad, aadl, msg,
		                 len, out, &n), k->want_aad, k->len);
		DONE(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad, aadl,
		                 k->want_aad, k->len, out, &n), msg, len);
		/* of nothing it is the tag, and that is not a refusal */
		assert_int_equal(cipher_once(algo, 1, rkey, kl, riv, ivl, kat_aad,
		                             aadl, msg, 0, sealed, &n), 0);
		assert_int_equal(n, tag);
		DONE(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad, aadl,
		                 sealed, tag, out, &n), msg, 0);
		REFUSED(cipher_once(algo, 0, rkey, kl, riv, ivl, NULL, 0,
		                    k->want, tag - 1, out, &n));
#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
		/* other data, none, and a tag that is not it: no length */
		n = 1;
		assert_int_equal(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad,
		                             aadl - 1, k->want_aad, k->len, out,
		                             &n), -1);
		assert_int_equal(n, 0);
		n = 1;
		assert_int_equal(cipher_once(algo, 0, rkey, kl, riv, ivl, NULL, 0,
		                             k->want_aad, k->len, out, &n), -1);
		assert_int_equal(n, 0);
		memcpy(bad, k->want_aad, k->len);
		bad[k->len - 1] ^= 1;
		n = 1;
		assert_int_equal(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad,
		                             aadl, bad, k->len, out, &n), -1);
		assert_int_equal(n, 0);
		sealed[0] ^= 1;
		n = 1;
		assert_int_equal(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad,
		                             aadl, sealed, tag, out, &n), -1);
		assert_int_equal(n, 0);
#endif
	} else {
		/* data nobody would look at is not passed over in silence */
		REFUSED(cipher_once(algo, 1, rkey, kl, riv, ivl, kat_aad, aadl,
		                    msg, len, out, &n));
		REFUSED(cipher_once(algo, 0, rkey, kl, riv, ivl, kat_aad, aadl,
		                    k->want, k->len, out, &n));
	}
	if (k->mode == M_CBC)
		REFUSED(cipher_once(algo, 1, rkey, kl, riv, ivl, NULL, 0, msg,
		                    blk + 1, out, &n));
	(void)bad;

	/* a context without a key does nothing, nor of nothing says it did */
	assert_int_equal(ctx_init(&c, algo, NULL, 0, riv, ivl), 0);
	REFUSED(ctx_encrypt(&c, NULL, 0, msg, len, out, &n));
	REFUSED(ctx_encrypt(&c, NULL, 0, msg, 0, out, &n));
	REFUSED(ctx_decrypt(&c, NULL, 0, k->want, k->len, out, &n));
	REFUSED(ctx_decrypt(&c, NULL, 0, k->want, tag, out, &n));

	/* over a context */
	assert_int_equal(ctx_init(&c, algo, rkey, kl, riv, ivl), 0);
	if (aead) {
		DONE(ctx_encrypt(&c, kat_aad, aadl, msg, len, out, &n),
		     k->want_aad, k->len);
		DONE(ctx_decrypt(&c, kat_aad, aadl, k->want_aad, k->len, out,
		                 &n), msg, len);
		/* a nonce encrypts once */
		REFUSED(ctx_encrypt(&c, kat_aad, aadl, msg, len, out, &n));
		assert_int_equal(ctx_set_iv(&c, riv, ivl), 0);
		DONE(ctx_encrypt(&c, NULL, 0, msg, len, out, &n), k->want,
		     k->len);
	} else {
		/* it goes on from where it was */
		DONE(ctx_encrypt(&c, NULL, 0, msg, blk, out, &n), k->want, blk);
		DONE(ctx_encrypt(&c, NULL, 0, msg, k->len - blk, out, &n),
		     k->want + blk, k->len - blk);
		assert_int_equal(ctx_init(&c, algo, rkey, kl, riv, ivl), 0);
		DONE(ctx_decrypt(&c, NULL, 0, k->want, blk, out, &n), msg, blk);
		DONE(ctx_decrypt(&c, NULL, 0, k->want + blk, k->len - blk, out,
		                 &n), msg, k->len - blk);
		REFUSED(ctx_encrypt(&c, kat_aad, aadl, msg, blk, out, &n));
	}
	if (ivl) {
		/* an IV it cannot use does not leave the last one in place */
		assert_int_equal(ctx_set_iv(&c, riv, 0), 0);
		REFUSED(ctx_encrypt(&c, NULL, 0, msg, blk, out, &n));
		REFUSED(ctx_decrypt(&c, NULL, 0, k->want, k->len, out, &n));
		assert_int_equal(ctx_set_iv(&c, riv, ivl), 0);
		DONE(ctx_encrypt(&c, NULL, 0, msg, len, out, &n), k->want,
		     k->len);
	} else {
		assert_int_equal(ctx_set_iv(&c, riv, 12), -1);
	}
}

/* all of them; how many there are of them here */
static unsigned int
check_ciphers_by_id(void)
{
	unsigned int i, have = 0;
	u8 out[96], msg[16] = { 0 };
	struct cipher c;
	unsigned int n;

	for (i = 0; i < sizeof(cipher_kats) / sizeof(*cipher_kats); i++) {
		const struct cipher_kat *k = &cipher_kats[i];

		check_cipher(k, cipher_of(k));
		have += computes_cipher(cipher_of(k));
	}
	/* a cipher and a mode that are no pair, and no id at all */
	assert_null(crypto_cipher_by_id(crypto_cipher_mkid(C_RC4128, M_GCM,
	                                                   0)));
	assert_null(crypto_cipher_by_id(0));
	assert_null(crypto_cipher_by_id(~0u));
	/* and no structure is none to compute with */
	REFUSED(cipher_once(NULL, 1, rkey, 16, riv, 12, NULL, 0, msg, 16, out,
	                    &n));
	assert_int_equal(ctx_init(&c, NULL, rkey, 16, riv, 12), -1);
	REFUSED(ctx_encrypt(&c, NULL, 0, msg, 16, out, &n));
	return have;
}

#endif
