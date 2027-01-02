/*
 * What the registry tests share: the loadable modules' glue is compiled into
 * the test itself, with unit_cipher_register() catching what it offers
 * (catch.h, ahead of the glue), so that a static build tests it too.
 */
#ifndef __CRYPTO_UNIT_CIPHER_REGISTRY_H__
#define __CRYPTO_UNIT_CIPHER_REGISTRY_H__

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/cipher.h>

#include "kat.h"

static struct cipher_algorithm *registered[32];
static unsigned int nr_registered;

int unit_cipher_register(struct cipher_algorithm *alg);

int
unit_cipher_register(struct cipher_algorithm *alg)
{
	registered[nr_registered++] = alg;
	return 0;
}

static struct cipher_algorithm *
by_name(const char *name)
{
	unsigned int i;

	for (i = 0; i < nr_registered; i++)
		if (!strcmp(registered[i]->name, name))
			return registered[i];
	fail_msg("%s is not registered", name);
	return NULL;
}

/* what an entry writes and reports when it is asked to encrypt |len| bytes */
static unsigned int
seal(struct cipher_algorithm *a, struct cipher *c, unsigned int len, u8 *out)
{
	static u8 msg[96];
	unsigned int out_len = 12345;

	memset(msg, 'A', sizeof(msg));
	memset(out, 0x55, 128);
	a->encrypt(c, msg, len, out, &out_len);
	return out_len;
}

static void
refused(struct cipher_algorithm *a, struct cipher *c, unsigned int len)
{
	u8 out[128], untouched[128];

	memset(untouched, 0x55, sizeof(untouched));
	assert_int_equal(seal(a, c, len, out), 0);
	assert_memory_equal(out, untouched, sizeof(out));
}

/* the keying rules of a CBC entry (modules/cipher/registry.h) */
static void
check_cbc(const char *name)
{
	struct cipher_algorithm *a = by_name(name);
	unsigned int kl = a->key_size, bl = a->block_size, n;
	struct cipher c;
	u8 ref[128], out[128], back[128], buf[64];

	a->init(&c, rkey, kl, riv, bl, NULL, 0);
	assert_int_equal(seal(a, &c, 4 * bl, ref), 4 * bl);
	a->init(&c, rkey, kl, riv, bl, NULL, 0);
	a->decrypt(&c, ref, 4 * bl, back, &n);
	assert_int_equal(n, 4 * bl);
	for (n = 0; n < 4 * bl; n++)
		assert_int_equal(back[n], 'A');

	/* no partial block, not even its head */
	refused(a, &c, bl + 5);
	/* a context missing its key, its IV, or given either at a wrong size */
	a->init(&c, NULL, 0, NULL, 0, NULL, 0);
	refused(a, &c, bl);
	a->init(&c, rkey, kl, NULL, 0, NULL, 0);
	refused(a, &c, bl);
	a->init(&c, NULL, 0, riv, bl, NULL, 0);
	refused(a, &c, bl);
	a->init(&c, rkey, kl - 1, riv, bl, NULL, 0);
	refused(a, &c, bl);
	a->init(&c, rkey, kl, riv, bl, NULL, 0);
	a->set_key(&c, rkey, kl - 1);
	refused(a, &c, bl);
	a->init(&c, rkey, kl, riv, bl, NULL, 0);
	a->set_iv(&c, riv, bl - 1);
	refused(a, &c, bl);

	/* in place there is no error to return, so the buffer is wiped */
	memset(buf, 'A', sizeof(buf));
	a->encrypt_inplace(&c, buf, bl);
	for (n = 0; n < bl; n++)
		assert_int_equal(buf[n], 0);

	/* key and IV in either order, and a new key takes effect at once */
	a->init(&c, NULL, 0, NULL, 0, NULL, 0);
	a->set_iv(&c, riv, bl);
	a->set_key(&c, rkey, kl);
	assert_int_equal(seal(a, &c, 4 * bl, out), 4 * bl);
	assert_memory_equal(out, ref, 4 * bl);
	a->set_key(&c, riv + 0, kl <= sizeof(riv) ? kl : 0);
	if (kl <= sizeof(riv)) {
		assert_int_equal(seal(a, &c, 4 * bl, out), 4 * bl);
		assert_memory_not_equal(out, ref, 4 * bl);
	}
}

/* every registered entry, against what another implementation makes of
 * it: a round trip alone would pass a cipher that is wrong both ways */
static void _unused
check_known_answers(void)
{
	unsigned int r, k;

	for (r = 0; r < nr_registered; r++) {
		struct cipher_algorithm *a = registered[r];
		unsigned int want_len, len, n = 0, i;
		const u8 *want;
		struct cipher c;
		u8 out[128], back[128];

		for (k = 0; k < sizeof(cipher_kats) / sizeof(cipher_kats[0]); k++)
			if (!strcmp(a->name, cipher_kats[k].name))
				break;
		if (k == sizeof(cipher_kats) / sizeof(cipher_kats[0]))
			fail_msg("no known answer for %s", a->name);
		want = cipher_kats[k].want;
		want_len = cipher_kats[k].len;
		len = want_len - (a->type == C_TYPE_AEAD ? a->mac_size : 0);

		a->init(&c, rkey, a->key_size, riv, a->iv_size, NULL, 0);
		assert_int_equal(seal(a, &c, len, out), want_len);
		assert_memory_equal(out, want, want_len);
		assert_non_null(a->encrypt_aad);
		assert_non_null(a->decrypt_aad);
		assert_int_equal(a->id, cipher_kats[k].cipher);
		assert_int_equal(a->mode, cipher_kats[k].mode);
		a->init(&c, rkey, a->key_size, riv, a->iv_size, NULL, 0);
		a->decrypt(&c, want, want_len, back, &n);
		assert_int_equal(n, len);
		for (i = 0; i < len; i++)
			assert_int_equal(back[i], 'A');
	}
}

static void _unused
check_aead(const char *name)
{
	struct cipher_algorithm *a = by_name(name);
	unsigned int kl = a->key_size, all = 21 + a->mac_size, n;
	struct cipher c;
	u8 ref[128], back[128], long_iv[17] = { 0 };

	a->init(&c, rkey, kl, riv, 12, NULL, 0);
	assert_int_equal(seal(a, &c, 21, ref), all);
	a->decrypt(&c, ref, all, back, &n);
	assert_int_equal(n, 21);

	/* a nonce encrypts once, whatever the key, but still decrypts */
	refused(a, &c, 21);
	a->set_key(&c, rkey, kl);
	refused(a, &c, 21);
	a->decrypt(&c, ref, all, back, &n);
	assert_int_equal(n, 21);
	a->set_iv(&c, riv + 1, 12);
	assert_int_equal(seal(a, &c, 21, back), all);
	assert_memory_not_equal(back, ref, all);
	refused(a, &c, 21);

	a->init(&c, rkey, kl, NULL, 0, NULL, 0);
	refused(a, &c, 0);
	a->init(&c, rkey, kl - 1, riv, 12, NULL, 0);
	refused(a, &c, 16);
	/* an IV that cannot be held must not leave the previous one in place */
	a->init(&c, rkey, kl, riv, 12, NULL, 0);
	a->set_iv(&c, long_iv, sizeof(long_iv));
	refused(a, &c, 16);
}

#endif
