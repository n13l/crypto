/*
 * The MIT License (MIT)         Copyright (c) 2015 Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"),to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __CRYPTO_CIPHER_H__
#define __CRYPTO_CIPHER_H__

/*
 * Intrusive, lockless and hardware accelerated cryptography operations.
 *
 * Ciphers, in the two interfaces <crypto/module.h> describes:
 *
 *   built in   the functions of each cipher the build has, under
 *              <crypto/cipher/>: aes128_cbc_encrypt(), aes_gcm_encrypt(),
 *              chacha20_poly1305_encrypt() and the rest, each over its own
 *              context. Direct calls; this header includes the ones that
 *              are there.
 *
 *   either     crypto_cipher_encrypt() and crypto_cipher_decrypt(), and over
 *              a struct cipher cipher_init() and the rest, are given the
 *              structure: the same functions where it is a built-in one's, its
 *              own where it was loaded, and one set of keying rules for both.
 *
 *   dispatch   struct cipher_algorithm and its registry, which is how a
 *              loaded cipher is reached: one shape for every cipher and
 *              mode, over struct cipher, with the keying rules of
 *              modules/cipher/registry.h.
 */
#include <hpc/compiler.h>
#include <crypto/module.h>

/* the largest is ARIA-CBC: both key schedules, plus the key and IV */
#define CIPHER_CTXT_SIZE_MAX 768

enum {
	C_TYPE_NONE = 0,
	C_TYPE_NULL,
	C_TYPE_STREAM,
	C_TYPE_BLOCK,
	C_TYPE_AEAD,
	C_TYPE_LAST
};

enum {
	M_NA = 0,
	M_NONE,
	M_NULL,
	M_ECB,
	M_CBC,
	M_OFB,
	M_CTR,
	M_GCM,
	M_CCM,
	M_CCM_8,
	M_CCM8,			/* CCM with a tag of 8 bytes        */
	M_XTS,
	M_STREAM,
	M_POLY1305,
	M_LAST = 15,
};

enum {
	C_DIALECT_NONE = 0,
	C_RFC5246,
	C_RFC8446,
	C_DIALECT_LAST = 4
};

enum {
	C_NONE = 0,
	C_NULL,
	C_RC2,
	C_RC4,
	C_IDEA,
	C_DES,
	C_3DES,
	C_SEED,
	C_ARIA128,
	C_ARIA256,
	C_CAMELLIA128,
	C_CAMELLIA256,
	C_AES128,
	C_AES192,
	C_AES256,
	C_CHACHA20,
	C_SM4,
	C_3DESEDE,
	C_DESCBC40,
	C_RC2CBC40,
	C_RC4128,
	C_RC440,
	C_DES40,
	C_KUZNYECHIKMGML,
	C_MAGMAMGML,
	C_KUZNYECHIKMGMS,
	C_MAGMAMGMS,
	C_KUZNYECHIKCTR,
	C_MAGMACTR,
	C_28147CNT,
	C_LAST
};

struct cipher_algorithm;

/*
 * A cipher that was keyed, of any algorithm: data is the implementation's own
 * context, and algorithm the one cipher_init() was given.
 */
struct cipher {
	u8 data[CIPHER_CTXT_SIZE_MAX] _align_max;
	const struct cipher_algorithm *algorithm;
};

typedef int (*fn_cipher_enum)(struct cipher_algorithm *);

typedef void (*fn_cipher_init)(struct cipher *,
                               const u8 *key, unsigned int key_len,
                               const u8 *iv, unsigned int iv_len,
                               const u8 *mac, unsigned int mac_len);

typedef void
(*fn_cipher_set_encrypt_then_mac)(struct cipher *, unsigned int val);

typedef void
(*fn_cipher_set_mac)(struct cipher *, const u8 *mac, unsigned int len);

typedef void
(*fn_cipher_set_key)(struct cipher *, const u8 *key, unsigned int len);

typedef void
(*fn_cipher_set_iv)(struct cipher *, const u8 *iv, unsigned int len);

typedef void
(*fn_cipher_crypt_inplace)(struct cipher *, u8 *msg, unsigned int len);

typedef void
(*fn_cipher_crypt)(struct cipher *, const u8 *msg, unsigned int len, u8 *out,
                   unsigned int *out_len);

/* the same with associated data, and with an answer: 0 or -1 */
typedef int
(*fn_cipher_crypt_aad)(struct cipher *, const u8 *aad, unsigned int aad_len,
                       const u8 *msg, unsigned int len, u8 *out,
                       unsigned int *out_len);

struct cipher_algorithm {
	fn_cipher_init init;
	fn_cipher_crypt decrypt;
	fn_cipher_crypt encrypt;
	fn_cipher_crypt_inplace decrypt_inplace;
	fn_cipher_crypt_inplace encrypt_inplace;
	fn_cipher_set_mac set_mac;
	fn_cipher_set_key set_key;
	fn_cipher_set_iv set_iv;
	fn_cipher_set_encrypt_then_mac set_encrypt_then_mac;
	unsigned int ctx_size;
	unsigned int mac_size;
	unsigned int key_size;
	unsigned int block_size;
	unsigned int iv_size;
	unsigned int id;		/* the cipher, C_AES128 and the rest */
	unsigned int index;		/* what it is found under: below    */
	unsigned int type;
	unsigned int mode;
	unsigned int dialect;
	const char *name;
	const char *desc;
	unsigned int priority;		/* enum crypto_priority             */
	unsigned int built_in;		/* set as it registers, not by hand */
	fn_cipher_crypt_aad decrypt_aad;	/* cipher_init() needs both */
	fn_cipher_crypt_aad encrypt_aad;	/* of one that was loaded   */
};

/*
 * A cipher in a mode is one algorithm, and the two together are what the
 * registry finds it under: crypto_cipher_by_id(crypto_cipher_mkid(C_AES128,
 * M_GCM, C_DIALECT_NONE)). Registering writes that to the entry's index.
 *
 * C_LAST needs 5 bits, M_LAST 4: index = mode:4 | cipher:5
 */
#define crypto_cipher_mkid(cipher, mode, dialect) (((mode) << 5) | (cipher))

/* the registry: <crypto/module.h> says what each answers */
int crypto_cipher_register(struct cipher_algorithm *alg);
int crypto_cipher_unregister(struct cipher_algorithm *alg);
struct cipher_algorithm *crypto_cipher_by_id(unsigned int id);
struct cipher_algorithm *crypto_cipher_get(unsigned int id);
void crypto_cipher_put(struct cipher_algorithm *alg);
void crypto_cipher_enum(fn_cipher_enum fn);

#ifndef __CRYPTO_CIPHER_MODULE__
/*
 * A message in one call, by the cipher that crypto_cipher_by_id() finds:
 *
 *   const struct cipher_algorithm *gcm = crypto_cipher_by_id(
 *           crypto_cipher_mkid(C_AES128, M_GCM, C_DIALECT_NONE));
 *
 *   crypto_cipher_encrypt(gcm, key, 16, iv, 12, aad, aad_len, msg, len,
 *                         out, &out_len);
 *
 * What is built in is called directly, by a switch over the index in @algo;
 * what was loaded through the functions it registered.
 *
 * With an AEAD - GCM, CCM, CCM8, POLY1305 - @out is the ciphertext and the tag
 * after it, so many bytes longer than @msg, and decrypting takes the two as
 * @msg. Any other cipher is given no associated data, and CBC whole blocks.
 *
 * 0 and the length in @out_len, or -1 and 0: @algo is NULL or cannot compute, a
 * key, an IV or a length that is not one of its, associated data it has no use
 * for, or a tag that is not the message's, where the build looks at it
 * (CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD). What is in @out then is not to be
 * used.
 *
 * A call knows nothing of the one before: that no nonce is used twice under a
 * key is the caller's to see to.
 */
static inline int
crypto_cipher_encrypt(const struct cipher_algorithm *algo,
                      const u8 *key, unsigned int key_len,
                      const u8 *iv, unsigned int iv_len,
                      const u8 *aad, unsigned int aad_len,
                      const u8 *msg, unsigned int len,
                      u8 *out, unsigned int *out_len);
static inline int
crypto_cipher_decrypt(const struct cipher_algorithm *algo,
                      const u8 *key, unsigned int key_len,
                      const u8 *iv, unsigned int iv_len,
                      const u8 *aad, unsigned int aad_len,
                      const u8 *msg, unsigned int len,
                      u8 *out, unsigned int *out_len);

/*
 * The same over a context that is keyed once. CBC and RC4 go on from message
 * to message where the last one ended. An AEAD is given a nonce for each,
 * cipher_set_iv(), and refuses to encrypt twice under one.
 *
 * cipher_init() returns -1 where @algo is NULL or cannot compute, and
 * cipher_set_iv() where the cipher has no IV. A key or an IV of the wrong size
 * is not their answer: it leaves the context without one, and what is then
 * encrypted or decrypted with it is refused.
 *
 * A context is the implementation's that keyed it, whatever is loaded after,
 * and holds key material: crypto_cleanse() when it is done with.
 */
static inline int
cipher_init(struct cipher *c, const struct cipher_algorithm *algo,
            const u8 *key, unsigned int key_len,
            const u8 *iv, unsigned int iv_len);
static inline int
cipher_set_iv(struct cipher *c, const u8 *iv, unsigned int iv_len);
static inline int
cipher_encrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
               const u8 *msg, unsigned int len, u8 *out, unsigned int *out_len);
static inline int
cipher_decrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
               const u8 *msg, unsigned int len, u8 *out, unsigned int *out_len);
#endif

/*
 * The ciphers the build has, called where they are named. Each is declared in
 * a header of its own, <crypto/cipher/aes/gcm.h> and so on, which is included
 * here with HAVE_CIPHER_<NAME>_BUILT_IN defined where the build has it.
 */
#include <crypto/internal/cipher.h>

#endif
