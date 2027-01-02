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

#ifndef __CRYPTO_INTERNAL_CIPHER_H__
#define __CRYPTO_INTERNAL_CIPHER_H__

/*
 * The built-in half of <crypto/cipher.h>: which cipher has a backend of its own
 * in this build, and the header of each that does.
 *
 * A cipher is built in where it was chosen in a build that loads nothing, and
 * where one of its backends is =y in a build that does; a backend that is =m
 * is CONFIG_..._MODULE, is not counted here, and is reached through what it
 * registers.
 *
 * The source of a cipher module defines __CRYPTO_CIPHER_MODULE__ and gets
 * nothing from here: it includes the header of the one cipher it is made of.
 */
#ifndef __CRYPTO_CIPHER_H__
#error "include <crypto/cipher.h>"
#endif

#include <crypto/internal/cipher/wipe.h>

#ifndef __CRYPTO_CIPHER_MODULE__
#define __CRYPTO_CIPHER_BUILT_IN_READY__
#if defined(CONFIG_CRYPTO_CIPHER_AES_DYN_GENERIC) + \
    defined(CONFIG_CRYPTO_CIPHER_AES_DYN_AWS_X86_64) + \
    defined(CONFIG_CRYPTO_CIPHER_AES_DYN_AWS_ARMV8) > 1
#error "AES: one backend is built in (=y); the others are modules (=m)"
#endif
#if defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_GENERIC) + \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_X86_64) + \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_ARMV8) + \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_FUSED_ARMV8) > 1
#error "ChaCha20: one backend is built in (=y); the others are modules (=m)"
#endif

#if defined(CONFIG_CRYPTO_CIPHER_AES) || \
    defined(CONFIG_CRYPTO_CIPHER_AES_DYN_GENERIC) || \
    defined(CONFIG_CRYPTO_CIPHER_AES_DYN_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_CIPHER_AES_DYN_AWS_ARMV8)
#include <modules/cipher/aes/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_CHACHA20) || \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_GENERIC) || \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_ARMV8) || \
    defined(CONFIG_CRYPTO_CIPHER_CHACHA20_DYN_AWS_FUSED_ARMV8)
#include <modules/cipher/chacha/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_DES3) || defined(CONFIG_CRYPTO_CIPHER_DES3_DYN)
#include <modules/cipher/des3/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_RC4) || defined(CONFIG_CRYPTO_CIPHER_RC4_DYN)
#include <modules/cipher/rc4/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_SM4) || defined(CONFIG_CRYPTO_CIPHER_SM4_DYN)
#include <modules/cipher/sm4/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_ARIA) || defined(CONFIG_CRYPTO_CIPHER_ARIA_DYN)
#include <modules/cipher/aria/built-in.h>
#endif
#if defined(CONFIG_CRYPTO_CIPHER_CAMELLIA) || \
    defined(CONFIG_CRYPTO_CIPHER_CAMELLIA_DYN)
#include <modules/cipher/camellia/built-in.h>
#endif

#undef __CRYPTO_CIPHER_BUILT_IN_READY__
#endif

#ifndef __CRYPTO_CIPHER_MODULE__

/*
 * The cases of a switch over the ids, of the ciphers that are built in: @_call
 * is given the cipher and the mode, the name, the sizes of the key, the block,
 * the IV and the tag, the names its keying and its crypt functions begin with,
 * and its state. RC4 is by itself, having no IV to set.
 */
#define __CIPHER_ID(_cipher, _mode) \
	crypto_cipher_mkid(C_##_cipher, M_##_mode, C_DIALECT_NONE)
#ifdef HAVE_CIPHER_AES_BUILT_IN
#define __CIPHER_AES_CASES(_call) \
	_call(AES128, CBC, "aes-128-cbc", AES128_KEYLEN, AES_BLOCKLEN, \
	      AES_BLOCKLEN, 0, aes128_cbc_entry, aes128_cbc_entry, \
	      struct aes128_cbc_entry_state) \
	_call(AES256, CBC, "aes-256-cbc", AES256_KEYLEN, AES_BLOCKLEN, \
	      AES_BLOCKLEN, 0, aes256_cbc_entry, aes256_cbc_entry, \
	      struct aes256_cbc_entry_state) \
	_call(AES128, GCM, "aes-128-gcm", AES128_KEYLEN, AES_BLOCKLEN, \
	      12, 16, aes128_aead, aes_gcm_entry, \
	      struct cipher_aead_state) \
	_call(AES256, GCM, "aes-256-gcm", AES256_KEYLEN, AES_BLOCKLEN, \
	      12, 16, aes256_aead, aes_gcm_entry, \
	      struct cipher_aead_state) \
	_call(AES128, CCM, "aes-128-ccm", AES128_KEYLEN, AES_BLOCKLEN, \
	      12, AES_CCM_TAG_LEN, aes128_aead, aes_ccm_entry, \
	      struct cipher_aead_state) \
	_call(AES256, CCM, "aes-256-ccm", AES256_KEYLEN, AES_BLOCKLEN, \
	      12, AES_CCM_TAG_LEN, aes256_aead, aes_ccm_entry, \
	      struct cipher_aead_state) \
	_call(AES128, CCM8, "aes-128-ccm-8", AES128_KEYLEN, AES_BLOCKLEN, \
	      12, AES_CCM_8_TAG_LEN, aes128_aead, aes_ccm_8_entry, \
	      struct cipher_aead_state) \
	_call(AES256, CCM8, "aes-256-ccm-8", AES256_KEYLEN, AES_BLOCKLEN, \
	      12, AES_CCM_8_TAG_LEN, aes256_aead, aes_ccm_8_entry, \
	      struct cipher_aead_state)
#else
#define __CIPHER_AES_CASES(_call)
#endif
#ifdef HAVE_CIPHER_CHACHA20_BUILT_IN
#define __CIPHER_CHACHA20_CASES(_call) \
	_call(CHACHA20, POLY1305, "chacha20-poly1305", 32, CHACHA_BLOCKLEN, \
	      CHACHAPOLY_NONCE_LEN, POLY1305_TAGLEN, chachapoly_algorithm, chachapoly_algorithm, \
	      struct cipher_chachapoly)
#else
#define __CIPHER_CHACHA20_CASES(_call)
#endif
#ifdef HAVE_CIPHER_DES3_BUILT_IN
#define __CIPHER_DES3_CASES(_call) \
	_call(3DESEDE, CBC, "3des-ede-cbc", DES3_KEYLEN, DES3_BLOCKLEN, \
	      DES3_BLOCKLEN, 0, des3_cbc_entry, des3_cbc_entry, \
	      struct des3_cbc_entry_state)
#else
#define __CIPHER_DES3_CASES(_call)
#endif
#ifdef HAVE_CIPHER_SM4_BUILT_IN
#define __CIPHER_SM4_CASES(_call) \
	_call(SM4, CBC, "sm4-cbc", SM4_KEYLEN, SM4_BLOCKLEN, \
	      SM4_BLOCKLEN, 0, sm4_cbc_entry, sm4_cbc_entry, \
	      struct sm4_cbc_entry_state) \
	_call(SM4, GCM, "sm4-gcm", SM4_KEYLEN, SM4_BLOCKLEN, \
	      12, 16, sm4_aead, sm4_gcm_entry, \
	      struct cipher_aead_state) \
	_call(SM4, CCM, "sm4-ccm", SM4_KEYLEN, SM4_BLOCKLEN, \
	      12, 16, sm4_aead, sm4_ccm_entry, \
	      struct cipher_aead_state) \
	_call(SM4, CCM8, "sm4-ccm-8", SM4_KEYLEN, SM4_BLOCKLEN, \
	      12, 8, sm4_aead, sm4_ccm_8_entry, \
	      struct cipher_aead_state)
#else
#define __CIPHER_SM4_CASES(_call)
#endif
#ifdef HAVE_CIPHER_ARIA_BUILT_IN
#define __CIPHER_ARIA_CASES(_call) \
	_call(ARIA128, CBC, "aria-128-cbc", ARIA128_KEYLEN, ARIA_BLOCKLEN, \
	      ARIA_BLOCKLEN, 0, aria128_cbc_entry, aria128_cbc_entry, \
	      struct aria128_cbc_entry_state) \
	_call(ARIA256, CBC, "aria-256-cbc", ARIA256_KEYLEN, ARIA_BLOCKLEN, \
	      ARIA_BLOCKLEN, 0, aria256_cbc_entry, aria256_cbc_entry, \
	      struct aria256_cbc_entry_state) \
	_call(ARIA128, GCM, "aria-128-gcm", ARIA128_KEYLEN, ARIA_BLOCKLEN, \
	      12, 16, aria128_aead, aria_gcm_entry, \
	      struct cipher_aead_state) \
	_call(ARIA256, GCM, "aria-256-gcm", ARIA256_KEYLEN, ARIA_BLOCKLEN, \
	      12, 16, aria256_aead, aria_gcm_entry, \
	      struct cipher_aead_state)
#else
#define __CIPHER_ARIA_CASES(_call)
#endif
#ifdef HAVE_CIPHER_CAMELLIA_BUILT_IN
#define __CIPHER_CAMELLIA_CASES(_call) \
	_call(CAMELLIA128, CBC, "camellia-128-cbc", CAMELLIA128_KEYLEN, CAMELLIA_BLOCKLEN, \
	      CAMELLIA_BLOCKLEN, 0, camellia128_cbc_entry, camellia128_cbc_entry, \
	      struct camellia128_cbc_entry_state) \
	_call(CAMELLIA256, CBC, "camellia-256-cbc", CAMELLIA256_KEYLEN, CAMELLIA_BLOCKLEN, \
	      CAMELLIA_BLOCKLEN, 0, camellia256_cbc_entry, camellia256_cbc_entry, \
	      struct camellia256_cbc_entry_state) \
	_call(CAMELLIA128, GCM, "camellia-128-gcm", CAMELLIA128_KEYLEN, CAMELLIA_BLOCKLEN, \
	      12, 16, camellia128_aead, camellia_gcm_entry, \
	      struct cipher_aead_state) \
	_call(CAMELLIA256, GCM, "camellia-256-gcm", CAMELLIA256_KEYLEN, CAMELLIA_BLOCKLEN, \
	      12, 16, camellia256_aead, camellia_gcm_entry, \
	      struct cipher_aead_state)
#else
#define __CIPHER_CAMELLIA_CASES(_call)
#endif
#ifdef HAVE_CIPHER_RC4_BUILT_IN
#define __CIPHER_RC4_CASES(_call) \
	_call(RC4128, NA, "rc4-128", 16, 1, \
	      0, 0, rc4_algorithm, rc4_algorithm, \
	      struct cipher_rc4)
#else
#define __CIPHER_RC4_CASES(_call)
#endif
#define __CIPHER_IV_CASES(_call) \
	__CIPHER_AES_CASES(_call) \
	__CIPHER_CHACHA20_CASES(_call) \
	__CIPHER_DES3_CASES(_call) \
	__CIPHER_SM4_CASES(_call) \
	__CIPHER_ARIA_CASES(_call) \
	__CIPHER_CAMELLIA_CASES(_call)
#define __CIPHER_CASES(_call) \
	__CIPHER_IV_CASES(_call) \
	__CIPHER_RC4_CASES(_call)

#ifndef CONFIG_MODULES
/*
 * Nothing can be loaded and there is no registry: what the build has is all
 * there is to find, and a structure says which it is and of what sizes. It has
 * no functions, for nothing would call them.
 */
static inline struct cipher_algorithm *
cipher_built_in_by_id(unsigned int id)
{
#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): { \
		static const struct cipher_algorithm algorithm = { \
			.ctx_size = sizeof(_state), \
			.key_size = _klen, \
			.block_size = _blk, \
			.iv_size = _ivlen, \
			.mac_size = _tag, \
			.id = C_##_cipher, \
			.mode = M_##_mode, \
			.type = (_tag) ? C_TYPE_AEAD : \
			        (_blk) > 1 ? C_TYPE_BLOCK : C_TYPE_STREAM, \
			.dialect = C_DIALECT_NONE, \
			.index = __CIPHER_ID(_cipher, _mode), \
			.name = _name, \
			.desc = _name, \
			.built_in = 1, \
		}; \
		return (struct cipher_algorithm *)&algorithm; \
	}
	switch (id) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: return NULL;
	}
#undef __CIPHER_CALL
}
#define crypto_cipher_by_id(_id) cipher_built_in_by_id(_id)
#define crypto_cipher_get(_id) cipher_built_in_by_id(_id)
#define crypto_cipher_put(_alg) ((void)(_alg))
#endif

#ifdef CONFIG_MODULES
/* a loaded one these calls can use: that answers, and that has room */
static inline int
cipher_module_usable(const struct cipher_algorithm *algo)
{
	return algo && algo->init && algo->encrypt_aad && algo->decrypt_aad &&
	       algo->ctx_size <= CIPHER_CTXT_SIZE_MAX;
}
#endif

static inline int
cipher_init(struct cipher *c, const struct cipher_algorithm *algo,
            const u8 *key, unsigned int key_len,
            const u8 *iv, unsigned int iv_len)
{
	c->algorithm = algo;
#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		_key##_init(c, key, key_len, iv, iv_len, NULL, 0); return 0;
	switch (__CRYPTO_BUILT_IN(algo, index)) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: break;
	}
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (cipher_module_usable(algo)) {
		algo->init(c, key, key_len, iv, iv_len, NULL, 0);
		return 0;
	}
#endif
	c->algorithm = NULL;
	return -1;
}

static inline int
cipher_set_iv(struct cipher *c, const u8 *iv, unsigned int iv_len)
{
#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		_key##_set_iv(c, iv, iv_len); return 0;
#define __CIPHER_NONE(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): return -1;
	switch (__CRYPTO_BUILT_IN(c->algorithm, index)) {
	__CIPHER_IV_CASES(__CIPHER_CALL)
	__CIPHER_RC4_CASES(__CIPHER_NONE)
	default: break;
	}
#undef __CIPHER_NONE
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm && c->algorithm->set_iv) {
		c->algorithm->set_iv(c, iv, iv_len);
		return 0;
	}
#endif
	return -1;
}

static inline int
cipher_encrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
               const u8 *msg, unsigned int len, u8 *out, unsigned int *out_len)
{
#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		return _crypt##_encrypt_aad(c, aad, aad_len, msg, len, out, \
		                            out_len);
	switch (__CRYPTO_BUILT_IN(c->algorithm, index)) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: break;
	}
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm)
		return c->algorithm->encrypt_aad(c, aad, aad_len, msg, len, out,
		                                 out_len);
#endif
	*out_len = 0;
	return -1;
}

static inline int
crypto_cipher_encrypt(const struct cipher_algorithm *algo,
                      const u8 *key, unsigned int key_len,
                      const u8 *iv, unsigned int iv_len,
                      const u8 *aad, unsigned int aad_len,
                      const u8 *msg, unsigned int len,
                      u8 *out, unsigned int *out_len)
{
	struct cipher c;
	int rc;

#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		_key##_init(&c, key, key_len, iv, iv_len, NULL, 0); \
		rc = _crypt##_encrypt_aad(&c, aad, aad_len, msg, len, out, \
		                          out_len); \
		cipher_wipe(&c, sizeof(_state)); \
		return rc;
	switch (__CRYPTO_BUILT_IN(algo, index)) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: break;
	}
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (cipher_module_usable(algo)) {
		algo->init(&c, key, key_len, iv, iv_len, NULL, 0);
		rc = algo->encrypt_aad(&c, aad, aad_len, msg, len, out,
		                       out_len);
		cipher_wipe(&c, algo->ctx_size);
		return rc;
	}
#endif
	(void)c; (void)rc;
	*out_len = 0;
	return -1;
}

static inline int
cipher_decrypt(struct cipher *c, const u8 *aad, unsigned int aad_len,
               const u8 *msg, unsigned int len, u8 *out, unsigned int *out_len)
{
#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		return _crypt##_decrypt_aad(c, aad, aad_len, msg, len, out, \
		                            out_len);
	switch (__CRYPTO_BUILT_IN(c->algorithm, index)) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: break;
	}
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (c->algorithm)
		return c->algorithm->decrypt_aad(c, aad, aad_len, msg, len, out,
		                                 out_len);
#endif
	*out_len = 0;
	return -1;
}

static inline int
crypto_cipher_decrypt(const struct cipher_algorithm *algo,
                      const u8 *key, unsigned int key_len,
                      const u8 *iv, unsigned int iv_len,
                      const u8 *aad, unsigned int aad_len,
                      const u8 *msg, unsigned int len,
                      u8 *out, unsigned int *out_len)
{
	struct cipher c;
	int rc;

#define __CIPHER_CALL(_cipher, _mode, _name, _klen, _blk, _ivlen, _tag, \
                      _key, _crypt, _state) \
	case __CIPHER_ID(_cipher, _mode): \
		_key##_init(&c, key, key_len, iv, iv_len, NULL, 0); \
		rc = _crypt##_decrypt_aad(&c, aad, aad_len, msg, len, out, \
		                          out_len); \
		cipher_wipe(&c, sizeof(_state)); \
		return rc;
	switch (__CRYPTO_BUILT_IN(algo, index)) {
	__CIPHER_CASES(__CIPHER_CALL)
	default: break;
	}
#undef __CIPHER_CALL
#ifdef CONFIG_MODULES
	if (cipher_module_usable(algo)) {
		algo->init(&c, key, key_len, iv, iv_len, NULL, 0);
		rc = algo->decrypt_aad(&c, aad, aad_len, msg, len, out,
		                       out_len);
		cipher_wipe(&c, algo->ctx_size);
		return rc;
	}
#endif
	(void)c; (void)rc;
	*out_len = 0;
	return -1;
}
#endif

#endif
