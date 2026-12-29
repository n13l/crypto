/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2015 Grigori Goronzy <goronzy@kinoho.net>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef CHACHAPOLY_H
#define CHACHAPOLY_H

#include <crypto/cipher/chacha.h>
#include <crypto/cipher/poly1305.h>

#define CHACHAPOLY_OK           0
#define CHACHAPOLY_INVALID_MAC  -1
/* a key that is not 128 or 256 bits, or a context that was never given one */
#define CHACHAPOLY_BAD_KEY      -2
/* a negative length, or a tag length other than 16; nothing was written */
#define CHACHAPOLY_BAD_LEN      -3

struct chachapoly_ctx {
    struct chacha_ctx cha_ctx;
    /*
     * The key as it was handed in. The primitives above take a keyed
     * chacha_ctx and need nothing else, but a fused one-shot backend — the
     * assembly that runs the keystream and the authenticator over the same
     * pass — is given the key per call and derives its own state, so keep it.
     * It is unconditional rather than behind the backend's build symbol
     * because this struct is a stack object in callers outside this package,
     * and they all have to agree on its size.
     */
    u8 key[CHACHA_MAXKEYLEN];
    unsigned int key_bits;
};

/**
 * Initialize ChaCha20-Poly1305 AEAD.
 * For RFC 7539 conformant AEAD, 256 bit keys must be used.
 *
 * \param ctx context data
 * \param key 16 or 32 bytes of key material
 * \param key_len key length, 128 or 256 bits
 * \return success if 0
 */
int chachapoly_init(struct chachapoly_ctx *ctx, const void *key, int key_len);

/**
 * Encrypt or decrypt with ChaCha20-Poly1305. The AEAD construction conforms
 * to RFC 7539.
 *
 * \param ctx context data
 * \param nonce nonce (12 bytes)
 * \param ad associated data
 * \param ad_len associated data length in bytes
 * \param input plaintext/ciphertext input
 * \param input_len input length in bytes;
 * \param output plaintext/ciphertext output
 * \param tag the tag: written when encrypting, checked when decrypting
 * \param tag_len tag length in bytes, which has to be 16: the caller says what
 *        it has room for or was given, and anything else is refused. A
 *        shorter tag would be a weaker check that still reports success; for
 *        no check at all there is chachapoly_crypt_unauthenticated()
 * \param encrypt decrypt if 0, else encrypt
 * \return CHACHAPOLY_OK if no error, CHACHAPOLY_INVALID_MAC if auth
 *         failed when decrypting (|output| holds no plaintext then),
 *         CHACHAPOLY_BAD_KEY or CHACHAPOLY_BAD_LEN
 *         if the call was refused
 */
int chachapoly_crypt(struct chachapoly_ctx *ctx, const void *nonce,
        const void *ad, int ad_len, void *input, int input_len,
        void *output, void *tag, int tag_len, int encrypt);

/**
 * The keystream of chachapoly_crypt() without the authenticator, in either
 * direction: for a caller that has the ciphertext but no tag to hold it to.
 * What it returns may have been altered by anyone.
 */
int chachapoly_crypt_unauthenticated(struct chachapoly_ctx *ctx,
        const void *nonce, const void *input, int input_len, void *output);

/**
 * Encrypt or decrypt with Chacha20-Poly1305 for short messages.
 * The AEAD construction is different from chachapoly_crypt, but more
 * efficient for small messages. Up to 32 bytes can be encrypted. The size
 * of associated data is not restricted. The interface is similar to
 * chachapoly_crypt.
 */
int chachapoly_crypt_short(struct chachapoly_ctx *ctx, const void *nonce,
        const void *ad, int ad_len, void *input, int input_len,
        void *output, void *tag, int tag_len, int encrypt);

#endif
