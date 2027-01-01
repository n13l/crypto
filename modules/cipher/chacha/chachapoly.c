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

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <crypto/cipher/chachapoly.h>
#include <crypto/internal/cipher/wipe.h>

/*
 * A fused backend runs the keystream and the authenticator over one pass of
 * the data instead of two, which is most of what is left to win once both
 * halves are vectorised. Its Kbuild compiles this file with -DCHACHAPOLY_FUSED
 * and puts the glue on the include path; everything below is the two-pass
 * construction the fused path falls back to.
 */
#ifdef CHACHAPOLY_FUSED
#include <chachapoly-fused.h>
#endif

/**
 * Constant-time memory compare. This should help to protect against
 * side-channel attacks.
 *
 * \param av input 1
 * \param bv input 2
 * \param n bytes to compare
 * \return 0 if inputs are equal
 */
static int memcmp_eq(const void *av, const void *bv, int n)
{
    const unsigned char *a = (const unsigned char*) av;
    const unsigned char *b = (const unsigned char*) bv;
    unsigned char res = 0;
    int i;

    for (i = 0; i < n; i++) {
        res |= *a ^ *b;
        a++;
        b++;
    }

    return res;
}

/**
 * Poly1305 tag generation. This concatenates a string according to the rules
 * outlined in RFC 7539 and calculates the tag.
 *
 * \param poly_key 32 byte secret one-time key for poly1305
 * \param ad associated data
 * \param ad_len associated data length in bytes
 * \param ct ciphertext
 * \param ct_len ciphertext length in bytes
 * \param tag pointer to 16 bytes for tag storage
 */
static void poly1305_get_tag(unsigned char *poly_key, const void *ad,
        int ad_len, const void *ct, int ct_len, unsigned char *tag)
{
    struct poly1305_context poly;
    unsigned left_over;
    unsigned char lens[16];
    unsigned char pad[16];
    int i;

    poly1305_init(&poly, poly_key);
    memset(&pad, 0, sizeof(pad)); 

    /* associated data and padding */
    poly1305_update(&poly, ad, ad_len);
    left_over = ad_len % 16;
    if (left_over)
        poly1305_update(&poly, pad, 16 - left_over);

    /* payload and padding */
    poly1305_update(&poly, ct, ct_len);
    left_over = ct_len % 16;
    if (left_over)
        poly1305_update(&poly, pad, 16 - left_over);

    /* lengths, little-endian whatever the host is (RFC 8439 2.8) */
    for (i = 0; i < 8; i++) {
        lens[i] = (unsigned char)((uint64_t)ad_len >> (8 * i));
        lens[8 + i] = (unsigned char)((uint64_t)ct_len >> (8 * i));
    }
    poly1305_update(&poly, lens, sizeof(lens));

    poly1305_finish(&poly, tag);
    cipher_wipe(&poly, sizeof(poly));
}

int chachapoly_init(struct chachapoly_ctx *ctx, const void *key, int key_len)
{
    memset(ctx, 0, sizeof(*ctx));
    if (!key || (key_len != 128 && key_len != 256))
        return CHACHAPOLY_BAD_KEY;
    chacha_keysetup(&ctx->cha_ctx, key, key_len);
    memcpy(ctx->key, key, (size_t)key_len / 8);
    ctx->key_bits = (unsigned int)key_len;
    return CHACHAPOLY_OK;
}

/*
 * Whether this build checks the tag of what it decrypts; see
 * CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD. When it does not, a decrypt asks for
 * the keystream and no more, which also takes the fused backend out of the
 * picture - it has no entry point that skips the authenticator - and gives
 * most of the saving back.
 */
#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
#define CHACHAPOLY_AUTH(encrypt) 1
#else
#define CHACHAPOLY_AUTH(encrypt) (encrypt)
#endif

/*
 * |auth| 0 is the keystream alone: |tag| and |ad| are not looked at, and
 * nothing is authenticated.
 */
static int chachapoly_do_crypt(struct chachapoly_ctx *ctx, const void *nonce,
        const void *ad, int ad_len, const void *input, int input_len,
        void *output, void *tag, int auth, int encrypt)
{
    unsigned char poly_key[CHACHA_BLOCKLEN];
    unsigned char calc_tag[POLY1305_TAGLEN];
    const unsigned char one[4] = { 1, 0, 0, 0 };

    if (!ctx->key_bits)
        return CHACHAPOLY_BAD_KEY;
    if (ad_len < 0 || input_len < 0)
        return CHACHAPOLY_BAD_LEN;

#ifdef CHACHAPOLY_FUSED
    if (chachapoly_fused_capable(ctx, auth)) {
        /*
         * One pass, so unlike the construction below the plaintext is
         * written before the tag is known. A caller never sees it if the
         * tag is wrong: @output is cleared before CHACHAPOLY_INVALID_MAC.
         */
        chachapoly_fused_crypt(ctx, nonce, ad, ad_len, input, input_len,
                               output, calc_tag, encrypt);
        crypto_cleanse_stack();
        if (encrypt) {
            memcpy(tag, calc_tag, POLY1305_TAGLEN);
            return CHACHAPOLY_OK;
        }
        if (memcmp_eq(calc_tag, tag, POLY1305_TAGLEN) != 0) {
            crypto_clear(output, (size_t)input_len);
            cipher_wipe(calc_tag, sizeof(calc_tag));
            return CHACHAPOLY_INVALID_MAC;
        }
        return CHACHAPOLY_OK;
    }
#endif

    /* initialize keystream and generate poly1305 key */
    memset(poly_key, 0, sizeof(poly_key));
    chacha_ivsetup(&ctx->cha_ctx, nonce, NULL);
    chacha_encrypt_bytes(&ctx->cha_ctx, poly_key, poly_key, sizeof(poly_key));

    /* check tag if decrypting */
    if (encrypt == 0 && auth) {
        poly1305_get_tag(poly_key, ad, ad_len, input, input_len, calc_tag);
        if (memcmp_eq(calc_tag, tag, POLY1305_TAGLEN) != 0) {
            cipher_wipe(poly_key, sizeof(poly_key));
            crypto_cleanse_stack();
            cipher_wipe(calc_tag, sizeof(calc_tag));
            return CHACHAPOLY_INVALID_MAC;
        }
    }

    /* crypt data */
    chacha_ivsetup(&ctx->cha_ctx, nonce, one);
    chacha_encrypt_bytes(&ctx->cha_ctx, (const unsigned char *)input,
                         (unsigned char *)output, input_len);

    /* add tag if encrypting */
    if (encrypt && auth) {
        poly1305_get_tag(poly_key, ad, ad_len, output, input_len, calc_tag);
        memcpy(tag, calc_tag, POLY1305_TAGLEN);
    }

    cipher_wipe(poly_key, sizeof(poly_key));
    /* the key schedule, where the rounds spilled it */
    crypto_cleanse_stack();
    return CHACHAPOLY_OK;
}

int chachapoly_crypt(struct chachapoly_ctx *ctx, const void *nonce,
        const void *ad, int ad_len, void *input, int input_len,
        void *output, void *tag, int tag_len, int encrypt)
{
    if (!ctx->key_bits)
        return CHACHAPOLY_BAD_KEY;
    if (tag_len != POLY1305_TAGLEN)
        return CHACHAPOLY_BAD_LEN;
    return chachapoly_do_crypt(ctx, nonce, ad, ad_len, input, input_len,
                               output, tag, CHACHAPOLY_AUTH(encrypt), encrypt);
}

int chachapoly_crypt_unauthenticated(struct chachapoly_ctx *ctx,
        const void *nonce, const void *input, int input_len, void *output)
{
    /* the keystream is the same in both directions */
    return chachapoly_do_crypt(ctx, nonce, NULL, 0, input, input_len, output,
                               NULL, 0, 0);
}

int chachapoly_crypt_short(struct chachapoly_ctx *ctx, const void *nonce,
        const void *ad, int ad_len, void *input, int input_len,
        void *output, void *tag, int tag_len, int encrypt)
{
    unsigned char keystream[CHACHA_BLOCKLEN];
    unsigned char calc_tag[POLY1305_TAGLEN];
    const int auth = CHACHAPOLY_AUTH(encrypt);
    int i;

    if (!ctx->key_bits)
        return CHACHAPOLY_BAD_KEY;
    if (ad_len < 0 || input_len < 0 || input_len > 32 ||
        tag_len != POLY1305_TAGLEN)
        return CHACHAPOLY_BAD_LEN;

    /* initialize keystream and generate poly1305 key */
    memset(keystream, 0, sizeof(keystream));
    chacha_ivsetup(&ctx->cha_ctx, nonce, NULL);
    chacha_encrypt_bytes(&ctx->cha_ctx, keystream, keystream,
            sizeof(keystream));

    /* check tag if decrypting */
    if (encrypt == 0 && auth) {
        poly1305_get_tag(keystream, ad, ad_len, input, input_len, calc_tag);
        if (memcmp_eq(calc_tag, tag, POLY1305_TAGLEN) != 0) {
            cipher_wipe(keystream, sizeof(keystream));
            crypto_cleanse_stack();
            return CHACHAPOLY_INVALID_MAC;
        }
    }

    /* crypt data */
    for (i = 0; i < input_len; i++) {
        ((unsigned char *)output)[i] =
            ((unsigned char *)input)[i] ^ keystream[32 + i];
    }

    /* add tag if encrypting */
    if (encrypt && auth) {
        poly1305_get_tag(keystream, ad, ad_len, output, input_len, calc_tag);
        memcpy(tag, calc_tag, POLY1305_TAGLEN);
    }

    cipher_wipe(keystream, sizeof(keystream));
    crypto_cleanse_stack();
    return CHACHAPOLY_OK;
}
