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

#endif
