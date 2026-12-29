/*
 * The MIT License (MIT)
 *                               Copyright (c) 2015 Daniel Kubec <niel@rtfm.cz> 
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
 *
 */

#ifndef __GENERIC_CRYPTO_B16_H__
#define __GENERIC_CRYPTO_B16_H__

#include <hpc/compiler.h>
#include <stddef.h>

__BEGIN_DECLS

/*
 * The decoders do not check that what they are given is hexadecimal, and a
 * digit left over at the end is ignored. Only b16_decode() is told the size of
 * the output; the others write up to |len| / 2 bytes, which |buf| has to have.
 */

/* lower case; |dst| takes 2 * |bytes| characters and a terminating NUL */
void b16_encode(const u8 *src, size_t bytes, char *dst);
void b16_decode(const char *str, size_t len, u8 *buf, size_t size);
/* skips a leading "0x", and spaces and dashes between bytes */
void b16_decode_adjust(const char *str, size_t len, u8 *buf);
void b16_decode_fast(const char *str, size_t len, u8 *buf);

__END_DECLS

#endif/**/
