#ifndef __CRYPTO_INTERNAL_CIPHER_CHACHA_H__
#define __CRYPTO_INTERNAL_CIPHER_CHACHA_H__

/* how the portable ChaCha20 and Poly1305 read and write memory */

/* use memcpy() to copy blocks of memory (typically faster) */
#define USE_MEMCPY          1
/* use unaligned little-endian load/store (can be faster) */
#define USE_UNALIGNED       0

#endif
