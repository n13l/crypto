#ifdef __CRYPTO_CIPHER_BUILT_IN_READY__

#ifndef __OSS_CRYPTO_CIPHER_SM4_BUILT_IN_H__
#define __OSS_CRYPTO_CIPHER_SM4_BUILT_IN_H__

#define HAVE_CIPHER_SM4_BUILT_IN 1

/* Built as separate objects in both modes, like the table-based AES and 3DES
 * beside it; the built-in interface is the free-function API of the header. */
#include <crypto/cipher/sm4.h>
#include <modules/cipher/sm4/keyed.h>

#endif

#endif
