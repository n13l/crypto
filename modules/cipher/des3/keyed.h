/*
 * 3DES-EDE in CBC:
 * the keying rules of ../registry.h over its functions.
 */
#ifndef __OSS_CRYPTO_CIPHER_DES3_KEYED_H__
#define __OSS_CRYPTO_CIPHER_DES3_KEYED_H__

#include <crypto/cipher/des3.h>
#include <modules/cipher/registry.h>

#define DES3_KEY_OK(len) ((len) == DES3_KEYLEN)
#define DES3_SCHED(ctx, key, len, iv) des3_cbc_init_ctx_iv(ctx, key, iv)
CIPHER_CBC_REGISTRY(des3_cbc_entry, struct des3_ctx, DES3_KEYLEN, DES3_BLOCKLEN,
		    DES3_KEY_OK, DES3_SCHED, des3_cbc_encrypt, des3_cbc_decrypt)

#undef DES3_KEY_OK
#undef DES3_SCHED

#endif
