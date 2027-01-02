#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm rc4_128_algorithm = {
	.name = "rc4-128",
	.desc = "RC4-128",
	.id = C_RC4128,
	.mode = M_NA,
	.type = C_TYPE_STREAM,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_rc4),
	.key_size = 16,
	.block_size = 1,
	.iv_size = 0,
	.init = rc4_algorithm_init,
	.set_key = rc4_algorithm_set_key,
	.decrypt = rc4_algorithm_decrypt,
	.encrypt = rc4_algorithm_encrypt,
	.decrypt_aad = rc4_algorithm_decrypt_aad,
	.encrypt_aad = rc4_algorithm_encrypt_aad,
	.decrypt_inplace = rc4_algorithm_crypt_inplace,
	.encrypt_inplace = rc4_algorithm_crypt_inplace,
};

CRYPTO_MODULE(cipher, cipher_rc4, &rc4_128_algorithm);
