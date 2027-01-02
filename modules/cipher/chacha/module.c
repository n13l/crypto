#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm chachapoly_algorithm = {
	.name = "chacha20-poly1305",
	.desc = "ChaCha20-Poly1305",
	.id = C_CHACHA20,
	.mode = M_POLY1305,
	.type = C_TYPE_AEAD,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct cipher_chachapoly),
	.key_size = 32,
	.block_size = CHACHA_BLOCKLEN,
	.iv_size = CHACHAPOLY_NONCE_LEN,
	.mac_size = POLY1305_TAGLEN,
	.init = chachapoly_algorithm_init,
	.set_key = chachapoly_algorithm_set_key,
	.set_iv = chachapoly_algorithm_set_iv,
	.decrypt = chachapoly_algorithm_decrypt,
	.encrypt = chachapoly_algorithm_encrypt,
	.decrypt_aad = chachapoly_algorithm_decrypt_aad,
	.encrypt_aad = chachapoly_algorithm_encrypt_aad,
};

CRYPTO_MODULE(cipher, cipher_chacha, &chachapoly_algorithm);
