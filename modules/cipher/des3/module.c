#define __CRYPTO_CIPHER_MODULE__
#include <string.h>
#include <crypto/cipher.h>
#include "keyed.h"

/* the canonical glue is compiled against each backend, which says what it is */
#ifndef CIPHER_MODULE_PRIORITY
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#endif

static struct cipher_algorithm des3_cbc_algorithm = {
	.name = "3des-ede-cbc",
	.desc = "3DES-EDE-CBC",
	.id = C_3DESEDE,
	.mode = M_CBC,
	.type = C_TYPE_BLOCK,
	.dialect = C_DIALECT_NONE,
	.priority = CIPHER_MODULE_PRIORITY,
	.ctx_size = sizeof(struct des3_cbc_entry_state),
	.key_size = DES3_KEYLEN,
	.block_size = DES3_BLOCKLEN,
	.iv_size = DES3_BLOCKLEN,
	.init = des3_cbc_entry_init,
	.set_key = des3_cbc_entry_set_key,
	.set_iv = des3_cbc_entry_set_iv,
	.decrypt = des3_cbc_entry_decrypt,
	.encrypt = des3_cbc_entry_encrypt,
	.decrypt_aad = des3_cbc_entry_decrypt_aad,
	.encrypt_aad = des3_cbc_entry_encrypt_aad,
	.decrypt_inplace = des3_cbc_entry_decrypt_inplace,
	.encrypt_inplace = des3_cbc_entry_encrypt_inplace,
};

CRYPTO_MODULE(cipher, cipher_des3, &des3_cbc_algorithm);
