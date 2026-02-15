/*
 * Prototypes of the fallback entry points the glue calls (see soft-names.h).
 */
#ifndef __OSS_CRYPTO_CIPHER_AES_SOFT_H__
#define __OSS_CRYPTO_CIPHER_AES_SOFT_H__

#include <crypto/cipher/aes.h>

void aes128_cbc_init_ctx_iv_soft(struct aes128_ctx *ctx, const u8 *key,
				 const u8 *iv);
void aes128_cbc_encrypt_soft(struct aes128_ctx *ctx, u8 *buf, u32 length);
void aes128_cbc_decrypt_soft(struct aes128_ctx *ctx, u8 *buf, u32 length);
void aes128_cbc_init_soft(struct aes128_ctx *ctx, const u8 *key);
void aes256_cbc_init_ctx_iv_soft(struct aes256_ctx *ctx, const u8 *key,
				 const u8 *iv);
void aes256_cbc_encrypt_soft(struct aes256_ctx *ctx, u8 *buf, u32 length);
void aes256_cbc_decrypt_soft(struct aes256_ctx *ctx, u8 *buf, u32 length);
void aes256_cbc_init_soft(struct aes256_ctx *ctx, const u8 *key);

int aes_gcm_encrypt_aad_soft(u8 *output, const u8 *input, int input_length,
			     const u8 *aad, size_t aad_len, const u8 *key,
			     const size_t key_len, const u8 *iv,
			     const size_t iv_len);
int aes_gcm_decrypt_aad_soft(u8 *output, const u8 *input, int input_length,
			     const u8 *aad, size_t aad_len, const u8 *key,
			     const size_t key_len, const u8 *iv,
			     const size_t iv_len);

int aes_ccm_encrypt_aad_soft(u8 *output, const u8 *input, int input_length,
			     const u8 *aad, size_t aad_len, const u8 *key,
			     size_t key_len, const u8 *iv, size_t iv_len,
			     size_t tag_len);
int aes_ccm_decrypt_aad_soft(u8 *output, const u8 *input, int input_length,
			     const u8 *aad, size_t aad_len, const u8 *key,
			     size_t key_len, const u8 *iv, size_t iv_len,
			     size_t tag_len);

#endif
