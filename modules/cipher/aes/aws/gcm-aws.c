/*
 * AES-128/256-GCM AEAD over the aws-lc AES-NI / ARMv8 assembly. One-shot,
 * 16-byte tag, an IV of any non-zero length. Provides the same
 * aes_gcm_encrypt/aes_gcm_decrypt free functions as the generic backend
 * (see the contract in <crypto/cipher/aes/gcm.h>): encrypt appends the tag to
 * the ciphertext, decrypt expects and verifies a trailing tag.
 *
 * The counter/GHASH/tag sequence mirrors aws-lc crypto/fipsmodule/modes/gcm.c
 * (CRYPTO_ghash_init / CRYPTO_gcm128_setiv / _encrypt_ctr32 / _finish) so the
 * output is byte-identical to a standard GCM implementation.
 */
#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <crypto/cipher/aes.h>
#include <crypto/cipher/aes/gcm.h>
#include <crypto/cipher/wipe.h>
#include "internal.h"
#include "soft.h"

#define AES_GCM_TAG_LEN 16

static void
xor_block(u8 *dst, const u8 *a, const u8 *b)
{
	for (unsigned int i = 0; i < AES_BLOCKLEN; i++)
		dst[i] = a[i] ^ b[i];
}

/*
 * GHASH |len| bytes into the running |Xi|. Whole blocks go through the
 * assembly; a trailing partial block is the zero-padded one GCM defines, which
 * is an XOR into the low bytes of Xi and one more multiply.
 */
static void
ghash_bytes(u8 Xi[AES_BLOCKLEN], const u128 *Htable, const u8 *p, size_t len)
{
	size_t full = len & ~(size_t)(AES_BLOCKLEN - 1);
	size_t rem = len - full, i;

	if (full)
		AES_AWS_GHASH_GHASH(Xi, Htable, p, full);
	if (rem) {
		for (i = 0; i < rem; i++)
			Xi[i] ^= p[full + i];
		AES_AWS_GHASH_GMULT(Xi, Htable);
	}
}

/* the last GHASH block: two bit lengths, big-endian */
static void
ghash_lengths(u8 Xi[AES_BLOCKLEN], const u128 *Htable, uint64_t a, uint64_t b)
{
	u8 lb[AES_BLOCKLEN];

	put_u64_be(lb, a << 3);
	put_u64_be(lb + 8, b << 3);
	xor_block(Xi, Xi, lb);
	AES_AWS_GHASH_GMULT(Xi, Htable);
}

/*
 * CTR-crypt |len| bytes src->dst and, when |tag| is not NULL, produce the
 * authentication tag over the associated data and the ciphertext - |dst| when
 * sealing, |src| when opening. |src| and |dst| may be the same buffer, so an
 * open hashes the ciphertext before the counter pass overwrites it.
 *
 * |tag| NULL asks for the counter half alone, which is what a caller wants when
 * nothing downstream will read the tag (a build with
 * CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD off), and it is most of the work.
 *
 * Returns 0, or GCM_AUTH_FAILURE with |dst| untouched for a key that is not
 * 128, 192 or 256 bits or an empty IV.
 */
static int
aes_gcm_core(const u8 *key, size_t key_len, const u8 *iv, size_t iv_len,
	     const u8 *aad, size_t aad_len,
	     const u8 *src, u8 *dst, size_t len, int enc,
	     u8 tag[AES_GCM_TAG_LEN])
{
	AES_KEY ks;
	u128 Htable[16];
	u8 H[AES_BLOCKLEN];
	u8 Yi[AES_BLOCKLEN];
	u8 EK0[AES_BLOCKLEN];
	u8 EKi[AES_BLOCKLEN];
	u8 Xi[AES_BLOCKLEN];
	uint64_t H64[2];
	uint32_t ctr;
	size_t full, rem, i;

	if (!key || (key_len != 16 && key_len != 24 && key_len != 32) ||
	    !iv || !iv_len)
		return GCM_AUTH_FAILURE;
	if (aes_hw_set_encrypt_key(key, (int)(key_len * 8), &ks))
		return GCM_AUTH_FAILURE;

	/* Hash subkey H = AES_K(0^128); passed to gcm_init as two BE words.
	 * The tag consumes it, and so does J0 for an IV that is not 96 bits. */
	if (tag || iv_len != 12) {
		memset(H, 0, sizeof(H));
		aes_hw_encrypt(H, H, &ks);
		H64[0] = get_u64_be(H);
		H64[1] = get_u64_be(H + 8);
		AES_AWS_GHASH_INIT(Htable, H64);
	}

	/* J0 = IV || 0^31 || 1 for a 96-bit IV, GHASH of the IV otherwise
	 * (SP 800-38D 7.1); EK0 = AES_K(J0) is the tag mask. */
	memset(Yi, 0, sizeof(Yi));
	if (iv_len == 12) {
		memcpy(Yi, iv, 12);
		put_u32_be(Yi + 12, 1);
	} else {
		ghash_bytes(Yi, Htable, iv, iv_len);
		ghash_lengths(Yi, Htable, 0, iv_len);
	}
	if (tag)
		aes_hw_encrypt(Yi, EK0, &ks);

	/* Data starts at J0 + 1; only the low 32 bits count. */
	ctr = get_u32_be(Yi + 12) + 1;
	put_u32_be(Yi + 12, ctr);

	full = len & ~(size_t)(AES_BLOCKLEN - 1);
	rem = len - full;

	/* GHASH(aad) then GHASH(ciphertext), each padded to a block boundary
	 * on its own, then the length block */
	memset(Xi, 0, sizeof(Xi));
	if (tag) {
		if (aad_len)
			ghash_bytes(Xi, Htable, aad, aad_len);
		if (!enc)
			ghash_bytes(Xi, Htable, src, len);
	}

	if (full) {
		aes_hw_ctr32_encrypt_blocks(src, dst, full / AES_BLOCKLEN, &ks,
					    Yi);
		ctr += (uint32_t)(full / AES_BLOCKLEN);
		put_u32_be(Yi + 12, ctr);
	}
	if (rem) {
		aes_hw_encrypt(Yi, EKi, &ks);
		for (i = 0; i < rem; i++)
			dst[full + i] = src[full + i] ^ EKi[i];
	}

	if (tag) {
		if (enc)
			ghash_bytes(Xi, Htable, dst, len);
		ghash_lengths(Xi, Htable, aad_len, len);
		xor_block(tag, Xi, EK0);
	}

	cipher_wipe(&ks, sizeof(ks));
	cipher_wipe(Htable, sizeof(Htable));
	cipher_wipe(H, sizeof(H));
	cipher_wipe(H64, sizeof(H64));
	cipher_wipe(EK0, sizeof(EK0));
	cipher_wipe(EKi, sizeof(EKi));
	return 0;
}

/*
 * Whether a decrypt computes the tag it would then compare. Without it the
 * counter half runs on its own and every open reports success — see
 * CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD, which is where the consequences are
 * written down.
 */
#ifdef CONFIG_CRYPTO_VERIFIED_DECRYPT_AEAD
#define AES_GCM_VERIFY_ON_DECRYPT 1
#else
#define AES_GCM_VERIFY_ON_DECRYPT 0
#endif

int
aes_gcm_encrypt_aad(u8 *output, const u8 *input, int input_length,
		    const u8 *aad, size_t aad_len,
		    const u8 *key, const size_t key_len, const u8 *iv,
		    const size_t iv_len)
{
	u8 tag[AES_GCM_TAG_LEN];
	int rv;

	if (input_length < 0)
		return GCM_AUTH_FAILURE;
	if (!aes_aws_usable())
		return aes_gcm_encrypt_aad_soft(output, input, input_length,
						aad, aad_len, key, key_len,
						iv, iv_len);

	rv = aes_gcm_core(key, key_len, iv, iv_len, aad, aad_len, input, output,
			  (size_t)input_length, 1, tag);
	if (!rv)
		memcpy(output + input_length, tag, AES_GCM_TAG_LEN);
	return rv;
}

int
aes_gcm_decrypt_aad(u8 *output, const u8 *input, int input_length,
		    const u8 *aad, size_t aad_len,
		    const u8 *key, const size_t key_len, const u8 *iv,
		    const size_t iv_len)
{
	u8 tag[AES_GCM_TAG_LEN];
	int ct_len = input_length - AES_GCM_TAG_LEN;
	unsigned int diff = 0;
	int i, rv;

	if (input_length < AES_GCM_TAG_LEN)
		return GCM_AUTH_FAILURE;
	if (!aes_aws_usable())
		return aes_gcm_decrypt_aad_soft(output, input, input_length,
						aad, aad_len, key, key_len,
						iv, iv_len);

	rv = aes_gcm_core(key, key_len, iv, iv_len, aad, aad_len, input, output,
			  (size_t)ct_len, 0,
			  AES_GCM_VERIFY_ON_DECRYPT ? tag : NULL);
	if (rv || !AES_GCM_VERIFY_ON_DECRYPT)
		return rv;

	/* Constant-time compare against the trailing tag, which an in-place
	 * decrypt has left alone: only |ct_len| bytes were written. */
	for (i = 0; i < AES_GCM_TAG_LEN; i++)
		diff |= (unsigned int)(tag[i] ^ input[ct_len + i]);
	cipher_wipe(tag, sizeof(tag));

	if (diff != 0) {
		crypto_clear(output, (size_t)ct_len);
		return GCM_AUTH_FAILURE;
	}
	return 0;
}

int
aes_gcm_encrypt(u8 *output, const u8 *input, int input_length,
		const u8 *key, const size_t key_len, const u8 *iv,
		const size_t iv_len)
{
	return aes_gcm_encrypt_aad(output, input, input_length, NULL, 0,
				   key, key_len, iv, iv_len);
}

/* ...and the same two without associated data */
int
aes_gcm_decrypt(u8 *output, const u8 *input, int input_length,
		const u8 *key, const size_t key_len, const u8 *iv,
		const size_t iv_len)
{
	return aes_gcm_decrypt_aad(output, input, input_length, NULL, 0,
				   key, key_len, iv, iv_len);
}
