/******************************************************************************
*
* THIS SOURCE CODE IS HEREBY PLACED INTO THE PUBLIC DOMAIN FOR THE GOOD OF ALL
*
* This is a simple and straightforward implementation of AES-GCM authenticated
* encryption. The focus of this work was correctness & accuracy. It is written
* in straight 'C' without any particular focus upon optimization or speed. It
* should be endian (memory byte order) neutral since the few places that care
* are handled explicitly.
*
* This implementation of AES-GCM was created by Steven M. Gibson of GRC.com.
*
* It is intended for general purpose use, but was written in support of GRC's
* reference implementation of the SQRL (Secure Quick Reliable Login) client.
*
* See:    http://csrc.nist.gov/publications/nistpubs/800-38D/SP-800-38D.pdf
*         http://csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/ \
*         gcm/gcm-revised-spec.pdf
*
* NO COPYRIGHT IS CLAIMED IN THIS WORK, HOWEVER, NEITHER IS ANY WARRANTY MADE
* REGARDING ITS FITNESS FOR ANY PARTICULAR PURPOSE. USE IT AT YOUR OWN RISK.
*
*******************************************************************************/
#ifndef GCM_HEADER
#define GCM_HEADER

#include <hpc/compiler.h>
#include <stdint.h>
#include <stddef.h>

#define GCM_AUTH_FAILURE    0x55555555  // authentication failure

/******************************************************************************
 *  AES_INIT_KEYGEN_TABLES : MUST be called once before any AES use
 ******************************************************************************/
void aes_init_keygen_tables( void );

/*
 * The one-shot AEAD forms. |key_len| is 16, 24 or 32 bytes. The IV is normally
 * 12 bytes; any other non-zero length is hashed into the counter block as
 * SP 800-38D 7.1 has it, and an empty one is refused. |output| may be |input|.
 * They return 0, or GCM_AUTH_FAILURE for refused parameters or (decrypt) a tag
 * that does not verify, in which case no plaintext is left in |output|.
 */
int
aes_gcm_encrypt(u8 *output, const unsigned char *input, int input_length,
       const u8 *key, const size_t key_len, const u8 *iv, const size_t iv_len);

int
aes_gcm_decrypt(u8 *output, const u8 *input, int input_length,
       const u8 *key, const size_t key_len, const u8 *iv, const size_t iv_len);

/*
 * The same two with associated data: |aad_len| bytes at |aad| are
 * authenticated but not encrypted, which is what an AEAD protocol's header
 * needs (TLS authenticates a record's sequence number, type, version and
 * length this way). |aad| may be NULL when |aad_len| is 0, and then these are
 * exactly the two above.
 */
int
aes_gcm_encrypt_aad(u8 *output, const u8 *input, int input_length,
       const u8 *aad, size_t aad_len,
       const u8 *key, const size_t key_len, const u8 *iv, const size_t iv_len);

int
aes_gcm_decrypt_aad(u8 *output, const u8 *input, int input_length,
       const u8 *aad, size_t aad_len,
       const u8 *key, const size_t key_len, const u8 *iv, const size_t iv_len);

#endif /* GCM_HEADER */
