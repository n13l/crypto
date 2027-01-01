/* ChaCha20-Poly1305 registration is backend-independent, so the fused aws-lc
 * ARMv8 backend reuses the canonical registration glue verbatim. */
#define CIPHER_MODULE_PRIORITY (CRYPTO_PRIORITY_ASM + 50)
#include "../../../module.c"
