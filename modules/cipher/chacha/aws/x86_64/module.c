/* ChaCha20-Poly1305 registration is backend-independent, so the aws-lc
 * x86_64 backend reuses the canonical registration glue verbatim. */
#define CIPHER_MODULE_PRIORITY CRYPTO_PRIORITY_ASM
#include "../../module.c"
