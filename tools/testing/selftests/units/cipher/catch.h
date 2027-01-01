/*
 * Included ahead of a module's glue that a test compiles into itself: what
 * the glue registers goes to the test (registry.h) and not to the library's
 * registry, which a build without loadable modules does not have and a build
 * with them keeps for the modules.
 */
#ifndef __CRYPTO_UNIT_CIPHER_CATCH_H__
#define __CRYPTO_UNIT_CIPHER_CATCH_H__

struct cipher_algorithm;

int unit_cipher_register(struct cipher_algorithm *alg);

#define crypto_cipher_register unit_cipher_register

#endif
