/*
 * The registry of the ciphers: <crypto/module.h>, ../registry.h.
 *
 * A cipher is found under its cipher and its mode together, AES-128 in GCM
 * being another algorithm than AES-128 in CBC: crypto_cipher_mkid() is the id
 * a lookup asks for, and registering writes it to the entry's index.
 */
#define __CRYPTO_CIPHER_MODULE__
#include <crypto/cipher.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(cipher, struct cipher_algorithm,
                (alg->index = crypto_cipher_mkid(alg->id, alg->mode,
                                                 alg->dialect)),
                alg->priority + (alg->encrypt ? CRYPTO_RANK_COMPUTES : 0))
