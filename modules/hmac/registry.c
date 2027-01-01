/* the registry of the HMACs: <crypto/module.h>, ../registry.h */
#define __CRYPTO_HMAC_MODULE__
#include <crypto/hmac.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(hmac, struct hmac_algorithm, alg->id,
                alg->priority + (alg->init ? CRYPTO_RANK_COMPUTES : 0))
