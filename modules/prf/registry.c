/* the registry of the TLS PRFs: <crypto/module.h>, ../registry.h */
#define __CRYPTO_PRF_MODULE__
#include <crypto/prf.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(prf, struct prf_algorithm, alg->id,
                alg->priority + (alg->derive ? CRYPTO_RANK_COMPUTES : 0))
