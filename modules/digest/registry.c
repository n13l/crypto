/* the registry of the digests: <crypto/module.h>, ../registry.h */
#include <crypto/digest.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(digest, struct digest_algorithm, alg->id,
                alg->priority + (alg->init ? CRYPTO_RANK_COMPUTES : 0))
