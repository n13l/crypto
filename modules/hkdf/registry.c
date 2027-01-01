/* the registry of the HKDFs: <crypto/module.h>, ../registry.h */
#define __CRYPTO_HKDF_MODULE__
#include <crypto/hkdf.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(hkdf, struct hkdf_algorithm, alg->id,
                alg->priority + (alg->hkdf ? CRYPTO_RANK_COMPUTES : 0))
