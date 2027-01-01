/*
 * The registry of the TLS supported groups: <crypto/module.h>, ../registry.h.
 *
 * Unlike the other families this one is in every build that has a group, and
 * the groups are reached through it also when they are built in. An entry
 * that only identifies its group - a name and the sizes of its key_share, for
 * the dissector - has no derive, and is never the answer while one that can
 * compute is registered, whichever came first.
 */
#include <hpc/compiler.h>
#include <crypto/ecc.h>
#include <modules/registry.h>

CRYPTO_REGISTRY(group, struct group_algorithm, alg->id,
                alg->priority + (alg->derive ? CRYPTO_RANK_COMPUTES : 0))

const char *
crypto_group_name(unsigned int id)
{
	struct group_algorithm *g = crypto_group_by_id(id);

	return g ? g->name : NULL;
}
