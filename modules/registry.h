/*
 * What the registry of every family is made of. <crypto/module.h> says what a
 * registry is for and what its six calls answer; this is the one table under
 * them, and CRYPTO_REGISTRY() at the end is a family's whole registry.c.
 */
#ifndef __MODULES_REGISTRY_H__
#define __MODULES_REGISTRY_H__

#include <hpc/compiler.h>
#include <crypto/module.h>

/*
 * The most implementations a family keeps at once, of all its algorithms
 * together: on x86-64 the digests have some forty between them.
 */
#define CRYPTO_REGISTRY_SLOTS 96

struct crypto_slot {
	void *alg;		/* NULL: free                               */
	const void *owner;	/* the module that was loading, or NULL     */
	unsigned int id;
	unsigned int rank;	/* the highest answers a lookup             */
	unsigned int order;	/* of registering: the later wins a tie     */
	unsigned int users;	/* gets without a put                       */
};

struct crypto_registry {
	struct crypto_slot slot[CRYPTO_REGISTRY_SLOTS];
	struct crypto_registry *next;	/* the families that have registered */
	unsigned int change;	/* odd while the table is being written     */
	unsigned int used;	/* slots [0, used) have ever held something */
	unsigned int order;
	unsigned int linked;
};

int crypto_registry_add(struct crypto_registry *r, void *alg, unsigned int id,
                        unsigned int rank);
int crypto_registry_del(struct crypto_registry *r, void *alg);
void *crypto_registry_find(struct crypto_registry *r, unsigned int id);
void *crypto_registry_get(struct crypto_registry *r, unsigned int id);
void crypto_registry_put(struct crypto_registry *r, void *alg);
/* the registered algorithm at or after *@pos, which is moved past it */
void *crypto_registry_next(struct crypto_registry *r, unsigned int *pos);

/*
 * For the loader. While crypto_registry_owner() is given something other
 * than NULL, what registers is that owner's. crypto_registry_owned() counts
 * what an owner has registered in every family, and crypto_registry_retire()
 * withdraws all of it, or nothing and -CRYPTO_E_BUSY when any is held.
 */
void crypto_registry_owner(const void *owner);
unsigned int crypto_registry_owned(const void *owner);
int crypto_registry_retire(const void *owner);

/*
 * A family's registry: @_type is its algorithm structure, @_id and @_rank are
 * written over `alg`. What cannot compute is never the answer while something
 * registered can, whatever their priorities, so every family adds
 * CRYPTO_RANK_COMPUTES to the rank of an entry that has its functions.
 */
#define CRYPTO_RANK_COMPUTES 0x10000

#define CRYPTO_REGISTRY(_family, _type, _id, _rank) \
static struct crypto_registry _family##_registry; \
\
int \
crypto_##_family##_register(_type *alg) \
{ \
	if (unlikely(!alg)) \
		return -CRYPTO_E_INVALID; \
	return crypto_registry_add(&_family##_registry, alg, (_id), (_rank)); \
} \
\
int \
crypto_##_family##_unregister(_type *alg) \
{ \
	return crypto_registry_del(&_family##_registry, alg); \
} \
\
_type * \
crypto_##_family##_by_id(unsigned int id) \
{ \
	return (_type *)crypto_registry_find(&_family##_registry, id); \
} \
\
_type * \
crypto_##_family##_get(unsigned int id) \
{ \
	return (_type *)crypto_registry_get(&_family##_registry, id); \
} \
\
void \
crypto_##_family##_put(_type *alg) \
{ \
	crypto_registry_put(&_family##_registry, alg); \
} \
\
void \
crypto_##_family##_enum(int (*fn)(_type *)) \
{ \
	unsigned int pos = 0; \
	_type *alg; \
\
	if (unlikely(!fn)) \
		return; \
	while ((alg = (_type *)crypto_registry_next(&_family##_registry, \
	                                            &pos))) \
		if (fn(alg)) \
			return; \
}

#endif
