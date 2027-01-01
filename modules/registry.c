/*
 * The table under every family's registry (registry.h, <crypto/module.h>).
 *
 * A lookup takes no lock. It reads the table between two reads of the
 * registry's change counter and reads again when a writer was in meanwhile,
 * so it never answers from a table half written, and it writes nothing that
 * another thread reads. Writers are few - a program starting, a module coming
 * or going - and take one lock between them all, families included: the
 * loader asks about a module's algorithms in every family at once.
 *
 * Nothing here needs a C library.
 */
#include <hpc/compiler.h>
#include "registry.h"

#define LOAD(x)     __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define STORE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELEASE)

static unsigned char writing;
static struct crypto_registry *registries;
static const void *loading;

static inline void
relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#elif defined(__aarch64__)
	__asm__ __volatile__("yield");
#endif
}

static void
lock(void)
{
	while (__atomic_test_and_set(&writing, __ATOMIC_ACQUIRE))
		relax();
}

static void
unlock(void)
{
	__atomic_clear(&writing, __ATOMIC_RELEASE);
}

/* the table of @r is about to change, and has changed: under the lock */
static void
change(struct crypto_registry *r)
{
	STORE(r->change, r->change + 1);
}

/* the answer to a lookup of @id, by a caller the table holds still for */
static struct crypto_slot *
best(struct crypto_registry *r, unsigned int id)
{
	struct crypto_slot *s, *found = NULL;
	unsigned int i;

	for (i = 0; i < r->used; i++) {
		s = &r->slot[i];
		if (!s->alg || s->id != id)
			continue;
		if (!found || s->rank > found->rank ||
		    (s->rank == found->rank && s->order > found->order))
			found = s;
	}
	return found;
}

static struct crypto_slot *
slot_of(struct crypto_registry *r, const void *alg)
{
	unsigned int i;

	for (i = 0; alg && i < r->used; i++)
		if (r->slot[i].alg == alg)
			return &r->slot[i];
	return NULL;
}

static void
vacate(struct crypto_registry *r, struct crypto_slot *s)
{
	change(r);
	STORE(s->alg, NULL);
	s->owner = NULL;
	s->users = 0;
	change(r);
}

int
crypto_registry_add(struct crypto_registry *r, void *alg, unsigned int id,
                    unsigned int rank)
{
	struct crypto_slot *s = NULL;
	unsigned int i;
	int rc = 0;

	if (unlikely(!alg))
		return -CRYPTO_E_INVALID;
	lock();
	if (slot_of(r, alg)) {
		rc = -CRYPTO_E_EXISTS;
		goto out;
	}
	for (i = 0; i < CRYPTO_REGISTRY_SLOTS && !s; i++)
		if (!r->slot[i].alg)
			s = &r->slot[i];
	if (!s) {
		rc = -CRYPTO_E_FULL;
		goto out;
	}
	if (!r->linked) {
		r->linked = 1;
		r->next = registries;
		registries = r;
	}
	change(r);
	STORE(s->id, id);
	STORE(s->rank, rank);
	STORE(s->order, ++r->order);
	s->users = 0;
	s->owner = loading;
	STORE(s->alg, alg);
	if ((unsigned int)(s - r->slot) >= r->used)
		STORE(r->used, (unsigned int)(s - r->slot) + 1);
	change(r);
out:
	unlock();
	return rc;
}

int
crypto_registry_del(struct crypto_registry *r, void *alg)
{
	struct crypto_slot *s;
	int rc = -CRYPTO_E_UNKNOWN;

	lock();
	s = slot_of(r, alg);
	if (s) {
		rc = s->users ? -CRYPTO_E_BUSY : 0;
		vacate(r, s);
	}
	unlock();
	return rc;
}

void *
crypto_registry_find(struct crypto_registry *r, unsigned int id)
{
	unsigned int seq, i, used, rank = 0, order = 0;
	void *alg, *found;

	for (;;) {
		seq = LOAD(r->change);
		if (unlikely(seq & 1)) {
			relax();
			continue;
		}
		found = NULL;
		used = LOAD(r->used);
		for (i = 0; i < used; i++) {
			struct crypto_slot *s = &r->slot[i];
			unsigned int at, was;

			alg = LOAD(s->alg);
			if (!alg || LOAD(s->id) != id)
				continue;
			at = LOAD(s->rank);
			was = LOAD(s->order);
			if (found && (at < rank || (at == rank && was < order)))
				continue;
			found = alg;
			rank = at;
			order = was;
		}
		if (likely(LOAD(r->change) == seq))
			return found;
	}
}

void *
crypto_registry_get(struct crypto_registry *r, unsigned int id)
{
	struct crypto_slot *s;
	void *alg = NULL;

	lock();
	s = best(r, id);
	if (s) {
		s->users++;
		alg = s->alg;
	}
	unlock();
	return alg;
}

void
crypto_registry_put(struct crypto_registry *r, void *alg)
{
	struct crypto_slot *s;

	lock();
	/* withdrawn while it was held: there is nothing left to count */
	s = slot_of(r, alg);
	if (s && s->users)
		s->users--;
	unlock();
}

void *
crypto_registry_next(struct crypto_registry *r, unsigned int *pos)
{
	unsigned int used = LOAD(r->used);
	void *alg;

	while (*pos < used) {
		alg = LOAD(r->slot[(*pos)++].alg);
		if (alg)
			return alg;
	}
	return NULL;
}

void
crypto_registry_owner(const void *owner)
{
	lock();
	loading = owner;
	unlock();
}

unsigned int
crypto_registry_owned(const void *owner)
{
	struct crypto_registry *r;
	unsigned int i, n = 0;

	if (!owner)
		return 0;
	lock();
	for (r = registries; r; r = r->next)
		for (i = 0; i < r->used; i++)
			if (r->slot[i].alg && r->slot[i].owner == owner)
				n++;
	unlock();
	return n;
}

int
crypto_registry_retire(const void *owner)
{
	struct crypto_registry *r;
	unsigned int i;
	int rc = 0;

	if (!owner)
		return -CRYPTO_E_UNKNOWN;
	lock();
	for (r = registries; r && !rc; r = r->next)
		for (i = 0; i < r->used; i++)
			if (r->slot[i].alg && r->slot[i].owner == owner &&
			    r->slot[i].users)
				rc = -CRYPTO_E_BUSY;
	for (r = registries; r && !rc; r = r->next)
		for (i = 0; i < r->used; i++)
			if (r->slot[i].alg && r->slot[i].owner == owner)
				vacate(r, &r->slot[i]);
	unlock();
	return rc;
}
