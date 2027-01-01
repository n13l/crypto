/*
 * The registry every family registers with (<crypto/module.h>,
 * modules/registry.c), on a family of its own: what a lookup answers among
 * several implementations, what withdrawing and holding do, what the loader
 * is told of a module's algorithms, and that a lookup taking no lock never
 * sees the table half written.
 *
 * The table is compiled into the test, so this runs in every configuration,
 * also where the library has no registry because it has nothing to load.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <pthread.h>
#include <cmocka.h>

#include "../../../../modules/registry.c"

struct unit_algorithm {
	unsigned int id;
	unsigned int priority;
	int (*fn)(void);
	const char *name;
};

int crypto_unit_register(struct unit_algorithm *alg);
int crypto_unit_unregister(struct unit_algorithm *alg);
struct unit_algorithm *crypto_unit_by_id(unsigned int id);
struct unit_algorithm *crypto_unit_get(unsigned int id);
void crypto_unit_put(struct unit_algorithm *alg);
void crypto_unit_enum(int (*fn)(struct unit_algorithm *));

CRYPTO_REGISTRY(unit, struct unit_algorithm, alg->id,
                alg->priority + (alg->fn ? CRYPTO_RANK_COMPUTES : 0))

/* a second family: the loader's questions are asked of all of them */
struct other_algorithm {
	unsigned int id;
};

int crypto_other_register(struct other_algorithm *alg);
int crypto_other_unregister(struct other_algorithm *alg);
struct other_algorithm *crypto_other_by_id(unsigned int id);
struct other_algorithm *crypto_other_get(unsigned int id);
void crypto_other_put(struct other_algorithm *alg);
void crypto_other_enum(int (*fn)(struct other_algorithm *));

CRYPTO_REGISTRY(other, struct other_algorithm, alg->id, 0)

static int
computes(void)
{
	return 0;
}

#define ALG(_id, _priority, _name) { \
	.id = (_id), .priority = (_priority), .fn = computes, .name = (_name), \
}

static struct unit_algorithm *seen[CRYPTO_REGISTRY_SLOTS + 1];
static unsigned int nr_seen, stop_at;

static int
see(struct unit_algorithm *a)
{
	assert_true(nr_seen < CRYPTO_REGISTRY_SLOTS + 1);
	seen[nr_seen++] = a;
	return nr_seen == stop_at;
}

static unsigned int
registered(void)
{
	nr_seen = 0;
	stop_at = 0;
	crypto_unit_enum(see);
	return nr_seen;
}

/* every test leaves the registry as it found it: empty */
static int
emptied(void **state)
{
	(void)state;
	assert_int_equal(registered(), 0);
	return 0;
}

static void
test_empty(void **state)
{
	static struct unit_algorithm a = ALG(1, 100, "a");

	(void)state;
	assert_null(crypto_unit_by_id(1));
	assert_null(crypto_unit_get(1));
	assert_int_equal(crypto_unit_register(NULL), -CRYPTO_E_INVALID);
	assert_int_equal(crypto_unit_unregister(NULL), -CRYPTO_E_UNKNOWN);
	assert_int_equal(crypto_unit_unregister(&a), -CRYPTO_E_UNKNOWN);
	crypto_unit_put(&a);
	crypto_unit_put(NULL);
	crypto_unit_enum(NULL);
	assert_int_equal(registered(), 0);
}

static void
test_register(void **state)
{
	static struct unit_algorithm a = ALG(1, 100, "a"), b = ALG(2, 100, "b");

	(void)state;
	assert_int_equal(crypto_unit_register(&a), 0);
	assert_ptr_equal(crypto_unit_by_id(1), &a);
	assert_null(crypto_unit_by_id(2));
	assert_null(crypto_unit_by_id(0));
	/* once: the second time it is there already, and stays once */
	assert_int_equal(crypto_unit_register(&a), -CRYPTO_E_EXISTS);
	assert_int_equal(registered(), 1);
	assert_int_equal(crypto_unit_register(&b), 0);
	assert_ptr_equal(crypto_unit_by_id(2), &b);
	assert_ptr_equal(crypto_unit_by_id(1), &a);

	assert_int_equal(crypto_unit_unregister(&a), 0);
	assert_null(crypto_unit_by_id(1));
	assert_ptr_equal(crypto_unit_by_id(2), &b);
	assert_int_equal(crypto_unit_unregister(&a), -CRYPTO_E_UNKNOWN);
	assert_int_equal(crypto_unit_unregister(&b), 0);
	/* and it can come back */
	assert_int_equal(crypto_unit_register(&a), 0);
	assert_ptr_equal(crypto_unit_by_id(1), &a);
	assert_int_equal(crypto_unit_unregister(&a), 0);
}

/*
 * Several implementations of one algorithm: the highest priority answers,
 * whichever order they came in, and of two as high the one that came later.
 * When the answer is withdrawn the next is the answer.
 */
static void
test_priority(void **state)
{
	static struct unit_algorithm generic = ALG(7, CRYPTO_PRIORITY_GENERIC,
	                                           "generic");
	static struct unit_algorithm fast = ALG(7, CRYPTO_PRIORITY_ASM, "asm");
	static struct unit_algorithm also = ALG(7, CRYPTO_PRIORITY_ASM, "too");
	static struct unit_algorithm cpu = ALG(7, CRYPTO_PRIORITY_CPU, "cpu");
	static struct unit_algorithm elsewhere = ALG(8, 1000, "another id");

	(void)state;
	assert_int_equal(crypto_unit_register(&elsewhere), 0);

	/* the better one after: it takes over */
	assert_int_equal(crypto_unit_register(&generic), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &generic);
	assert_int_equal(crypto_unit_register(&fast), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &fast);
	/* as good, and later */
	assert_int_equal(crypto_unit_register(&also), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &also);
	assert_int_equal(crypto_unit_register(&cpu), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &cpu);
	assert_int_equal(registered(), 5);

	/* going, each gives way to what is best of the rest */
	assert_int_equal(crypto_unit_unregister(&cpu), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &also);
	assert_int_equal(crypto_unit_unregister(&also), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &fast);
	/* one that is not the answer goes unnoticed */
	assert_int_equal(crypto_unit_unregister(&generic), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &fast);
	assert_int_equal(crypto_unit_unregister(&fast), 0);
	assert_null(crypto_unit_by_id(7));

	/* the better one first: the later one does not displace it */
	assert_int_equal(crypto_unit_register(&cpu), 0);
	assert_int_equal(crypto_unit_register(&generic), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &cpu);
	/* later is by registering, not by where in the table it landed */
	assert_int_equal(crypto_unit_register(&also), 0);
	assert_int_equal(crypto_unit_unregister(&generic), 0);
	assert_int_equal(crypto_unit_register(&fast), 0);
	assert_int_equal(crypto_unit_unregister(&cpu), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &fast);
	assert_int_equal(crypto_unit_unregister(&fast), 0);
	assert_ptr_equal(crypto_unit_by_id(7), &also);
	assert_int_equal(crypto_unit_unregister(&also), 0);

	assert_ptr_equal(crypto_unit_by_id(8), &elsewhere);
	assert_int_equal(crypto_unit_unregister(&elsewhere), 0);
}

/* what only names its algorithm is passed over for what computes */
static void
test_computes(void **state)
{
	static struct unit_algorithm meta = { .id = 3, .priority = 1000,
	                                      .name = "names it" };
	static struct unit_algorithm real = ALG(3, 0, "computes");
	static struct unit_algorithm meta2 = { .id = 3, .priority = 2000,
	                                       .name = "names it too" };

	(void)state;
	assert_int_equal(crypto_unit_register(&meta), 0);
	assert_ptr_equal(crypto_unit_by_id(3), &meta);
	assert_int_equal(crypto_unit_register(&real), 0);
	assert_ptr_equal(crypto_unit_by_id(3), &real);
	assert_int_equal(crypto_unit_register(&meta2), 0);
	assert_ptr_equal(crypto_unit_by_id(3), &real);
	assert_int_equal(crypto_unit_unregister(&real), 0);
	/* and among those that only name it, priority as ever */
	assert_ptr_equal(crypto_unit_by_id(3), &meta2);
	assert_int_equal(crypto_unit_unregister(&meta2), 0);
	assert_int_equal(crypto_unit_unregister(&meta), 0);
}

static void
test_hold(void **state)
{
	static struct unit_algorithm a = ALG(4, 100, "a"), b = ALG(4, 200, "b");

	(void)state;
	assert_int_equal(crypto_unit_register(&a), 0);
	assert_int_equal(crypto_unit_register(&b), 0);
	/* the one a lookup answers is the one that is held */
	assert_ptr_equal(crypto_unit_get(4), &b);
	assert_ptr_equal(crypto_unit_get(4), &b);
	assert_null(crypto_unit_get(5));

	/*
	 * Withdrawn while held: it is gone from every lookup, and the answer
	 * says its users are not done with it.
	 */
	assert_int_equal(crypto_unit_unregister(&b), -CRYPTO_E_BUSY);
	assert_ptr_equal(crypto_unit_by_id(4), &a);
	assert_int_equal(registered(), 1);
	assert_int_equal(crypto_unit_unregister(&b), -CRYPTO_E_UNKNOWN);
	/* put back when it is not there any more: nothing to count */
	crypto_unit_put(&b);
	crypto_unit_put(&b);

	/* registered again it is held by no one */
	assert_int_equal(crypto_unit_register(&b), 0);
	assert_int_equal(crypto_unit_unregister(&b), 0);

	/* once for every get: the second put is the one that frees it */
	assert_ptr_equal(crypto_unit_get(4), &a);
	assert_ptr_equal(crypto_unit_get(4), &a);
	crypto_unit_put(&a);
	assert_int_equal(crypto_unit_register(&b), 0);
	/* what is held is a, whatever answers now */
	assert_ptr_equal(crypto_unit_by_id(4), &b);
	assert_int_equal(crypto_unit_unregister(&b), 0);
	assert_int_equal(crypto_unit_unregister(&a), -CRYPTO_E_BUSY);

	assert_int_equal(crypto_unit_register(&a), 0);
	assert_ptr_equal(crypto_unit_get(4), &a);
	crypto_unit_put(&a);
	/* a put too many does not go below none */
	crypto_unit_put(&a);
	assert_ptr_equal(crypto_unit_get(4), &a);
	assert_int_equal(crypto_unit_unregister(&a), -CRYPTO_E_BUSY);
}

static void
test_enum(void **state)
{
	static struct unit_algorithm a = ALG(1, 100, "a"), b = ALG(1, 200, "b"),
	                             c = ALG(2, 100, "c");

	(void)state;
	assert_int_equal(crypto_unit_register(&a), 0);
	assert_int_equal(crypto_unit_register(&b), 0);
	assert_int_equal(crypto_unit_register(&c), 0);
	/* all of them, in the order they came: also what a lookup passes */
	assert_int_equal(registered(), 3);
	assert_ptr_equal(seen[0], &a);
	assert_ptr_equal(seen[1], &b);
	assert_ptr_equal(seen[2], &c);
	/* until the function says it has enough */
	nr_seen = 0;
	stop_at = 2;
	crypto_unit_enum(see);
	assert_int_equal(nr_seen, 2);
	assert_int_equal(crypto_unit_unregister(&b), 0);
	assert_int_equal(registered(), 2);
	assert_ptr_equal(seen[0], &a);
	assert_ptr_equal(seen[1], &c);
	assert_int_equal(crypto_unit_unregister(&a), 0);
	assert_int_equal(crypto_unit_unregister(&c), 0);
}

static void
test_full(void **state)
{
	static struct unit_algorithm all[CRYPTO_REGISTRY_SLOTS + 1];
	unsigned int i;

	(void)state;
	for (i = 0; i < CRYPTO_REGISTRY_SLOTS + 1; i++) {
		all[i].id = 100 + i % 7;
		all[i].priority = i;
		all[i].fn = computes;
	}
	for (i = 0; i < CRYPTO_REGISTRY_SLOTS; i++)
		assert_int_equal(crypto_unit_register(&all[i]), 0);
	assert_int_equal(crypto_unit_register(&all[i]), -CRYPTO_E_FULL);
	assert_int_equal(registered(), CRYPTO_REGISTRY_SLOTS);
	/* each id answers with the last of its own */
	for (i = 0; i < 7; i++) {
		struct unit_algorithm *a = crypto_unit_by_id(100 + i);

		assert_non_null(a);
		assert_int_equal(a->id, 100 + i);
		assert_true(a->priority >= CRYPTO_REGISTRY_SLOTS - 7);
	}
	/* room is made by what goes, wherever in the table it was */
	assert_int_equal(crypto_unit_unregister(&all[40]), 0);
	assert_int_equal(crypto_unit_register(&all[CRYPTO_REGISTRY_SLOTS]), 0);
	assert_int_equal(crypto_unit_register(&all[40]), -CRYPTO_E_FULL);
	assert_ptr_equal(crypto_unit_by_id(all[CRYPTO_REGISTRY_SLOTS].id),
	                 &all[CRYPTO_REGISTRY_SLOTS]);
	for (i = 0; i < CRYPTO_REGISTRY_SLOTS + 1; i++)
		assert_int_equal(crypto_unit_unregister(&all[i]),
		                 i == 40 ? -CRYPTO_E_UNKNOWN : 0);
}

/*
 * What the loader asks: whose an algorithm is, how many an owner has in all
 * the families together, and to withdraw all of them or none.
 */
static void
test_owner(void **state)
{
	static struct unit_algorithm a = ALG(1, 100, "a"), b = ALG(2, 100, "b"),
	                             own = ALG(1, 50, "the program's");
	static struct other_algorithm o = { .id = 9 }, p = { .id = 9 };
	static int module, another;

	(void)state;
	assert_int_equal(crypto_unit_register(&own), 0);
	assert_int_equal(crypto_registry_owned(&module), 0);
	assert_int_equal(crypto_registry_owned(NULL), 0);
	assert_int_equal(crypto_registry_retire(NULL), -CRYPTO_E_UNKNOWN);
	/* an owner with nothing is retired with nothing to do */
	assert_int_equal(crypto_registry_retire(&module), 0);

	crypto_registry_owner(&module);
	assert_int_equal(crypto_unit_register(&a), 0);
	assert_int_equal(crypto_unit_register(&b), 0);
	assert_int_equal(crypto_other_register(&o), 0);
	crypto_registry_owner(&another);
	assert_int_equal(crypto_other_register(&p), 0);
	crypto_registry_owner(NULL);
	assert_int_equal(crypto_registry_owned(&module), 3);
	assert_int_equal(crypto_registry_owned(&another), 1);

	/* one of them held, in either family: none is withdrawn */
	assert_ptr_equal(crypto_unit_get(2), &b);
	assert_int_equal(crypto_registry_retire(&module), -CRYPTO_E_BUSY);
	assert_int_equal(crypto_registry_owned(&module), 3);
	assert_ptr_equal(crypto_unit_by_id(1), &a);
	crypto_unit_put(&b);
	assert_ptr_equal(crypto_other_get(9), &p);
	assert_int_equal(crypto_registry_retire(&another), -CRYPTO_E_BUSY);
	/* what another owner has held does not hold this one back */
	assert_int_equal(crypto_registry_retire(&module), 0);
	assert_int_equal(crypto_registry_owned(&module), 0);
	assert_ptr_equal(crypto_unit_by_id(1), &own);
	assert_null(crypto_unit_by_id(2));
	assert_ptr_equal(crypto_other_by_id(9), &p);
	assert_int_equal(registered(), 1);
	/* its own destructors find nothing left to withdraw */
	assert_int_equal(crypto_unit_unregister(&a), -CRYPTO_E_UNKNOWN);
	assert_int_equal(crypto_other_unregister(&o), -CRYPTO_E_UNKNOWN);

	crypto_other_put(&p);
	assert_int_equal(crypto_registry_retire(&another), 0);
	assert_null(crypto_other_by_id(9));
	/* registered by the program itself it is no module's to retire */
	assert_int_equal(crypto_unit_unregister(&own), 0);
}

/*
 * Lookups while the table is written, with no lock taken to look. One
 * implementation of id 1 is always there, so a lookup of it never comes back
 * empty, and whatever it comes back with is an implementation of id 1: the
 * writer keeps putting implementations of id 2 into the slots that those of
 * id 1 were in a moment before, and back.
 *
 * The entries themselves are never written: a lookup holds nothing, and what
 * it answered may be withdrawn the moment after, but it is still what it was.
 */
#define READERS 3
#define ROUNDS  40000

static struct unit_algorithm always = ALG(1, 1, "always");
static struct unit_algorithm ones[8], twos[8];
static int writer_done;
static unsigned long wrong[READERS], looked[READERS];

static void *
reader(void *arg)
{
	unsigned int me = (unsigned int)(uintptr_t)arg;

	while (!__atomic_load_n(&writer_done, __ATOMIC_ACQUIRE)) {
		struct unit_algorithm *a = crypto_unit_by_id(1);
		struct unit_algorithm *b = crypto_unit_by_id(2);

		if (!a || a->id != 1 || (b && b->id != 2))
			wrong[me]++;
		/* the best of what was there at some moment: never less */
		if (a && a != &always && a->priority < always.priority)
			wrong[me]++;
		looked[me]++;
	}
	return NULL;
}

static void
test_lookup_while_written(void **state)
{
	pthread_t thread[READERS];
	unsigned int i, round;

	(void)state;
	for (i = 0; i < 8; i++) {
		ones[i].id = 1;
		twos[i].id = 2;
		ones[i].fn = twos[i].fn = computes;
		ones[i].priority = twos[i].priority = 10 + i;
	}
	assert_int_equal(crypto_unit_register(&always), 0);
	for (i = 0; i < READERS; i++)
		assert_int_equal(pthread_create(&thread[i], NULL, reader,
		                                (void *)(uintptr_t)i), 0);
	for (round = 0; round < ROUNDS; round++) {
		/* a slot holds one id this round and the other the next */
		struct unit_algorithm *in = round & 1 ? ones : twos;
		struct unit_algorithm *out = round & 1 ? twos : ones;

		for (i = 0; i < 8; i++) {
			if (round)
				assert_int_equal(crypto_unit_unregister(
					&out[(i * 3 + round) % 8]), 0);
			assert_int_equal(crypto_unit_register(&in[i]), 0);
		}
	}
	__atomic_store_n(&writer_done, 1, __ATOMIC_RELEASE);
	for (i = 0; i < READERS; i++) {
		assert_int_equal(pthread_join(thread[i], NULL), 0);
		assert_int_equal(wrong[i], 0);
		assert_true(looked[i] > 0);
	}
	for (i = 0; i < 8; i++)
		assert_int_equal(crypto_unit_unregister(
			ROUNDS & 1 ? &twos[i] : &ones[i]), 0);
	assert_ptr_equal(crypto_unit_by_id(1), &always);
	assert_int_equal(crypto_unit_unregister(&always), 0);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_teardown(test_empty, emptied),
		cmocka_unit_test_teardown(test_register, emptied),
		cmocka_unit_test_teardown(test_priority, emptied),
		cmocka_unit_test_teardown(test_computes, emptied),
		cmocka_unit_test_teardown(test_hold, emptied),
		cmocka_unit_test_teardown(test_enum, emptied),
		cmocka_unit_test_teardown(test_full, emptied),
		cmocka_unit_test_teardown(test_owner, emptied),
		cmocka_unit_test_teardown(test_lookup_while_written, emptied),
	};

	return cmocka_run_group_tests_name("registry", tests, NULL, NULL);
}
