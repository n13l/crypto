#ifndef __CRYPTO_DIGEST_H__
#define __CRYPTO_DIGEST_H__

/*
 * Message digests.
 *
 * The header has the two interfaces <crypto/module.h> describes, and one
 * entry over both:
 *
 *   built in   sha256_init() and the rest of each family that the build has,
 *              and digest_init(), digest_update(), digest_final() over an
 *              id. Direct calls, inlined when optimizing for speed: no
 *              pointer to a function is loaded or called.
 *
 *   dispatch   struct digest_algorithm and its registry, which is how a
 *              loaded module is reached, and the best implementation of
 *              several.
 *
 * digest_init() and the two after it take the first where the build has the
 * digest and the second where it does not, so that one spelling is right in
 * every build: it costs a call through a pointer only for what had to be
 * loaded.
 */
#include <hpc/compiler.h>
#include <crypto/module.h>

#define DIGEST_CTXT_SIZE_MAX 512

enum algorithm_digest {
	ALGORITHM_SHA1_160 = 1,
	ALGORITHM_SHA2_224 = 2,
	ALGORITHM_SHA2_256 = 3,
	ALGORITHM_SHA2_384 = 4,
	ALGORITHM_SHA2_512 = 5,
	ALGORITHM_SHA3_224 = 6,
	ALGORITHM_SHA3_256 = 7,
	ALGORITHM_SHA3_384 = 8,
	ALGORITHM_SHA3_512 = 9,
	/*
	 * Appended, not inserted: the values 1..9 above are what a suite row,
	 * a counter table and a key log all already say, and MD5 is the one
	 * digest that arrived after them. It is here for the TLS 1.0/1.1 key
	 * schedule (modules/digest/md5/md5.c) and is off in every default
	 * build, so the dispatches below carry a case that folds away.
	 */
	ALGORITHM_MD5      = 10,
	/*
	 * Appended for the same reason: SM3 is the hash of the ShangMi TLS 1.3
	 * suites (RFC 8998, modules/digest/sm3/sm3.c) and is off in every
	 * default build. A 256-bit digest over 64-byte blocks, so it is the
	 * SHA-256 shape at every seam that sizes something by it.
	 */
	ALGORITHM_SM3      = 11,
	ALGORITHM_DIGEST_LAST
};

struct digest_algorithm;

/*
 * A digest in progress, of any algorithm: data is the implementation's own
 * context, struct sha512 and the rest. algo and module are for the init that
 * began it: which algorithm this is, and where it is not the built-in one, the
 * implementation that has to finish it.
 */
struct digest {
	u8 data[DIGEST_CTXT_SIZE_MAX] _align_max;
	enum algorithm_digest algo;
	const struct digest_algorithm *module;
};

const char *digest_get_name(enum algorithm_digest id);
const char *digest_get_desc(enum algorithm_digest id);

/*
 * An implementation of one digest, as a module registers it. The functions
 * take the context where struct digest keeps it, at its start.
 *
 * digest writes the digest of what was updated so far and leaves the context
 * as it was, to be updated further. copy makes @dst a second context at the
 * same point. hash is init, update and digest in one, with no context left.
 */
struct digest_algorithm {
	unsigned int msg_size;		/* of the digest                    */
	unsigned int blk_size;
	unsigned int mac_size;
	unsigned int ctx_size;		/* what it uses of struct digest    */
	const char *name;
	const char *desc;
	unsigned int id;		/* enum algorithm_digest            */
	void (*init)(struct digest *);
	void (*update)(struct digest *, const u8 *, unsigned int);
	void (*digest)(struct digest *, u8 *);
	void (*copy)(struct digest *, struct digest *);
	void (*hash)(const u8 *, unsigned int, u8 *);
	const u8 *(*zero)(void);
	unsigned int priority;		/* enum crypto_priority             */
	unsigned int built_in;		/* set as it registers, not by hand */
};

typedef int (*fn_digest_enum)(struct digest_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_digest_register(struct digest_algorithm *alg);
int crypto_digest_unregister(struct digest_algorithm *alg);
struct digest_algorithm *crypto_digest_by_id(unsigned int id);
struct digest_algorithm *crypto_digest_get(unsigned int id);
void crypto_digest_put(struct digest_algorithm *alg);
void crypto_digest_enum(fn_digest_enum fn);

/*
 * A family by name, for a caller that knows which digest it wants, each over
 * the context of its own:
 *
 *   struct sha1     sha1_160_init()                     sha1_160_update, _final
 *   struct sha256   sha224_init(), sha256_init()        sha256_update, _final
 *   struct sha512   sha384_init(), sha512_init()        sha512_update, _final
 *   struct sha3     sha3_224_init() to sha3_512_init()  sha3_update, _final
 *   struct md5      md5_init()                          md5_update, _final
 *   struct sm3      sm3_init()                          sm3_update, _final
 *
 * These are there where the family is built in, HAVE_DIGEST_<FAMILY>_BUILT_IN,
 * and nowhere else, so that a call is either bound to code or does not compile.
 * The contexts and the sizes are there in every build.
 *
 * The source of a digest module is a backend itself and reads its own: it
 * defines __CRYPTO_DIGEST_MODULE__ and gets the contexts and none of the calls.
 */

#ifndef __CRYPTO_DIGEST_MODULE__
/*
 * A digest by its structure, which crypto_digest_by_id() finds:
 *
 *   crypto_digest_hash(crypto_digest_by_id(ALGORITHM_SHA2_256), msg, len, out);
 *
 * What is built in is called directly, by a switch over the id in @algo and
 * through none of its functions: in a build that loads nothing there are none,
 * and a constant id leaves the one call. What was loaded is called through the
 * functions it registered.
 *
 * 0, or -1 with nothing written where @algo is NULL or cannot compute.
 */
static inline int
crypto_digest_hash(const struct digest_algorithm *algo, const u8 *data,
                   unsigned int len, u8 *out);

/*
 * The same for data that comes in parts: digest_update() and digest_final()
 * below go on with it, and fail after an init that did. It is finished by the
 * implementation that began it, whatever is loaded after.
 */
static inline int
crypto_digest_init(struct digest *d, const struct digest_algorithm *algo);
#endif

/*
 * A digest by its id alone, for data that comes in parts. What is built in goes
 * before what was loaded: there is no choice in an id.
 *
 *   int digest_available(enum algorithm_digest algo);
 *   int digest_init(struct digest *d, enum algorithm_digest algo);
 *   int digest_update(struct digest *d, const u8 *data, unsigned int len);
 *   int digest_final(struct digest *d, u8 *out);
 *
 * digest_available() is whether @algo can be computed: built in, or registered
 * now. The last three are a switch over the *dense* enum algorithm_digest
 * (values 1..11), with a case for every digest the build has. Density lets the
 * compiler pick the best lowering and fully inline it -- no function-pointer
 * call. On some targets that is an indexed jump table (bounds check + one
 * indirect jump); on others, notably modern aarch64, the compiler
 * deliberately avoids the indirect branch (cores mispredict it and it gains
 * little from the BTB) and emits a balanced tree of predictable direct
 * branches instead. Either shape is effectively free; the algorithm id is
 * public, so no constant-time masking is needed.
 *
 * A digest the build does not have is not one of the cases, and goes to the
 * registry: an implementation that was loaded is called through its
 * structure, and where nothing can be loaded there is none.
 *
 * All but digest_available() return 0, or -1 for an algorithm that is neither
 * built in nor registered. An init that fails leaves the context without one,
 * so the update and the final after it fail too, and |out| is not written.
 *
 * A context is finished by the implementation that began it. Built in that is
 * the one there is; loaded it is the one the registry answered when
 * digest_init() asked, whatever is loaded or withdrawn after. None of these
 * holds the module they run: a program that unloads while other threads
 * compute holds it itself, crypto_digest_get().
 *
 * So where modules can be loaded digest_update() and digest_final() keep the
 * registry's case whatever digest_init() was given: they are handed a
 * context, and any context may be one a module began. What is built in still
 * runs through none of it, but the case is there. The calls that have no
 * such case in any build are the ones that name their digest, above, which
 * take that digest's own context.
 */

/*
 * Constant-time (_ct) dispatch -- guaranteed indirect jump, no bounds branch.
 *
 *   digest_init_ct(struct digest *d, enum algorithm_digest algo);
 *   digest_update_ct(struct digest *d, const u8 *data, unsigned int len);
 *   digest_final_ct(struct digest *d, u8 *out);
 *
 * Difference from the switch API above: the dispatch table is rounded up to a
 * power of two and every padding slot is the _undef anchor, so an out-of-range
 * id lands on _undef instead of needing a `cmp/bhi` bounds branch. Combined
 * with ARRAY_STREAMLINED_AT_CT -- the constant-time, branchless accessor
 * (aarch64: `tst; csel`, x86_64: `xor; test; sete; neg; and`) -- the whole
 * dispatch is a masked index + table load + one indirect `goto*`, with no
 * conditional branch at all. The cycle count is independent of the id value.
 *
 * Prefer the switch API by default; reach for _ct when you specifically want a
 * guaranteed constant-time, branchless indirect-jump table (e.g. to keep a hot
 * dispatch loop free of the bounds compare). Note the indirect jump itself
 * still uses the CPU's indirect-branch predictor and can mispredict on a mixed
 * workload.
 *
 * Being statements they return nothing: with an algorithm this build does not
 * have they do nothing and |_out| keeps what it held. They are the built-in
 * interface and no more: a table of labels has no entry for a module, and a
 * digest that was loaded is not reached through them. Ask whether the build
 * has the digest, HAVE_DIGEST_*_BUILT_IN, where the id is not known to be one
 * of its own.
 */
#include <crypto/internal/digest.h>

#endif
