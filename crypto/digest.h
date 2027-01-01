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
#include <hpc/array.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <crypto/cleanse.h>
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
 * context, struct sha512 and the rest. algo and module are digest_init()'s,
 * which algorithm this is and, where that is not built in, the
 * implementation that began it and has to finish it.
 */
struct digest {
	u8 data[DIGEST_CTXT_SIZE_MAX] _align_max;
	enum algorithm_digest algo;
	const struct digest_algorithm *module;
};

const char *digest_get_name(enum algorithm_digest id);
const char *digest_get_desc(enum algorithm_digest id);

/* ---- dispatch ---------------------------------------------------------- */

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
};

typedef int (*fn_digest_enum)(struct digest_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_digest_register(struct digest_algorithm *alg);
int crypto_digest_unregister(struct digest_algorithm *alg);
struct digest_algorithm *crypto_digest_by_id(unsigned int id);
struct digest_algorithm *crypto_digest_get(unsigned int id);
void crypto_digest_put(struct digest_algorithm *alg);
void crypto_digest_enum(fn_digest_enum fn);

/* ---- built in ---------------------------------------------------------- */

/*
 * The backends the build has, each with its context and its arch_*
 * functions. The source of a digest module is a backend itself and reads its
 * own: it defines __CRYPTO_DIGEST_MODULE__ and gets the header down to here.
 */
#ifndef __CRYPTO_DIGEST_MODULE__
#include <modules/built-in.h>
#endif

/* the contexts and sizes of the families the build has no backend of */
#include <modules/digest/sha1.h>
#include <modules/digest/sha2.h>
#include <modules/digest/sha3.h>
#include <modules/digest/md5.h>
#include <modules/digest/sm3.h>

#ifndef __CRYPTO_DIGEST_MODULE__

/*
 * A family by name, for a caller that knows which digest it wants. These are
 * there where the family is built in and nowhere else, so that a call is
 * either bound to code or does not compile. The generic backends bring the
 * same names themselves.
 */

#ifdef HAVE_DIGEST_SHA1_BUILT_IN

static inline void
sha1_160_init(struct sha1 *ctx)
{
	arch_sha1_160_init(ctx);
}

static inline void
sha1_160_update(struct sha1 *ctx, const u8 *data, unsigned int len)
{
	arch_sha1_160_update(ctx, data, len);
}

static inline void
sha1_160_final(struct sha1 *ctx, u8 *out)
{
	arch_sha1_160_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SHA2_BUILT_IN) && !defined(__CRYPTO_DIGEST_SHA2_H__)

static inline void
sha224_init(struct sha256 *ctx)
{
	arch_sha2_224_init(ctx);
}

static inline void
sha256_init(struct sha256 *ctx)
{
	arch_sha2_256_init(ctx);
}

static inline void
sha256_update(struct sha256 *ctx, const u8 *data, unsigned int len)
{
	arch_sha2_256_update(ctx, data, len);
}

static inline void
sha256_final(struct sha256 *ctx, u8 *out)
{
	arch_sha2_256_final(ctx, out);
}

static inline void
sha384_init(struct sha512 *ctx)
{
	arch_sha2_384_init(ctx);
}

static inline void
sha512_init(struct sha512 *ctx)
{
	arch_sha2_512_init(ctx);
}

static inline void
sha512_update(struct sha512 *ctx, const u8 *data, unsigned int len)
{
	arch_sha2_512_update(ctx, data, len);
}

static inline void
sha512_final(struct sha512 *ctx, u8 *out)
{
	arch_sha2_512_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SHA3_BUILT_IN) && !defined(__CRYPTO_DIGEST_SHA3_H__)

static inline void
sha3_224_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_224_DIGEST_SIZE);
}

static inline void
sha3_256_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_256_DIGEST_SIZE);
}

static inline void
sha3_384_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_384_DIGEST_SIZE);
}

static inline void
sha3_512_init(struct sha3 *sha3)
{
	arch_sha3_init(sha3, SHA3_512_DIGEST_SIZE);
}

static inline void
sha3_update(struct sha3 *sha3, const u8 *data, unsigned int len)
{
	arch_sha3_256_update(sha3, data, len);
}

static inline void
sha3_final(struct sha3 *sha3, u8 *out)
{
	arch_sha3_256_final(sha3, out);
}

#endif

#if defined(HAVE_DIGEST_MD5_BUILT_IN) && !defined(__CRYPTO_DIGEST_MD5_H__)

static inline void
md5_init(struct md5 *ctx)
{
	arch_md5_init(ctx);
}

static inline void
md5_update(struct md5 *ctx, const u8 *data, unsigned int len)
{
	arch_md5_update(ctx, data, len);
}

static inline void
md5_final(struct md5 *ctx, u8 *out)
{
	arch_md5_final(ctx, out);
}

#endif

#if defined(HAVE_DIGEST_SM3_BUILT_IN) && !defined(__CRYPTO_DIGEST_SM3_H__)

static inline void
sm3_init(struct sm3 *ctx)
{
	arch_sm3_init(ctx);
}

static inline void
sm3_update(struct sm3 *ctx, const u8 *data, unsigned int len)
{
	arch_sm3_update(ctx, data, len);
}

static inline void
sm3_final(struct sm3 *ctx, u8 *out)
{
	arch_sm3_final(ctx, out);
}

#endif

/* ---- a digest by its id ------------------------------------------------ */

/*
 * What is not built in, through the registry. A build without loadable
 * modules has no registry to ask and these are the refusal alone.
 */
#ifdef CONFIG_MODULES

static inline int
digest_module_available(enum algorithm_digest algo)
{
	const struct digest_algorithm *alg = crypto_digest_by_id(algo);

	return alg && alg->init && alg->ctx_size <= DIGEST_CTXT_SIZE_MAX;
}

static inline int
digest_module_init(struct digest *d, enum algorithm_digest algo)
{
	const struct digest_algorithm *alg = crypto_digest_by_id(algo);

	/* one that computes, in a context that is room enough for it */
	if (!alg || !alg->init || alg->ctx_size > sizeof(d->data)) {
		d->algo = (enum algorithm_digest)0;
		d->module = NULL;
		return -1;
	}
	d->algo = algo;
	d->module = alg;
	alg->init(d);
	return 0;
}

static inline int
digest_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	if (!d->module)
		return -1;
	d->module->update(d, data, len);
	return 0;
}

static inline int
digest_module_final(struct digest *d, u8 *out)
{
	if (!d->module)
		return -1;
	d->module->digest(d, out);
	return 0;
}

#else

static inline int
digest_module_available(enum algorithm_digest algo)
{
	(void)algo;
	return 0;
}

static inline int
digest_module_init(struct digest *d, enum algorithm_digest algo)
{
	(void)algo;
	d->algo = (enum algorithm_digest)0;
	d->module = NULL;
	return -1;
}

static inline int
digest_module_update(struct digest *d, const u8 *data, unsigned int len)
{
	(void)d; (void)data; (void)len;
	return -1;
}

static inline int
digest_module_final(struct digest *d, u8 *out)
{
	(void)d; (void)out;
	return -1;
}

#endif

/*
 * Digest dispatch: a switch over the *dense* enum algorithm_digest (values
 * 1..11), with a case for every digest the build has. Density lets the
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
 * All three return 0, or -1 for an algorithm that is neither built in nor
 * registered (see digest_available()). An init that fails leaves the context
 * without one, so the update and the final after it fail too, and |out| is
 * not written.
 *
 * A context is finished by the implementation that began it. Built in that is
 * the one there is; loaded it is the one the registry answered when
 * digest_init() asked, whatever is loaded or withdrawn after.
 *
 * So where modules can be loaded digest_update() and digest_final() keep the
 * registry's case whatever digest_init() was given: they are handed a
 * context, and any context may be one a module began. What is built in still
 * runs through none of it, but the case is there. The calls that have no
 * such case in any build are the ones that name their digest, above: they
 * take that digest's own context.
 */

/* Whether |algo| can be computed: built in, or registered now. */
static inline int
digest_available(enum algorithm_digest algo)
{
	switch (algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: return 1;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224:
	case ALGORITHM_SHA2_256:
	case ALGORITHM_SHA2_384:
	case ALGORITHM_SHA2_512: return 1;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: return 1;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      return 1;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      return 1;
#endif
	default: return digest_module_available(algo);
	}
}

static inline int
digest_init(struct digest *d, enum algorithm_digest algo)
{
	d->algo = algo;
	switch (algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_init((struct sha1 *)d);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224: arch_sha2_224_init((struct sha256 *)d); return 0;
	case ALGORITHM_SHA2_256: arch_sha2_256_init((struct sha256 *)d); return 0;
	case ALGORITHM_SHA2_384: arch_sha2_384_init((struct sha512 *)d); return 0;
	case ALGORITHM_SHA2_512: arch_sha2_512_init((struct sha512 *)d); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224: arch_sha3_init((struct sha3 *)d, SHA3_224_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_256: arch_sha3_init((struct sha3 *)d, SHA3_256_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_384: arch_sha3_init((struct sha3 *)d, SHA3_384_DIGEST_SIZE); return 0;
	case ALGORITHM_SHA3_512: arch_sha3_init((struct sha3 *)d, SHA3_512_DIGEST_SIZE); return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_init((struct md5 *)d);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_init((struct sm3 *)d);         return 0;
#endif
	default: return digest_module_init(d, algo);
	}
}

static inline int
digest_update(struct digest *d, const u8 *data, unsigned int len)
{
	switch (d->algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_update((struct sha1 *)d, data, len);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224:
	case ALGORITHM_SHA2_256: arch_sha2_256_update((struct sha256 *)d, data, len); return 0;
	case ALGORITHM_SHA2_384:
	case ALGORITHM_SHA2_512: arch_sha2_512_update((struct sha512 *)d, data, len); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: arch_sha3_256_update((struct sha3 *)d, data, len);   return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_update((struct md5 *)d, data, len);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_update((struct sm3 *)d, data, len);         return 0;
#endif
	default: return digest_module_update(d, data, len);
	}
}

static inline int
digest_final(struct digest *d, u8 *out)
{
	switch (d->algo) {
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
	case ALGORITHM_SHA1_160: arch_sha1_160_final((struct sha1 *)d, out);   return 0;
#endif
#ifdef HAVE_DIGEST_SHA2_BUILT_IN
	case ALGORITHM_SHA2_224: arch_sha2_224_final((struct sha256 *)d, out); return 0;
	case ALGORITHM_SHA2_256: arch_sha2_256_final((struct sha256 *)d, out); return 0;
	case ALGORITHM_SHA2_384: arch_sha2_384_final((struct sha512 *)d, out); return 0;
	case ALGORITHM_SHA2_512: arch_sha2_512_final((struct sha512 *)d, out); return 0;
#endif
#ifdef HAVE_DIGEST_SHA3_BUILT_IN
	case ALGORITHM_SHA3_224:
	case ALGORITHM_SHA3_256:
	case ALGORITHM_SHA3_384:
	case ALGORITHM_SHA3_512: arch_sha3_256_final((struct sha3 *)d, out);   return 0;
#endif
#ifdef HAVE_DIGEST_MD5_BUILT_IN
	case ALGORITHM_MD5:      arch_md5_final((struct md5 *)d, out);         return 0;
#endif
#ifdef HAVE_DIGEST_SM3_BUILT_IN
	case ALGORITHM_SM3:      arch_sm3_final((struct sm3 *)d, out);         return 0;
#endif
	default: return digest_module_final(d, out);
	}
}

/*
 * Constant-time (_ct) dispatch -- guaranteed indirect jump, no bounds branch.
 *
 * These are macros, not functions: they use GNU labels-as-values (&&label +
 * computed goto), which is only valid inside the scope that defines the labels
 * and cannot live in a static inline (address-of-label breaks under inlining).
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

#define digest_init_ct(_digest, _algo) do { \
	__label__ _sha1, _sha224, _sha256, _sha384, _sha512, \
	          _sha3_224, _sha3_256, _sha3_384, _sha3_512, _md5, _sm3, \
	          _undef; \
	struct digest *_d = (_digest); \
	enum algorithm_digest _a = (_algo); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha224, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha384, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3_224, \
		[ALGORITHM_SHA3_256] = &&_sha3_256, \
		[ALGORITHM_SHA3_384] = &&_sha3_384, \
		[ALGORITHM_SHA3_512] = &&_sha3_512, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	_d->algo = _a; \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _a); \
	_sha1:     arch_sha1_160_init((struct sha1 *)_d); break; \
	_sha224:   arch_sha2_224_init((struct sha256 *)_d); break; \
	_sha256:   arch_sha2_256_init((struct sha256 *)_d); break; \
	_sha384:   arch_sha2_384_init((struct sha512 *)_d); break; \
	_sha512:   arch_sha2_512_init((struct sha512 *)_d); break; \
	_sha3_224: arch_sha3_init((struct sha3 *)_d, SHA3_224_DIGEST_SIZE); break; \
	_sha3_256: arch_sha3_init((struct sha3 *)_d, SHA3_256_DIGEST_SIZE); break; \
	_sha3_384: arch_sha3_init((struct sha3 *)_d, SHA3_384_DIGEST_SIZE); break; \
	_sha3_512: arch_sha3_init((struct sha3 *)_d, SHA3_512_DIGEST_SIZE); break; \
	_md5:      arch_md5_init((struct md5 *)_d); break; \
	_sm3:      arch_sm3_init((struct sm3 *)_d); break; \
	_undef: break; \
} while (0)

#define digest_update_ct(_digest, _data, _len) do { \
	__label__ _sha1, _sha256, _sha512, _sha3, _md5, _sm3, _undef; \
	struct digest *_d = (_digest); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha256, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha512, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3, \
		[ALGORITHM_SHA3_256] = &&_sha3, \
		[ALGORITHM_SHA3_384] = &&_sha3, \
		[ALGORITHM_SHA3_512] = &&_sha3, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _d->algo); \
	_sha1:   arch_sha1_160_update((struct sha1 *)_d, (_data), (_len)); break; \
	_sha256: arch_sha2_256_update((struct sha256 *)_d, (_data), (_len)); break; \
	_sha512: arch_sha2_512_update((struct sha512 *)_d, (_data), (_len)); break; \
	_sha3:   arch_sha3_256_update((struct sha3 *)_d, (_data), (_len)); break; \
	_md5:    arch_md5_update((struct md5 *)_d, (_data), (_len)); break; \
	_sm3:    arch_sm3_update((struct sm3 *)_d, (_data), (_len)); break; \
	_undef:  break; \
} while (0)

#define digest_final_ct(_digest, _out) do { \
	__label__ _sha1, _sha224, _sha256, _sha384, _sha512, _sha3, _md5, \
	          _sm3, _undef; \
	struct digest *_d = (_digest); \
	u8 *_o = (_out); \
	STATIC_ARRAY_STREAMLINED(void *, _disp, &&_undef, \
		[ALGORITHM_SHA1_160] = &&_sha1, \
		[ALGORITHM_SHA2_224] = &&_sha224, \
		[ALGORITHM_SHA2_256] = &&_sha256, \
		[ALGORITHM_SHA2_384] = &&_sha384, \
		[ALGORITHM_SHA2_512] = &&_sha512, \
		[ALGORITHM_SHA3_224] = &&_sha3, \
		[ALGORITHM_SHA3_256] = &&_sha3, \
		[ALGORITHM_SHA3_384] = &&_sha3, \
		[ALGORITHM_SHA3_512] = &&_sha3, \
		[ALGORITHM_MD5]      = &&_md5, \
		[ALGORITHM_SM3]      = &&_sm3 \
	); \
	goto *ARRAY_STREAMLINED_AT_CT(_disp, _d->algo); \
	_sha1:   arch_sha1_160_final((struct sha1 *)_d, _o); break; \
	_sha224: arch_sha2_224_final((struct sha256 *)_d, _o); break; \
	_sha256: arch_sha2_256_final((struct sha256 *)_d, _o); break; \
	_sha384: arch_sha2_384_final((struct sha512 *)_d, _o); break; \
	_sha512: arch_sha2_512_final((struct sha512 *)_d, _o); break; \
	_sha3:   arch_sha3_256_final((struct sha3 *)_d, _o); break; \
	_md5:    arch_md5_final((struct md5 *)_d, _o); break; \
	_sm3:    arch_sm3_final((struct sm3 *)_d, _o); break; \
	_undef:  break; \
} while (0)

#endif /* !__CRYPTO_DIGEST_MODULE__ */

#endif
