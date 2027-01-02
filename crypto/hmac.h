#ifndef __CRYPTO_HMAC_H__
#define __CRYPTO_HMAC_H__

/*
 * HMAC (RFC 2104) over the digests of <crypto/digest.h>, in the two
 * interfaces <crypto/module.h> describes:
 *
 *   built in   hmac_sha256_init(), hmac_sha256() and the rest of each
 *              composition the build has, with its own context type: direct
 *              calls, inlined over the digest when optimizing for speed.
 *
 *   either     crypto_hmac(), and hmac_init() and the rest, are given the
 *              structure: hmac_sha256() and the like where it is a built-in
 *              one's, and its functions where it was loaded.
 *
 *   dispatch   struct hmac_algorithm and its registry, which is how a loaded
 *              HMAC is reached. A loaded HMAC is not tied to one digest
 *              implementation: it asks the digests' registry each time a
 *              context is keyed, and holds one implementation for as long as
 *              it is registered so that there is always one to be given.
 */
#include <hpc/compiler.h>
#include <crypto/digest.h>
#include <crypto/module.h>
#include <crypto/cleanse.h>

#define HMAC_CTXT_SIZE_MAX 2560

enum algorithm_hmac {
	HMAC_NONE = 0,
	HMAC_SHA1,
	HMAC_SHA224,
	HMAC_SHA256,
	HMAC_SHA384,
	HMAC_SHA512,
	HMAC_SHA3_224,
	HMAC_SHA3_256,
	HMAC_SHA3_384,
	HMAC_SHA3_512,
	/* appended: the MD5 composition arrived with the TLS 1.0/1.1 support
	 * and is off in every default build */
	HMAC_MD5,
	/* appended: the ShangMi composition, for the TLS 1.3 suites of
	 * RFC 8998, and off in every default build too */
	HMAC_SM3,
	HMAC_LAST
};

struct hmac_algorithm;

/*
 * A MAC in progress, of any algorithm: data is the implementation's own
 * context, and algorithm the one hmac_init() was given.
 */
struct hmac_context {
	u8 data[HMAC_CTXT_SIZE_MAX] _align_max;
	const struct hmac_algorithm *algorithm;
};

typedef void (*hmac_fn)(struct hmac_context *, const u8 *, unsigned int,
			const u8 *, unsigned int, u8 *, unsigned int);
typedef void (*hmac_vector_fn)(struct hmac_context *, const u8 *, unsigned int,
			       unsigned int, const u8 **, unsigned int *,
			       u8 *, unsigned int);

struct hmac_algorithm {
	unsigned int msg_size;
	unsigned int blk_size;
	unsigned int mac_size;
	unsigned int ctx_size;
	const char *name;
	const char *desc;
	unsigned int id;
	void (*init)(struct hmac_context *, const u8 *, unsigned int);
	void (*reinit)(struct hmac_context *);
	void (*update)(struct hmac_context *, const u8 *, unsigned int);
	void (*final)(struct hmac_context *, u8 *, unsigned int);
	hmac_fn hmac;
	hmac_vector_fn vector;
	unsigned int priority;		/* enum crypto_priority             */
	unsigned int built_in;		/* set as it registers, not by hand */
};

typedef int (*fn_hmac_enum)(struct hmac_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_hmac_register(struct hmac_algorithm *alg);
int crypto_hmac_unregister(struct hmac_algorithm *alg);
struct hmac_algorithm *crypto_hmac_by_id(unsigned int id);
struct hmac_algorithm *crypto_hmac_get(unsigned int id);
void crypto_hmac_put(struct hmac_algorithm *alg);
void crypto_hmac_enum(fn_hmac_enum fn);

#ifndef __CRYPTO_HMAC_MODULE__
/*
 * The MAC of @msg in one call, @mac_len bytes of it, by the HMAC that
 * crypto_hmac_by_id() finds:
 *
 *   crypto_hmac(crypto_hmac_by_id(HMAC_SHA256), key, key_len, msg, len,
 *               mac, 32);
 *
 * What is built in is called directly, by a switch over the id in @algo; what
 * was loaded through the functions it registered. 0, or -1 with @mac not
 * written where @algo is NULL or cannot compute.
 */
static inline int
crypto_hmac(const struct hmac_algorithm *algo, const u8 *key,
            unsigned int key_len, const u8 *msg, unsigned int len, u8 *mac,
            unsigned int mac_len);

/*
 * The same in parts. hmac_reinit() begins another message under the same key.
 * After an hmac_init() that failed the others fail too. A context is finished
 * by the implementation that began it, and holds key material:
 * crypto_cleanse() when it is done with.
 */
static inline int
hmac_init(struct hmac_context *c, const struct hmac_algorithm *algo,
          const u8 *key, unsigned int key_len);
static inline int
hmac_reinit(struct hmac_context *c);
static inline int
hmac_update(struct hmac_context *c, const u8 *msg, unsigned int len);
static inline int
hmac_final(struct hmac_context *c, u8 *mac, unsigned int mac_len);
#endif

/*
 * The compositions the build has, each the functions and the context type of
 * its family, with HAVE_HMAC_<FAMILY>_BUILT_IN defined. One is built in when
 * it is selected and so is its digest: the bodies call the digest by name.
 */
#include <crypto/internal/hmac.h>

#endif
