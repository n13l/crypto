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
 *   dispatch   struct hmac_algorithm and its registry, which is how a loaded
 *              HMAC is reached. A loaded HMAC is not tied to one digest
 *              implementation: it asks the digests' registry each time a
 *              context is keyed, and holds one implementation for as long as
 *              it is registered so that there is always one to be given.
 */
#include <hpc/compiler.h>
#include <crypto/digest.h>
#include <crypto/module.h>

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

/* ---- dispatch ---------------------------------------------------------- */

/* a MAC in progress, of any registered algorithm */
struct hmac_context {
	u8 data[HMAC_CTXT_SIZE_MAX] _align_max;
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
};

typedef int (*fn_hmac_enum)(struct hmac_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_hmac_register(struct hmac_algorithm *alg);
int crypto_hmac_unregister(struct hmac_algorithm *alg);
struct hmac_algorithm *crypto_hmac_by_id(unsigned int id);
struct hmac_algorithm *crypto_hmac_get(unsigned int id);
void crypto_hmac_put(struct hmac_algorithm *alg);
void crypto_hmac_enum(fn_hmac_enum fn);

/* ---- built in ---------------------------------------------------------- */

/*
 * The compositions the build has, each the functions and the context type of
 * its family. One is built in when it is selected and so is its digest: the
 * bodies call the digest by name. The source of an HMAC module defines
 * __CRYPTO_HMAC_MODULE__ and gets the header down to here.
 */
#ifndef __CRYPTO_HMAC_MODULE__
#define __CRYPTO_HMAC_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_HMAC_SHA1) || defined(CONFIG_CRYPTO_HMAC_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/hmac/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SHA2) || defined(CONFIG_CRYPTO_HMAC_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/hmac/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SHA3) || defined(CONFIG_CRYPTO_HMAC_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/hmac/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_MD5) || defined(CONFIG_CRYPTO_HMAC_MD5_DYN)) \
    && defined(HAVE_DIGEST_MD5_BUILT_IN)
#include <modules/hmac/md5/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HMAC_SM3) || defined(CONFIG_CRYPTO_HMAC_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/hmac/sm3/built-in.h>
#endif
#undef __CRYPTO_HMAC_BUILT_IN_READY__
#endif

#endif
