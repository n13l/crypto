#ifndef __CRYPTO_PRF_H__
#define __CRYPTO_PRF_H__

/*
 * The TLS pseudo-random functions over the digests of <crypto/digest.h>, in
 * the two interfaces <crypto/module.h> describes: built in, prf_sha256() and
 * the rest of each the build has, called directly; and struct prf_algorithm
 * with its registry, which is how a loaded one is reached. A loaded PRF asks
 * the digests' registry for its digest, as a loaded HMAC does.
 */
#include <hpc/compiler.h>
#include <crypto/digest.h>
#include <crypto/module.h>

#define PRF_CTXT_SIZE_MAX 2560

enum algorithm_prf {
	PRF_NONE = 0,
	PRF_SHA1,
	PRF_SHA224,
	PRF_SHA256,
	PRF_SHA384,
	PRF_SHA512,
	PRF_SHA3_224,
	PRF_SHA3_256,
	PRF_SHA3_384,
	PRF_SHA3_512,
	/* not a P_hash: the TLS 1.0/1.1 construction, appended when that
	 * support landed and off in every default build */
	PRF_TLS1,
	/* appended: P_hash over SM3, so the SM3 seam has the four shapes
	 * SHA-2 has; no IANA suite names it (see modules/prf/sm3/sm3.c) */
	PRF_SM3,
	PRF_LAST
};

struct prf_context {
	u8 data[PRF_CTXT_SIZE_MAX] _align_max;
};

/*
 * TLS 1.2 pseudo-random function (RFC 5246, Section 5):
 * P_hash(secret, seed1 + seed2) expanded to output_len bytes.
 */
typedef void (*prf_derive_fn)(struct prf_context *,
			      const u8 *secret, unsigned int secret_len,
			      const u8 *seed1, unsigned int seed1_len,
			      const u8 *seed2, unsigned int seed2_len,
			      u8 *output, unsigned int output_len);

struct prf_algorithm {
	unsigned int msg_size;
	unsigned int ctx_size;
	const char *name;
	const char *desc;
	unsigned int id;
	prf_derive_fn derive;
	unsigned int priority;		/* enum crypto_priority             */
	unsigned int built_in;		/* set as it registers, not by hand */
};

typedef int (*fn_prf_enum)(struct prf_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_prf_register(struct prf_algorithm *alg);
int crypto_prf_unregister(struct prf_algorithm *alg);
struct prf_algorithm *crypto_prf_by_id(unsigned int id);
struct prf_algorithm *crypto_prf_get(unsigned int id);
void crypto_prf_put(struct prf_algorithm *alg);
void crypto_prf_enum(fn_prf_enum fn);

#ifndef __CRYPTO_PRF_MODULE__
/*
 * The same by the one that crypto_prf_by_id() finds. What is built in is called
 * directly, by a switch over the id in @algo; what was loaded through the
 * function it registered. 0, or -1 with nothing written where @algo is NULL or
 * cannot compute. @ctx is working space and holds nothing from call to call.
 */
static inline int
crypto_prf(const struct prf_algorithm *algo, struct prf_context *ctx,
           const u8 *secret, unsigned int secret_len,
           const u8 *seed1, unsigned int seed1_len,
           const u8 *seed2, unsigned int seed2_len,
           u8 *out, unsigned int len);
#endif

/*
 * The functions the build has, each with HAVE_PRF_<FAMILY>_BUILT_IN defined:
 * one is built in when it is selected and so is its digest, or both of them
 * for the TLS 1.0/1.1 construction.
 */
#include <crypto/internal/prf.h>

#endif
