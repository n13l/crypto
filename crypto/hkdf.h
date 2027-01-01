#ifndef __CRYPTO_HKDF_H__
#define __CRYPTO_HKDF_H__

/*
 * HKDF (RFC 5869) over the digests of <crypto/digest.h>, in the two
 * interfaces <crypto/module.h> describes: built in, hkdf_sha256_extract(),
 * hkdf_sha256_expand() and the rest of each composition the build has, called
 * directly; and struct hkdf_algorithm with its registry, which is how a
 * loaded one is reached. A loaded HKDF asks the digests' registry for its
 * digest, as a loaded HMAC does.
 */
#include <hpc/compiler.h>
#include <crypto/digest.h>
#include <crypto/module.h>

enum algorithm_hkdf {
	HKDF_NONE = 0,
	HKDF_SHA1,
	HKDF_SHA224,
	HKDF_SHA256,
	HKDF_SHA384,
	HKDF_SHA512,
	HKDF_SHA3_224,
	HKDF_SHA3_256,
	HKDF_SHA3_384,
	HKDF_SHA3_512,
	/* appended: the ShangMi TLS 1.3 key derivation (RFC 8998), off in
	 * every default build */
	HKDF_SM3,
	HKDF_LAST
};

/* ---- dispatch ---------------------------------------------------------- */

typedef void (*hkdf_extract_fn)(u8 *, unsigned int, const u8 *, unsigned int,
				const u8 *, unsigned int);
/*
 * Expand and the two steps in one return -1, with nothing written, for more
 * than 255 blocks of output. The output may be the buffer the PRK is in; it
 * must not overlap the info, which every block reads again.
 */
typedef int (*hkdf_expand_fn)(u8 *, unsigned int, const u8 *, unsigned int,
			      const u8 *, unsigned int);
typedef int (*hkdf_fn)(u8 *, unsigned int, const u8 *, unsigned int,
		       const u8 *, unsigned int, const u8 *, unsigned int);

struct hkdf_algorithm {
	unsigned int prk_size;
	unsigned int max_output_size;
	const char *name;
	const char *desc;
	unsigned int id;
	hkdf_extract_fn extract;
	hkdf_expand_fn expand;
	hkdf_fn hkdf;
	unsigned int priority;		/* enum crypto_priority             */
};

typedef int (*fn_hkdf_enum)(struct hkdf_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_hkdf_register(struct hkdf_algorithm *alg);
int crypto_hkdf_unregister(struct hkdf_algorithm *alg);
struct hkdf_algorithm *crypto_hkdf_by_id(unsigned int id);
struct hkdf_algorithm *crypto_hkdf_get(unsigned int id);
void crypto_hkdf_put(struct hkdf_algorithm *alg);
void crypto_hkdf_enum(fn_hkdf_enum fn);

/* ---- built in ---------------------------------------------------------- */

/*
 * The compositions the build has: one is built in when it is selected and so
 * is its digest. The source of an HKDF module defines __CRYPTO_HKDF_MODULE__
 * and gets the header down to here.
 */
#ifndef __CRYPTO_HKDF_MODULE__
#define __CRYPTO_HKDF_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_HKDF_SHA1) || defined(CONFIG_CRYPTO_HKDF_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/hkdf/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SHA2) || defined(CONFIG_CRYPTO_HKDF_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/hkdf/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SHA3) || defined(CONFIG_CRYPTO_HKDF_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/hkdf/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_HKDF_SM3) || defined(CONFIG_CRYPTO_HKDF_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/hkdf/sm3/built-in.h>
#endif
#undef __CRYPTO_HKDF_BUILT_IN_READY__
#endif

#endif
