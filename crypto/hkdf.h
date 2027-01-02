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
	unsigned int built_in;		/* set as it registers, not by hand */
};

typedef int (*fn_hkdf_enum)(struct hkdf_algorithm *);

/* the registry: <crypto/module.h> says what each answers */
int crypto_hkdf_register(struct hkdf_algorithm *alg);
int crypto_hkdf_unregister(struct hkdf_algorithm *alg);
struct hkdf_algorithm *crypto_hkdf_by_id(unsigned int id);
struct hkdf_algorithm *crypto_hkdf_get(unsigned int id);
void crypto_hkdf_put(struct hkdf_algorithm *alg);
void crypto_hkdf_enum(fn_hkdf_enum fn);

#ifndef __CRYPTO_HKDF_MODULE__
/*
 * HKDF and its two steps, by the one that crypto_hkdf_by_id() finds. What is
 * built in is called directly, by a switch over the id in @algo; what was
 * loaded through the functions it registered. 0, or -1 with nothing written
 * where @algo is NULL or cannot compute, and for more than 255 blocks of
 * output.
 */
static inline int
crypto_hkdf_extract(const struct hkdf_algorithm *algo, u8 *prk,
                    unsigned int prk_len, const u8 *salt,
                    unsigned int salt_len, const u8 *ikm, unsigned int ikm_len);
static inline int
crypto_hkdf_expand(const struct hkdf_algorithm *algo, u8 *out,
                   unsigned int len, const u8 *prk, unsigned int prk_len,
                   const u8 *info, unsigned int info_len);
static inline int
crypto_hkdf(const struct hkdf_algorithm *algo, u8 *out, unsigned int len,
            const u8 *ikm, unsigned int ikm_len,
            const u8 *salt, unsigned int salt_len,
            const u8 *info, unsigned int info_len);
#endif

/*
 * The compositions the build has, each with HAVE_HKDF_<FAMILY>_BUILT_IN
 * defined: one is built in when it is selected and so is its digest.
 */
#include <crypto/internal/hkdf.h>

#endif
