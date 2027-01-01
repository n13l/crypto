#ifndef __CRYPTO_INTERNAL_HKDF_H__
#define __CRYPTO_INTERNAL_HKDF_H__

/*
 * The built-in half of <crypto/hkdf.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of an HKDF module
 * defines __CRYPTO_HKDF_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_HKDF_H__
#error "include <crypto/hkdf.h>"
#endif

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
