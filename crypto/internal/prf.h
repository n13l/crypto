#ifndef __CRYPTO_INTERNAL_PRF_H__
#define __CRYPTO_INTERNAL_PRF_H__

/*
 * The built-in half of <crypto/prf.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of a PRF module
 * defines __CRYPTO_PRF_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_PRF_H__
#error "include <crypto/prf.h>"
#endif

#ifndef __CRYPTO_PRF_MODULE__
#define __CRYPTO_PRF_BUILT_IN_READY__
#if (defined(CONFIG_CRYPTO_PRF_SHA1) || defined(CONFIG_CRYPTO_PRF_SHA1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN)
#include <modules/prf/sha1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SHA2) || defined(CONFIG_CRYPTO_PRF_SHA2_DYN)) \
    && defined(HAVE_DIGEST_SHA2_BUILT_IN)
#include <modules/prf/sha2/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SHA3) || defined(CONFIG_CRYPTO_PRF_SHA3_DYN)) \
    && defined(HAVE_DIGEST_SHA3_BUILT_IN)
#include <modules/prf/sha3/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_TLS1) || defined(CONFIG_CRYPTO_PRF_TLS1_DYN)) \
    && defined(HAVE_DIGEST_SHA1_BUILT_IN) && defined(HAVE_DIGEST_MD5_BUILT_IN)
#include <modules/prf/tls1/built-in.h>
#endif
#if (defined(CONFIG_CRYPTO_PRF_SM3) || defined(CONFIG_CRYPTO_PRF_SM3_DYN)) \
    && defined(HAVE_DIGEST_SM3_BUILT_IN)
#include <modules/prf/sm3/built-in.h>
#endif
#undef __CRYPTO_PRF_BUILT_IN_READY__
#endif

#endif
