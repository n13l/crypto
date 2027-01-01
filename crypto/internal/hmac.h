#ifndef __CRYPTO_INTERNAL_HMAC_H__
#define __CRYPTO_INTERNAL_HMAC_H__

/*
 * The built-in half of <crypto/hmac.h>: the header of each family this build
 * has a backend of, where it has the digest too. The source of an HMAC module
 * defines __CRYPTO_HMAC_MODULE__ and gets nothing from here.
 */
#ifndef __CRYPTO_HMAC_H__
#error "include <crypto/hmac.h>"
#endif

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
