/*
 * Put in front of the three files built from aws-lc (run.sh: -include).
 *
 * aws-lc is a fork of OpenSSL and keeps some of its names. Where this
 * program is linked with both, a function of aws-lc's that it defines under
 * such a name would also be the one OpenSSL's shared library calls: the
 * dynamic linker looks in the program first. They are renamed here, so each
 * library is measured running its own code.
 */
#ifndef __CRYPTO_PERF_ASN1_CBS_NAMES_H__
#define __CRYPTO_PERF_ASN1_CBS_NAMES_H__

#define CRYPTO_memcmp		cmp_awslc_CRYPTO_memcmp
#define OPENSSL_gmtime		cmp_awslc_OPENSSL_gmtime
#define OPENSSL_gmtime_adj	cmp_awslc_OPENSSL_gmtime_adj
#define OPENSSL_gmtime_diff	cmp_awslc_OPENSSL_gmtime_diff

#endif
