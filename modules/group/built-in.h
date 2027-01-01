#ifdef __CRYPTO_GROUP_BUILT_IN_READY__

#ifndef __OSS_CRYPTO_GROUP_BUILT_IN_H__
#define __OSS_CRYPTO_GROUP_BUILT_IN_H__

/*
 * The groups this build has itself, by the names <crypto/ecc.h> calls them
 * with: each backend that is built in defines its group's two functions (or
 * three, for a hybrid), and the Kconfig symbols say which groups have one.
 * A backend that is a loadable module is CONFIG_..._MODULE and not CONFIG_...,
 * so what is counted here is what is linked into the library.
 *
 * One group has one built-in backend: two would be two definitions of the
 * same functions, and it is said here and not by the linker.
 */
#define HAVE_CRYPTO_GROUP_BUILT_IN 1

#if defined(CONFIG_CRYPTO_GROUP_X25519) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_X25519_GENERIC) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_X25519_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_X25519_AWS_ARMV8)
#if defined(CONFIG_CRYPTO_GROUP_DYN_X25519_GENERIC) + \
    defined(CONFIG_CRYPTO_GROUP_DYN_X25519_AWS_X86_64) + \
    defined(CONFIG_CRYPTO_GROUP_DYN_X25519_AWS_ARMV8) > 1
#error "x25519: one backend is built in (=y); the others are modules (=m)"
#endif
#define HAVE_GROUP_X25519_BUILT_IN 1
int x25519_keygen(u8 *priv, u8 *pub);
int x25519_derive(const u8 *priv, const u8 *peer, unsigned int peer_len,
                  u8 *ss);
#endif

#if defined(CONFIG_CRYPTO_GROUP_SECP256R1) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_SECP256R1_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_SECP256R1_AWS_ARMV8)
#define HAVE_GROUP_SECP256R1_BUILT_IN 1
int secp256r1_keygen(u8 *priv, u8 *pub);
int secp256r1_derive(const u8 *priv, const u8 *peer, unsigned int peer_len,
                     u8 *ss);
#endif

#if defined(CONFIG_CRYPTO_GROUP_SECP384R1) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_SECP384R1_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_SECP384R1_AWS_ARMV8)
#define HAVE_GROUP_SECP384R1_BUILT_IN 1
int secp384r1_keygen(u8 *priv, u8 *pub);
int secp384r1_derive(const u8 *priv, const u8 *peer, unsigned int peer_len,
                     u8 *ss);
#endif

#if defined(CONFIG_CRYPTO_GROUP_SM2) || defined(CONFIG_CRYPTO_GROUP_DYN_SM2)
#define HAVE_GROUP_SM2_BUILT_IN 1
int sm2_keygen(u8 *priv, u8 *pub);
int sm2_derive(const u8 *priv, const u8 *peer, unsigned int peer_len, u8 *ss);
#endif

/*
 * The hybrids are one backend. Where nothing is loaded it has the hybrids
 * whose curve the build has; where modules are, it has all three and each
 * finds its curve as <crypto/ecc.h> finds any group - built in, or loaded.
 */
#if defined(CONFIG_CRYPTO_GROUP_HYBRID_MLKEM) || \
    defined(CONFIG_CRYPTO_GROUP_DYN_HYBRID_MLKEM)
#define __GROUP_HYBRID(_name) \
int _name##_keygen(u8 *priv, u8 *pub); \
int _name##_encaps(const u8 *peer, unsigned int peer_len, u8 *share, u8 *ss); \
int _name##_derive(const u8 *priv, const u8 *peer, unsigned int peer_len, \
                   u8 *ss);

#if defined(CONFIG_MODULES) || defined(HAVE_GROUP_X25519_BUILT_IN)
#define HAVE_GROUP_X25519MLKEM768_BUILT_IN 1
__GROUP_HYBRID(x25519mlkem768)
#endif
#if defined(CONFIG_MODULES) || defined(HAVE_GROUP_SECP256R1_BUILT_IN)
#define HAVE_GROUP_SECP256R1MLKEM768_BUILT_IN 1
__GROUP_HYBRID(secp256r1mlkem768)
#endif
#if defined(CONFIG_MODULES) || defined(HAVE_GROUP_SECP384R1_BUILT_IN)
#define HAVE_GROUP_SECP384R1MLKEM1024_BUILT_IN 1
__GROUP_HYBRID(secp384r1mlkem1024)
#endif
#undef __GROUP_HYBRID
#endif

#endif

#endif
