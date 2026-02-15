#ifndef __CRYPTO_MLKEM_H__
#define __CRYPTO_MLKEM_H__

/*
 * ML-KEM (FIPS 203), the module-lattice key encapsulation mechanism, in its
 * three parameter sets. This is the primitive; the TLS key-exchange groups
 * that pair it with X25519 or a NIST curve (X25519MLKEM768 and its siblings)
 * are built on it in modules/group/hybrid.
 *
 * Every function is derandomized: the caller supplies the randomness, so the
 * same inputs always give the same outputs, which is what known-answer tests
 * need and what a caller with its own entropy source wants. The randomness
 * must be secret and fresh for every key and every encapsulation: the seed
 * determines the private key, and m together with the public key determines
 * the shared secret.
 *
 *   keygen  seed = d || z (64 bytes)       -> ek (public), dk (private)
 *   encaps  ek, m (32 bytes)               -> ct, ss
 *   decaps  dk, ct                         -> ss
 *
 * Keys and ciphertexts are in the encodings of FIPS 203. encaps returns
 * nonzero, and writes nothing usable, for an ek that fails the modulus check
 * of FIPS 203 section 7.2; decaps returns nonzero for a dk whose embedded hash
 * of ek does not match (section 7.3). A ciphertext is never refused:
 * decapsulating a wrong one yields the implicit-rejection secret, which is
 * what the standard specifies and what keeps the answer from leaking.
 *
 * The implementation is whichever CONFIG_CRYPTO_KEM_MLKEM_SEL_* selected
 * (modules/kem/mlkem). It is always linked into the base library, also in a
 * CONFIG_MODULES build: it registers nothing and has no loadable form.
 */
#include <hpc/compiler.h>

#define ML_KEM_SEED_SIZE           64
#define ML_KEM_ENCAPS_SEED_SIZE    32
#define ML_KEM_SHARED_SECRET_SIZE  32

#define ML_KEM_512_PUBLIC_KEY_SIZE   800
#define ML_KEM_512_PRIVATE_KEY_SIZE  1632
#define ML_KEM_512_CIPHERTEXT_SIZE   768

#define ML_KEM_768_PUBLIC_KEY_SIZE   1184
#define ML_KEM_768_PRIVATE_KEY_SIZE  2400
#define ML_KEM_768_CIPHERTEXT_SIZE   1088

#define ML_KEM_1024_PUBLIC_KEY_SIZE  1568
#define ML_KEM_1024_PRIVATE_KEY_SIZE 3168
#define ML_KEM_1024_CIPHERTEXT_SIZE  1568

int ml_kem_512_keygen(u8 *ek, u8 *dk, const u8 *seed);
int ml_kem_512_encaps(u8 *ct, u8 *ss, const u8 *ek, const u8 *m);
int ml_kem_512_decaps(u8 *ss, const u8 *ct, const u8 *dk);

int ml_kem_768_keygen(u8 *ek, u8 *dk, const u8 *seed);
int ml_kem_768_encaps(u8 *ct, u8 *ss, const u8 *ek, const u8 *m);
int ml_kem_768_decaps(u8 *ss, const u8 *ct, const u8 *dk);

int ml_kem_1024_keygen(u8 *ek, u8 *dk, const u8 *seed);
int ml_kem_1024_encaps(u8 *ct, u8 *ss, const u8 *ek, const u8 *m);
int ml_kem_1024_decaps(u8 *ss, const u8 *ct, const u8 *dk);

/* which implementation the build selected, for reports and benchmarks */
extern const char ml_kem_impl_desc[];

#endif
