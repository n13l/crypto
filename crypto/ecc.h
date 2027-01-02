/*
 * The MIT License (MIT)         Copyright (c) 2015 Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"),to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __CRYPTO_ECC_H__
#define __CRYPTO_ECC_H__

/*
 * TLS supported groups (named curves and PQ hybrids) as a pluggable
 * subsystem, mirroring the cipher/digest registries. A "group" is a
 * key-exchange group negotiated through the TLS "supported_groups" (RFC 8446
 * / RFC 4492 "elliptic_curves") and "key_share" extensions. The registry
 * carries the metadata the passive dissector needs to identify a group and
 * size its key_share, plus optional keygen/derive hooks a backend may wire to
 * an accelerated (aws-lc) or portable implementation when a private key is
 * available.
 *
 * Each group with key exchange has a directory of its own and picks its
 * implementation in Kconfig like the ciphers do:
 *   modules/group/meta      identification only (no keygen/derive), for every
 *                           group none of the others provides
 *   modules/group/x25519, secp256r1, secp384r1, sm2
 *                           generic C, or aws-lc's s2n-bignum under aws/
 *   modules/group/hybrid    those with ML-KEM
 *
 * Group identifiers are the IANA "TLS Supported Groups" code points:
 * https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
 *
 * Both interfaces <crypto/module.h> describes are here. The registry holds
 * every group there is a name for, also the ones nothing computes, and is
 * what identifies a code point off the wire; group_keygen(), group_derive()
 * and group_encaps() at the end of this file compute with the groups the
 * build has, called where they are named, and go to the registry only for a
 * group that would have to be loaded.
 */
#include <hpc/compiler.h>
#include <crypto/module.h>

/* Group family. */
enum group_category {
	GROUP_CAT_NONE  = 0,
	GROUP_CAT_ECDHE,	/* prime/binary/montgomery curve ECDHE */
	GROUP_CAT_FFDHE,	/* finite-field DHE (RFC 7919)         */
	GROUP_CAT_HYBRID,	/* classical + post-quantum KEM hybrid */
	GROUP_CAT_LAST
};

/*
 * IANA TLS Supported Groups code points. The value is the on-the-wire u16
 * carried in the supported_groups / key_share extensions.
 */
enum group_id {
	/* Elliptic-curve groups (RFC 8422 / RFC 8446) */
	GROUP_SECP256R1            = 0x0017,
	GROUP_SECP384R1            = 0x0018,
	GROUP_SECP521R1            = 0x0019,
	GROUP_X25519               = 0x001d,
	GROUP_X448                 = 0x001e,
	/* The ShangMi curve (RFC 8998 sec 2, GB/T 32918.5) */
	GROUP_CURVESM2             = 0x0029,
	/* Finite-field DHE groups (RFC 7919) */
	GROUP_FFDHE2048            = 0x0100,
	GROUP_FFDHE3072            = 0x0101,
	GROUP_FFDHE4096            = 0x0102,
	/* Post-quantum hybrids (draft-ietf-tls-ecdhe-mlkem) */
	GROUP_X25519MLKEM768       = 0x11ec,
	GROUP_SECP256R1MLKEM768    = 0x11eb,
	GROUP_SECP384R1MLKEM1024   = 0x11ed,
	GROUP_X25519KYBER768D00    = 0x6399,
	GROUP_SECP256R1KYBER768D00 = 0x639a,
};

struct group_algorithm;

/*
 * keygen: sample an ephemeral private key and write the matching public
 * key_share into @pub (public_key_size bytes). Returns 0 on success.
 *
 * derive: given our @priv (private_key_size bytes) and the peer's key_share
 * @peer (@peer_len bytes), write the shared secret into @ss
 * (shared_secret_size bytes). Returns 0 on success.
 *
 * A backend that only identifies groups (the generic fallback) leaves both
 * hooks NULL.
 *
 * encaps: the responder's side, for a group whose two key_shares differ - a
 * KEM, or a hybrid with one in it. Given the initiator's key_share @peer
 * (@peer_len bytes), write our key_share into @share (response_size bytes)
 * and the shared secret into @ss. Returns 0 on success. A Diffie-Hellman group
 * leaves it NULL and crypto_group_encaps() answers with keygen + derive.
 *
 * So for a KEM group the roles are fixed and derive is the initiator's second
 * half: keygen (client), encaps (server), then derive over the server's share,
 * which is response_size bytes long and not public_key_size. response_size 0
 * means the two shares are the same size, as in every Diffie-Hellman group.
 */
typedef int (*fn_group_keygen)(const struct group_algorithm *g,
                               u8 *priv, u8 *pub);
typedef int (*fn_group_derive)(const struct group_algorithm *g,
                               const u8 *priv,
                               const u8 *peer, unsigned int peer_len,
                               u8 *ss);
typedef int (*fn_group_encaps)(const struct group_algorithm *g,
                               const u8 *peer, unsigned int peer_len,
                               u8 *share, u8 *ss);
typedef int (*fn_group_enum)(struct group_algorithm *);

struct group_algorithm {
	unsigned int id;		/* IANA code point (enum group_id) */
	unsigned int category;		/* enum group_category             */
	unsigned int private_key_size;	/* ephemeral scalar length         */
	unsigned int public_key_size;	/* our key_share length            */
	unsigned int shared_secret_size;/* derived secret length           */
	unsigned int tls12;		/* usable in TLS 1.2 (RFC 4492/7919) */
	unsigned int tls13;		/* usable in TLS 1.3 (RFC 8446)    */
	const char *name;		/* IANA name, e.g. "x25519"        */
	const char *desc;		/* human-readable description      */
	fn_group_keygen keygen;
	fn_group_derive derive;
	fn_group_encaps encaps;		/* responder side of a KEM group   */
	unsigned int response_size;	/* responder's key_share, 0: same  */
	unsigned int priority;		/* enum crypto_priority            */
	unsigned int built_in;		/* set as it registers, not by hand */
};

/* the responder's key_share length */
static inline unsigned int
crypto_group_response_size(const struct group_algorithm *g)
{
	return g->response_size ? g->response_size : g->public_key_size;
}

/*
 * The three computations of a group that crypto_group_by_id() finds. What is
 * built in is called directly, by a switch over the id in @g; what was loaded
 * through its functions. They return 0, or -1 also where @g is NULL or only
 * identifies its group. The first two are keygen and derive, above.
 *
 * In a build that loads nothing the groups of the build are all they compute
 * with: functions that a host registered itself are the host's to call.
 */
static inline int
crypto_group_keygen(const struct group_algorithm *g, u8 *priv, u8 *pub);
static inline int
crypto_group_derive(const struct group_algorithm *g, const u8 *priv,
                    const u8 *peer, unsigned int peer_len, u8 *ss);

/*
 * Answer the initiator's key_share @peer: our key_share into @share
 * (crypto_group_response_size() bytes) and the shared secret into @ss. With
 * a KEM group this is its encaps; with a Diffie-Hellman one an ephemeral key,
 * generated, used once and wiped. Returns 0 on success.
 */
static inline int
crypto_group_encaps(const struct group_algorithm *g, const u8 *peer,
                    unsigned int peer_len, u8 *share, u8 *ss);

/*
 * The registry: <crypto/module.h> says what each answers. An entry that can
 * compute is never passed over for one that only identifies its group,
 * whichever registered first and whatever their priorities.
 */
int crypto_group_register(struct group_algorithm *alg);
int crypto_group_unregister(struct group_algorithm *alg);
struct group_algorithm *crypto_group_by_id(unsigned int id);
struct group_algorithm *crypto_group_get(unsigned int id);
void crypto_group_put(struct group_algorithm *alg);
void crypto_group_enum(fn_group_enum fn);

/* Convenience: IANA name for a code point, or NULL if unknown/unregistered. */
const char *crypto_group_name(unsigned int id);

/*
 * The groups the build has itself, called where they are named and through
 * no pointer: x25519_keygen(priv, pub), x25519_derive(priv, peer, peer_len,
 * ss) and so on for each HAVE_GROUP_<NAME>_BUILT_IN, with _encaps() for the
 * hybrids, and the three below for a group that is known by its code point.
 * A constant id leaves the one call; an id off the wire is a switch over the
 * groups of the build.
 *
 * A group the build does not have is looked up in the registry, where a
 * module may have registered it. Where nothing can be loaded there is no such
 * group, and no call through a pointer in what these expand to.
 *
 * A module that is loaded beside a group that is built in does not change
 * what these call (<crypto/module.h>): it is the answer of
 * crypto_group_by_id() while it is loaded.
 */

/*
 * Whether the three below compute with group @id, here and now. (A hybrid
 * that is itself a module answers for itself: loaded without its curve it
 * says yes, and refuses each call.)
 */
static inline int
group_available(unsigned int id);

/* as the keygen of struct group_algorithm, of group @id */
static inline int
group_keygen(unsigned int id, u8 *priv, u8 *pub);

/* as the derive of struct group_algorithm, of group @id */
static inline int
group_derive(unsigned int id, const u8 *priv, const u8 *peer,
             unsigned int peer_len, u8 *ss);

/*
 * As crypto_group_encaps(), of group @id: the encaps of a hybrid, and for a
 * Diffie-Hellman group a key that is generated, used once and wiped.
 */
static inline int
group_encaps(unsigned int id, const u8 *peer, unsigned int peer_len,
             u8 *share, u8 *ss);

#include <crypto/internal/ecc.h>

#endif
