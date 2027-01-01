/*
 * What a group backend is beside its registry entry.
 *
 * Built in, its group is also called where it is named (<crypto/ecc.h>,
 * "built in"): GROUP_BUILT_IN() defines the two functions of that name over
 * the backend's own, which are in the same file and so are called directly.
 * In a loadable module there is nothing to name - it is reached through the
 * entry it registers - and the macro is empty.
 */
#ifndef __CRYPTO_GROUP_MODULE_H__
#define __CRYPTO_GROUP_MODULE_H__

#include <crypto/ecc.h>

#ifdef MODULE
#define GROUP_BUILT_IN(_name, _alg, _generate, _agree)
#else
#define GROUP_BUILT_IN(_name, _alg, _generate, _agree) \
int \
_name##_keygen(u8 *priv, u8 *pub) \
{ \
	return _generate(_alg, priv, pub); \
} \
\
int \
_name##_derive(const u8 *priv, const u8 *peer, unsigned int peer_len, u8 *ss) \
{ \
	return _agree(_alg, priv, peer, peer_len, ss); \
}
#endif

#endif
