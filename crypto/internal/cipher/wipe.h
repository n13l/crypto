#ifndef __CRYPTO_INTERNAL_CIPHER_WIPE_H__
#define __CRYPTO_INTERNAL_CIPHER_WIPE_H__

#include <crypto/cleanse.h>

/* scrub a dead secret; a no-op under CONFIG_CRYPTO_CLEANSE=n */
static inline void
cipher_wipe(void *p, size_t n)
{
	crypto_cleanse(p, n);
}

#endif
