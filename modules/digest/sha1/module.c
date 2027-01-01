/* the bodies go into this object whatever the rest of the tree is built for */
#undef CONFIG_CC_OPTIMIZE_FOR_SIZE
#include <hpc/compiler.h>
#include "built-in.h"
#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

#define DIGEST_MODULE_DESC "generic"
#define DIGEST_MODULE_PRIORITY CRYPTO_PRIORITY_GENERIC
#include <modules/digest/sha1/arch/module.h>
