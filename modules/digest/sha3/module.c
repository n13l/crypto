/* the bodies go into this object whatever the rest of the tree is built for */
#undef CONFIG_CC_OPTIMIZE_FOR_SIZE
#include <hpc/compiler.h>
#include "built-in.h"
#include <crypto/digest.h>

#define DIGEST_MODULE_DESC "generic"
#include <modules/digest/sha3/arch/module.h>
