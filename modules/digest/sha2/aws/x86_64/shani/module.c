/* the loadable module carries the block glue itself: arch.o is not part of it */
#define __CRYPTO_DIGEST_SHA2_ARCH__
#include <hpc/compiler.h>
#include "built-in.h"
#include <crypto/digest.h>

#define DIGEST_MODULE_DESC "aws-lc, x86_64, SHA-NI"
#include <modules/digest/sha2/arch/module.h>
