/* the loadable module carries the block glue itself: arch.o is not part of it */
#define __CRYPTO_DIGEST_SHA3_ARCH__
#include <hpc/compiler.h>
#include "built-in.h"
#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

#define DIGEST_MODULE_DESC "OpenSSL, x86_64"
#include <modules/digest/sha3/arch/module.h>
