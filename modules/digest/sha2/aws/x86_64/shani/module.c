/* the loadable module carries the block glue itself: arch.o is not part of it */
#define __CRYPTO_DIGEST_SHA2_ARCH__
#include <hpc/compiler.h>
#include "built-in.h"
#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

#define DIGEST_MODULE_DESC "aws-lc, x86_64, SHA-NI"
#define DIGEST_MODULE_PRIORITY CRYPTO_PRIORITY_CPU
#include <modules/digest/x86-cpu.h>
#define DIGEST_MODULE_USABLE() digest_x86_has_shani()
#include <modules/digest/sha2/arch/module.h>
