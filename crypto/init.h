#ifndef __OSS_CRYPTO_INIT_H__
#define __OSS_CRYPTO_INIT_H__

#include <hpc/compiler.h>

/*
 * Tell the assembly that chooses as it runs what this CPU has. On AArch64 Linux
 * that is what the kernel reports, and a build with CONFIG_CC_CPU_ACCEL_RUNTIME
 * calls this itself as it starts; elsewhere there is nothing for it to do.
 */
static inline void
crypto_init(void);

#include <crypto/internal/init.h>

#endif
