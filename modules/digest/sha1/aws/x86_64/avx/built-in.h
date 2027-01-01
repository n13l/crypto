#ifndef __OSS_CRYPTO_SHA1_AWS_X86_64_AVX_BUILT_IN_H__
#define __OSS_CRYPTO_SHA1_AWS_X86_64_AVX_BUILT_IN_H__

#define __CRYPTO_ARCH_SHA1_H__
#define __MODULES_DIGEST_SHA1_H__

/* one backend of a digest is built in: another is a loadable module */
#ifdef HAVE_DIGEST_SHA1_BUILT_IN
#error "SHA-1: one backend is built in (=y); the others are modules (=m)"
#endif
#define HAVE_DIGEST_SHA1_BUILT_IN 1

#ifndef CONFIG_SILENT
#define DIGEST_SHA1_IMPL_DESC "aws-lc, x86_64, AVX"
#endif

#include <string.h>
#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>

#define SHA1_DIGEST_SIZE 20
#define SHA1_BLOCK_SIZE  64

struct sha1 {
	u32          h0, h1, h2, h3, h4;
	u32          Nl, Nh;
	u32          data[16];
	unsigned int num;
};

extern void sha1_block_data_order_avx(struct sha1 *c, const void *p, size_t num);

/*
 * static inline: this header is read by every includer of <crypto/digest.h>,
 * so a global definition here is one per object and they collide at link time.
 */
static inline void
sha1_block_data_order(void *c, const void *p, size_t num)
{
	sha1_block_data_order_avx(c, p, num);
}

/*
 * The block glue, shared by every SHA-1 backend and compiled either into each
 * caller or into one object: <modules/digest/sha1/arch/decl.h> says which build
 * does what, and why.
 */
#include <modules/digest/sha1/arch/decl.h>

#if !defined(CONFIG_CC_OPTIMIZE_FOR_SIZE) || \
    defined(__CRYPTO_DIGEST_SHA1_ARCH__)
#include <modules/digest/sha1/arch/arch.h>
#endif

#endif
