#ifndef __CRYPTO_CLEANSE_H__
#define __CRYPTO_CLEANSE_H__

#include <hpc/compiler.h>
#include <string.h>

/*
 * Two ways to zero memory, and which one a call site needs is not a matter of
 * taste:
 *
 *   crypto_clear()  always zeroes. For a caller that depends on the result:
 *                   plaintext that failed authentication, a buffer a cipher
 *                   without a key was asked to process, a context being
 *                   unkeyed.
 *
 *   crypto_cleanse()   scrubs secrets nothing will read again (key schedules,
 *                   scalars, intermediate values). Only this one is compiled
 *                   out by CONFIG_CRYPTO_CLEANSE=n.
 *
 * A plain memset() of an object about to go out of scope is a dead store and
 * the compiler removes it; the empty asm claims to read the memory, so the
 * store has to happen.
 */
static inline void
crypto_clear(void *p, size_t len)
{
	memset(p, 0, len);
	__asm__ __volatile__("" : : "r"(p) : "memory");
}

static inline void
crypto_cleanse(void *p, size_t len)
{
#ifdef CONFIG_CRYPTO_CLEANSE
	crypto_clear(p, len);
#else
	(void)p;
	(void)len;
#endif
}

/* Scrub key material; a no-op under CONFIG_CRYPTO_CLEANSE=n. */
static inline void
crypto_memzero(void *p, size_t len)
{
	crypto_cleanse(p, len);
}

/*
 * What a function that has returned left in its frame: registers the compiler
 * spilled, the working space of an assembly routine. No variable names those,
 * so the caller overwrites the stack where the frame was. For callees known to
 * leave a secret; it reaches CRYPTO_STACK_CLEANSE bytes below the caller.
 */
#define CRYPTO_STACK_CLEANSE 1024

#ifdef CONFIG_CRYPTO_CLEANSE
static __attribute__((noinline, unused)) void
crypto_cleanse_frame(void)
{
	u8 frame[CRYPTO_STACK_CLEANSE];

	crypto_clear(frame, sizeof(frame));
}
#endif

static inline void
crypto_cleanse_stack(void)
{
#ifdef CONFIG_CRYPTO_CLEANSE
	crypto_cleanse_frame();
#endif
}

#endif
