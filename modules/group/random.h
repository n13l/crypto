/*
 * Minimal ephemeral-key randomness for the group keygen hooks. The passive
 * dissector rarely generates keys; when a backend's keygen is invoked it needs
 * a private scalar. Source it from the OS CSPRNG (getrandom(2), Linux) with a
 * /dev/urandom fallback. No crypto-library dependency.
 */

#ifndef __CRYPTO_GROUP_RANDOM_H__
#define __CRYPTO_GROUP_RANDOM_H__

#include <hpc/compiler.h>
#include <stddef.h>

#ifdef CONFIG_CC_CLIB

#include <errno.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include <fcntl.h>
#include <unistd.h>

static inline int
group_random(u8 *out, unsigned int len)
{
#if defined(__linux__)
	unsigned int off = 0;

	while (off < len) {
		ssize_t n = getrandom(out + off, len - off, 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		off += (unsigned int)n;
	}
	if (off == len)
		return 0;
#endif
	{
		/* not stdio: this has to be async-signal-safe */
		unsigned int got = 0;
		int fd;

		do
			fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
		while (fd < 0 && errno == EINTR);
		if (fd < 0)
			return -1;
		while (got < len) {
			ssize_t n = read(fd, out + got, len - got);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				break;
			got += (unsigned int)n;
		}
		close(fd);
		return got == len ? 0 : -1;
	}
}

#else /* !CONFIG_CC_CLIB: no C library, make the system call ourselves */

#if defined(__linux__)
#include <asm/unistd.h>
#endif

/* The raw getrandom(2): bytes written, or a negative errno. */
static inline long
group_sys_getrandom(void *buf, unsigned long len)
{
#if defined(__linux__) && defined(__x86_64__)
	long ret;

	__asm__ volatile("syscall"
		: "=a"(ret)
		: "a"((long)__NR_getrandom), "D"(buf), "S"(len), "d"(0L)
		: "rcx", "r11", "memory");
	return ret;
#elif defined(__linux__) && defined(__aarch64__)
	register long x8 __asm__("x8") = __NR_getrandom;
	register long x0 __asm__("x0") = (long)buf;
	register long x1 __asm__("x1") = (long)len;
	register long x2 __asm__("x2") = 0;

	__asm__ volatile("svc #0"
		: "+r"(x0)
		: "r"(x8), "r"(x1), "r"(x2)
		: "memory");
	return x0;
#elif defined(__linux__) && defined(__i386__)
	long ret;

	__asm__ volatile("int $0x80"
		: "=a"(ret)
		: "a"((long)__NR_getrandom), "b"(buf), "c"(len), "d"(0L)
		: "memory");
	return ret;
#elif defined(__linux__) && defined(__arm__)
	register long r7 __asm__("r7") = __NR_getrandom;
	register long r0 __asm__("r0") = (long)buf;
	register long r1 __asm__("r1") = (long)len;
	register long r2 __asm__("r2") = 0;

	__asm__ volatile("svc #0"
		: "+r"(r0)
		: "r"(r7), "r"(r1), "r"(r2)
		: "memory");
	return r0;
#elif defined(__linux__) && defined(__s390__)
	register long r1 __asm__("r1") = __NR_getrandom;
	register long r2 __asm__("r2") = (long)buf;
	register long r3 __asm__("r3") = (long)len;
	register long r4 __asm__("r4") = 0;

	__asm__ volatile("svc 0"
		: "+d"(r2)
		: "d"(r1), "d"(r3), "d"(r4)
		: "memory");
	return r2;
#elif defined(__linux__) && defined(__powerpc__)
	register long r0 __asm__("r0") = __NR_getrandom;
	register long r3 __asm__("r3") = (long)buf;
	register long r4 __asm__("r4") = (long)len;
	register long r5 __asm__("r5") = 0;

	/* an error is flagged in cr0.SO with a positive errno: negate it */
	__asm__ volatile("sc\n\t"
			 "bns+ 1f\n\t"
			 "neg %1,%1\n"
			 "1:"
		: "+r"(r0), "+r"(r3), "+r"(r4), "+r"(r5)
		:
		: "r6", "r7", "r8", "r9", "r10", "r11", "r12",
		  "cr0", "ctr", "memory");
	return r3;
#else
	/* no system call stub for this target: keygen fails closed */
	(void)buf;
	(void)len;
	return -1;
#endif
}

static inline int
group_random(u8 *out, unsigned int len)
{
	unsigned int off = 0;

	while (off < len) {
		long n = group_sys_getrandom(out + off, len - off);

		if (n == -4) /* EINTR */
			continue;
		if (n <= 0)
			return -1;
		off += (unsigned int)n;
	}
	return 0;
}

#endif /* CONFIG_CC_CLIB */

#endif
