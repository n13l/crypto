/*
 * The MIT License (MIT)                     What the visitors of crypto/ share
 *
 * Copyright (c) 2026                               Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"),to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef __CRYPTO_INTERNAL_VISIT_H__
#define __CRYPTO_INTERNAL_VISIT_H__

#include <hpc/compiler.h>

/*
 * What an assignment is worth is what its target holds after it, in the
 * target's type, so comparing that with what was assigned is the range check
 * of every type, a bit-field's too, and names the target once. It leaves the
 * top bit of sixty-four to tell: whether the target is unsigned and that wide.
 */
#define __VISIT_STORE(dst, val) ((u64)((dst) = (val)) == (u64)(val))
#define __VISIT_IS_U64(dst) \
	(sizeof((dst) + 0) == sizeof(u64) && (__typeof__((dst) + 0))-1 > 0)

/*
 * The condition a caller may add to an assignment, and the code to fail with:
 * nothing, or the one, or both. @fail is who fails, @on what and @at where; a
 * code of 0 is no reason, and @fail has one of its own for that.
 * A condition by itself that is a constant is a code whose condition was
 * forgotten, and would hold for every document: it does not compile.
 */
#ifdef __cplusplus
#define __VISIT_VARIES(cond) \
	static_assert(!__builtin_constant_p(cond), \
	              "a code needs a condition before it")
#else
/* gcc puts off __builtin_constant_p() until it optimizes, so this is told by
 * type: 0 times a constant is a null pointer, and of no type of its own */
#define __VISIT_VARIES(cond) \
	_Static_assert(sizeof(*(1 ? (void *)((long)!(cond) * 0l) : \
	                            (int *)0)) != sizeof(int), \
	               "a code needs a condition before it")
#endif
#define __VISIT_NTH(a, b, c, n, ...) n
#define __VISIT_HOLDS(fail, on, at, ...) \
	STR_CONCAT(__VISIT_HOLDS_, __VISIT_NTH(0, ##__VA_ARGS__, 2, 1, 0, 0)) \
		(fail, on, at, ##__VA_ARGS__)
#define __VISIT_HOLDS_0(fail, on, at) 1
#define __VISIT_HOLDS_1(fail, on, at, cond) ({ \
	__VISIT_VARIES(cond); \
	(cond) ? 1 : fail(on, at, 0); \
})
#define __VISIT_HOLDS_2(fail, on, at, cond, code) \
	((cond) ? 1 : fail(on, at, (code)))

#endif
