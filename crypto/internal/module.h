/*
 * The MIT License (MIT)         Copyright (c) 2015 Daniel Kubec <niel@rtfm.cz>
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

#ifndef __CRYPTO_INTERNAL_MODULE_H__
#define __CRYPTO_INTERNAL_MODULE_H__

/*
 * What CRYPTO_MODULE() and its siblings of <crypto/module.h> expand to: the
 * constructor that registers, and in a loadable module the destructor that
 * withdraws in the opposite order.
 */
#ifndef __CRYPTO_MODULE_H__
#error "include <crypto/module.h>"
#endif

/*
 * What registers from the program itself is marked, and the calls that are
 * given such a structure go by its id and not through its functions. Those are
 * there for the modules that are loaded over it, which cannot name them.
 */
#ifdef MODULE
#define __CRYPTO_MODULE_MARK(_alg) ((void)0)
#else
#define __CRYPTO_MODULE_MARK(_alg) ((_alg)->built_in = 1)
#endif

/* what the calls switch over: the id of what is built in, and 0 of the rest */
#define __CRYPTO_BUILT_IN(_alg, _id) \
	((_alg) && (_alg)->built_in ? (_alg)->_id : 0)

#ifdef MODULE
#define __CRYPTO_MODULE_EXIT(_order, _name, ...) \
static void __attribute__((destructor(_order))) \
_name##_module_exit(void) \
{ \
	__VA_ARGS__; \
}
#else
#define __CRYPTO_MODULE_EXIT(_order, _name, ...) \
static inline void _unused \
_name##_module_exit(void) \
{ \
	__VA_ARGS__; \
}
#endif

#define __CRYPTO_MODULE_EACH(_order, _usable, _family, _name, _count, _at) \
static void __attribute__((constructor(_order))) \
_name##_module_init(void) \
{ \
	unsigned int i; \
\
	if (!(_usable)) \
		return; \
	for (i = 0; i < (_count); i++) { \
		__CRYPTO_MODULE_MARK(_at); \
		crypto_##_family##_register(_at); \
	} \
} \
__CRYPTO_MODULE_EXIT(_order, _name, \
	unsigned int i = (_count); \
\
	while (i--) \
		crypto_##_family##_unregister(_at))

#endif
