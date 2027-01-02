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

#ifndef __CRYPTO_MODULE_H__
#define __CRYPTO_MODULE_H__

/*
 * Built in, or loaded: the two ways an algorithm gets into a program.
 *
 * Built in (=y), it is the program's own code. Its functions are in the
 * header of its family, a caller names them and the compiler binds the call
 * where it is written: a direct call, or the body itself when optimizing for
 * speed. No pointer to a function is loaded or called on that path, and
 * nothing that happens while the program runs changes which code it is.
 *
 * Loaded (=m), it is an object the program opens while it runs. There is
 * nothing to name, so the module describes what it has in a structure of
 * function pointers - struct digest_algorithm, struct cipher_algorithm and
 * the rest - and registers it. A caller asks the registry of the family for
 * an algorithm by its id and calls through what it is given.
 *
 * The two meet in the registry and nowhere else. What is built in registers
 * too, so that it is there to be found by whoever dispatches, and several
 * implementations of one algorithm may be registered at once: the built-in
 * one and a module written for what this CPU has, say. A lookup is answered
 * with the one of the highest priority, and of two of the same priority with
 * the one registered later. When that one goes the next is the answer again.
 *
 * So loading a faster SHA-1 beside a built-in one changes what
 * crypto_digest_by_id(ALGORITHM_SHA1_160) answers, and with it every user
 * that dispatches: the HMAC, HKDF and PRF modules, and digest_init() wherever
 * SHA-1 is not built in. It does not change a call that was bound when the
 * program was compiled. That is the whole of what built in means, and a
 * program that wants the choice made while it runs asks the registry.
 *
 * A caller that only wants the algorithm need not know which of the two it is.
 * It is given the structure, and the calls take that:
 *
 *   crypto_digest_hash(crypto_digest_by_id(ALGORITHM_SHA2_256), msg, len, out);
 *
 * Of what is built in the structure is not a way to call but a name: the call
 * is a switch over the id in it, bound like any call by name, and uses none of
 * its functions. Of what was loaded it is the functions, and they are called.
 * Where nothing can be loaded the structures are constants without functions,
 * crypto_<family>_by_id() is a switch over them in place of the registry, and
 * there is no call through a pointer at all.
 *
 *   crypto_digest_hash(), crypto_digest_init()        a digest
 *   crypto_hmac(), hmac_init()                        an HMAC
 *   crypto_hkdf(), _extract(), _expand()              an HKDF and its steps
 *   crypto_prf()                                      a PRF
 *   crypto_cipher_encrypt(), _decrypt(), cipher_init()   a cipher
 *   crypto_group_keygen(), _derive(), _encaps()       a group
 *
 * They return -1 for NULL, which is what by_id answers for an algorithm that is
 * neither built in nor registered. digest_init(), group_keygen() and their like
 * take the id itself: what is built in, or else what was loaded. A cipher is
 * keyed by the same rules whichever it is, which are stricter than those of
 * its functions (modules/cipher/registry.h). ML-KEM by itself is only ever
 * built in, and has no id: as a key exchange it is part of a group.
 *
 * A context belongs to the implementation that began it: two implementations
 * of one algorithm keep their state differently, and the second cannot go on
 * from where the first stopped. Every dispatching user therefore keeps the
 * algorithm it was given beside its context, which digest_init() does in
 * struct digest itself.
 */
#include <hpc/compiler.h>
#include <crypto/internal/module.h>

__BEGIN_DECLS

/* what registering, withdrawing, loading and unloading answer, negated */
enum crypto_module_error {
	CRYPTO_E_INVALID = 1,	/* no algorithm, or none that has an id     */
	CRYPTO_E_EXISTS,	/* registered, or loaded, already           */
	CRYPTO_E_FULL,		/* the registry has no room for another     */
	CRYPTO_E_UNKNOWN,	/* not registered, or not loaded            */
	CRYPTO_E_BUSY,		/* held: see crypto_module_unload()         */
	CRYPTO_E_LOAD,		/* not an object that can be loaded here    */
	CRYPTO_E_EMPTY,		/* loaded, and it registered nothing        */
};

/*
 * What an implementation says of itself, in the priority of its algorithm
 * structure. The steps are wide so that a host can place its own between.
 */
enum crypto_priority {
	CRYPTO_PRIORITY_NONE    = 0,	/* names the algorithm, no more     */
	CRYPTO_PRIORITY_GENERIC = 100,	/* portable C                       */
	CRYPTO_PRIORITY_ASM     = 200,	/* assembly, choosing as it runs    */
	CRYPTO_PRIORITY_CPU     = 300,	/* written for one instruction set  */
};

/*
 * Each family declares the same six beside its algorithm structure, for
 * <family> one of digest, hmac, hkdf, prf, cipher and group:
 *
 *   int crypto_<family>_register(struct <family>_algorithm *alg);
 *   int crypto_<family>_unregister(struct <family>_algorithm *alg);
 *   struct <family>_algorithm *crypto_<family>_by_id(unsigned int id);
 *   struct <family>_algorithm *crypto_<family>_get(unsigned int id);
 *   void crypto_<family>_put(struct <family>_algorithm *alg);
 *   void crypto_<family>_enum(int (*fn)(struct <family>_algorithm *));
 *
 * register: 0, or -CRYPTO_E_INVALID, -CRYPTO_E_EXISTS, -CRYPTO_E_FULL. The
 * structure is kept by reference and has to stay where it is, unchanged,
 * until it is withdrawn.
 *
 * unregister: 0, -CRYPTO_E_UNKNOWN, or -CRYPTO_E_BUSY. The last is not a
 * refusal: the algorithm is withdrawn and no lookup finds it again, and the
 * answer says that users still hold it, so that its code and data have to
 * outlive them.
 *
 * by_id: the implementation a user gets now, or NULL. It is a look and holds
 * nothing: good for as long as the caller knows the implementation stays,
 * which is always when nothing is ever unloaded.
 *
 * get, put: the same, held. What is held is not unloaded by
 * crypto_module_unload() until it is put back, once for every get.
 *
 * Of these only by_id, get and put are there in a build without modules (the
 * groups have all six in any build), and what they answer is what is built in.
 *
 * enum: every registered implementation, also those a lookup would pass
 * over, until fn answers other than 0. They come in the order they
 * registered for as long as none has been withdrawn; after that one that
 * registers may take the place of one that went.
 *
 * A lookup reads and never waits, also while another thread registers or
 * withdraws. Registering and withdrawing take their turn.
 */

/*
 * Loading. These are in the library where it is built with CONFIG_MODULES and
 * a C library that opens shared objects; a host may as well call dlopen()
 * itself, the constructors of a module register all the same, but then
 * nothing knows which algorithms are the module's and dlclose() is not
 * refused when one of them is in use.
 */
struct crypto_module;

/*
 * Open the shared object at @path and let it register. Returns 0 and the
 * module in *@mod, or with nothing left loaded:
 *
 *   -CRYPTO_E_LOAD     the loader refused it, dlerror() says why
 *   -CRYPTO_E_EXISTS   it is loaded already
 *   -CRYPTO_E_EMPTY    it registered nothing: what it is built over is not
 *                      registered (an HMAC before its digest), or it is not
 *                      for this CPU
 *
 * One module is loaded at a time, and a module's constructors do not load
 * another.
 */
int crypto_module_load(const char *path, struct crypto_module **mod);

/*
 * Withdraw what @mod registered and unload it. Returns 0, or -CRYPTO_E_BUSY
 * with nothing changed while one of its algorithms is held: by a user that
 * did crypto_<family>_get(), or by a module built over it, as every HMAC
 * holds its digest.
 *
 * What is not held is not known to be unused. A context begun through an
 * algorithm that crypto_<family>_by_id() answered runs the module's code for
 * as long as it is updated, and whoever unloads has to know there is none.
 */
int crypto_module_unload(struct crypto_module *mod);

/* how many algorithms of @mod are registered */
unsigned int crypto_module_algorithms(const struct crypto_module *mod);

/*
 * What the source of a module ends with: its algorithms, registered when the
 * module is loaded (or the program starts, built in) and withdrawn in the
 * opposite order when it is unloaded.
 *
 *   CRYPTO_MODULE(digest, sha1, &sha1_algorithm);
 *   CRYPTO_MODULE(cipher, aes, &aes128_cbc_algorithm, &aes256_cbc_algorithm);
 *
 * CRYPTO_MODULE_EACH() is the same for algorithms that are in a table of the
 * module's own: so many of them, and where the one at i is.
 *
 *   CRYPTO_MODULE_EACH(group, meta, array_size(meta_groups), &meta_groups[i]);
 *
 * The constructors of one object run in no order its source decides, so the
 * three steps are numbered. What a module has to prepare before one of its
 * algorithms is called - a table, a look at the CPU - is a constructor of
 * its own at CRYPTO_MODULE_SETUP. The algorithms register at
 * CRYPTO_MODULE_INIT, and what is built over another family, and looks its
 * digest or its curve up as it registers, a step later at
 * CRYPTO_MODULE_INIT_LATE.
 *
 * Built in there is nothing to unload, and no destructor is compiled.
 */
#define CRYPTO_MODULE_SETUP     200
#define CRYPTO_MODULE_INIT      210
#define CRYPTO_MODULE_INIT_LATE 220

#define CRYPTO_MODULE_EACH(_family, _name, _count, _at) \
	__CRYPTO_MODULE_EACH(CRYPTO_MODULE_INIT, 1, _family, _name, _count, _at)

/*
 * The same for a module that is written for one kind of CPU: it registers
 * where @_usable says the CPU it is on is that kind, and nowhere else. To
 * the registry it is then a module with nothing in it, loading it answers
 * -CRYPTO_E_EMPTY, and the highest priority is never an implementation that
 * cannot run.
 */
#define CRYPTO_MODULE_IF(_usable, _family, _name, ...) \
static struct _family##_algorithm *const _name##_module[] = { __VA_ARGS__ }; \
__CRYPTO_MODULE_EACH(CRYPTO_MODULE_INIT, _usable, _family, _name, \
	sizeof(_name##_module) / sizeof(*_name##_module), _name##_module[i])

#define CRYPTO_MODULE(_family, _name, ...) \
	CRYPTO_MODULE_IF(1, _family, _name, __VA_ARGS__)

__END_DECLS

#endif
