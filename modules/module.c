/*
 * Loading and unloading (<crypto/module.h>), over dlopen().
 *
 * The loader is the one that knows which algorithms are a module's: it names
 * the module to the registries before it opens the object, and whatever
 * registers until the object is open is that module's. That is what lets an
 * unload be refused, which a module's own destructor cannot do: by the time
 * it runs, the object is going.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdlib.h>
#include <hpc/compiler.h>
#include <crypto/module.h>
#include "registry.h"

struct crypto_module {
	void *handle;
};

static unsigned char busy;

static void
lock(void)
{
	while (__atomic_test_and_set(&busy, __ATOMIC_ACQUIRE))
		;
}

static void
unlock(void)
{
	__atomic_clear(&busy, __ATOMIC_RELEASE);
}

int
crypto_module_load(const char *path, struct crypto_module **mod)
{
	struct crypto_module *m;
	void *handle;
	int rc = 0;

	if (mod)
		*mod = NULL;
	if (unlikely(!path || !mod))
		return -CRYPTO_E_INVALID;
	m = malloc(sizeof(*m));
	if (unlikely(!m))
		return -CRYPTO_E_LOAD;

	lock();
	/* open already: its constructors would not run for this load */
	handle = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
	if (handle) {
		dlclose(handle);
		rc = -CRYPTO_E_EXISTS;
		goto out;
	}
	crypto_registry_owner(m);
	m->handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	crypto_registry_owner(NULL);
	if (!m->handle) {
		rc = -CRYPTO_E_LOAD;
		goto out;
	}
	if (!crypto_registry_owned(m)) {
		dlclose(m->handle);
		rc = -CRYPTO_E_EMPTY;
	}
out:
	unlock();
	if (rc)
		free(m);
	else
		*mod = m;
	return rc;
}

int
crypto_module_unload(struct crypto_module *mod)
{
	int rc;

	if (unlikely(!mod))
		return -CRYPTO_E_UNKNOWN;
	lock();
	/*
	 * Withdrawn here, all or none: from now on nothing finds the module's
	 * algorithms, and its destructors find nothing left to withdraw.
	 */
	rc = crypto_registry_retire(mod);
	if (!rc)
		dlclose(mod->handle);
	unlock();
	if (!rc)
		free(mod);
	return rc;
}

unsigned int
crypto_module_algorithms(const struct crypto_module *mod)
{
	return crypto_registry_owned(mod);
}
