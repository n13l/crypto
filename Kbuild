subdir-y += crypto
subdir-y += modules
subdir-y += tools
subdir-ccflags-y += -I$(srctree)/hpc
subdir-ccflags-y += -I$(srctree)/crypto
subdir-ccflags-$(CONFIG_CRYPTO_SHA3_OSSL_X86_64) += -I$(srctree)/$(CRYPTO_DIR)/modules/digest/sha3/ossl/x86_64
subdir-ccflags-$(CONFIG_CRYPTO_SHA3_OSSL_ARMV8) += -I$(srctree)/$(CRYPTO_DIR)/modules/digest/sha3/ossl/armv8
subdir-ccflags-$(CONFIG_CRYPTO_SHA3_OSSL_X86_64_AVX2) += -I$(srctree)/$(CRYPTO_DIR)/modules/digest/sha3/ossl/x86_64/avx2

# Without a C library there are no fortify wrappers to call.
ifndef CONFIG_CC_CLIB
subdir-ccflags-y += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
endif

# tools link against modules/built-in.o
tools: | modules
