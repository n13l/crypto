#define __CRYPTO_DIGEST_MODULE__
#include <crypto/digest.h>

static struct digest_algorithm sha1_null = {
	.name = "sha1-160",
	.desc = "SHA1-160 (null)",
	.id = ALGORITHM_SHA1_160,
};

CRYPTO_MODULE(digest, digest_sha1_null, &sha1_null);
