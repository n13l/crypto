/*
 * Unit tests for ML-KEM (crypto/mlkem.h), against whichever implementation the
 * build selected.
 *
 * The known answers are aws-lc's (crypto/fipsmodule/ml_kem/kat): every vector
 * of all three parameter sets, compared byte for byte - keys, ciphertext and
 * secret - when the vendored files are there to read, and the first vector of
 * each, coins to secret, always. Around them: that decapsulation inverts
 * encapsulation, that a changed ciphertext gets the implicit-rejection secret
 * (another, and the same one every time), and the input checks of FIPS 203
 * section 7.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/mlkem.h>

#define NR(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_EK ML_KEM_1024_PUBLIC_KEY_SIZE
#define MAX_DK ML_KEM_1024_PRIVATE_KEY_SIZE
#define MAX_CT ML_KEM_1024_CIPHERTEXT_SIZE

struct level {
	unsigned int k;
	unsigned int ek, dk, ct;
	int (*keygen)(u8 *, u8 *, const u8 *);
	int (*encaps)(u8 *, u8 *, const u8 *, const u8 *);
	int (*decaps)(u8 *, const u8 *, const u8 *);
};

static const struct level levels[] = {
	{ 512, ML_KEM_512_PUBLIC_KEY_SIZE, ML_KEM_512_PRIVATE_KEY_SIZE,
	  ML_KEM_512_CIPHERTEXT_SIZE,
	  ml_kem_512_keygen, ml_kem_512_encaps, ml_kem_512_decaps },
	{ 768, ML_KEM_768_PUBLIC_KEY_SIZE, ML_KEM_768_PRIVATE_KEY_SIZE,
	  ML_KEM_768_CIPHERTEXT_SIZE,
	  ml_kem_768_keygen, ml_kem_768_encaps, ml_kem_768_decaps },
	{ 1024, ML_KEM_1024_PUBLIC_KEY_SIZE, ML_KEM_1024_PRIVATE_KEY_SIZE,
	  ML_KEM_1024_CIPHERTEXT_SIZE,
	  ml_kem_1024_keygen, ml_kem_1024_encaps, ml_kem_1024_decaps },
};

/* count = 0 of each aws-lc file */
static const struct {
	unsigned int k;
	const char *d_z, *m, *ss;
} first[] = {
	{ 512,
	  "6dbbc4375136df3b07f7c70e639e223e177e7fd53b161b3f4d57791794f12624"
	  "f696484048ec21f96cf50a56d0759c448f3779752f0383d37449690694cf7a68",
	  "20a7b7e10f70496cc38220b944def699bf14d14e55cf4c90a12c1b33fc80ffff",
	  "2b5c52ee72946331983ba050be0f435055c0547901e03559b356517889ea27c5" },
	{ 768,
	  "6dbbc4375136df3b07f7c70e639e223e177e7fd53b161b3f4d57791794f12624"
	  "f696484048ec21f96cf50a56d0759c448f3779752f0383d37449690694cf7a68",
	  "20a7b7e10f70496cc38220b944def699bf14d14e55cf4c90a12c1b33fc80ffff",
	  "b408d5d115713f0a93047dbbea832e4340787686d59a9a2d106bd662ba0aa035" },
	{ 1024,
	  "6dbbc4375136df3b07f7c70e639e223e177e7fd53b161b3f4d57791794f12624"
	  "f696484048ec21f96cf50a56d0759c448f3779752f0383d37449690694cf7a68",
	  "20a7b7e10f70496cc38220b944def699bf14d14e55cf4c90a12c1b33fc80ffff",
	  "23f211b84a6ee20c8c29f6e5314c91b414e940513d380add17bd724ab3a13a52" },
};

static unsigned int nibble(char c)
{
	if (c >= '0' && c <= '9')
		return (unsigned int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return (unsigned int)(c - 'a' + 10);
	return (unsigned int)(c - 'A' + 10);
}

static size_t unhex(u8 *out, const char *hex, size_t max)
{
	size_t n = 0;

	while (hex[0] && hex[1] && n < max) {
		out[n++] = (u8)(nibble(hex[0]) << 4 | nibble(hex[1]));
		hex += 2;
	}
	return n;
}

static const struct level *level_of(unsigned int k)
{
	unsigned int i;

	for (i = 0; i < NR(levels); i++)
		if (levels[i].k == k)
			return &levels[i];
	return NULL;
}

static void
test_first_vector(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(first); i++) {
		const struct level *l = level_of(first[i].k);
		u8 seed[64], m[32], want[32], ss[32], back[32];
		u8 ek[MAX_EK], dk[MAX_DK], ct[MAX_CT];

		assert_non_null(l);
		assert_int_equal(unhex(seed, first[i].d_z, 64), 64);
		assert_int_equal(unhex(m, first[i].m, 32), 32);
		assert_int_equal(unhex(want, first[i].ss, 32), 32);
		assert_int_equal(l->keygen(ek, dk, seed), 0);
		assert_int_equal(l->encaps(ct, ss, ek, m), 0);
		assert_memory_equal(ss, want, 32);
		assert_int_equal(l->decaps(back, ct, dk), 0);
		assert_memory_equal(back, want, 32);
	}
}

/* every vector of every file, when the build can see the vendored tree */
static void
test_kat_files(void **state)
{
#ifdef MLKEM_KAT_DIR
	static char line[2 * MAX_DK + 64];
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(levels); i++) {
		const struct level *l = &levels[i];
		u8 seed[64], m[32], ss[32], got_ss[32];
		u8 ek[MAX_EK], dk[MAX_DK], ct[MAX_CT];
		u8 got_ek[MAX_EK], got_dk[MAX_DK], got_ct[MAX_CT];
		unsigned int have = 0, vectors = 0;
		char path[512];
		FILE *f;

		snprintf(path, sizeof(path), "%s/mlkem%u.txt", MLKEM_KAT_DIR,
		         l->k);
		f = fopen(path, "r");
		if (!f) {
			print_message("no %s, the first vectors only\n", path);
			skip();
		}
		while (fgets(line, sizeof(line), f)) {
			char *v = strstr(line, " = ");

			if (!v)
				continue;
			v += 3;
			v[strcspn(v, "\r\n")] = 0;
#define FIELD(name, buf, len, bit) 			if (!strncmp(line, name " ", sizeof(name))) { 				assert_int_equal(unhex(buf, v, sizeof(buf)), len); 				have |= bit; 			}
			FIELD("keypair_coins", seed, 64, 1)
			FIELD("pk", ek, l->ek, 2)
			FIELD("sk", dk, l->dk, 4)
			FIELD("encap_coins", m, 32, 8)
			FIELD("ct", ct, l->ct, 16)
			FIELD("ss", ss, 32, 32)
#undef FIELD
			if (have != 63)
				continue;
			have = 0;
			vectors++;
			assert_int_equal(l->keygen(got_ek, got_dk, seed), 0);
			assert_memory_equal(got_ek, ek, l->ek);
			assert_memory_equal(got_dk, dk, l->dk);
			assert_int_equal(l->encaps(got_ct, got_ss, ek, m), 0);
			assert_memory_equal(got_ct, ct, l->ct);
			assert_memory_equal(got_ss, ss, 32);
			assert_int_equal(l->decaps(got_ss, ct, dk), 0);
			assert_memory_equal(got_ss, ss, 32);
		}
		fclose(f);
		assert_int_not_equal(vectors, 0);
		print_message("ML-KEM-%u: %u vectors\n", l->k, vectors);
	}
#else
	(void)state;
	skip();
#endif
}

static void
test_implicit_rejection(void **state)
{
	unsigned int i, at;

	(void)state;
	for (i = 0; i < NR(levels); i++) {
		const struct level *l = &levels[i];
		u8 seed[64], m[32], ss[32], bad[32], again[32];
		u8 ek[MAX_EK], dk[MAX_DK], ct[MAX_CT];

		memset(seed, 0x5a, sizeof(seed));
		memset(m, 0xa5, sizeof(m));
		assert_int_equal(l->keygen(ek, dk, seed), 0);
		assert_int_equal(l->encaps(ct, ss, ek, m), 0);
		/* the first byte, one in the middle, one near the end */
		for (at = 0; at < l->ct; at += l->ct / 2 - 1) {
			ct[at] ^= 1;
			assert_int_equal(l->decaps(bad, ct, dk), 0);
			assert_int_equal(l->decaps(again, ct, dk), 0);
			assert_memory_not_equal(bad, ss, 32);
			assert_memory_equal(bad, again, 32);
			ct[at] ^= 1;
		}
		/* a different z (seed[32..63]) changes only the rejection key */
		seed[63] ^= 1;
		assert_int_equal(l->keygen(ek, dk, seed), 0);
		assert_int_equal(l->decaps(again, ct, dk), 0);
		assert_memory_equal(again, ss, 32);
	}
}

static void
test_input_checks(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(levels); i++) {
		const struct level *l = &levels[i];
		u8 seed[64], m[32], ss[32];
		u8 ek[MAX_EK], dk[MAX_DK], ct[MAX_CT];

		memset(seed, 0x11, sizeof(seed));
		memset(m, 0x22, sizeof(m));
		assert_int_equal(l->keygen(ek, dk, seed), 0);

		/* 7.2: a coefficient of ek that is not reduced mod q (all ones
		 * in the first 12 bits: 4095) */
		ek[0] = 0xff;
		ek[1] |= 0x0f;
		assert_int_not_equal(l->encaps(ct, ss, ek, m), 0);
		assert_int_equal(l->keygen(ek, dk, seed), 0);
		assert_int_equal(l->encaps(ct, ss, ek, m), 0);

		/* 7.3: H(ek) stored in dk no longer matching ek */
		dk[l->dk - 64] ^= 1;
		assert_int_not_equal(l->decaps(ss, ct, dk), 0);
	}
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_first_vector),
		cmocka_unit_test(test_kat_files),
		cmocka_unit_test(test_implicit_rejection),
		cmocka_unit_test(test_input_checks),
	};

	print_message("ML-KEM: %s\n", ml_kem_impl_desc);
	return cmocka_run_group_tests_name("mlkem", tests, NULL, NULL);
}
