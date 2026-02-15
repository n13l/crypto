/*
 * Unit tests for the key-exchange groups (crypto/ecc.h), against whichever
 * backends the build selected: what a peer's key_share must be refused for,
 * what a private scalar must be, and that keygen and derive agree. A group
 * with no compute backend in this build is skipped.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include <crypto/ecc.h>

/* ---- curve constants, big-endian ------------------------------------- */

struct curve {
	unsigned int id, felem;
	const char *p, *n, *gx, *gy;
};

static const struct curve p256 = {
	GROUP_SECP256R1, 32,
	"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
	"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
	"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
	"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
};

static const struct curve p384 = {
	GROUP_SECP384R1, 48,
	"ffffffffffffffffffffffffffffffffffffffffffffffff"
	"fffffffffffffffeffffffff0000000000000000ffffffff",
	"ffffffffffffffffffffffffffffffffffffffffffffffff"
	"c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
	"aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98"
	"59f741e082542a385502f25dbf55296c3a545e3872760ab7",
	"3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
	"e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
};

static const struct curve sm2 = {
	GROUP_CURVESM2, 32,
	"fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
	"fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123",
	"32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
	"bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"
};

static unsigned int nibble(char c)
{
	return c <= '9' ? (unsigned int)(c - '0') : (unsigned int)(c - 'a' + 10);
}

static void unhex(u8 *out, const char *hex, unsigned int len)
{
	unsigned int i;

	for (i = 0; i < len; i++)
		out[i] = (u8)(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
}

static void generator(u8 *point, const struct curve *c)
{
	point[0] = 0x04;
	unhex(point + 1, c->gx, c->felem);
	unhex(point + 1 + c->felem, c->gy, c->felem);
}

/* a small scalar, big-endian */
static void small_scalar(u8 *k, unsigned int len, u8 v)
{
	memset(k, 0, len);
	k[len - 1] = v;
}

/* n - v; the low byte of every n here is larger than v */
static void order_minus(u8 *k, const struct curve *c, u8 v)
{
	unhex(k, c->n, c->felem);
	k[c->felem - 1] -= v;
}

static struct group_algorithm *compute_group(unsigned int id)
{
	struct group_algorithm *g = crypto_group_by_id(id);

	if (!g || !g->derive)
		skip();
	return g;
}

/* ---- NIST curves and SM2 --------------------------------------------- */

static void refused(const struct group_algorithm *g, const u8 *priv,
                    const u8 *peer, unsigned int len)
{
	u8 ss[48];

	assert_int_not_equal(g->derive(g, priv, peer, len, ss), 0);
}

static void check_bad_points(const struct curve *c)
{
	const struct group_algorithm *g = compute_group(c->id);
	unsigned int len = 1 + 2 * c->felem, i;
	u8 priv[48], good[97], bad[97], ss[48];

	small_scalar(priv, c->felem, 7);
	generator(good, c);
	assert_int_equal(g->derive(g, priv, good, len, ss), 0);

	/* one bit off the curve, in y then in x */
	memcpy(bad, good, len);
	bad[len - 1] ^= 1;
	refused(g, priv, bad, len);
	memcpy(bad, good, len);
	bad[c->felem] ^= 1;
	refused(g, priv, bad, len);

	/* (0, 0), and (1, 0) on the singular curve y^2 = x^3 - 3x + 2 */
	memset(bad, 0, len);
	bad[0] = 0x04;
	refused(g, priv, bad, len);
	bad[c->felem] = 1;
	refused(g, priv, bad, len);

	/* coordinates that are not field elements */
	memset(bad + 1, 0xff, len - 1);
	refused(g, priv, bad, len);
	memcpy(bad, good, len);
	unhex(bad + 1, c->p, c->felem);
	refused(g, priv, bad, len);
	memcpy(bad, good, len);
	unhex(bad + 1 + c->felem, c->p, c->felem);
	refused(g, priv, bad, len);

	/* encoding */
	for (i = 0; i < 4; i++) {
		static const u8 prefix[4] = { 0x00, 0x02, 0x03, 0x06 };

		memcpy(bad, good, len);
		bad[0] = prefix[i];
		refused(g, priv, bad, len);
	}
	refused(g, priv, good, len - 1);
	refused(g, priv, good, 0);
}

static void check_scalar_range(const struct curve *c)
{
	const struct group_algorithm *g = compute_group(c->id);
	unsigned int len = 1 + 2 * c->felem;
	u8 priv[48], good[97], ss[48];

	generator(good, c);
	small_scalar(priv, c->felem, 0);
	refused(g, priv, good, len);
	unhex(priv, c->n, c->felem);
	refused(g, priv, good, len);
	priv[c->felem - 1]++;
	refused(g, priv, good, len);
	memset(priv, 0xff, c->felem);
	refused(g, priv, good, len);

	/* both ends of [1, n): 1 G and (n - 1) G = -G share their X */
	small_scalar(priv, c->felem, 1);
	assert_int_equal(g->derive(g, priv, good, len, ss), 0);
	assert_memory_equal(ss, good + 1, c->felem);
	order_minus(priv, c, 1);
	assert_int_equal(g->derive(g, priv, good, len, ss), 0);
	assert_memory_equal(ss, good + 1, c->felem);
}

/* k and n - k give the same X, at both short and full scalar lengths */
static void check_negation(const struct curve *c)
{
	const struct group_algorithm *g = compute_group(c->id);
	unsigned int len = 1 + 2 * c->felem;
	u8 priv[48], good[97], a[48], b[48], k;

	generator(good, c);
	for (k = 2; k <= 16; k++) {
		small_scalar(priv, c->felem, k);
		assert_int_equal(g->derive(g, priv, good, len, a), 0);
		order_minus(priv, c, k);
		assert_int_equal(g->derive(g, priv, good, len, b), 0);
		assert_memory_equal(a, b, c->felem);
	}
}

static void check_keygen(const struct curve *c)
{
	const struct group_algorithm *g = compute_group(c->id);
	unsigned int len = 1 + 2 * c->felem, i;
	u8 a[48], A[97], b[48], B[97], x[48], y[48], good[97], n[48];

	generator(good, c);
	unhex(n, c->n, c->felem);
	for (i = 0; i < 8; i++) {
		assert_int_equal(g->keygen(g, a, A), 0);
		assert_int_equal(g->keygen(g, b, B), 0);
		assert_true(memcmp(a, n, c->felem) < 0);
		assert_memory_not_equal(a, b, c->felem);

		assert_int_equal(g->derive(g, a, good, len, x), 0);
		assert_memory_equal(x, A + 1, c->felem);
		assert_int_equal(g->derive(g, a, B, len, x), 0);
		assert_int_equal(g->derive(g, b, A, len, y), 0);
		assert_memory_equal(x, y, c->felem);
	}
}

#define CURVE_TESTS(c) \
	static void test_##c##_bad_points(void **s) \
	{ (void)s; check_bad_points(&c); } \
	static void test_##c##_scalar_range(void **s) \
	{ (void)s; check_scalar_range(&c); } \
	static void test_##c##_negation(void **s) \
	{ (void)s; check_negation(&c); } \
	static void test_##c##_keygen(void **s) \
	{ (void)s; check_keygen(&c); }

CURVE_TESTS(p256)
CURVE_TESTS(p384)
CURVE_TESTS(sm2)

/* ---- X25519 ----------------------------------------------------------- */

/* u coordinates of small order, plain and non-canonical */
static const char *const x25519_low_order[] = {
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};

static void test_x25519_low_order(void **state)
{
	const struct group_algorithm *g = compute_group(GROUP_X25519);
	u8 priv[32], pub[32], peer[32], ss[32];
	unsigned int i;

	(void)state;
	assert_int_equal(g->keygen(g, priv, pub), 0);
	for (i = 0; i < sizeof(x25519_low_order) / sizeof(char *); i++) {
		unhex(peer, x25519_low_order[i], 32);
		refused(g, priv, peer, 32);
	}
	refused(g, priv, pub, 31);
	assert_int_equal(g->derive(g, priv, pub, 32, ss), 0);
}

/* ---- x86_64: the baseline assembly agrees with the dispatched one ----- */

#ifdef CONFIG_CRYPTO_GROUP_X25519_AWS_X86_64
extern void curve25519_x25519_byte_alt(u8 res[32], const u8 scalar[32],
                                       const u8 point[32]);
extern void curve25519_x25519base_byte_alt(u8 res[32], const u8 scalar[32]);

static void test_x25519_baseline_asm(void **state)
{
	const struct group_algorithm *g = compute_group(GROUP_X25519);
	u8 a[32], A[32], b[32], B[32], x[32], y[32];
	unsigned int i;

	(void)state;
	for (i = 0; i < 16; i++) {
		assert_int_equal(g->keygen(g, a, A), 0);
		assert_int_equal(g->keygen(g, b, B), 0);
		curve25519_x25519base_byte_alt(x, a);
		assert_memory_equal(x, A, 32);
		assert_int_equal(g->derive(g, a, B, 32, x), 0);
		curve25519_x25519_byte_alt(y, a, B);
		assert_memory_equal(x, y, 32);
	}
}
#endif

#if defined(CONFIG_CRYPTO_GROUP_SECP256R1_AWS_X86_64) || \
    defined(CONFIG_CRYPTO_GROUP_SECP384R1_AWS_X86_64)
static void to_limbs(u64 *l, const u8 *be, unsigned int n)
{
	unsigned int i;

	memset(l, 0, n * 8);
	for (i = 0; i < n * 8; i++)
		l[i / 8] |= (u64)be[n * 8 - 1 - i] << (8 * (i % 8));
}
#endif

#ifdef CONFIG_CRYPTO_GROUP_SECP256R1_AWS_X86_64
extern void p256_scalarmul_alt(u64 res[8], const u64 scalar[4],
                               const u64 point[8]);

static void test_p256_baseline_asm(void **state)
{
	const struct group_algorithm *g = compute_group(GROUP_SECP256R1);
	u8 a[32], A[65], good[65];
	u64 k[4], point[8], res[8], want[8];
	unsigned int i;

	(void)state;
	generator(good, &p256);
	to_limbs(point, good + 1, 4);
	to_limbs(point + 4, good + 33, 4);
	for (i = 0; i < 8; i++) {
		assert_int_equal(g->keygen(g, a, A), 0);
		to_limbs(k, a, 4);
		p256_scalarmul_alt(res, k, point);
		to_limbs(want, A + 1, 4);
		to_limbs(want + 4, A + 33, 4);
		assert_memory_equal(res, want, sizeof(res));
	}
}
#endif

#ifdef CONFIG_CRYPTO_GROUP_SECP384R1_AWS_X86_64
extern void bignum_tomont_p384(u64 z[6], const u64 x[6]);
extern void bignum_tomont_p384_alt(u64 z[6], const u64 x[6]);
extern void bignum_demont_p384_alt(u64 z[6], const u64 x[6]);
extern void bignum_montmul_p384_alt(u64 z[6], const u64 x[6], const u64 y[6]);
extern void p384_montjscalarmul_alt(u64 res[18], const u64 scalar[6],
                                    const u64 point[18]);
extern void bignum_montinv_p384(u64 z[6], const u64 x[6]);

static void test_p384_baseline_asm(void **state)
{
	const struct group_algorithm *g = compute_group(GROUP_SECP384R1);
	static const u64 one[6] = { 1 };
	u8 a[48], A[97], good[97];
	u64 k[6], t[6], pj[18], res[18], zi[6], zi2[6], m[6], x[6], want[6];
	unsigned int i;

	(void)state;
	generator(good, &p384);
	to_limbs(t, good + 1, 6);
	bignum_tomont_p384_alt(pj, t);
	to_limbs(t, good + 49, 6);
	bignum_tomont_p384_alt(pj + 6, t);
	bignum_tomont_p384_alt(pj + 12, one);
	for (i = 0; i < 8; i++) {
		assert_int_equal(g->keygen(g, a, A), 0);
		to_limbs(k, a, 6);
		p384_montjscalarmul_alt(res, k, pj);
		bignum_montinv_p384(zi, res + 12);
		bignum_montmul_p384_alt(zi2, zi, zi);
		bignum_montmul_p384_alt(m, res, zi2);
		bignum_demont_p384_alt(x, m);
		to_limbs(want, A + 1, 6);
		assert_memory_equal(x, want, sizeof(x));
	}
}
#endif

/* ---- the registry ------------------------------------------------------ */

static int fake_derive(const struct group_algorithm *g, const u8 *priv,
                       const u8 *peer, unsigned int peer_len, u8 *ss)
{
	(void)g; (void)priv; (void)peer; (void)peer_len; (void)ss;
	return 0;
}

/* a computing entry survives an identification-only one, in either order */
static void test_registry_keeps_compute(void **state)
{
	static struct group_algorithm meta_a = { .id = 0xfe00, .name = "a" };
	static struct group_algorithm comp_a = { .id = 0xfe00, .name = "a",
	                                         .derive = fake_derive };
	static struct group_algorithm comp_b = { .id = 0xfe01, .name = "b",
	                                         .derive = fake_derive };
	static struct group_algorithm meta_b = { .id = 0xfe01, .name = "b" };

	(void)state;
	crypto_group_register(&meta_a);
	crypto_group_register(&comp_a);
	assert_ptr_equal(crypto_group_by_id(0xfe00), &comp_a);
	crypto_group_register(&comp_b);
	crypto_group_register(&meta_b);
	assert_ptr_equal(crypto_group_by_id(0xfe01), &comp_b);
}

/* ---- the ML-KEM hybrids ---------------------------------------------- */

/*
 * The exchange as TLS 1.3 runs it - client keygen, server encaps over the
 * client's share, client derive over the server's - and what each step must
 * refuse. Of a changed ciphertext only the ML-KEM half of the secret changes:
 * decapsulation answers it with the implicit-rejection key, not an error.
 */
struct hybrid_case {
	unsigned int id, pub, resp, sslen;
	unsigned int ec_pub, ec_ss;	/* the curve's share and secret */
	unsigned int kem_first;		/* X25519MLKEM768's order */
};

static void check_hybrid(const struct hybrid_case *c)
{
	const struct group_algorithm *g = compute_group(c->id);
	static u8 priv[3216], cpub[1665], spub[1665];
	u8 ss_c[80], ss_s[80], again[80], save[2];
	/* where the ML-KEM parts start: ek, ct, K */
	unsigned int ek = c->kem_first ? 0 : c->ec_pub;
	unsigned int ct = c->kem_first ? 0 : c->ec_pub;
	unsigned int k = c->kem_first ? 0 : c->ec_ss;
	unsigned int e = c->kem_first ? 32 : 0;

	assert_int_equal(g->category, GROUP_CAT_HYBRID);
	assert_int_equal(g->public_key_size, c->pub);
	assert_int_equal(crypto_group_response_size(g), c->resp);
	assert_int_equal(g->shared_secret_size, c->sslen);
	assert_true(g->private_key_size <= sizeof(priv));
	assert_non_null(g->encaps);

	assert_int_equal(g->keygen(g, priv, cpub), 0);
	assert_int_equal(crypto_group_encaps(g, cpub, c->pub, spub, ss_s), 0);
	assert_int_equal(g->derive(g, priv, spub, c->resp, ss_c), 0);
	assert_memory_equal(ss_c, ss_s, c->sslen);

	/* a share a byte short */
	assert_int_not_equal(g->derive(g, priv, spub, c->resp - 1, again), 0);
	assert_int_not_equal(crypto_group_encaps(g, cpub, c->pub - 1, spub,
	                                         again), 0);

	/* a ciphertext byte: the ML-KEM half alone changes, and the same way
	 * every time */
	spub[ct + 100] ^= 1;
	assert_int_equal(g->derive(g, priv, spub, c->resp, again), 0);
	assert_memory_not_equal(again + k, ss_s + k, 32);
	assert_memory_equal(again + e, ss_s + e, c->ec_ss);
	assert_int_equal(g->derive(g, priv, spub, c->resp, ss_c), 0);
	assert_memory_equal(again, ss_c, c->sslen);
	spub[ct + 100] ^= 1;

	/* the client's ek with a coefficient out of range (FIPS 203 7.2) */
	save[0] = cpub[ek];
	save[1] = cpub[ek + 1];
	cpub[ek] = 0xff;
	cpub[ek + 1] |= 0x0f;
	assert_int_not_equal(crypto_group_encaps(g, cpub, c->pub, spub, again),
	                     0);
	cpub[ek] = save[0];
	cpub[ek + 1] = save[1];
	assert_int_equal(crypto_group_encaps(g, cpub, c->pub, spub, ss_s), 0);
	assert_int_equal(g->derive(g, priv, spub, c->resp, ss_c), 0);
	assert_memory_equal(ss_c, ss_s, c->sslen);
}

static void test_x25519mlkem768(void **state)
{
	static const struct hybrid_case c = {
		GROUP_X25519MLKEM768, 1216, 1120, 64, 32, 32, 1 };

	(void)state;
	check_hybrid(&c);
}

static void test_secp256r1mlkem768(void **state)
{
	static const struct hybrid_case c = {
		GROUP_SECP256R1MLKEM768, 1249, 1153, 64, 65, 32, 0 };

	(void)state;
	check_hybrid(&c);
}

static void test_secp384r1mlkem1024(void **state)
{
	static const struct hybrid_case c = {
		GROUP_SECP384R1MLKEM1024, 1665, 1665, 80, 97, 48, 0 };

	(void)state;
	check_hybrid(&c);
}

/* a Diffie-Hellman group answers through keygen + derive */
static void test_dh_encaps(void **state)
{
	const struct group_algorithm *g = compute_group(GROUP_X25519);
	u8 priv[32], cpub[32], spub[32], ss_s[32], ss_c[32];

	(void)state;
	assert_null(g->encaps);
	assert_int_equal(crypto_group_response_size(g), 32);
	assert_int_equal(g->keygen(g, priv, cpub), 0);
	assert_int_equal(crypto_group_encaps(g, cpub, 32, spub, ss_s), 0);
	assert_int_equal(g->derive(g, priv, spub, 32, ss_c), 0);
	assert_memory_equal(ss_c, ss_s, 32);
}

#ifdef CONFIG_CRYPTO_GROUP_SM2
static void test_sm2_computes_when_configured(void **state)
{
	struct group_algorithm *g = crypto_group_by_id(GROUP_CURVESM2);

	(void)state;
	assert_non_null(g);
	assert_non_null(g->derive);
	assert_non_null(g->keygen);
}
#endif

int
main(void)
{
#define CURVE_CASES(c) \
	cmocka_unit_test(test_##c##_bad_points), \
	cmocka_unit_test(test_##c##_scalar_range), \
	cmocka_unit_test(test_##c##_negation), \
	cmocka_unit_test(test_##c##_keygen)

	const struct CMUnitTest tests[] = {
		CURVE_CASES(p256),
		CURVE_CASES(p384),
		CURVE_CASES(sm2),
		cmocka_unit_test(test_x25519_low_order),
#ifdef CONFIG_CRYPTO_GROUP_X25519_AWS_X86_64
		cmocka_unit_test(test_x25519_baseline_asm),
#endif
#ifdef CONFIG_CRYPTO_GROUP_SECP256R1_AWS_X86_64
		cmocka_unit_test(test_p256_baseline_asm),
#endif
#ifdef CONFIG_CRYPTO_GROUP_SECP384R1_AWS_X86_64
		cmocka_unit_test(test_p384_baseline_asm),
#endif
		cmocka_unit_test(test_registry_keeps_compute),
		cmocka_unit_test(test_x25519mlkem768),
		cmocka_unit_test(test_secp256r1mlkem768),
		cmocka_unit_test(test_secp384r1mlkem1024),
		cmocka_unit_test(test_dh_encaps),
#ifdef CONFIG_CRYPTO_GROUP_SM2
		cmocka_unit_test(test_sm2_computes_when_configured),
#endif
	};

	return cmocka_run_group_tests_name("group", tests, NULL, NULL);
}
