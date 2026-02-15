/*
 * Regression tests for the HPACK decoder (modules/transform/hpack.h), RFC 7541.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <modules/transform/hpack.h>

/* off by default: a build without it has the decoder compiled into this test */
#ifndef CONFIG_CRYPTO_TRANSFORM_HPACK
#include "../../../../../modules/transform/hpack/hpack.c"
#endif

#define CAP 4096u

static struct hpack_scratch scratch;

static void *
grow(void *arg, void *mem, size_t old, size_t len)
{
	(void)arg; (void)old;
	return realloc(mem, len);
}

static int
decode(struct hpack *h, const void *p, unsigned int len)
{
	return hpack_decode(h, &scratch, p, len, NULL, NULL);
}

/* ---- helpers ----------------------------------------------------------- */

/* the fields of one block, "name: value\n" each */
static char seen[8192];
static unsigned int seen_len;

static int
collect(void *ctx, const struct hpack_field *f)
{
	unsigned int need = f->name_len + f->value_len + 3;

	(void)ctx;
	assert_true(seen_len + need < sizeof(seen));
	memcpy(seen + seen_len, f->name, f->name_len);
	memcpy(seen + seen_len + f->name_len, ": ", 2);
	memcpy(seen + seen_len + f->name_len + 2, f->value, f->value_len);
	seen_len += need;
	seen[seen_len - 1] = '\n';
	return 0;
}

static unsigned int
unhex(u8 *out, const char *hex)
{
	static const char digits[] = "0123456789abcdef";
	unsigned int n = 0;

	for (; hex[0]; hex += 2)
		out[n++] = (u8)((strchr(digits, hex[0]) - digits) << 4 |
		                (strchr(digits, hex[1]) - digits));
	return n;
}

static u64 rnd_state;

static u32
rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return (u32)(rnd_state >> 16);
}

/*
 * Some of |seeds| run together and then damaged, in an allocation of exactly
 * the length, so that a sanitizer sees a read past the end.
 */
static u8 *
damaged(const char *const *seeds, unsigned int nr, unsigned int *len)
{
	u8 tmp[1024], *p;
	unsigned int n = 0, i;

	for (i = 1 + rnd() % 3; i--; )
		n += unhex(tmp + n, seeds[rnd() % nr]);
	for (i = rnd() % 5; i-- && n; ) {
		unsigned int at = rnd() % n;

		switch (rnd() % 3) {
		case 0: tmp[at] = (u8)rnd(); break;
		case 1: tmp[at] ^= (u8)(1u << (rnd() % 8)); break;
		case 2: n = at; break;
		}
	}
	p = malloc(n ? n : 1);
	assert_non_null(p);
	memcpy(p, tmp, n);
	*len = n;
	return p;
}

/* every live entry can be read and they add up to what is in use */
static void
check_table(const struct hpack *t)
{
	unsigned int i, used = 0;
	volatile u8 sum = 0;
	struct hpack_field f;

	assert_true(hpack_used(t) <= hpack_capacity(t));
	for (i = 0; i < hpack_entries(t); i++) {
		unsigned int j;

		assert_int_equal(hpack_entry(t, i, &f), 0);
		for (j = 0; j < f.name_len; j++)
			sum ^= f.name[j];
		for (j = 0; j < f.value_len; j++)
			sum ^= f.value[j];
		used += f.name_len + f.value_len + 32;
	}
	assert_int_equal(used, hpack_used(t));
	assert_int_not_equal(hpack_entry(t, i, &f), 0);
}

/* ---- RFC 7541 Appendix C ----------------------------------------------- */

struct step {
	const char *hex, *fields;
	unsigned int used, entries;	/* the dynamic table afterwards */
};

/* C.2: one field in each representation */
static const struct step c2[] = {
	{ "400a637573746f6d2d6b65790d637573746f6d2d686561646572",
			"custom-key: custom-header\n",
	  55, 1 },
	{ "040c2f73616d706c652f70617468",
			":path: /sample/path\n",
	  0, 0 },
	{ "100870617373776f726406736563726574",
			"password: secret\n",
	  0, 0 },
	{ "82",
			":method: GET\n",
	  0, 0 },
};

/* C.3 and C.4: requests on one connection, plain and Huffman coded */
static const struct step c3[] = {
	{ "828684410f7777772e6578616d706c652e636f6d",
			":method: GET\n"
			":scheme: http\n"
			":path: /\n"
			":authority: www.example.com\n",
	  57, 1 },
	{ "828684be58086e6f2d6361636865",
			":method: GET\n"
			":scheme: http\n"
			":path: /\n"
			":authority: www.example.com\n"
			"cache-control: no-cache\n",
	  110, 2 },
	{ "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
			":method: GET\n"
			":scheme: https\n"
			":path: /index.html\n"
			":authority: www.example.com\n"
			"custom-key: custom-value\n",
	  164, 3 },
};
static const struct step c4[] = {
	{ "828684418cf1e3c2e5f23a6ba0ab90f4ff",
			":method: GET\n"
			":scheme: http\n"
			":path: /\n"
			":authority: www.example.com\n",
	  57, 1 },
	{ "828684be5886a8eb10649cbf",
			":method: GET\n"
			":scheme: http\n"
			":path: /\n"
			":authority: www.example.com\n"
			"cache-control: no-cache\n",
	  110, 2 },
	{ "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
			":method: GET\n"
			":scheme: https\n"
			":path: /index.html\n"
			":authority: www.example.com\n"
			"custom-key: custom-value\n",
	  164, 3 },
};

/* C.5 and C.6: responses, with a table of 256 bytes that evicts */
static const struct step c5[] = {
	{ "4803333032580770726976617465611d4d6f6e2c203231204f63742032303133"
	  "2032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d70"
	  "6c652e636f6d",
			":status: 302\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:21 GMT\n"
			"location: https://www.example.com\n",
	  222, 4 },
	{ "4803333037c1c0bf",
			":status: 307\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:21 GMT\n"
			"location: https://www.example.com\n",
	  222, 4 },
	{ "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d"
	  "54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f5049"
	  "5541585157454f49553b206d61782d6167653d333630303b2076657273696f6e"
	  "3d31",
			":status: 200\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:22 GMT\n"
			"location: https://www.example.com\n"
			"content-encoding: gzip\n"
			"set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1\n",
	  215, 3 },
};
static const struct step c6[] = {
	{ "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a6"
	  "2d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
			":status: 302\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:21 GMT\n"
			"location: https://www.example.com\n",
	  222, 4 },
	{ "4883640effc1c0bf",
			":status: 307\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:21 GMT\n"
			"location: https://www.example.com\n",
	  222, 4 },
	{ "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab"
	  "77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f"
	  "9587316065c003ed4ee5b1063d5007",
			":status: 200\n"
			"cache-control: private\n"
			"date: Mon, 21 Oct 2013 20:13:22 GMT\n"
			"location: https://www.example.com\n"
			"content-encoding: gzip\n"
			"set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1\n",
	  215, 3 },
};

static void
run_step(struct hpack *h, const struct step *st)
{
	u8 block[256];
	unsigned int len = unhex(block, st->hex);

	seen_len = 0;
	assert_int_equal(hpack_decode(h, &scratch, block, len, collect, NULL),
	                 HPACK_OK);
	assert_int_equal(seen_len, strlen(st->fields));
	assert_memory_equal(seen, st->fields, seen_len);
	assert_int_equal(hpack_used(h), st->used);
	assert_int_equal(hpack_entries(h), st->entries);
	check_table(h);
}

static void
run_steps(const struct step *st, unsigned int nr, unsigned int cap)
{
	u8 *mem = malloc(HPACK_MEM(cap));
	struct hpack h;
	unsigned int i;

	assert_int_equal(hpack_init(&h, mem, cap), 0);
	for (i = 0; i < nr; i++)
		run_step(&h, &st[i]);
	free(mem);
}

#define NR(a) (sizeof(a) / sizeof((a)[0]))

static void
test_rfc7541_examples(void **state)
{
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(c2); i++)
		run_steps(&c2[i], 1, CAP);
	run_steps(c3, NR(c3), CAP);
	run_steps(c4, NR(c4), CAP);
	run_steps(c5, NR(c5), 256);
	run_steps(c6, NR(c6), 256);
}

/* ---- what is refused --------------------------------------------------- */

static int
refuse(void *ctx, const struct hpack_field *f)
{
	(void)ctx; (void)f;
	return 1;
}

static void
test_malformed_blocks(void **state)
{
	static const struct { const char *hex; int rc; } bad[] = {
		{ "80", HPACK_E_INDEX },		/* index 0 */
		{ "be", HPACK_E_INDEX },		/* 62, table empty */
		{ "7e0161", HPACK_E_INDEX },		/* a name from there */
		{ "ff", HPACK_E_TRUNCATED },		/* integer cut off */
		{ "ff80", HPACK_E_TRUNCATED },
		{ "ffffffffffffffffffff7f", HPACK_E_INTEGER },
		{ "40", HPACK_E_TRUNCATED },		/* no name */
		{ "400561", HPACK_E_TRUNCATED },	/* 5 bytes, 1 there */
		{ "400161", HPACK_E_TRUNCATED },	/* no value */
		{ "4001610562", HPACK_E_TRUNCATED },	/* 5 bytes, 1 there */
		{ "00016181ff", HPACK_E_HUFFMAN },	/* 8 bits of padding */
		{ "0001618100", HPACK_E_HUFFMAN },	/* '0', then zero bits */
		{ "00016184ffffffff", HPACK_E_HUFFMAN },	/* EOS */
		{ "3fe21f", HPACK_E_TABLE_SIZE },	/* 4097 of 4096 */
	};
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(bad); i++) {
		u8 *mem = malloc(HPACK_MEM(CAP)), tmp[64], *block;
		unsigned int len = unhex(tmp, bad[i].hex);
		struct hpack h;

		block = malloc(len);
		memcpy(block, tmp, len);
		assert_int_equal(hpack_init(&h, mem, CAP), 0);
		if (decode(&h, block, len) != bad[i].rc)
			fail_msg("%s: not %d", bad[i].hex, bad[i].rc);
		/* the table can no longer be trusted */
		assert_true(hpack_broken(&h));
		free(block);
		free(mem);
	}
}

static void
test_callback_stops(void **state)
{
	static const u8 get = 0x82;
	u8 *mem = malloc(HPACK_MEM(CAP));
	struct hpack h;

	(void)state;
	assert_int_equal(hpack_init(&h, mem, CAP), 0);
	assert_int_equal(hpack_decode(&h, &scratch, &get, 1, refuse, NULL),
	                 HPACK_E_CALLBACK);
	free(mem);
}

/* entries that fill the table to the byte all stay; one more evicts one */
static void
test_exact_fit(void **state)
{
	static const u8 ab[] = { 0x40, 0x01, 'a', 0x01, 'b' };	/* 34 bytes */
	u8 *mem = malloc(HPACK_MEM(68));
	struct hpack h;

	(void)state;
	assert_int_equal(hpack_init(&h, mem, 68), 0);
	assert_int_equal(decode(&h, ab, sizeof(ab)), HPACK_OK);
	assert_int_equal(decode(&h, ab, sizeof(ab)), HPACK_OK);
	assert_int_equal(hpack_entries(&h), 2);
	assert_int_equal(hpack_used(&h), 68);
	assert_int_equal(decode(&h, ab, sizeof(ab)), HPACK_OK);
	assert_int_equal(hpack_entries(&h), 2);
	check_table(&h);
	free(mem);
}

/* RFC 7541 4.4: an entry larger than the table empties it, without error */
static void
test_oversized_entry_empties(void **state)
{
	u8 *mem = malloc(HPACK_MEM(64)), big[4 + 100];
	static const u8 small[] = { 0x40, 0x01, 'a', 0x01, 'b' };
	struct hpack h;

	(void)state;
	big[0] = 0x40; big[1] = 0x01; big[2] = 'n'; big[3] = 100;
	memset(big + 4, 'v', 100);
	assert_int_equal(hpack_init(&h, mem, 64), 0);
	assert_int_equal(decode(&h, small, sizeof(small)), HPACK_OK);
	assert_int_equal(hpack_entries(&h), 1);
	seen_len = 0;
	assert_int_equal(hpack_decode(&h, &scratch, big, sizeof(big), collect,
	                              NULL), HPACK_OK);
	assert_int_equal(seen_len, 1 + 2 + 100 + 1);
	assert_int_equal(hpack_entries(&h), 0);
	check_table(&h);
	free(mem);
}

/* ---- emit -------------------------------------------------------------- */

static struct hpack_field want_field;

static int
same_field(void *ctx, const struct hpack_field *f)
{
	++*(unsigned int *)ctx;
	assert_int_equal(f->name_len, want_field.name_len);
	assert_int_equal(f->value_len, want_field.value_len);
	assert_memory_equal(f->name, want_field.name, f->name_len);
	assert_memory_equal(f->value, want_field.value, f->value_len);
	return 0;
}

/* emitted, then decoded; and refused at every size that is too small */
static void
test_emit_round_trip(void **state)
{
	static const unsigned int flags[] = {
		0, HPACK_F_INCREMENTAL, HPACK_F_NEVER_INDEXED };
	static const struct { const char *name, *value; } fields[] = {
		{ ":method", "GET" }, { ":path", "/x" }, { "x-custom", "" },
		{ "cookie", "a=b; c=d" } };
	u8 all[256], *mem = malloc(HPACK_MEM(CAP)), out[1400];
	unsigned int i, j, opts, size;
	int n;

	(void)state;
	for (i = 0; i < sizeof(all); i++)
		all[i] = (u8)i;
	for (i = 0; i <= NR(fields); i++)
	for (j = 0; j < NR(flags); j++)
	for (opts = 0; opts < 16; opts++) {
		unsigned int count = 0;
		struct hpack h;

		memset(&want_field, 0, sizeof(want_field));
		want_field.flags = flags[j];
		if (i < NR(fields)) {
			want_field.name = (const u8 *)fields[i].name;
			want_field.name_len = strlen(fields[i].name);
			want_field.value = (const u8 *)fields[i].value;
			want_field.value_len = strlen(fields[i].value);
		} else {
			/* every byte value has a Huffman code */
			want_field.name = want_field.value = all;
			want_field.name_len = want_field.value_len = 256;
		}
		n = hpack_emit(out, sizeof(out), &want_field, opts);
		assert_true(n > 0);
		assert_int_equal(hpack_init(&h, mem, CAP), 0);
		assert_int_equal(hpack_decode(&h, &scratch, out,
		                              (unsigned int)n, same_field,
		                              &count), HPACK_OK);
		assert_int_equal(count, 1);
		for (size = 0; size < (unsigned int)n; size++) {
			u8 *exact = malloc(size ? size : 1);

			assert_int_equal(hpack_emit(exact, size, &want_field,
			                            opts), -1);
			free(exact);
		}
	}
	free(mem);
}

/* ---- damaged input ----------------------------------------------------- */

/* any result will do, as long as the table stays consistent */
static void
test_damaged_input(void **state)
{
	static const unsigned int caps[] = { 32, 64, 100, 256, CAP };
	const char *seeds[] = { c2[0].hex, c2[1].hex, c3[0].hex, c3[2].hex,
	                        c4[0].hex, c4[1].hex, c4[2].hex, c5[0].hex,
	                        c6[0].hex, c6[2].hex, "20", "3fe11f" };
	unsigned int round, i, len;

	(void)state;
	rnd_state = 0x9e3779b97f4a7c15ull;
	for (round = 0; round < 20000; round++) {
		unsigned int cap = caps[rnd() % NR(caps)];
		u8 *wire, *exact, *mem;
		struct hpack h = { 0 }, r;
		int size;

		assert_int_equal(hpack_init(&h, malloc(HPACK_MEM(cap)), cap), 0);
		if (rnd() % 3 == 0)
			hpack_growable(&h, grow, NULL);
		if (rnd() % 4 == 0)
			hpack_partial(&h);
		for (i = 0; i < 4 && !hpack_broken(&h); i++) {
			u8 *p = damaged(seeds, NR(seeds), &len);

			if (rnd() % 4 == 0)
				hpack_limit(&h, rnd() % (CAP + 1));
			decode(&h, p, len);
			check_table(&h);
			free(p);
		}

		/* and a damaged snapshot of it */
		wire = malloc(HPACK_WIRE_MAX(hpack_capacity(&h)));
		assert_int_equal(hpack_snapshot(&h, wire,
		                 HPACK_WIRE_MAX(hpack_capacity(&h)), &len), 1);
		for (i = rnd() % 3; i--; )
			wire[rnd() % len] = (u8)rnd();
		if (rnd() % 4 == 0)
			len = rnd() % (len + 1);
		exact = malloc(len ? len : 1);
		memcpy(exact, wire, len);
		size = hpack_wire_size(exact, len);
		if (size >= 0 && size <= 1 << 16) {
			mem = malloc(HPACK_MEM(size));
			if (!hpack_recovery(&r, mem, (unsigned int)size, exact,
			                    len))
				check_table(&r);
			free(mem);
		}
		free(exact);
		free(wire);
		free(h.ent);
	}
}

/* ---- regressions ------------------------------------------------------- */

/* RFC 7541 4.2: a size update belongs at the start of a block */
static void
test_size_update_position(void **state)
{
	static const u8 first[] = { 0x20, 0x82 };   /* update, :method GET */
	static const u8 after[] = { 0x82, 0x20 };
	u8 *mem = malloc(HPACK_MEM(CAP));
	struct hpack h;

	(void)state;
	assert_int_equal(hpack_init(&h, mem, CAP), 0);
	assert_int_equal(decode(&h, first, sizeof(first)), HPACK_OK);
	assert_int_equal(decode(&h, after, sizeof(after)), HPACK_E_TABLE_SIZE);
	free(mem);
}

/* capacity raised past what was allocated so far: still restorable */
static void
test_restore_growable(void **state)
{
	static const u8 update[] = { 0x3f, 0xe1, 0x1f };            /* 4096 */
	static const u8 insert[] = { 0x40, 0x01, 'a', 0x01, 'b' };
	u8 *mem = malloc(HPACK_MEM(64)), *mem2, wire[CAP + 1024];
	u8 big[4 + 100];
	unsigned int len = 0;
	struct hpack h, r;
	int size;

	(void)state;
	assert_int_equal(hpack_init(&h, mem, 64), 0);
	hpack_growable(&h, grow, NULL);
	hpack_limit(&h, CAP);
	assert_int_equal(decode(&h, update, sizeof(update)), HPACK_OK);
	assert_int_equal(decode(&h, insert, sizeof(insert)), HPACK_OK);
	assert_int_equal(hpack_snapshot(&h, wire, sizeof(wire), &len), 1);

	size = hpack_wire_size(wire, len);
	assert_int_equal(size, 64);
	mem2 = malloc(HPACK_MEM(size));
	assert_int_equal(hpack_recovery(&r, mem2, (unsigned int)size, wire, len), 0);
	assert_int_equal(r.cap, CAP);
	assert_int_equal(r.count, 1);

	/* and it grows from there */
	hpack_growable(&r, grow, NULL);
	big[0] = 0x40; big[1] = 0x01; big[2] = 'n'; big[3] = 100;
	memset(big + 4, 'v', 100);
	assert_int_equal(decode(&r, big, sizeof(big)), HPACK_OK);
	assert_int_equal(r.count, 2);

	free(h.ent);
	free(r.ent);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_rfc7541_examples),
		cmocka_unit_test(test_malformed_blocks),
		cmocka_unit_test(test_callback_stops),
		cmocka_unit_test(test_exact_fit),
		cmocka_unit_test(test_oversized_entry_empties),
		cmocka_unit_test(test_emit_round_trip),
		cmocka_unit_test(test_damaged_input),
		cmocka_unit_test(test_size_update_position),
		cmocka_unit_test(test_restore_growable),
	};

	return cmocka_run_group_tests_name("hpack", tests, NULL, NULL);
}
