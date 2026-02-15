/*
 * Regression tests for the QPACK decoder (modules/transform/qpack.h), RFC 9204.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <modules/transform/qpack.h>

/* off by default: a build without it has the decoder compiled into this test */
#ifndef CONFIG_CRYPTO_TRANSFORM_QPACK
#include "../../../../../modules/transform/qpack/qpack.c"
#endif

#define CAP 4096u

static struct qpack_scratch scratch;

static void *
grow(void *arg, void *mem, size_t old, size_t len)
{
	(void)arg; (void)old;
	return realloc(mem, len);
}

static void
ins_ok(struct qpack *q, const void *p, unsigned int len)
{
	unsigned int taken = 0;

	assert_int_equal(qpack_ins(q, &scratch, p, len, &taken), QPACK_OK);
	assert_int_equal(taken, len);
}

/* Set Dynamic Table Capacity 4096, and Insert With Literal Name a: b */
static const u8 set_cap[] = { 0x3f, 0xe1, 0x1f };
static const u8 ins_ab[] = { 0x41, 'a', 0x01, 'b' };

static int
decode(struct qpack *q, const void *p, unsigned int len)
{
	return qpack_decode(q, &scratch, p, len, NULL, NULL);
}

/* ---- helpers ----------------------------------------------------------- */

/* the fields of one block, "name: value\n" each */
static char seen[8192];
static unsigned int seen_len;

static int
collect(void *ctx, const struct qpack_field *f)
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
check_table(const struct qpack *t)
{
	unsigned int i, used = 0;
	volatile u8 sum = 0;
	struct qpack_field f;

	assert_true(qpack_used(t) <= qpack_capacity(t));
	for (i = 0; i < qpack_entries(t); i++) {
		unsigned int j;

		assert_int_equal(qpack_entry(t, i, &f), 0);
		for (j = 0; j < f.name_len; j++)
			sum ^= f.name[j];
		for (j = 0; j < f.value_len; j++)
			sum ^= f.value[j];
		used += f.name_len + f.value_len + 32;
	}
	assert_int_equal(used, qpack_used(t));
	assert_int_not_equal(qpack_entry(t, i, &f), 0);
}

/* ---- RFC 9204 Appendix B ----------------------------------------------- */

#define NR(a) (sizeof(a) / sizeof((a)[0]))

/* the instructions of B.2 to B.5 */
#define B2_INS	"3fbd01c00f7777772e6578616d706c652e636f6d" \
		"c10c2f73616d706c652f70617468"
#define B3_INS	"4a637573746f6d2d6b65790c637573746f6d2d76616c7565"
#define B4_INS	"02"
#define B5_INS	"810d637573746f6d2d76616c756532"
/* the field sections of B.1, B.2 and B.4 */
#define B1_SEC	"0000510b2f696e6465782e68746d6c"
#define B2_SEC	"03811011"
#define B4_SEC	"050080c181"

static void
ins_hex(struct qpack *q, const char *hex, unsigned int used,
        unsigned int entries)
{
	u8 buf[128];

	ins_ok(q, buf, unhex(buf, hex));
	assert_int_equal(qpack_used(q), used);
	assert_int_equal(qpack_entries(q), entries);
	check_table(q);
}

static void
section(struct qpack *q, const char *hex, const char *fields)
{
	u8 buf[128];
	unsigned int len = unhex(buf, hex);

	seen_len = 0;
	assert_int_equal(qpack_decode(q, &scratch, buf, len, collect, NULL),
	                 QPACK_OK);
	assert_int_equal(seen_len, strlen(fields));
	assert_memory_equal(seen, fields, seen_len);
}

static void
test_rfc9204_examples(void **state)
{
	static const u8 acks[] = { 0x84, 0x01, 0x48 };	/* B.2, B.3, B.4 */
	u8 *mem = malloc(QPACK_MEM(220)), buf[16];
	unsigned int taken;
	struct qpack q;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, 220, 220), 0);
	section(&q, B1_SEC, ":path: /index.html\n");

	/* the section arrives before what it refers to */
	assert_int_equal(qpack_decode(&q, &scratch, buf, unhex(buf, B2_SEC),
	                              NULL, NULL), QPACK_E_BLOCKED);
	ins_hex(&q, B2_INS, 106, 2);
	section(&q, B2_SEC, ":authority: www.example.com\n"
	                    ":path: /sample/path\n");
	ins_hex(&q, B3_INS, 160, 3);
	ins_hex(&q, B4_INS, 217, 4);
	section(&q, B4_SEC, ":authority: www.example.com\n:path: /\n"
	                    "custom-key: custom-value\n");
	ins_hex(&q, B5_INS, 215, 4);
	assert_int_equal(qpack_inserted(&q), 5);

	/* B.2's section refers to entry 0, which B.5 evicted */
	assert_int_equal(qpack_decode(&q, &scratch, buf, unhex(buf, B2_SEC),
	                              NULL, NULL), QPACK_E_EVICTED);

	assert_int_equal(qpack_ack(&q, acks, sizeof(acks), &taken), QPACK_OK);
	assert_int_equal(taken, sizeof(acks));
	free(mem);
}

/* instructions arrive in whatever pieces the stream delivers */
static void
test_instructions_in_pieces(void **state)
{
	u8 *mem = malloc(QPACK_MEM(220)), buf[128];
	unsigned int len, at = 0, end, taken;
	struct qpack q;

	(void)state;
	len = unhex(buf, B2_INS B3_INS B4_INS B5_INS);
	assert_int_equal(qpack_init(&q, mem, 220, 220), 0);
	for (end = 0; end <= len; end++) {
		u8 *exact = malloc(end - at ? end - at : 1);

		memcpy(exact, buf + at, end - at);
		assert_int_equal(qpack_ins(&q, &scratch, exact, end - at,
		                           &taken), QPACK_OK);
		at += taken;
		free(exact);
	}
	assert_int_equal(at, len);
	assert_int_equal(qpack_used(&q), 215);
	assert_int_equal(qpack_entries(&q), 4);
	free(mem);
}

/* ---- what is refused --------------------------------------------------- */

static void
test_malformed_sections(void **state)
{
	static const struct { const char *hex; int rc; } bad[] = {
		{ "", QPACK_E_TRUNCATED },
		{ "00", QPACK_E_TRUNCATED },		/* half a prefix */
		{ "0000ff24", QPACK_E_INDEX },		/* static 99 of 0..98 */
		{ "0000ff", QPACK_E_TRUNCATED },
		{ "0000ffffffffffffffffffff7f", QPACK_E_INTEGER },
		{ "0000510b2f", QPACK_E_TRUNCATED },	/* 11 bytes, 1 there */
		{ "00005181ff", QPACK_E_HUFFMAN },	/* 8 bits of padding */
		{ "00005184ffffffff", QPACK_E_HUFFMAN },	/* EOS */
		{ "ff7f00", QPACK_E_PREFIX },		/* no such count */
	};
	unsigned int i;

	(void)state;
	for (i = 0; i < NR(bad); i++) {
		u8 *mem = malloc(QPACK_MEM(CAP)), tmp[64], *block;
		unsigned int len = unhex(tmp, bad[i].hex);
		struct qpack q;

		block = malloc(len ? len : 1);
		memcpy(block, tmp, len);
		assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
		if (decode(&q, block, len) != bad[i].rc)
			fail_msg("\"%s\": not %d", bad[i].hex, bad[i].rc);
		free(block);
		free(mem);
	}
}

static void
test_malformed_instructions(void **state)
{
	static const struct { const char *hex; int rc; } bad[] = {
		{ "3fe21f", QPACK_E_CAPACITY },		/* 4097 of 4096 */
		{ "00", QPACK_E_INDEX },		/* duplicate nothing */
		{ "800161", QPACK_E_INDEX },		/* a name from there */
		{ "ff240161", QPACK_E_INDEX },		/* static name 99 */
		{ "61ff0161", QPACK_E_HUFFMAN },	/* 8 bits of padding */
	};
	unsigned int i, taken;

	(void)state;
	for (i = 0; i < NR(bad); i++) {
		u8 *mem = malloc(QPACK_MEM(CAP)), buf[64];
		struct qpack q;

		assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
		if (qpack_ins(&q, &scratch, buf, unhex(buf, bad[i].hex),
		              &taken) != bad[i].rc)
			fail_msg("%s: not %d", bad[i].hex, bad[i].rc);
		assert_true(qpack_broken(&q));
		free(mem);
	}
}

/* ---- emit -------------------------------------------------------------- */

static struct qpack_field want_field;

static int
same_field(void *ctx, const struct qpack_field *f)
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
	static const struct { const char *name, *value; } fields[] = {
		{ ":method", "GET" }, { ":path", "/x" }, { "x-custom", "" },
		{ "cookie", "a=b; c=d" } };
	u8 all[256], *mem = malloc(QPACK_MEM(CAP)), out[1400];
	unsigned int i, never, opts, size;
	int n, pre;

	(void)state;
	for (i = 0; i < sizeof(all); i++)
		all[i] = (u8)i;
	pre = qpack_emit_prefix(out, sizeof(out), 0, 0);
	assert_int_equal(pre, 2);
	for (i = 0; i <= NR(fields); i++)
	for (never = 0; never < 2; never++)
	for (opts = 0; opts < 8; opts++) {
		unsigned int count = 0;
		struct qpack q;

		memset(&want_field, 0, sizeof(want_field));
		want_field.flags = never ? QPACK_F_NEVER_INDEXED : 0;
		if (i < NR(fields)) {
			want_field.name = (const u8 *)fields[i].name;
			want_field.name_len = strlen(fields[i].name);
			want_field.value = (const u8 *)fields[i].value;
			want_field.value_len = strlen(fields[i].value);
		} else {
			want_field.name = want_field.value = all;
			want_field.name_len = want_field.value_len = 256;
		}
		n = qpack_emit(out + pre, sizeof(out) - pre, &want_field, 0,
		               opts);
		assert_true(n > 0);
		assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
		assert_int_equal(qpack_decode(&q, &scratch, out,
		                              (unsigned int)(pre + n),
		                              same_field, &count), QPACK_OK);
		assert_int_equal(count, 1);
		for (size = 0; size < (unsigned int)n; size++) {
			u8 *exact = malloc(size ? size : 1);

			assert_int_equal(qpack_emit(exact, size, &want_field,
			                            0, opts), -1);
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
	static const unsigned int caps[] = { 32, 64, 100, 220, CAP };
	static const char *const ins[] = { B2_INS, B3_INS, B4_INS, B5_INS,
	                                   "3fe11f", "4161" "0162" };
	static const char *const sec[] = { B1_SEC, B2_SEC, B4_SEC, "020080" };
	static const char *const ack[] = { "84", "01", "48" };
	unsigned int round, i, len, taken;

	(void)state;
	rnd_state = 0x9e3779b97f4a7c15ull;
	for (round = 0; round < 20000; round++) {
		unsigned int cap = caps[rnd() % NR(caps)];
		u8 *wire, *exact, *mem, *p;
		struct qpack q, r;
		int size;

		assert_int_equal(qpack_init(&q, malloc(QPACK_MEM(cap)), cap,
		                            rnd() % 2 ? cap : CAP), 0);
		if (rnd() % 3 == 0)
			qpack_growable(&q, grow, NULL);
		if (rnd() % 4 == 0)
			qpack_partial(&q);
		for (i = 0; i < 4; i++) {
			if (rnd() % 4 == 0)
				qpack_limit(&q, rnd() % (CAP + 1));
			p = damaged(ins, NR(ins), &len);
			qpack_ins(&q, &scratch, p, len, &taken);
			assert_true(taken <= len);
			check_table(&q);
			free(p);
			p = damaged(sec, NR(sec), &len);
			decode(&q, p, len);
			free(p);
			p = damaged(ack, NR(ack), &len);
			qpack_ack(&q, p, len, &taken);
			assert_true(taken <= len);
			free(p);
		}

		/* and a damaged snapshot of it */
		wire = malloc(QPACK_WIRE_MAX(qpack_capacity(&q)));
		assert_int_equal(qpack_snapshot(&q, wire,
		                 QPACK_WIRE_MAX(qpack_capacity(&q)), &len), 1);
		for (i = rnd() % 3; i--; )
			wire[rnd() % len] = (u8)rnd();
		if (rnd() % 4 == 0)
			len = rnd() % (len + 1);
		exact = malloc(len ? len : 1);
		memcpy(exact, wire, len);
		size = qpack_wire_size(exact, len);
		if (size >= 0 && size <= 1 << 16) {
			mem = malloc(QPACK_MEM(size));
			if (!qpack_recovery(&r, mem, (unsigned int)size, exact,
			                    len))
				check_table(&r);
			free(mem);
		}
		free(exact);
		free(wire);
		free(q.ent);
	}
}

/* ---- regressions ------------------------------------------------------- */

/* RFC 9204 2.2.3: a dynamic reference at or above the Required Insert Count */
static void
test_reference_above_insert_count(void **state)
{
	static const u8 indexed[] = { 0x00, 0x01, 0x80 };
	static const u8 named[] = { 0x00, 0x01, 0x40, 0x01, 'x' };
	static const u8 good[] = { 0x02, 0x00, 0x80 };
	u8 *mem = malloc(QPACK_MEM(CAP));
	struct qpack q;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
	ins_ok(&q, set_cap, sizeof(set_cap));
	ins_ok(&q, ins_ab, sizeof(ins_ab));

	assert_int_equal(decode(&q, good, sizeof(good)), QPACK_OK);
	assert_int_equal(decode(&q, indexed, sizeof(indexed)), QPACK_E_INDEX);
	assert_int_equal(decode(&q, named, sizeof(named)), QPACK_E_INDEX);
	free(mem);
}

/* the Set Capacity instruction was in the bytes a late joiner missed */
static void
test_join_without_set_capacity(void **state)
{
	u8 *mem = malloc(QPACK_MEM(CAP));
	struct qpack q = { 0 };

	(void)state;
	assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
	qpack_partial(&q);
	ins_ok(&q, ins_ab, sizeof(ins_ab));
	assert_false(qpack_broken(&q));
	assert_int_equal(qpack_entries(&q), 1);
	free(mem);
}

static void
test_endless_huffman_string(void **state)
{
	/* Insert With Literal Name, Huffman coded, name length about 2^32 */
	static const u8 huge[] = { 0x7f, 0xff, 0xff, 0xff, 0xff, 0x0f };
	u8 *mem = malloc(QPACK_MEM(CAP));
	unsigned int taken = 0;
	struct qpack q;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
	ins_ok(&q, set_cap, sizeof(set_cap));
	assert_int_equal(qpack_ins(&q, &scratch, huge, sizeof(huge), &taken),
	                 QPACK_E_SPACE);
	free(mem);
}

static void
test_insert_count_increment(void **state)
{
	static const u8 zero = 0x00, one = 0x01;
	u8 *mem = malloc(QPACK_MEM(CAP));
	unsigned int taken = 0;
	struct qpack q;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
	assert_int_equal(qpack_ack(&q, &one, 1, &taken), QPACK_OK);
	assert_int_equal(qpack_ack(&q, &zero, 1, &taken), QPACK_E_INDEX);
	free(mem);
}

static void
test_emit_prefix(void **state)
{
	u8 *mem = malloc(QPACK_MEM(CAP)), out[16];
	unsigned int i, plen = 0;
	u64 ric = 0, base = 0;
	struct qpack q;
	int n;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, CAP, CAP), 0);
	ins_ok(&q, set_cap, sizeof(set_cap));
	for (i = 0; i < 5; i++)
		ins_ok(&q, ins_ab, sizeof(ins_ab));

	assert_int_equal(qpack_emit_prefix(out, sizeof(out), 5, 5), -1);
	n = qpack_emit_section_prefix(&q, out, sizeof(out), 5, 5);
	assert_true(n > 0);
	assert_int_equal(qpack_section_prefix(&q, out, (unsigned int)n, &ric,
	                                      &base, &plen), QPACK_OK);
	assert_int_equal(ric, 5);
	assert_int_equal(base, 5);
	free(mem);
}

/* capacity raised past what was allocated so far: still restorable */
static void
test_restore_growable(void **state)
{
	u8 *mem = malloc(QPACK_MEM(64)), *mem2, wire[QPACK_WIRE_MAX(CAP)];
	u8 big[3 + 100];
	unsigned int len = 0;
	struct qpack q, r;
	int size;

	(void)state;
	assert_int_equal(qpack_init(&q, mem, 64, CAP), 0);
	qpack_growable(&q, grow, NULL);
	qpack_limit(&q, CAP);
	ins_ok(&q, set_cap, sizeof(set_cap));
	ins_ok(&q, ins_ab, sizeof(ins_ab));
	assert_int_equal(qpack_snapshot(&q, wire, sizeof(wire), &len), 1);

	size = qpack_wire_size(wire, len);
	assert_int_equal(size, 64);
	mem2 = malloc(QPACK_MEM(size));
	assert_int_equal(qpack_recovery(&r, mem2, (unsigned int)size, wire, len), 0);
	assert_int_equal(qpack_capacity(&r), CAP);
	assert_int_equal(qpack_entries(&r), 1);

	/* and it grows from there */
	qpack_growable(&r, grow, NULL);
	big[0] = 0x41; big[1] = 'n'; big[2] = 100;
	memset(big + 3, 'v', 100);
	ins_ok(&r, big, sizeof(big));
	assert_int_equal(qpack_entries(&r), 2);

	free(q.ent);
	free(r.ent);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_rfc9204_examples),
		cmocka_unit_test(test_instructions_in_pieces),
		cmocka_unit_test(test_malformed_sections),
		cmocka_unit_test(test_malformed_instructions),
		cmocka_unit_test(test_emit_round_trip),
		cmocka_unit_test(test_damaged_input),
		cmocka_unit_test(test_reference_above_insert_count),
		cmocka_unit_test(test_join_without_set_capacity),
		cmocka_unit_test(test_endless_huffman_string),
		cmocka_unit_test(test_insert_count_increment),
		cmocka_unit_test(test_emit_prefix),
		cmocka_unit_test(test_restore_growable),
	};

	return cmocka_run_group_tests_name("qpack", tests, NULL, NULL);
}
