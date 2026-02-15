/*
 * Regression tests for the length-prefixed readers (crypto/lv.h, crypto/bb.h).
 * Every input ends against an unmapped page, so a read past it is a signal.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cmocka.h>

#include <hpc/compiler.h>
#include <crypto/bb.h>
#include <crypto/lv.h>

static u8 *guard;

/* copy @len bytes so that they end at the guard page */
static u8 *
at_end(const void *p, size_t len)
{
	return memcpy(guard - len, p, len);
}

static int
read_u8(const u8 *p, int avail, u8 *out, int *len)
{
	int size;

	SAFE_READ_LV_BUF_U8(p, avail, out, size, 16);
	*len = size;
	return avail;
}

static int
read_be16(const u8 *p, int avail, u8 *out, int *len)
{
	int size;

	SAFE_READ_LV_BUF_BE16(p, avail, out, size, 16);
	*len = size;
	return avail;
}

static int
get_be16(u8 *p, int avail, int *len)
{
	u8 *ptr = NULL;
	int size;

	GET_LV_BUF_BE16(p, avail, ptr, size);
	*len = ptr ? size : 0;
	return avail;
}

static int
get_be32(u8 *p, int avail, int *len)
{
	u8 *ptr = NULL;
	int size;

	GET_LV_BUF_BE32(p, avail, ptr, size);
	*len = ptr ? size : 0;
	return avail;
}

static int
visit_be16(u8 *p, int avail)
{
	unsigned int sum = 0, i;

	VISIT_LV_BUF_BE16(p, avail, ptr, len, {
		for (i = 0; i < len; i++)
			sum += ptr[i];
	});
	return (int)sum;
}

static int
visit_ary(u8 *p, int avail)
{
	int sum = 0;

	VISIT_LV_ARY_BE16(p, avail, num, len, { sum += num; });
	return sum;
}

static int
visit_be24(u8 *p, int avail)
{
	unsigned int sum = 0, i;

	VISIT_LV_BUF_BE24(p, avail, ptr, size, {
		for (i = 0; i < size; i++)
			sum += ptr[i];
	});
	return (int)sum;
}

static int
read_mixed(u8 *p, int avail, u16 *native, u32 *be32)
{
	SAFE_READ_U16(p, avail, *native);
	MOVE_U16_REQUIRE(p, avail, 0x0102);
	SAFE_READ_BE32(p, avail, *be32);
	SKIP_LV_BUF_BE16(p, avail);
	return avail;
}

static int
write_mixed(u8 *p, int avail)
{
	SAFE_WRITE_U16(p, avail, 0xa1b2);
	SAFE_WRITE_U16(p, avail, 0x0102);
	return avail;
}

/* 11 bytes that end on a page boundary begin at an odd address, and so does
 * every field in them */
static void
test_odd_address(void **state)
{
	u8 *p = at_end((const u8 [11]) { 0, 0, 0, 0, 1, 2, 3, 4, 0, 1, 9 }, 11);
	u16 native = 0;
	u32 be32 = 0;

	(void)state;
	assert_int_equal((uintptr_t)p & 1, 1);
	assert_int_equal(write_mixed(p, 4), 0);
	assert_int_equal(read_mixed(p, 11, &native, &be32), 0);
	assert_int_equal(native, 0xa1b2);
	assert_int_equal(be32, 0x01020304);
	assert_int_equal(write_mixed(p, 3), -1);
}

static void
test_exact_and_one_short(void **state)
{
	static const u8 u8in[] = { 3, 'a', 'b', 'c' };
	static const u8 be16in[] = { 0, 3, 'a', 'b', 'c' };
	static const u8 be32in[] = { 0, 0, 0, 3, 'a', 'b', 'c' };
	static const u8 ary[] = { 0, 2, 0, 5, 0, 7 };
	static const u8 be24in[] = { 0, 0, 2, 1, 2 };
	u8 out[16];
	int len = 0;

	(void)state;
	assert_int_equal(read_u8(at_end(u8in, 4), 4, out, &len), 0);
	assert_memory_equal(out, "abc", 3);
	assert_int_equal(read_u8(at_end(u8in, 3), 3, out, &len), -1);

	assert_int_equal(read_be16(at_end(be16in, 5), 5, out, &len), 0);
	assert_memory_equal(out, "abc", 3);
	assert_int_equal(read_be16(at_end(be16in, 4), 4, out, &len), -1);

	assert_int_equal(get_be16(at_end(be16in, 5), 5, &len), 0);
	assert_int_equal(len, 3);
	assert_int_equal(get_be16(at_end(be16in, 4), 4, &len), -1);

	assert_int_equal(get_be32(at_end(be32in, 7), 7, &len), 0);
	assert_int_equal(len, 3);
	assert_int_equal(get_be32(at_end(be32in, 6), 6, &len), -1);

	assert_int_equal(visit_be16(at_end(be16in, 5), 5), 'a' + 'b' + 'c');
	assert_int_equal(visit_be16(at_end(be16in, 4), 4), -1);

	assert_int_equal(visit_ary(at_end(ary, 6), 6), 12);
	assert_int_equal(visit_ary(at_end(ary, 5), 5), -1);

	assert_int_equal(visit_be24(at_end(be24in, 5), 5), 3);
	assert_int_equal(visit_be24(at_end(be24in, 4), 4), -1);
	assert_int_equal(visit_be24(at_end(be24in, 2), 2), -1);
}

static void
test_bstrtok_stays_inside(void **state)
{
	char *buf = (char *)at_end("a,bc", 4), *next = NULL, *tok;
	size_t size = 4;
	char sep = ',';

	(void)state;
	tok = bstrtok(buf, &size, &sep, &next);
	assert_string_equal(tok, "a");
	tok = bstrtok(NULL, &size, &sep, &next);
	assert_memory_equal(tok, "bc", 2);
	assert_null(bstrtok(NULL, &size, &sep, &next));
}

static void
test_bb_init(void **state)
{
	uint8_t raw[4];
	struct bb b = bb_init(raw, sizeof(raw));

	(void)state;
	assert_ptr_equal(b.ptr, raw);
	assert_int_equal(b.len, 4);
}

static int
map_guard(void **state)
{
	long page = sysconf(_SC_PAGESIZE);
	u8 *map = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	(void)state;
	if (map == MAP_FAILED || mprotect(map + page, page, PROT_NONE))
		return -1;
	guard = map + page;
	return 0;
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_exact_and_one_short),
		cmocka_unit_test(test_odd_address),
		cmocka_unit_test(test_bstrtok_stays_inside),
		cmocka_unit_test(test_bb_init),
	};

	return cmocka_run_group_tests_name("lv", tests, map_guard, NULL);
}
