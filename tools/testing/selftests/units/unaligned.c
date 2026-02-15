/*
 * The byte order helpers of <hpc/mem/unaligned.h>, checked against literal
 * byte strings so that a helper which only holds on the host's own order shows.
 * Every access starts at an odd address.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <cmocka.h>

#include <hpc/compiler.h>
#include <hpc/mem/unaligned.h>
#include <string.h>

static const u8 bytes[9] = {
	0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x88
};

static void
test_load(void **state)
{
	const u8 *p = bytes + 1;

	(void)state;
	assert_true(get_u16_be(p) == 0x0102);
	assert_true(get_u32_be(p) == 0x01020304);
	assert_true(get_u64_be(p) == 0x0102030405060788ULL);
	assert_true(get_u16_le(p) == 0x0201);
	assert_true(get_u32_le(p) == 0x04030201);
	assert_true(get_u64_le(p) == 0x8807060504030201ULL);
}

#define check_store(call, ...) do {					\
	static const u8 want[] = { __VA_ARGS__ };			\
	u8 buf[1 + sizeof(want)] = { 0 };				\
	u8 *p = buf + 1;						\
									\
	call;								\
	assert_memory_equal(p, want, sizeof(want));			\
} while (0)

static void
test_store(void **state)
{
	(void)state;
	check_store(put_u16_be(p, 0x0102), 1, 2);
	check_store(put_u32_be(p, 0x01020304), 1, 2, 3, 4);
	check_store(put_u64_be(p, 0x0102030405060788ULL),
		    1, 2, 3, 4, 5, 6, 7, 0x88);
	check_store(put_u16_le(p, 0x0102), 2, 1);
	check_store(put_u32_le(p, 0x01020304), 4, 3, 2, 1);
	check_store(put_u64_le(p, 0x0102030405060788ULL),
		    0x88, 7, 6, 5, 4, 3, 2, 1);
}

/* cpu_*() gives a value whose bytes in memory are in the named order */
static void
test_convert(void **state)
{
	u16 be16v = cpu_be16(0x0102);
	u32 be32v = cpu_be32(0x01020304);
	u64 be64v = cpu_be64(0x0102030405060788ULL);
	u64 le64v = cpu_le64(0x0102030405060788ULL);

	(void)state;
	assert_memory_equal(&be16v, bytes + 1, 2);
	assert_memory_equal(&be32v, bytes + 1, 4);
	assert_memory_equal(&be64v, bytes + 1, 8);
	assert_true(get_u64_le(&le64v) == 0x0102030405060788ULL);
	assert_true(be16_cpu(be16v) == 0x0102);
	assert_true(be32_cpu(be32v) == 0x01020304);
	assert_true(be64_cpu(be64v) == 0x0102030405060788ULL);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_load),
		cmocka_unit_test(test_store),
		cmocka_unit_test(test_convert),
	};

	return cmocka_run_group_tests_name("unaligned", tests, NULL, NULL);
}
