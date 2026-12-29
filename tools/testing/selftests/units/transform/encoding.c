/*
 * Tests for the sources no option builds: base16 and base64
 * (modules/transform), CRC-16 and CRC-32C (modules/digest). Included rather
 * than linked, which is how a program uses them.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <modules/transform/b16/b16.c>
#include <modules/transform/b64/b64.c>
#include <modules/digest/crc16/crc16.c>
#include <modules/digest/crc32/crc32c.c>

static void
test_b16(void **state)
{
	static const char *const same[] = { "0xfa0b", "fa-0b", "fa 0b", "fa0b",
					    "FA0B", "0xFA-0B", "fa0b7" };
	static const u8 want[2] = { 0xfa, 0x0b };
	u8 out[4];
	char text[5];
	unsigned int i;

	(void)state;
	b16_encode(want, sizeof(want), text);
	assert_string_equal(text, "fa0b");
	for (i = 0; i < sizeof(same) / sizeof(same[0]); i++) {
		memset(out, 0x55, sizeof(out));
		b16_decode_adjust(same[i], strlen(same[i]), out);
		assert_memory_equal(out, want, 2);
		assert_int_equal(out[2], 0x55);
	}
	memset(out, 0x55, sizeof(out));
	b16_decode_fast("fa0b", 4, out);
	assert_memory_equal(out, want, 2);
	assert_int_equal(out[2], 0x55);
	/* no further than the buffer, whatever the input */
	memset(out, 0x55, sizeof(out));
	b16_decode("fa0bfa0b", 8, out, 2);
	assert_memory_equal(out, want, 2);
	assert_int_equal(out[2], 0x55);
}

/* RFC 4648 section 10 */
static void
test_b64(void **state)
{
	static const char *const want[] = { "", "Zg==", "Zm8=", "Zm9v",
					    "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
	unsigned int n;

	(void)state;
	for (n = 0; n <= 6; n++) {
		byte out[9];

		memset(out, 0x55, sizeof(out));
		assert_int_equal(b64_encode(out, (const byte *)"foobar", n),
				 strlen(want[n]));
		assert_int_equal(b64_encode_len(n), strlen(want[n]));
		assert_memory_equal(out, want[n], strlen(want[n]));
		assert_int_equal(out[strlen(want[n])], 0x55);
	}
}

static void
test_crc(void **state)
{
	static const byte check[] = "123456789";
	static const unsigned int modes[] = { CRC_MODE_DEFAULT, CRC_MODE_SMALL,
					      CRC_MODE_BIG };
	unsigned int m, off, n, i;

	(void)state;
	assert_int_equal(crc16((const char *)check, 9), 0x31c3);
	assert_int_equal(crc32_hash(check, 9), 0xe3069283u);
	assert_int_equal(crc32_generate(check, 9), 0x839206e3u);

	/* every alignment and length, on the heap for the sanitizers' sake */
	for (m = 0; m < 3; m++)
	for (off = 0; off < 8; off++)
	for (n = 0; n < 40; n++) {
		byte *buf = malloc(off + n + !(off + n));
		struct crc32 c;
		u32 want = ~0u;

		assert_non_null(buf);
		for (i = 0; i < n; i++) {
			buf[off + i] = (byte)(i * 7 + 1);
			CRC32C(want, buf[off + i]);
		}
		crc32_init(&c, modes[m]);
		crc32_update(&c, buf + off, n);
		assert_int_equal(crc32_final(&c), (u32)~want);
		free(buf);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_b16),
		cmocka_unit_test(test_b64),
		cmocka_unit_test(test_crc),
	};

	return cmocka_run_group_tests_name("encoding", tests, NULL, NULL);
}
