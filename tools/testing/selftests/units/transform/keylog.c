/*
 * Regression tests for the key log parser (modules/transform/keylog.h). Built
 * only with CONFIG_CRYPTO_TRANSFORM_KEYLOG, which needs the embedding tree's
 * modules/net/tls headers.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cmocka.h>

#include <modules/transform/keylog.h>

#define R "0101010101010101010101010101010101010101010101010101010101010101"
#define S8 "abababababababab"
#define S32 S8 S8 S8 S8
#define S48 S32 S8 S8
#define T48 "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" \
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"

static u8 cnonce[32];
static char dir[] = "/tmp/keylog-test-XXXXXX";

static void
put_file(const char *path, const void *data, size_t len)
{
	FILE *f = fopen(path, "w");

	assert_non_null(f);
	assert_int_equal(fwrite(data, 1, len, f), len);
	fclose(f);
}

static u8
master_byte(void)
{
	const struct tls_keys *k = keylog_keys(cnonce);
	const u8 *p;
	u16 n = 0;

	assert_non_null(k);
	p = keylog_keys_secret(k, KEYLOG_CLIENT_RANDOM, &n);
	assert_non_null(p);
	assert_int_equal(n, 48);
	return p[0];
}

static int
add(const char *line)
{
	return keylog_add_line(line, strlen(line));
}

static void
test_wrong_length_refused(void **state)
{
	(void)state;
	keylog_fini();
	assert_int_equal(add("CLIENT_RANDOM " R " " S48), 1);
	assert_int_equal(add("CLIENT_RANDOM " R " cdcd"), 0);
	assert_int_equal(add("SERVER_TRAFFIC_SECRET_0 " R " cdcd"), 0);
	assert_int_equal(master_byte(), 0xab);
}

static void
test_unterminated_line_does_not_replace(void **state)
{
	static const char fill[] = "CLIENT_RANDOM " R " " S48;
	static const char over[] = "CLIENT_RANDOM " R " " T48;
	char path[64];

	(void)state;
	keylog_fini();
	snprintf(path, sizeof(path), "%s/a.log", dir);

	put_file(path, fill, strlen(fill));
	assert_int_equal(keylog_load(path), 1);
	put_file(path, over, strlen(over));
	assert_int_equal(keylog_load(path), 0);
	assert_int_equal(master_byte(), 0xab);
	unlink(path);
}

/* a NUL must not split a comment into a comment and a key line */
static void
test_embedded_nul(void **state)
{
	static const char tail[] = "CLIENT_RANDOM " R " " S48 "\n";
	char buf[8192], path[64];
	size_t n = 0;

	(void)state;
	keylog_fini();
	snprintf(path, sizeof(path), "%s/b.log", dir);

	buf[n++] = '#';
	buf[n++] = '\0';
	memset(buf + n, 'x', 4093);
	n += 4093;
	memcpy(buf + n, tail, sizeof(tail) - 1);
	n += sizeof(tail) - 1;

	put_file(path, buf, n);
	assert_int_equal(keylog_load(path), 0);
	assert_null(keylog_keys(cnonce));
	unlink(path);
}

static void
test_fifo_in_directory(void **state)
{
	static const char line[] = "CLIENT_RANDOM " R " " S48 "\n";
	char fifo[64], path[64];

	(void)state;
	keylog_fini();
	snprintf(fifo, sizeof(fifo), "%s/a.keylog", dir);
	snprintf(path, sizeof(path), "%s/b.keylog", dir);
	assert_int_equal(mkfifo(fifo, 0600), 0);
	put_file(path, line, strlen(line));

	alarm(10);      /* a blocking open would hang the run */
	assert_int_equal(keylog_load_dir(dir), 1);
	alarm(0);

	unlink(fifo);
	unlink(path);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_wrong_length_refused),
		cmocka_unit_test(test_unterminated_line_does_not_replace),
		cmocka_unit_test(test_embedded_nul),
		cmocka_unit_test(test_fifo_in_directory),
	};
	int rc;

	memset(cnonce, 0x01, sizeof(cnonce));
	if (!mkdtemp(dir))
		return 1;
	rc = cmocka_run_group_tests_name("keylog", tests, NULL, NULL);
	keylog_fini();
	rmdir(dir);
	return rc;
}
