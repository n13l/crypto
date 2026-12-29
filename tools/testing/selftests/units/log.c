/*
 * log-capture.h, which the tests of what the tree logs stand on: that what
 * <hpc/log.h> is given arrives in the buffer as the line it should be, that
 * what hpc gates does not arrive, and that a buffer too small says so.
 *
 * Every expectation is written through LOGGED(), so the same test passes in a
 * build without CONFIG_LOGGING, where it shows the other half: that nothing
 * is logged, and that a test written for a build that logs still compiles
 * and still runs.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <cmocka.h>

#include "log-capture.h"

static char logged[1024];

/* a build that logs, or 0: for what LOGGED() cannot say */
#ifdef CONFIG_LOGGING
#define LOGS 1
#else
#define LOGS 0
#endif

static void
test_capture(void **state)
{
	(void)state;

	/* nothing is captured until a test asks, and nothing is NULL */
	debug1("into nothing");
	assert_string_equal(log_captured(), "");
	assert_int_equal(log_capture_lines(), 0);

	log_capture(logged, sizeof(logged));
	assert_string_equal(logged, "");
	assert_ptr_equal(log_captured(), logged);

	/* a line for each message: its text, and a newline */
	debug1("one");
	assert_string_equal(logged, LOGGED("one\n"));
	debug1("two %d %s", 2, "three");
	assert_string_equal(logged, LOGGED("one\ntwo 2 three\n"));
	assert_int_equal(log_capture_lines(), LOGS * 2);
	assert_int_equal(log_capture_lost(), 0);

	/* an empty message is an empty line, and still a line */
	debug1("%s", "");
	assert_logged(LOGGED("one\ntwo 2 three\n\n"));

	/* assert_logged() left it empty for the next event */
	assert_string_equal(logged, "");
	assert_int_equal(log_capture_lines(), 0);
	debug1("next");
	assert_logged(LOGGED("next\n"));

	/* so does log_capture_reset(), for what a test does not look at */
	debug1("not looked at");
	log_capture_reset();
	assert_logged("");

	/* after log_release() the buffer is the test's again, as it was */
	debug1("kept");
	log_release();
	debug1("into nothing");
	assert_string_equal(logged, LOGGED("kept\n"));
	assert_string_equal(log_captured(), "");
	assert_int_equal(log_capture_lines(), 0);
}

static void
test_levels(void **state)
{
	static const char *const upto[] = {
		"info: i\n",
		"info: i\ndebug1: d1\n",
		"info: i\ndebug1: d1\ndebug2: d2\n",
		"info: i\ndebug1: d1\ndebug2: d2\ndebug3: d3\n",
		"info: i\ndebug1: d1\ndebug2: d2\ndebug3: d3\ndebug4: d4\n",
	};

	(void)state;
	log_capture(logged, sizeof(logged));

	/* log_capture() lets every level through */
	assert_int_equal(log_verbose, 4);
	assert_int_equal(log_silent, 0);
	error("e");
	warning("w");
	info("i");
	debug1("d1");
	debug2("d2");
	debug3("d3");
	debug4("d4");
	assert_logged(LOGGED("e\nw\ni\nd1\nd2\nd3\nd4\n"));

	/* the level a line was logged at, when the test asks to see it */
	log_capture_caps(LOG_CAP_LEVEL);
	error("e");
	warning("w");
	info("i");
	debug1("d1");
	debug2("d2");
	debug3("d3");
	debug4("d4");
	assert_logged(LOGGED("error: e\nwarning: w\ninfo: i\ndebug1: d1\n"
	                     "debug2: d2\ndebug3: d3\ndebug4: d4\n"));
	trace1("t1");
	trace2("t2");
	trace3("t3");
	trace4("t4");
#ifdef CONFIG_TRACE
	assert_logged(LOGGED("trace1: t1\ntrace2: t2\ntrace3: t3\n"
	                     "trace4: t4\n"));
#else
	assert_logged("");
#endif

	/* what hpc gates on log_verbose never gets here */
	for (int verbose = 0; verbose <= 4; verbose++) {
		log_verbose = verbose;
		info("i");
		debug1("d1");
		debug2("d2");
		debug3("d3");
		debug4("d4");
		assert_logged(LOGGED(upto[verbose]));
	}

	/* nor what it gates on log_silent, errors included */
	log_verbose = 0;
	log_silent = 1;
	error("e");
	debug1("d1");
	debug1_buf("", 0, (const u8 *)"x", 1);
	assert_logged("");

	/* the next test to capture starts from everything, not from this */
	log_capture(logged, sizeof(logged));
	assert_int_equal(log_verbose, 4);
	assert_int_equal(log_silent, 0);
	debug4("d4");
	assert_logged(LOGGED("d4\n"));
	log_release();
}

static void
logs_from_here(void)
{
	debug1("there");
}

/* a signature with more in it than a test's, for compilers that record it */
static const char *const *
logs_from_2(unsigned int (*fn)(void), const char *text)
{
	(void)fn;
	debug1("%s", text);
	return NULL;
}

static void
test_caps(void **state)
{
	(void)state;
	log_capture(logged, sizeof(logged));

	/* the function a line was logged from: where the macro is written */
	log_capture_caps(LOG_CAP_FN);
	debug1("here");
	logs_from_here();
	assert_logged(LOGGED("test_caps: here\nlogs_from_here: there\n"));
	logs_from_2(NULL, "everywhere");
	assert_logged(LOGGED("logs_from_2: everywhere\n"));

	/* both, the level first */
	log_capture_caps(LOG_CAP_LEVEL | LOG_CAP_FN);
	debug2("here");
	assert_logged(LOGGED("debug2: test_caps: here\n"));

	/* neither again: and log_capture() starts from neither */
	log_capture_caps(0);
	debug1("here");
	assert_logged(LOGGED("here\n"));
	log_capture_caps(LOG_CAP_LEVEL);
	log_capture(logged, sizeof(logged));
	debug1("here");
	assert_logged(LOGGED("here\n"));
	log_release();
}

static void
test_lost(void **state)
{
	char small[8];

	(void)state;
	memset(small, 'X', sizeof(small));
	log_capture(small, 6);

	/* five characters and a newline do not leave room for the NUL */
	debug1("12345");
	assert_string_equal(small, "");
	assert_int_equal(log_capture_lost(), LOGS);
	assert_int_equal(log_capture_lines(), 0);

	/* four do: a line is in whole, or it is not in */
	debug1("1234");
	assert_string_equal(small, LOGGED("1234\n"));
	assert_int_equal(log_capture_lines(), LOGS);
	debug1("x");
	assert_string_equal(small, LOGGED("1234\n"));
	assert_int_equal(log_capture_lost(), LOGS * 2);

	/* what is in front of a line is part of the line */
	log_capture_reset();
	assert_int_equal(log_capture_lost(), 0);
	log_capture_caps(LOG_CAP_LEVEL);
	debug1("x");
	assert_string_equal(small, "");
	assert_int_equal(log_capture_lost(), LOGS);

	/* and nothing was written past the size the test gave */
	assert_int_equal(small[6], 'X');
	assert_int_equal(small[7], 'X');

	/* a buffer of one byte holds the NUL, and of none is no buffer */
	log_capture(small, 1);
	debug1("x");
	assert_string_equal(small, "");
	assert_int_equal(log_capture_lost(), LOGS);
	log_capture(small, 0);
	small[0] = 'X';
	debug1("x");
	assert_int_equal(small[0], 'X');
	assert_int_equal(log_capture_lost(), 0);
	log_release();
}

/* the rows of a hex dump, laid out as hpc/log/write.c lays them out */
static void
test_dump(void **state)
{
	static const u8 bytes[] = "0123456789abcdef\x00\x7f\xff ~";

	(void)state;
	log_capture(logged, sizeof(logged));

	debug1_buf("", 0, bytes, 16);
	assert_logged(LOGGED(
		"0000 - 30 31 32 33 34 35 36 37-38 39 61 62 63 64 65 66 "
		"  0123456789abcdef\n"));

	/* a row that is short is padded to where the text starts */
	debug1_buf("", 0, bytes, 3);
	assert_logged(LOGGED(
		"0000 - 30 31 32                                        "
		"  012\n"));

	/* more rows, and what is not printable is a dot */
	debug1_buf("", 0, bytes, 21);
	assert_logged(LOGGED(
		"0000 - 30 31 32 33 34 35 36 37-38 39 61 62 63 64 65 66 "
		"  0123456789abcdef\n"
		"0010 - 00 7f ff 20 7e                                  "
		"  ... ~\n"));

	/* the prefix, then the indent, and a wide indent narrows the rows */
	debug2_buf("key", 2, bytes, 2);
	assert_logged(LOGGED(
		"key  0000 - 30 31                                      "
		"       01\n"));
	debug1_buf("", 10, bytes, 16);
	assert_logged(LOGGED(
		"          0000 - 30 31 32 33 34 35 36 37-38 39 61 62 63 64 "
		"65   0123456789abcde\n"
		"          000f - 66                                        "
		"     f\n"));

	/* nothing is a dump of no rows */
	debug1_buf("", 0, bytes, 0);
	assert_logged("");

	/* a row is a line like any other: the level, and the gate */
	log_capture_caps(LOG_CAP_LEVEL);
	debug3_buf("", 0, bytes, 1);
	assert_int_equal(log_capture_lines(), LOGS);
	assert_logged(LOGGED(
		"debug3: 0000 - 30                                      "
		"          0\n"));
	log_verbose = 2;
	debug3_buf("", 0, bytes, 1);
	assert_logged("");
	log_release();
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_capture),
		cmocka_unit_test(test_levels),
		cmocka_unit_test(test_caps),
		cmocka_unit_test(test_lost),
		cmocka_unit_test(test_dump),
	};

	return cmocka_run_group_tests_name("log", tests, NULL, NULL);
}
