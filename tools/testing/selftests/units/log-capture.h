/*
 * The log, for a test to read.
 *
 * What the tree says through <hpc/log.h>, error() down to debug4() and
 * trace4() and the hex dumps beside them, is part of what it does: which
 * events are reported, at which level, in which words. This header is how a
 * test gets to check that. It is the other end of those macros. A test gives
 * it a buffer when it starts, everything logged from then on is text in that
 * buffer, a line for each message, and the test compares it:
 *
 *   static char log[1024];
 *
 *   log_capture(log, sizeof(log));
 *   REQUIRE_ASN1_SEQ(doc, seq, { ... });
 *   assert_logged(LOGGED("asn1 SEQUENCE(69)\n"));
 *   ...
 *   log_release();
 *
 * A line is the message as its format made it and a newline. Nothing is put
 * in front of it unless log_capture_caps() asks: LOG_CAP_LEVEL for the level
 * it was logged at, "debug1: ", and LOG_CAP_FN for the function it was logged
 * from, "function: ", in that order; the function is its name and no more,
 * whatever the compiler makes of it. A hex dump is its rows, each a line, as
 * hpc's own writer lays them out.
 *
 * The buffer is always a string. A line that does not fit in what is left of
 * it is left out whole and counted, log_capture_lost(), so that a buffer too
 * small for a test fails the test and does not pass it on a prefix.
 * assert_logged() checks that too, and empties the buffer for the next
 * event, so each one is compared with exactly what it logged.
 *
 * While no test is capturing, what is logged goes nowhere, which is where the
 * lines of every other test in a build that traces should go.
 *
 * The levels are hpc's and are gated where hpc gates them, on log_verbose
 * and log_silent, before this header is reached. log_capture() sets them to
 * let everything through; a test of the gates sets them after it.
 *
 * A build without CONFIG_LOGGING logs nothing, compiles none of the calls,
 * and has nothing to capture: all of this is still there, the buffer stays
 * empty, and LOGGED() is how a test says what it expects either way, the text
 * in a build that logs and "" in one that does not.
 *
 * This header is the log's sink, and defines the functions and the two gates
 * hpc's log runtime would, so it goes in one source file of a test program,
 * and not in a program linked with that runtime. It keeps one buffer and no
 * lock: a test that logs from several threads wants more than this.
 */
#ifndef __CRYPTO_SELFTEST_LOG_CAPTURE_H__
#define __CRYPTO_SELFTEST_LOG_CAPTURE_H__

#include <hpc/compiler.h>
#include <hpc/log.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

struct log_capture {
	char *buf;		/* NULL while nothing is captured          */
	size_t size, len;	/* its size, and the text in it less a NUL */
	unsigned int lines;	/* how many lines that is                  */
	unsigned int lost;	/* and how many more did not fit           */
	int caps;		/* LOG_CAP_LEVEL | LOG_CAP_FN              */
};

static struct log_capture log_capture_state;

/* forget what was captured, and go on capturing */
static inline void
log_capture_reset(void)
{
	struct log_capture *c = &log_capture_state;

	c->len = 0;
	c->lines = 0;
	c->lost = 0;
	if (c->buf)
		c->buf[0] = 0;
}

/*
 * From here on, what is logged is in @buf, which has to stay there until
 * log_release() or the next log_capture(): a static one is the easy way, a
 * test that fails leaving by longjmp() and not by its last line.
 */
static inline void
log_capture(char *buf, size_t size)
{
	struct log_capture *c = &log_capture_state;

	c->buf = size ? buf : NULL;
	c->size = size;
	c->caps = 0;
	log_capture_reset();
	log_verbose = 4;
	log_silent = 0;
}

/* from here on, what is logged goes nowhere */
static inline void
log_release(void)
{
	log_capture(NULL, 0);
}

/* what goes in front of each line from now on: 0 for nothing */
static inline void
log_capture_caps(int caps)
{
	log_capture_state.caps = caps;
}

/* the text captured so far: "" where there is none, and never NULL */
static inline const char *
log_captured(void)
{
	return log_capture_state.buf ? log_capture_state.buf : "";
}

static inline unsigned int
log_capture_lines(void)
{
	return log_capture_state.lines;
}

static inline unsigned int
log_capture_lost(void)
{
	return log_capture_state.lost;
}

/*
 * Everything logged since log_capture() or the last assert_logged() is
 * @text, to the byte, and none of it was lost; then the buffer is emptied.
 * For cmocka, whose assertions these are.
 */
#define assert_logged(text) do { \
	assert_int_equal(log_capture_lost(), 0); \
	assert_string_equal(log_captured(), text); \
	log_capture_reset(); \
} while (0)

#ifdef CONFIG_LOGGING

#define LOGGED(text) text

/* the gates <hpc/log.h> tests before it calls anything here */
int log_verbose = 4;
int log_silent;
int log_append;

static const char *
log_capture_level(unsigned int type)
{
	static const char *const debug[] = {
		"debug1", "debug2", "debug3", "debug4",
		"trace1", "trace2", "trace3", "trace4",
	};

	if (type >= LOG_DEBUG1 && type <= LOG_TRACE4)
		return debug[type - LOG_DEBUG1];
	return type == LOG_ERROR ? "error" : type == LOG_WARN ? "warning" :
	       type == LOG_INFO ? "info" : "?";
}

static int __attribute__((format(printf, 2, 0)))
log_capture_vadd(struct log_capture *c, const char *fmt, va_list ap)
{
	size_t room = c->size - c->len;
	int n = vsnprintf(c->buf + c->len, room, fmt, ap);

	if (n < 0 || (size_t)n >= room)
		return 0;
	c->len += (size_t)n;
	return 1;
}

static int __attribute__((format(printf, 2, 3)))
log_capture_add(struct log_capture *c, const char *fmt, ...)
{
	va_list ap;
	int ok;

	va_start(ap, fmt);
	ok = log_capture_vadd(c, fmt, ap);
	va_end(ap);
	return ok;
}

/*
 * hpc records __PRETTY_FUNCTION__, which is the name alone to one compiler
 * and "void name(void **)" to another. A test wants one spelling from both:
 * the name, which is what comes before the first parenthesis.
 */
static int
log_capture_fn(struct log_capture *c, const char *fn)
{
	const char *e = fn + strcspn(fn, "("), *b = e;

	while (b > fn && (b[-1] == '_' || (b[-1] >= '0' && b[-1] <= '9') ||
	                  ((b[-1] | 0x20) >= 'a' && (b[-1] | 0x20) <= 'z')))
		b--;
	return log_capture_add(c, "%.*s: ", (int)(e - b), b);
}

/* a line begins: what the test asked to have in front of it */
static int
log_capture_head(struct log_capture *c, const struct log_ctx *ctx)
{
	if ((c->caps & LOG_CAP_LEVEL) &&
	    !log_capture_add(c, "%s: ", log_capture_level(ctx->type)))
		return 0;
	if ((c->caps & LOG_CAP_FN) && !log_capture_fn(c, ctx->fn))
		return 0;
	return 1;
}

/* a line ends: all of it is there with its newline, or none of it is */
static void
log_capture_tail(struct log_capture *c, size_t from, int ok)
{
	if (ok && log_capture_add(c, "\n")) {
		c->lines++;
		return;
	}
	c->len = from;
	c->buf[from] = 0;
	c->lost++;
}

void
__log_asynch_safe_atomic_printf(struct log_ctx *ctx, const char *fmt, ...)
{
	struct log_capture *c = &log_capture_state;
	size_t from = c->len;
	va_list ap;
	int ok;

	if (!c->buf)
		return;
	ok = log_capture_head(c, ctx);
	if (ok) {
		va_start(ap, fmt);
		ok = log_capture_vadd(c, fmt, ap);
		va_end(ap);
	}
	log_capture_tail(c, from, ok);
}

/*
 * The rows hpc/log/write.c makes of @size bytes: the indent, the offset, the
 * bytes in hex with a dash after the eighth, and the same bytes as text. An
 * indent of more than six columns makes the rows narrower.
 */
void
__log_asynch_safe_atomic_write_b16(struct log_ctx *ctx, const char *prefix,
                                   int indent, const u8 *b, unsigned int size)
{
	struct log_capture *c = &log_capture_state;
	unsigned int width, off, j;
	size_t from;
	int ok;

	if (!c->buf)
		return;
	indent = indent < 0 ? 0 : indent > 128 ? 128 : indent;
	/* hpc has no rows left to give an indent past sixty-six: one byte */
	width = indent > 62 ? 1 : 16 - (unsigned int)(indent > 6 ?
	                                              indent - 3 : 3) / 4;

	for (off = 0; off < size; off += width) {
		from = c->len;
		ok = log_capture_head(c, ctx) &&
		     log_capture_add(c, "%s%*s%04x - ", prefix ? prefix : "",
		                     indent, "", off);
		for (j = 0; ok && j < width; j++) {
			if (off + j >= size)
				ok = log_capture_add(c, "   ");
			else
				ok = log_capture_add(c, "%02x%c", b[off + j],
				                     j == 7 ? '-' : ' ');
		}
		ok = ok && log_capture_add(c, "  ");
		for (j = 0; ok && j < width && off + j < size; j++) {
			u8 ch = b[off + j];

			ok = log_capture_add(c, "%c",
			                     ch >= ' ' && ch <= '~' ? ch : '.');
		}
		log_capture_tail(c, from, ok);
	}
}

#else

/* not the text, and still an expression that has it in */
#define LOGGED(text) (0 ? (text) : "")

#endif

#endif
