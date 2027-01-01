/*
 * Tests for the JSON visitors (crypto/json.h) over the vendored yyjson
 * (modules/transform/json.h).
 *
 * Every document is copied so that it ends against an unmapped page and is
 * handed over without a terminator, so a reader that goes by anything but the
 * length it was given takes a signal instead of passing.
 *
 * What depends on how yyjson was configured (modules/transform/Kconfig) is
 * tested from yyjson's own macros and not from CONFIG_*: yyjson.h defines
 * every one of them, to its default where the build did not, so one condition
 * is right both in a build that has the module and in one that compiles yyjson
 * into this test as it comes.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cmocka.h>

#include <hpc/compiler.h>
#include "../log-capture.h"

/*
 * The module is off by default. A build without it has yyjson linked in from
 * yyjson.c beside this file instead of from the archive.
 */
#include <crypto/json.h>

#define array_len(a)	(sizeof(a) / sizeof((a)[0]))

/* ---- the log ----------------------------------------------------------- */

/*
 * JSON_TRACE_OBJECT() writes through hpc's debug1(), and so do the visitors
 * in a build with CONFIG_CRYPTO_TRANSFORM_JSON_TRACE. log-capture.h is the
 * other end: the tests of the trace give it this buffer and compare what is
 * in it. LOGGED() is the text in a build that logs and "" in one that does
 * not; TRACED() is the same for a build whose visitors trace.
 */
static char logged[1024];

#ifdef CONFIG_CRYPTO_TRANSFORM_JSON_TRACE
#define TRACED(text) text
#else
#define TRACED(text) ""
#endif

/* one line, "json <key>: ...) <type>": for values whose length says nothing */
static void
assert_traced(const char *key, const char *type)
{
#ifdef CONFIG_LOGGING
	const char *line = log_captured();
	char want[64];
	int n;

	assert_int_equal(log_capture_lost(), 0);
	assert_int_equal(log_capture_lines(), 1);
	n = snprintf(want, sizeof(want), "json %s: (", key);
	assert_memory_equal(line, want, (size_t)n);
	n = snprintf(want, sizeof(want), ") <%s>\n", type);
	assert_true(strlen(line) > (size_t)n);
	assert_string_equal(line + strlen(line) - n, want);
	log_capture_reset();
#else
	(void)key;
	(void)type;
	assert_logged("");
#endif
}

/* ---- documents --------------------------------------------------------- */

#define ROOM	(1u << 20)

static char *guard;

/* copy @len bytes so that they end at the guard page */
static char *
at_end(const char *text, size_t len)
{
	assert_true(len <= ROOM);
	return memcpy(guard - len, text, len);
}

/* VISIT_JSON_DOC() over a string literal, less its NUL */
#define DOC(doc, text, ...) \
	VISIT_JSON_DOC(doc, at_end(text, sizeof(text) - 1), \
		       sizeof(text) - 1, __VA_ARGS__)

/* whether @len bytes of @text are a document */
static int
parses(const char *text, size_t len)
{
	struct json_doc doc;
	unsigned int ran = 0;

	VISIT_JSON_DOC(doc, at_end(text, len), len, {
		/* a root is there whenever a document is */
		assert_non_null(doc.root);
		ran++;
	});
	/* the block runs exactly when the document is one */
	assert_int_equal(ran, !doc.err);
	/* and what was read is gone with the block either way */
	assert_null(doc.root);
	return !doc.err;
}

/*
 * A build may accept as little as one level of nesting
 * (CONFIG_CRYPTO_TRANSFORM_JSON_DEPTH), and then most of the documents below
 * are refused, rightly. A test says how deep its deepest one is, and is
 * skipped by a build that would not read it: such a build has that much less
 * to test.
 */
#define NEEDS_DEPTH(n) do { \
	if (YYJSON_READER_DEPTH_LIMIT && YYJSON_READER_DEPTH_LIMIT < (n)) \
		skip(); \
} while (0)

struct text {
	const char	*text;
	size_t		len;
};

#define T(s)	{ s, sizeof(s) - 1 }

static void
test_doc(void **state)
{
	struct json_doc doc;
	unsigned int seen = 0;
	JSON_VAL(val);

	(void)state;
	memset(&doc, 0xa5, sizeof(doc));
	DOC(doc, "{\"a\":1}", {
		/* nothing is wrong with it, and it says so in the block too */
		assert_int_equal(doc.err, 0);
		assert_null(doc.at);
		assert_non_null(doc.root);
		assert_true(yyjson_is_obj(doc.root));

		/* a value of the caller's own goes where a document does */
		val = yyjson_obj_get(doc.root, "a");
		assert_int_equal(yyjson_get_int(val), 1);

		/* a visitor is asked of the document, or of its root */
		VISIT_JSON_INT(doc, "a", a, { seen += a; });
		VISIT_JSON_INT(doc.root, "a", a, { seen += 10 * a; });
		val = doc.root;
		VISIT_JSON_INT(val, "a", a, { seen += 100 * a; });
	});
	assert_int_equal(seen, 111);
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);

	/* what was read is gone with the block: asked then, it has nothing */
	assert_null(doc.root);
	assert_null(doc.mem);
	VISIT_JSON_INT(doc, "a", a, { fail(); });
	VISIT_JSON(doc, "a", v, { fail(); });

	/* the library this was linked with is the one the header describes */
	assert_int_equal(yyjson_version(), YYJSON_VERSION_HEX);
}

/* RFC 8259 and nothing else: VISIT_JSON_DOC() passes no flags */
static void
test_doc_refused(void **state)
{
	static const struct text bad[] = {
		/* nothing, or not all of it */
		T(""), T(" "), T("\n"), T("{"), T("["), T("{\"a\":1"),
		T("[1,2"), T("[\"abc]"), T("{\"a\""), T("{\"a\":"),
		/* more than one document */
		T("{}{}"), T("{} x"), T("1 2"), T("[]]"), T("{}\0"),
		/* structure */
		T("{\"a\":}"), T("{\"a\" 1}"), T("{a:1}"), T("{'a':1}"),
		T("{1:2}"), T("[1 2]"), T("{\"a\":1 \"b\":2}"), T("[,1]"),
		T("{,}"), T("[1,\0 2]"),
		/* what the non-standard flags would let through */
		T("{\"a\":1,}"), T("[1,]"), T("// c\n{}"), T("/* c */{}"),
		T("{}// c"), T("NaN"), T("[nan]"), T("[Infinity]"),
		T("[-Infinity]"), T("\xef\xbb\xbf{}"), T("[0x10]"),
		T("[+1]"), T("[.5]"), T("['a']"),
		/* numbers */
		T("[01]"), T("[1.]"), T("[1e]"), T("[-]"), T("[1.e2]"),
		/* literals */
		T("[tru]"), T("[True]"), T("[nul]"), T("[NULL]"),
		/* strings: escapes, control characters, UTF-8 */
		T("[\"\\x41\"]"), T("[\"\\u12\"]"), T("[\"a\nb\"]"),
		T("[\"a\tb\"]"), T("[\"\\ud800\"]"), T("[\"\\udc00\"]"),
		T("[\"\\ud800\\u0041\"]"), T("[\"\xff\"]"),
		T("[\"\xc0\x80\"]"), T("[\"\xed\xa0\x80\"]"),
		T("[\"\xe2\x82\"]"), T("[\"\xf4\x90\x80\x80\"]"),
	};
	struct json_doc doc;
	unsigned int i, seen = 0;
	JSON_VAL(val) = NULL;
	const char *text;
	int num = 7;

	(void)state;
	for (i = 0; i < array_len(bad); i++) {
		if (parses(bad[i].text, bad[i].len))
			fail_msg("accepted: %.*s", (int)bad[i].len,
				 bad[i].text);
	}

	/*
	 * What is refused is not visited. Why is in the document, and where:
	 * the end of a text that stops short, the byte that is wrong in one
	 * that goes wrong.
	 */
	text = at_end("{\"a\":1", 6);
	VISIT_JSON_DOC(doc, text, 6, { seen++; });
	assert_int_equal(doc.err, YYJSON_READ_ERROR_UNEXPECTED_END);
	assert_ptr_equal(doc.at, text + 6);
	assert_null(doc.root);
	assert_null(doc.mem);
	assert_int_equal(seen, 0);
	text = at_end("{\"a\":x}", 7);
	VISIT_JSON_DOC(doc, text, 7, { seen++; });
	assert_int_equal(doc.err, YYJSON_READ_ERROR_UNEXPECTED_CHARACTER);
	assert_ptr_equal(doc.at, text + 5);
	text = at_end("{} x", 4);
	VISIT_JSON_DOC(doc, text, 4, { seen++; });
	assert_int_equal(doc.err, YYJSON_READ_ERROR_UNEXPECTED_CONTENT);
	assert_ptr_equal(doc.at, text + 3);
	assert_int_equal(seen, 0);

	/* no text at all is refused like any, and is nowhere */
	VISIT_JSON_DOC(doc, guard, 0, { seen++; });
	assert_true(doc.err);
	VISIT_JSON_DOC(doc, NULL, 0, { seen++; });
	assert_true(doc.err);
	assert_null(doc.at);
	assert_int_equal(seen, 0);

	/* a document is the next one it is made: nothing is left of the last */
	DOC(doc, "{\"a\":1}", { seen++; });
	assert_int_equal(doc.err, 0);
	assert_null(doc.at);
	assert_int_equal(seen, 1);
	seen = 0;

	/* a refused document can be asked, and has nothing in it */
	DOC(doc, "{\"a\":1", { fail(); });
	VISIT_JSON(doc, "a", v, { seen++; });
	VISIT_JSON_INT(doc, "a", n, { seen++; });

	/* a value there is none of can be asked, and has nothing in it */
	VISIT_JSON(val, "a", v, { seen++; });
	VISIT_JSON_INT(val, "a", n, { seen++; });
	VISIT_JSON_STR(val, "a", s, len, { seen++; });
	VISIT_JSON_OBJ(val, "a", o, { seen++; });
	VISIT_JSON_ARRAY(val, "a", e, { seen++; });
	JSON_SET_INT(val, "a", num);
	assert_int_equal(seen, 0);
	assert_int_equal(num, 7);
}

static void
test_doc_accepted(void **state)
{
	static const struct text good[] = {
		T("{}"), T("[]"), T(" \t\r\n{} \n"), T("[ ]"), T("{ }"),
		/* any value is a document, not only the containers */
		T("null"), T("true"), T("false"), T("0"), T("-0"), T("\"\""),
		T("\"a\""), T("1e2"), T(" 1 "),
		T("[1,2,3]"), T("{\"\":1}"), T("{\"a\":1,\"a\":2}"),
		T("[1E+2,0.5e-3,-1.0,1e-2]"),
		T("[18446744073709551615,-9223372036854775808]"),
		T("[123456789012345678901234567890]"),
		T("[\"\\u0000\",\"\\ud83d\\ude00\",\"\\/\\b\\f\"]"),
		T("[\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"]"),
		T("[\"\x7f\"]"),
	};
	unsigned int i;

	(void)state;
	for (i = 0; i < array_len(good); i++) {
		if (!parses(good[i].text, good[i].len))
			fail_msg("refused: %.*s", (int)good[i].len,
				 good[i].text);
	}
	/* empty containers count: they are open while they are being read */
	NEEDS_DEPTH(3);
	assert_true(parses("[[],{},[[]]]", 12));
}

/* the length is the document's end, whatever lies past it */
static void
test_doc_length(void **state)
{
	static const char text[] = "{\"a\":1}]]]]";
	struct json_doc doc;
	int a = 0;

	(void)state;
	VISIT_JSON_DOC(doc, text, 7, {
		JSON_SET_INT(doc, "a", a);
		assert_int_equal(a, 1);
	});
	assert_false(doc.err);

	VISIT_JSON_DOC(doc, text, 8, { fail(); });
	assert_true(doc.err);

	VISIT_JSON_DOC(doc, text, 6, { fail(); });
	assert_true(doc.err);
}

/* the document keeps its own copy: the text may go as soon as it is read */
static void
test_doc_owns_text(void **state)
{
	char text[] = "{\"name\":\"John\",\"age\":30}";
	struct json_doc doc;
	unsigned int seen = 0;

	(void)state;
	VISIT_JSON_DOC(doc, text, sizeof(text) - 1, {
		/* read without being written to */
		assert_string_equal(text, "{\"name\":\"John\",\"age\":30}");
		memset(text, 'X', sizeof(text));

		VISIT_JSON_STR(doc, "name", name, len, {
			assert_int_equal(len, 4);
			assert_memory_equal(name, "John", 4);
			seen++;
		});
		VISIT_JSON_INT(doc, "age", age, {
			assert_int_equal(age, 30);
			seen++;
		});
		assert_int_equal(seen, 2);
	});
	assert_false(doc.err);
}

/* how many of the visitors find anything under "a" */
static unsigned int
visited(const char *text, size_t len)
{
	struct json_doc doc;
	unsigned int seen = 0;

	VISIT_JSON_DOC(doc, at_end(text, len), len, {
		VISIT_JSON(doc, "a", v, { seen++; });
		VISIT_JSON_INT(doc, "a", n, { seen++; });
		VISIT_JSON_STR(doc, "a", s, size, { seen++; });
		VISIT_JSON_OBJ(doc, "a", o, { seen++; });
		VISIT_JSON_ARRAY(doc, "a", e, { seen++; });
	});
	assert_false(doc.err);
	return seen;
}

/* a document whose root is not an object has no keys, and is not an error */
static void
test_doc_roots(void **state)
{
	static const struct text roots[] = {
		T("[1,2]"), T("[{\"a\":1}]"), T("\"a\""), T("42"), T("null"),
		T("true"), T("{}"), T("{\"b\":1}"),
	};
	unsigned int i;

	(void)state;
	NEEDS_DEPTH(2);
	for (i = 0; i < array_len(roots); i++)
		assert_int_equal(visited(roots[i].text, roots[i].len), 0);
	/* the same question of one that has it: VISIT_JSON, VISIT_JSON_INT */
	assert_int_equal(visited("{\"a\":1}", 7), 2);
}

/*
 * @depth containers inside one another. @fmt is the text one level opens with,
 * and @close what closes it: "[" and ']' for arrays, "{\"a\":" and '}' for
 * objects, the innermost of which gets a value to hold.
 *
 * yyjson has a reader for text that is laid out and another for text that is
 * not, chosen by whether white space follows the first character; "[\n " takes
 * the first and "[" the second.
 */
static int
nested(unsigned int depth, const char *open, char close)
{
	size_t n = strlen(open), len = depth * n + 1 + depth;
	char *text = malloc(len);
	unsigned int i;
	int ok;

	assert_non_null(text);
	for (i = 0; i < depth; i++)
		memcpy(text + i * n, open, n);
	text[depth * n] = '1';
	memset(text + depth * n + 1, close, depth);
	ok = parses(text, len);
	free(text);
	return ok;
}

static void
test_depth(void **state)
{
	static const struct {
		const char	*open;
		char		close;
	} shape[] = {
		{ "[", ']' }, { "[\n ", ']' },
		{ "{\"a\":", '}' }, { "{\n \"a\":", '}' },
	};
	unsigned int i;

	(void)state;
	for (i = 0; i < array_len(shape); i++) {
		assert_true(nested(1, shape[i].open, shape[i].close));
#if YYJSON_READER_DEPTH_LIMIT
		/* as deep as the limit is read, one deeper is not */
		assert_true(nested(YYJSON_READER_DEPTH_LIMIT,
				   shape[i].open, shape[i].close));
		assert_false(nested(YYJSON_READER_DEPTH_LIMIT + 1,
				    shape[i].open, shape[i].close));
#else
		/* no limit: the reader does not recurse, so depth is length */
		assert_true(nested(8, shape[i].open, shape[i].close));
		assert_true(nested(100000, shape[i].open, shape[i].close));
#endif
	}
}

/*
 * The document is a scope: it is released where its block ends, however the
 * block is left. Nothing here can see that happen; a leak is what a run under
 * valgrind or the address sanitizer reports, and each way out is taken.
 */
static int
leaves_by_return(struct json_doc *doc, const char *text, size_t len)
{
	VISIT_JSON_DOC(*doc, text, len, {
		VISIT_JSON_INT(*doc, "a", a, {
			return a;
		});
	});
	return doc->err ? -1 : -2;
}

static void
test_doc_scope(void **state)
{
	static const char outer[] = "{\"a\":1,\"inner\":\"{\\\"a\\\":2}\"}";
	const char *text = outer;
	struct json_doc doc, inner;
	unsigned int i, opened = 0, sum = 0;

	(void)state;
	/* the document is the caller's: released all the same, and it says */
	assert_int_equal(leaves_by_return(&doc, "{\"a\":5}", 7), 5);
	assert_int_equal(doc.err, 0);
	assert_null(doc.root);
	assert_null(doc.mem);
	assert_int_equal(leaves_by_return(&doc, "{\"b\":5}", 7), -2);
	assert_int_equal(leaves_by_return(&doc, "{\"a\":5", 6), -1);
	assert_null(doc.mem);

	/* by break and by continue, which are those of the loop around it */
	for (i = 0; i < 8; i++) {
		VISIT_JSON_DOC(doc, outer, sizeof(outer) - 1, {
			opened++;
			if (i & 1)
				continue;
			if (i == 6)
				break;
		});
		assert_false(doc.err);
		assert_null(doc.mem);
	}
	assert_int_equal(i, 6);
	assert_null(doc.mem);
	assert_int_equal(opened, 7);

	/* by goto */
	VISIT_JSON_DOC(doc, outer, sizeof(outer) - 1, {
		opened++;
		goto out;
	});
	fail();
out:
	assert_int_equal(opened, 8);
	assert_null(doc.mem);

	/* the text and its length are each asked for once */
	i = 0;
	VISIT_JSON_DOC(doc, (i++, text), (sum++, sizeof(outer) - 1), {
		sum += 10;
	});
	assert_false(doc.err);
	assert_int_equal(i, 1);
	assert_int_equal(sum, 11);

	/*
	 * A document inside a document is a document of its own: it is read
	 * from the outer one's memory, each is released at its own closing
	 * brace, and what is wrong with one is not wrong with the other.
	 */
	sum = 0;
	VISIT_JSON_DOC(doc, outer, sizeof(outer) - 1, {
		VISIT_JSON_STR(doc, "inner", str, size, {
			VISIT_JSON_DOC(inner, str, size, {
				VISIT_JSON_INT(inner, "a", a, { sum += a; });
				assert_non_null(doc.mem);
			});
			assert_false(inner.err);
			assert_null(inner.mem);
			VISIT_JSON_DOC(inner, str, size - 1, { fail(); });
			assert_true(inner.err);
			assert_ptr_equal(inner.at, str + size - 1);
		});
		assert_false(doc.err);
		VISIT_JSON_INT(doc, "a", a, { sum += 10 * a; });
	});
	assert_false(doc.err);
	assert_true(inner.err);
	assert_int_equal(sum, 12);

	/* a comma in the block is a comma */
	VISIT_JSON_DOC(doc, outer, sizeof(outer) - 1, {
		int x = 1, y = 2;

		sum = x + y;
	});
	assert_false(doc.err);
	assert_int_equal(sum, 3);
}

/* ---- VISIT_JSON -------------------------------------------------------- */

static void
test_visit(void **state)
{
	struct json_doc doc;
	unsigned int seen = 0;

	(void)state;
	NEEDS_DEPTH(2);
	DOC(doc, "{\"n\":7,\"s\":\"x\",\"z\":null,\"o\":{},\"a\":[],"
		      "\"f\":false}", {
		/* any value at all, of whatever type */
		VISIT_JSON(doc, "n", v, {
			assert_true(yyjson_is_int(v));
			assert_int_equal(yyjson_get_int(v), 7);
			seen++;
		});
		VISIT_JSON(doc, "s", v, {
			assert_true(yyjson_is_str(v));
			seen++;
		});
		VISIT_JSON(doc, "o", v, {
			assert_true(yyjson_is_obj(v));
			seen++;
		});
		VISIT_JSON(doc, "a", v, {
			assert_true(yyjson_is_arr(v));
			seen++;
		});
		VISIT_JSON(doc, "f", v, {
			assert_true(yyjson_is_false(v));
			seen++;
		});
		assert_int_equal(seen, 5);

		/* null is a value: the key is there, the block is given it */
		VISIT_JSON(doc, "z", v, {
			assert_non_null(v);
			assert_true(yyjson_is_null(v));
			seen++;
		});
		assert_int_equal(seen, 6);

		/* a key that is not there is not visited */
		VISIT_JSON(doc, "missing", v, { seen++; });
		VISIT_JSON(doc, "", v, { seen++; });
		assert_int_equal(seen, 6);
	});
	assert_false(doc.err);
}

static int
int_at(yyjson_val *doc, const char *key)
{
	int got = -1;

	JSON_SET_INT(doc, key, got);
	return got;
}

/* a key is its bytes: all of them, and nothing folded */
static void
test_keys(void **state)
{
	struct json_doc doc;

	(void)state;
	DOC(doc, "{\"a\":1,\"A\":2,\"ab\":3,\"\":4,\"\\u0062\":5,"
		      "\"caf\\u00e9\":6,\"k\\u0000x\":7,\"a\":8,\" a\":9}", {
		/* of two members with one name, the first */
		assert_int_equal(int_at(doc.root, "a"), 1);
		assert_int_equal(int_at(doc.root, "A"), 2);
		assert_int_equal(int_at(doc.root, "ab"), 3);
		assert_int_equal(int_at(doc.root, ""), 4);
		/* an escape in a key is the character it stands for */
		assert_int_equal(int_at(doc.root, "b"), 5);
		assert_int_equal(int_at(doc.root, "caf\xc3\xa9"), 6);
		assert_int_equal(int_at(doc.root, " a"), 9);

		assert_int_equal(int_at(doc.root, "abc"), -1);
		assert_int_equal(int_at(doc.root, "B"), -1);
		assert_int_equal(int_at(doc.root, "a "), -1);
		assert_int_equal(int_at(doc.root, "cafe"), -1);
		/* a key with a NUL in it is not the key that stops there */
		assert_int_equal(int_at(doc.root, "k"), -1);
	});
	assert_false(doc.err);
}

/* ---- VISIT_JSON_STR ---------------------------------------------------- */

struct seen_str {
	char		text[32];
	unsigned int	len;
	unsigned int	times;
};

static struct seen_str
str_at(yyjson_val *doc, const char *key)
{
	struct seen_str got;

	memset(&got, 0, sizeof(got));
	VISIT_JSON_STR(doc, key, str, size, {
		assert_true(size < sizeof(got.text));
		/* terminated, though it need not be the only NUL */
		assert_int_equal(str[size], 0);
		memcpy(got.text, str, size);
		got.len = size;
		got.times++;
	});
	return got;
}

static void
test_str(void **state)
{
	static const char *const other[] = { "n", "r", "t", "f", "z", "o",
					     "a", "missing" };
	/* U+00E9, U+20AC, U+1F600: two, three and four bytes */
	static const char utf8[] = "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80";
	struct json_doc doc;
	struct seen_str got;
	unsigned int i;

	(void)state;
	NEEDS_DEPTH(2);
	DOC(doc, "{\"name\":\"John\",\"empty\":\"\","
		      "\"esc\":\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\","
		      "\"uni\":\"\\u00e9\\u20ac\\ud83d\\ude00\","
		      "\"raw\":\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\","
		      "\"nul\":\"a\\u0000b\","
		      "\"n\":1,\"r\":1.5,\"t\":true,\"f\":false,\"z\":null,"
		      "\"o\":{\"name\":\"x\"},\"a\":[\"x\"]}", {
		got = str_at(doc.root, "name");
		assert_int_equal(got.times, 1);
		assert_int_equal(got.len, 4);
		assert_memory_equal(got.text, "John", 4);

		/* an empty string is a string */
		got = str_at(doc.root, "empty");
		assert_int_equal(got.times, 1);
		assert_int_equal(got.len, 0);

		/* escapes are undone */
		got = str_at(doc.root, "esc");
		assert_int_equal(got.times, 1);
		assert_int_equal(got.len, 12);
		assert_memory_equal(got.text, "a\"b\\c/d\b\f\n\r\t", 12);

		/* \u, a surrogate pair included, is UTF-8, as raw bytes are */
		got = str_at(doc.root, "uni");
		assert_int_equal(got.len, 9);
		assert_memory_equal(got.text, utf8, 9);
		got = str_at(doc.root, "raw");
		assert_int_equal(got.len, 9);
		assert_memory_equal(got.text, utf8, 9);

		/* the size is the length: a string may hold a NUL */
		got = str_at(doc.root, "nul");
		assert_int_equal(got.times, 1);
		assert_int_equal(got.len, 3);
		assert_memory_equal(got.text, "a\0b", 3);

		/* what is not a string is not visited, nor is nothing */
		for (i = 0; i < array_len(other); i++)
			assert_int_equal(str_at(doc.root, other[i]).times, 0);
	});
	assert_false(doc.err);
}

/* ---- VISIT_JSON_INT, JSON_SET_INT -------------------------------------- */

static void
test_int(void **state)
{
	static const struct {
		const char	*key;
		int		want;
	} ints[] = {
		{ "zero", 0 }, { "age", 30 }, { "neg", -7 },
		{ "max", 2147483647 }, { "min", -2147483647 - 1 },
	};
	static const char *const other[] = { "real", "exp", "frac", "str", "t",
					     "f", "z", "o", "a", "missing" };
	struct json_doc doc;
	unsigned int i, seen;

	(void)state;
	NEEDS_DEPTH(2);
	DOC(doc, "{\"zero\":0,\"age\":30,\"neg\":-7,\"max\":2147483647,"
		      "\"min\":-2147483648,\"real\":1.5,\"exp\":1e2,"
		      "\"frac\":2.0,"
		      "\"str\":\"30\",\"t\":true,\"f\":false,\"z\":null,"
		      "\"o\":{\"age\":1},\"a\":[1]}", {
		for (i = 0; i < array_len(ints); i++) {
			seen = 0;
			VISIT_JSON_INT(doc, ints[i].key, num, {
				assert_int_equal(num, ints[i].want);
				seen++;
			});
			assert_int_equal(seen, 1);
		}

		/*
		 * An integer is a number written as one. 1e2 and 2.0 have
		 * integral values and are not; "30" is a string; true is not 1.
		 */
		for (i = 0; i < array_len(other); i++) {
			seen = 0;
			VISIT_JSON_INT(doc, other[i], num, { seen++; });
			assert_int_equal(seen, 0);
		}
	});
	assert_false(doc.err);
}

static void
test_set_int(void **state)
{
	struct {
		int		age;
		unsigned int	count;
		long		big;
		u8		small;
		short		gone;
	} e = { -1, 99, -1, 9, 5 };
	struct json_doc doc;

	(void)state;
	DOC(doc, "{\"age\":30,\"count\":4,\"big\":-5,\"small\":7,"
		      "\"real\":1.5,\"str\":\"1\",\"z\":null,\"t\":true}", {
		/* into whatever the caller keeps its number in */
		JSON_SET_INT(doc, "age", e.age);
		JSON_SET_INT(doc, "count", e.count);
		JSON_SET_INT(doc, "big", e.big);
		JSON_SET_INT(doc, "small", e.small);
		assert_int_equal(e.age, 30);
		assert_int_equal(e.count, 4);
		assert_int_equal(e.big, -5);
		assert_int_equal(e.small, 7);

		/* and nothing else is written, so a default survives */
		JSON_SET_INT(doc, "real", e.gone);
		JSON_SET_INT(doc, "str", e.gone);
		JSON_SET_INT(doc, "z", e.gone);
		JSON_SET_INT(doc, "t", e.gone);
		JSON_SET_INT(doc, "missing", e.gone);
		assert_int_equal(e.gone, 5);
	});
	assert_false(doc.err);
}

/* ---- VISIT_JSON_OBJ ---------------------------------------------------- */

static void
test_obj(void **state)
{
	static const char *const other[] = { "list", "s", "n", "z", "t",
					     "missing" };
	struct {
		char		name[16], city[16];
		unsigned int	name_len, city_len;
		int		age;
	} e;
	struct json_doc doc;
	unsigned int i, seen = 0;

	(void)state;
	NEEDS_DEPTH(3);
	memset(&e, 0, sizeof(e));
	DOC(doc, "{\"employee\":{\"name\":\"John\",\"age\":30,"
		      "\"city\":\"NYC\"},"
		      "\"list\":[{\"name\":\"x\"}],\"s\":\"{}\",\"n\":1,"
		      "\"z\":null,"
		      "\"t\":true,\"name\":\"outer\"}", {
		VISIT_JSON_OBJ(doc, "employee", obj, {
			seen++;
			VISIT_JSON_STR(obj, "name", str, len, {
				assert_true(len < sizeof(e.name));
				memcpy(e.name, str, len);
				e.name_len = len;
			});
			VISIT_JSON_STR(obj, "city", str, len, {
				assert_true(len < sizeof(e.city));
				memcpy(e.city, str, len);
				e.city_len = len;
			});
			JSON_SET_INT(obj, "age", e.age);
			/* the members of this object, not of the one around */
			VISIT_JSON(obj, "list", v, { seen += 100; });
		});
		assert_int_equal(seen, 1);
		assert_int_equal(e.name_len, 4);
		assert_string_equal(e.name, "John");
		assert_int_equal(e.city_len, 3);
		assert_string_equal(e.city, "NYC");
		assert_int_equal(e.age, 30);

		/* an array of objects, the text of one: neither is an object */
		for (i = 0; i < array_len(other); i++) {
			seen = 0;
			VISIT_JSON_OBJ(doc, other[i], obj, { seen++; });
			assert_int_equal(seen, 0);
		}
	});
	assert_false(doc.err);
}

/* ---- VISIT_JSON_ARRAY -------------------------------------------------- */

static void
test_array(void **state)
{
	static const char *const cars[] = { "Ford", "BMW", "Fiat" };
	static const char *const types[] = { "uint", "string", "null", "object",
					     "array", "true", "real", "sint" };
	static const char *const other[] = { "none", "o", "s", "n", "z",
					     "missing" };
	struct json_doc doc;
	unsigned int i, n;

	(void)state;
	NEEDS_DEPTH(3);
	DOC(doc, "{\"cars\":[\"Ford\",\"BMW\",\"Fiat\"],\"none\":[],"
		      "\"mixed\":[1,\"a\",null,{},[],true,0.5,-1],"
		      "\"o\":{\"0\":\"x\"},\"s\":\"[1]\",\"n\":3,\"z\":null}", {
		/* each element once, in the order written */
		n = 0;
		VISIT_JSON_ARRAY(doc, "cars", car, {
			assert_true(n < array_len(cars));
			assert_string_equal(yyjson_get_str(car), cars[n]);
			n++;
		});
		assert_int_equal(n, 3);

		/*
		 * Of any type. null in particular is an element: the walk ends
		 * where the array does and not at the first value that tests
		 * as nothing.
		 */
		n = 0;
		VISIT_JSON_ARRAY(doc, "mixed", el, {
			assert_true(n < array_len(types));
			assert_non_null(el);
			assert_string_equal(yyjson_get_type_desc(el), types[n]);
			n++;
		});
		assert_int_equal(n, 8);

		/* an empty array has no elements; the rest are not arrays */
		for (i = 0; i < array_len(other); i++) {
			n = 0;
			VISIT_JSON_ARRAY(doc, other[i], el, { n++; });
			assert_int_equal(n, 0);
		}

		/* the block is the walk's body: break and continue are its */
		n = 0;
		VISIT_JSON_ARRAY(doc, "cars", car, {
			n++;
			if (n == 2)
				break;
		});
		assert_int_equal(n, 2);
		n = 0;
		VISIT_JSON_ARRAY(doc, "mixed", el, {
			if (!yyjson_is_num(el))
				continue;
			n++;
		});
		assert_int_equal(n, 3);
	});
	assert_false(doc.err);
}

/* a document the shape of a JWK set (RFC 7517): arrays in objects in arrays */
static void
test_nested(void **state)
{
	static const char *const kty[] = { "EC", "RSA", "oct" };
	static const unsigned int nops[] = { 2, 1, 0 };
	struct json_doc doc;
	unsigned int keys = 0, ops, all = 0;

	(void)state;
	NEEDS_DEPTH(4);
	DOC(doc, "{\"keys\":[\n"
		      "  {\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"1\","
		      "\"key_ops\":[\"sign\",\"verify\"]},\n"
		      "  {\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"2\","
		      "\"key_ops\":[\"verify\"]},\n"
		      "  {\"kty\":\"oct\",\"kid\":\"3\"}\n"
		      "]}\n", {
		VISIT_JSON_ARRAY(doc, "keys", key, {
			assert_true(keys < array_len(kty));
			VISIT_JSON_STR(key, "kty", str, len, {
				assert_int_equal(len, strlen(kty[keys]));
				assert_memory_equal(str, kty[keys], len);
			});
			VISIT_JSON_STR(key, "kid", str, len, {
				assert_int_equal(len, 1);
				assert_int_equal(str[0], '1' + (int)keys);
			});
			/* a walk inside a walk: each keeps its own place */
			ops = 0;
			VISIT_JSON_ARRAY(key, "key_ops", op, {
				assert_true(yyjson_is_str(op));
				ops++;
			});
			assert_int_equal(ops, nops[keys]);
			all += ops;
			keys++;
		});
		assert_int_equal(keys, 3);
		assert_int_equal(all, 3);
	});
	assert_false(doc.err);
}

/*
 * The names are the caller's. Whatever a macro declares for itself must not
 * capture the ones it is handed, the obvious ones least of all: val, arr, obj,
 * iter, it, k and v are what one calls these things.
 */
static void
test_names(void **state)
{
	static const char *const names[] = { "s", "n" };
	struct json_doc doc;
	int inner = 0, outer = 0, sum = 0, n = 0;
	unsigned int i = 0, seen = 0;

	(void)state;
	NEEDS_DEPTH(3);
	DOC(doc, "{\"o\":{\"s\":\"x\",\"n\":5,\"a\":[1,2],"
		      "\"o\":{\"n\":6}},"
		      "\"s\":\"top\",\"n\":9}", {
		/* a value called what VISIT_JSON_STR and _INT call theirs */
		VISIT_JSON_OBJ(doc, "o", val, {
			VISIT_JSON_STR(val, "s", str, size, {
				assert_int_equal(size, 1);
				assert_int_equal(str[0], 'x');
				seen++;
			});
			VISIT_JSON_INT(val, "n", num, { outer = num; });
			JSON_SET_INT(val, "n", n);
		});
		assert_int_equal(seen, 1);
		assert_int_equal(outer, 5);
		assert_int_equal(n, 5);

		/* and what VISIT_JSON_ARRAY calls its array and its place */
		VISIT_JSON_OBJ(doc, "o", arr, {
			VISIT_JSON_ARRAY(arr, "a", obj, {
				sum += yyjson_get_int(obj);
			});
		});
		assert_int_equal(sum, 3);
		sum = 0;
		VISIT_JSON_OBJ(doc, "o", iter, {
			VISIT_JSON_ARRAY(iter, "a", el, {
				sum += yyjson_get_int(el);
			});
		});
		assert_int_equal(sum, 3);

		/* going down a level under the name of the level above */
		outer = 0;
		VISIT_JSON_OBJ(doc, "o", val, {
			VISIT_JSON_OBJ(val, "o", val, {
				VISIT_JSON_INT(val, "n", num, { inner = num; });
			});
			VISIT_JSON_INT(val, "n", num, { outer = num; });
		});
		assert_int_equal(inner, 6);
		assert_int_equal(outer, 5);

		/* the caller's own variables are still theirs inside a block */
		{
			int val = 41, arr = 42, iter = 43;

			seen = 0;
			VISIT_JSON_STR(doc, "s", str, size, {
				assert_int_equal(val, 41);
				seen++;
			});
			VISIT_JSON_INT(doc, "n", num, {
				assert_int_equal(val, 41);
				seen++;
			});
			VISIT_JSON_OBJ(doc, "o", o, {
				VISIT_JSON_ARRAY(o, "a", el, {
					assert_int_equal(arr, 42);
					assert_int_equal(iter, 43);
					seen++;
				});
			});
			assert_int_equal(seen, 4);
		}

		/* the key is an expression, and is evaluated once */
		seen = 0;
		VISIT_JSON(doc, names[i++], v, { seen++; });
		assert_int_equal(i, 1);
		VISIT_JSON_INT(doc, names[i++], num, { seen++; });
		assert_int_equal(i, 2);
		assert_int_equal(seen, 2);
	});
	assert_false(doc.err);
}

/* ---- tracing ----------------------------------------------------------- */

static void
test_trace_object(void **state)
{
	struct json_doc doc;
	JSON_VAL(it);
	JSON_VAL(v);
	const char *k = "name";

	(void)state;
	NEEDS_DEPTH(3);
	log_capture(logged, sizeof(logged));
	DOC(doc, "{\"employee\":{\"name\":\"John\",\"age\":30,"
		      "\"tags\":[]},"
		      "\"name\":\"top\",\"n\":-1,\"z\":null}", {
		/* an object: itself, then a line for each member */
		v = yyjson_obj_get(doc.root, "employee");
		JSON_TRACE_OBJECT("employee", v);
		assert_logged(LOGGED("json employee: (3) <object>\n"
				     "json employee: name <string>\n"
				     "json employee: age <uint>\n"
				     "json employee: tags <array>\n"));

		/* a string: its text and length. The names test the macro's */
		it = yyjson_obj_get(doc.root, k);
		JSON_TRACE_OBJECT(k, it);
		assert_logged(LOGGED("json name: top(3) <string>\n"));

		/* neither text nor members is still one well-formed line */
		v = yyjson_obj_get(doc.root, "z");
		JSON_TRACE_OBJECT("z", v);
		assert_traced("z", "null");
		v = yyjson_obj_get(doc.root, "n");
		JSON_TRACE_OBJECT("n", v);
		assert_traced("n", "sint");

		/* it is said at debug1, from the function that asked */
		log_capture_caps(LOG_CAP_LEVEL | LOG_CAP_FN);
		JSON_TRACE_OBJECT(k, it);
		assert_logged(LOGGED("debug1: test_trace_object: "
				     "json name: top(3) <string>\n"));

		/* and so is each member of an object */
		log_capture_caps(LOG_CAP_LEVEL);
		v = yyjson_obj_get(doc.root, "employee");
		JSON_TRACE_OBJECT("employee", v);
		assert_logged(LOGGED("debug1: json employee: (3) <object>\n"
				     "debug1: json employee: name <string>\n"
				     "debug1: json employee: age <uint>\n"
				     "debug1: json employee: tags <array>\n"));

		/* a program that is not verbose, or is silent, is not told */
		log_verbose = 0;
		JSON_TRACE_OBJECT(k, it);
		assert_logged("");
		log_verbose = 1;
		log_silent = 1;
		JSON_TRACE_OBJECT(k, it);
		assert_logged("");
	});
	assert_false(doc.err);
	log_release();
}

/* the visitors trace what they find, when the build says so and only then */
static void
test_trace(void **state)
{
	struct json_doc doc;
	unsigned int seen = 0;

	(void)state;
	NEEDS_DEPTH(2);
	log_capture(logged, sizeof(logged));
	DOC(doc, "{\"name\":\"John\",\"o\":{\"a\":1}}", {
		/* reading the document is not a visit: nothing so far */
		assert_logged("");

		VISIT_JSON_STR(doc, "name", str, len, { seen++; });
		VISIT_JSON_OBJ(doc, "o", o, { seen++; });
		assert_int_equal(seen, 2);
		assert_logged(TRACED("json name: John(4) <string>\n"
				     "json o: (1) <object>\n"
				     "json o: a <uint>\n"));

		/* a key that is not there is not found: nothing to say */
		VISIT_JSON_STR(doc, "missing", str, len, { seen++; });
		assert_logged("");
		assert_int_equal(seen, 2);

		/* a visit is traced at debug1, where the visitor is written */
		log_capture_caps(LOG_CAP_LEVEL | LOG_CAP_FN);
		VISIT_JSON_INT(doc, "missing", num, { seen++; });
		VISIT_JSON_STR(doc, "name", str, len, { seen++; });
		assert_logged(TRACED("debug1: test_trace: "
				     "json name: John(4) <string>\n"));

		/* and not at all for a program that is not that verbose */
		log_verbose = 0;
		VISIT_JSON_STR(doc, "name", str, len, { seen++; });
		assert_logged("");
		assert_int_equal(seen, 4);
	});
	assert_false(doc.err);
	log_release();
}

/* ---- the library, as configured ---------------------------------------- */

/* the flags for non-standard JSON work where they were compiled in */
static void
test_non_standard(void **state)
{
	static const char text[] = "{\"a\":1, /* one */ \"b\":[2,],}";
	yyjson_doc *doc;

	(void)state;
	NEEDS_DEPTH(2);
	/* never through <crypto/json.h>, which does not pass them */
	assert_false(parses(text, sizeof(text) - 1));

	doc = yyjson_read(text, sizeof(text) - 1, YYJSON_READ_ALLOW_COMMENTS |
			  YYJSON_READ_ALLOW_TRAILING_COMMAS);
#if YYJSON_DISABLE_NON_STANDARD
	assert_null(doc);
#else
	assert_non_null(doc);
	assert_int_equal(int_at(yyjson_doc_get_root(doc), "a"), 1);
#endif
	yyjson_doc_free(doc);
}

/* a real is the nearest double, with yyjson's conversion and with libc's */
static void
test_real(void **state)
{
	static const double want[] = {
		0.1, -2.5e-3, 3.141592653589793, 1e308,
		1.7976931348623157e308, 2.2250738585072014e-308, 5e-324,
		0.30000000000000004, 123456789012345678901234567890.0, 1e2,
		-0.0,
	};
	struct json_doc doc;
	unsigned int n = 0;

	(void)state;
	NEEDS_DEPTH(2);
	DOC(doc, "{\"r\":[0.1,-2.5e-3,3.141592653589793,1e308,"
		      "1.7976931348623157e308,2.2250738585072014e-308,5e-324,"
		      "0.30000000000000004,123456789012345678901234567890,1e2,"
		      "-0.0]}", {
		VISIT_JSON_ARRAY(doc, "r", el, {
			double got = yyjson_get_real(el);

			assert_true(n < array_len(want));
			assert_true(yyjson_is_real(el));
			/* bit for bit: -0.0 == 0.0, and the sign is part */
			assert_memory_equal(&got, &want[n], sizeof(got));
			n++;
		});
		assert_int_equal(n, array_len(want));
	});
	assert_false(doc.err);
}

#if !YYJSON_DISABLE_WRITER

/* @depth arrays inside one another, built by hand and written out */
static int
writes(unsigned int depth, yyjson_write_code *code)
{
	yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
	yyjson_mut_val *in, *out;
	yyjson_write_err err;
	size_t len = 0;
	unsigned int i;
	char *text;

	assert_non_null(doc);
	in = yyjson_mut_int(doc, 1);
	for (i = 0; i < depth; i++) {
		out = yyjson_mut_arr(doc);
		assert_true(yyjson_mut_arr_append(out, in));
		in = out;
	}
	yyjson_mut_doc_set_root(doc, in);
	text = yyjson_mut_write_opts(doc, 0, NULL, &len, &err);
	*code = err.code;
	if (text)
		assert_int_equal(len, 2 * depth + 1);
	free(text);
	yyjson_mut_doc_free(doc);
	return text != NULL;
}

static void
test_writer(void **state)
{
	static const char text[] = "{\n  \"a\": [1, 2.5, \"x\\n\", null, true],"
				   "\n  \"b\": { }\n}\n";
	yyjson_write_code code;
	yyjson_doc *doc;
	size_t len = 0;
	char *out;

	(void)state;
	assert_true(writes(1, &code));
#if YYJSON_WRITER_DEPTH_LIMIT
	/* the reader's ceiling is the writer's */
	assert_true(writes(YYJSON_WRITER_DEPTH_LIMIT, &code));
	assert_false(writes(YYJSON_WRITER_DEPTH_LIMIT + 1, &code));
	assert_int_equal(code, YYJSON_WRITE_ERROR_DEPTH);
#else
	assert_true(writes(100000, &code));
#endif

	/* laid out on the way in, packed on the way out */
	NEEDS_DEPTH(2);
	doc = yyjson_read(text, sizeof(text) - 1, 0);
	assert_non_null(doc);
	out = yyjson_write(doc, 0, &len);
	assert_non_null(out);
	assert_string_equal(out, "{\"a\":[1,2.5,\"x\\n\",null,true],\"b\":{}}");
	assert_int_equal(len, strlen(out));
	free(out);
	yyjson_doc_free(doc);
}

#endif /* !YYJSON_DISABLE_WRITER */

#if !YYJSON_DISABLE_UTILS

static void
test_utils(void **state)
{
	struct json_doc doc;
	JSON_VAL(v);

	(void)state;
	NEEDS_DEPTH(3);
	DOC(doc, "{\"keys\":[{\"kty\":\"EC\"},"
		      "{\"kty\":\"RSA\",\"a/b\":7}]}", {
		v = yyjson_ptr_get(doc.root, "/keys/1/kty");
		assert_string_equal(yyjson_get_str(v), "RSA");
		v = yyjson_ptr_get(doc.root, "/keys/1");
		assert_int_equal(int_at(v, "a/b"), 7);
		assert_true(yyjson_is_int(yyjson_ptr_get(doc.root,
							 "/keys/1/a~1b")));
		assert_null(yyjson_ptr_get(doc.root, "/keys/2/kty"));
	});
	assert_false(doc.err);
}

#endif /* !YYJSON_DISABLE_UTILS */

#if !YYJSON_DISABLE_INCR_READER

static void
test_incr(void **state)
{
	char text[] = "{\"a\":[1,2,3],\"b\":\"x\"}";
	size_t len = sizeof(text) - 1, have;
	yyjson_incr_state *st;
	yyjson_doc *doc = NULL;
	yyjson_read_err err;

	(void)state;
	NEEDS_DEPTH(2);
	st = yyjson_incr_new(text, len, 0, NULL);
	assert_non_null(st);
	/* a few bytes at a time: more is asked for until all of it is there */
	for (have = 4; have < len; have += 4) {
		doc = yyjson_incr_read(st, have, &err);
		assert_null(doc);
		assert_int_equal(err.code, YYJSON_READ_ERROR_MORE);
	}
	doc = yyjson_incr_read(st, len, &err);
	assert_non_null(doc);
	assert_int_equal(str_at(yyjson_doc_get_root(doc), "b").len, 1);
	yyjson_doc_free(doc);
	yyjson_incr_free(st);
}

#endif /* !YYJSON_DISABLE_INCR_READER */

#if !YYJSON_DISABLE_FILE

static void
test_file(void **state)
{
	char text[] = "{\"a\":1}";
	yyjson_read_err err;
	yyjson_doc *doc;
	FILE *fp;

	(void)state;
	fp = fmemopen(text, sizeof(text) - 1, "r");
	assert_non_null(fp);
	doc = yyjson_read_fp(fp, 0, NULL, &err);
	assert_non_null(doc);
	assert_int_equal(int_at(yyjson_doc_get_root(doc), "a"), 1);
	yyjson_doc_free(doc);
	fclose(fp);
}

#endif /* !YYJSON_DISABLE_FILE */

static int
map_guard(void **state)
{
	long page = sysconf(_SC_PAGESIZE);
	char *map = mmap(NULL, ROOM + page, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	(void)state;
	if (map == MAP_FAILED || ROOM % page ||
	    mprotect(map + ROOM, page, PROT_NONE))
		return -1;
	guard = map + ROOM;
	return 0;
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_doc),
		cmocka_unit_test(test_doc_refused),
		cmocka_unit_test(test_doc_accepted),
		cmocka_unit_test(test_doc_length),
		cmocka_unit_test(test_doc_owns_text),
		cmocka_unit_test(test_doc_scope),
		cmocka_unit_test(test_doc_roots),
		cmocka_unit_test(test_depth),
		cmocka_unit_test(test_visit),
		cmocka_unit_test(test_keys),
		cmocka_unit_test(test_str),
		cmocka_unit_test(test_int),
		cmocka_unit_test(test_set_int),
		cmocka_unit_test(test_obj),
		cmocka_unit_test(test_array),
		cmocka_unit_test(test_nested),
		cmocka_unit_test(test_names),
		cmocka_unit_test(test_trace_object),
		cmocka_unit_test(test_trace),
		cmocka_unit_test(test_non_standard),
		cmocka_unit_test(test_real),
#if !YYJSON_DISABLE_WRITER
		cmocka_unit_test(test_writer),
#endif
#if !YYJSON_DISABLE_UTILS
		cmocka_unit_test(test_utils),
#endif
#if !YYJSON_DISABLE_INCR_READER
		cmocka_unit_test(test_incr),
#endif
#if !YYJSON_DISABLE_FILE
		cmocka_unit_test(test_file),
#endif
	};

	return cmocka_run_group_tests_name("json", tests, map_guard, NULL);
}
