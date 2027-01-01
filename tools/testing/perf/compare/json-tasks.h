/*
 * The tasks, written once against <crypto/json.h> and compiled once for each
 * backend that header is given: whoever includes this has chosen the backend,
 * and names the functions through TASK(). No include guard, for that reason.
 *
 * That the same source runs on two backends is half of what the comparison
 * is about. A backend that needed the callers rewritten would not be one.
 *
 * What a task reads, and so what every other contestant has to read to be
 * given the same checksum:
 *
 *   parse    the document, whole, and nothing out of it: 1 when it is JSON
 *   jwk      a key (RFC 7517): the strings kty, crv, x, y, n, e and kid of
 *            the root, those that are there, in that order
 *   jwks     a key set: for each member of the array "keys", its strings
 *            kid, kty, n and e
 *   tweets   a Twitter search result, the file every JSON benchmark has: for
 *            each member of "statuses" the strings created_at and text, the
 *            integer retweet_count, and of its "user" the string screen_name
 *            and the integer followers_count
 *
 * A task returns 0 for a document that is not of its shape, and the harness
 * then leaves that task out for that document.
 */

/* a member that is a string, or one that is an integer, into the checksum */
#define FOLD_STR(obj, key) \
	VISIT_JSON_STR(obj, key, str, size, { h = cmp_fold(h, str, size); })
#define FOLD_INT(obj, key) \
	VISIT_JSON_INT(obj, key, num, { h = cmp_fold_u64(h, (uint64_t)num); })

static uint64_t
TASK(parse)(const unsigned char *text, size_t len)
{
	struct json_doc doc;

	VISIT_JSON_DOC(doc, text, len, { });
	return !doc.err;
}

static uint64_t
TASK(jwk)(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	struct json_doc doc;
	unsigned int shape = 0;

	VISIT_JSON_DOC(doc, text, len, {
		VISIT_JSON_STR(doc, "kty", str, size, {
			h = cmp_fold(h, str, size);
			shape = 1;
		});
		FOLD_STR(doc, "crv");
		FOLD_STR(doc, "x");
		FOLD_STR(doc, "y");
		FOLD_STR(doc, "n");
		FOLD_STR(doc, "e");
		FOLD_STR(doc, "kid");
	});
	return shape ? h : 0;
}

static uint64_t
TASK(jwks)(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	struct json_doc doc;
	unsigned int shape = 0;

	VISIT_JSON_DOC(doc, text, len, {
		VISIT_JSON_ARRAY(doc, "keys", key, {
			shape = 1;
			FOLD_STR(key, "kid");
			FOLD_STR(key, "kty");
			FOLD_STR(key, "n");
			FOLD_STR(key, "e");
		});
	});
	return shape ? h : 0;
}

static uint64_t
TASK(tweets)(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	struct json_doc doc;
	unsigned int shape = 0;

	VISIT_JSON_DOC(doc, text, len, {
		VISIT_JSON_ARRAY(doc, "statuses", tweet, {
			shape = 1;
			FOLD_STR(tweet, "created_at");
			FOLD_STR(tweet, "text");
			FOLD_INT(tweet, "retweet_count");
			VISIT_JSON_OBJ(tweet, "user", user, {
				FOLD_STR(user, "screen_name");
				FOLD_INT(user, "followers_count");
			});
		});
	});
	return shape ? h : 0;
}

#undef FOLD_STR
#undef FOLD_INT
