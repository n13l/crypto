/*
 * Jansson, the JSON library a C program is most likely to be linked with
 * already: a tree of reference-counted values, objects as hash tables.
 */
#include <jansson.h>

#include "compare.h"

static uint64_t
fold_str(uint64_t h, json_t *obj, const char *key)
{
	json_t *val = json_object_get(obj, key);

	if (!json_is_string(val))
		return h;
	return cmp_fold(h, json_string_value(val), json_string_length(val));
}

static uint64_t
fold_int(uint64_t h, json_t *obj, const char *key)
{
	json_t *val = json_object_get(obj, key);

	if (!json_is_integer(val))
		return h;
	return cmp_fold_u64(h, (uint64_t)(int)json_integer_value(val));
}

static uint64_t
jansson_parse(const unsigned char *text, size_t len)
{
	json_t *doc = json_loadb((const char *)text, len, JSON_DECODE_ANY,
	                         NULL);

	if (!doc)
		return 0;
	json_decref(doc);
	return 1;
}

static uint64_t
jansson_jwk(const unsigned char *text, size_t len)
{
	static const char *const members[] = { "kty", "crv", "x", "y", "n",
	                                       "e", "kid" };
	json_t *doc = json_loadb((const char *)text, len, JSON_DECODE_ANY,
	                         NULL);
	uint64_t h = CMP_FOLD_INIT;
	int shape = json_is_string(json_object_get(doc, "kty"));

	for (unsigned int i = 0; i < sizeof(members) / sizeof(members[0]); i++)
		h = fold_str(h, doc, members[i]);
	json_decref(doc);
	return shape ? h : 0;
}

static uint64_t
jansson_jwks(const unsigned char *text, size_t len)
{
	json_t *doc = json_loadb((const char *)text, len, JSON_DECODE_ANY,
	                         NULL);
	json_t *keys = json_object_get(doc, "keys"), *key;
	uint64_t h = CMP_FOLD_INIT;
	size_t i;

	json_array_foreach(keys, i, key) {
		h = fold_str(h, key, "kid");
		h = fold_str(h, key, "kty");
		h = fold_str(h, key, "n");
		h = fold_str(h, key, "e");
	}
	i = json_array_size(keys);
	json_decref(doc);
	return i ? h : 0;
}

static uint64_t
jansson_tweets(const unsigned char *text, size_t len)
{
	json_t *doc = json_loadb((const char *)text, len, JSON_DECODE_ANY,
	                         NULL);
	json_t *list = json_object_get(doc, "statuses"), *tweet, *user;
	uint64_t h = CMP_FOLD_INIT;
	size_t i;

	json_array_foreach(list, i, tweet) {
		h = fold_str(h, tweet, "created_at");
		h = fold_str(h, tweet, "text");
		h = fold_int(h, tweet, "retweet_count");
		user = json_object_get(tweet, "user");
		if (json_is_object(user)) {
			h = fold_str(h, user, "screen_name");
			h = fold_int(h, user, "followers_count");
		}
	}
	i = json_array_size(list);
	json_decref(doc);
	return i ? h : 0;
}

struct walked {
	uint64_t values, bytes, ints, reals;
};

static void
walk(json_t *val, struct walked *w)
{
	const char *key;
	json_t *item;
	size_t i;

	w->values++;
	switch (json_typeof(val)) {
	case JSON_OBJECT:
		json_object_foreach(val, key, item) {
			w->bytes += strlen(key);
			walk(item, w);
		}
		break;
	case JSON_ARRAY:
		json_array_foreach(val, i, item)
			walk(item, w);
		break;
	case JSON_STRING:
		w->bytes += json_string_length(val);
		break;
	case JSON_INTEGER:
		w->ints += (uint64_t)json_integer_value(val);
		break;
	case JSON_REAL:
		w->reals += cmp_fold_double(0, json_real_value(val));
		break;
	default:
		break;
	}
}

static uint64_t
jansson_walk(const unsigned char *text, size_t len)
{
	json_t *doc = json_loadb((const char *)text, len, JSON_DECODE_ANY,
	                         NULL);
	struct walked w = { 0, 0, 0, 0 };
	uint64_t h = CMP_FOLD_INIT;

	if (!doc)
		return 0;
	walk(doc, &w);
	json_decref(doc);
	h = cmp_fold_u64(h, w.values);
	h = cmp_fold_u64(h, w.bytes);
	h = cmp_fold_u64(h, w.ints);
	return cmp_fold_u64(h, w.reals);
}

static const struct contestant all[] = {
	{ "parse", "jansson", "json_loadb()", jansson_parse, 0 },
	{ "jwk", "jansson", "json_object_get()", jansson_jwk, 0 },
	{ "jwks", "jansson", "json_object_get()", jansson_jwks, 0 },
	{ "tweets", "jansson", "json_object_get()", jansson_tweets, 0 },
	{ "walk", "jansson", "its own iterators", jansson_walk, 0 },
};

const struct contestants json_jansson = {
	all, sizeof(all) / sizeof(all[0]), "jansson " JANSSON_VERSION,
};
