/*
 * <crypto/json.h> as it is today, over yyjson, and yyjson without it.
 *
 * The first set is this tree's line in every table: the visitors, with the
 * yyjson the configuration builds (run.sh compiles modules/transform/json in,
 * with the options of the object directory it was pointed at).
 *
 * The second is yyjson's own interface, for the two things the visitors do
 * not do: read a document into memory the caller already has, and walk one
 * without knowing its keys.
 */
#define USE_YYJSON 1
#include <crypto/json.h>

#include "compare.h"

#define TASK(name) visit_##name
#include "json-tasks.h"
#undef TASK

/*
 * yyjson_read() takes its memory from malloc(), and gives it back. Read into
 * a pool on the stack it calls neither, which is what the difference between
 * this line and the one above it is: the price of the allocator in a small
 * document. A document the pool cannot hold falls back to the heap.
 */
static uint64_t
pool_parse(const unsigned char *text, size_t len)
{
	char pool[16384];
	yyjson_alc alc;
	yyjson_doc *doc;
	uint64_t ok;

	if (yyjson_read_max_memory_usage(len, 0) > sizeof(pool) ||
	    !yyjson_alc_pool_init(&alc, pool, sizeof(pool)))
		return visit_parse(text, len);
	doc = yyjson_read_opts((char *)(uintptr_t)text, len, 0, &alc, NULL);
	ok = doc != NULL;
	yyjson_doc_free(doc);
	return ok;
}

struct walked {
	uint64_t values, bytes, ints, reals;
};

static void
walk(yyjson_val *val, struct walked *w)
{
	yyjson_val *key, *item;
	yyjson_obj_iter obj;
	yyjson_arr_iter arr;

	w->values++;
	switch (yyjson_get_type(val)) {
	case YYJSON_TYPE_OBJ:
		yyjson_obj_iter_init(val, &obj);
		while ((key = yyjson_obj_iter_next(&obj))) {
			w->bytes += yyjson_get_len(key);
			walk(yyjson_obj_iter_get_val(key), w);
		}
		break;
	case YYJSON_TYPE_ARR:
		yyjson_arr_iter_init(val, &arr);
		while ((item = yyjson_arr_iter_next(&arr)))
			walk(item, w);
		break;
	case YYJSON_TYPE_STR:
		w->bytes += yyjson_get_len(val);
		break;
	case YYJSON_TYPE_NUM:
		if (yyjson_is_real(val))
			w->reals += cmp_fold_double(0, yyjson_get_real(val));
		else
			w->ints += yyjson_get_uint(val);
		break;
	default:
		break;
	}
}

/*
 * Every value in the document, the task the visitors have no way to say:
 * how many there are, the bytes of every string and key, and the numbers.
 * Sums, so that the order a library keeps an object's members in is not part
 * of the answer.
 */
static uint64_t
raw_walk(const unsigned char *text, size_t len)
{
	yyjson_doc *doc = yyjson_read((char *)(uintptr_t)text, len, 0);
	struct walked w = { 0, 0, 0, 0 };
	uint64_t h = CMP_FOLD_INIT;

	if (!doc)
		return 0;
	walk(yyjson_doc_get_root(doc), &w);
	yyjson_doc_free(doc);
	h = cmp_fold_u64(h, w.values);
	h = cmp_fold_u64(h, w.bytes);
	h = cmp_fold_u64(h, w.ints);
	return cmp_fold_u64(h, w.reals);
}

static const struct contestant all[] = {
	{ "parse", "crypto/json.h", "visitors over yyjson", visit_parse,
	  CMP_OURS },
	{ "parse", "yyjson", "read into a pool on the stack", pool_parse, 0 },
	{ "jwk", "crypto/json.h", "visitors over yyjson", visit_jwk,
	  CMP_OURS },
	{ "jwks", "crypto/json.h", "visitors over yyjson", visit_jwks,
	  CMP_OURS },
	{ "tweets", "crypto/json.h", "visitors over yyjson", visit_tweets,
	  CMP_OURS },
	/* the visitors cannot walk: yyjson itself stands in for the tree */
	{ "walk", "yyjson", "its own iterators", raw_walk, CMP_OURS },
};

const struct contestants json_yyjson = {
	all, sizeof(all) / sizeof(all[0]), "yyjson " YYJSON_VERSION_STRING,
};
