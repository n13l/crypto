/*
 * simdjson: the one C++ file here, and the only place that sees it.
 *
 * Three things come out of it. simdjson used as its documentation says to,
 * through both of its interfaces, which is the existing library the tree's
 * visitors are compared with. Its first stage alone, which is where the SIMD
 * is and so the least any design built on it could cost. And the parse that
 * json-tape.h asks for, a tape handed back across extern "C".
 *
 * Built without exceptions and without RTTI, which simdjson supports and
 * which is all a C program wants of a C++ library: every call here returns
 * an error code and nothing unwinds.
 */
#include <new>
#include <string>

#include "simdjson.h"

#include "compare.h"
#include "json-tape.h"

using namespace simdjson;

/* ---- the tape, for json-tape.h ----------------------------------------- */

static dom::parser tape_parser;
static dom::document tape_doc;

static void
tape_of(struct sjt_doc *out, dom::document &doc, error_code error)
{
	out->tape = error ? nullptr : doc.tape.get();
	out->strs = error ? nullptr : doc.string_buf.get();
}

extern "C" void
sjt_parse_kept(struct sjt_doc *out, const void *text, size_t len)
{
	out->owner = nullptr;
	tape_of(out, tape_doc,
	        tape_parser.parse_into_document(tape_doc,
	                (const uint8_t *)text, len, false).error());
}

extern "C" void
sjt_parse_unpadded(struct sjt_doc *out, const void *text, size_t len)
{
	out->owner = nullptr;
	tape_of(out, tape_doc,
	        tape_parser.parse_into_document_unpadded(tape_doc,
	                (const uint8_t *)text, len).error());
}

extern "C" void
sjt_parse_copied(struct sjt_doc *out, const void *text, size_t len)
{
	out->owner = nullptr;
	tape_of(out, tape_doc,
	        tape_parser.parse_into_document(tape_doc,
	                (const uint8_t *)text, len, true).error());
}

/* a parser and a document that belong to one VISIT_JSON_DOC() */
struct owned {
	dom::parser parser;
	dom::document doc;
};

extern "C" void
sjt_parse_fresh(struct sjt_doc *out, const void *text, size_t len)
{
	owned *o = new (std::nothrow) owned;

	out->owner = o;
	out->tape = nullptr;
	out->strs = nullptr;
	if (o)
		tape_of(out, o->doc,
		        o->parser.parse_into_document(o->doc,
		                (const uint8_t *)text, len, false).error());
}

/*
 * One parser for the program, but a document of its own for each
 * VISIT_JSON_DOC(): what <crypto/json.h> promises today, two documents alive
 * at once, which the kept document above cannot do.
 */
extern "C" void
sjt_parse_owned(struct sjt_doc *out, const void *text, size_t len)
{
	dom::document *doc = new (std::nothrow) dom::document;

	out->owner = nullptr;
	out->tape = nullptr;
	out->strs = nullptr;
	if (!doc)
		return;
	tape_of(out, *doc,
	        tape_parser.parse_into_document(*doc, (const uint8_t *)text,
	                                        len, false).error());
	/* tagged, so that sjt_release() knows which of the two it holds */
	out->owner = (void *)((uintptr_t)doc | 1);
}

extern "C" void
sjt_release(struct sjt_doc *doc)
{
	uintptr_t owner = (uintptr_t)doc->owner;

	if (owner & 1)
		delete (dom::document *)(owner & ~(uintptr_t)1);
	else
		delete (owned *)doc->owner;
}

/* ---- the DOM ----------------------------------------------------------- */

static dom::parser dom_parser;

static inline uint64_t
fold_str(uint64_t h, dom::object obj, std::string_view key)
{
	std::string_view str;

	if (obj[key].get_string().get(str))
		return h;
	return cmp_fold(h, str.data(), str.size());
}

static inline uint64_t
fold_int(uint64_t h, dom::object obj, std::string_view key)
{
	int64_t num;
	uint64_t big;

	if (!obj[key].get_int64().get(num))
		return cmp_fold_u64(h, (uint64_t)(int)num);
	if (!obj[key].get_uint64().get(big))
		return cmp_fold_u64(h, (uint64_t)(int)big);
	return h;
}

static uint64_t
dom_parse(const unsigned char *text, size_t len)
{
	return !dom_parser.parse(text, len, false).error();
}

static uint64_t
dom_parse_unpadded(const unsigned char *text, size_t len)
{
	return !dom_parser.parse_unpadded(text, len).error();
}

static uint64_t
dom_parse_copied(const unsigned char *text, size_t len)
{
	return !dom_parser.parse(text, len, true).error();
}

static uint64_t
dom_parse_fresh(const unsigned char *text, size_t len)
{
	dom::parser parser;

	return !parser.parse(text, len, false).error();
}

static uint64_t
dom_jwk(const unsigned char *text, size_t len)
{
	static const char *const members[] = { "kty", "crv", "x", "y", "n",
	                                       "e", "kid" };
	uint64_t h = CMP_FOLD_INIT;
	std::string_view kty;
	dom::object obj;

	if (dom_parser.parse(text, len, false).get_object().get(obj) ||
	    obj["kty"].get_string().get(kty))
		return 0;
	for (const char *member : members)
		h = fold_str(h, obj, member);
	return h;
}

static uint64_t
dom_jwks(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	dom::array keys;
	dom::object obj;

	if (dom_parser.parse(text, len, false)["keys"].get_array().get(keys) ||
	    !keys.size())
		return 0;
	for (dom::element key : keys) {
		if (key.get_object().get(obj))
			continue;
		h = fold_str(h, obj, "kid");
		h = fold_str(h, obj, "kty");
		h = fold_str(h, obj, "n");
		h = fold_str(h, obj, "e");
	}
	return h;
}

static uint64_t
dom_tweets(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT;
	dom::object tweet, user;
	dom::array list;

	if (dom_parser.parse(text, len, false)["statuses"].get_array()
	            .get(list) || !list.size())
		return 0;
	for (dom::element item : list) {
		if (item.get_object().get(tweet))
			continue;
		h = fold_str(h, tweet, "created_at");
		h = fold_str(h, tweet, "text");
		h = fold_int(h, tweet, "retweet_count");
		if (!tweet["user"].get_object().get(user)) {
			h = fold_str(h, user, "screen_name");
			h = fold_int(h, user, "followers_count");
		}
	}
	return h;
}

struct walked {
	uint64_t values, bytes, ints, reals;

	uint64_t fold() const
	{
		uint64_t h = CMP_FOLD_INIT;

		h = cmp_fold_u64(h, values);
		h = cmp_fold_u64(h, bytes);
		h = cmp_fold_u64(h, ints);
		return cmp_fold_u64(h, reals);
	}
};

static void
dom_walk_value(dom::element val, walked &w)
{
	std::string_view str;
	dom::object obj;
	dom::array arr;
	uint64_t big = 0;
	int64_t num = 0;
	double real = 0;

	w.values++;
	switch (val.type()) {
	case dom::element_type::OBJECT:
		if (val.get(obj))
			break;
		for (dom::key_value_pair member : obj) {
			w.bytes += member.key.size();
			dom_walk_value(member.value, w);
		}
		break;
	case dom::element_type::ARRAY:
		if (val.get(arr))
			break;
		for (dom::element item : arr)
			dom_walk_value(item, w);
		break;
	case dom::element_type::STRING:
		if (!val.get(str))
			w.bytes += str.size();
		break;
	case dom::element_type::INT64:
		if (!val.get(num))
			w.ints += (uint64_t)num;
		break;
	case dom::element_type::UINT64:
		if (!val.get(big))
			w.ints += big;
		break;
	case dom::element_type::DOUBLE:
		if (!val.get(real))
			w.reals += cmp_fold_double(0, real);
		break;
	default:
		break;
	}
}

static uint64_t
dom_walk(const unsigned char *text, size_t len)
{
	walked w = { 0, 0, 0, 0 };
	dom::element root;

	if (dom_parser.parse(text, len, false).get(root))
		return 0;
	dom_walk_value(root, w);
	return w.fold();
}

/* ---- On-Demand --------------------------------------------------------- */

static ondemand::parser od_parser;

static inline uint64_t
fold_str(uint64_t h, ondemand::object &obj, std::string_view key)
{
	std::string_view str;

	if (obj[key].get_string().get(str))
		return h;
	return cmp_fold(h, str.data(), str.size());
}

static inline uint64_t
fold_int(uint64_t h, ondemand::object &obj, std::string_view key)
{
	int64_t num;

	if (obj[key].get_int64().get(num))
		return h;
	return cmp_fold_u64(h, (uint64_t)(int)num);
}

/*
 * By key, in the order the task asks: On-Demand used as a DOM is used. It
 * reads forwards, so a key asked for after the parser has passed it, or one
 * that is not there, costs another turn round the object.
 */
static uint64_t
od_jwk(const unsigned char *text, size_t len)
{
	static const char *const members[] = { "kty", "crv", "x", "y", "n",
	                                       "e", "kid" };
	uint64_t h = CMP_FOLD_INIT;
	ondemand::document doc;
	ondemand::object obj;
	std::string_view kty;

	if (od_parser.iterate(text, len, len + CMP_PADDING).get(doc) ||
	    doc.get_object().get(obj) || obj["kty"].get_string().get(kty))
		return 0;
	for (const char *member : members)
		h = fold_str(h, obj, member);
	return h;
}

static uint64_t
od_jwks(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT, n = 0;
	ondemand::document doc;
	ondemand::array keys;
	ondemand::object obj;

	if (od_parser.iterate(text, len, len + CMP_PADDING).get(doc) ||
	    doc["keys"].get_array().get(keys))
		return 0;
	for (auto key : keys) {
		n++;
		if (key.get_object().get(obj))
			continue;
		h = fold_str(h, obj, "kid");
		h = fold_str(h, obj, "kty");
		h = fold_str(h, obj, "n");
		h = fold_str(h, obj, "e");
	}
	return n ? h : 0;
}

static uint64_t
od_tweets(const unsigned char *text, size_t len)
{
	uint64_t h = CMP_FOLD_INIT, n = 0;
	ondemand::object tweet, user;
	ondemand::document doc;
	ondemand::array list;

	if (od_parser.iterate(text, len, len + CMP_PADDING).get(doc) ||
	    doc["statuses"].get_array().get(list))
		return 0;
	for (auto item : list) {
		n++;
		if (item.get_object().get(tweet))
			continue;
		h = fold_str(h, tweet, "created_at");
		h = fold_str(h, tweet, "text");
		h = fold_int(h, tweet, "retweet_count");
		if (!tweet["user"].get_object().get(user)) {
			h = fold_str(h, user, "screen_name");
			h = fold_int(h, user, "followers_count");
		}
	}
	return n ? h : 0;
}

/*
 * The same answers the way On-Demand is meant to be used: one pass over the
 * members of each object, in the order the document has them, taking the
 * ones the task wants as they go by. What is taken is folded afterwards, in
 * the task's order, so that the checksum is the one everybody else returns.
 */
struct text {
	std::string_view str;
	bool have = false;

	uint64_t fold(uint64_t h) const
	{
		return have ? cmp_fold(h, str.data(), str.size()) : h;
	}
};

struct number {
	int64_t num = 0;
	bool have = false;

	uint64_t fold(uint64_t h) const
	{
		return have ? cmp_fold_u64(h, (uint64_t)(int)num) : h;
	}
};

template <typename Field> static inline void
take(Field &field, text &into)
{
	into.have = !field.value().get_string().get(into.str);
}

template <typename Field> static inline void
take(Field &field, number &into)
{
	into.have = !field.value().get_int64().get(into.num);
}

static uint64_t
od_pass_jwk(const unsigned char *text_, size_t len)
{
	text kty, crv, x, y, n, e, kid;
	uint64_t h = CMP_FOLD_INIT;
	ondemand::document doc;
	ondemand::object obj;

	if (od_parser.iterate(text_, len, len + CMP_PADDING).get(doc) ||
	    doc.get_object().get(obj))
		return 0;
	for (auto field : obj) {
		ondemand::raw_json_string key;

		if (field.key().get(key))
			return 0;
		if (key == "kty")
			take(field, kty);
		else if (key == "crv")
			take(field, crv);
		else if (key == "x")
			take(field, x);
		else if (key == "y")
			take(field, y);
		else if (key == "n")
			take(field, n);
		else if (key == "e")
			take(field, e);
		else if (key == "kid")
			take(field, kid);
	}
	if (!kty.have)
		return 0;
	h = kty.fold(h);
	h = crv.fold(h);
	h = x.fold(h);
	h = y.fold(h);
	h = n.fold(h);
	h = e.fold(h);
	return kid.fold(h);
}

static uint64_t
od_pass_jwks(const unsigned char *text_, size_t len)
{
	uint64_t h = CMP_FOLD_INIT, count = 0;
	ondemand::document doc;
	ondemand::array keys;
	ondemand::object obj;

	if (od_parser.iterate(text_, len, len + CMP_PADDING).get(doc) ||
	    doc["keys"].get_array().get(keys))
		return 0;
	for (auto item : keys) {
		text kid, kty, n, e;

		count++;
		if (item.get_object().get(obj))
			continue;
		for (auto field : obj) {
			ondemand::raw_json_string key;

			if (field.key().get(key))
				return 0;
			if (key == "kid")
				take(field, kid);
			else if (key == "kty")
				take(field, kty);
			else if (key == "n")
				take(field, n);
			else if (key == "e")
				take(field, e);
		}
		h = kid.fold(h);
		h = kty.fold(h);
		h = n.fold(h);
		h = e.fold(h);
	}
	return count ? h : 0;
}

static uint64_t
od_pass_tweets(const unsigned char *text_, size_t len)
{
	uint64_t h = CMP_FOLD_INIT, count = 0;
	ondemand::object tweet, user;
	ondemand::document doc;
	ondemand::array list;

	if (od_parser.iterate(text_, len, len + CMP_PADDING).get(doc) ||
	    doc["statuses"].get_array().get(list))
		return 0;
	for (auto item : list) {
		text created, body, name;
		number retweets, followers;
		bool have_user = false;

		count++;
		if (item.get_object().get(tweet))
			continue;
		for (auto field : tweet) {
			ondemand::raw_json_string key;

			if (field.key().get(key))
				return 0;
			if (key == "created_at") {
				take(field, created);
			} else if (key == "text") {
				take(field, body);
			} else if (key == "retweet_count") {
				take(field, retweets);
			} else if (key == "user") {
				if (field.value().get_object().get(user))
					continue;
				have_user = true;
				for (auto inner : user) {
					if (inner.key().get(key))
						return 0;
					if (key == "screen_name")
						take(inner, name);
					else if (key == "followers_count")
						take(inner, followers);
				}
			}
		}
		h = created.fold(h);
		h = body.fold(h);
		h = retweets.fold(h);
		if (have_user) {
			h = name.fold(h);
			h = followers.fold(h);
		}
	}
	return count ? h : 0;
}

static bool
od_walk_value(ondemand::value val, walked &w)
{
	ondemand::json_type type;
	ondemand::number num;
	std::string_view str;
	ondemand::object obj;
	ondemand::array arr;
	ondemand::value inner;
	bool flag;

	w.values++;
	if (val.type().get(type))
		return false;
	switch (type) {
	case ondemand::json_type::object:
		if (val.get_object().get(obj))
			return false;
		for (auto field : obj) {
			if (field.unescaped_key().get(str) ||
			    field.value().get(inner))
				return false;
			w.bytes += str.size();
			if (!od_walk_value(inner, w))
				return false;
		}
		return true;
	case ondemand::json_type::array:
		if (val.get_array().get(arr))
			return false;
		for (auto item : arr) {
			if (item.get(inner) || !od_walk_value(inner, w))
				return false;
		}
		return true;
	case ondemand::json_type::string:
		if (val.get_string().get(str))
			return false;
		w.bytes += str.size();
		return true;
	case ondemand::json_type::number:
		if (val.get_number().get(num))
			return false;
		if (num.is_int64())
			w.ints += (uint64_t)num.get_int64();
		else if (num.is_uint64())
			w.ints += num.get_uint64();
		else
			w.reals += cmp_fold_double(0, num.get_double());
		return true;
	case ondemand::json_type::boolean:
		return !val.get_bool().get(flag);
	default:
		return !val.is_null().get(flag) && flag;
	}
}

static uint64_t
od_walk(const unsigned char *text, size_t len)
{
	walked w = { 0, 0, 0, 0 };
	ondemand::document doc;
	ondemand::value root;

	/* a document that is one scalar is not a value to On-Demand: the
	 * DOM answers for those, which are nobody's benchmark */
	if (od_parser.iterate(text, len, len + CMP_PADDING).get(doc) ||
	    doc.get_value().get(root))
		return dom_walk(text, len);
	if (!od_walk_value(root, w) || !doc.at_end())
		return 0;
	return w.fold();
}

/* ---- the first stage alone --------------------------------------------- */

/*
 * Where the structure of the document is: one 32-bit offset for every brace,
 * bracket, colon, comma and start of a value, found sixty-four bytes at a
 * time, with the UTF-8 checked on the way. No value is read and nothing is
 * built. This is the floor under any design that keeps simdjson's SIMD, its
 * own included, and it is what a reader written over the index instead of
 * over a tape would start from.
 */
static std::unique_ptr<internal::dom_parser_implementation> stage1;
static size_t stage1_capacity;

static uint64_t
stage1_only(const unsigned char *text, size_t len)
{
	if (!stage1 || stage1_capacity <= len) {
		const implementation *simd = get_active_implementation();
		size_t capacity = len + CMP_PADDING;

		if (simd->create_dom_parser_implementation(capacity,
		            DEFAULT_MAX_DEPTH, stage1))
			return 0;
		stage1_capacity = capacity;
	}
	if (stage1->stage1(text, len, stage1_mode::regular))
		return 0;
	return stage1->n_structural_indexes;
}

#define LIB "simdjson"

static const struct contestant all[] = {
	{ "parse", LIB, "DOM, parser kept", dom_parse, CMP_PADDED },
	{ "parse", LIB, "DOM, parser kept, parse_unpadded()",
	  dom_parse_unpadded, 0 },
	{ "parse", LIB, "DOM, parser kept, input copied", dom_parse_copied,
	  0 },
	{ "parse", LIB, "DOM, a parser for each document", dom_parse_fresh,
	  CMP_PADDED },
	{ "parse", LIB, "stage 1 only: the structure", stage1_only,
	  CMP_PADDED | CMP_PART },

	{ "jwk", LIB, "DOM, lookups by key", dom_jwk, CMP_PADDED },
	{ "jwk", LIB, "On-Demand, lookups by key", od_jwk, CMP_PADDED },
	{ "jwk", LIB, "On-Demand, one pass", od_pass_jwk, CMP_PADDED },

	{ "jwks", LIB, "DOM, lookups by key", dom_jwks, CMP_PADDED },
	{ "jwks", LIB, "On-Demand, lookups by key", od_jwks, CMP_PADDED },
	{ "jwks", LIB, "On-Demand, one pass", od_pass_jwks, CMP_PADDED },

	{ "tweets", LIB, "DOM, lookups by key", dom_tweets, CMP_PADDED },
	{ "tweets", LIB, "On-Demand, lookups by key", od_tweets,
	  CMP_PADDED },
	{ "tweets", LIB, "On-Demand, one pass", od_pass_tweets, CMP_PADDED },

	{ "walk", LIB, "DOM", dom_walk, CMP_PADDED },
	{ "walk", LIB, "On-Demand", od_walk, CMP_PADDED },
};

static const std::string version = std::string("simdjson " SIMDJSON_VERSION
	" (") + get_active_implementation()->name() + ")";

extern "C" const struct contestants json_simdjson = {
	all, sizeof(all) / sizeof(all[0]), version.c_str(),
};
