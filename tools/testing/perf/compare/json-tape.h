/*
 * A backend for <crypto/json.h> that is not one yet: the visitors over the
 * tape simdjson parses a document to. It is here to be measured, and it
 * defines the same macros so that json-tasks.h compiles against it unchanged.
 *
 * simdjson is C++ and this tree is not, and the usual way across is a shim:
 * an extern "C" function for each thing a caller might ask a document. That
 * makes every visitor a call into another language's object file, which is
 * the cost <crypto/asn1.h> was written to not have.
 *
 * What is here crosses once. simdjson's DOM parser writes a document out as
 * an array of 64-bit words in document order, the tape, and that format is
 * documented (doc/tape.md in its tree) and is plain data: a type in the top
 * byte of a word and 56 bits of payload, strings beside it with their lengths
 * in front, and in the word that opens an object or an array the index of
 * the word after its end. So C++ is asked one question, "parse this", and
 * everything a visitor does afterwards is C reading an array, inline. The
 * SIMD is all in that one call: finding the structure, checking the UTF-8,
 * the numbers and the strings.
 *
 * The cost of the design is the coupling. The tape is documented but it is
 * simdjson's own, and a backend built on it has to be pinned to the simdjson
 * it was tested with.
 *
 * SJT_PARSE names the function that parses, and SJT() the family of
 * accessors: both are the includer's to set, which is how one source is
 * measured with the parser kept or made afresh, the input padded or not, and
 * the accessors inline or behind calls.
 */
#ifndef __CRYPTO_PERF_JSON_TAPE_H__
#define __CRYPTO_PERF_JSON_TAPE_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sjt_doc {
	const uint64_t *tape;	/* NULL when the document was refused */
	const uint8_t *strs;	/* the strings: a 32-bit length, then bytes */
	void *owner;		/* what sjt_release() gives back, if anything */
};

/* a value: where it is on the tape, and the document for the rest */
struct sjt_val {
	const uint64_t *at;	/* NULL for no value */
	const struct sjt_doc *doc;
};

/*
 * The one question asked of C++ (json-simdjson.cc), in the ways it can be
 * answered. All of them leave @doc with a tape or with NULL.
 *
 *   kept      one parser for the life of the program, and the caller
 *             promises CMP_PADDING readable bytes after the document
 *   unpadded  the same parser, and no such promise: simdjson's
 *             parse_unpadded(), which reads nothing past @len
 *   copied    the same parser, no promise, the documented way: simdjson
 *             copies the document to a padded buffer first
 *   owned     the same parser, padded, but a tape that belongs to this
 *             document: two documents can then be alive at once, which the
 *             three above cannot do and <crypto/json.h> over yyjson can
 *   fresh     a parser made for this document and freed with it, which is
 *             what VISIT_JSON_DOC() means if there is nowhere to keep one
 */
void sjt_parse_kept(struct sjt_doc *doc, const void *text, size_t len);
void sjt_parse_unpadded(struct sjt_doc *doc, const void *text, size_t len);
void sjt_parse_copied(struct sjt_doc *doc, const void *text, size_t len);
void sjt_parse_owned(struct sjt_doc *doc, const void *text, size_t len);
void sjt_parse_fresh(struct sjt_doc *doc, const void *text, size_t len);
void sjt_release(struct sjt_doc *doc);

#define SJT_TYPE(word)	((unsigned char)((word) >> 56))

/* the bytes of a string or a key, and how many */
static inline const char *
sjt_text(const struct sjt_doc *doc, uint64_t word, uint32_t *len)
{
	const uint8_t *s = doc->strs + (word & 0x00ffffffffffffffull);

	memcpy(len, s, sizeof(*len));
	return (const char *)s + sizeof(*len);
}

/* the word after the value at @at: a scope says where it ends */
static inline const uint64_t *
sjt_after(const struct sjt_doc *doc, const uint64_t *at)
{
	switch (SJT_TYPE(*at)) {
	case '{':
	case '[':
		return doc->tape + (uint32_t)*at;
	case 'l':
	case 'u':
	case 'd':
		return at + 2;
	default:
		return at + 1;
	}
}

static inline struct sjt_val
sjt_obj_get(struct sjt_val obj, const char *key, size_t klen)
{
	struct sjt_val none = { NULL, obj.doc };
	const uint64_t *at, *end;

	if (!obj.at || SJT_TYPE(*obj.at) != '{')
		return none;
	end = obj.doc->tape + (uint32_t)*obj.at - 1;
	for (at = obj.at + 1; at < end; at = sjt_after(obj.doc, at + 1)) {
		uint32_t len;
		const char *name = sjt_text(obj.doc, *at, &len);

		if (len == klen && !memcmp(name, key, klen)) {
			struct sjt_val val = { at + 1, obj.doc };

			return val;
		}
	}
	return none;
}

static inline int
sjt_is(struct sjt_val val, unsigned char type)
{
	return val.at && SJT_TYPE(*val.at) == type;
}

static inline int
sjt_is_int(struct sjt_val val)
{
	return val.at && (SJT_TYPE(*val.at) == 'l' || SJT_TYPE(*val.at) == 'u');
}

static inline const char *
sjt_str(struct sjt_val val, unsigned int *size)
{
	uint32_t len;
	const char *str = sjt_text(val.doc, *val.at, &len);

	*size = len;
	return str;
}

static inline int
sjt_int(struct sjt_val val)
{
	return (int)(int64_t)val.at[1];
}

/* the members of an array: the first, and the one after @item */
static inline struct sjt_val
sjt_arr_first(struct sjt_val arr)
{
	struct sjt_val item = { arr.at + 1, arr.doc };

	if (SJT_TYPE(*item.at) == ']')
		item.at = NULL;
	return item;
}

static inline struct sjt_val
sjt_arr_next(struct sjt_val item)
{
	item.at = sjt_after(item.doc, item.at);
	if (SJT_TYPE(*item.at) == ']')
		item.at = NULL;
	return item;
}

/* the same, each one a call: what a shim with a function per question costs */
struct sjt_val sjt_x_obj_get(struct sjt_val obj, const char *key, size_t klen);
int sjt_x_is(struct sjt_val val, unsigned char type);
int sjt_x_is_int(struct sjt_val val);
const char *sjt_x_str(struct sjt_val val, unsigned int *size);
int sjt_x_int(struct sjt_val val);
struct sjt_val sjt_x_arr_first(struct sjt_val arr);
struct sjt_val sjt_x_arr_next(struct sjt_val item);

#ifdef __cplusplus
}
#endif

/* ---- <crypto/json.h>, over the above ----------------------------------- */

#ifdef SJT_VISITORS

#define JSON_VAL(val) struct sjt_val val

#define VISIT_JSON_DOC(doc, pdu, bytes, ...) ({ \
	struct sjt_doc __json_doc __attribute__((cleanup(sjt_release))); \
	SJT_PARSE(&__json_doc, (pdu), (bytes)); \
	if (__json_doc.tape != NULL) { \
		struct sjt_val doc __attribute__((unused)) = \
			{ __json_doc.tape + 1, &__json_doc }; \
		__VA_ARGS__ \
	} \
	(unsigned)(__json_doc.tape == NULL); \
})

#define VISIT_JSON(doc, key, obj, ...) ({ \
	const char *__json_key = (key); \
	struct sjt_val __json_obj = SJT(obj_get)(doc, __json_key, \
	                                __builtin_strlen(__json_key)); \
	if (__json_obj.at != NULL) { \
		struct sjt_val obj __attribute__((unused)) = __json_obj; \
		__VA_ARGS__ \
	} \
})

#define VISIT_JSON_ARRAY(doc, key, obj, ...) \
	VISIT_JSON(doc, key, __json_arr, { \
		if (SJT(is)(__json_arr, '[')) { \
			struct sjt_val obj; \
			for (obj = SJT(arr_first)(__json_arr); obj.at; \
			     obj = SJT(arr_next)(obj)) { \
				__VA_ARGS__ \
			} \
		} \
	})

#define VISIT_JSON_STR(doc, key, str, size, ...) \
	VISIT_JSON(doc, key, __json_val, { \
		if (SJT(is)(__json_val, '"')) { \
			unsigned size __attribute__((unused)); \
			const char *str __attribute__((unused)) = \
			        SJT(str)(__json_val, &size); \
			__VA_ARGS__ \
		} \
	})

#define VISIT_JSON_INT(doc, key, num, ...) \
	VISIT_JSON(doc, key, __json_val, { \
		if (SJT(is_int)(__json_val)) { \
			int num __attribute__((unused)) = \
				SJT(int)(__json_val); \
			__VA_ARGS__ \
		} \
	})

#define VISIT_JSON_OBJ(doc, key, obj, ...) \
	VISIT_JSON(doc, key, obj, { \
		if (SJT(is)(obj, '{')) { \
			__VA_ARGS__ \
		} \
	})

#endif /* SJT_VISITORS */

#endif
