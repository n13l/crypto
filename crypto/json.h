/*
 * The MIT License (MIT)         Copyright (c) 2016 Daniel Kubec <niel@rtfm.cz>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy 
 * of this software and associated documentation files (the "Software"),to deal 
 * in the Software without restriction, including without limitation the rights 
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,ARISING FROM, 
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 */

#ifndef __CRYPTO_JSON_H__
#define __CRYPTO_JSON_H__

#include <hpc/compiler.h>

/*
 * JSON as yyjson reads it, with yyjson as this build configured it. A caller
 * with a yyjson of its own includes that first, and it is the one used.
 */
#ifndef YYJSON_H
#include <modules/transform/json.h>
#endif
/* JSON_TRACE_OBJECT() logs through debug1() */
#ifdef CONFIG_CRYPTO_TRANSFORM_JSON_TRACE
#include <hpc/log.h>
#endif

__BEGIN_DECLS

/*
 * The document is the outermost visitor. It is read whole, from @bytes of
 * @pdu and nothing past them, into memory of its own, and the block runs with
 * @doc, a struct json_doc of the caller's, for the visitors below to be asked
 * of. That memory is released where the block ends, however the block is
 * left: by return or goto too. So there is nothing to free after.
 *
 *   struct json_doc doc;
 *
 *   VISIT_JSON_DOC(doc, text, len, {
 *           VISIT_JSON_STR(doc, "kty", kty, size, {
 *                   ...
 *           });
 *   });
 *   if (doc.err)
 *           return -EBADMSG;
 *
 * What is not RFC 8259 is refused: the block does not run. The visitor is
 * worth nothing. What it found wrong is in the document, which outlives the
 * block: doc.err is 0 for a document and the reader's reason otherwise, a
 * YYJSON_READ_ERROR_*, and doc.at is where in the text it stopped.
 *
 * What a block is handed lives in the document's memory, so it is used in the
 * block or copied out of it. doc.root is the value the text is, for what is
 * asked of yyjson directly; it is NULL once the block is over, and a visitor
 * asked of a document then finds nothing.
 *
 * JSON_VAL() declares a value of the caller's own, to keep one a visitor
 * handed out for as long as its document's block runs.
 */
struct json_doc {
	yyjson_val *root;	/* the value the text is, in the block  */
	const char *at;		/* where the text is not JSON           */
	unsigned int err;	/* why it is not: 0 for a document      */
	yyjson_doc *mem;	/* what is released after the block     */
};

static inline struct json_doc *
json_doc_read(struct json_doc *doc, const void *pdu, size_t bytes)
{
	yyjson_read_err err;

	doc->mem = yyjson_read_opts((char *)pdu, bytes, 0, NULL, &err);
	doc->root = yyjson_doc_get_root(doc->mem);
	doc->err = (unsigned int)err.code;
	doc->at = doc->mem || !pdu ? NULL : (const char *)pdu + err.pos;
	return doc;
}

static inline void
json_doc_done(struct json_doc **doc)
{
	yyjson_doc_free((*doc)->mem);
	(*doc)->mem = NULL;
	(*doc)->root = NULL;
}

#define JSON_VAL(val) yyjson_val *val

#define VISIT_JSON_DOC(doc, pdu, bytes, ...) ({ \
	struct json_doc *__json_doc __attribute__((cleanup(json_doc_done))) = \
		json_doc_read(&(doc), (pdu), (bytes)); \
	if (!__json_doc->err) { \
		__VA_ARGS__ \
	} \
	(void)0; \
})

/*
 * What is asked of a value is asked of the document the same way, the
 * document being its root: __JSON_VAL() is the value of either.
 */
static inline yyjson_val *
json_val_val(yyjson_val *val)
{
	return val;
}

static inline yyjson_val *
json_doc_val(struct json_doc doc)
{
	return doc.root;
}

#ifdef __cplusplus
extern "C++" {
static inline yyjson_val *json_val_of(yyjson_val *val) { return val; }
static inline yyjson_val *json_val_of(const struct json_doc &doc)
{
	return doc.root;
}
}
#define __JSON_VAL(val) json_val_of(val)
#else
#define __JSON_VAL(val) \
	_Generic((val), struct json_doc: json_doc_val, \
	                default: json_val_val)(val)
#endif

/*
 * What the visitors declare for themselves is spelled __json_*, so that they
 * cannot capture a name the caller uses: val, arr, obj, iter, it, k and v are
 * what a caller calls these things. The document and the key are each
 * evaluated once, and before the names the caller asked for are declared, so
 * a visitor may be told to call a member what its parent is called.
 */
#define JSON_TRACE_OBJECT(key, obj) ({ \
	const char *__json_name = (key); \
	yyjson_val *__json_o = __JSON_VAL(obj), *__json_k; \
	yyjson_obj_iter __json_it = {0}; \
	yyjson_obj_iter_init(__json_o, &__json_it); \
	debug1("json %s: %s(%u) <%s>", __json_name, \
	       yyjson_is_str(__json_o) ? yyjson_get_str(__json_o) : "", \
	       (unsigned)yyjson_get_len(__json_o), \
	       yyjson_get_type_desc(__json_o)); \
	while ((__json_k = yyjson_obj_iter_next(&__json_it))) { \
		debug1("json %s: %s <%s>", __json_name, \
		       yyjson_get_str(__json_k), yyjson_get_type_desc( \
		       yyjson_obj_iter_get_val(__json_k))); \
	} \
})

#ifdef CONFIG_CRYPTO_TRANSFORM_JSON_TRACE
#define JSON_TRACE(key, obj) JSON_TRACE_OBJECT(key, obj);
#else
#define JSON_TRACE(key, obj) while (0) {}
#endif

/*
 * The block of a visitor runs with what the visitor declared, when @doc is an
 * object that has @key and, for the typed ones, the value is of that type;
 * otherwise it does not run. It is the rest of the argument list and not one
 * argument, so that a comma in it is a comma and not the end of it.
 */
#define VISIT_JSON(doc, key, obj, ...) ({ \
	const char *__json_key = (key); \
	yyjson_val *__json_obj = \
		yyjson_obj_get(__JSON_VAL(doc), __json_key); \
	if (__json_obj != NULL) { \
		yyjson_val *obj _unused = __json_obj; \
		JSON_TRACE(__json_key, obj); \
		__VA_ARGS__ \
	} \
})

/* the block is the body of the walk: break and continue are the walk's */
#define VISIT_JSON_ARRAY(doc, key, obj, ...) \
	VISIT_JSON(doc, key, __json_arr, { \
		if (yyjson_is_arr(__json_arr)) { \
			yyjson_val *obj; yyjson_arr_iter __json_iter; \
			yyjson_arr_iter_init(__json_arr, &__json_iter); \
			while ((obj = yyjson_arr_iter_next(&__json_iter))) { \
				__VA_ARGS__ \
			} \
		} \
	})

#define VISIT_JSON_STR(doc, key, str, size, ...) \
	VISIT_JSON(doc, key, __json_val, { \
		if (yyjson_is_str(__json_val)) { \
			const char *str _unused = yyjson_get_str(__json_val); \
			unsigned size _unused = yyjson_get_len(__json_val); \
			__VA_ARGS__ \
		} \
	})

#define VISIT_JSON_INT(doc, key, num, ...) \
	VISIT_JSON(doc, key, __json_val, { \
		if (yyjson_is_int(__json_val)) { \
			int num _unused = yyjson_get_int(__json_val); \
			__VA_ARGS__ \
		} \
	})

#define VISIT_JSON_OBJ(doc, key, obj, ...) \
	VISIT_JSON(doc, key, obj, { \
		if (yyjson_is_obj(obj)) { \
			__VA_ARGS__ \
		} \
	})

#define JSON_SET_INT(doc, key, num) \
	VISIT_JSON(doc, key, __json_val, { \
		if (yyjson_is_int(__json_val)) { \
			num = yyjson_get_int(__json_val); \
		} \
	})

__END_DECLS

#endif
