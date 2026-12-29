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
 * The backend is the includer's choice, made before this header: USE_NLOHMANN
 * (C++) or USE_YYJSON. A build with CONFIG_CRYPTO_TRANSFORM_JSON has yyjson in
 * the module archive, and that is the backend where none was named.
 */
#if defined(CONFIG_CRYPTO_TRANSFORM_JSON) && \
    !defined(USE_NLOHMANN) && !defined(USE_YYJSON)
#define USE_YYJSON 1
#endif

#ifdef USE_YYJSON
/*
 * yyjson as this build configured it. A caller with a yyjson of its own
 * includes that first, and it is the one used.
 */
#ifndef YYJSON_H
#include <modules/transform/json.h>
#endif
/* JSON_TRACE_OBJECT() logs through debug1() */
#ifdef CONFIG_CRYPTO_TRANSFORM_JSON_TRACE
#include <hpc/log.h>
#endif
#endif

__BEGIN_DECLS

#ifdef USE_NLOHMANN

#define JSON_VAL(val) nlohmann::json val

/* the document: see the yyjson one below, which this one is used like */
#define VISIT_JSON_DOC(doc, pdu, bytes, ...) ({ \
	const char *__json_pdu = (const char *)(pdu); \
	nlohmann::json doc = nlohmann::json::parse(__json_pdu, \
	                             __json_pdu + (bytes), nullptr, false); \
	unsigned __json_rv = doc.is_discarded(); \
	if (!__json_rv) { \
		__VA_ARGS__ \
	} \
	__json_rv; \
})

#define VISIT_JSON(doc, key, obj, block)                   \
	for (auto it = doc.find(key); it != doc.end(); ) { \
		auto obj = it.value(); block ; break;      \
	}

#define VISIT_JSON_STR(doc, key, str, size, block) \
	VISIT_JSON(doc, key, val, { \
		if (!val.is_string() && !val.is_binary()) break; \
		std::string cxxstr = val.get<std::string>(); \
		const char *str = cxxstr.c_str(); \
		unsigned size = cxxstr.size(); \
		if (cxxstr.empty()) break; \
		block ; \
	});

#define VISIT_JSON_OBJ(doc, key, obj, block) \
	VISIT_JSON(doc, key, obj, { \
		if (!obj.is_object()) break; \
		block ; \
	});

#define VISIT_JSON_ARRAY(doc, key, obj, block) \
	VISIT_JSON(doc, key, obj, { \
		if (!obj.is_array()) break; \
		block \
	});
#endif

#ifdef USE_YYJSON

/*
 * The document is the outermost visitor. It is read whole, from @bytes of
 * @pdu and nothing past them, into memory of its own, and the block runs with
 * @doc, its root, for the visitors below to be asked of. It is released where
 * the block ends, however the block is left: by return or goto too. So there
 * is nothing to declare beforehand and nothing to free after.
 *
 *   err = VISIT_JSON_DOC(doc, text, len, {
 *           VISIT_JSON_STR(doc, "kty", kty, size, {
 *                   ...
 *           });
 *   });
 *
 * What is not RFC 8259 is refused: the block does not run, and the visitor is
 * worth nonzero where it is worth 0 for a document. What a block is handed
 * lives in the document, so it is used in the block or copied out of it.
 *
 * JSON_VAL() declares a value of the caller's own, to keep one a visitor
 * handed out for as long as its document's block runs.
 */
static inline void
json_doc_done(yyjson_doc **doc)
{
	yyjson_doc_free(*doc);
}

#define JSON_VAL(val) yyjson_val *val

#define VISIT_JSON_DOC(doc, pdu, bytes, ...) ({ \
	yyjson_doc *__json_doc __attribute__((cleanup(json_doc_done))) = \
		yyjson_read((char *)(pdu), (bytes), 0); \
	if (__json_doc != NULL) { \
		yyjson_val *doc _unused = yyjson_doc_get_root(__json_doc); \
		__VA_ARGS__ \
	} \
	(unsigned)(__json_doc == NULL); \
})

/*
 * What the visitors declare for themselves is spelled __json_*, so that they
 * cannot capture a name the caller uses: val, arr, obj, iter, it, k and v are
 * what a caller calls these things. The document and the key are each
 * evaluated once, and before the names the caller asked for are declared, so
 * a visitor may be told to call a member what its parent is called.
 */
#define JSON_TRACE_OBJECT(key, obj) ({ \
	const char *__json_name = (key); \
	yyjson_val *__json_o = (obj), *__json_k; \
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
	yyjson_val *__json_obj = yyjson_obj_get(doc, __json_key); \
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

#endif

__END_DECLS

#endif
