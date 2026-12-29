/*
 * JSON (RFC 8259): the vendored yyjson, as this build configured it.
 *
 * None of the code behind this header is ours. It turns the options of
 * modules/transform/Kconfig into the macros yyjson is configured with and then
 * includes yyjson.h, and it is the one place that does either. yyjson.h
 * declares what yyjson.c was compiled with and nothing more, so the library's
 * translation unit (json/json.c) and every caller have to agree on that set:
 * include this, or <crypto/json.h> which does, and not the vendored header.
 *
 * A build without CONFIG_CRYPTO_TRANSFORM_JSON defines none of them and gets
 * yyjson's own defaults, which is everything. That is for a program compiling
 * the library in itself, as the unit test does when the archive has none.
 *
 * The reader has no option: the documents <crypto/json.h> visits come from it.
 * Neither has UTF-8 validation (YYJSON_DISABLE_UTF8_VALIDATION), because what
 * it buys is a few percent and what it costs, on input that is not valid
 * UTF-8, is a string whose closing quote is missed.
 */
#ifndef __CRYPTO_TRANSFORM_JSON_H__
#define __CRYPTO_TRANSFORM_JSON_H__

#ifdef CONFIG_CRYPTO_TRANSFORM_JSON

#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_NON_STANDARD
#define YYJSON_DISABLE_NON_STANDARD	1
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_INCR
#define YYJSON_DISABLE_INCR_READER	1
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_WRITER
#define YYJSON_DISABLE_WRITER		1
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_UTILS
#define YYJSON_DISABLE_UTILS		1
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_FILE
#define YYJSON_DISABLE_FILE		1
#endif
#ifndef CONFIG_CRYPTO_TRANSFORM_JSON_FAST_FP
#define YYJSON_DISABLE_FAST_FP_CONV	1
#endif

/* one ceiling for both directions; 0 is yyjson's "no limit" */
#define YYJSON_READER_DEPTH_LIMIT	CONFIG_CRYPTO_TRANSFORM_JSON_DEPTH
#define YYJSON_WRITER_DEPTH_LIMIT	CONFIG_CRYPTO_TRANSFORM_JSON_DEPTH

#endif /* CONFIG_CRYPTO_TRANSFORM_JSON */

/*
 * By a path relative to this file, so that no include directory has to be
 * added for it, here or in a tree that embeds this package.
 */
#if defined(__has_include)
#if !__has_include("../../vendor/yyjson/src/yyjson.h")
#error vendor/yyjson is not checked out: git submodule update --init vendor/yyjson
#endif
#endif
#include "../../vendor/yyjson/src/yyjson.h"

#endif /* __CRYPTO_TRANSFORM_JSON_H__ */
