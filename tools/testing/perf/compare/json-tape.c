/*
 * The tasks of json-tasks.h over the simdjson tape (json-tape.h), six times:
 * the same source, with what differs between the ways a simdjson backend for
 * <crypto/json.h> could be built set from here.
 *
 * What is being asked is where such a backend's time would go, and three of
 * the answers are not about parsing at all: whether there is somewhere to
 * keep a parser between documents, whether the caller can promise padding
 * after its bytes, and whether a visitor is a call.
 */
#include "compare.h"

#define SJT_VISITORS
#include "json-tape.h"

/* inline accessors, one parser kept, the caller's bytes padded */
#define SJT(f)		sjt_##f
#define SJT_PARSE	sjt_parse_kept
#define TASK(name)	kept_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK

/* no promise of padding, and simdjson's entry point for exactly that */
#define SJT_PARSE	sjt_parse_unpadded
#define TASK(name)	unpadded_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK

/* no promise of padding, and the copy that then makes it true */
#define SJT_PARSE	sjt_parse_copied
#define TASK(name)	copied_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK

/* the parser kept, and a tape of its own for each document */
#define SJT_PARSE	sjt_parse_owned
#define TASK(name)	owned_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK

/* nowhere to keep a parser: one for each document */
#define SJT_PARSE	sjt_parse_fresh
#define TASK(name)	fresh_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK
#undef SJT

/* the parser kept and the input padded, and every accessor a call */
#define SJT(f)		sjt_x_##f
#define SJT_PARSE	sjt_parse_kept
#define TASK(name)	calls_##name
#include "json-tasks.h"
#undef SJT_PARSE
#undef TASK
#undef SJT

#define LIB	"json.h / tape"
#define SIX(task) \
	{ #task, LIB, "parser kept, inline", kept_##task, \
	  CMP_PROTO | CMP_PADDED }, \
	{ #task, LIB, "parser kept, a call per visitor", calls_##task, \
	  CMP_PROTO | CMP_PADDED }, \
	{ #task, LIB, "parser kept, parse_unpadded()", unpadded_##task, \
	  CMP_PROTO }, \
	{ #task, LIB, "parser kept, input copied", copied_##task, \
	  CMP_PROTO }, \
	{ #task, LIB, "parser kept, a tape per document", owned_##task, \
	  CMP_PROTO | CMP_PADDED }, \
	{ #task, LIB, "a parser for each document", fresh_##task, \
	  CMP_PROTO | CMP_PADDED }

static const struct contestant all[] = {
	SIX(parse),
	SIX(jwk),
	SIX(jwks),
	SIX(tweets),
};

const struct contestants json_tape = {
	all, sizeof(all) / sizeof(all[0]), NULL,
};
