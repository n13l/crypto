/*
 * yyjson (vendor/yyjson), compiled in as it stands: the upstream source,
 * unchanged, in one translation unit, with the configuration ../json.h gives
 * it. That header comes first so that yyjson.c and its callers are built from
 * the same set of YYJSON_* macros; yyjson.c's own include of yyjson.h is then
 * the second one and adds nothing.
 *
 * Kept a translation unit of its own rather than included by whatever needs
 * it: yyjson.c defines likely(), unlikely(), u8 and the rest for itself, and
 * those are hpc/compiler.h's names too.
 */
#include "../json.h"
#include "../../../vendor/yyjson/src/yyjson.c"
