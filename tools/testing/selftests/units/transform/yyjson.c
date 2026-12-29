/*
 * yyjson itself, for test_json in a build whose archive has none
 * (CONFIG_CRYPTO_TRANSFORM_JSON off, which is the default): the module's own
 * translation unit, compiled here as it is there. Not built otherwise.
 */
#include "../../../../../modules/transform/json/json.c"
