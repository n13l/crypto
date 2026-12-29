/*
 * The accessors of json-tape.h as functions in an object file of their own.
 *
 * This is what a conventional shim over simdjson comes to: its DOM does this
 * same reading of the tape, in C++, behind an extern "C" function for each
 * question. Whether the body is C or C++ makes no difference to the caller,
 * who pays for the call and for the compiler not seeing through it, and that
 * is the part measured here against the same code inline.
 *
 * It has to stay a separate object file, and run.sh does not build with
 * link-time optimisation, or the calls are not calls.
 */
#include "json-tape.h"

struct sjt_val
sjt_x_obj_get(struct sjt_val obj, const char *key, size_t klen)
{
	return sjt_obj_get(obj, key, klen);
}

int
sjt_x_is(struct sjt_val val, unsigned char type)
{
	return sjt_is(val, type);
}

int
sjt_x_is_int(struct sjt_val val)
{
	return sjt_is_int(val);
}

const char *
sjt_x_str(struct sjt_val val, unsigned int *size)
{
	return sjt_str(val, size);
}

int
sjt_x_int(struct sjt_val val)
{
	return sjt_int(val);
}

struct sjt_val
sjt_x_arr_first(struct sjt_val arr)
{
	return sjt_arr_first(arr);
}

struct sjt_val
sjt_x_arr_next(struct sjt_val item)
{
	return sjt_arr_next(item);
}
