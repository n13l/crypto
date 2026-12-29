#!/bin/sh
#
# Build the comparison tools from the libraries this machine has, and run them.
#
#   tools/testing/perf/compare/run.sh                 both, default documents
#   tools/testing/perf/compare/run.sh json [args]     JSON only
#   tools/testing/perf/compare/run.sh asn1 [args]     DER only
#   tools/testing/perf/compare/run.sh build           build both, run neither
#
# What follows the name of a tool goes to the tool:
#
#   -t seconds   how long one measurement runs (0.2)
#   -r rounds    how many are taken, the best one kept (5)
#   -o word      only the lines with this word in them; may be repeated
#   file...      documents of its own kind to measure after the built-in ones
#
#   run.sh json -o jwk -o simdjson
#   run.sh json ~/big.json
#   run.sh asn1 chain-0.der chain-1.der
#
# The tree's own code is always in a table. A library is in it if it is found:
#
#   yyjson     vendor/yyjson, through modules/transform/json: required by json
#   jansson    pkg-config jansson
#   simdjson   SIMDJSON_DIR=<its singleheader directory>, which has simdjson.h
#              and simdjson.cpp; or pkg-config simdjson; or FETCH=1 (below)
#   OpenSSL    pkg-config libcrypto
#   aws-lc     vendor/aws-lc: two of its source files, see asn1-cbs.c
#
# One that is missing, or that does not build, is named and left out.
#
# From the environment:
#
#   O=dir           the object directory whose configuration is measured (obj).
#                   The tree has to be configured and built there once: the
#                   tools are built against its autoconf.h, and into
#                   $O/tools/testing/perf/compare
#   CC, CXX         compilers (cc, c++). C++ is needed for simdjson only
#   CFLAGS          for the C files (-O2)
#   CXXFLAGS        for simdjson and the file that calls it (-O3, as it ships)
#   CPU=n           pin the run to this CPU (taskset). Worth doing: on a
#                   machine with two kinds of core the numbers are otherwise
#                   those of whichever the scheduler picked
#   SIMDJSON_DIR    see above
#   FETCH=1         allowed to clone simdjson $simdjson_tag from GitHub into
#                   the build directory, if it is found nowhere else. Nothing
#                   is ever downloaded without it
#
# With simdjson from a checkout, its jsonexamples/twitter.json and
# citm_catalog.json are measured too when no file is named.
#
# Run it on a machine that is doing nothing else, and more than once. Lines
# of a small document repeat to a few percent. Those of a large one move by
# ten percent and more from one run to the next, with where the allocator
# happened to put a megabyte: a difference of that size between two of them
# is not a finding.
#
# The exit status is 0 if every contestant in every table gave the same
# answer as the others, 1 if one did not, 2 if nothing could be built.
#
# Tracing (CONFIG_CRYPTO_TRANSFORM_*_TRACE) is taken out of the configuration
# the tools are built with. It is not what is being measured, and it would
# want the tree's logger linked in.

simdjson_tag=v5.6.1
simdjson_url=https://github.com/simdjson/simdjson

set -u

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../../.." && pwd)

case "${1:-}" in
-h|--help|help)
	sed -n -e '3,/^$/!d' -e 's/^# \{0,1\}//' \
		-e "s/\$simdjson_tag/$simdjson_tag/" -e p "$0"
	exit 0
	;;
esac

what=all
case "${1:-}" in
json|asn1|build|all)
	what=$1
	shift
	;;
esac

O=${O:-obj}
case "$O" in
/*) objdir=$O ;;
*) objdir=$top/$O ;;
esac
CC=${CC:-cc}
CXX=${CXX:-c++}
CFLAGS=${CFLAGS:--O2}
CXXFLAGS=${CXXFLAGS:--O3}

autoconf=$objdir/include/generated/autoconf.h
if [ ! -f "$autoconf" ]; then
	echo "run.sh: $autoconf: not there" >&2
	echo "run.sh: configure and build the tree first (make defconfig," \
	     "make), or name its object directory with O=" >&2
	exit 2
fi

out=$objdir/tools/testing/perf/compare
mkdir -p "$out" || exit 2
sed '/CONFIG_CRYPTO_TRANSFORM_[A-Z0-9]*_TRACE/d' "$autoconf" \
	> "$out/config.h" || exit 2

warn="-Wall -Wextra"
# the tree's files, and the ones here that include its headers
tree="-include $out/config.h -I$top -I$top/hpc -I$top/crypto"

say() { echo "run.sh: $*" >&2; }

# compile <object> <log name> <compiler and its arguments...>
compile() {
	obj=$1 log=$out/$2.log
	shift 2
	"$@" -o "$obj" > "$log" 2>&1 || return 1
	if [ -s "$log" ]; then
		say "warnings: $log"
	else
		rm -f "$log"
	fi
}

have_pkg() { command -v pkg-config > /dev/null && pkg-config --exists "$1"; }

# ---- simdjson: where is it ---------------------------------------------------

simdjson_inc= simdjson_src= simdjson_libs= simdjson_from=
find_simdjson() {
	for dir in "${SIMDJSON_DIR:-}" "${SIMDJSON_DIR:-}/singleheader" \
	           "$top/vendor/simdjson/singleheader" \
	           "$out/simdjson/singleheader"; do
		if [ -f "$dir/simdjson.h" ] && [ -f "$dir/simdjson.cpp" ]; then
			simdjson_inc=-I$dir
			simdjson_src=$dir/simdjson.cpp
			simdjson_from=$dir
			return 0
		fi
	done
	if have_pkg simdjson; then
		simdjson_inc=$(pkg-config --cflags simdjson)
		simdjson_libs=$(pkg-config --libs simdjson)
		simdjson_from="pkg-config"
		return 0
	fi
	return 1
}

if [ "$what" != asn1 ] && ! find_simdjson && [ "${FETCH:-}" = 1 ]; then
	say "fetching simdjson $simdjson_tag from $simdjson_url"
	rm -rf "$out/simdjson"
	git clone -q --depth 1 --branch "$simdjson_tag" "$simdjson_url" \
		"$out/simdjson" || say "the fetch failed"
	find_simdjson
fi

# ---- the JSON tool -----------------------------------------------------------

build_json() {
	objs= defs= libs=-lm ld=$CC

	if [ ! -f "$top/vendor/yyjson/src/yyjson.c" ]; then
		say "json: vendor/yyjson is not checked out (bootstrap.sh)"
		return 1
	fi
	# yyjson as the tree builds it, with the configuration it was given
	compile "$out/yyjson.o" yyjson $CC $CFLAGS $tree -c \
		"$top/modules/transform/json/json.c" || {
		say "json: yyjson did not build: $out/yyjson.log"
		return 1
	}
	compile "$out/json-yyjson.o" json-yyjson $CC $CFLAGS $warn $tree -c \
		"$here/json-yyjson.c" || {
		say "json: did not build: $out/json-yyjson.log"
		return 1
	}
	objs="$out/yyjson.o $out/json-yyjson.o"

	if have_pkg jansson; then
		if compile "$out/json-jansson.o" json-jansson $CC $CFLAGS \
			$warn $(pkg-config --cflags jansson) -c \
			"$here/json-jansson.c"; then
			objs="$objs $out/json-jansson.o"
			defs="$defs -DHAVE_JANSSON"
			libs="$libs $(pkg-config --libs jansson)"
		else
			say "left out: jansson: $out/json-jansson.log"
		fi
	else
		say "left out: jansson (pkg-config does not know it)"
	fi

	if [ -n "$simdjson_from" ] && build_simdjson; then
		objs="$objs $simdjson_objs"
		defs="$defs -DHAVE_SIMDJSON"
		libs="$libs $simdjson_libs"
		ld=$CXX
	elif [ -z "$simdjson_from" ]; then
		say "left out: simdjson (set SIMDJSON_DIR, or FETCH=1)"
	fi

	compile "$out/json.o" json-main $CC $CFLAGS $warn $defs -c \
		"$here/json.c" &&
	$ld $CFLAGS -o "$out/json" "$out/json.o" $objs $libs \
		> "$out/json-link.log" 2>&1 || {
		say "json: did not build: $out/json-main.log," \
		    "$out/json-link.log"
		return 1
	}
	rm -f "$out/json-link.log"
}

# simdjson itself takes a while to compile, so it is kept until it changes
simdjson_objs=
build_simdjson() {
	cxx="$CXX $CXXFLAGS -std=c++17 -DNDEBUG -fno-exceptions -fno-rtti"
	cxx="$cxx -DSIMDJSON_EXCEPTIONS=0"

	if ! command -v "$CXX" > /dev/null; then
		say "left out: simdjson: no C++ compiler ($CXX)"
		return 1
	fi
	if [ -n "$simdjson_src" ]; then
		stamp="$cxx $simdjson_src"
		if [ ! -f "$out/simdjson.o" ] ||
		   [ "$out/simdjson.o" -ot "$simdjson_src" ] ||
		   [ "$(cat "$out/simdjson.stamp" 2> /dev/null)" != "$stamp" ]
		then
			say "compiling simdjson from $simdjson_from"
			compile "$out/simdjson.o" simdjson $cxx -w -c \
				"$simdjson_src" || {
				say "left out: simdjson: $out/simdjson.log"
				return 1
			}
			echo "$stamp" > "$out/simdjson.stamp"
		fi
		simdjson_objs="$out/simdjson.o"
	fi
	# json-tape-calls.o has to stay calls: no -flto in CFLAGS
	compile "$out/json-simdjson.o" json-simdjson $cxx $warn \
		$simdjson_inc -c "$here/json-simdjson.cc" &&
	compile "$out/json-tape.o" json-tape $CC $CFLAGS $warn $tree -c \
		"$here/json-tape.c" &&
	compile "$out/json-tape-calls.o" json-tape-calls $CC $CFLAGS $warn \
		-c "$here/json-tape-calls.c" || {
		say "left out: simdjson: see $out/json-simdjson.log," \
		    "json-tape.log, json-tape-calls.log"
		return 1
	}
	simdjson_objs="$simdjson_objs $out/json-simdjson.o $out/json-tape.o"
	simdjson_objs="$simdjson_objs $out/json-tape-calls.o"
}

# ---- the ASN.1 tool ----------------------------------------------------------

# link_asn1 <objects> <-D...> <libraries> <linker flags>
link_asn1() {
	compile "$out/asn1.o" asn1-main $CC $CFLAGS $warn $tree $2 -c \
		"$here/asn1.c" &&
	$CC $CFLAGS $4 -o "$out/asn1" "$out/asn1.o" "$out/asn1-module.o" \
		$1 $3 > "$out/asn1-link.log" 2>&1
}

build_asn1() {
	objs= defs= libs= cbs_objs=

	compile "$out/asn1-module.o" asn1-module $CC $CFLAGS $warn $tree -c \
		"$top/modules/transform/asn1/asn1.c" || {
		say "asn1: did not build: $out/asn1-module.log"
		return 1
	}

	if have_pkg libcrypto; then
		if compile "$out/asn1-openssl.o" asn1-openssl $CC $CFLAGS \
			$warn $(pkg-config --cflags libcrypto) -c \
			"$here/asn1-openssl.c"; then
			objs="$out/asn1-openssl.o"
			defs="-DHAVE_OPENSSL"
			libs=$(pkg-config --libs libcrypto)
		else
			say "left out: OpenSSL: $out/asn1-openssl.log"
		fi
	else
		say "left out: OpenSSL (pkg-config does not know libcrypto)"
	fi

	awslc=$top/vendor/aws-lc
	if [ -f "$awslc/crypto/bytestring/cbs.c" ]; then
		cbs="$CC $CFLAGS -ffunction-sections -fdata-sections"
		cbs="$cbs -include $here/asn1-cbs-names.h -I$awslc/include"
		if compile "$out/cbs.o" cbs $cbs -w -c \
			"$awslc/crypto/bytestring/cbs.c" &&
		   compile "$out/posix_time.o" posix_time $cbs -w -c \
			"$awslc/crypto/asn1/posix_time.c" &&
		   compile "$out/asn1-cbs.o" asn1-cbs $cbs $warn -c \
			"$here/asn1-cbs.c"
		then
			cbs_objs="$out/cbs.o $out/posix_time.o"
			cbs_objs="$cbs_objs $out/asn1-cbs.o"
		else
			say "left out: aws-lc CBS: $out/cbs.log," \
			    "posix_time.log, asn1-cbs.log"
		fi
	else
		say "left out: aws-lc CBS (vendor/aws-lc is not checked out)"
	fi

	# The rest of aws-lc is not there, so what cbs.c has for it has to go.
	# An aws-lc whose cbs.c wants more than asn1-cbs.c gives it does not
	# link: the table is then built without it.
	if [ -n "$cbs_objs" ]; then
		link_asn1 "$objs $cbs_objs" "$defs -DHAVE_AWSLC_CBS" "$libs" \
			-Wl,--gc-sections && rm -f "$out/asn1-link.log" &&
			return 0
		cp "$out/asn1-link.log" "$out/asn1-cbs-link.log"
		say "left out: aws-lc CBS did not link:" \
		    "$out/asn1-cbs-link.log"
	fi
	link_asn1 "$objs" "$defs" "$libs" "" || {
		say "asn1: did not build: $out/asn1-main.log," \
		    "$out/asn1-link.log"
		return 1
	}
	rm -f "$out/asn1-link.log"
}

# ---- run ---------------------------------------------------------------------

pin=
if [ -n "${CPU:-}" ]; then
	if command -v taskset > /dev/null; then
		pin="taskset -c $CPU"
	else
		say "CPU=$CPU: no taskset here, not pinned"
	fi
fi

# is one of the arguments a file? then the caller chose the documents
names_file() {
	for arg in "$@"; do
		[ -f "$arg" ] && return 0
	done
	return 1
}

status=0 built=0

if [ "$what" != asn1 ]; then
	if build_json; then
		built=1
		if [ "$what" != build ]; then
			examples=
			if [ "$what" = all ] || ! names_file "$@"; then
				for f in twitter.json citm_catalog.json; do
					f=$simdjson_from/../jsonexamples/$f
					[ -f "$f" ] && examples="$examples $f"
				done
			fi
			echo "C: $CC $CFLAGS   C++: $CXX $CXXFLAGS" \
			     "  configuration: $O${pin:+   $pin}"
			if [ "$what" = all ]; then
				$pin "$out/json" $examples || status=1
			else
				$pin "$out/json" "$@" $examples || status=1
			fi
		fi
	fi
fi

if [ "$what" != json ]; then
	if build_asn1; then
		built=1
		if [ "$what" != build ]; then
			[ "$what" = all ] && echo
			echo "C: $CC $CFLAGS   configuration: $O${pin:+   $pin}"
			if [ "$what" = all ]; then
				$pin "$out/asn1" || status=1
			else
				$pin "$out/asn1" "$@" || status=1
			fi
		fi
	fi
fi

[ "$built" = 1 ] || exit 2
[ "$what" = build ] && echo "built in $out"
exit $status
