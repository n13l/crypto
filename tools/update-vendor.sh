#!/bin/sh
#
# update-vendor.sh - move the vendored libraries to their latest release.
#
#   tools/update-vendor.sh [--check] [--force] [--all] [library...]
#
#   --check   say what would be done; no checkout is changed
#   --force   also move a library whose pin has commits the release has not
#   --all     the bats test framework too, and not the libraries alone
#
# Without names: aws-lc, openssl, rustls, yyjson. vendor/kbuild and vendor/hpc
# have no releases and are not handled here.
#
# The submodules are forks, and a fork has the tags it was given, so releases
# are looked up in the upstream repository. A release is a tag with a plain
# three-part version: no alpha, beta, rc or dev, and not AWS-LC's FIPS line.
#
# A library moves when that loses nothing: its pin is an older release, or an
# ancestor of the latest one. A pin taken from a development branch is often
# newer than any release (OpenSSL's master, rustls' main), and one with patches
# of its own has what no release has. Those are reported and left alone unless
# --force is given.
#
# Local changes in a submodule are kept: where the release touches the same
# files git refuses, and the library stays where it was. Nothing is staged,
# committed or pushed. `git submodule update vendor/<library>` goes back to the
# pin that is committed.
#
set -u
cd "$(dirname "$0")/.." || exit 1

LIBRARIES="aws-lc openssl rustls yyjson"
BATS="bats-core bats-assert bats-file bats-support"

# sets url and prefix, what a release tag has before its version
upstream() {
	case "$1" in
	aws-lc)  url=https://github.com/aws/aws-lc.git          prefix=v ;;
	openssl) url=https://github.com/openssl/openssl.git     prefix=openssl- ;;
	rustls)  url=https://github.com/rustls/rustls.git       prefix=v/ ;;
	yyjson)  url=https://github.com/ibireme/yyjson.git      prefix= ;;
	bats-*)  url=https://github.com/bats-core/$1.git        prefix=v ;;
	esac
}

usage() {
	echo "usage: $0 [--check] [--force] [--all] [library...]"
	echo "libraries: $LIBRARIES"
	echo "with --all, or by name: $BATS"
}

say() {
	printf '%-13s %s\n' "$lib" "$*"
}

# "<version> <commit>" of every release in the output of ls-remote, in order.
# An annotated tag is listed twice, the second time (^{}) with its commit.
releases() {
	awk -v prefix="$prefix" '
	{
		tag = substr($2, length("refs/tags/") + 1)
		sub(/\^\{\}$/, "", tag)
		if (substr(tag, 1, length(prefix)) != prefix)
			next
		version = substr(tag, length(prefix) + 1)
		if (version ~ /^[0-9]+\.[0-9]+\.[0-9]+$/)
			commit[version] = $1
	}
	END { for (v in commit) print v, commit[v] }' | sort -V
}

# Whether a fresh clone can get commit $2 from $1. Asked from an empty
# repository: in the submodule git has the commit and need not ask.
served() {
	probe=$(mktemp -d) || return 1
	git init -q --bare "$probe" &&
	git -C "$probe" fetch -q --depth=1 --filter=tree:0 "$1" "$2" 2>/dev/null
	rc=$?
	rm -rf "$probe"
	return $rc
}

update() {
	lib=$1
	dir=vendor/$lib
	upstream "$lib"

	if [ ! -e "$dir/.git" ]; then
		say "not checked out (bootstrap.sh)"
		return 1
	fi
	tags=$(git ls-remote --tags "$url") || {
		say "cannot list the releases of $url"
		return 1
	}
	list=$(printf '%s\n' "$tags" | releases)
	if [ -z "$list" ]; then
		say "no release among the tags of $url"
		return 1
	fi
	latest=$(printf '%s\n' "$list" | tail -n 1)
	version=${latest%% *}
	commit=${latest#* }
	tag=$prefix$version

	head=$(git -C "$dir" rev-parse HEAD) || return 1
	short=$(git -C "$dir" rev-parse --short HEAD)
	if [ "$head" = "$commit" ]; then
		say "$version is the latest release"
		return 0
	fi

	git -C "$dir" fetch -q --no-tags "$url" "refs/tags/$tag:refs/tags/$tag" || {
		say "cannot fetch $tag"
		return 1
	}

	# a release is newer than the releases before it, whatever branch each
	# was made on; anything else has to be in the history of the latest one
	from=$(printf '%s\n' "$list" | awk -v c="$head" '$2 == c { print $1 }')
	if [ -z "$from" ]; then
		from=$short
		extra=$(git -C "$dir" rev-list --count "$commit..$head") || return 1
		if [ "$extra" != 0 ] && [ -z "$force" ]; then
			say "left at $short: it has $extra commits that $version has not (--force)"
			return 0
		fi
	fi

	if [ -n "$check" ]; then
		say "$from -> $version"
		return 0
	fi
	git -C "$dir" -c advice.detachedHead=false checkout -q --detach "$commit" || {
		say "left at $from: see above"
		return 1
	}
	say "$from -> $version"
	moved="$moved $dir"

	origin=$(git config -f .gitmodules "submodule.$dir.url")
	if ! served "$origin" "$commit"; then
		say "$origin does not serve this commit, and a clone will need it:"
		say "  git -C $dir push origin refs/tags/$tag"
	fi
	return 0
}

check= force= all= names=
for arg in "$@"; do
	case "$arg" in
	--check) check=1 ;;
	--force) force=1 ;;
	--all)   all=1 ;;
	-h|--help) usage; exit 0 ;;
	*)
		case " $LIBRARIES $BATS " in
		*" $arg "*) names="$names $arg" ;;
		*) echo "$0: unknown: $arg" >&2; usage >&2; exit 2 ;;
		esac ;;
	esac
done
[ -n "$names" ] || names=$LIBRARIES
[ -z "$all" ] || names="$LIBRARIES $BATS"

failed=0
moved=
for name in $names; do
	update "$name" || failed=1
done

if [ -n "$moved" ]; then
	cat <<END

Test them in a new object directory, since an old one keeps the assembly that
was generated from the previous OpenSSL:

    make O=\$PWD/obj-vendor defconfig
    make O=\$PWD/obj-vendor check

then commit the new pins:

    git add$moved
END
fi
exit $failed
