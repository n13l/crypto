#!/bin/sh
#
# update-vendor.sh - move the vendored submodules to their latest version.
#
#   tools/update-vendor.sh [--check] [--force] [name...]
#
#   --check   say what would be done; no checkout is changed
#   --force   also move a pin that has commits the new version has not
#
# A name is that of a directory in vendor/; without one it is every submodule in
# .gitmodules. What is in vendor/ as a symlink belongs to the package the link
# leads into, and is updated there. crypto, hpc, kbuild, ub and un carry this
# same file.
#
# A library (see upstream() below) moves to its latest release. The submodules
# are forks, and a fork has the tags it was given, so releases are looked up in
# the upstream repository. A release is a tag with a plain three-part version:
# no alpha, beta, rc or dev, and not AWS-LC's FIPS line. It moves when that
# loses nothing: its pin is an older release, or an ancestor of the latest one.
# A pin taken from a development branch is often newer than any release
# (OpenSSL's master, rustls' main), and one with patches of its own has what no
# release has. Those are reported and left alone unless --force is given.
#
# Anything else is a package of ours, which has no releases. It moves to the
# head of the branch .gitmodules names for it, or else of the default one. The
# same rule holds: a pin with commits that branch has not, because they were not
# pushed or because the branch was rewritten, is left alone without --force.
#
# Local changes in a submodule are kept: where the new version touches the same
# files git refuses, and the submodule stays where it was. Nothing is staged,
# committed or pushed. `git submodule update vendor/<name>` goes back to the pin
# that is committed.
#
set -u
cd "$(dirname "$0")/.." || exit 1

# sets url and prefix, what a release tag has before its version; fails for a
# package of ours
upstream() {
	case "$1" in
	aws-lc)  url=https://github.com/aws/aws-lc.git          prefix=v ;;
	openssl) url=https://github.com/openssl/openssl.git     prefix=openssl- ;;
	rustls)  url=https://github.com/rustls/rustls.git       prefix=v/ ;;
	yyjson)  url=https://github.com/ibireme/yyjson.git      prefix= ;;
	catch2)  url=https://github.com/catchorg/Catch2.git     prefix=v ;;
	userspace-rcu)
		 url=https://github.com/urcu/userspace-rcu.git  prefix=v ;;
	bats-*)  url=https://github.com/bats-core/$1.git        prefix=v ;;
	*)       return 1 ;;
	esac
}

usage() {
	echo "usage: $0 [--check] [--force] [name...]"
	echo "names:" $names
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

# to the latest release of $url
update_library() {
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

	if [ "$head" = "$commit" ]; then
		say "$version is the latest release"
		return 0
	fi

	git -C "$dir" fetch -q --no-tags --no-recurse-submodules "$url" \
		"refs/tags/$tag:refs/tags/$tag" || {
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

	if ! served "$origin" "$commit"; then
		say "$origin does not serve this commit, and a clone will need it:"
		say "  git -C $dir push origin refs/tags/$tag"
	fi
	return 0
}

# to the head of the branch a package of ours follows
update_package() {
	branch=$(git config -f .gitmodules "submodule.$key.branch")
	if [ -z "$branch" ]; then
		branch=$(git ls-remote --symref "$origin" HEAD |
			 sed -n 's,^ref: refs/heads/\(.*\)	HEAD$,\1,p')
	fi
	if [ -z "$branch" ] ||
	   ! git -C "$dir" fetch -q --no-tags --no-recurse-submodules \
		"$origin" "refs/heads/$branch"; then
		say "cannot fetch ${branch:-the default branch} of $origin"
		return 1
	fi
	commit=$(git -C "$dir" rev-parse FETCH_HEAD) || return 1
	if [ "$head" = "$commit" ]; then
		say "$short is the head of $branch"
		return 0
	fi
	extra=$(git -C "$dir" rev-list --count "$commit..$head") || return 1
	if [ "$extra" != 0 ] && [ -z "$force" ]; then
		say "left at $short: it has $extra commits that $branch has not (--force)"
		return 0
	fi
	count=$(git -C "$dir" rev-list --count "$head..$commit") || return 1
	to="$(git -C "$dir" rev-parse --short "$commit") ($branch, +$count)"

	if [ -n "$check" ]; then
		say "$short -> $to"
		return 0
	fi
	# one that is worked in has the branch checked out, and stays on it; a
	# branch with commits of its own is not touched, only left
	if [ "$extra" = 0 ] &&
	   [ "$(git -C "$dir" symbolic-ref -q --short HEAD)" = "$branch" ]; then
		git -C "$dir" merge -q --ff-only "$commit"
	else
		git -C "$dir" -c advice.detachedHead=false \
			checkout -q --detach "$commit"
	fi || {
		say "left at $short: see above"
		return 1
	}
	say "$short -> $to"
	moved="$moved $dir"
	nested=1
	return 0
}

update() {
	lib=$1
	dir=vendor/$lib
	key=$(git config -f .gitmodules --get-regexp '^submodule\..*\.path$' |
	      awk -v p="$dir" '$2 == p { print $1 }')
	key=${key#submodule.}
	key=${key%.path}
	origin=$(git config -f .gitmodules "submodule.$key.url")

	if [ ! -e "$dir/.git" ]; then
		say "not checked out (git submodule update --init $dir)"
		return 1
	fi
	head=$(git -C "$dir" rev-parse HEAD) || return 1
	short=$(git -C "$dir" rev-parse --short HEAD)
	if upstream "$lib"; then
		update_library
	else
		update_package
	fi
}

names=$(git config -f .gitmodules --get-regexp '^submodule\..*\.path$' |
	awk '{ sub(/^vendor\//, "", $2); print $2 }')

check= force= wanted=
for arg in "$@"; do
	case "$arg" in
	--check) check=1 ;;
	--force) force=1 ;;
	-h|--help) usage; exit 0 ;;
	*)
		case " $(echo $names) " in
		*" $arg "*) wanted="$wanted $arg" ;;
		*)
			if [ -L "vendor/$arg" ]; then
				echo "$0: vendor/$arg is a link to" \
				     "$(readlink "vendor/$arg"): update it there" >&2
			else
				echo "$0: unknown: $arg" >&2
				usage >&2
			fi
			exit 2 ;;
		esac ;;
	esac
done

failed=0
moved= nested=
for name in ${wanted:-$names}; do
	update "$name" || failed=1
done

if [ -n "$moved" ]; then
	echo
	echo "Stage the new pins:"
	echo
	echo "    git add$moved"
	if [ -n "$nested" ] && [ -x bootstrap.sh ]; then
		cat <<END

then check out the submodules they have in turn. Not before staging them: this
goes by what is staged, and would put the old versions back.

    ./bootstrap.sh
END
	fi
	cat <<END

Test them in a new object directory, since an old one keeps what was generated
from the previous version, and commit:

    make O=\$PWD/obj-vendor defconfig
    make O=\$PWD/obj-vendor check
END
fi
exit $failed
