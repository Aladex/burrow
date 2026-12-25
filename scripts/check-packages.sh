#!/bin/sh
# SPDX-License-Identifier: MIT
# Checks what an SDK build produced, from each package's own metadata:
# exactly one package per expected name, a Depends field equal to the
# expected set, and the users it has the package manager add and the
# packages it conflicts with equal to theirs (none unless given).
#
# A package is independent of the architecture (`all`, apk's `noarch`) unless
# its architectures are listed: then it is expected exactly once for each of
# them, and nothing else. A list that is empty, names one twice or is given in
# two lines is refused.
#
# Usage: check-packages.sh <bin/packages> <opkg|apk> [<directory>...]
#   with one "<name>=<dep> <dep> ..." line per package on stdin, and for a
#   package that has them a "<name>:users=<user spec> ..." line (USERID, as
#   the Makefile writes it), a "<name>:conflicts=<package> ..." line and a
#   "<name>:arches=<architecture> ..." line. With "<name>:archdirs=yes" each
#   of its builds must lie in a directory named after its architecture, as in
#   a feed that has one directory for each.
#   Further directories hold more packages of the same set.
#   APK=path/to/apk names the apk-tools binary for the apk flavour.
#
# A versioned dependency (a Makefile's EXTRA_DEPENDS) is read as
# `<name><op><version>`: opkg writes `burrow (>= 0.2.2)` and keeps the plain
# `burrow` of DEPENDS beside it, apk writes `burrow>=0.2.2` alone, so the
# plain one is dropped where a versioned one of the same name is there.
#
# Where the two formats keep them: opkg in the control file (Require-User,
# read as OpenWrt's add_group_and_user reads it: any blanks after the
# colon, the words after them; Conflicts); apk in the package's
# /lib/apk/packages/<name>.rusers file and as the `!<package>` entries of
# its depends, which are not Depends.
#
# The name is read from the package, never from its file name: the apk file
# name pattern burrow-*.apk also matches burrow-proton-*.apk, so a glob
# cannot tell the two packages apart, and a set check built on one counts the
# provider twice while the core goes missing unnoticed.
#
# Depends is read back for the same reason. The packages are built without
# compiling their runtime dependencies (build.yml), so nothing in the build
# would fail if a dependency stopped being declared — the package would simply
# install without what it runs. This is the gate for that: the expected sets
# below are what the packages declared when their dependencies were still
# built, kept as a statement independent of the Makefiles.
set -u

BIN=${1:-}
FMT=${2:-}
APK=${APK:-apk}

case "$FMT" in
opkg) ext=ipk ;;
apk)  ext=apk ;;
*)    echo "usage: $0 <bin/packages> <opkg|apk> [<directory>...], with <name>=<depends> lines on stdin" >&2; exit 2 ;;
esac
shift 2
for d in "$BIN" "$@"; do
	[ -d "$d" ] || { echo "no such directory: $d" >&2; exit 2; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/burrow-check-packages.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# The package's name, from its metadata.
pkg_name() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control | sed -n 's/^Package: //p' ;;
	apk)  "$APK" adbdump "$1" | awk '/^paths:/ { exit } /^  name: / { print $2; exit }' ;;
	esac
}

# The architecture it is built for.
pkg_arch() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control | sed -n 's/^Architecture: //p' ;;
	apk)  "$APK" adbdump "$1" | awk '/^paths:/ { exit } /^  arch: / { print $2; exit }' ;;
	esac
}

# Its Depends items, one per line.
pkg_depends() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control |
		sed -n 's/^Depends: //p' | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep . | versioned ;;
	apk)  apk_depends "$1" | grep -v '^!' | versioned ;;
	esac
}

# Depends items with every versioned one as `<name><op><version>`, and a
# plain item dropped when a versioned one of its name is there too.
versioned() {
	tr -d ' \t' | sed 's/^\([^(]*\)(\(.*\))$/\1\2/' |
		awk '{ n = $0; sub(/[<>=~].*$/, "", n); if (n != $0) v[n] = 1; item[NR] = $0; name[NR] = n }
			END { for (i = 1; i <= NR; i++) if (!(item[i] == name[i] && v[name[i]])) print item[i] }'
}

# Every depends entry of an apk, conflicts (!name) included. adbdump writes
# the metadata as YAML: an item starting with `!` comes single-quoted.
apk_depends() {
	"$APK" adbdump "$1" |
		awk '/^paths:/ { exit } /^  depends: #/ { f = 1; next }
			f && /^    - / { v = $2; if (v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2); print v; next }
			f { exit }'
}

# Its conflicts, one per line.
pkg_conflicts() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control |
		sed -n 's/^Conflicts: //p' | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep . ;;
	# A conflict with every version, `!name>=0` (how a Makefile that has
	# only EXTRA_DEPENDS to say it in gets one into an apk), is one with the
	# package; any other version range is kept as written.
	apk)  apk_depends "$1" | sed -n 's/^!//p' | sed 's/>=0$//' ;;
	esac
	return 0
}

# The users it has the package manager add, one spec per line. Package
# `$2`'s files are extracted to read its .rusers: one that cannot be
# extracted fails here, it is not taken for a package without users.
pkg_users() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control |
		sed -n 's/^Require-User://p' | tr ' \t' '\n\n' | grep . ;;
	apk)  d="$tmp/x.$2"
		rm -rf "$d" && mkdir -p "$d" &&
			"$APK" extract --allow-untrusted --destination "$d" "$1" >/dev/null 2>&1 &&
			[ -f "$d/lib/apk/packages/$2.list" ] || return 1
		[ -f "$d/lib/apk/packages/$2.rusers" ] && tr ' ' '\n' < "$d/lib/apk/packages/$2.rusers" | grep . ;;
	esac
	return 0
}

names=''
extra=''
# A last line without a newline counts as well.
while read -r line || [ -n "$line" ]; do
	[ -n "$line" ] || continue
	key=${line%%=*}
	vals=${line#*=}
	case "$key" in
	*:users|*:conflicts|*:arches|*:archdirs)
		# A list of architectures is often generated: one that came out empty
		# must not read as nothing to expect.
		case "$key: $extra " in
		*:arches:*" $key "*) echo "$key is given twice" >&2; exit 2 ;;
		esac
		extra="$extra $key"
		list=$tmp/expect.${key%%:*}.${key#*:}
		printf '%s\n' $vals | sort > "$list"
		case "$key" in
		*:arches)
			grep -q . "$list" || { echo "$key lists no architecture" >&2; exit 2; }
			twice=$(uniq -d "$list" | head -n 1)
			[ -z "$twice" ] || { echo "$key lists $twice twice" >&2; exit 2; } ;;
		esac ;;
	*:*) echo "unknown expectation: $key" >&2; exit 2 ;;
	*)
		names="$names $key"
		printf '%s\n' $vals | sort > "$tmp/expect.$key" ;;
	esac
done

[ -n "$names" ] || { echo "no expected packages given on stdin" >&2; exit 2; }
for key in $extra; do
	case " $names " in
	*" ${key%%:*} "*) ;;
	*) echo "$key given for a package with no Depends line" >&2; exit 2 ;;
	esac
done
for name in $names; do
	for k in users conflicts; do
		[ -f "$tmp/expect.$name.$k" ] || : > "$tmp/expect.$name.$k"
	done
done

# Whether architectures were listed for a name, and one of them is $2.
listed() { [ -f "$tmp/expect.$1.arches" ]; }
independent=all
[ "$FMT" = apk ] && independent=noarch

# Every package is one build: its name, or for a name with architectures its
# name and architecture, is its key.
fail=0
for f in $(find "$BIN" "$@" -type f -name "*.$ext" | sort); do
	name=$(pkg_name "$f") || { echo "unreadable $ext: $f" >&2; fail=1; continue; }
	[ -n "$name" ] || { echo "no package name in $f" >&2; fail=1; continue; }
	case " $names " in
	*" $name "*) ;;
	*) echo "unexpected: $f is package '$name', which is not expected" >&2; fail=1; continue ;;
	esac
	arch=$(pkg_arch "$f")
	if listed "$name"; then
		if ! grep -qxF -- "$arch" "$tmp/expect.$name.arches"; then
			echo "unexpected: $f is $name for the architecture '$arch', which is not listed" >&2
			fail=1
			continue
		fi
		key=$name.$arch
		label="$name ($arch)"
	else
		if [ "$arch" != "$independent" ]; then
			echo "architecture: $name is '$arch', not '$independent' ($f)" >&2
			fail=1
		fi
		key=$name
		label=$name
	fi
	if [ -f "$tmp/file.$key" ]; then
		echo "duplicated: $label built twice: $(cat "$tmp/file.$key") and $f" >&2
		fail=1
		continue
	fi
	echo "$f" > "$tmp/file.$key"
	if [ -f "$tmp/expect.$name.archdirs" ]; then
		dir=${f%/*}
		[ "${dir##*/}" = "$arch" ] || { echo "misplaced: $label is $f, not in a directory named $arch" >&2; fail=1; }
	fi
	pkg_depends "$f" | sort > "$tmp/got" || { echo "unreadable Depends in $f" >&2; fail=1; }
	pkg_conflicts "$f" | sort > "$tmp/got.conflicts" || { echo "unreadable conflicts in $f" >&2; fail=1; }
	if ! pkg_users "$f" "$name" > "$tmp/users"; then
		echo "unreadable $ext files, so its users are unknown: $f" >&2
		fail=1
	fi
	sort "$tmp/users" > "$tmp/got.users"

	# What a package declares, said once for a name, however many builds.
	said=$name
	listed "$name" && said="$name on $(grep -c . "$tmp/expect.$name.arches") architectures"
	if ! diff -u "$tmp/expect.$name" "$tmp/got" > "$tmp/diff"; then
		echo "depends: $label declares (- expected, + built):" >&2
		sed 's/^/    /' "$tmp/diff" >&2
		fail=1
	else
		echo "$name: $(tr '\n' ' ' < "$tmp/got")${said#"$name"}" >> "$tmp/said"
	fi
	for k in users conflicts; do
		if ! diff -u "$tmp/expect.$name.$k" "$tmp/got.$k" > "$tmp/diff"; then
			echo "$k: $label declares (- expected, + built):" >&2
			sed 's/^/    /' "$tmp/diff" >&2
			fail=1
		elif [ -s "$tmp/got.$k" ]; then
			echo "$name: $k $(tr '\n' ' ' < "$tmp/got.$k")" >> "$tmp/said"
		fi
	done
done
[ ! -f "$tmp/said" ] || awk '!seen[$0]++' "$tmp/said"

for name in $names; do
	if listed "$name"; then
		for arch in $(cat "$tmp/expect.$name.arches"); do
			[ -f "$tmp/file.$name.$arch" ] || { echo "missing: no $name package for $arch ($ext) under $BIN $*" >&2; fail=1; }
		done
	elif [ ! -f "$tmp/file.$name" ]; then
		echo "missing: no $name package ($ext) under $BIN" >&2
		fail=1
	fi
done

[ "$fail" -eq 0 ] && echo "package set, Depends, users and conflicts as expected"
exit "$fail"
