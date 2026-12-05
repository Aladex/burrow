#!/bin/sh
# SPDX-License-Identifier: MIT
# Checks what an SDK build produced, from each package's own metadata:
# exactly one package per expected name, a Depends field equal to the
# expected set, and the users it has the package manager add and the
# packages it conflicts with equal to theirs (none unless given).
#
# Usage: check-packages.sh <bin/packages> <opkg|apk>
#   with one "<name>=<dep> <dep> ..." line per package on stdin, and for a
#   package that has them a "<name>:users=<user spec> ..." line (USERID, as
#   the Makefile writes it) and a "<name>:conflicts=<package> ..." line.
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
*)    echo "usage: $0 <bin/packages> <opkg|apk>, with <name>=<depends> lines on stdin" >&2; exit 2 ;;
esac
[ -d "$BIN" ] || { echo "no such directory: $BIN" >&2; exit 2; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/burrow-check-packages.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# The package's name, from its metadata.
pkg_name() {
	case "$FMT" in
	opkg) tar -xzOf "$1" ./control.tar.gz | tar -xzOf - ./control | sed -n 's/^Package: //p' ;;
	apk)  "$APK" adbdump "$1" | awk '/^paths:/ { exit } /^  name: / { print $2; exit }' ;;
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
while read -r line; do
	[ -n "$line" ] || continue
	key=${line%%=*}
	vals=${line#*=}
	case "$key" in
	*:users|*:conflicts)
		extra="$extra $key"
		printf '%s\n' $vals | sort > "$tmp/expect.${key%%:*}.${key#*:}" ;;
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
	: > "$tmp/got.$name"
	for k in users conflicts; do
		[ -f "$tmp/expect.$name.$k" ] || : > "$tmp/expect.$name.$k"
		: > "$tmp/got.$name.$k"
	done
done

fail=0
for f in $(find "$BIN" -type f -name "*.$ext" | sort); do
	name=$(pkg_name "$f") || { echo "unreadable $ext: $f" >&2; fail=1; continue; }
	[ -n "$name" ] || { echo "no package name in $f" >&2; fail=1; continue; }
	case " $names " in
	*" $name "*) ;;
	*) echo "unexpected: $f is package '$name', which is not expected" >&2; fail=1; continue ;;
	esac
	if [ -f "$tmp/file.$name" ]; then
		echo "duplicated: $name built twice: $(cat "$tmp/file.$name") and $f" >&2
		fail=1
		continue
	fi
	echo "$f" > "$tmp/file.$name"
	pkg_depends "$f" | sort > "$tmp/got.$name" || { echo "unreadable Depends in $f" >&2; fail=1; }
	pkg_conflicts "$f" | sort > "$tmp/got.$name.conflicts" || { echo "unreadable conflicts in $f" >&2; fail=1; }
	if ! pkg_users "$f" "$name" > "$tmp/users"; then
		echo "unreadable $ext files, so its users are unknown: $f" >&2
		fail=1
	fi
	sort "$tmp/users" > "$tmp/got.$name.users"
done

for name in $names; do
	if [ ! -f "$tmp/file.$name" ]; then
		echo "missing: no $name package ($ext) under $BIN" >&2
		fail=1
		continue
	fi
	if ! diff -u "$tmp/expect.$name" "$tmp/got.$name" > "$tmp/diff.$name"; then
		echo "depends: $name declares (- expected, + built):" >&2
		sed 's/^/    /' "$tmp/diff.$name" >&2
		fail=1
	else
		echo "$name: $(tr '\n' ' ' < "$tmp/got.$name")"
	fi
	for k in users conflicts; do
		if ! diff -u "$tmp/expect.$name.$k" "$tmp/got.$name.$k" > "$tmp/diff.$name.$k"; then
			echo "$k: $name declares (- expected, + built):" >&2
			sed 's/^/    /' "$tmp/diff.$name.$k" >&2
			fail=1
		elif [ -s "$tmp/got.$name.$k" ]; then
			echo "$name: $k $(tr '\n' ' ' < "$tmp/got.$name.$k")"
		fi
	done
done

[ "$fail" -eq 0 ] && echo "package set, Depends, users and conflicts as expected"
exit "$fail"
