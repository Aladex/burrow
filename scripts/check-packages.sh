#!/bin/sh
# SPDX-License-Identifier: MIT
# Checks what an SDK build produced, from each package's own metadata:
# exactly one package per expected name, and a Depends field equal to the
# expected set.
#
# Usage: check-packages.sh <bin/packages> <opkg|apk>
#   with one "<name>=<dep> <dep> ..." line per package on stdin.
#   APK=path/to/apk names the apk-tools binary for the apk flavour.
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
		sed -n 's/^Depends: //p' | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep . ;;
	apk)  "$APK" adbdump "$1" |
		awk '/^paths:/ { exit } /^  depends: #/ { f = 1; next } f && /^    - / { print $2; next } f { exit }' ;;
	esac
}

names=''
while read -r line; do
	[ -n "$line" ] || continue
	name=${line%%=*}
	deps=${line#*=}
	names="$names $name"
	printf '%s\n' $deps | sort > "$tmp/expect.$name"
	: > "$tmp/got.$name"
done

[ -n "$names" ] || { echo "no expected packages given on stdin" >&2; exit 2; }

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
done

[ "$fail" -eq 0 ] && echo "package set and Depends as expected"
exit "$fail"
