#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of check-tag-version.sh against package Makefiles made here.
#
#   sh scripts/test-check-tag-version.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/check-tag-version-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
fails=0
check() {
	if [ "$2" = 0 ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		sed 's/^/     | /' "$work/log" 2>/dev/null | tail -5
		fails=$((fails + 1))
	fi
}

# mk <Makefile> <version> [<core it needs>]
mk() {
	mkdir -p "$work/tree/${1%/*}"
	{
		echo "PKG_VERSION:=$2"
		[ -z "${3:-}" ] || echo "CORE_MIN_VERSION:=$3"
	} > "$work/tree/$1"
}
# A tree where every package is at version $1.
tree() {
	rm -rf "$work/tree"
	for p in burrow providers/one providers/two luci-app-burrow relay; do mk "$p/Makefile" "$1"; done
	mkdir -p "$work/tree/scripts"
	cp "$here/check-tag-version.sh" "$work/tree/scripts/" 2>/dev/null
}
run() { timeout 30 sh "$work/tree/scripts/check-tag-version.sh" "$@" > "$work/log" 2>&1; }

tree 1.2.3
run v1.2.3
check 'a tag that every package carries passes' $?
for m in burrow providers/one providers/two luci-app-burrow relay; do
	tree 1.2.3
	mk "$m/Makefile" 1.2.2
	run v1.2.3
	[ $? -eq 1 ] && grep -q "$m/Makefile has PKG_VERSION 1.2.2, the tag says 1.2.3" "$work/log"
	check "another version in $m fails, by name" $?
done
tree 1.2.3
rm "$work/tree/relay/Makefile"
run v1.2.3
[ $? -eq 1 ] && grep -q 'relay/Makefile' "$work/log"
check 'a package Makefile that is not there fails' $?
tree 0.10.0
mk providers/one/Makefile 0.10.0 0.9.0
run v0.10.0
check 'a provider needing an older core passes, by version order' $?
mk providers/two/Makefile 0.10.0 0.11.0
run v0.10.0
[ $? -eq 1 ] && grep -q 'providers/two/Makefile needs the core at 0.11.0 or later' "$work/log"
check 'a provider needing a newer core than the release has fails' $?
for m in luci-app-burrow relay; do
	tree 0.10.0
	mk "$m/Makefile" 0.10.0 0.11.0
	run v0.10.0
	[ $? -eq 1 ] && grep -q "$m/Makefile needs the core at 0.11.0 or later" "$work/log"
	check "$m needing a newer core than the release has fails" $?
done
tree 1.2.3
run
[ $? -eq 2 ]
check 'no tag is a usage error' $?

[ "$fails" -eq 0 ] && echo "ALL CHECK-TAG-VERSION TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
