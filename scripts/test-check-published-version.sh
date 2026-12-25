#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of check-published-version.sh against package Makefiles made here.
#
#   sh scripts/test-check-published-version.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/check-published-version-test.XXXXXX") || exit 1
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

# The packages the published feed carries.
old='burrow luci-app-burrow providers/adguard providers/airvpn providers/mullvad providers/nord providers/proton providers/wireguard'

# mk <package> <line>...
mk() {
	d=$work/tree/$1
	shift
	mkdir -p "$d"
	printf '%s\n' 'PKG_NAME:=x' "$@" 'PKG_RELEASE:=1' > "$d/Makefile"
}
# A tree where every package is at version $1.
tree() {
	rm -rf "$work/tree" "$work/bin"
	for each in $old relay; do mk "$each" "PKG_VERSION:=$1"; done
	mkdir -p "$work/tree/scripts" "$work/bin"
	cp "$here/check-published-version.sh" "$work/tree/scripts/"
}
run() { PATH="$work/bin:$PATH" timeout 30 sh "$work/tree/scripts/check-published-version.sh" > "$work/log" 2>&1; }
# refused <file> <words>: exit 1, and the file is named with the reason.
refused() { run; [ $? -eq 1 ] && grep -q "$1: $2" "$work/log"; }

tree 0.4.2
run
check 'a newer version of every package passes' $?
tree 0.10.0
run
check 'so does any other version than the published one' $?
tree 0.4.1
refused burrow/Makefile 'is at 0.4.1'
check 'the published version is refused' $?
for p in $old; do
	tree 0.4.2
	mk "$p" 'PKG_VERSION:=0.4.1'
	refused "$p/Makefile" 'is at 0.4.1'
	check "$p alone at the published version is refused, by name" $?
done
tree 0.4.2
mk relay 'PKG_VERSION:=0.4.1'
run
check 'the relay, which the published feed does not carry, does not hold it' $?

for v in 0.4.1 0.4.2; do
	tree $v
	rm "$work/tree/burrow/Makefile"
	refused burrow/Makefile 'cannot be read'
	check "a Makefile that is not there is refused (others at $v)" $?
done
tree 0.4.2
printf '#!/bin/sh\nexit 2\n' > "$work/bin/grep"
chmod +x "$work/bin/grep"
run
status=$?
rm "$work/bin/grep"
[ "$status" -eq 1 ] && grep -q 'burrow/Makefile: cannot be read' "$work/log"
check 'a search that fails is refused, not taken for no match' $?

for line in 'PKG_VERSION := 0.4.1' 'PKG_VERSION := 0.4.2' 'PKG_VERSION=0.4.2' 'PKG_VERSION:=0.4.2 ' \
	'  PKG_VERSION:=0.4.2' 'PKG_VERSION?=0.4.2' 'override PKG_VERSION:=0.4.2' 'PKG_VERSION:=$(BASE)' 'PKG_VERSION:='; do
	tree 0.4.2
	mk providers/nord "$line"
	refused providers/nord/Makefile 'sets PKG_VERSION in a way this check does not read'
	check "another spelling is refused: '$line'" $?
done
tree 0.4.2
mk providers/nord 'PKG_VERSION:=0.4.2' 'PKG_VERSION := 0.4.1'
refused providers/nord/Makefile 'sets PKG_VERSION in a way this check does not read'
check 'a second assignment in another spelling is refused' $?
tree 0.4.2
mk providers/nord 'PKG_VERSION:=0.4.2' 'PKG_VERSION:=0.4.1'
refused providers/nord/Makefile 'sets PKG_VERSION in a way this check does not read'
check 'a second assignment is refused' $?
for line in 'unexport PKG_VERSION := 0.4.1' 'private PKG_VERSION:=0.4.1' 'all: PKG_VERSION:=0.4.1' \
	'$(eval PKG_VERSION:=0.4.1)' 'define PKG_VERSION'; do
	tree 0.4.2
	mk providers/nord 'PKG_VERSION:=0.4.2' "$line"
	refused providers/nord/Makefile 'sets PKG_VERSION in a way this check does not read'
	check "a second assignment is refused whatever stands before it: '$line'" $?
done
tree 0.4.2
mk providers/nord 'PKG_VERSION:=0.4.2' '# Not PKG_VERSION:=0.4.1' 'MY_PKG_VERSION:=0.4.1' 'X:=$(PKG_VERSION)-r1'
run
check 'a comment, another variable and a use of the version are no assignment' $?
tree 0.4.2
mk providers/nord
refused providers/nord/Makefile 'sets no PKG_VERSION'
check 'a Makefile without a version is refused' $?

[ "$fails" -eq 0 ] && echo "ALL CHECK-PUBLISHED-VERSION TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
