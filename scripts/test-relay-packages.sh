#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of relay-packages.sh against a stand-in SDK: a directory whose Makefile
# answers `make package/burrow-relay/compile` by writing an .ipk or .apk the
# way the SDK does, including its removal of the earlier package files of the
# same name. For .apk a stand-in `apk extract` unpacks it.
#
#   sh scripts/test-relay-packages.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/relay-packages-test.XXXXXX") || exit 1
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

mkdir -p "$work/scripts" "$work/relay" "$work/bins/va" "$work/bins/vb"
cp "$here/relay-packages.sh" "$here/relay-arches.sh" "$work/scripts/" 2>/dev/null
printf '%s\n' 'a_one va arm GOARM=5' 'a_two va arm GOARM=5' 'a_three vb mips' 'a_four none no port' > "$work/relay/architectures"
echo 'binary of va' > "$work/bins/va/burrow-relay"
echo 'binary of vb' > "$work/bins/vb/burrow-relay"

sdk="$work/sdk"
mkdir -p "$sdk"
printf '.PHONY: package/burrow-relay/compile\npackage/burrow-relay/compile:\n\t@sh ./sdk-build.sh "$(RELAY_ARCH)" "$(RELAY_BIN_DIR)" "$(NO_DEPS)"\n' > "$sdk/Makefile"
cat > "$sdk/sdk-build.sh" <<'STUB'
#!/bin/sh
# FLAVOR, ALTER_ARCH (the SDK "strips" the binary), LOSE_ARCH (no package),
# FAIL_ARCH (make fails), LATE_ARCH (make fails with the package already
# written), WRONG_ARCH (the package comes out for x86_64 instead), MODE (the
# installed file's mode).
set -eu
arch=$1 bins=$2
[ "$3" = 1 ] || { echo "dependencies would be compiled"; exit 1; }
[ "${FAIL_ARCH:-}" != "$arch" ] || { echo "compiler exploded for $arch"; exit 1; }
out=bin/packages/x86_64/base
mkdir -p "$out"
rm -f "$out"/burrow-relay[_-]*
[ "${LOSE_ARCH:-}" != "$arch" ] || exit 0
build=va
[ "$arch" = a_three ] && build=vb
[ "${WRONG_ARCH:-}" != "$arch" ] || arch=x86_64
rm -rf stage
mkdir -p stage/usr/libexec
cp "$bins/$build/burrow-relay" stage/usr/libexec/burrow-relay
[ "${ALTER_ARCH:-}" != "$arch" ] || echo stripped >> stage/usr/libexec/burrow-relay
chmod "${MODE:-0755}" stage/usr/libexec/burrow-relay
if [ "$FLAVOR" = ipk ]; then
	(cd stage && tar -czf ../data.tar.gz --owner=0 --group=0 .)
	tar -czf "$out/burrow-relay_1.0.0-r1_$arch.ipk" ./data.tar.gz
	rm data.tar.gz
else
	echo "$arch" > "$out/burrow-relay-1.0.0-r1.apk"
	rm -rf "$out/.root" && cp -a stage "$out/.root"
fi
[ "${LATE_ARCH:-}" != "$arch" ] || { echo "a later step failed for $arch"; exit 1; }
STUB
cat > "$work/apk" <<'STUB'
#!/bin/sh
# adbdump --allow-untrusted <file>
# extract --allow-untrusted --destination <dir> <file>
if [ "$1" = adbdump ]; then
	printf 'info:\n  name: burrow-relay\n  arch: %s\n' "$(cat "$3")"
	exit 0
fi
[ "$1" = extract ] && [ "$2" = --allow-untrusted ] && [ "$3" = --destination ] || exit 2
cp -a "$(dirname "$5")/.root/." "$4/"
STUB
chmod +x "$work/apk"

run() {
	rm -rf "$work/out" "$sdk/bin"
	APK="$work/apk" timeout 60 sh "$work/scripts/relay-packages.sh" "$sdk" "$work/bins" "$work/out" > "$work/log" 2>&1
}
names() { (cd "$work/out" 2>/dev/null && ls) | tr '\n' ' '; }

FLAVOR=ipk run
check 'ipk: all architectures are packaged' $?
[ "$(names)" = 'burrow-relay_1.0.0-r1_a_one.ipk burrow-relay_1.0.0-r1_a_three.ipk burrow-relay_1.0.0-r1_a_two.ipk ' ]
check 'ipk: one package per architecture that has a build' $?
[ -z "$(ls "$sdk/bin/packages/x86_64/base/" 2>/dev/null)" ]
check 'ipk: none is left among the other packages of the SDK' $?
FLAVOR=apk run
check 'apk: all architectures are packaged' $?
[ "$(names)" = 'burrow-relay-1.0.0-r1_a_one.apk burrow-relay-1.0.0-r1_a_three.apk burrow-relay-1.0.0-r1_a_two.apk ' ]
check 'apk: the architecture is added to each file name, which has none' $?

FLAVOR=ipk ALTER_ARCH=a_two run
[ $? -ne 0 ] && grep -q 'a_two: the binary in the package is not the one that was built' "$work/log"
check 'ipk: a binary the SDK altered is caught' $?
FLAVOR=apk ALTER_ARCH=a_three run
[ $? -ne 0 ] && grep -q 'a_three: the binary in the package is not the one that was built' "$work/log"
check 'apk: a binary the SDK altered is caught' $?
FLAVOR=ipk MODE=0644 run
[ $? -ne 0 ] && grep -q 'not executable by everyone' "$work/log"
check 'ipk: a binary installed without the execute bits is caught' $?
FLAVOR=apk MODE=0700 run
[ $? -ne 0 ] && grep -q 'not executable by everyone' "$work/log"
check 'apk: a binary only root can execute is caught' $?
for flavor in ipk apk; do
	FLAVOR=$flavor WRONG_ARCH=a_two run
	[ $? -ne 0 ] && grep -q 'a_two: the SDK made a package for another architecture' "$work/log"
	check "$flavor: a package built for another architecture than asked is refused" $?
done
FLAVOR=ipk LOSE_ARCH=a_two run
[ $? -ne 0 ] && grep -q 'a_two: the SDK made 0 packages' "$work/log"
check 'no package for an architecture fails' $?
FLAVOR=ipk FAIL_ARCH=a_three run
[ $? -ne 0 ] && grep -q 'compiler exploded for a_three' "$work/log"
check 'a failed build fails the run and shows what the SDK said' $?
FLAVOR=ipk LATE_ARCH=a_one run
[ $? -ne 0 ] && [ -z "$(names)" ]
check 'and nothing is taken from it, even if a package was written' $?

rm -rf "$sdk/bin"
mkdir -p "$work/out"
: > "$work/out/burrow-relay_0.9.0-r1_a_one.ipk"
FLAVOR=ipk timeout 60 sh "$work/scripts/relay-packages.sh" "$sdk" "$work/bins" "$work/out" > "$work/log" 2>&1
[ $? -ne 0 ] && grep -q 'already holds' "$work/log"
check 'an output directory with packages of an earlier run is refused' $?

# A list of architectures that cannot be had, or is empty, is not a list of
# nothing to do.
cp "$work/relay/architectures" "$work/relay/architectures.whole"
fresh() {
	rm -rf "$work/out" "$sdk/bin"
	cp "$work/relay/architectures.whole" "$work/relay/architectures"
	cp "$here/relay-arches.sh" "$work/scripts/relay-arches.sh"
}
fresh
mv "$work/relay/architectures" "$work/relay/architectures.gone"
APK="$work/apk" FLAVOR=ipk timeout 60 sh "$work/scripts/relay-packages.sh" "$sdk" "$work/bins" "$work/out" > "$work/log" 2>&1
[ $? -ne 0 ] && grep -q 'no architecture table' "$work/log"
check 'a missing architecture table fails the run' $?
fresh
printf '%s\n' 'a_four none no port' > "$work/relay/architectures"
APK="$work/apk" FLAVOR=ipk timeout 60 sh "$work/scripts/relay-packages.sh" "$sdk" "$work/bins" "$work/out" > "$work/log" 2>&1
[ $? -ne 0 ] && grep -q 'no architecture has a build' "$work/log"
check 'a table without a single build fails the run' $?
fresh
printf '%s\n' '#!/bin/sh' 'case "$1" in supported) echo a_one; echo "cut short" >&2; exit 1 ;; *) echo "va arm" ;; esac' \
	> "$work/scripts/relay-arches.sh"
APK="$work/apk" FLAVOR=ipk timeout 60 sh "$work/scripts/relay-packages.sh" "$sdk" "$work/bins" "$work/out" > "$work/log" 2>&1
[ $? -ne 0 ] && [ -z "$(names)" ]
check 'a list that breaks off fails the run before anything is packaged' $?
fresh

[ "$fails" -eq 0 ] && echo "ALL RELAY-PACKAGES TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
