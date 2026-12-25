#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of relay-binaries.sh: a tree of its own with a small table, a stand-in
# for relay/build.sh that writes down what it was called with, and a stand-in
# for `go` that reads it back.
#
#   sh scripts/test-relay-binaries.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/relay-binaries-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
fails=0
check() {
	if [ "$2" = 0 ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		fails=$((fails + 1))
	fi
}

mkdir -p "$work/scripts" "$work/relay" "$work/bin"
cp "$here/relay-binaries.sh" "$here/relay-arches.sh" "$work/scripts/"
cat > "$work/relay/architectures" <<'TABLE'
a_one   v7    arm   GOARM=7,softfloat
a_two   v7    arm   GOARM=7,softfloat
a_three mips  mips  GOMIPS=softfloat
a_four  plain loong64
a_five  none no port
TABLE
cat > "$work/relay/build.sh" <<'STUB'
#!/bin/sh
[ -z "${BUILD_FAILS:-}" ] || [ "$GOARCH" != "$BUILD_FAILS" ] || exit 1
mkdir -p "$(dirname "$OUT")"
{
	echo "made by ${MADE_BY:-$GOTOOLCHAIN}"
	for v in GOOS GOARCH GOARM GOMIPS GOFLAGS GOENV GOEXPERIMENT; do
		eval "echo \"$v=\${$v-unset}\""
	done
} > "$OUT"
echo "$GOARCH" >> "$CALLS"
STUB
cat > "$work/bin/go" <<'STUB'
#!/bin/sh
[ "$1" = version ] || exit 2
echo "$2: $(sed -n 's/^made by //p' "$2")"
STUB
chmod +x "$work/bin/go"

build() {
	rm -rf "$work/out" "$work/calls"
	CALLS="$work/calls" PATH="$work/bin:$PATH" timeout 60 sh "$work/scripts/relay-binaries.sh" "$work/out" > "$work/log" 2>&1
}

GOARM=5 GOMIPS=hardfloat GOFLAGS=-race GOEXPERIMENT=x build
check 'the builds succeed' $?
[ "$(LC_ALL=C sort "$work/calls" | tr '\n' ' ')" = 'arm loong64 mips ' ]
check 'each build is made once, however many architectures share it' $?
grep -qx 'GOOS=linux' "$work/out/v7/burrow-relay" && grep -qx 'GOARM=7,softfloat' "$work/out/v7/burrow-relay"
check 'a build gets the settings of its row' $?
grep -qx 'GOARM=unset' "$work/out/plain/burrow-relay" && grep -qx 'GOMIPS=unset' "$work/out/plain/burrow-relay" &&
	grep -qx 'GOARM=unset' "$work/out/mips/burrow-relay"
check "the caller's GOARM and GOMIPS do not reach a build that sets none" $?
grep -qx 'GOFLAGS=' "$work/out/v7/burrow-relay" && grep -qx 'GOENV=off' "$work/out/v7/burrow-relay" &&
	grep -qx 'GOEXPERIMENT=' "$work/out/v7/burrow-relay"
check "nor do the caller's GOFLAGS, experiments and go env settings" $?
grep -q '^made by go1\.26\.12$' "$work/out/v7/burrow-relay"
check 'the toolchain is pinned to the patch version' $?
(cd "$work/out" && sha256sum -c --quiet SHA256SUMS) && [ "$(grep -c burrow-relay "$work/out/SHA256SUMS")" -eq 3 ]
check 'the hashes of all builds are written down' $?

MADE_BY=go1.27.5 build
[ $? -ne 0 ] && grep -q 'go1.27.5' "$work/log" && [ ! -f "$work/out/SHA256SUMS" ]
check 'a binary another Go made is refused' $?
BUILD_FAILS=mips build
[ $? -ne 0 ] && [ ! -f "$work/out/SHA256SUMS" ]
check 'a failed build fails the whole run' $?
build
BUILD_FAILS=mips CALLS="$work/calls" PATH="$work/bin:$PATH" timeout 60 sh "$work/scripts/relay-binaries.sh" "$work/out" > "$work/log" 2>&1
[ $? -ne 0 ] && [ ! -f "$work/out/SHA256SUMS" ]
check 'and takes the hashes of an earlier run with it' $?
timeout 60 sh "$work/scripts/relay-binaries.sh" > "$work/log" 2>&1
[ $? -eq 2 ]
check 'without an output directory it says how to call it' $?

[ "$fails" -eq 0 ] && echo "ALL RELAY-BINARIES TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
