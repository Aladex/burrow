#!/bin/sh
# SPDX-License-Identifier: MIT
# Offline ucode unit/fixture tests for burrow. No network or account.
# Requires ucode + ucode-mod-fs + ucode-mod-math. 'uci'/'ubus' are mocked and
# forced ahead of the real modules on the search path, so no device is needed.
#
# Dev overrides for a locally-built ucode:
#   UCODE=/path/to/ucode          (default: ucode from PATH)
#   UCODE_EXTRA_L="/builddir/*.so" (extra -L pattern, e.g. host-built fs.so/math.so)

here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../files/usr/share/ucode"
mocks="$here/mocks"
UCODE="${UCODE:-ucode}"

# Every run gets its own state and scratch directories, and removes them again.
# They used to be fixed paths under /tmp, which meant two suites running at the
# same time — two developers, or a developer next to CI on the same box — wrote
# over each other's status files, locks and rotation state. That produced
# failures in whichever run lost the race, in tests that had nothing to do with
# the code under change; CI greps this output, so such a collision can equally
# well invent a failure or hide a real one.
#
# An explicit BURROW_STATE_DIR / BURROW_RUN_DIR still wins, so a caller
# that wants to inspect the leftovers can pin them and keep them.
own_tmp=''
if [ -z "$BURROW_STATE_DIR" ] || [ -z "$BURROW_RUN_DIR" ]; then
	own_tmp="$(mktemp -d "${TMPDIR:-/tmp}/burrow-test.XXXXXX")" || exit 1
	# Remove it however we leave, including Ctrl-C: these are throwaway
	# credentials and status files, and a stale one would be read by the next
	# run as if it were its own.
	trap 'rm -rf "$own_tmp"' EXIT HUP INT TERM
fi

# Relocate the credential state the backend would keep under /etc so the suite
# runs unprivileged and never touches a real session.
BURROW_STATE_DIR="${BURROW_STATE_DIR:-$own_tmp/state}"
mkdir -p "$BURROW_STATE_DIR"
export BURROW_STATE_DIR

# Runtime scratch: status files, locks, rotation state and the server-list
# cache the backend keeps on tmpfs under fixed names (see burrow.common
# RUN_DIR). Same relocation, same reason.
BURROW_RUN_DIR="${BURROW_RUN_DIR:-$own_tmp/run}"
mkdir -p "$BURROW_RUN_DIR"
export BURROW_RUN_DIR

# Routing-table registry: the same relocation, so allocation can be tested
# without writing to the host's /etc/iproute2/rt_tables.
BURROW_RT_TABLES="${BURROW_RT_TABLES:-$BURROW_STATE_DIR/rt_tables}"
export BURROW_RT_TABLES

if ! command -v "$UCODE" >/dev/null 2>&1; then
	echo "ucode not found (set \$UCODE to a built interpreter); skipping" >&2
	exit 2
fi

# A spawned child needs the interpreter and the same module search path this
# suite runs with: test_mocks.uc asks a child ucode whether a suite's -L flags
# resolve 'uloop', which a running test cannot ask of itself.
export UCODE
PVT_UCODE_L="-L '$mocks/*.uc' -L '$lib/*.uc'"
[ -n "$UCODE_EXTRA_L" ] && PVT_UCODE_L="$PVT_UCODE_L -L '$UCODE_EXTRA_L'"
export PVT_UCODE_L

# With no match a POSIX glob stays literal, so an empty suite would otherwise
# try to run a file named test_*.uc; a suite with no tests is a state to
# report, not a confusing failure.
status=0
count=0
for t in "$here"/test_*.uc; do
	[ -f "$t" ] || continue
	count=$((count + 1))
	echo "== ${t##*/} =="
	if [ -n "$UCODE_EXTRA_L" ]; then
		"$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" -L "$UCODE_EXTRA_L" \
			-S "$t" || status=1
	else
		"$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" \
			-S "$t" || status=1
	fi
done

echo "$count test file(s) run"
[ "$status" = 0 ] && echo "ALL TESTS PASSED" || echo "TESTS FAILED"
exit "$status"
