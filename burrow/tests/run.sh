#!/bin/sh
# SPDX-License-Identifier: MIT
# Offline ucode unit/fixture tests for burrow. No network or account.
# Requires ucode + ucode-mod-fs + ucode-mod-math. 'uci'/'ubus' are mocked and
# forced ahead of the real modules on the search path, so no device is needed.
#
# Dev overrides for a locally-built ucode:
#   UCODE=/path/to/ucode          (default: ucode from PATH)
#   UCODE_EXTRA_L="/builddir/*.so" (extra -L pattern, e.g. host-built fs.so/math.so)

# One collation everywhere: the test files run in the order their names sort
# in, and that order must not change with the machine's locale.
LC_ALL=C
export LC_ALL

# The guard of every bounded command (burrow.common GUARD) is run by
# /bin/sh and reads its pipe with `read -t`, as the router's /bin/sh (busybox
# ash) can, and bash. dash cannot: there every bounded command would be killed
# at once and dozens of tests would fail for that one reason. Said once, instead.
if ! /bin/sh -c 'read -t 0 x </dev/null; [ $? -le 1 ]' 2>/dev/null; then
	echo "FAIL /bin/sh has no 'read -t' (dash?), which the guard of every bounded command needs:" \
		"run the suite with a /bin/sh that has it, busybox ash as on the router or bash" \
		"(see the ucode job in .github/workflows/build.yml)."
	exit 1
fi

here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../files/usr/share/ucode"
mocks="$here/mocks"
rpcd="$here/../files/usr/share/rpcd/ucode/burrow.uc"
migrate="$here/../files/etc/uci-defaults/90-burrow-migrate"
key="$(printf '00000000000000000000000000000001' | base64)"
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

# Stub commands that only exist on a router (see stubs/ for what each one does
# and how a test opts into the non-default behaviour). First on PATH, so a test
# can drive a code path that shells out without a device.
PATH="$here/stubs:$PATH"
export PATH

# A stub only stands in where /bin/sh, which runs the bounded commands, finds
# it on PATH. A shell with the command built in runs its own instead (Ubuntu's
# busybox ash has `sleep` built in; the router's has not), and the tests that
# count on the stub would fail far from the reason. The init scripts are run
# by absolute path, not looked up.
for s in "$here"/stubs/*; do
	n="${s##*/}"
	case "$n" in *-init) continue ;; esac
	found="$(/bin/sh -c "command -v $n" 2>/dev/null)"
	if [ "$found" != "$s" ]; then
		echo "FAIL /bin/sh runs '$found' for $n, not the stub $s: run the suite with a /bin/sh" \
			"that has no $n built in (see the ucode job in .github/workflows/build.yml)."
		exit 1
	fi
done

# Routing-table registry: the same relocation, so allocation can be tested
# without writing to the host's /etc/iproute2/rt_tables.
BURROW_RT_TABLES="${BURROW_RT_TABLES:-$BURROW_STATE_DIR/rt_tables}"
export BURROW_RT_TABLES

# odhcpd's init script: an absolute path on a router, so PATH cannot shadow it
# the way it shadows ifup/ifdown. Pointed at a stub that records the calls, so
# a test can assert that a fresh router advertisement was actually asked for.
BURROW_ODHCPD_INIT="${BURROW_ODHCPD_INIT:-$here/stubs/odhcpd-init}"
export BURROW_ODHCPD_INIT

# The firewall's init script, relocated the same way: the enforcement and the
# removal reload it by absolute path, and a test asserts that the removal
# really asked (stubs/firewall-init).
BURROW_FIREWALL_INIT="${BURROW_FIREWALL_INIT:-$here/stubs/firewall-init}"
export BURROW_FIREWALL_INIT

# The readiness budget the router-advertisement wait spends before giving up
# (routing.uc ra_budget_ms). In production it is five seconds, and several
# tests drive a wait all the way to its timeout — at the production value that
# one file took 48 seconds, which is most of the cost of a mutation round.
#
# Shortened here rather than stubbed: this is the real knob, set the way an
# owner with a slow router would set it, so the tests still exercise the real
# code path. The one test that has to prove the PRODUCTION default works end
# to end unsets this again in a child process (helpers/real-budget.uc) — a
# fast suite that no longer tests the timeout would be a worse trade than a
# slow one.
BURROW_RA_SETTLE_MS="${BURROW_RA_SETTLE_MS:-300}"
export BURROW_RA_SETTLE_MS

if ! command -v "$UCODE" >/dev/null 2>&1; then
	echo "ucode not found (set \$UCODE to a built interpreter); skipping" >&2
	exit 2
fi

# A spawned child needs the interpreter and the same module search path this
# suite runs with: the peak-RSS guards (test_cache.uc, test_ctx.uc and the
# providers' own) spawn a fresh child process so the number is the child's own
# VmHWM, and test_mocks.uc asks a
# child ucode whether a suite's -L flags resolve 'uloop', which a running test
# cannot ask of itself.
export UCODE
PVT_UCODE_L="-L '$mocks/*.uc' -L '$lib/*.uc'"
[ -n "$UCODE_EXTRA_L" ] && PVT_UCODE_L="$PVT_UCODE_L -L '$UCODE_EXTRA_L'"
export PVT_UCODE_L
# Helpers a test invokes as a child process (see helpers/real-budget.uc).
PVT_HELPERS="$here/helpers"
export PVT_HELPERS
# The tests directory itself, for the test that reads the package sources.
PVT_TESTS="$here"
export PVT_TESTS

# With no match a POSIX glob stays literal, so an empty suite would otherwise
# try to run a file named test_*.uc; a suite with no tests is a state to
# report, not a confusing failure.
# Each file runs under a time limit (BURROW_TEST_TIMEOUT seconds, 0 for none)
# when coreutils' timeout is available: a file that hangs fails by name instead
# of stalling the whole suite. Most files take seconds; the slowest,
# test_rpcd_refresh.uc, about three minutes, its rows waiting on real processes
# and their timing, so the limit leaves room for a loaded machine.
limit="${BURROW_TEST_TIMEOUT:-600}"
run_limited() {
	if [ "$limit" != 0 ] && command -v timeout >/dev/null 2>&1; then
		timeout "$limit" "$@"
		rc=$?
		[ "$rc" = 124 ] && echo "TIMED OUT after ${limit}s: $name"
		return "$rc"
	fi
	"$@"
}

status=0
count=0
for t in "$here"/test_*.uc; do
	[ -f "$t" ] || continue
	count=$((count + 1))
	name="${t##*/}"
	echo "== $name =="
	if [ -n "$UCODE_EXTRA_L" ]; then
		run_limited "$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" -L "$UCODE_EXTRA_L" \
			-D KEY="$key" -D RPCD="$rpcd" -D MIGRATE="$migrate" \
			-S "$t" || status=1
	else
		run_limited "$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" \
			-D KEY="$key" -D RPCD="$rpcd" -D MIGRATE="$migrate" \
			-S "$t" || status=1
	fi
done

# Provider packages (providers/<id>/) carry their own tests. Each runs with
# the same mocks, stubs and core modules as the files above, plus that
# provider's own module tree, so `burrow.provider.<id>` and its helpers load
# from the package that ships them.
for pdir in "$here"/../../providers/*; do
	[ -d "$pdir/tests" ] || continue
	plib="$pdir/files/usr/share/ucode"
	for t in "$pdir"/tests/test_*.uc; do
		[ -f "$t" ] || continue
		count=$((count + 1))
		name="${pdir##*/}/${t##*/}"
		echo "== $name =="
		if [ -n "$UCODE_EXTRA_L" ]; then
			run_limited "$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" -L "$plib/*.uc" -L "$UCODE_EXTRA_L" \
				-D KEY="$key" -D RPCD="$rpcd" -D MIGRATE="$migrate" \
				-S "$t" || status=1
		else
			run_limited "$UCODE" -L "$mocks/*.uc" -L "$lib/*.uc" -L "$plib/*.uc" \
				-D KEY="$key" -D RPCD="$rpcd" -D MIGRATE="$migrate" \
				-S "$t" || status=1
		fi
	done
done

echo "$count test file(s) run"
[ "$status" = 0 ] && echo "ALL TESTS PASSED" || echo "TESTS FAILED"
exit "$status"
