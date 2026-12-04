#!/bin/sh
# SPDX-License-Identifier: MIT
# burrow-service and SIGTERM, on a real uloop: procd stops the daemon with
# SIGTERM and kills it outright when it is still there a few seconds later,
# so it has to leave at once, whatever it is doing, and leave nothing behind.
#
#   ULOOP_UCODE=/path/to/ucode-build-with-uloop sh burrow/tests/service-stop.sh
#
# ULOOP_UCODE is a ucode build directory with uloop.so (and fs.so, math.so);
# LD_LIBRARY_PATH must let it find libubox. The daemon runs offline: the uci
# and ubus mocks, the test provider, the curl and sleep stubs. Three cases:
#
#   idle   — between ticks.
#   slow   — a list refresh in a job child, its curl holding the request open
#            (a stalled TLS handshake): the child, its curl and the locks it
#            took must all be gone too.
#   lock   — the first tick waiting for a rotation state lock another process
#            holds (it waits up to 31 s for one).
#   backoff — a list refresh in a job child, its request failed (a TLS
#            handshake) and waiting out the pause before trying again: the
#            child, its sleep and its locks must all be gone. By SIGTERM, as
#            procd sends, and by SIGINT.
#   tool   — a list refresh in a job child blocked in a tool (an openssl that
#            takes 20 s): the whole job ends, the tool included.
#   deaf   — a list refresh whose curl ignores SIGTERM: what is left at the
#            daemon's deadline is killed.
#   stopped — a list refresh whose curl is stopped (SIGSTOP): a SIGTERM
#            waits until it is continued, so it is still there at the
#            deadline and is killed then.
#
# Before them, three more of the daemon on a real uloop: a job child and its
# parent's locks, the private directory refused while a key renewal is due
# (said once, by the daemon), and the upkeep completing a device-code
# sign-in.
#
# The first four must end within STOP_LIMIT_MS of the signal, tool, deaf
# and stopped (which wait out the deadline) within KILL_LIMIT_MS. After
# every one nothing is left running and no lock is held: a fresh process
# takes each lock whose file is there at once.

set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=${ULOOP_UCODE:?set ULOOP_UCODE to a ucode build directory with uloop.so}
[ -f "$B/uloop.so" ] || { echo "no uloop.so in $B" >&2; exit 2; }
STOP_LIMIT_MS=${STOP_LIMIT_MS:-1500}
KILL_LIMIT_MS=${KILL_LIMIT_MS:-2500}
# The real sleep, found before the stubs come first on PATH.
real_sleep=$(command -v sleep)
work=$(mktemp -d "${TMPDIR:-/tmp}/burrow-stop.XXXXXX") || exit 1
# Every daemon started, each the leader of a session of its own: however
# the test ends (a failure, a timeout, a signal), what any of them left
# running is killed and the scratch files go.
daemons=''
cleanup() {
	for d in $daemons; do
		pkill -KILL -s "$d" 2>/dev/null
		kill -KILL "$d" 2>/dev/null
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

fails=0
check() {
	if [ "$2" = 0 ]; then
		echo "ok   $1"
	else
		echo "FAIL $1${3:+ ($3)}"
		fails=$((fails + 1))
	fi
}
now_ms() { echo $(($(date +%s%N) / 1000000)); }

# A curl that holds its request open: a process named curl waiting on a
# real sleep that does not hold curl's output, so ending curl ends the
# request, as it does for the real one. Asked to stop, it takes a moment to
# close, as curl may (a TLS connection to take down): the daemon has to wait
# for its job child rather than leave it to procd.
mkdir -p "$work/slowbin"
cat > "$work/slowbin/curl" <<EOF
#!/bin/sh
trap '"$real_sleep" 0.3; exit 143' TERM
echo \$\$ >> "\$BURROW_RUN_DIR/slow-curl.pids"
"$real_sleep" 60 >/dev/null 2>&1 &
echo \$! >> "\$BURROW_RUN_DIR/slow-sleep.pids"
wait \$!
EOF
chmod +x "$work/slowbin/curl"

# A curl whose TLS handshake fails, so the request is tried again after a
# pause, and a sleep that really sleeps and says it is there.
mkdir -p "$work/backoffbin"
printf '#!/bin/sh\nexit 35\n' > "$work/backoffbin/curl"
printf '#!/bin/sh\necho $$ >> "$BURROW_RUN_DIR/backoff-sleep.pids"\nexec "%s" "$@"\n' "$real_sleep" \
	> "$work/backoffbin/sleep"
chmod +x "$work/backoffbin/curl" "$work/backoffbin/sleep"

# A tool that takes its time (the provider runs it before its request), and a
# curl that ignores SIGTERM. Each says it is there.
mkdir -p "$work/toolbin" "$work/deafbin" "$work/stoppedbin"
cat > "$work/toolbin/openssl" <<'PY'
#!/usr/bin/env python3
import os, time
open(os.environ['BURROW_RUN_DIR'] + '/tool.pids', 'a').write('%d\n' % os.getpid())
time.sleep(20)
PY
cat > "$work/deafbin/curl" <<'PY'
#!/usr/bin/env python3
import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
open(os.environ['BURROW_RUN_DIR'] + '/deaf.pids', 'a').write('%d\n' % os.getpid())
time.sleep(60)
PY
cat > "$work/stoppedbin/curl" <<'PY'
#!/usr/bin/env python3
import os, signal, time
open(os.environ['BURROW_RUN_DIR'] + '/stopped.pids', 'a').write('%d\n' % os.getpid())
os.kill(os.getpid(), signal.SIGSTOP)
time.sleep(60)
PY
chmod +x "$work/toolbin/openssl" "$work/deafbin/curl" "$work/stoppedbin/curl"

# Whether a lock file is free: taken by a fresh process at once (and let go).
cat > "$work/take.uc" <<'UC'
const C = require('burrow.common');
let got = C.acquire_owned_lock(ARGV[0]);
if (got)
	C.release_owned_lock(got);
print(got ? 'free\n' : 'held\n');
UC

KEY='MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE='

# The locks of the case in $1 that a fresh process cannot take at once, in
# $held ("name(answer) " each), but the one named $2; $nlocks lock files
# looked at. A lock's file is in the private directory, the name it is taken
# by at the run directory's top (burrow.common lock_file).
held_locks() {
	held=''
	nlocks=0
	for flk in "$1"/run/burrow/*.lock.flk; do
		[ -e "$flk" ] || continue
		f=${flk##*/}
		f="$1/run/${f%.flk}"
		[ -n "$2" ] && [ "${f##*/}" = "$2" ] && continue
		nlocks=$((nlocks + 1))
		r=$(env BURROW_RUN_DIR="$1/run" BURROW_STATE_DIR="$1/state" "$B/ucode" -L "$here/mocks/*.uc" \
			-L "$repo/burrow/files/usr/share/ucode/*.uc" -L "$B/*.so" "$work/take.uc" "$f" 2>&1)
		[ "$r" = free ] || held="$held${f##*/}($r) "
	done
}

# Whether the case's daemon is ready to be stopped (see run_case).
ready() {
	case "$name" in
	slow)
		w=$(head -n 1 "$dir/run/slow-curl.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		kill -0 "$w" 2>/dev/null ;;
	tool|deaf)
		w=$(tail -n 1 "$dir/run/$name.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		kill -0 "$w" 2>/dev/null ;;
	stopped)
		w=$(tail -n 1 "$dir/run/stopped.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		grep -q '^[0-9]* (.*) T ' "/proc/$w/stat" 2>/dev/null ;;
	backoff)
		# The second pause, three seconds: longer than a stop may take, so
		# it has to be ended rather than waited out.
		[ "$(grep -c . "$dir/run/backoff-sleep.pids" 2>/dev/null)" = 2 ] || return 1
		w=$(tail -n 1 "$dir/run/backoff-sleep.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		kill -0 "$w" 2>/dev/null ;;
	*)
		[ -e "$dir/run/burrow/burrow_local_fetch_status.json" ] ;;
	esac
}

run_case() {
	name=$1
	sig=${2:-TERM}
	dir="$work/$name-$sig"
	mkdir -p "$dir/run" "$dir/state"
	rot=0
	[ "$name" = lock ] && rot=1
	cat > "$dir/uci.json" <<EOF
{ "burrow": {
    "globals": { ".type": "globals", "cache_dir": "$dir/run" },
    "local1": { ".type": "account", "provider": "local", "label": "Local", "n": "1" },
    "main": { ".type": "instance", "provider": "local", "account": "local1", "interface": "burrow",
              "enabled": "1", "rotation_enabled": "$rot" } },
  "network": { "burrow": { ".type": "interface", "proto": "wireguard", "private_key": "$KEY" } },
  "firewall": {}, "dhcp": {} }
EOF
	# Held by another process: a waiter would wait for it.
	holder=''
	if [ "$name" = lock ]; then
		mkdir -m 0700 "$dir/run/burrow"
		python3 -c 'import fcntl, sys, time
f = open(sys.argv[1], "a")
fcntl.flock(f, fcntl.LOCK_EX)
open(sys.argv[1] + ".held", "w").close()
time.sleep(60)' "$dir/run/burrow/burrow_rotate_state_main.lock.flk" &
		holder=$!
		daemons="$daemons $holder"
		w=0
		while [ ! -e "$dir/run/burrow/burrow_rotate_state_main.lock.flk.held" ] && [ $w -lt 50 ]; do
			"$real_sleep" 0.1
			w=$((w + 1))
		done
	fi
	path="$here/stubs:$PATH"
	[ "$name" = slow ] && path="$work/slowbin:$path"
	[ "$name" = backoff ] && path="$work/backoffbin:$path"
	[ "$name" = tool ] && path="$work/toolbin:$path"
	[ "$name" = deaf ] && path="$work/deafbin:$path"
	[ "$name" = stopped ] && path="$work/stoppedbin:$path"
	exec_first=''
	[ "$name" = tool ] && exec_first=1
	# A session of its own, so whatever it leaves running can be found.
	env BURROW_RUN_DIR="$dir/run" BURROW_STATE_DIR="$dir/state" BURROW_MOCK_UCI="$dir/uci.json" \
		PATH="$path" LC_ALL=C BURROW_LOCAL_EXEC_FIRST="$exec_first" \
		setsid "$B/ucode" -L "$here/mocks/*.uc" -L "$repo/burrow/files/usr/share/ucode/*.uc" \
		-L "$here/fixtures/loader/*.uc" -L "$B/*.so" "$repo/burrow/files/usr/bin/burrow-service" \
		>"$dir/stdout" 2>"$dir/stderr" &
	pid=$!
	daemons="$daemons $pid"

	# Ready: past the first tick; for `slow` with a curl under way, for
	# `backoff` with the pause's sleep under way. Not ready is a failure of
	# its own, and nothing is timed then.
	waited=0
	while [ $waited -lt 150 ] && ! ready; do
		"$real_sleep" 0.1
		waited=$((waited + 1))
	done
	[ "$name" = backoff ] || "$real_sleep" 0.5
	ok=0
	{ ready && kill -0 "$pid" 2>/dev/null; } || ok=1
	check "$name ($sig): the daemon is running and ready before the signal" "$ok"
	[ $ok = 0 ] || return 0

	# Waited for as procd does, the moment it exits; killed after 10 s.
	( "$real_sleep" 10; kill -KILL "$pid" 2>/dev/null ) &
	guard=$!
	t0=$(now_ms)
	kill -"$sig" "$pid"
	wait "$pid" 2>/dev/null
	took=$(($(now_ms) - t0))
	gone=1
	[ $took -ge 10000 ] && gone=0
	# What is still running the moment it is gone. The fake curl's own sleep
	# is the test's doing, not the daemon's: a real curl starts no process.
	# A zombie has ended already.
	sleeps=$(cat "$dir/run/slow-sleep.pids" 2>/dev/null | tr '\n' ' ')
	left=''
	for p in $(pgrep -s "$pid" 2>/dev/null); do
		case " $sleeps " in *" $p "*) continue ;; esac
		grep -q '^[0-9]* (.*) Z ' "/proc/$p/stat" 2>/dev/null && continue
		left="$left$p "
	done
	# Whatever is left is killed here, so it cannot disturb the next case;
	# it is reported below as left running all the same.
	[ -n "$left" ] && kill -KILL $left 2>/dev/null
	limit=$STOP_LIMIT_MS
	case "$name" in tool|deaf|stopped) limit=$KILL_LIMIT_MS ;; esac
	check "$name ($sig): it is gone within ${limit} ms of SIG$sig" \
		"$( [ $gone = 1 ] && [ $took -le "$limit" ] && echo 0 || echo 1)" "${took} ms"
	"$real_sleep" 0.2
	check "$name ($sig): and nothing it started is left running" "$( [ -z "$left" ] && echo 0 || echo 1)" "$left"
	# No lock is held: a fresh process takes every lock whose file is there at
	# once. (The lock case's own lock stands for another process and is not
	# the daemon's; that the check sees a held one is shown with it, below.)
	skip=''
	[ "$name" = lock ] && skip=burrow_rotate_state_main.lock
	held_locks "$dir" "$skip"
	check "$name ($sig): and no lock is held" "$( [ -z "$held" ] && [ "$nlocks" -gt 0 ] && echo 0 || echo 1)" \
		"$held, $nlocks lock file(s) looked at"
	if [ "$name" = lock ]; then
		held_locks "$dir" ''
		check "lock ($sig): a lock another process holds is seen as held" \
			"$( [ "$held" = "burrow_rotate_state_main.lock(held) " ] && echo 0 || echo 1)" "$held"
	fi
	if [ "$name" = backoff ]; then
		sleep_pid=$(tail -n 1 "$dir/run/backoff-sleep.pids")
		check "backoff ($sig): the sleep of the pause was ended" \
			"$( ! kill -0 "$sleep_pid" 2>/dev/null && echo 0 || echo 1)"
		check "backoff ($sig): no request is tried, nor pause slept, after the stop" \
			"$( [ "$(grep -c . "$dir/run/backoff-sleep.pids")" = 2 ] && echo 0 || echo 1)"
	fi
	if [ "$name" = slow ]; then
		curl_pid=$(head -n 1 "$dir/run/slow-curl.pids")
		check "slow: the curl of the job child was ended" \
			"$( ! kill -0 "$curl_pid" 2>/dev/null && echo 0 || echo 1)"
	fi
	# Whatever is still there is the test's to clean up, not the next case's.
	kill "$guard" 2>/dev/null
	[ -n "$holder" ] && kill -KILL "$holder" 2>/dev/null
	for f in "$dir/run/slow-sleep.pids" "$dir/run/slow-curl.pids" "$dir/run/tool.pids" "$dir/run/deaf.pids" \
		"$dir/run/stopped.pids"; do
		[ -f "$f" ] && kill -KILL $(cat "$f") 2>/dev/null
	done
	wait "$guard" 2>/dev/null
}

# A job child (a uloop task, forked) and its parent's locks: once it has
# dropped its inherited copies it holds none of them, its parent's lock is
# busy for it, and once the parent lets go the child takes the lock as its
# own, held while it runs and free when it ends.
cat > "$work/fork.uc" <<'UC'
import * as uloop from 'uloop';
import { writefile } from 'fs';
const C = require('burrow.common');
let lk = ARGV[0], out = ARGV[1];
uloop.init();
let got = C.acquire_lock(lk);
uloop.task(function() {
	C.drop_inherited_locks();
	let r = [ length(C.held_lock_paths()) ? 'still-held' : 'none-held',
		C.acquire_lock(lk) ? 'took-parents' : 'parents-busy' ];
	sleep(600);
	push(r, C.acquire_lock(lk) ? 'own' : 'busy-after-parent');
	writefile(out, join(' ', r) + '\n');
	sleep(1500);
	return 1;
}, function() {}, function() { return null; });
uloop.timer(200, function() {
	C.release_lock(got);
	uloop.end();
});
uloop.run();
UC
fk="$work/fork"
mkdir -p "$fk"
env BURROW_RUN_DIR="$fk" "$B/ucode" -L "$repo/burrow/files/usr/share/ucode/*.uc" -L "$B/*.so" \
	"$work/fork.uc" "$fk/job.lock" "$fk/out" >/dev/null 2>&1 &
fpid=$!
daemons="$daemons $fpid"
waited=0
while [ ! -s "$fk/out" ] && [ $waited -lt 60 ]; do "$real_sleep" 0.1; waited=$((waited + 1)); done
busy=$(env BURROW_RUN_DIR="$fk" "$B/ucode" -L "$repo/burrow/files/usr/share/ucode/*.uc" -L "$B/*.so" \
	-e 'print(require("burrow.common").lock_busy(ARGV[0]) ? "busy" : "free");' "$fk/job.lock" 2>&1)
check "a job child holds none of its parent's locks, and one it takes is its own" \
	"$( [ "$(cat "$fk/out" 2>/dev/null)" = 'none-held parents-busy own' ] && [ "$busy" = busy ] && echo 0 || echo 1)" \
	"$(cat "$fk/out" 2>/dev/null) / $busy"

# The private directory cannot be used (its name taken by a file) and a key
# renewal is due: the daemon says the directory's problem once, and the
# renewal child of each tick, refused for the same reason, adds nothing. The
# tick is shortened to 100 ms (burrow.common TICK_MS); every tick is counted
# as it starts (the daemon calls private_check first thing).
cat > "$work/ticks.uc" <<'UC'
import { writefile } from 'fs';
const C = require('burrow.common');
C.TICK_MS = 100;
let check = C.private_check, n = 0;
C.private_check = function() {
	writefile(getenv('PVT_TICKS'), ++n + '\n');
	return check();
};
loadfile(ARGV[0])();
UC
rn="$work/renew"
mkdir -p "$rn/run" "$rn/state"
printf 'taken\n' > "$rn/run/burrow"
now=$(date +%s)
cat > "$rn/state/registrations.json" <<EOF
{ "main": { "provider": "local", "account": "local1", "registered_at": $((now - 60)), "renew_owed": true,
    "registration": { "public_key": "$KEY", "addresses": [ "10.64.1.2/32" ], "dns": { "v4": [ "10.64.1.1" ] },
      "id": "dev-main-1", "name": "router main", "expires_at": $((now + 86400)) } } }
EOF
cat > "$rn/uci.json" <<EOF
{ "burrow": {
    "globals": { ".type": "globals" },
    "local1": { ".type": "account", "provider": "local" },
    "main": { ".type": "instance", "provider": "local", "account": "local1", "interface": "burrow",
              "enabled": "1", "rotation_enabled": "0", "watchdog": "0" } },
  "network": { "burrow": { ".type": "interface", "proto": "wireguard", "private_key": "$KEY" } },
  "firewall": {}, "dhcp": {} }
EOF
env BURROW_RUN_DIR="$rn/run" BURROW_STATE_DIR="$rn/state" BURROW_MOCK_UCI="$rn/uci.json" PVT_TICKS="$rn/ticks" \
	PATH="$here/stubs:$PATH" LC_ALL=C \
	setsid "$B/ucode" -L "$here/mocks/*.uc" -L "$repo/burrow/files/usr/share/ucode/*.uc" \
	-L "$here/fixtures/loader/*.uc" -L "$B/*.so" "$work/ticks.uc" "$repo/burrow/files/usr/bin/burrow-service" \
	>"$rn/stdout" 2>"$rn/stderr" &
rpid=$!
daemons="$daemons $rpid"
waited=0
while [ "$(cat "$rn/ticks" 2>/dev/null || echo 0)" -lt 4 ] && [ $waited -lt 50 ]; do
	"$real_sleep" 0.1
	waited=$((waited + 1))
done
# The fourth tick has started: the renewal children of the first three
# have had 100 ms or more each.
kill -TERM "$rpid" 2>/dev/null
waited=0
while kill -0 "$rpid" 2>/dev/null && [ $waited -lt 50 ]; do
	"$real_sleep" 0.1
	waited=$((waited + 1))
done
ticks=$(cat "$rn/ticks" 2>/dev/null || echo 0)
said=$(grep -c 'the private directory cannot be used' "$rn/stderr")
renewal=$(grep -c 'key renewal failed' "$rn/stderr")
check "the private directory refused, a key renewal due: over $ticks ticks the problem is said once, and no renewal says it again" \
	"$( [ "$ticks" -ge 4 ] && [ "$said" = 1 ] && [ "$renewal" = 0 ] && echo 0 || echo 1)" \
	"$ticks ticks: $(tr '\n' '|' < "$rn/stderr")"

# The daemon's upkeep of a device-code sign-in: an account no instance
# uses, its sign-in recorded up to the server list. The first tick completes
# it in its upkeep task (a job child): the list refreshed once, the journal
# done. tests/test_process_apply.uc sets it up and reads it back (its daemon
# mode), with the fake process provider.
dc="$work/signin"
mkdir -p "$dc/run/process-apply-test" "$dc/state"
env BURROW_RUN_DIR="$dc/run" BURROW_STATE_DIR="$dc/state" PVT_PAPPLY_CHILD=1 PVT_TESTS="$here" \
	BURROW_TUNNEL_DIR="$dc/run/process-apply-test/base/burrow-tunnel" \
	BURROW_TEST_ROOT="$dc/run/process-apply-test/root" BURROW_SYS_ROOT="$dc/run/process-apply-test/sys" \
	BURROW_FIREWALL_INIT="$here/stubs/firewall-init" BURROW_ODHCPD_INIT="$here/stubs/odhcpd-init" \
	PATH="$here/stubs:$PATH" LC_ALL=C \
	setsid "$B/ucode" -L "$here/mocks/*.uc" -L "$repo/burrow/files/usr/share/ucode/*.uc" -L "$B/*.so" \
	-D RPCD="$repo/burrow/files/usr/share/rpcd/ucode/burrow.uc" \
	-D DAEMON="$repo/burrow/files/usr/bin/burrow-service" -S "$here/test_process_apply.uc" \
	>"$dc/stdout" 2>"$dc/stderr" &
dpid=$!
daemons="$daemons $dpid"
waited=0
while [ ! -s "$dc/state/list-calls" ] && kill -0 "$dpid" 2>/dev/null && [ $waited -lt 100 ]; do
	"$real_sleep" 0.1
	waited=$((waited + 1))
done
# Past its upkeep (or ten seconds without it): stopped as procd stops it.
"$real_sleep" 0.5
kill -TERM "$dpid" 2>/dev/null
waited=0
while kill -0 "$dpid" 2>/dev/null && [ $waited -lt 50 ]; do
	"$real_sleep" 0.1
	waited=$((waited + 1))
done
check "the daemon's upkeep completes a device-code sign-in no instance uses, in its job child" \
	"$(grep -q '^ok   the daemon' "$dc/stdout" && ! grep -q '^FAIL' "$dc/stdout" && echo 0 || echo 1)" \
	"$(grep -A1 '^FAIL' "$dc/stdout" | tr '\n' '|') $(tail -n 3 "$dc/stderr" | tr '\n' '|')"

for c in idle slow lock backoff tool deaf stopped; do
	run_case "$c"
done
for c in backoff tool deaf; do
	run_case "$c" INT
done

[ "$fails" = 0 ] && echo "ALL SERVICE STOP TESTS PASSED" || echo "$fails FAILED"
[ "$fails" = 0 ]
