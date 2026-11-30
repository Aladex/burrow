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
#
# Each must end within STOP_LIMIT_MS of the signal.

set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=${ULOOP_UCODE:?set ULOOP_UCODE to a ucode build directory with uloop.so}
[ -f "$B/uloop.so" ] || { echo "no uloop.so in $B" >&2; exit 2; }
STOP_LIMIT_MS=${STOP_LIMIT_MS:-1500}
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

KEY='MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE='

# Whether the case's daemon is ready to be stopped (see run_case).
ready() {
	case "$name" in
	slow)
		w=$(head -n 1 "$dir/run/slow-curl.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		kill -0 "$w" 2>/dev/null ;;
	backoff)
		# The second pause, three seconds: longer than a stop may take, so
		# it has to be ended rather than waited out.
		[ "$(grep -c . "$dir/run/backoff-sleep.pids" 2>/dev/null)" = 2 ] || return 1
		w=$(tail -n 1 "$dir/run/backoff-sleep.pids" 2>/dev/null)
		case "$w" in ''|*[!0-9]*) return 1 ;; esac
		kill -0 "$w" 2>/dev/null ;;
	*)
		[ -e "$dir/run/burrow_local_fetch_status.json" ] ;;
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
	# Held by another process, fresh: a waiter would wait for it.
	[ "$name" = lock ] && date +%s > "$dir/run/burrow_rotate_state_main.lock"
	path="$here/stubs:$PATH"
	[ "$name" = slow ] && path="$work/slowbin:$path"
	[ "$name" = backoff ] && path="$work/backoffbin:$path"
	# A session of its own, so whatever it leaves running can be found.
	env BURROW_RUN_DIR="$dir/run" BURROW_STATE_DIR="$dir/state" BURROW_MOCK_UCI="$dir/uci.json" \
		PATH="$path" LC_ALL=C \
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
	# procd, where it gives a service a cgroup, kills whatever is left of it
	# at once: what a job child holds then stays held.
	[ -n "$left" ] && kill -KILL $left 2>/dev/null
	check "$name ($sig): it is gone within ${STOP_LIMIT_MS} ms of SIG$sig" \
		"$( [ $gone = 1 ] && [ $took -le "$STOP_LIMIT_MS" ] && echo 0 || echo 1)" "${took} ms"
	"$real_sleep" 0.2
	check "$name ($sig): and nothing it started is left running" "$( [ -z "$left" ] && echo 0 || echo 1)" "$left"
	if [ "$name" = backoff ]; then
		sleep_pid=$(tail -n 1 "$dir/run/backoff-sleep.pids")
		check "backoff ($sig): the sleep of the pause was ended" \
			"$( ! kill -0 "$sleep_pid" 2>/dev/null && echo 0 || echo 1)"
		locks=$(cd "$dir/run" && ls burrow_local_cache.lock burrow_refresh_slot.lock 2>/dev/null | tr '\n' ' ')
		check "backoff ($sig): the locks the refresh took are given back" "$( [ -z "$locks" ] && echo 0 || echo 1)" "$locks"
		check "backoff ($sig): no request is tried, nor pause slept, after the stop" \
			"$( [ "$(grep -c . "$dir/run/backoff-sleep.pids")" = 2 ] && echo 0 || echo 1)"
	fi
	if [ "$name" = slow ]; then
		curl_pid=$(head -n 1 "$dir/run/slow-curl.pids")
		check "slow: the curl of the job child was ended" \
			"$( ! kill -0 "$curl_pid" 2>/dev/null && echo 0 || echo 1)"
		locks=$(cd "$dir/run" && ls burrow_local_cache.lock burrow_refresh_slot.lock 2>/dev/null | tr '\n' ' ')
		check "slow: the locks the refresh took are given back" "$( [ -z "$locks" ] && echo 0 || echo 1)" "$locks"
	fi
	# Whatever is still there is the test's to clean up, not the next case's.
	kill "$guard" 2>/dev/null
	for f in "$dir/run/slow-sleep.pids" "$dir/run/slow-curl.pids"; do
		[ -f "$f" ] && kill -KILL $(cat "$f") 2>/dev/null
	done
	wait "$guard" 2>/dev/null
}

for c in idle slow lock backoff; do
	run_case "$c"
done
run_case backoff INT

[ "$fails" = 0 ] && echo "ALL SERVICE STOP TESTS PASSED" || echo "$fails FAILED"
[ "$fails" = 0 ]
