#!/bin/sh
# SPDX-License-Identifier: MIT
# The engine runtime as the engine user, measured: the run directory and the
# configuration burrow writes, a stand-in for the engine binary started as
# the target uid, the check of a running engine's ids, and the stop of an
# engine procd respawned behind burrow's back. Real files, real chown,
# real processes and signals.
#
# Everything runs in a mount and a PID namespace of its own, inside a fresh
# root (a tmpfs with /usr and /dev bound in, and its own /proc: no process
# outside the test is in it), so that the run directory's
# ancestors are root's as on a router: as an unprivileged user through a
# user namespace, or as root (CI) directly. The stand-in
# (tests/engine/standin.c, built with cc) is put where the engine's binary
# is installed: /opt/trusttunnel_client/trusttunnel_client.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/engine/run.sh
#
# Needs cc, setpriv, unshare (util-linux 2.38 or later for
# --map-users=auto when not root), chroot and mount.

here="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$here/../../.." && pwd)"
UCODE="${UCODE:-ucode}"

# Which of the three stages this is comes from where it runs, not from the
# environment: inside the fresh root (its marker file is on the root's own
# tmpfs), as the first process of the new PID namespace (pid 1), or
# outside both.
if [ -e /.burrow-engine-root ]; then
	stage=test
elif [ "$$" = 1 ]; then
	stage=root
else
	stage=outer
fi

if [ "$stage" = outer ]; then
	W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-engine.XXXXXX")" || exit 1
	trap 'rm -rf "$W"' EXIT INT TERM
	cc -O2 -Wall -o "$W/standin" "$here/standin.c" || { echo "FAIL the stand-in does not build"; exit 1; }
	UCODE="$(command -v "$UCODE")"
	export W UCODE
	if [ "$(id -u)" = 0 ]; then
		unshare -m -p -f sh "$0"
	else
		unshare -r --map-users=auto --map-groups=auto -m -p -f sh "$0"
	fi
	exit $?
fi

if [ "$stage" = root ]; then
	[ -n "${W:-}" ] && [ -d "$W" ] || { echo "FAIL no work directory"; exit 1; }
	set -e
	NR="$W/root"
	mkdir -p "$NR"
	mount -t tmpfs -o mode=0755 tmpfs "$NR"
	: > "$NR/.burrow-engine-root"
	mkdir -p "$NR/usr" "$NR/proc" "$NR/dev" "$NR/tmp" "$NR/etc" "$NR/opt/trusttunnel_client"
	chmod 1777 "$NR/tmp"
	mount --rbind /usr "$NR/usr"
	mount -t proc proc "$NR/proc"
	mount --rbind /dev "$NR/dev"
	for l in bin sbin lib lib64 lib32; do
		if [ -L "/$l" ]; then
			ln -s "$(readlink "/$l")" "$NR/$l"
		elif [ -d "/$l" ]; then
			mkdir -p "$NR/$l"
			mount --rbind "/$l" "$NR/$l"
		fi
	done
	for d in "$REPO" "$(dirname "$UCODE")" ${UCODE_EXTRA_L:+$(dirname "$UCODE_EXTRA_L")}; do
		[ -d "$NR$d" ] && continue
		mkdir -p "$NR$d"
		mount --rbind "$d" "$NR$d"
	done
	cp "$W/standin" "$NR/opt/trusttunnel_client/trusttunnel_client"
	chmod 0755 "$NR/opt/trusttunnel_client" "$NR/opt/trusttunnel_client/trusttunnel_client"
	printf 'root:x:0:0:root:/root:/bin/sh\nburrowtun:x:427:427:burrowtun:/var:/bin/false\nother:x:428:428:other:/var:/bin/false\n' \
		> "$NR/etc/passwd"
	printf 'root:x:0:\nburrowtun:x:427:\nother:x:428:\n' > "$NR/etc/group"
	set +e
	chroot "$NR" /bin/sh "$REPO/burrow/tests/engine/run.sh"
	exit $?
fi

# ── inside the fresh root ───────────────────────────────────────────────
set -u
LIB="$REPO/burrow/files/usr/share/ucode"
MOCKS="$REPO/burrow/tests/mocks"
BIN=/opt/trusttunnel_client/trusttunnel_client
TOP=/tmp/burrow-tunnel
export BURROW_TUNNEL_DIR="$TOP"
# The directories of the caller's environment are not in this root: the
# run directory is the default (/tmp), the state directory set where needed.
unset BURROW_RUN_DIR BURROW_STATE_DIR

fails=0
passes=0
ok() {
	echo "ok   $1"
	passes=$((passes + 1))
}
fail() {
	echo "FAIL $1"
	[ -n "${2:-}" ] && echo "       - $2"
	fails=$((fails + 1))
}
check() {
	label="$1"
	shift
	if "$@" >/dev/null 2>&1; then ok "$label"; else fail "$label" "$*"; fi
}
refuse() {
	label="$1"
	shift
	if "$@" >/dev/null 2>&1; then fail "$label" "succeeded: $*"; else ok "$label"; fi
}
eng() {
	if [ -n "${UCODE_EXTRA_L:-}" ]; then
		timeout 30 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -L "$UCODE_EXTRA_L" "$@" -S "$REPO/burrow/tests/engine/eng.uc"
	else
		timeout 30 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" "$@" -S "$REPO/burrow/tests/engine/eng.uc"
	fi
}
as() {
	u="$1"
	shift
	setpriv --reuid "$u" --regid "$u" --clear-groups "$@"
}
# start_as UID CMD...: CMD in the background as UID. The background job is
# setpriv itself, which execs CMD, so $! is CMD's own process under any
# POSIX sh: a backgrounded function would be a subshell in bash ($! the
# shell, not the engine), where dash happens to exec its last command.
start_as() {
	u="$1"
	shift
	setpriv --reuid "$u" --regid "$u" --clear-groups "$@" &
}
# execd PID [ARG0]: waits (at most 3 s) until process PID runs ARG0 (the
# engine's binary by default), as its command line shows: a process is
# checked once it has exec'd, not after a fixed sleep.
execd() {
	n=0
	while [ $n -lt 60 ]; do
		[ "$(tr '\0' '\n' < "/proc/$1/cmdline" 2>/dev/null | head -n 1)" = "${2:-$BIN}" ] && return 0
		n=$((n + 1))
		sleep 0.05
	done
	return 1
}
# gone_within PID: whether the process ends within a second; one that does
# not is killed, so no wait below can hang on an engine a stop missed.
gone_within() {
	for i in 1 2 3 4 5 6 7 8 9 10; do
		kill -0 "$1" 2>/dev/null || return 0
		sleep 0.1
	done
	kill -9 "$1" 2>/dev/null
	return 1
}
field() {
	sed -n "s/.*\"$1\": *\"\\([^\"]*\\)\".*/\\1/p"
}

# ── the run directory and the configuration ─────────────────────────────
R=$(eng -D cmd=write -D iface=pv_main)
CFG=$(echo "$R" | field path)
GEN=$(echo "$R" | field gen)
if [ -n "$CFG" ] && [ -f "$CFG" ]; then ok "the configuration is written: $CFG"
else fail 'the configuration is written' "$R"; fi
[ "$(stat -c '%a %U %G' "$TOP")" = '710 root burrowtun' ] && ok 'the run directory is 0710 root:burrowtun' ||
	fail 'the run directory is 0710 root:burrowtun' "$(stat -c '%a %U %G' "$TOP")"
[ "$(stat -c '%a %U %G' "$TOP/pv_main")" = '750 root burrowtun' ] && ok "the instance's directory is 0750 root:burrowtun" ||
	fail "the instance's directory is 0750 root:burrowtun" "$(stat -c '%a %U %G' "$TOP/pv_main")"
[ "$(stat -c '%a %U %G' "$CFG")" = '640 root burrowtun' ] && ok 'the configuration is 0640 root:burrowtun' ||
	fail 'the configuration is 0640 root:burrowtun' "$(stat -c '%a %U %G' "$CFG")"
check 'the engine user reads its configuration' as 427 cat "$CFG"
refuse 'the engine user cannot list the run directory' as 427 ls "$TOP"
refuse 'another user cannot read the configuration' as 428 cat "$CFG"
refuse 'another user cannot enter the run directory' as 428 ls "$TOP/pv_main"
refuse 'another user cannot list the run directory' as 428 ls "$TOP"

# ── the binary, run as the target uid ───────────────────────────────────
out=$(as 427 env STANDIN_ONESHOT=1 "$BIN" -c "$CFG" 2>&1)
case "$out" in *'standin uid=427 euid=427 gid=427 egid=427'*) ok "the engine runs as the engine user and accepts the configuration ($out)" ;;
	*) fail 'the engine runs as the engine user and accepts the configuration' "$out" ;; esac
out=$(as 428 env STANDIN_ONESHOT=1 "$BIN" -c "$CFG" 2>&1)
case "$out" in *'Permission denied'*) ok 'another uid cannot start the engine on that configuration' ;;
	*) fail 'another uid cannot start the engine on that configuration' "$out" ;; esac
sed 's/^killswitch_enabled = true$/killswitch_enabled = false/' "$CFG" > /tmp/mutated.toml
chmod 0644 /tmp/mutated.toml
out=$(as 427 env STANDIN_ONESHOT=1 "$BIN" -c /tmp/mutated.toml 2>&1)
case "$out" in *'refused'*) ok 'the stand-in refuses a configuration with the kill switch off' ;;
	*) fail 'the stand-in refuses a configuration with the kill switch off' "$out" ;; esac
R=$(eng -D cmd=write -D iface=pv_two -D bound_if=)
case "$R" in *'"why"'*bound_if*) ok 'no uplink device: nothing is written' ;; *) fail 'no uplink device: nothing is written' "$R" ;; esac

# ── the engine user and the check after a start ─────────────────────────
case "$(eng -D cmd=preflight -D user=burrowtun)" in *'"uid": 427'*) ok 'preflight: the engine user' ;;
	*) fail 'preflight: the engine user' ;; esac
case "$(eng -D cmd=preflight -D user=root)" in *'"why"'*) ok 'preflight: root is refused' ;; *) fail 'preflight: root is refused' ;; esac
start_as 427 "$BIN" -c "$CFG" >/dev/null 2>&1
P1=$!
execd $P1
R=$(eng -D cmd=post_start -D pid=$P1 -D uid=427 -D gid=427)
[ "$R" = null ] && ok "post-start: the running engine's ids are the engine user's ($P1)" ||
	fail "post-start: the running engine's ids are the engine user's" "$R"
kill $P1 2>/dev/null
wait $P1 2>/dev/null
"$BIN" -c "$CFG" >/dev/null 2>&1 &
P2=$!
execd $P2
R=$(eng -D cmd=post_start -D pid=$P2 -D uid=427 -D gid=427)
case "$R" in *'runs with Uid 0/0/0/0'*) ok "post-start: an engine running as root is refused ($R)" ;;
	*) fail 'post-start: an engine running as root is refused' "$R" ;; esac
kill $P2 2>/dev/null
wait $P2 2>/dev/null

# ── the stop: an engine procd respawned since it was observed ───────────
R=$(eng -D cmd=write -D iface=pv_main -D bound_if=eth8)
CFG2=$(echo "$R" | field path)
start_as 427 "$BIN" -c "$CFG" >/dev/null 2>&1
E1=$!
execd $E1
kill -9 $E1
wait $E1 2>/dev/null
start_as 427 "$BIN" -c "$CFG" >/dev/null 2>&1
E2=$!
execd $E2
R=$(eng -D cmd=stop -D iface=pv_main -D gen="$GEN" -D deadline=300)
case "$R" in *'"done": true'*) ok "stop: the engine respawned as $E2 after $E1 is found and stopped ($R)" ;;
	*) fail 'stop: the respawned engine is found and stopped' "$R" ;; esac
if gone_within $E2; then ok "stop: process $E2 is gone"; else fail "stop: process $E2 is gone"; fi
wait $E2 2>/dev/null
[ ! -e "$CFG" ] && [ -f "$CFG2" ] && ok "stop: only the stopped generation's file is deleted" ||
	fail "stop: only the stopped generation's file is deleted" "$(ls -la "$TOP/pv_main")"
# One that ignores TERM is killed.
R=$(eng -D cmd=write -D iface=pv_main)
start_as 427 env STANDIN_IGNORE_TERM=1 "$BIN" -c "$CFG" >/dev/null 2>&1
E3=$!
execd $E3
R=$(eng -D cmd=stop -D iface=pv_main -D gen="$GEN" -D deadline=200)
gone_within $E3
wait $E3 2>/dev/null
case "$R" in *'"KILL"'*'"done": true'*|*'"done": true'*'"KILL"'*) ok 'stop: an engine that ignores TERM gets KILL' ;;
	*) fail 'stop: an engine that ignores TERM gets KILL' "$R" ;; esac
# A teardown removes every configuration of the instance.
R=$(eng -D cmd=stop -D iface=pv_main -D teardown=clear -D deadline=100)
[ -z "$(ls "$TOP/pv_main")" ] && ok 'stop, teardown: no configuration of the instance is left' ||
	fail 'stop, teardown: no configuration of the instance is left' "$(ls "$TOP/pv_main")"

# ── an existing configuration is taken only as it was written ───────────
R=$(eng -D cmd=write -D iface=pv_main)
CFG=$(echo "$R" | field path)
R=$(eng -D cmd=write -D iface=pv_main)
case "$R" in *'"path"'*) ok 'writing the same generation again keeps the file' ;; *) fail 'writing the same generation again keeps the file' "$R" ;; esac
refuse 'after the repeated write, the engine user cannot write its configuration' as 427 sh -c "echo '# edit' >> $CFG"
for c in '428:427 640 another owner' '0:428 640 another group' '0:427 660 mode 0660' '0:427 666 mode 0666'; do
	set -- $c
	chown "$1" "$CFG"
	chmod "$2" "$CFG"
	R=$(eng -D cmd=write -D iface=pv_main)
	case "$R" in *'"why"'*) ok "the same generation, the file left with $3 $4: refused" ;;
		*) fail "the same generation, the file left with $3 $4: refused" "$R" ;; esac
done
chown 0:427 "$CFG"
chmod 0640 "$CFG"
grep -q '# edit' "$CFG" && fail 'the configuration was never edited' || ok 'the configuration was never edited'

# ── a stop deletes nothing through what is not the instance's ───────────
mkdir -p /tmp/foreign
GEN=$(eng -D cmd=write -D iface=pv_main | field gen)
printf 'FOREIGN\n' > "/tmp/foreign/engine-$GEN.toml"
ln -s /tmp/foreign "$TOP/pv_foreign"
R=$(eng -D cmd=stop -D iface=pv_foreign -D teardown=delete -D deadline=100)
case "$R" in *'"debt"'*) ok 'stop through a symlinked instance directory: a stop debt' ;;
	*) fail 'stop through a symlinked instance directory: a stop debt' "$R" ;; esac
[ -f "/tmp/foreign/engine-$GEN.toml" ] && ok 'and the file behind it is kept' || fail 'and the file behind it is kept'
rm "$TOP/pv_foreign"
eng -D cmd=write -D iface=pv_other >/dev/null
chown 428 "$TOP/pv_other"
R=$(eng -D cmd=stop -D iface=pv_other -D teardown=clear -D deadline=100)
case "$R" in *'"debt"'*'not owned by root'*) ok 'stop with an instance directory of another user: a stop debt' ;;
	*) fail 'stop with an instance directory of another user: a stop debt' "$R" ;; esac
[ -n "$(ls "$TOP/pv_other")" ] && ok 'and nothing in it is deleted' || fail 'and nothing in it is deleted'
mkdir -p /tmp/real2
mv "$TOP" /tmp/real2/burrow-tunnel
ln -s real2 /tmp/lnk2
R=$(BURROW_TUNNEL_DIR=/tmp/lnk2/burrow-tunnel eng -D cmd=stop -D iface=pv_main -D teardown=clear -D deadline=100)
case "$R" in *'"debt"'*symlink*) ok 'stop under a symlinked ancestor: a stop debt' ;;
	*) fail 'stop under a symlinked ancestor: a stop debt' "$R" ;; esac
[ -n "$(ls /tmp/real2/burrow-tunnel/pv_main)" ] && ok 'and nothing under it is deleted' || fail 'and nothing under it is deleted'
rm /tmp/lnk2
mv /tmp/real2/burrow-tunnel "$TOP"

# ── the binary under a symlinked directory ─────────────────────────────
# /opt kept elsewhere and linked back: the kernel reports the engine's
# binary by its resolved path, and the stop must still find the engine.
mkdir -p /store-opt
mv /opt/trusttunnel_client /store-opt/
rmdir /opt
ln -s /store-opt /opt
R=$(eng -D cmd=write -D iface=pv_main)
CFG=$(echo "$R" | field path)
GEN=$(echo "$R" | field gen)
start_as 427 "$BIN" -c "$CFG" >/dev/null 2>&1
E4=$!
execd $E4
exe=$(readlink /proc/$E4/exe)
case "$exe" in /store-opt/*) ok "the engine's binary reads as its resolved path ($exe)" ;;
	*) fail "the engine's binary reads as its resolved path" "$exe" ;; esac
R=$(eng -D cmd=stop -D iface=pv_main -D gen="$GEN" -D deadline=200)
case "$R" in *'"done": true'*"$E4"*) ok "stop: the engine under the symlinked directory is found and stopped ($R)" ;;
	*) fail 'stop: the engine under the symlinked directory is found and stopped' "$R" ;; esac
if gone_within $E4; then ok "stop: process $E4 is gone"; else fail "stop: process $E4 is gone"; fi
wait $E4 2>/dev/null
rm /opt
mkdir /opt
mv /store-opt/trusttunnel_client /opt/
chmod 0755 /opt

# ── the engine is the engine user's process naming its configuration ────
# Whatever its binary has become: renamed aside and a new file put at the
# path (an upgrade by rename), or replaced (it reads "(deleted)").
for how in renamed replaced; do
	R=$(eng -D cmd=write -D iface=pv_main)
	CFG=$(echo "$R" | field path)
	GEN=$(echo "$R" | field gen)
	start_as 427 "$BIN" -c "$CFG" >/dev/null 2>&1
	E5=$!
	execd $E5
	if [ "$how" = renamed ]; then
		mv "$BIN" "$BIN.old"
		cp "$BIN.old" "$BIN"
	else
		cp "$BIN" "$BIN.new"
		mv "$BIN.new" "$BIN"
	fi
	exe=$(readlink /proc/$E5/exe)
	R=$(eng -D cmd=stop -D iface=pv_main -D gen="$GEN" -D deadline=200)
	case "$R" in *'"done": true'*"$E5"*) ok "stop: an engine whose binary was $how ($exe) is found and stopped" ;;
		*) fail "stop: an engine whose binary was $how is found and stopped" "$exe: $R" ;; esac
	if gone_within $E5; then ok "stop: process $E5 is gone"; else fail "stop: process $E5 is gone"; fi
	wait $E5 2>/dev/null
	rm -f "$BIN.old"
done
# A process of another user whose command line names the configuration is
# not the engine: left alone, never signalled.
R=$(eng -D cmd=write -D iface=pv_main)
CFG=$(echo "$R" | field path)
GEN=$(echo "$R" | field gen)
setpriv --reuid 428 --regid 428 --clear-groups sh -c 'while :; do /bin/sleep 1; done' other "$CFG" >/dev/null 2>&1 &
O1=$!
execd $O1 sh
R=$(eng -D cmd=stop -D iface=pv_main -D gen="$GEN" -D deadline=200)
case "$R" in *'"done": true'*'"signalled": [ ]'*) ok "stop: a process of another user naming the configuration is left alone ($R)" ;;
	*) fail 'stop: a process of another user naming the configuration is left alone' "$R" ;; esac
kill -0 $O1 2>/dev/null && ok 'and it still runs' || fail 'and it still runs'
kill $O1 2>/dev/null
wait $O1 2>/dev/null

# ── a write on a full filesystem ────────────────────────────────────────
mkdir -p /tmp/full
mount -t tmpfs -o size=64k,mode=0755 tmpfs /tmp/full
R=$(BURROW_TUNNEL_DIR=/tmp/full/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
dd if=/dev/zero of=/tmp/full/fill bs=4k 2>/dev/null
R=$(BURROW_TUNNEL_DIR=/tmp/full/burrow-tunnel eng -D cmd=write -D iface=pv_main)
case "$R" in *'"why"'*) ok 'a write on a full filesystem is refused' ;; *) fail 'a write on a full filesystem is refused' "$R" ;; esac
[ -z "$(ls -A /tmp/full/burrow-tunnel/pv_main)" ] && ok 'and nothing is left in the instance directory' ||
	fail 'and nothing is left in the instance directory' "$(ls -lA /tmp/full/burrow-tunnel/pv_main)"
rm -f /tmp/full/fill
R=$(BURROW_TUNNEL_DIR=/tmp/full/burrow-tunnel eng -D cmd=write -D iface=pv_main)
case "$R" in *'"path"'*) ok 'the same generation is written once there is room' ;;
	*) fail 'the same generation is written once there is room' "$R" ;; esac
umount /tmp/full

# ── after a start: supplementary groups and capabilities ───────────────
R=$(eng -D cmd=write -D iface=pv_main)
CFG=$(echo "$R" | field path)
setpriv --reuid 427 --regid 427 --groups 0 "$BIN" -c "$CFG" >/dev/null 2>&1 &
P3=$!
execd $P3
R=$(eng -D cmd=post_start -D pid=$P3 -D uid=427 -D gid=427)
case "$R" in *"root's group"*) ok "post-start: an engine with root's group among its groups is refused ($R)" ;;
	*) fail "post-start: an engine with root's group among its groups is refused" "$R" ;; esac
kill $P3 2>/dev/null
wait $P3 2>/dev/null
setpriv --reuid 427 --regid 427 --clear-groups --inh-caps +net_admin,+net_raw --ambient-caps +net_admin,+net_raw \
	"$BIN" -c "$CFG" >/dev/null 2>&1 &
P4=$!
execd $P4
caps=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/$P4/status)
R=$(eng -D cmd=post_start -D pid=$P4 -D uid=427 -D gid=427)
case "$R" in *'holds capabilities'*) ok "post-start: an engine holding capabilities ($caps) is refused" ;;
	*) fail 'post-start: an engine holding capabilities is refused' "CapEff $caps: $R" ;; esac
kill $P4 2>/dev/null
wait $P4 2>/dev/null

# ── the run directory as the publisher makes it ────────────────────────
# Before any engine, the publisher makes the run directory root:root 0710:
# only root can write to it, so a stop goes through it.
mkdir -m 0710 /tmp/pubtop
TOPS="$(stat -c '%a %U:%G' /tmp/pubtop)"
mkdir -m 0710 /tmp/pubtop/burrow-tunnel
R=$(BURROW_TUNNEL_DIR=/tmp/pubtop/burrow-tunnel eng -D cmd=stop -D iface=pv_main -D gen="$GEN")
case "$R" in *'"done": true'*) ok "stop under the publisher's run directory ($TOPS), nothing of the instance there: done" ;;
	*) fail "stop under the publisher's run directory, nothing of the instance there: done" "$R" ;; esac
mkdir -m 0750 /tmp/pubtop/burrow-tunnel/pv_main
chgrp 427 /tmp/pubtop/burrow-tunnel/pv_main
printf 'x\n' > "/tmp/pubtop/burrow-tunnel/pv_main/engine-$GEN.toml"
R=$(BURROW_TUNNEL_DIR=/tmp/pubtop/burrow-tunnel eng -D cmd=stop -D iface=pv_main -D gen="$GEN")
case "$R" in *'"done": true'*) [ ! -e "/tmp/pubtop/burrow-tunnel/pv_main/engine-$GEN.toml" ] &&
		ok "stop under the publisher's run directory: the generation's file is deleted" ||
		fail "stop under the publisher's run directory: the generation's file is deleted" ;;
	*) fail "stop under the publisher's run directory: the generation's file is deleted" "$R" ;; esac
chmod 0770 /tmp/pubtop/burrow-tunnel
printf 'x\n' > "/tmp/pubtop/burrow-tunnel/pv_main/engine-$GEN.toml"
R=$(BURROW_TUNNEL_DIR=/tmp/pubtop/burrow-tunnel eng -D cmd=stop -D iface=pv_main -D gen="$GEN")
case "$R" in *'"debt"'*) [ -e "/tmp/pubtop/burrow-tunnel/pv_main/engine-$GEN.toml" ] &&
		ok 'a run directory its group may write to: a stop debt, nothing deleted' ||
		fail 'a run directory its group may write to: a stop debt, nothing deleted' ;;
	*) fail 'a run directory its group may write to: a stop debt, nothing deleted' "$R" ;; esac

# ── the publisher runs the engines ─────────────────────────────────────
# The real publisher, with procd's service object answered by procd.uc (it
# starts and ends real processes as the payload says) and a kernel table
# kept in a file. What is real: the processes, their uids, /proc, the
# signals, the files. The claims are taken as published and activated.
EMU=/tmp/emu
rm -rf "$TOP" "$EMU"
mkdir -p "$EMU/bin" "$EMU/state" "$EMU/run"
LARG=''
[ -n "${UCODE_EXTRA_L:-}" ] && LARG="-L '$UCODE_EXTRA_L'"
# ubus -t <secs> is ubus's own bound; ucode would take -t for its own flag.
cat > "$EMU/bin/ubus" <<EOF
#!/bin/sh
[ "\$1" = -t ] && shift 2
exec "$UCODE" $LARG -S "$REPO/burrow/tests/engine/procd.uc" "\$@"
EOF
cat > "$EMU/bin/nft" <<'EOF'
#!/bin/sh
t=/tmp/emu/nft-table
case "$1 $2 $3 $4" in
	"-f "*) cp "$2" "$t" ;;
	"list table inet burrow") [ -f "$t" ] && cat "$t" || exit 1 ;;
	"list counter inet burrow") grep -q "counter $5 {" "$t" 2>/dev/null || exit 1 ;;
	"delete table inet burrow") rm -f "$t" ;;
	*) exit 1 ;;
esac
EOF
chmod 0755 "$EMU/bin/ubus" "$EMU/bin/nft"
cat > "$EMU/uci.json" <<'EOF'
{ "burrow": { "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process",
    "source_network": [ "guest" ], "routing_table": "pv_main" } },
  "network": { "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },
    "pv_main": { ".type": "interface", "proto": "none", "burrow_tunnel": "process" } },
  "firewall": { "zl": { ".type": "zone", "name": "lan", "network": [ "guest" ] } }, "dhcp": {} }
EOF
echo '{ "interface": [ { "interface": "guest", "up": true, "proto": "static", "l3_device": "br-guest", "device": "br-guest" } ] }' \
	> "$EMU/dump.json"
mkdir -m 0710 "$TOP"
echo '{ "epoch": 0, "instances": { "main": { "tun": "pv_main", "last_safe_claims": [ { "net": "guest", "dev": "br-guest" } ], "activated_epoch": 0 } } }' \
	> "$TOP/pubstate.json"
publish() {
	(
		export BURROW_MOCK_UCI="$EMU/uci.json" BURROW_STATE_DIR="$EMU/state" BURROW_RUN_DIR="$EMU/run" \
			NETIFD_DUMP="$EMU/dump.json" EMU_STATE="$EMU/procd.json" PATH="$EMU/bin:$PATH"
		eng -D cmd=publish
	)
}
intent() {
	R=$(eng -D cmd=write -D iface=pv_main -D bound_if="$1")
	CFG=$(echo "$R" | field path)
	GEN=$(echo "$R" | field gen)
	SHA=$(echo "$R" | field sha)
	printf '{ "run": true, "gen": "%s", "config_sha": "%s", "argv": [ "%s", "-c", "%s" ], "env": { "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt" }, "bound_if": "%s", "endpoint": { "addr": "192.0.2.10", "port": 443 }, "envelope": [ ] }\n' \
		"$GEN" "$SHA" "$BIN" "$CFG" "$1" > "$TOP/pv_main/intent.json"
	chmod 0600 "$TOP/pv_main/intent.json"
}
engine_pid() {
	sed -n 's/.*"pv_main": { "pid": \([0-9]*\).*/\1/p' "$EMU/procd.json" 2>/dev/null
}
intent eth9
CFG1=$CFG
R=$(publish)
P1=$(engine_pid)
if [ -n "$P1" ] && grep -q "^Uid:[[:space:]]*427[[:space:]]427" "/proc/$P1/status" 2>/dev/null; then
	ok "the publisher has procd run the engine, as the engine user (pid $P1)"
else fail 'the publisher has procd run the engine, as the engine user' "$R / $(cat "$EMU/procd.json" 2>/dev/null)"; fi
case "$(cat "$TOP/pubstate.json")" in *"\"pid\": $P1"*) ok "its identity is recorded after the check of its ids" ;;
	*) fail 'its identity is recorded after the check of its ids' "$(cat "$TOP/pubstate.json")" ;; esac
case "$(cat "$EMU/state/tunnels.json" 2>/dev/null)" in *'"pv_main"'*'"state": "active"'*) ok 'the ownership record says active' ;;
	*) fail 'the ownership record says active' "$(cat "$EMU/state/tunnels.json" 2>/dev/null)" ;; esac
# A new generation, with a process of the old one procd knows nothing of.
start_as 427 "$BIN" -c "$CFG1" >/dev/null 2>&1
X=$!
execd $X
intent eth8
CFG2=$CFG
R=$(publish)
P2=$(engine_pid)
if gone_within $P1; then ok "a new generation: the old engine ($P1) is gone"; else fail "a new generation: the old engine ($P1) is gone"; fi
if gone_within $X; then ok "and the old generation's process procd did not start ($X) is found and stopped too"
else fail "the old generation's process procd did not start is found and stopped" "$R"; fi
[ ! -e "$CFG1" ] && [ -f "$CFG2" ] && ok "only the old generation's configuration is deleted" ||
	fail "only the old generation's configuration is deleted" "$(ls -la "$TOP/pv_main")"
if [ -n "$P2" ] && [ "$P2" != "$P1" ] && tr '\0' ' ' < "/proc/$P2/cmdline" | grep -q "$CFG2"; then
	ok "the new engine ($P2) runs the new configuration"
else fail 'the new engine runs the new configuration' "$R / $P2"; fi
wait $X 2>/dev/null
# procd restarted: it no longer has the service, and the engine's process
# is gone with it. The next publication starts the same generation again,
# on its configuration, which the stop before the start leaves in place.
kill -9 "$P2" 2>/dev/null
gone_within "$P2" >/dev/null
rm -f "$EMU/procd.json"
R=$(publish)
P2b=$(engine_pid)
if [ -n "$P2b" ] && [ "$P2b" != "$P2" ] && [ -f "$CFG2" ] && tr '\0' ' ' < "/proc/$P2b/cmdline" | grep -q "$CFG2"; then
	ok "procd lost the engine: started again ($P2 -> $P2b) on its configuration, still there"
else fail 'procd lost the engine: started again on its configuration, still there' "$R / $P2b / $(ls "$TOP/pv_main")"; fi
# The recovery's SIGHUP (dead_path): the engine reconnects and goes on, the
# same process; its identity, start time included, is unchanged.
st0=$(cut -d' ' -f22 "/proc/$P2b/stat" 2>/dev/null)
R=$(eng -D cmd=signal -D pid="$P2b" -D sig=HUP)
sleep 0.2
if [ "$R" = true ] && [ -d "/proc/$P2b" ] && [ "$(cut -d' ' -f22 "/proc/$P2b/stat" 2>/dev/null)" = "$st0" ] &&
	[ "$(sed -n 's/^State:[[:space:]]*\([A-Z]\).*/\1/p' "/proc/$P2b/status")" != Z ]; then
	ok "the recovery's SIGHUP: the engine ($P2b, the engine user's) goes on as the same process"
else fail "the recovery's SIGHUP leaves the engine running as the same process" "$R / $(cat "/proc/$P2b/status" 2>/dev/null | head -3)"; fi
# procd starts the next generation as root: refused after its start, stopped.
intent eth7
CFG3=$CFG
R=$(export EMU_AS_UID=0; publish)
P3=$(engine_pid)
case "$(cat "$TOP/pubstate.json")" in *'"refused"'*"$GEN"*) ok 'an engine that procd started as root is refused after its start' ;;
	*) fail 'an engine that procd started as root is refused after its start' "$(cat "$TOP/pubstate.json")" ;; esac
[ -z "$P3" ] && ok 'and it no longer runs' || { gone_within "$P3" && ok 'and it no longer runs' || fail 'and it no longer runs' "$P3"; }
# A disable carried out: the engine stopped, every configuration deleted,
# the ownership record gone.
intent eth6
R=$(publish)
P4=$(engine_pid)
sed -i 's/"enabled": "1"/"enabled": "0"/' "$EMU/uci.json"
echo '{ "run": false, "teardown": "disable" }' > "$TOP/pv_main/intent.json"
R=$(publish)
if [ -n "$P4" ] && gone_within "$P4"; then ok "disabled: the engine ($P4) is stopped"; else fail 'disabled: the engine is stopped' "$P4 / $R"; fi
[ -z "$(ls "$TOP/pv_main" | grep '^engine-')" ] && ok 'every configuration of the instance is deleted' ||
	fail 'every configuration of the instance is deleted' "$(ls "$TOP/pv_main")"
case "$(cat "$EMU/state/tunnels.json" 2>/dev/null)" in *'"pv_main"'*) fail 'the ownership record is gone' "$(cat "$EMU/state/tunnels.json")" ;;
	*) ok 'the ownership record is gone' ;; esac
rm -rf "$TOP"

# ── ancestors ───────────────────────────────────────────────────────────
mkdir -p /tmp/real
ln -s real /tmp/lnk
R=$(BURROW_TUNNEL_DIR=/tmp/lnk/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*symlink*) ok 'a symlinked ancestor of the run directory is refused' ;;
	*) fail 'a symlinked ancestor of the run directory is refused' "$R" ;; esac
mkdir -p /tmp/open
chmod 0777 /tmp/open
R=$(BURROW_TUNNEL_DIR=/tmp/open/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*writable*) ok 'a writable ancestor of the run directory is refused' ;;
	*) fail 'a writable ancestor of the run directory is refused' "$R" ;; esac
[ ! -e /tmp/real/burrow-tunnel ] && [ ! -e /tmp/open/burrow-tunnel ] && ok 'and nothing was created under either' ||
	fail 'and nothing was created under either'
# A root filesystem left to the uid of whoever built the image (1000:1000
# 0755, no account here, no process of it): the run directory is made under
# it. Once an account has that uid, it is refused and the reason says how to
# remedy it. / is given back to root afterwards.
chown 1000:1000 /
R=$(eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"dir"'*) ok '/ owned by uid 1000 that nobody here has: the run directory is made' ;;
	*) fail '/ owned by uid 1000 that nobody here has: the run directory is made' "$R" ;; esac
cp /etc/passwd /etc/passwd.keep
echo 'builder:x:1000:1000:builder:/home/builder:/bin/sh' >> /etc/passwd
R=$(eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*'/ is not owned by root but by uid 1000, which the account builder has'*'chown 0:0 /'*)
	ok '/ owned by uid 1000 that an account has: refused, with the remedy' ;;
	*) fail '/ owned by uid 1000 that an account has: refused, with the remedy' "$R" ;; esac
mv /etc/passwd.keep /etc/passwd
chown 0:0 /
rm -rf "$TOP"
# The run directory itself, or the instance's, left by another user.
mkdir -p /tmp/own/burrow-tunnel /tmp/own2/burrow-tunnel/pv_main
chown 428 /tmp/own/burrow-tunnel /tmp/own2/burrow-tunnel/pv_main
R=$(BURROW_TUNNEL_DIR=/tmp/own/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*'/tmp/own/burrow-tunnel is not owned by root'*) ok 'a run directory of another user is refused' ;;
	*) fail 'a run directory of another user is refused' "$R" ;; esac
R=$(BURROW_TUNNEL_DIR=/tmp/own2/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*'pv_main is not owned by root'*) ok "an instance's directory of another user is refused" ;;
	*) fail "an instance's directory of another user is refused" "$R" ;; esac
[ "$(stat -c %u /tmp/own/burrow-tunnel /tmp/own2/burrow-tunnel/pv_main | sort -u)" = 428 ] &&
	ok 'and neither is taken over' || fail 'and neither is taken over'
mkdir -p /tmp/hand
chown 428 /tmp/hand
R=$(BURROW_TUNNEL_DIR=/tmp/hand/burrow-tunnel eng -D cmd=ensure -D iface=pv_main)
case "$R" in *'"why"'*'owned by root'*) ok 'an ancestor of another user is refused' ;;
	*) fail 'an ancestor of another user is refused' "$R" ;; esac

# ── the bounded commands' files: no name another user makes is used ────
# The run directory is /tmp; the engine user plants names where root's
# bounded commands (the recovery's, the status's, the probe's) keep their
# files.
ms_of() { sed -n 's/.*"ms": \([0-9]*\).*/\1/p'; }
rm -rf /tmp/burrow
R=$(eng -D cmd=bounded -D plant=dir)
case "$R" in *'"planted": 0'*'"ran": false'*"is not this process's user's"*)
	[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok 'the private directory made first by the engine user (a pipe in it at the next output'"'"'s path): refused at once, said so, the command not run' ||
		fail 'the private directory made first by the engine user: refused at once' "$R" ;;
	*) fail 'the private directory made first by the engine user (a pipe in it at the next output'"'"'s path): refused at once, said so, the command not run' "$R" ;; esac
[ "$(stat -c %u /tmp/burrow)" = 427 ] && ok 'and it is not taken over' || fail 'and it is not taken over' "$(stat -c '%u %a' /tmp/burrow)"
R=$(eng -D cmd=bounded -D plant=dir -D what=drops)
[ "$(echo "$R" | ms_of)" -lt 2000 ] && case "$R" in *'"res": null'*) true ;; *) false ;; esac &&
	ok "the status's read of the drop counter beside it: no count, at once" || fail "the status's read of the drop counter beside it: no count, at once" "$R"
rm -rf /tmp/burrow
R=$(eng -D cmd=bounded)
case "$R" in *'"code": 0'*'"stdout": "x\n"'*)
	[ "$(stat -c '%u %a' /tmp/burrow)" = '0 700' ] && ok "made by root's first bounded command: root's, 0700; the command runs" ||
		fail "made by root's first bounded command: root's, 0700" "$(stat -c '%u %a' /tmp/burrow)" ;;
	*) fail "made by root's first bounded command: root's, 0700; the command runs" "$R" ;; esac
R=$(eng -D cmd=bounded -D plant=in_dir)
case "$R" in *'"planted": 0'*) fail 'the engine user cannot make a name in it' "$R" ;;
	*'"code": 0'*'"stdout": "x\n"'*) ok 'the engine user cannot make a name in it, and the command runs' ;;
	*) fail 'the engine user cannot make a name in it, and the command runs' "$R" ;; esac
R=$(eng -D cmd=bounded -D plant=old)
case "$R" in *'"planted": 0'*'"code": 0'*'"stdout": "x\n"'*)
	[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok 'a pipe the engine user planted in /tmp at the old name of the output: not used, the command runs' ||
		fail 'a pipe the engine user planted in /tmp at the old name: not used' "$R" ;;
	*) fail 'a pipe the engine user planted in /tmp at the old name of the output: not used, the command runs' "$R" ;; esac
R=$(eng -D cmd=bounded -D plant=old -D what=drops)
case "$R" in *'"planted": 0'*'"res": null'*)
	[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok "the status's read of the drop counter, a pipe planted at the old name of its output: answered at once" ||
		fail "the status's read of the drop counter, a pipe planted at the old name: answered at once" "$R" ;;
	*) fail "the status's read of the drop counter, a pipe planted at the old name of its output: answered at once" "$R" ;; esac
rm -rf /tmp/burrow /tmp/burrow_out_*
R=$(eng -D cmd=recover_state)
case "$R" in *'"planted": 0'*'"state": null'*)
	[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok "a pipe the engine user planted at the recovery state's name in /tmp: not read, answered at once" ||
		fail "a pipe the engine user planted at the recovery state's name in /tmp: answered at once" "$R" ;;
	*) fail "a pipe the engine user planted at the recovery state's name in /tmp: not read, answered at once" "$R" ;; esac
rm -rf /tmp/burrow /tmp/burrow_recover_*

# ── the run directory the private directory is made in ──────────────────
# Another user's run directory (theirs to rename the private directory out
# of): root's bounded command refuses it, sticky or not.
for m in 0755 1777; do
	rm -rf /tmp/theirs_run
	mkdir -m "$m" /tmp/theirs_run
	chmod "$m" /tmp/theirs_run
	chown 428 /tmp/theirs_run
	R=$(BURROW_RUN_DIR=/tmp/theirs_run eng -D cmd=bounded)
	case "$R" in *'"ran": false'*'/tmp/theirs_run is not owned by root'*)
		[ ! -e /tmp/theirs_run/burrow ] && ok "a run directory of another user ($m): the private directory is not made in it, nothing runs" ||
			fail "a run directory of another user ($m): the private directory is not made in it" "$(ls -la /tmp/theirs_run)" ;;
		*) fail "a run directory of another user ($m): the private directory is not made in it, nothing runs" "$R" ;; esac
done
rm -rf /tmp/theirs_run
# A run directory of an uid nobody here has (no account, no process): the
# private directory is made in it, and the bounded command runs.
mkdir -m 1777 /tmp/nobodys_run
chmod 1777 /tmp/nobodys_run
chown 1000 /tmp/nobodys_run
R=$(BURROW_RUN_DIR=/tmp/nobodys_run eng -D cmd=bounded)
case "$R" in *'"ran": true'*)
	[ -d /tmp/nobodys_run/burrow ] && ok 'a run directory of an uid nobody here has: the private directory is made, it runs' ||
		fail 'a run directory of an uid nobody here has: the private directory is made' "$(ls -la /tmp/nobodys_run)" ;;
	*) fail 'a run directory of an uid nobody here has: the private directory is made, it runs' "$R" ;; esac
rm -rf /tmp/nobodys_run

# ── the locks: no name the engine user makes holds one ─────────────────
# Every lock's file is in the private directory; at a lock's old places in
# /tmp (its own name, which 0.1.x held, and <name>.flk, which 0.2.0 held)
# the engine user plants a pipe, a file of its own naming a process of its
# own, a file it holds under flock, a symlink to one: root's taker gets the
# lock at once, as if nothing were there. Each under 5 s: a taker that waits
# for good fails its row.
lock_case() {
	rm -rf /tmp/burrow /tmp/burrow_*.lock /tmp/burrow_*.lock.flk /tmp/burrow_*.json /tmp/theirs_held
	if [ -n "${UCODE_EXTRA_L:-}" ]; then
		timeout -k 1 5 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -L "$UCODE_EXTRA_L" -D cmd=lock -D taker="$1" -D plant="$2" \
			-S "$REPO/burrow/tests/engine/eng.uc" 2>&1
	else
		timeout -k 1 5 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -D cmd=lock -D taker="$1" -D plant="$2" \
			-S "$REPO/burrow/tests/engine/eng.uc" 2>&1
	fi
	echo "rc=$?"
	pkill -KILL -f '^sleep 9[.]442[12]$' 2>/dev/null
	rm -rf /tmp/burrow /tmp/burrow_*.lock /tmp/burrow_*.lock.flk /tmp/burrow_*.json /tmp/theirs_held
}
for taker in plain publication instance rotation_state apply rpc_write accounts uplink; do
	for plant in name_fifo flk_fifo; do
		R=$(lock_case "$taker" "$plant")
		case "$R" in *'"planted": 0'*'"taken": true'*'rc=0'*)
			[ "$(echo "$R" | ms_of)" -lt 1500 ] && ok "$taker: a pipe the engine user planted at the lock's old ${plant%_fifo} place holds nothing: taken at once" ||
				fail "$taker: a pipe the engine user planted at the lock's old ${plant%_fifo} place: taken at once" "$R" ;;
			*) fail "$taker: a pipe the engine user planted at the lock's old ${plant%_fifo} place holds nothing: taken at once" "$R" ;; esac
	done
done
for plant in name_live flk_held flk_symlink; do
	for taker in plain instance; do
		R=$(lock_case "$taker" "$plant")
		case "$R" in *'"planted": 0'*'"taken": true'*'rc=0'*)
			ok "$taker: the engine user's $plant at the lock's old place holds nothing: taken" ;;
			*) fail "$taker: the engine user's $plant at the lock's old place holds nothing: taken" "$R" ;; esac
	done
done

# ── the package's files: no name the engine user makes is read ─────────
# The rotation states, the uplink records, the fetch and apply statuses, the
# records of a reload owed and the server lists are in root's private
# directory; at their old places at the top of /tmp, and in a cache_dir of
# the owner's that others may write (sticky), the engine user plants a
# pipe, a file of its own holding a record, a symlink to a record of
# root's: root's reader (the daemon's tick reads the rotation state, the
# uplink record and the list's head) reads none of them and answers at
# once. Each under 5 s: a reader that waits on a pipe fails its row.
files_case() {
	rm -rf /tmp/burrow /tmp/lists /tmp/burrow_*.json /tmp/burrow_*_pending /tmp/root_record
	if [ -n "${UCODE_EXTRA_L:-}" ]; then
		timeout -k 1 5 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -L "$UCODE_EXTRA_L" -D cmd=files -D reader="$1" -D plant="$2" \
			-D where="${3:-old}" -S "$REPO/burrow/tests/engine/eng.uc" 2>&1
	else
		timeout -k 1 5 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -D cmd=files -D reader="$1" -D plant="$2" \
			-D where="${3:-old}" -S "$REPO/burrow/tests/engine/eng.uc" 2>&1
	fi
	echo "rc=$?"
	rm -rf /tmp/burrow /tmp/lists /tmp/burrow_*.json /tmp/burrow_*_pending /tmp/root_record
}
for reader in rotation_state uplink waiting fetch_status apply_status list_head list_whole network_owed; do
	for plant in pipe own symlink; do
		R=$(files_case "$reader" "$plant")
		case "$R" in *'"planted": 0'*'"res": null'*'rc=0'*)
			[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok "$reader: the engine user's $plant at the old place in /tmp is not read, answered at once" ||
				fail "$reader: the engine user's $plant at the old place in /tmp: answered at once" "$R" ;;
			*) fail "$reader: the engine user's $plant at the old place in /tmp is not read, answered at once" "$R" ;; esac
	done
done
case "$(files_case network_owed own)" in *'"left": "file"'*) ok "and the engine user's record of a reload owed is left where it is" ;;
	*) fail "and the engine user's record of a reload owed is left where it is" ;; esac
for reader in list_head list_whole; do
	for plant in pipe own symlink; do
		R=$(files_case "$reader" "$plant" lists)
		case "$R" in *'"planted": 0'*'"res": null'*'rc=0'*)
			[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok "$reader: the engine user's $plant in a cache_dir others may write is not read, answered at once" ||
				fail "$reader: the engine user's $plant in a cache_dir others may write: answered at once" "$R" ;;
			*) fail "$reader: the engine user's $plant in a cache_dir others may write is not read, answered at once" "$R" ;; esac
	done
done

# ── 0.2.0's records of a reload owed, and no room to take them over ─────
# A run directory on a tmpfs filled to its last block (64 KiB): the copies
# of the three records cannot be written in the private directory. Each is
# still owed, from where it is; the activations answer unsettled while the
# reloads are refused, and once they are accepted no record is left.
mkdir -p /fullrun /fullstate
mount -t tmpfs -o size=64k,mode=1777 tmpfs /fullrun
R=$(export BURROW_RUN_DIR=/fullrun BURROW_STATE_DIR=/fullstate PATH="$REPO/burrow/tests/stubs:$PATH" \
	BURROW_FIREWALL_INIT="$REPO/burrow/tests/stubs/firewall-init"; eng -D cmd=full_adopt 2>/dev/null)
umount /fullrun
rm -rf /fullrun /fullstate
case "$R" in *'"owed": [ true, true, true ]'*'"refused": [ false, false ]'*'"paid": [ true, true ]'*'"after": [ false, false, false ]'*'"left": [ ]'*)
	case "$R" in *'"full": true,'*) ;; *) R="not full: $R" ;; esac
	case "$R" in 'not full'*) fail "a run directory too full to take 0.2.0's records over: filled" "$R" ;;
		*) ok "a run directory too full to take 0.2.0's records of a reload owed over: each is owed from where it is, the activations answer unsettled while the reloads are refused, and paid, none is left" ;; esac ;;
	*) fail "a run directory too full to take 0.2.0's records of a reload owed over: each is owed from where it is, the activations answer unsettled while the reloads are refused, and paid, none is left" "$R" ;; esac

# ── the record read again after the reload ─────────────────────────────
# During the reload the private directory stops being usable and the engine
# user puts a pipe where root's record was: the activation does not open it
# (it answers at once), clears nothing, and the debt is owed again once the
# directory is usable.
mkdir -p /racerun /racestate
chmod 0755 /racerun
: > /racestate/ubus-reload-ok
R=$(export BURROW_RUN_DIR=/racerun BURROW_STATE_DIR=/racestate PATH="$REPO/burrow/tests/stubs:$PATH"; \
	eng -D cmd=reload_race 2>/dev/null)
rm -rf /racerun /racestate
case "$R" in *'"reload": 0'*'"planted": 0'*'"activation": true'*'"kind": "fifo"'*'"owed": true'*)
	[ "$(echo "$R" | ms_of)" -lt 2000 ] && ok "the private directory refused during the reload, a pipe of the engine user's in place of the record: not opened, answered at once, the debt still owed" ||
		fail "the private directory refused during the reload, a pipe in place of the record: answered at once" "$R" ;;
	*) fail "the private directory refused during the reload, a pipe of the engine user's in place of the record: not opened, answered at once, the debt still owed" "$R" ;; esac

# ── 0.2.0's records that cannot be removed once paid ───────────────────
# Each bind-mounted onto itself: its unlink is refused (EBUSY). Paid while
# the private directory is full, a record that can be neither removed nor
# marked paid stays owed and is paid again, said once; paid with room, it is
# retired (said once) and owes nothing more, no reload repeated. A new
# record of root's in its place is owed again, and paid, nothing is left.
mkdir -p /retrun /retstate
mount -t tmpfs -o size=64k,mode=0755 tmpfs /retrun
retire() {
	(export BURROW_RUN_DIR=/retrun BURROW_STATE_DIR=/retstate PATH="$REPO/burrow/tests/stubs:$PATH" \
		BURROW_FIREWALL_INIT="$REPO/burrow/tests/stubs/firewall-init"; eng -D cmd=retire -D step="$1" 2>/dev/null)
}
retire plant >/dev/null
for k in network firewall odhcpd; do mount --bind "/retrun/burrow_${k}_pending" "/retrun/burrow_${k}_pending"; done
R=$(retire pay)
for k in network firewall odhcpd; do umount "/retrun/burrow_${k}_pending"; done
case "$R" in *'"full": true'*'"unretired": [ { "owed": [ true, true, true ], "paid": [ true, true, true ] }, { "owed": [ true, true, true ], "paid": [ true, true, true ] } ]'*'"said_unretired": [ 1, 1, 1 ]'*)
	ok "a paid record of 0.2.0's that can be neither removed nor marked paid stays owed and is paid again, said once" ;;
	*) fail "a paid record of 0.2.0's that can be neither removed nor marked paid stays owed and is paid again, said once" "$R" ;; esac
case "$R" in *'"retired": [ { "owed": [ true, true, true ], "paid": [ true, true, true ], "after": [ false, false, false ] }, { "owed": [ false, false, false ], "paid": [ true, true, null ], "after": [ false, false, false ] } ]'*'"fw_reloads": 1,'*'"said": [ 1, 1, 1 ]'*'"records": [ true, true, true ]'*'"old_left": [ true, true, true ]'*)
	ok "one that cannot be removed is retired once paid: owed no more, not reloaded again, said once" ;;
	*) fail "one that cannot be removed is retired once paid: owed no more, not reloaded again, said once" "$R" ;; esac
R=$(retire again)
umount /retrun
rm -rf /retrun /retstate
case "$R" in *'"owed": [ true, true, true ]'*'"paid": [ true, true, true ]'*'"after": [ false, false, false ]'*'"left": [ ]'*)
	ok "a new record of root's in place of a retired one is owed again; paid, nothing is left, no retirement either" ;;
	*) fail "a new record of root's in place of a retired one is owed again; paid, nothing is left, no retirement either" "$R" ;; esac

# ── a retired record written again ─────────────────────────────────────
# A retired record of 0.2.0's (paid, its unlink refused) written again in
# place, within the same second and at the same size, so that its metadata
# is unchanged: it holds another debt and is owed again. So is a new one
# that, like a reused inode, shows the retired one's metadata. The retired
# record itself, untouched, owes nothing and is not reloaded again. One that
# holds no token cannot be retired: paid, it stays owed.
mkdir -p /rwrun /rwstate
mount -t tmpfs -o size=64k,mode=0755 tmpfs /rwrun
R=$(export BURROW_RUN_DIR=/rwrun BURROW_STATE_DIR=/rwstate PATH="$REPO/burrow/tests/stubs:$PATH"; \
	eng -D cmd=rewrite 2>/dev/null)
umount /rwrun
rm -rf /rwrun /rwstate
case "$R" in *'"paid": true, "retired_then": true, "same_identity": true, "owed": true'*)
	ok "a retired record written again in place with another debt, its metadata unchanged: owed again" ;;
	*) fail "a retired record written again in place with another debt, its metadata unchanged: owed again" "$R" ;; esac
case "$R" in *'"reused_owed": true'*)
	ok "a record with another debt that shows the retired one's metadata (a reused inode): owed" ;;
	*) fail "a record with another debt that shows the retired one's metadata (a reused inode): owed" "$R" ;; esac
case "$R" in *'"untouched_owed": false, "untouched_paid": true, "reloads_after": 0'*)
	ok "the retired record, untouched: owed no more, not reloaded again" ;;
	*) fail "the retired record, untouched: owed no more, not reloaded again" "$R" ;; esac
case "$R" in *'"invalid_paid": true, "invalid_owed": true, "invalid_retired": false'*)
	ok "a record of 0.2.0's that holds no token, paid but not removable: not retired, still owed" ;;
	*) fail "a record of 0.2.0's that holds no token, paid but not removable: not retired, still owed" "$R" ;; esac

# ── after a boot: who is first at the private directory's name ─────────
# /tmp is empty; the service's init script runs (procd's functions stood in
# for) before procd starts anything of the package, so before any engine:
# the engine user, trying to be first at the name, finds root's directory.
rm -rf /tmp/burrow
sh -c 'procd_open_instance() { :; }; procd_set_param() { :; }; procd_close_instance() { :; }; . "$1"; start_service' \
	boot "$REPO/burrow/files/etc/init.d/burrow" >/dev/null 2>&1
refuse 'after a boot, the engine user cannot make the private directory once the init script has run' \
	as 427 mkdir -m 0700 /tmp/burrow
[ "$(stat -c '%u %a' /tmp/burrow 2>/dev/null)" = '0 700' ] && ok "and it is root's, 0700" ||
	fail "and it is root's, 0700" "$(stat -c '%u %a %F' /tmp/burrow 2>&1)"
R=$(eng -D cmd=bounded)
case "$R" in *'"code": 0'*'"stdout": "x\n"'*) ok "root's bounded commands run in it" ;;
	*) fail "root's bounded commands run in it" "$R" ;; esac
rm -rf /tmp/burrow /etc/burrow

echo
echo "$passes passed, $fails failed"
[ "$fails" = 0 ] && echo 'ALL ENGINE UID TESTS PASSED' || echo 'FAILURES: '"$fails"
[ "$fails" = 0 ]
