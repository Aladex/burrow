#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of check-packages.sh against packages made here, in both formats.
#
#   sh scripts/test-check-packages.sh
#
# An .ipk is built the way ipkg-build lays one out (a gzip'd tar of
# debian-binary, control.tar.gz and data.tar.gz, the control file in
# control.tar.gz). An .apk cannot be made without apk-tools, so the apk
# flavour runs against a stand-in for `apk` that answers the two applets
# the check uses: `adbdump`, printing the package's metadata in apk-tools'
# layout, and `extract`, unpacking its files. What the stand-in prints for a
# package is written next to it.
#
# What is checked besides the set and Depends: the users each package asks
# the package manager to add (Require-User; on apk the package's .rusers
# file) and the packages it conflicts with (Conflicts; on apk the `!`
# entries of its depends). A package given none on stdin must declare none.

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/check-packages-test.XXXXXX") || exit 1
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

# ipk <dir> <name> <depends> [<field: value>...]
ipk() {
	d=$1 name=$2 deps=$3
	shift 3
	p="$work/build.$name"
	rm -rf "$p"
	mkdir -p "$p/control" "$p/data"
	{
		echo "Package: $name"
		echo "Version: 1.0.0-r1"
		[ -n "$deps" ] && echo "Depends: $deps"
		for f in "$@"; do echo "$f"; done
		echo "Architecture: all"
	} > "$p/control/control"
	echo "2.0" > "$p/debian-binary"
	(cd "$p/control" && tar -czf ../control.tar.gz ./control)
	(cd "$p/data" && tar -czf ../data.tar.gz .)
	mkdir -p "$d"
	(cd "$p" && tar -czf "$d/${name}_1.0.0-r1_all.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
}

# apkpkg <dir> <name> <depends, ! for a conflict> [<rusers>]
apkpkg() {
	d=$1 name=$2 deps=$3 rusers=${4:-}
	mkdir -p "$d"
	f="$d/$name-1.0.0-r1.apk"
	: > "$f"
	{
		echo "info:"
		echo "  name: $name"
		echo "  version: 1.0.0-r1"
		n=$(printf '%s\n' $deps | grep -c .)
		if [ "$n" -gt 0 ]; then
			echo "  depends: # $n items"
			# As apk-tools writes them: an item starting with `!` is quoted.
			for x in $deps; do
				case "$x" in
				'!'*) echo "    - '$x'" ;;
				*) echo "    - $x" ;;
				esac
			done
		fi
		echo "  arch: noarch"
		echo "paths:"
		echo "  - name: lib/apk/packages"
		echo "    files: # 1 items"
		echo "      - name: $name.list"
	} > "$f.dump"
	mkdir -p "$f.root/lib/apk/packages"
	echo "/lib/apk/packages/$name.list" > "$f.root/lib/apk/packages/$name.list"
	[ -n "$rusers" ] && echo "$rusers" > "$f.root/lib/apk/packages/$name.rusers"
	return 0
}

cat > "$work/apk" <<'STUB'
#!/bin/sh
# adbdump <file> | extract --allow-untrusted --destination <dir> <file>
case "$1" in
adbdump) cat "$2.dump" ;;
extract)
	shift
	dest=''
	while [ $# -gt 1 ]; do
		case "$1" in
		--destination) dest=$2; shift 2 ;;
		--allow-untrusted) shift ;;
		*) exit 2 ;;
		esac
	done
	[ -n "$dest" ] && [ -d "$1.root" ] || exit 1
	cp -R "$1.root/." "$dest/" ;;
*) exit 2 ;;
esac
STUB
chmod 0755 "$work/apk"

run() {
	fmt=$1 dir=$2
	printf '%s\n' "$3" | APK="$work/apk" sh "$here/check-packages.sh" "$dir" "$fmt" > "$work/out" 2>&1
}

EXPECT='burrow=libc curl ip
burrow:users=burrowtun:burrowtun
burrow-adguard=libc burrow ip-full
burrow-adguard:conflicts=trusttunnel
burrow-proton=libc burrow'

# ── opkg ──
d="$work/opkg-ok"
ipk "$d" burrow 'libc, curl, ip' 'Require-User: burrowtun:burrowtun'
ipk "$d" burrow-adguard 'libc, burrow, ip-full' 'Conflicts: trusttunnel'
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" "$EXPECT"
check 'opkg: users and conflicts as expected pass' $?
grep -q 'burrow: users burrowtun:burrowtun' "$work/out"
check 'opkg: and the users are said' $?

d="$work/opkg-nouser"
ipk "$d" burrow 'libc, curl, ip'
ipk "$d" burrow-adguard 'libc, burrow, ip-full' 'Conflicts: trusttunnel'
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'users: burrow declares' "$work/out" && grep -q -- '-burrowtun:burrowtun' "$work/out"
check 'opkg: a package without the users it must add fails, naming them' $?

d="$work/opkg-extra"
ipk "$d" burrow 'libc, curl, ip' 'Require-User: burrowtun:burrowtun'
ipk "$d" burrow-adguard 'libc, burrow, ip-full' 'Conflicts: trusttunnel'
ipk "$d" burrow-proton 'libc, burrow' 'Require-User: proton=:proton='
run opkg "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'users: burrow-proton declares' "$work/out" && grep -q -- '+proton=:proton=' "$work/out"
check 'opkg: a package adding users it must not fails' $?

d="$work/opkg-noconflict"
ipk "$d" burrow 'libc, curl, ip' 'Require-User: burrowtun:burrowtun'
ipk "$d" burrow-adguard 'libc, burrow, ip-full'
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'conflicts: burrow-adguard declares' "$work/out"
check 'opkg: a package without its conflict fails' $?

d="$work/opkg-wrongconflict"
ipk "$d" burrow 'libc, curl, ip' 'Require-User: burrowtun:burrowtun' 'Conflicts: burrow-legacy'
ipk "$d" burrow-adguard 'libc, burrow, ip-full' 'Conflicts: trusttunnel'
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'conflicts: burrow declares' "$work/out"
check 'opkg: a conflict nobody expects fails' $?

# The format without any users or conflicts lines still works, and then
# no package may declare any.
d="$work/opkg-plain"
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" 'burrow-proton=libc burrow'
check 'opkg: Depends lines alone, nothing declared: pass' $?
d="$work/opkg-plain-user"
ipk "$d" burrow 'libc, curl' 'Require-User: burrowtun:burrowtun'
run opkg "$d" 'burrow=libc curl'
[ $? -ne 0 ]
check 'opkg: Depends lines alone, a package that adds users: fail' $?

# The field as OpenWrt's own helper reads it (`s/^Require-User: *//`, then
# the shell's words): a tab after the colon, or nothing, is still a user.
for sep in "$(printf '\t')" ''; do
	d="$work/opkg-sep"
	rm -rf "$d"
	ipk "$d" burrow-proton 'libc, burrow' "Require-User:${sep}service:service"
	run opkg "$d" 'burrow-proton=libc burrow'
	[ $? -ne 0 ] && grep -q -- '+service:service' "$work/out"
	check "opkg: Require-User:$( [ -n "$sep" ] && echo '<tab>' || echo '<nothing>')service:service is a user, and an unexpected one fails" $?
done

# A users line for a package that is not expected at all is a mistake in
# the expectations.
d="$work/opkg-stray"
ipk "$d" burrow-proton 'libc, burrow'
run opkg "$d" 'burrow-proton=libc burrow
burrow-nord:users=x=:x='
[ $? -eq 2 ]
check 'stdin: users for a package with no Depends line is refused' $?

# ── apk ──
d="$work/apk-ok"
apkpkg "$d" burrow 'libc curl ip' 'burrowtun:burrowtun'
apkpkg "$d" burrow-adguard 'libc burrow ip-full !trusttunnel'
apkpkg "$d" burrow-proton 'libc burrow'
run apk "$d" "$EXPECT"
check 'apk: users and conflicts as expected pass' $?
grep -qx 'burrow-adguard: burrow ip-full libc ' "$work/out"
check 'apk: a conflict is not one of the Depends' $?

d="$work/apk-nouser"
apkpkg "$d" burrow 'libc curl ip'
apkpkg "$d" burrow-adguard 'libc burrow ip-full !trusttunnel'
apkpkg "$d" burrow-proton 'libc burrow'
run apk "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'users: burrow declares' "$work/out"
check 'apk: a package without its .rusers fails' $?

d="$work/apk-noconflict"
apkpkg "$d" burrow 'libc curl ip' 'burrowtun:burrowtun'
apkpkg "$d" burrow-adguard 'libc burrow ip-full'
apkpkg "$d" burrow-proton 'libc burrow'
run apk "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'conflicts: burrow-adguard declares' "$work/out"
check 'apk: a package without its conflict fails' $?

d="$work/apk-broken"
apkpkg "$d" burrow 'libc curl ip' 'burrowtun:burrowtun'
apkpkg "$d" burrow-adguard 'libc burrow ip-full !trusttunnel'
apkpkg "$d" burrow-proton 'libc burrow'
rm -rf "$d/burrow-1.0.0-r1.apk.root"
run apk "$d" "$EXPECT"
[ $? -ne 0 ] && grep -q 'unreadable' "$work/out"
check 'apk: a package whose files cannot be read fails, not "no users"' $?

# ── a versioned dependency ──
# EXTRA_DEPENDS: opkg writes `burrow (>= 0.2.2)` beside the plain `burrow` of
# DEPENDS; apk writes `burrow>=0.2.2` alone. Both read as `burrow>=0.2.2`.
VEXPECT='burrow-adguard=libc burrow>=0.2.2 trusttunnel-client ip-full
burrow-adguard:conflicts=trusttunnel'
runv() {
	fmt=$1 dir=$2
	printf '%s\n' "$3" | APK="$work/apk" sh "$here/check-packages.sh" "$dir" "$fmt" > "$work/out" 2>&1
}
d="$work/opkg-versioned"
ipk "$d" burrow-adguard 'burrow (>= 0.2.2), libc, burrow, trusttunnel-client, ip-full' 'Conflicts: trusttunnel'
runv opkg "$d" "$VEXPECT"
check 'opkg: a versioned dependency beside the plain one reads as one' $?
grep -q 'burrow-adguard: burrow>=0.2.2 ip-full libc trusttunnel-client' "$work/out"
check 'opkg: and is said as such' $?
runv opkg "$d" "$(printf '%s\n' "$VEXPECT" | sed 's/burrow>=0.2.2/burrow>=0.3.0/')"
[ $? -ne 0 ] && grep -q -- '-burrow>=0.3.0' "$work/out" && grep -q -- '+burrow>=0.2.2' "$work/out"
check "opkg: another minimum than the one expected fails, naming both" $?
d="$work/opkg-unversioned"
ipk "$d" burrow-adguard 'libc, burrow, trusttunnel-client, ip-full' 'Conflicts: trusttunnel'
runv opkg "$d" "$VEXPECT"
[ $? -ne 0 ] && grep -q -- '-burrow>=0.2.2' "$work/out"
check 'opkg: the plain dependency alone does not stand for the versioned one' $?
d="$work/apk-versioned"
apkpkg "$d" burrow-adguard 'burrow>=0.2.2 libc trusttunnel-client ip-full !trusttunnel'
runv apk "$d" "$VEXPECT"
check 'apk: the versioned dependency as apk writes it passes' $?
d="$work/apk-conflict-all-versions"
apkpkg "$d" burrow-adguard 'burrow>=0.2.2 !trusttunnel>=0 libc trusttunnel-client ip-full'
runv apk "$d" "$VEXPECT"
check 'apk: a conflict with every version (!name>=0) is a conflict with the package' $?
d="$work/apk-conflict-some-versions"
apkpkg "$d" burrow-adguard 'burrow>=0.2.2 !trusttunnel<2 libc trusttunnel-client ip-full'
runv apk "$d" "$VEXPECT"
[ $? -ne 0 ] && grep -q -- 'trusttunnel<2' "$work/out"
check 'apk: a conflict with some versions only is not that, and is named' $?

[ "$fails" -eq 0 ] && echo "ALL CHECK-PACKAGES TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
