#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of relay-arches.sh and of the table it reads, relay/architectures.
#
#   sh scripts/test-relay-arches.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/relay-arches-test.XXXXXX") || exit 1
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
arches() { sh "$here/relay-arches.sh" "$@" > "$work/out" 2>&1; }

# Every package architecture OpenWrt 24.10 and 25.12 publish packages for
# (downloads.openwrt.org/releases/<version>/packages/). The workflows check the
# live list; this one keeps the table from losing a row unnoticed.
PUBLISHED='aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic
arm_arm1176jzf-s_vfp arm_arm926ej-s arm_cortex-a15_neon-vfpv4 arm_cortex-a5_vfpv4
arm_cortex-a7 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a8_vfpv3
arm_cortex-a9 arm_cortex-a9_neon arm_cortex-a9_vfpv3-d16 arm_fa526 arm_xscale
armeb_xscale i386_pentium-mmx i386_pentium4 loongarch64_generic mips64_mips64r2
mips64_octeonplus mips64el_mips64r2 mips_24kc mips_4kec mips_mips32 mipsel_24kc
mipsel_24kc_24kf mipsel_74kc mipsel_mips32 powerpc64_e5500 powerpc_464fp
powerpc_8548 riscv64_generic riscv64_riscv64 x86_64'

# ── the table ──
printf '%s\n' $PUBLISHED | arches check
check 'table: names every published architecture' $?

# What a wrong row costs is a binary that dies on the router, so the rows where
# the choice is not the obvious one are stated here a second time.
want() {
	arches build-of "$1" && [ "$(cat "$work/out")" = "$2" ]
	check "table: $1 is built as '$2'" $?
}
want arm_arm926ej-s 'armv5 arm GOARM=5'
want arm_xscale 'armv5 arm GOARM=5'
want arm_arm1176jzf-s_vfp 'armv6 arm GOARM=6'
want arm_cortex-a7_neon-vfpv4 'armv7 arm GOARM=7'
want arm_cortex-a9_vfpv3-d16 'armv7 arm GOARM=7'
# No FPU: OpenWrt builds these two soft-float.
want arm_cortex-a7 'armv7-softfloat arm GOARM=7,softfloat'
want arm_cortex-a9 'armv7-softfloat arm GOARM=7,softfloat'
want i386_pentium-mmx '386-softfloat 386 GO386=softfloat'
want i386_pentium4 '386-sse2 386 GO386=sse2'
want mips_24kc 'mips-softfloat mips GOMIPS=softfloat'
want mips_mips32 'mips-softfloat mips GOMIPS=softfloat'
want mipsel_24kc 'mipsle-softfloat mipsle GOMIPS=softfloat'
want mips64_octeonplus 'mips64-softfloat mips64 GOMIPS64=softfloat'
want mips64el_mips64r2 'mips64le-softfloat mips64le GOMIPS64=softfloat'
want aarch64_cortex-a53 'arm64 arm64 GOARM64=v8.0'
want x86_64 'amd64 amd64 GOAMD64=v1'

# Go has no port, or needs a newer CPU: no build, and the reason is given.
for a in arm_fa526 armeb_xscale powerpc_464fp powerpc_8548 powerpc64_e5500; do
	arches build-of "$a"
	[ $? -eq 1 ] && grep -q "^$a is not built: ." "$work/out"
	check "table: $a has no build and says why" $?
done

arches supported
check 'table: supported lists' $?
[ "$(grep -c . "$work/out")" -eq 32 ] && ! grep -qE 'fa526|armeb|powerpc' "$work/out"
check 'table: 32 architectures have a build, none of the unsupported ones' $?
arches builds
[ "$(grep -c . "$work/out")" -eq 14 ] && [ "$(cut -d' ' -f1 "$work/out" | sort -u | grep -c .)" -eq 14 ]
check 'table: 14 builds, each named once' $?

# ── the script, against tables of its own ──
table() { printf '%s\n' "$@" > "$work/table"; }
rejected() {
	arches -t "$work/table" supported
	[ $? -eq 2 ] && grep -q -- "$2" "$work/out"
	check "$1" $?
}
table 'a_one one arm GOARM=5' 'a_one two arm GOARM=7'
rejected 'an architecture named twice is refused' 'a_one is named twice'
table 'a_one v arm GOARM=5' 'a_two v arm GOARM=7'
rejected 'one build name with two definitions is refused' "build 'v' is defined in two ways"
table 'a_one none'
rejected 'no build without a reason is refused' 'a_one has no reason'
table 'a_one v'
rejected 'a build without GOARCH is refused' 'a_one has no GOARCH'
table 'a_one v arm GOARM=$(id)'
rejected 'a setting that is not NAME=value is refused' 'a_one has the setting'
table 'a_one v arm PATH=x'
rejected 'a setting other than GO... is refused' 'a_one has the setting'
table '# only a comment' ''
rejected 'an empty table is refused' 'names no architecture'
arches -t "$work/absent" supported
[ $? -eq 2 ]
check 'a missing table is refused' $?

table 'mips_24kc m mips GOMIPS=softfloat' 'x86_64 amd64 amd64' 'powerpc_8548 none no Go port'

# ── check: a release's list against the table ──
listing() { for a in "$@"; do printf '<a href="%s/">%s/</a>\n' "$a" "$a"; done; }
{ echo '<a href="../">../</a>'; listing mips_24kc x86_64 powerpc_8548; } | arches -t "$work/table" check
check 'check: a listing of named architectures passes' $?
grep -q 'powerpc_8548' "$work/out"
check 'check: and says which of them have no build' $?
listing mips_24kc sparc_v9 x86_64 | arches -t "$work/table" check
[ $? -eq 1 ] && grep -q 'sparc_v9' "$work/out" && ! grep -q 'mips_24kc.*not named' "$work/out"
check 'check: an architecture the table does not name fails, by name' $?
printf '' | arches -t "$work/table" check
[ $? -eq 1 ] && grep -q 'no architectures' "$work/out"
check 'check: an empty list fails' $?
echo '<html><body>502 Bad Gateway</body></html>' | arches -t "$work/table" check
[ $? -eq 1 ] && grep -q 'no architectures' "$work/out"
check 'check: an error page fails' $?

[ "$fails" -eq 0 ] && echo "ALL RELAY-ARCHES TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
