#!/bin/sh
# SPDX-License-Identifier: MIT
# The guard tables burrow renders (tables.uc) must load with the nft of
# every supported OpenWrt release, not only with the one the namespace
# suite runs: nft evaluates a table before the kernel sees it, and an older
# nft refuses spellings a newer one takes. Each table is loaded twice (the
# second load replaces the first, as a new epoch does) into a network
# namespace of its own, by each nft command given.
#
#   NFT_LIST="nft /path/to/openwrt-24.10/nft ..." UCODE=... [UCODE_EXTRA_L=...] sh tables.sh
#
# As root, or as a user allowed an unprivileged user namespace.

here=$(cd "$(dirname "$0")" && pwd)
LIB="$here/../../files/usr/share/ucode"
MOCKS="$here/../mocks"
UCODE="${UCODE:-ucode}"
NFT_LIST="${NFT_LIST:-nft}"
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT INT TERM
if [ -n "${UCODE_EXTRA_L:-}" ]; then
	"$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -L "$UCODE_EXTRA_L" -D dir="$W" "$here/tables.uc" || exit 1
else
	"$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -D dir="$W" "$here/tables.uc" || exit 1
fi
if [ "$(id -u)" = 0 ]; then NS="unshare -n"; else NS="unshare -rn"; fi
fails=0
for nft in $NFT_LIST; do
	v=$($nft --version 2>&1 | head -1)
	for t in "$W"/*.nft; do
		name=${t##*/}
		out=$($NS sh -c '"$1" -f "$2" && "$1" -f "$2" && "$1" list table inet burrow >/dev/null' sh "$nft" "$t" 2>&1)
		if [ $? = 0 ]; then
			echo "ok   $v loads ${name%.nft}"
		else
			echo "FAIL $v loads ${name%.nft}"
			echo "$out" | head -5 | sed 's/^/       - /'
			fails=$((fails + 1))
		fi
	done
done
[ "$fails" = 0 ] && echo "ALL TABLES LOAD" || echo "FAILURES: $fails"
[ "$fails" = 0 ]
