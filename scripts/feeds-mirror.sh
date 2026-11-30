#!/bin/sh
# SPDX-License-Identifier: MIT
# Point an OpenWrt SDK's feeds at their official GitHub mirrors:
#
#   sh feeds-mirror.sh <the SDK's feeds.conf.default>
#
# git.openwrt.org is where the SDK fetches its feeds from, and on a bad day it
# takes minutes per clone or answers 502. The same repositories are mirrored
# under github.com/openwrt with the same commits, so each git.openwrt.org URL
# is swapped for its mirror and everything after the URL, the `;branch` or
# `^commit` pin, stays exactly as the SDK has it. A git.openwrt.org URL this
# script does not know (a feed added later) fails the step by name, rather
# than being fetched from the slow server unnoticed. Commented-out lines are
# left alone. The file is only replaced when every URL was mirrored.

set -eu
[ "$#" = 1 ] && [ -f "$1" ] || { echo "usage: $0 <feeds.conf.default>" >&2; exit 2; }
conf=$1
tmp="$conf.mirror.$$"
trap 'rm -f "$tmp"' EXIT

# A URL is swapped only whole: followed by its pin, a space or the end. Lines
# that are comments are not touched at all.
end='([;^[:space:]]|$)'
sed -E -e "/^[[:space:]]*#/!s#https://git\\.openwrt\\.org/openwrt/openwrt\\.git$end#https://github.com/openwrt/openwrt.git\\1#" \
	-e "/^[[:space:]]*#/!s#https://git\\.openwrt\\.org/feed/packages\\.git$end#https://github.com/openwrt/packages.git\\1#" \
	-e "/^[[:space:]]*#/!s#https://git\\.openwrt\\.org/project/luci\\.git$end#https://github.com/openwrt/luci.git\\1#" \
	-e "/^[[:space:]]*#/!s#https://git\\.openwrt\\.org/feed/routing\\.git$end#https://github.com/openwrt/routing.git\\1#" \
	-e "/^[[:space:]]*#/!s#https://git\\.openwrt\\.org/feed/telephony\\.git$end#https://github.com/openwrt/telephony.git\\1#" \
	"$conf" > "$tmp"

left=$(grep -v '^[[:space:]]*#' "$tmp" | grep 'git\.openwrt\.org' || true)
if [ -n "$left" ]; then
	echo "feeds still on git.openwrt.org, with no mirror known here:" >&2
	printf '  %s\n' "$left" >&2
	exit 1
fi
mv "$tmp" "$conf"
trap - EXIT
echo "feeds, from their GitHub mirrors:"
grep -v '^[[:space:]]*#' "$conf" | grep . | sed 's/^/  /'
