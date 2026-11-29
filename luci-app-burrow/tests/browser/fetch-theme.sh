#!/bin/sh
# SPDX-License-Identifier: MIT
# Fetch the LuCI bootstrap theme's stylesheets the screenshots are taken with:
# the theme of an OpenWrt release, at the LuCI commit that release pins in its
# feeds.conf.default (LuCI itself has no release tags). The files land next to
# this script and are not committed (.gitignore): they are the theme's, and a
# router runs whatever its release ships.
#
# Usage: sh fetch-theme.sh            (OpenWrt v24.10.8)
#        OPENWRT_RELEASE=v24.10.9 sh fetch-theme.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
release=${OPENWRT_RELEASE:-v24.10.8}
# The LuCI commit v24.10.8 pins; checked against the release below.
expect=cac97ed67cfbcad90db49f5f3b1245c2c4cbfae5

pin=$(curl -sfL "https://raw.githubusercontent.com/openwrt/openwrt/$release/feeds.conf.default" |
	sed -n 's/^src-git luci [^ ]*\^\([0-9a-f]\{40\}\)$/\1/p')
[ -n "$pin" ] || { echo "no luci pin in $release's feeds.conf.default" >&2; exit 1; }
if [ "$release" = v24.10.8 ] && [ "$pin" != "$expect" ]; then
	echo "$release pins luci $pin, not $expect" >&2
	exit 1
fi

base="https://raw.githubusercontent.com/openwrt/luci/$pin/themes/luci-theme-bootstrap/htdocs/luci-static/bootstrap"
for f in cascade.css mobile.css; do
	curl -sfL -o "$here/$f.tmp" "$base/$f"
	mv "$here/$f.tmp" "$here/$f"
done
printf '%s %s\n' "$release" "$pin" > "$here/theme.version"
echo "fetched luci-theme-bootstrap from $release (luci $pin)"
