#!/bin/sh
# SPDX-License-Identifier: MIT
# A tag names the version every package carries: v0.1.0 releases only packages
# whose Makefiles say PKG_VERSION:=0.1.0. The release and the feed both hold a
# tag to this.
#
# Usage: check-tag-version.sh <tag>
set -u
[ $# -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <tag>" >&2; exit 2; }
cd "$(dirname "$0")/.." || exit 1
want=${1#v}
bad=0
for mk in burrow/Makefile providers/*/Makefile luci-app-burrow/Makefile relay/Makefile; do
	have=$(sed -n 's/^PKG_VERSION:=//p' "$mk")
	if [ "$have" != "$want" ]; then
		echo "$mk has PKG_VERSION $have, the tag says $want" >&2
		bad=1
	fi
done
# A package that needs a newer core than the one released with it (its
# CORE_MIN_VERSION) could not be installed from that release.
core=$(sed -n 's/^PKG_VERSION:=//p' burrow/Makefile)
for mk in providers/*/Makefile luci-app-burrow/Makefile relay/Makefile; do
	min=$(sed -n 's/^CORE_MIN_VERSION:=//p' "$mk")
	[ -n "$min" ] || continue
	if [ "$(printf '%s\n%s\n' "$min" "$core" | sort -V | head -n 1)" != "$min" ]; then
		echo "$mk needs the core at $min or later, the release's core is $core" >&2
		bad=1
	fi
done
exit "$bad"
