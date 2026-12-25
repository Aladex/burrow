#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds burrow-relay once for every build named in relay/architectures.
#
# Usage: relay-binaries.sh <out dir>
#   writes <out dir>/<build>/burrow-relay and <out dir>/SHA256SUMS.
#
# The packages of both feeds are made from these files, so the Go toolchain is
# pinned to one patch release and nothing of the caller's Go settings applies.
set -eu

GO_VERSION=go1.26.12

here=$(cd "$(dirname "$0")" && pwd)
relay=$here/../relay
[ $# -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <out dir>" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
rm -f "$out/SHA256SUMS"

builds=$(sh "$here/relay-arches.sh" builds)
printf '%s\n' "$builds" | while read -r build goarch settings; do
	echo "== $build"
	# shellcheck disable=SC2086 # the settings are NAME=value words
	env -u GOARM -u GOARM64 -u GOMIPS -u GOMIPS64 -u GOAMD64 -u GO386 -u GORISCV64 \
		GOTOOLCHAIN="$GO_VERSION" GOENV=off GOFLAGS= GOEXPERIMENT= \
		GOOS=linux GOARCH="$goarch" $settings \
		OUT="$out/$build/burrow-relay" sh "$relay/build.sh"
	made=$(go version "$out/$build/burrow-relay")
	case "$made" in
	*": $GO_VERSION") ;;
	*) echo "not built by $GO_VERSION: $made" >&2; exit 1 ;;
	esac
done

(cd "$out" && printf '%s\n' "$builds" | while read -r build _; do
	sha256sum "$build/burrow-relay"
done > SHA256SUMS)
cat "$out/SHA256SUMS"
