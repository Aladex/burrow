#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build or check burrow-relay.
#
#   ./build.sh                     release binary ./burrow-relay (or $OUT)
#   ./build.sh test [flags] ./...  run the tests
#   ./build.sh vet ./...           run go vet
#
# GOOS, GOARCH, GOARM and GOMIPS select the target as usual.
#
# The upstream transport library lacks two methods on plain Linux, so it does
# not compile there. The missing file is added with -overlay and the dependency
# itself stays unmodified. The go tool refuses to overlay files inside the
# module cache, so the work happens in a throwaway copy of this directory with
# the dependencies vendored into it. No upstream code is kept in this
# repository. Because go runs in that copy, give output files absolute paths.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${OUT:-$here/burrow-relay}
case $out in
/*) ;;
*) out=$PWD/$out ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

mkdir "$tmp/src"
cp -R "$here/." "$tmp/src/"
cd "$tmp/src"
rm -rf vendor burrow-relay
go mod vendor

printf '{"Replace":{"%s":"%s"}}\n' \
	"$tmp/src/vendor/golang.zx2c4.com/wireguard/conn/boundif_linux.go" \
	"$tmp/src/_overlay/boundif_linux.go" >"$tmp/overlay.json"

if [ $# -gt 0 ]; then
	sub=$1
	shift
	go "$sub" -mod=vendor -overlay="$tmp/overlay.json" "$@"
else
	CGO_ENABLED=0 go build -mod=vendor -overlay="$tmp/overlay.json" \
		-trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
		-o "$out" .
fi
