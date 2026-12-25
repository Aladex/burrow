#!/bin/sh
# SPDX-License-Identifier: MIT
# Packages the prebuilt burrow-relay binaries with an OpenWrt SDK, one package
# for every architecture that has a build in relay/architectures.
#
# Usage: relay-packages.sh <SDK dir> <binaries dir> <out dir>
#   <SDK dir>       a configured SDK with relay/ copied to package/burrow-relay;
#                   any SDK will do, nothing is compiled
#   <binaries dir>  as relay-binaries.sh writes it
#   <out dir>       receives the packages, the architecture in each file name
#   APK=path/to/apk names apk-tools, by default the SDK's.
#
# The SDK must ship each binary exactly as built (stripping it again would break
# it, or at least make it differ from what was tested), so the file inside every
# package is compared with the one that went in.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 3 ] || { echo "usage: $0 <SDK dir> <binaries dir> <out dir>" >&2; exit 2; }
sdk=$(cd "$1" && pwd)
bins=$(cd "$2" && pwd)
mkdir -p "$3"
out=$(cd "$3" && pwd)
APK=${APK:-$sdk/staging_dir/host/bin/apk}

for f in "$out"/burrow-relay[_-]*; do
	[ ! -e "$f" ] || { echo "$out already holds relay packages" >&2; exit 1; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/relay-packages.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# Read before the loop: a `for` over a command substitution takes a list that
# failed, broke off or came out empty for that much work and no more.
arches=$(sh "$here/relay-arches.sh" supported) || { echo "cannot list the architectures" >&2; exit 1; }
[ -n "$arches" ] || { echo "no architecture has a build" >&2; exit 1; }

for arch in $arches; do
	build=$(sh "$here/relay-arches.sh" build-of "$arch")
	build=${build%% *}
	want=$(sha256sum "$bins/$build/burrow-relay")
	want=${want%% *}

	if ! make -C "$sdk" package/burrow-relay/compile NO_DEPS=1 \
		RELAY_ARCH="$arch" RELAY_BIN_DIR="$bins" > "$tmp/make.log" 2>&1; then
		tail -n 40 "$tmp/make.log" >&2
		echo "$arch: the package build failed" >&2
		exit 1
	fi

	# The SDK removes a package's earlier files before making a new one, so
	# each is moved away before the next architecture is built.
	made=$(find "$sdk/bin/packages" -type f \( -name 'burrow-relay_*.ipk' -o -name 'burrow-relay-*.apk' \))
	n=$(printf '%s\n' "$made" | grep -c . || :)
	[ "$n" -eq 1 ] || { echo "$arch: the SDK made $n packages" >&2; exit 1; }

	mkdir "$tmp/$arch"
	case "$made" in
	*.ipk)
		tar -xzOf "$made" ./data.tar.gz | tar -xzf - -C "$tmp/$arch"
		name=${made##*/}
		is=${name#*_*_}
		is=${is%.ipk}
		;;
	*)
		"$APK" extract --allow-untrusted --destination "$tmp/$arch" "$made" > /dev/null
		is=$("$APK" adbdump --allow-untrusted "$made" | awk '/^paths:/ { exit } /^  arch: / { print $2; exit }')
		# apk file names carry no architecture.
		name=${made##*/}
		name=${name%.apk}_$arch.apk
		;;
	esac
	[ "$is" = "$arch" ] || { echo "$arch: the SDK made a package for another architecture: $is" >&2; exit 1; }
	file=$tmp/$arch/usr/libexec/burrow-relay
	got=$(sha256sum "$file")
	[ "${got%% *}" = "$want" ] || { echo "$arch: the binary in the package is not the one that was built" >&2; exit 1; }
	[ "$(stat -c %a "$file")" = 755 ] || { echo "$arch: the binary is not executable by everyone (mode $(stat -c %a "$file"))" >&2; exit 1; }
	mv "$made" "$out/$name"
	echo "$name $build ${want}"
done
