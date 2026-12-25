#!/bin/sh
# SPDX-License-Identifier: MIT
# Makes one flavour of the package feed: collects the burrow packages, indexes
# them and signs the index with the key the SDK holds.
#
# Usage: feed-index.sh <opkg|apk> <SDK dir> <packages dir> <package dir>...
#   APK=path/to/apk names apk-tools, by default the SDK's.
#
# Most packages are independent of the architecture; burrow-relay is built once
# for each, and each router installs its own.
#
#   <packages dir>/apk/                 one index for every router, the relay
#                                       included. apk's file names carry no
#                                       architecture, so the files are renamed,
#                                       and the index records the pattern of
#                                       the names to ask for them by.
#   <packages dir>/opkg/                one index for every router, of the
#                                       independent packages only.
#   <packages dir>/opkg-relay/<arch>/   the relay of one architecture, with an
#                                       index of its own. opkg reports every
#                                       build for another architecture it finds
#                                       in an index, on every router, so they
#                                       are not put into one.
#
# Every index is compared with the files it was made from before it is used:
# each file listed exactly once with its name, version, architecture, file name
# and size (for .ipk also its SHA-256; apk's index holds none of the file), and
# nothing else. An index that differs fails the run and is not left signed.
set -eu

[ $# -ge 4 ] || { echo "usage: $0 <opkg|apk> <SDK dir> <out dir> <package dir>..." >&2; exit 2; }
flavor=$1
sdk=$(cd "$2" && pwd)
mkdir -p "$3"
packages=$(cd "$3" && pwd)
shift 3
case "$flavor" in
opkg) ext=ipk ;;
apk) ext=apk ;;
*) echo "unknown flavour: $flavor" >&2; exit 2 ;;
esac
APK=${APK:-$sdk/staging_dir/host/bin/apk}
out=$packages/$flavor
relay=$packages/opkg-relay
for d in "$out" $([ "$flavor" = apk ] || echo "$relay"); do
	[ ! -d "$d" ] || [ -z "$(ls -A "$d")" ] || { echo "$d is not empty" >&2; exit 1; }
done
for d in "$@"; do
	[ -d "$d" ] || { echo "no such directory: $d" >&2; exit 2; }
done

# apk's placeholders, not the shell's.
# shellcheck disable=SC2016
spec='${name}-${version}_${arch}.apk'
# The fields of a package, or of an index entry, as adbdump prints them.
field() {
	awk -v k="  $1:" '/^paths:/ { exit } index($0, k " ") == 1 { print $2; exit }'
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/feed-index.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# The control file of an .ipk, a step at a time: a pipe would hide the first
# one failing.
ipk_control() {
	tar -xzOf "$1" ./control.tar.gz > "$tmp/control.tar.gz"
	tar -xzOf "$tmp/control.tar.gz" ./control
}

# The directory of an .ipk, by what its control file says it is.
ipk_dir() {
	control=$(ipk_control "$1")
	package=$(printf '%s\n' "$control" | sed -n 's/^Package: //p')
	arch=$(printf '%s\n' "$control" | sed -n 's/^Architecture: //p')
	if [ "$package" = burrow-relay ]; then
		case "$arch" in
		'' | all) echo "$package ($1) is built for no one architecture" >&2; return 1 ;;
		esac
		echo "$relay/$arch"
	else
		[ "$arch" = all ] || { echo "$package ($1) is built for $arch: the common index holds independent packages only" >&2; return 1; }
		echo "$out"
	fi
}

found=$(find "$@" -type f -name "*burrow*.$ext" | LC_ALL=C sort)
[ -n "$found" ] || { echo "no packages under $*" >&2; exit 1; }
mkdir -p "$out"
for f in $found; do
	name=${f##*/}
	dir=$out
	if [ "$flavor" = apk ]; then
		meta=$("$APK" adbdump --allow-untrusted "$f")
		name=$(printf '%s\n' "$meta" | field name)-$(printf '%s\n' "$meta" | field version)_$(printf '%s\n' "$meta" | field arch).apk
	else
		dir=$(ipk_dir "$f")
		mkdir -p "$dir"
	fi
	[ ! -e "$dir/$name" ] || { echo "two packages would be $name, one of them $f" >&2; exit 1; }
	cp "$f" "$dir/$name"
done

# The indexes are compared as lists, one line for each package:
#   <name> <version> <architecture> <file name> <size> [<SHA-256>]
# An index can come out short without any command failing: the SDK's
# ipkg-make-index.sh pipes each control file into sed, and a read that fails
# there leaves the entry out.

# same_list <directory> : $tmp/files against $tmp/index.
same_list() {
	LC_ALL=C sort "$tmp/files" > "$tmp/files.sorted"
	LC_ALL=C sort "$tmp/index" > "$tmp/index.sorted"
	diff -u "$tmp/files.sorted" "$tmp/index.sorted" > "$tmp/diff" && return 0
	echo "$1: the index does not list exactly its packages (- files, + index):" >&2
	sed '1,2d; s/^/    /' "$tmp/diff" >&2
	return 1
}

# The .ipk files of the current directory, from the files themselves.
ipk_files() {
	for f in ./*.ipk; do
		control=$(ipk_control "$f")
		package=$(printf '%s\n' "$control" | sed -n 's/^Package: //p')
		version=$(printf '%s\n' "$control" | sed -n 's/^Version: //p')
		arch=$(printf '%s\n' "$control" | sed -n 's/^Architecture: //p')
		size=$(stat -c %s "$f")
		sum=$(sha256sum < "$f")
		echo "$package $version $arch ${f#./} $size ${sum%% *}"
	done
}

# The entries of a Packages file, which blank lines separate. A field that is
# not there exactly once in its entry reads as `?`.
ipk_entries() {
	awk 'BEGIN { RS = ""; FS = "\n"; n = split("Package Version Architecture Filename Size SHA256sum", key, " ") }
		{
			line = ""
			for (k = 1; k <= n; k++) {
				found = 0
				for (i = 1; i <= NF; i++)
					if (index($i, key[k] ": ") == 1) { value = substr($i, length(key[k]) + 3); found++ }
				line = line (k > 1 ? " " : "") (found == 1 ? value : "?")
			}
			print line
		}' "$1"
}

# The .apk files of the current directory, from the files themselves.
apk_files() {
	for f in ./*.apk; do
		meta=$("$APK" adbdump --allow-untrusted "$f")
		name=$(printf '%s\n' "$meta" | field name)
		version=$(printf '%s\n' "$meta" | field version)
		arch=$(printf '%s\n' "$meta" | field arch)
		size=$(stat -c %s "$f")
		echo "$name $version $arch ${f#./} $size"
	done
}

# The entries of an index, from adbdump's text of it. The file name is what a
# client will ask for: the index's own pattern, filled in from the entry.
apk_entries() {
	awk '
		/^pkgname-spec: / { spec = substr($0, length("pkgname-spec: ") + 1) }
		/^  - / { n++ }
		/^  - name: / { name[n] = $3 }
		/^    version: / { version[n] = $2 }
		/^    arch: / { arch[n] = $2 }
		/^    file-size: / { size[n] = $2 }
		function put(s, key, value,   at) {
			at = index(s, key)
			return at ? substr(s, 1, at - 1) value substr(s, at + length(key)) : s
		}
		END {
			for (i = 1; i <= n; i++)
				print name[i], version[i], arch[i], put(put(put(spec, "${name}", name[i]), "${version}", version[i]), "${arch}", arch[i]), size[i]
		}' "$1"
}

# Indexes one directory of .ipk files, checks the index and signs it.
index_ipk() {
	(
		cd "$1"
		PATH="$sdk/staging_dir/host/bin:$PATH" MKHASH=mkhash "$sdk/scripts/ipkg-make-index.sh" . > Packages
		ipk_files > "$tmp/files"
		ipk_entries Packages > "$tmp/index"
		same_list "$1"
		gzip -fk Packages
		"$sdk/staging_dir/host/bin/usign" -S -m Packages -s "$sdk/key-build" -x Packages.sig
	)
}

cd "$out"
if [ "$flavor" = opkg ]; then
	index_ipk "$out"
	arches=0
	for dir in "$relay"/*/; do
		[ -d "$dir" ] || continue
		index_ipk "$dir"
		arches=$((arches + 1))
	done
	echo "opkg-relay feeds: $arches architectures"
else
	"$APK" mkndx --root "$sdk" --keys-dir "$sdk" --allow-untrusted \
		--sign "$sdk/private-key.pem" --pkgname-spec "$spec" --output packages.adb ./*.apk

	# mkndx signs what it writes, so an index that differs is removed again.
	"$APK" adbdump --allow-untrusted packages.adb > "$tmp/adbdump"
	apk_files > "$tmp/files"
	apk_entries "$tmp/adbdump" > "$tmp/index"
	same_list "$out" || { rm -f packages.adb; exit 1; }
fi
echo "$flavor feed: $(find . -type f -name "*.$ext" | wc -l) packages, $(du -sk . | cut -f1) KiB"
