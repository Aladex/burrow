#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of feed-index.sh against a stand-in SDK: its apk (adbdump reads the
# metadata written beside each package; mkndx records how it was called and
# lists what it was given), its ipkg-make-index.sh and its usign. INDEX_SED, a
# sed program, spoils the index that either of the first two has made, and
# INDEX_DROPS (part of a file name) makes them leave that package out.
#
#   sh scripts/test-feed-index.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/feed-index-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
fails=0
check() {
	if [ "$2" = 0 ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		sed 's/^/     | /' "$work/log" 2>/dev/null | tail -5
		fails=$((fails + 1))
	fi
}

sdk="$work/sdk"
mkdir -p "$sdk/staging_dir/host/bin" "$sdk/scripts"
: > "$sdk/key-build"
: > "$sdk/private-key.pem"
cat > "$sdk/staging_dir/host/bin/apk" <<'STUB'
#!/bin/sh
cmd=$1
shift
if [ "$cmd" = adbdump ]; then
	for f in "$@"; do :; done
	cat "$f"
	exit 0
fi
[ "$cmd" = mkndx ] || exit 2
echo "$*" > "$MKNDX_ARGS"
out='' spec=''
while [ $# -gt 0 ]; do
	case "$1" in
	--output) out=$2; shift 2 ;;
	--pkgname-spec) spec=$2; shift 2 ;;
	--root | --keys-dir | --sign) shift 2 ;;
	--allow-untrusted) shift ;;
	*) break ;;
	esac
done
{
	echo "packages: # $# items"
	for f in "$@"; do
		case "$f" in *"${INDEX_DROPS:-no such package}"*) continue ;; esac
		awk '/^  name:/ { print "  - name: " $2 } /^  version:/ { print "    version: " $2 } /^  arch:/ { print "    arch: " $2 }' "$f"
		echo "    file-size: $(stat -c %s "$f")"
	done
	echo "pkgname-spec: ${INDEX_SPEC:-$spec}"
} | sed -e "${INDEX_SED:-}" > "$out"
STUB
cat > "$sdk/scripts/ipkg-make-index.sh" <<'STUB'
#!/bin/sh
[ "$MKHASH" = mkhash ] || exit 1
for f in "$1"/*.ipk; do
	# A package it cannot read leaves the blank line alone, and no failure.
	case "$f" in *"${INDEX_DROPS:-no such package}"*) echo; continue ;; esac
	tar -xzOf "$f" ./control.tar.gz | tar -xzOf - ./control
	echo "Filename: ${f#./}"
	echo "Size: $(stat -c %s "$f")"
	sum=$(sha256sum < "$f")
	echo "SHA256sum: ${sum%% *}"
	echo
done | sed -e "${INDEX_SED:-}"
STUB
cat > "$sdk/staging_dir/host/bin/usign" <<'STUB'
#!/bin/sh
# The "signature" is the hash of what was signed.
while [ $# -gt 0 ]; do
	case "$1" in
	-m) m=$2; shift ;;
	-x) x=$2; shift ;;
	esac
	shift
done
sha256sum < "$m" > "$x"
STUB
chmod +x "$sdk/staging_dir/host/bin/apk" "$sdk/staging_dir/host/bin/usign" "$sdk/scripts/ipkg-make-index.sh"

# apk <file> <name> <version> <arch>
apk() {
	mkdir -p "${1%/*}"
	printf 'info:\n  name: %s\n  version: %s\n  arch: %s\npaths:\n  - name: lib\n' "$2" "$3" "$4" > "$1"
}

# ipk <absolute file> <name> <architecture>
ipk() {
	rm -rf "$work/ipk-build"
	mkdir -p "$work/ipk-build" "${1%/*}"
	printf 'Package: %s\nVersion: 1.0-r1\nArchitecture: %s\n' "$2" "$3" > "$work/ipk-build/control"
	(cd "$work/ipk-build" && tar -czf control.tar.gz ./control && tar -czf "$1" ./control.tar.gz)
}

run() {
	rm -rf "$work/out"
	MKNDX_ARGS="$work/args" timeout 60 sh "$here/feed-index.sh" "$@" > "$work/log" 2>&1
}
# files <directory under the packages directory>
files() { (cd "$work/out/$1" 2>/dev/null && LC_ALL=C ls) | tr '\n' ' '; }

# ── apk ──
bin="$work/apk/bin/packages/x86_64/base"
apk "$bin/burrow-1.0-r1.apk" burrow 1.0-r1 noarch
apk "$bin/other-1.0-r1.apk" other 1.0-r1 noarch
apk "$work/apk/relay/burrow-relay-1.0-r1_mips_24kc.apk" burrow-relay 1.0-r1 mips_24kc
apk "$work/apk/relay/burrow-relay-1.0-r1_x86_64.apk" burrow-relay 1.0-r1 x86_64
run apk "$sdk" "$work/out" "$work/apk/bin" "$work/apk/relay"
check 'apk: the feed is made' $?
[ "$(files apk)" = 'burrow-1.0-r1_noarch.apk burrow-relay-1.0-r1_mips_24kc.apk burrow-relay-1.0-r1_x86_64.apk packages.adb ' ] &&
	[ "$(files .)" = 'apk ' ]
check 'apk: every file is named after its own name, version and architecture' $?
grep -qF -- "--pkgname-spec \${name}-\${version}_\${arch}.apk" "$work/args"
check 'apk: and the index says so, for clients to ask for them by those names' $?
grep -qF -- "--sign $sdk/private-key.pem" "$work/args"
check 'apk: the index is signed with the key of the SDK' $?

# The index against the files: refused() says that the run failed on that
# comparison, named the line it should, and left no signed index behind.
# refused <a line of the difference>
refused() {
	grep -q 'the index does not list exactly its packages' "$work/log" &&
		grep -q -- "^    $1" "$work/log" &&
		[ -z "$(find "$work/out" -name 'packages.adb' -o -name '*.sig' -path '*'"${2:-}"'*' -o -name '*.gz' -path '*'"${2:-}"'*')" ]
}
spoiled_apk() { run apk "$sdk" "$work/out" "$work/apk/bin" "$work/apk/relay"; [ $? -ne 0 ]; }

INDEX_SPEC='${name}-${version}.apk' spoiled_apk && refused '+burrow 1.0-r1 noarch burrow-1.0-r1.apk '
check 'apk: an index naming a file that is not there fails' $?
INDEX_DROPS=mips spoiled_apk && refused '-burrow-relay 1.0-r1 mips_24kc '
check 'apk: a package the index left out fails' $?
# As many entries as files, one of them twice and one not at all.
INDEX_SED='s/mips_24kc/x86_64/' spoiled_apk && refused '-burrow-relay 1.0-r1 mips_24kc '
check 'apk: one package listed twice in the place of another fails' $?
INDEX_SED='s/    version: 1.0-r1/    version: 1.0-r2/' spoiled_apk && refused '+burrow 1.0-r2 '
check 'apk: another version than the file has fails' $?
INDEX_SED='s/    file-size: /    file-size: 9/' spoiled_apk && refused '+burrow 1.0-r1 noarch burrow-1.0-r1_noarch.apk 9'
check 'apk: another size than the file has fails' $?
INDEX_SED='s/^pkgname-spec:.*/  - name: ghost\n&/' spoiled_apk && refused '+ghost '
check 'apk: an entry without a package fails' $?

apk "$work/twice/burrow-relay-1.0-r1.apk" burrow-relay 1.0-r1 x86_64
run apk "$sdk" "$work/out" "$work/apk/relay" "$work/twice"
[ $? -ne 0 ] && grep -q 'two packages' "$work/log"
check 'apk: two packages of one name, version and architecture fail' $?

# ── opkg ──
# The common directory is what every router already has in its feed line, and
# holds only packages independent of the architecture: opkg says a line about
# every build for another one, on every router. The relay has a directory and
# an index of its own for each architecture.
o="$work/opkg/bin/packages/x86_64/base"
r="$work/opkg/relay"
ipk "$o/burrow_1.0-r1_all.ipk" burrow all
ipk "$o/other_1.0-r1_all.ipk" other all
ipk "$r/burrow-relay_1.0-r1_mips_24kc.ipk" burrow-relay mips_24kc
ipk "$r/burrow-relay_1.0-r1_x86_64.ipk" burrow-relay x86_64
run opkg "$sdk" "$work/out" "$work/opkg/bin" "$r"
check 'opkg: the feed is made' $?
[ "$(files .)" = 'opkg opkg-relay ' ]
check 'opkg: the common directory and, beside it, the relay ones' $?
[ "$(files opkg)" = 'Packages Packages.gz Packages.sig burrow_1.0-r1_all.ipk ' ]
check 'opkg: the common directory holds no relay' $?
[ "$(grep -c '^Filename:' "$work/out/opkg/Packages")" -eq 1 ] && ! grep -q relay "$work/out/opkg/Packages"
check 'opkg: and its index names none' $?
[ "$(files opkg-relay)" = 'mips_24kc x86_64 ' ]
check 'opkg: one directory for each architecture that has a build' $?
for arch in mips_24kc x86_64; do
	[ "$(files opkg-relay/$arch)" = "Packages Packages.gz Packages.sig burrow-relay_1.0-r1_$arch.ipk " ] &&
		[ "$(grep '^Filename:' "$work/out/opkg-relay/$arch/Packages")" = "Filename: burrow-relay_1.0-r1_$arch.ipk" ]
	check "opkg: $arch holds and indexes its own build alone" $?
done
for d in opkg opkg-relay/mips_24kc opkg-relay/x86_64; do
	(cd "$work/out/$d" && sha256sum < Packages | cmp -s - Packages.sig && gzip -dc Packages.gz | cmp -s - Packages)
	check "opkg: $d has its index signed and compressed" $?
done

# Every index is compared with its own directory, the common one and those of
# the relay. A second package gives the common one two entries.
ipk "$work/second/burrow-nord_1.0-r1_all.ipk" burrow-nord all
spoiled() { run opkg "$sdk" "$work/out" "$work/opkg/bin" "$work/second" "$r"; [ $? -ne 0 ]; }
run opkg "$sdk" "$work/out" "$work/opkg/bin" "$work/second" "$r" && [ "$(grep -c '^Package:' "$work/out/opkg/Packages")" -eq 2 ]
check 'opkg: a whole index of two packages passes' $?
INDEX_DROPS=nord spoiled && refused '-burrow-nord 1.0-r1 all burrow-nord_1.0-r1_all.ipk ' /opkg/
check 'opkg: a package left out of the common index fails before it is signed' $?
INDEX_DROPS=x86_64 spoiled && refused '-burrow-relay 1.0-r1 x86_64 ' /x86_64/
check 'opkg: and one left out of the index of an architecture' $?
[ -s "$work/out/opkg-relay/mips_24kc/Packages.sig" ] && [ ! -e "$work/out/opkg-relay/x86_64/Packages.gz" ]
check 'opkg: which is the directory the run stopped at' $?
INDEX_SED='/^Package: burrow-nord/,/^$/{H;/^$/{x;p;x}}' spoiled && refused '+burrow-nord ' /opkg/
check 'opkg: a package listed twice fails' $?
INDEX_SED='$a Package: ghost\nVersion: 1\nArchitecture: all\nFilename: ghost.ipk\nSize: 1\nSHA256sum: 00\n' \
	spoiled && refused '+ghost 1 all ghost.ipk 1 00' /opkg/
check 'opkg: an entry without a package fails' $?
for spoil in 's/^Package: burrow-nord/Package: burrow-other/' 's/^Version: 1.0-r1/Version: 1.0-r2/' \
	's/^Architecture: all/Architecture: x86_64/' 's/^Filename: burrow-nord/Filename: elsewhere\/burrow-nord/' \
	's/^Size: /Size: 9/' 's/^SHA256sum: ./SHA256sum: x/' '/^SHA256sum: /d' 's/^Size: .*/&\n&/' '/^$/d'; do
	INDEX_SED=$spoil spoiled && refused '-burrow' /opkg/
	check "opkg: an index spoiled by $spoil fails" $?
done

ipk "$work/foreign/burrow-nord_1.0-r1_x86_64.ipk" burrow-nord x86_64
run opkg "$sdk" "$work/out" "$o" "$work/foreign"
[ $? -ne 0 ] && grep -q 'burrow-nord.* is built for x86_64' "$work/log"
check 'opkg: another package built for one architecture is refused' $?
ipk "$work/independent/burrow-relay_1.0-r1_all.ipk" burrow-relay all
run opkg "$sdk" "$work/out" "$o" "$work/independent"
[ $? -ne 0 ] && grep -q 'burrow-relay.* is built for no one architecture' "$work/log"
check 'opkg: a relay built for no one architecture is refused' $?
ipk "$work/twice.o/burrow-relay_1.0-r1_x86_64.ipk" burrow-relay x86_64
run opkg "$sdk" "$work/out" "$r" "$work/twice.o"
[ $? -ne 0 ] && grep -q 'two packages' "$work/log"
check 'opkg: two packages under one file name fail' $?

run opkg "$sdk" "$work/out" "$work/absent"
[ $? -ne 0 ]
check 'a missing package directory fails' $?
mkdir -p "$work/empty"
run opkg "$sdk" "$work/out" "$work/empty"
[ $? -ne 0 ] && grep -q 'no packages' "$work/log"
check 'a directory without packages fails' $?

for d in opkg opkg-relay/x86_64 apk; do
	rm -rf "$work/out" && mkdir -p "$work/out/$d" && : > "$work/out/$d/left-over"
	case $d in
	apk) set -- apk "$sdk" "$work/out" "$work/apk/bin" ;;
	*) set -- opkg "$sdk" "$work/out" "$o" "$r" ;;
	esac
	MKNDX_ARGS="$work/args" timeout 60 sh "$here/feed-index.sh" "$@" > "$work/log" 2>&1
	[ $? -ne 0 ] && grep -q 'is not empty' "$work/log"
	check "an output with something in $d is refused" $?
done

# Both flavours may be made into one packages directory.
rm -rf "$work/out"
MKNDX_ARGS="$work/args" timeout 60 sh "$here/feed-index.sh" opkg "$sdk" "$work/out" "$o" "$r" > "$work/log" 2>&1 &&
	MKNDX_ARGS="$work/args" timeout 60 sh "$here/feed-index.sh" apk "$sdk" "$work/out" "$work/apk/bin" >> "$work/log" 2>&1 &&
	[ "$(files .)" = 'apk opkg opkg-relay ' ]
check 'the two flavours can be made one after the other' $?

[ "$fails" -eq 0 ] && echo "ALL FEED-INDEX TESTS PASSED" || echo "FAILURES: $fails"
exit "$fails"
