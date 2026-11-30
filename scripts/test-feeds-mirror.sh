#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of feeds-mirror.sh against the feeds of real SDKs (fixtures/):
#
#   sh scripts/test-feeds-mirror.sh

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/feeds-mirror-test.XXXXXX") || exit 1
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
# Each line's name and everything after its URL's ".git": what must not
# change.
pins() { sed -E 's#^(src-[a-z-]+ [^ ]+) [^ ]*\.git#\1 #' "$1"; }

for rel in 24.10 25.12 snapshots; do
	conf="$work/feeds.conf.default.$rel"
	cp "$here/fixtures/feeds.conf.default.$rel" "$conf"
	out=$(timeout -k 5 30 sh "$here/feeds-mirror.sh" "$conf" 2>&1)
	rc=$?
	check "$rel: every feed is mirrored" \
		"$( [ "$rc" = 0 ] && ! grep -q 'git\.openwrt\.org' "$conf" && echo 0 || echo 1)"
	check "$rel: each to its own repository under github.com/openwrt" \
		"$(awk '{ split($3, u, /[;^]/); n = u[1]; sub(/.*\//, "", n); sub(/\.git$/, "", n);
			want = ($2 == "base") ? "openwrt" : $2
			if (u[1] != "https://github.com/openwrt/" want ".git") bad = 1 }
			END { print bad ? 1 : 0 }' "$conf")"
	check "$rel: every pin stays as the SDK has it" \
		"$( [ "$(pins "$conf")" = "$(pins "$here/fixtures/feeds.conf.default.$rel")" ] && echo 0 || echo 1)"
	check "$rel: and the log lists the feeds it fetches" \
		"$(printf '%s\n' "$out" | grep -q 'src-git luci https://github.com/openwrt/luci.git' && echo 0 || echo 1)"
done

# A feed this script does not know: the step fails, naming it, and the file
# is left as it was.
conf="$work/feeds.conf.default.new"
cp "$here/fixtures/feeds.conf.default.24.10" "$conf"
echo 'src-git kmods https://git.openwrt.org/feed/kmods.git;openwrt-24.10' >> "$conf"
cp "$conf" "$work/before"
out=$(timeout -k 5 30 sh "$here/feeds-mirror.sh" "$conf" 2>&1)
rc=$?
check "a git.openwrt.org feed with no mirror known fails the step by name" \
	"$( [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q 'src-git kmods https://git.openwrt.org/feed/kmods.git' && echo 0 || echo 1)"
check "and changes nothing" "$(cmp -s "$conf" "$work/before" && echo 0 || echo 1)"

# Only the whole URL: a repository whose name merely starts like a known one
# is not one of them.
conf="$work/feeds.conf.default.prefix"
echo 'src-git pk https://git.openwrt.org/feed/packages.git.old^abc' > "$conf"
timeout -k 5 30 sh "$here/feeds-mirror.sh" "$conf" >/dev/null 2>&1
check "a URL that only starts like a known one is not mirrored" "$( [ "$?" = 1 ] && echo 0 || echo 1)"

# A commented-out feed is not fetched, so it is left alone.
conf="$work/feeds.conf.default.comment"
cp "$here/fixtures/feeds.conf.default.24.10" "$conf"
echo '#src-git old https://git.openwrt.org/feed/old.git' >> "$conf"
timeout -k 5 30 sh "$here/feeds-mirror.sh" "$conf" >/dev/null 2>&1
check "a commented-out feed is left as it is" \
	"$( [ "$?" = 0 ] && grep -q '^#src-git old https://git.openwrt.org/feed/old.git$' "$conf" && echo 0 || echo 1)"

# A commented-out known feed is left byte for byte as well: only the feeds
# that are fetched are rewritten.
conf="$work/feeds.conf.default.known-comment"
cp "$here/fixtures/feeds.conf.default.24.10" "$conf"
printf '%s\n' '# src-git packages https://git.openwrt.org/feed/packages.git;openwrt-23.05' \
	'	#src-git luci https://git.openwrt.org/project/luci.git' >> "$conf"
tail -n 2 "$conf" > "$work/comments-before"
timeout -k 5 30 sh "$here/feeds-mirror.sh" "$conf" >/dev/null 2>&1
rc=$?
tail -n 2 "$conf" > "$work/comments-after"
check "a commented-out known feed is left byte for byte" \
	"$( [ "$rc" = 0 ] && cmp -s "$work/comments-before" "$work/comments-after" &&
		grep -q '^src-git packages https://github.com/openwrt/packages.git' "$conf" && echo 0 || echo 1)"

[ "$fails" = 0 ] && echo "ALL FEEDS-MIRROR TESTS PASSED" || echo "$fails FAILED"
[ "$fails" = 0 ]
