#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests of feeds-update.sh against a stand-in for the SDK's feeds script.
#
#   sh scripts/test-feeds-update.sh
#
# The stand-in keeps the shape of `scripts/feeds update` that matters here:
# a feed it fetches becomes a git checkout with a commit and an index that
# lists packages; a feed it fails to fetch (FAIL_<name> holds how many more
# times it fails, like a 502 that passes) is left as a clone that broke off,
# a directory without a commit, with the empty index the real script writes
# all the same, and the pass exits 1. A directory like that is not a checkout
# it can update: fetching into it fails again.
# NOINDEX_<name> likewise makes the checkout come with an index that lists
# no packages (a scan that broke off).

set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/feeds-update-test.XXXXXX") || exit 1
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

cat > "$work/feeds" <<'STUB'
#!/bin/sh
# update -a | update <name>
[ "$1" = update ] || exit 2
if [ "$2" = -a ]; then set -- packages luci routing; else set -- "$2"; fi
rc=0
for f in "$@"; do
	echo "$f" >> attempts.log
	left=$(cat "fail-$f" 2>/dev/null || echo 0)
	mkdir -p feeds
	if [ "$left" -gt 0 ] || { [ -d "feeds/$f" ] && ! git -C "feeds/$f" rev-parse -q --verify HEAD >/dev/null 2>&1; }; then
		[ "$left" -gt 0 ] && echo $((left - 1)) > "fail-$f"
		mkdir -p "feeds/$f"
		: > "feeds/$f.index"
		rc=1
		continue
	fi
	git init -q "feeds/$f" &&
		git -C "feeds/$f" -c user.name=feeds -c user.email=feeds@example.invalid commit -q --allow-empty -m feed &&
		printf 'Source-Makefile: feeds/%s/one/Makefile\nPackage: one\n' "$f" > "feeds/$f.index"
	bare=$(cat "noindex-$f" 2>/dev/null || echo 0)
	if [ "$bare" -gt 0 ]; then
		echo $((bare - 1)) > "noindex-$f"
		: > "feeds/$f.index"
	fi
done
exit $rc
STUB
chmod +x "$work/feeds"

# run <name> <budget> [FAIL_feed=n ...] -- <required feeds>: a fresh SDK
# directory, the script's exit code in $rc and its output in $out.
run() {
	dir="$work/$1"; budget=$2; shift 2
	mkdir -p "$dir"
	while [ "$1" != -- ]; do
		case "$1" in
			noindex:*) x=${1#noindex:}; echo "${x#*=}" > "$dir/noindex-${x%%=*}" ;;
			*) echo "${1#*=}" > "$dir/fail-${1%%=*}" ;;
		esac
		shift
	done
	shift
	# Each run limited on its own: one that never ends fails its case.
	out=$(cd "$dir" && FEEDS="$work/feeds" FEEDS_PAUSE=${PAUSE:-0} \
		timeout -k 5 $((budget + 20)) sh "$here/feeds-update.sh" "$budget" "$@" 2>&1)
	rc=$?
}
attempts() { grep -c "^$2\$" "$work/$1/attempts.log"; }

run clean 60 -- packages luci
check "every feed comes on the first pass" "$( [ "$rc" = 0 ] && [ "$(attempts clean packages)" = 1 ] && echo 0 || echo 1)"

run blip 60 packages=1 luci=2 -- packages luci
check "a required feed that failed is fetched again until it comes" \
	"$( [ "$rc" = 0 ] && [ "$(attempts blip packages)" = 2 ] && [ "$(attempts blip luci)" = 3 ] && echo 0 || echo 1)"
check "and the log says how many packages each one indexes" \
	"$(printf '%s\n' "$out" | grep -q 'feed luci: 1 packages indexed' && echo 0 || echo 1)"

run other 60 routing=5 -- packages luci
check "a feed the build does not need may fail" \
	"$( [ "$rc" = 0 ] && [ "$(attempts other routing)" = 1 ] && echo 0 || echo 1)"

PAUSE=1 run down 4 luci=99 -- packages luci
check "a feed that never comes fails the step by name within the budget" \
	"$( [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q 'feed luci is missing after' && echo 0 || echo 1)"
check "after a bounded number of attempts" "$( [ "$(attempts down luci)" -le 3 ] && echo 0 || echo 1)"

# An index without a checkout is not a feed: the real script writes one for a
# feed it failed to fetch.
mkdir -p "$work/empty2/feeds"
: > "$work/empty2/feeds/luci.index"
run empty2 60 luci=1 -- luci
check "an empty index left by a failed fetch does not count as the feed" \
	"$( [ "$rc" = 0 ] && [ "$(attempts empty2 luci)" = 2 ] && echo 0 || echo 1)"

run bare 60 noindex:packages=1 -- packages
check "a checkout whose index lists no packages is fetched again" \
	"$( [ "$rc" = 0 ] && [ "$(attempts bare packages)" = 2 ] && echo 0 || echo 1)"

[ "$fails" = 0 ] && echo "ALL FEEDS-UPDATE TESTS PASSED" || echo "$fails FAILED"
[ "$fails" = 0 ]
