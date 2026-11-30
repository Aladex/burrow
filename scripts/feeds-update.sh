#!/bin/sh
# SPDX-License-Identifier: MIT
# Fetch an OpenWrt SDK's feeds, and fail by name unless the ones the build
# needs came. Run from the SDK directory:
#
#   sh feeds-update.sh <budget in seconds> <required feed>...
#
# git.openwrt.org answers 502 now and then, and `feeds update -a` then goes
# on without that feed: it even writes an empty index for it, so the build
# fails much later, on a missing package. So after the one pass over every
# feed, each required feed is checked: it is there when its checkout has a
# commit and its index lists packages. One that is not is fetched again on its
# own, after a pause that doubles (FEEDS_PAUSE, default 15 s), until it is
# there or the budget is spent; every attempt, the first pass included, is cut
# off where the budget ends. Feeds the build does not need may fail: nothing
# is built from them. FEEDS names the feeds script (default ./scripts/feeds).

set -u
[ "$#" -ge 2 ] || { echo "usage: $0 <budget in seconds> <required feed>..." >&2; exit 2; }
budget=$1
shift
feeds=${FEEDS:-./scripts/feeds}
pause=${FEEDS_PAUSE:-15}
end=$(( $(date +%s) + budget ))

left() { echo $(( end - $(date +%s) )); }

# The feed's own checkout (not a repository above it), with a commit, and an
# index that lists packages.
present() {
	[ -e "feeds/$1/.git" ] && git -C "feeds/$1" rev-parse -q --verify HEAD >/dev/null 2>&1 &&
		grep -q '^Source-Makefile:' "feeds/$1.index" 2>/dev/null
}

t=$(left)
timeout "$t" "$feeds" update -a
rc=$?
[ "$rc" = 0 ] || echo "feeds update -a ended with $rc; checking the feeds the build needs"

for f in "$@"; do
	n=1
	while ! present "$f"; do
		t=$(left)
		if [ "$t" -le "$pause" ]; then
			echo "feed $f is missing after $n attempt(s): not fetched within ${budget}s" >&2
			exit 1
		fi
		echo "feed $f is missing; attempt $((n + 1)) in ${pause}s"
		sleep "$pause"
		pause=$((pause * 2))
		n=$((n + 1))
		# A clone that broke off can leave a checkout git refuses to update:
		# start that feed over.
		rm -rf "feeds/$f" "feeds/$f.tmp" "feeds/$f.index" "feeds/$f.targetindex"
		t=$(left)
		timeout "$t" "$feeds" update "$f" || echo "feeds update $f ended with $?"
	done
	echo "feed $f: $(grep -c '^Source-Makefile:' "feeds/$f.index") packages indexed"
done
exit 0
