#!/bin/sh
# SPDX-License-Identifier: MIT
# The published feed carries 0.4.1 with apk file names that have no
# architecture. The same version under the names used now would answer 404 to
# every router holding the index from before: the feed is not published unless
# every package of that one can be shown to be at another version.
#
# Usage: check-published-version.sh
set -u
cd "$(dirname "$0")/.." || exit 1
published=0.4.1
# Any line, comments aside, that assigns PKG_VERSION, whatever stands before it.
sets='^([^#]*[^#A-Za-z0-9_])?(define[[:space:]]+PKG_VERSION([[:space:]]|$)|PKG_VERSION[[:space:]]*(:{1,3}|\?|\+|!)?=)'
bad=0
refuse() {
	echo "$mk: $1" >&2
	bad=1
}
for mk in burrow/Makefile luci-app-burrow/Makefile providers/adguard/Makefile providers/airvpn/Makefile \
	providers/mullvad/Makefile providers/nord/Makefile providers/proton/Makefile providers/wireguard/Makefile; do
	lines=$(grep -E "$sets" "$mk")
	case $? in
		0) ;;
		1) refuse 'sets no PKG_VERSION'; continue ;;
		*) refuse 'cannot be read'; continue ;;
	esac
	# One line, in the one spelling the repository uses: nothing else is taken
	# to say which version would be built.
	version=$(printf '%s\n' "$lines" | sed -n 's/^PKG_VERSION:=\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p')
	if [ -z "$version" ] || [ "$lines" != "PKG_VERSION:=$version" ]; then
		refuse 'sets PKG_VERSION in a way this check does not read'
	elif [ "$version" = "$published" ]; then
		refuse "is at $published, which is published already under other file names: publish a new version"
	fi
done
exit "$bad"
