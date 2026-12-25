#!/bin/sh
# SPDX-License-Identifier: MIT
# Reads relay/architectures, the table of which Go build of burrow-relay goes
# into the package of each OpenWrt package architecture.
#
# Usage: relay-arches.sh [-t <table>] <command>
#   builds           each build once: "<build> <GOARCH> [GO...=value ...]"
#   supported        the architectures that have a build, one per line
#   build-of <arch>  the build of one architecture, as "builds" prints it
#   check            stdin: the architectures a release publishes, as its
#                    packages/ directory listing or one name per line; fails
#                    when the table does not name one of them
#
# The whole table is validated first, whatever the command.
set -u

here=$(cd "$(dirname "$0")" && pwd)
table=$here/../relay/architectures
if [ "${1:-}" = "-t" ]; then
	table=${2:-}
	shift 2
fi
cmd=${1:-}

[ -r "$table" ] || { echo "no architecture table at $table" >&2; exit 2; }

awk '
	function bad(m) { print "relay architectures: " m > "/dev/stderr"; failed = 1 }
	/^[[:space:]]*(#|$)/ { next }
	{
		rows++
		if ($1 in seen) bad($1 " is named twice")
		seen[$1] = 1
		if ($2 == "none") {
			if (NF < 3) bad($1 " has no reason for having no build")
			next
		}
		if (NF < 3) { bad($1 " has no GOARCH"); next }
		def = $3
		for (i = 4; i <= NF; i++) {
			if ($i !~ /^GO[A-Z0-9]+=[a-z0-9.,]+$/) bad($1 " has the setting " $i ", which is not GO...=value")
			def = def " " $i
		}
		if ($2 !~ /^[a-z0-9-]+$/) bad($1 " has the build name " $2)
		if (($2 in defs) && defs[$2] != def) bad("build \047" $2 "\047 is defined in two ways")
		defs[$2] = def
	}
	END {
		if (!rows) bad("the table names no architecture")
		exit failed
	}
' "$table" || exit 2

# A row as "<build> <GOARCH> ..." with single spaces.
rows='!/^[[:space:]]*(#|$)/ && $2 != "none" { arch = $1; $1 = ""; sub(/^ /, ""); '

case "$cmd" in
builds)
	awk "$rows"' print }' "$table" | LC_ALL=C sort -u
	;;
supported)
	awk "$rows"' print arch }' "$table" | LC_ALL=C sort
	;;
build-of)
	arch=${2:-}
	awk -v a="$arch" '
		!/^[[:space:]]*(#|$)/ && $1 == a {
			found = 1
			none = $2 == "none"
			$1 = ""; sub(/^ /, "")
			if (none) { sub(/^none /, ""); print a " is not built: " $0 > "/dev/stderr"; exit 1 }
			print
			exit 0
		}
		END { if (!found) { print a " is not named in the architecture table" > "/dev/stderr"; exit 1 } }
	' "$table"
	;;
check)
	input=$(cat)
	# A directory listing links each architecture as "name/". Anything else is
	# taken as names, one per line, so that an error page names nothing.
	published=$(printf '%s\n' "$input" | grep -oE 'href="[A-Za-z0-9_.+-]+/"' | sed 's/^href="//; s#/"$##' | grep -v '^\.\.$')
	[ -n "$published" ] || published=$(printf '%s\n' "$input" | grep -xE '[a-z0-9]+_[A-Za-z0-9_.+-]+')
	if [ -z "$published" ]; then
		echo "relay architectures: no architectures in the published list" >&2
		exit 1
	fi
	fail=0
	for arch in $published; do
		row=$(awk -v a="$arch" '!/^[[:space:]]*(#|$)/ && $1 == a { print; exit }' "$table")
		if [ -z "$row" ]; then
			echo "published but not named in the architecture table: $arch" >&2
			fail=1
			continue
		fi
		case "$row" in
		*[[:space:]]none[[:space:]]*) echo "no relay for $(printf '%s\n' "$row" | sed 's/[[:space:]]\{1,\}none[[:space:]]\{1,\}/: /')" ;;
		esac
	done
	[ "$fail" -eq 0 ] && echo "every published architecture is named in the table"
	exit "$fail"
	;;
*)
	echo "usage: $0 [-t <table>] builds|supported|build-of <arch>|check" >&2
	exit 2
	;;
esac
