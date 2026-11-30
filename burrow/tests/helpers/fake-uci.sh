#!/bin/sh
# SPDX-License-Identifier: MIT
# A stand-in for the uci CLI over one key=value file, for the migration
# tests: `get`, `set`, `delete`, `show`, `changes`, `commit` and `revert`,
# which is all the migration uses.
#
# Like uci, it stages: `set` and `delete` change a copy of the file
# ($FAKE_UCI_DB.stage), `get`, `show` and `changes` read that copy, `commit`
# writes it to $FAKE_UCI_DB and `revert` drops it. The config the backend
# reads through its own cursor is $FAKE_UCI_DB alone, as on a router.
#
# FAKE_UCI_REFUSE names writes that fail, space separated: `set:<key>`
# (the option or section being set), `delete:<key>`, or `commit#<n>` for the
# n-th commit of the run. A refused write changes nothing, like a uci that
# cannot write its delta or its config.

db="$FAKE_UCI_DB"
st="$db.stage"
[ -f "$db" ] || : > "$db"
[ -f "$st" ] || cp "$db" "$st"
[ "$1" = "-q" ] && shift
cmd="$1"; shift
esc() { printf %s "$1" | sed 's/[.[\*^$/]/\\&/g'; }
refused() {
	case " $FAKE_UCI_REFUSE " in
		*" $1 "*) return 0 ;;
	esac
	return 1
}

case "$cmd" in
get)
	grep -q "^$(esc "$1")=" "$st" || exit 1
	sed -n "s/^$(esc "$1")=//p" "$st" ;;
set)
	key="${1%%=*}"; val="${1#*=}"
	refused "set:$key" && exit 1
	sed -i "/^$(esc "$key")=/d" "$st"
	echo "$key=$val" >> "$st" ;;
delete)
	grep -q "^$(esc "$1")[=.]" "$st" || exit 1
	refused "delete:$1" && exit 1
	sed -i "/^$(esc "$1")=/d;/^$(esc "$1")\./d" "$st"
	# Real uci renumbers the anonymous sections that follow a deleted one,
	# so `network.@rule6[5]` becomes `[4]` the moment `[4]` goes. A
	# migration that walks indices forward while deleting therefore skips
	# sections and deletes ones it never looked at; the stand-in models the
	# renumbering or that bug passes the suite.
	case "$1" in *".@"*"["*"]")
		cfg="${1%%.@*}"; rest="${1#*.@}"
		typ="${rest%%[*}"; idx="${rest#*[}"; idx="${idx%]}"
		max="$(sed -n "s/^$(esc "$cfg")\.@$typ\[\([0-9]*\)\].*/\1/p" "$st" | sort -n | tail -1)"
		n=$((idx + 1))
		while [ -n "$max" ] && [ "$n" -le "$max" ]; do
			sed -i "s/^$(esc "$cfg")\.@$typ\[$n\]/$cfg.@$typ[$((n - 1))]/" "$st"
			n=$((n + 1))
		done ;;
	esac ;;
show)
	grep "^$(esc "$1")\." "$st" || true ;;
changes)
	cmp -s "$db" "$st" || echo "$1: changed" ;;
commit)
	n=$(( $(cat "$db.commits" 2>/dev/null || echo 0) + 1 ))
	echo "$n" > "$db.commits"
	refused "commit#$n" && exit 1
	cp "$st" "$db" ;;
revert)
	cp "$db" "$st" ;;
*)
	exit 1 ;;
esac
exit 0
