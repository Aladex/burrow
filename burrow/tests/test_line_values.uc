#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Values that carry a line break are judged the same on every ucode the
// supported OpenWrt releases ship. Run via tests/run.sh.
//
// Upstream 8a8b4d1 changed how a regex without the `s` flag is compiled: the
// ucode of OpenWrt 24.10 compiles it without REG_NEWLINE (`^` and `$` only at
// the ends of the text, a [^...] class takes a line break), later ones with
// it (`^` and `$` at every line break, a [^...] class never takes one). So an
// anchored pattern alone accepts a multi-line value one of whose lines has
// the right shape on one ucode and refuses it on another; a value is checked
// to be one line before a pattern decides about it.

'use strict';

const _common = require('burrow.common');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

// ── a lock file's owner ──────────────────────────────────────────────────
// Only "<pid> <start time>" names an owner that can be checked; anything
// else is judged by its age (acquire_owned_lock), whatever its first line.
{
	let me = _common.lock_owner();
	check('this process is an owner that can be checked', me != null && _common.owner_alive(me) === true, me);
	check('a live owner followed by another line cannot be checked',
		_common.owner_alive(me + '\nleft over') === null, sprintf('%J', _common.owner_alive(me + '\nleft over')));
	check('nor one preceded by another line', _common.owner_alive('left over\n' + me) === null);
	check('nor one with a line break after it', _common.owner_alive(me + '\n') === null);
	check('a dead owner on one line is gone', _common.owner_alive('1 1') === false);
	check('and one that is not "<pid> <start time>" cannot be checked', _common.owner_alive('x') === null);
}

// ── the validators the configuration goes through ────────────────────────
{
	let two = function(v) { return [ v + '\nx', 'x\n' + v, v + '\n' ]; };
	let cases = [
		[ 'an interface', _common.validate_interface, 'wan' ],
		[ 'an instance', _common.validate_instance, 'main' ],
		[ 'a hostname', _common.validate_hostname, 'example.com' ],
		[ 'a routing table', _common.validate_routing_table, 'main' ],
		[ 'a provider id', _common.validate_provider_id, 'proton' ],
		[ 'an account id', _common.validate_account_id, 'proton1' ],
		[ 'a time', _common.validate_time, '12:30' ],
		[ 'a country', _common.validate_country_code, 'nl' ],
		[ 'a location', _common.validate_location_code, 'nl-ams' ],
	];
	for (let c in cases) {
		check(sprintf('%s on one line is taken', c[0]), c[1](c[2]) != null);
		for (let v in two(c[2]))
			check(sprintf('%s with a line break is refused (%J)', c[0], v), c[1](v) == null);
	}
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL LINE VALUE TESTS PASSED\n');
