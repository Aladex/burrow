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
//
// A NUL byte is the same kind of difference: every ucode's regex stops at it,
// and lc()/uc() stop at it only before upstream 6fc93bf (24.10), so a value
// carrying one is refused before it is case-folded or matched.

'use strict';

const _common = require('burrow.common');
const C = require('burrow.contract');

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

// ── a process by its identity ────────────────────────────────────────────
// "<pid> <start time>": what burrow-service's stop knows a job's processes
// by, so a pid taken over by another process is never touched.
{
	let me = _common.lock_owner();
	check('this process has an identity of pid and start time', me != null && match(me, /^[0-9]+ [0-9]+$/) != null, me);
	check('and it is its own', _common.process_identity(split(me, ' ')[0]) === me);
	check('a process that does not exist has none', _common.process_identity('999999999') == null);
	let pid = split(me, ' ')[0];
	check('a process known by its identity runs', _common.process_running(pid, me) === true);
	check('one whose pid was taken over by another process (another start time) does not',
		_common.process_running(pid, pid + ' 1') === false);
	check('nor one that is gone', _common.process_running('999999999', '999999999 1') === false);
	// A zombie: a child that ended and was not reaped yet.
	let p = require('fs').popen('sh -c \'(exit 0) & echo $!; sleep 1\'', 'r');
	let zpid = p ? trim(p.read('line')) : '';
	sleep(200);
	let zid = _common.process_identity(zpid);
	check('nor a zombie', zid == null || _common.process_running(zpid, zid) === false, zid);
	if (p)
		p.close();
	// A stopped process (SIGSTOP, state T) still runs: it is not gone, and a
	// stop that took it for gone would leave it behind.
	p = require('fs').popen('sh -c \'sleep 5 >/dev/null 2>&1 & kill -STOP $!; echo $!\'', 'r');
	let spid = p ? trim(p.read('line')) : '';
	if (p)
		p.close();
	// SIGSTOP takes effect once the child is scheduled: wait for state T
	// (bounded), so a busy runner does not read it while still R.
	let stat_of = '', state = '';
	for (let i = 0; i < 40; i++) {
		stat_of = require('fs').readfile('/proc/' + spid + '/stat') || '';
		state = substr(trim(substr(stat_of, rindex(stat_of, ')') + 1)), 0, 1);
		if (state != 'R' && state != 'S')
			break;
		sleep(50);
	}
	let sid = _common.process_identity(spid);
	check('a stopped process runs', state == 'T' && sid != null && _common.process_running(spid, sid) === true,
		sprintf('%s %s', state, sid));
	system([ 'kill', '-KILL', spid ]);
}

// ── the validators the configuration goes through ────────────────────────
{
	// A line break, and a NUL byte (see the header and burrow.common one_line).
	let two = function(v) { return [ v + '\nx', 'x\n' + v, v + '\n', v + chr(0) + 'x', v + chr(0) ]; };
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
			check(sprintf('%s with a line break or a NUL is refused (%J)', c[0], v), c[1](v) == null);
	check('an upper-case country with a NUL is not cut short to a valid one',
		_common.validate_country_code('US' + chr(0) + 'EVIL') == null &&
		_common.validate_location_code('US' + chr(0) + 'EVIL') == null);
	}
}

// ── the provider contract's checks ───────────────────────────────────────
// A provider's records pass these on their way into a server list.
{
	const KEY = 'YNXtAzepDqRv9H52osJVDQnznT5AL11fiW+R2y2FJ/s=';
	check('an address with a NUL is no address', C.is_ip('10.0.0.1') && !C.is_ip('10.0.0.1' + chr(0) + 'x'));
	check('a key with a NUL is no key', C.is_wg_key(KEY) && !C.is_wg_key(KEY + chr(0)));
	check('a network with a NUL is no network', C.is_cidr('10.0.0.0/24') && !C.is_cidr('10.0.0.0/24' + chr(0)));
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL LINE VALUE TESTS PASSED\n');
