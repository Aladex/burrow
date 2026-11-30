#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The install and removal scripts of the core package and of every provider
// package, run here through the Makefile's real script text. Run via
// tests/run.sh.
//
// Two long-lived processes hold burrow's modules once they have loaded them:
// rpcd (the burrow object, the core modules and every provider module it
// uses) and the burrow service, which loads the providers of the accounts in
// use. After an install, an upgrade or a removal both would go on with the
// code they loaded before.
//
// - rpcd is reloaded by every package once it is installed, on opkg
//   (postinst, install and upgrade alike) and on apk (post-install and
//   post-upgrade run the same script), and by every package once it is
//   removed (postrm: opkg remove, apk del), never on an upgrade there (opkg
//   passes "upgrade", apk exports PKG_UPGRADE), where the new version's
//   postinst reloads it.
// - The service: the core package's own install starts and stops it (OpenWrt
//   default_postinst and the prerm), but a provider package carries no init
//   script, so a provider's install, upgrade or removal restarts a running
//   service itself. A stopped service stays stopped, and one held for removal
//   (/etc/burrow/uninstalling) is left alone: starting it lifts the hold.
// - Nothing runs into a staging root (IPKG_INSTROOT), and a missing or
//   refusing rpcd or service never fails the install or the removal.

'use strict';

import { readfile, writefile, unlink, popen, chmod, mkdir, stat } from 'fs';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

const RUN = getenv('BURROW_RUN_DIR');
const ROOT = getenv('PVT_TESTS') + '/../..';
const REC = RUN + '/pkg-scripts.log';
// Stand in for /etc/init.d/rpcd and /etc/init.d/burrow: each records what it
// was asked. The service answers `running` by whether RUNNING exists.
const RPCD = RUN + '/pkg-rpcd';
const SERVICE = RUN + '/pkg-burrow';
const RUNNING = RUN + '/pkg-burrow-running';
// The state directory and its removal hold, relocated.
const STATE = RUN + '/pkg-state';
const HOLD = STATE + '/uninstalling';
writefile(RPCD, '#!/bin/sh\necho "rpcd $*" >> ' + REC + '\n');
writefile(SERVICE, '#!/bin/sh\necho "burrow $*" >> ' + REC + '\n' +
	'[ "$1" = running ] && { [ -e ' + RUNNING + ' ]; exit $?; }\nexit 0\n');
chmod(RPCD, 0o755);
chmod(SERVICE, 0o755);

const PACKAGES = [ [ 'burrow', 'burrow' ], [ 'burrow-proton', 'providers/proton' ], [ 'burrow-nord', 'providers/nord' ],
	[ 'burrow-mullvad', 'providers/mullvad' ], [ 'burrow-wireguard', 'providers/wireguard' ] ];

function script_of(makefile, pkg, kind) {
	let mk = readfile(makefile) || '';
	let head = sprintf('define Package/%s/%s\n', pkg, kind);
	let at = index(mk, head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}

// The script with every system path relocated; null when one is left.
function relocated(body, rpcd, service) {
	let s = replace(body, /\/etc\/init\.d\/rpcd/g, rpcd || RPCD);
	s = replace(s, /\/etc\/init\.d\/burrow/g, service || SERVICE);
	s = replace(s, /\/etc\/burrow/g, STATE);
	return (index(s, '/etc/') >= 0) ? null : s;
}

// Run the script as the package manager does, with `args` after it, the
// service running or not and the hold there or not. What was asked of rpcd
// and the service, in order.
function run(script, env, args, running, held) {
	unlink(REC);
	mkdir(STATE, 0o700);
	if (running)
		writefile(RUNNING, '');
	else
		unlink(RUNNING);
	if (held)
		writefile(HOLD, '');
	else
		unlink(HOLD);
	let p = popen(sprintf('%s sh %s %s 2>&1; echo "rc=$?"', env, script, args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	let rec = trim(readfile(REC) || '');
	return { out: out, calls: length(rec) ? split(rec, '\n') : [] };
}

function same(a, b) {
	return sprintf('%J', a) == sprintf('%J', b);
}

const LIVE = 'IPKG_INSTROOT=';
const STAGING = 'IPKG_INSTROOT=' + RUN + '/staging';

for (let pkg in PACKAGES) {
	let name = pkg[0], provider = (name != 'burrow');
	let mk = ROOT + '/' + pkg[1] + '/Makefile';
	// What a running, unheld service sees from this package's scripts.
	let refresh = provider ? [ 'burrow running', 'burrow restart' ] : [];

	// ── postinst ──
	let body = script_of(mk, name, 'postinst');
	ok(sprintf('%s has a postinst', name), body != null);
	let text = body ? relocated(body) : null;
	if (text != null) {
		let script = RUN + '/postinst-' + name + '.sh';
		writefile(script, text);
		let r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: an install reloads rpcd once, quietly', name),
			same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		r = run(script, LIVE, 'upgrade 0.1.0-r1', true, false);
		ok(sprintf('%s: so does an opkg upgrade', name),
			same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
		ok(sprintf('%s: and an apk upgrade', name),
			same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		if (provider) {
			r = run(script, LIVE, '', false, false);
			ok(sprintf('%s: a stopped service stays stopped', name),
				same(r.calls, [ 'rpcd reload', 'burrow running' ]) && r.out == 'rc=0', sprintf('%J', r));
			r = run(script, LIVE, '', true, true);
			ok(sprintf('%s: a service held for removal is left alone', name),
				same(r.calls, [ 'rpcd reload' ]) && r.out == 'rc=0' && stat(HOLD) != null, sprintf('%J', r));
		}
		r = run(script, STAGING, '', true, false);
		ok(sprintf('%s: a staging root asks nothing', name), same(r.calls, []) && r.out == 'rc=0', sprintf('%J', r));
		writefile(script, relocated(body, RUN + '/no-such-rpcd', RUN + '/no-such-service'));
		r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: without rpcd or the service the install still succeeds', name), r.out == 'rc=0',
			sprintf('%J', r));
		writefile(script, relocated(body, '/bin/false', '/bin/true'));
		r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
		unlink(script);
	} else if (body != null) {
		ok(sprintf('%s: the postinst names no path the test cannot relocate', name), false);
	}

	// ── postrm ──
	body = script_of(mk, name, 'postrm');
	ok(sprintf('%s has a postrm', name), body != null);
	text = body ? relocated(body) : null;
	if (body != null)
		ok(sprintf('%s: the postrm names no path the test cannot relocate', name), text != null);
	if (text == null)
		continue;
	let script = RUN + '/postrm-' + name + '.sh';
	writefile(script, text);
	let r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: opkg remove reloads rpcd once, quietly', name),
		same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
	if (!provider)
		ok('burrow: after the state directory is gone', stat(STATE) == null);
	r = run(script, LIVE + ' PKG_UPGRADE=0', '', true, false);
	ok(sprintf('%s: so does apk del', name),
		same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
	if (provider) {
		r = run(script, LIVE, 'remove', false, false);
		ok(sprintf('%s: a removal leaves a stopped service stopped', name),
			same(r.calls, [ 'rpcd reload', 'burrow running' ]) && r.out == 'rc=0', sprintf('%J', r));
		r = run(script, LIVE, 'remove', true, true);
		ok(sprintf('%s: and one held for removal alone', name),
			same(r.calls, [ 'rpcd reload' ]) && r.out == 'rc=0' && stat(HOLD) != null, sprintf('%J', r));
	}
	r = run(script, LIVE, 'upgrade 0.1.0-r1', true, false);
	ok(sprintf('%s: an opkg upgrade asks nothing here (the new postinst does)', name),
		same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null, sprintf('%J', r));
	r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
	ok(sprintf('%s: nor an apk upgrade', name), same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null,
		sprintf('%J', r));
	r = run(script, STAGING, 'remove', true, false);
	ok(sprintf('%s: a staging root asks nothing', name), same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null,
		sprintf('%J', r));
	writefile(script, relocated(body, RUN + '/no-such-rpcd', RUN + '/no-such-service'));
	r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: without rpcd or the service the removal still succeeds', name), r.out == 'rc=0',
		sprintf('%J', r));
	writefile(script, relocated(body, '/bin/false', '/bin/true'));
	r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
	unlink(script);
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL PACKAGE SCRIPT TESTS PASSED\n');
