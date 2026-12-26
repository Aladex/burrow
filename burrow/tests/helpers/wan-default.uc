#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Drives the WAN default-route self-heal, or the WAN classification, once
// against the config named by BURROW_MOCK_UCI, and prints the result.
//
//   PVT_MODE=heal (default)
//       The sequence every caller follows: snapshot the main-table default,
//       run the operation's reload, then heal. The "reload" is PVT_RELOAD, a
//       shell command that does to the routing table what the netifd reload
//       is observed to do (or nothing). PVT_SNAPSHOT=unreadable hands the heal
//       no snapshot, as when it could not be read. Prints the heal's result.
//   PVT_MODE=uplinks
//       Prints wan_verdicts() as [ { name, why } ].
//   PVT_MODE=mtu
//       Prints wan_l3_mtu(), and what an empty `mtu` of the interface
//       PVT_IFACE comes to with it: { wan, automatic }. PVT_LIMIT: the
//       seconds the reading may take, no limit without it. PVT_AGAIN: read
//       once more without one, and add it as `again`.
//   PVT_MODE=connect
//       Writes a server for the instance `main` as a connect does, and prints
//       what the interface PVT_IFACE got: { mtu, stamp, seconds }.
//   PVT_MODE=underlay
//       Prints the endpoint underlay pick for PVT_ENDPOINT and the
//       leak verdict on the kernel's route to it, as { iface, refused, leak }.
//   PVT_MODE=renew
//       Stores a registration for instance `main` (offline 'local' provider,
//       public key PVT_PUBLIC_KEY) whose addresses differ from the
//       interface's, then runs the key renewal, which brings the interface
//       up again on them. The reload is whatever the `ifup` first on PATH
//       does. Prints { ok, key_changed, restarted }.
//
// Why a separate process: the code under test shells out to `ip` and `ubus`,
// and the test has to decide what those answer. ucode cannot change its own
// PATH, so the fakes can only be put in front of the real commands for a
// child. The caller (test_wan_default.uc) writes the fakes and runs this with
// them first on PATH.
//
// Not named test_*.uc on purpose: run.sh globs that pattern, and this is a
// helper invoked BY a test.

'use strict';

import { cursor } from 'uci';

const _apply = require('burrow.apply');
const _routing = require('burrow.routing');

// The endpoint underlay against the same fakes: which interface carries
// PVT_ENDPOINT, and whether the kernel's route to it is a leak.
if (getenv('PVT_MODE') == 'underlay') {
	const _underlay = require('burrow.underlay');
	let data = _routing.netifd_dump();
	let ep = getenv('PVT_ENDPOINT');
	let res = _underlay.pick(data, ep);
	printf('%J\n', { iface: res.iface, refused: res.refused, leak: _underlay.leak(data, ep) });
	exit(0);
}

if (getenv('PVT_MODE') == 'renew') {
	push(REQUIRE_SEARCH_PATH, getenv('PVT_TESTS') + '/fixtures/loader/*.uc');
	const _registration = require('burrow.registration');
	_registration.record('main', 'local', { addresses: [ '10.64.1.2/32', 'fd64::1:2/128' ],
		dns: { v4: [ '10.64.1.1' ] }, id: 'dev-main-1', name: 'router main', expires_at: time() + 86400 },
		getenv('PVT_PUBLIC_KEY'), null, null, 'local1');
	let r = _apply.renew_registration(cursor(), 'main');
	printf('%J\n', { ok: r.ok, key_changed: r.key_changed, restarted: r.restarted });
	exit(0);
}
if (getenv('PVT_MODE') == 'mtu') {
	let uci = cursor(), limit = getenv('PVT_LIMIT');
	let wan = _routing.wan_l3_mtu(uci, limit ? int(limit) : null);
	let res = { wan: wan, automatic: _routing.automatic_mtu(uci, getenv('PVT_IFACE'), wan, null) };
	if (getenv('PVT_AGAIN'))
		res.again = _routing.wan_l3_mtu(uci);
	printf('%J\n', res);
	exit(0);
}
if (getenv('PVT_MODE') == 'connect') {
	const _common = require('burrow.common');
	let uci = cursor(), iface = getenv('PVT_IFACE'), t0 = _common.clock.mono();
	_apply.write_relay(uci, iface, { id: 'S#1' }, { public_key: 'x', endpoint_host: '192.0.2.1', endpoint_port: 51820,
		allowed_ips: [ '0.0.0.0/0' ] }, _common.load_settings(uci, 'main'), null);
	printf('%J\n', { mtu: uci.get('network', iface, 'mtu'), stamp: uci.get('network', iface, _routing.WAN_MTU_STAMP),
		seconds: _common.clock.mono() - t0 });
	exit(0);
}
if (getenv('PVT_MODE') == 'uplinks') {
	let data = _routing.netifd_dump();
	let out = [];
	for (let v in _routing.wan_verdicts(cursor(), data))
		push(out, { name: v.ifc.interface, why: v.why });
	printf('%J\n', out);
	exit(0);
}

let snap = null;
if (getenv('PVT_SNAPSHOT') != 'unreadable' && _apply.wan_default_snapshot)
	snap = _apply.wan_default_snapshot();
let reload = getenv('PVT_RELOAD');
if (reload)
	system([ '/bin/sh', '-c', reload ]);
printf('%J\n', _apply.restore_wan_default(snap));
