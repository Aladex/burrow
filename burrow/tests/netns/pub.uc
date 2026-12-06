// SPDX-License-Identifier: MIT
// The publisher, driven against a real kernel by tests/netns/run.sh.
//
//   -D cmd=publish -D mode=<boot|update|uninstall> [-D caller=<instance>]
//       [-D crash=1] [-D fail_full=1]
//       one publication, asked for by `caller`; prints its result as JSON. crash stops it right
//       after the batch was applied (before anything is persisted);
//       fail_full makes the full batch fail to load, so the minimal one is
//       used.
//   -D cmd=activate -D inst=<name>
//       records the instance's claims as activated at the current epoch
//       (the activation commit's record, without its checks); the next
//       publication commits them.
//   -D cmd=deactivate -D inst=<name>
//       takes that record away.
//   -D cmd=activate_real -D inst=<name> [-D barrier=<ms>]
//       the activation commit itself, on this namespace's kernel.
//   -D cmd=offloaded -D net=<prefix address> -D len=<length>
//       whether conntrack holds an offloaded entry in that prefix.
//   -D cmd=routes -D file=<path>
//       the activation's route lookups (one `ip -batch`) for the lookups in
//       the JSON file `path`: prints, for each, the device of the kernel's
//       answer or null, or why the answers cannot be read.
//   -D cmd=holds -D dev=<device> -D tun=<tunnel>
//       whether the publication in pubstate claims `dev` for `tun`.
//   -D cmd=envelope -D dev=<bound device> -D proto=<netifd proto>
//       prints routing.uplink_envelope for it, from the real kernel.
//   -D cmd=probe -D dev=<device> -D ms=<budget> [-D targets=<a,b>]
//       one liveness probe (burrow.probe once) through `dev` with the real
//       ping and curl, given `ms` milliseconds; prints its result and the
//       milliseconds it took.
//
// The configuration is the uci mock's (BURROW_MOCK_UCI), netifd's answer
// the file NETIFD_DUMP; nft and ip are the real ones.

'use strict';

import { readfile, writefile } from 'fs';
import { cursor } from 'uci';

const PUB = require('burrow.publish');
const E = require('burrow.engine');

// This suite measures the guard table in a real kernel. procd and the
// engines' configuration files are not in it (tests/engine/run.sh measures
// those): the engines service is an empty procd that takes any set, and a
// generation's configuration is taken as ready.
E.config_ready = (iface, g, sha) => null;
PUB.io.service_list = () => ({});
PUB.io.service_set = (payload) => true;
PUB.io.service_delete = () => true;

PUB.io.netifd_dump = function() {
	let raw = readfile(getenv('NETIFD_DUMP') || '/nonexistent');
	return raw ? json(raw) : null;
};

if (global.cmd == 'publish') {
	if (global.crash)
		PUB.io.after_apply = function() { die('stopped after the batch was applied'); };
	if (global.fail_full) {
		let real = PUB.io.nft;
		PUB.io.nft = function(args) {
			if (args[0] == '-f' && index(readfile(args[1]) || '', 'protect_pairs') >= 0)
				return { code: 1, stdout: '', stderr: 'refused for the test' };
			return real(args);
		};
	}
	printf('%J\n', PUB.publish(global.mode, { caller: global.caller || 'netns' }));
} else if (global.cmd == 'activate') {
	let ps = json(readfile(PUB.PUBSTATE));
	ps.instances[global.inst].activated_epoch = ps.epoch;
	writefile(PUB.PUBSTATE, sprintf('%J', ps));
	print('activated\n');
} else if (global.cmd == 'deactivate') {
	let ps = json(readfile(PUB.PUBSTATE));
	delete ps.instances[global.inst].activated_epoch;
	writefile(PUB.PUBSTATE, sprintf('%J', ps));
	print('deactivated\n');
} else if (global.cmd == 'activate_real') {
	// The activation commit itself (burrow.activation), on the real nft,
	// ip rules, fw4 reload and conntrack of this namespace.
	const A = require('burrow.activation');
	A.io.netifd_dump = PUB.io.netifd_dump;
	if (global.barrier)
		A.io.barrier_ms = int(global.barrier);
	printf('%J\n', A.activate(global.inst));
} else if (global.cmd == 'offloaded') {
	// What the activation's barrier reads from this namespace's conntrack
	// for the prefix net/len (of its own family; nothing of the other).
	const A = require('burrow.activation');
	let p = [ [ iptoarr(global.net), int(global.len) ] ];
	printf('%J\n', A.offloaded((length(p[0][0]) == 4) ? { v4: p, v6: [] } : { v4: [], v6: p }));
} else if (global.cmd == 'routes') {
	const A = require('burrow.activation');
	let a = A.route_answers(json(readfile(global.file)));
	printf('%J\n', (type(a) == 'array') ? map(a, (x) => (x == null) ? null : x.dev) : a);
} else if (global.cmd == 'holds') {
	let ps = json(readfile(PUB.PUBSTATE) || '{}');
	let m = (type(ps.snapshot) == 'string') ? json(ps.snapshot) : {};
	printf('%J\n', length(filter(m.claims || [], (c) => c.dev == global.dev && c.tun == global.tun)) > 0);
} else if (global.cmd == 'probe') {
	const P = require('burrow.probe');
	let t0 = P.io.mono_ms();
	let r = P.once(global.dev, t0 + int(global.ms), global.targets ? split(global.targets, ',') : null);
	r.took = P.io.mono_ms() - t0;
	printf('%J\n', r);
} else if (global.cmd == 'envelope') {
	printf('%J\n', require('burrow.routing').uplink_envelope(global.dev, global.proto));
} else if (global.cmd == 'admit') {
	// Claim admission for instance `inst` of the networks `nets` (comma
	// separated), the Wi-Fi modes from the file NL80211_MODES given to the
	// nl80211 stand-in.
	global.MOCK_NL80211 = json(readfile(getenv('NL80211_MODES')) || '{}');
	printf('%J\n', require('burrow.routing').claim_admission(cursor(), global.inst, split(global.nets, ','),
		{ data: PUB.io.netifd_dump() }));
}
