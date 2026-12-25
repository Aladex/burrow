#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// A WireGuard instance over a transport other than plain UDP
// (burrow.transport): the kernel's peer points at a relay on this router's
// loopback, and everything that asks where the server is has to get the
// server's own address.
//
//   T1  an instance on plain UDP writes what it wrote before transports
//   T2  the settings: what is offered, what peer() is asked and must answer
//   T3  what a relay transport writes, and the port it listens on
//   T4  the server's real address: guard, uplink, leak, exclusion, status
//   T5  nohostroute: the user's and burrow's own
//   T6  the relay is asked for before an ifup, and only there
//   T7  a section that does not fit parks the instance
//   T8  nothing of the relay is left behind
//   T9  after every commit the file starts nothing it should not, and what
//       lifts the hold that sees to it
//   T10 a transport is held to what its provider offers now
//   T11 a tunnel that is up without its relay is taken down
//   T12 a relay transport without a peer is refused, and activates nothing
//   T13 the user's nohostroute comes back as it was
//
// The router's side (netifd's dump, the device kinds, the kernel's routes)
// is stated through the seams of burrow.routing, as in test_underlay.uc.
//
// Run: part of tests/run.sh.

'use strict';

import { readfile, writefile, unlink, mkdir } from 'fs';
import { cursor } from 'uci';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');
const _cmn = require('burrow.common');
const _registration = require('burrow.registration');
const SV = loadfile(HERE + '/fixtures/servers.uc')();
const _routing = require('burrow.routing');
const _tunnel = require('burrow.tunnel');
const _underlay = require('burrow.underlay');
const _apply = require('burrow.apply');
const _rotate = require('burrow.rotate');
const _account = require('burrow.account');
const _instance = require('burrow.instance');
const _status = require('burrow.status');
const _transport = require('burrow.transport');

let fails = 0;
function ok(l, c, extra) {
	if (c) printf('ok   %s\n', l);
	else { fails++; printf('FAIL %s%s\n', l, extra ? ' (' + extra + ')' : ''); }
}
function eq(l, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(l, g == w, 'got ' + g + ', want ' + w);
}

const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const IFUP_LOG = STATE + '/ifup.log', IFDOWN_LOG = STATE + '/ifdown.log', IFUP_OK = STATE + '/ifup-ok';
const KEY = SV.KEY;
const CDIR = RUN + '/pvtest_transport_' + time();
const S1 = '198.51.100.1', S2 = '198.51.100.2', S3 = '198.51.100.3';

// ── The router ───────────────────────────────────────────────────────────

let DUMP = null, ROUTES = {}, ASKED = [], LOG = [];
const KINDS = { eth0: null, eth1: null };
_routing.netifd_dump = function() { return DUMP; };
_routing.stack_refusal = function(dev) {
	return exists(KINDS, dev) ? KINDS[dev] : 'device kind could not be determined';
};
_routing.route_device = function(family, addr) {
	push(ASKED, addr);
	return ROUTES[addr];
};
_cmn.log = function(m) { push(LOG, m); };
const real_run = _cmn.run;
_cmn.run = function(argv) {
	if (argv[0] == 'ubus' && join(' ', slice(argv, -3)) == 'call network reload')
		return { code: 0, stdout: '' };
	return real_run(argv);
};
// A command line whole (burrow.common shell_bounded) is run as it is: what it runs
// is a stub.
let real_system = _cmn.exec.system;
_cmn.exec.system = function(argv, ms) { return (type(argv) == 'string') ? real_system(argv, ms) : _cmn.run(argv).code; };
function said(re) { return length(filter(LOG, (l) => match(l, re))); }

function ifc(name, proto, l3, routes, extra) {
	return { interface: name, up: true, pending: false, proto: proto, l3_device: l3, metric: 0,
		route: routes || [], 'ipv4-address': [], ...(extra || {}) };
}
const DEFAULT = { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', source: '0.0.0.0/0' };
function router(tunnel_up, more) {
	return { interface: [ ifc('pv_a', 'wireguard', tunnel_up ? 'pv_a' : null, [], { up: !!tunnel_up }),
		ifc('pv_b', 'wireguard', null, [], { up: false }),
		ifc('wan', 'dhcp', 'eth0', [ DEFAULT ]), ...(more || []) ] };
}
function outage() {
	return { interface: [ ifc('pv_a', 'wireguard', null, [], { up: false }), ifc('wan', 'dhcp', null, [], { up: false }) ] };
}

// Two instances of one provider; `inst` and `net` add to instance a and to
// its interface, null in them removes.
function config(inst, net) {
	let put = function(o, more) {
		for (let k, v in (more || {}))
			if (v == null) delete o[k]; else o[k] = v;
		return o;
	};
	let instance = (n) => ({ '.type': 'instance', account: 'relayed1', interface: 'pv_' + n, enabled: '1',
		country_code: 'nl', routing_table: 'pv_' + n, max_retries: '3', verify_timeout: '2' });
	let iface = () => ({ '.type': 'interface', proto: 'wireguard', private_key: KEY, addresses: [ '10.64.1.2/32' ],
		vpn_type: 'burrow', auto: '1' });
	return { burrow: {
			globals: { '.type': 'globals', cache_dir: CDIR },
			relayed1: { '.type': 'account', provider: 'relayed', label: 'r', n: '1' },
			local1: { '.type': 'account', provider: 'local', label: 'l', n: '1' },
			a: put(instance('a'), inst), b: instance('b') },
		network: { pv_a: put(iface(), net), pv_b: iface() }, firewall: {}, dhcp: {} };
}
function reset(cfg, dump) {
	global.MOCK_UCI = cfg;
	DUMP = dump || router();
	ROUTES = {};
	ASKED = [];
	LOG = [];
	delete global.RELAYED_ANSWER;
	global.RELAYED_CALLS = [];
	for (let f in [ IFUP_LOG, IFDOWN_LOG, RUN + '/burrow/burrow_uplink_a.json', RUN + '/burrow/burrow_uplink_b.json',
	                RUN + '/burrow/burrow_network_pending' ])
		unlink(f);
	for (let n in [ 'a', 'b' ])
		_registration.record(n, 'relayed', { public_key: KEY, addresses: [ '10.64.1.2/32' ], id: 'dev-' + n + '-1',
			expires_at: time() + 86400 }, KEY, null, null, 'relayed1');
	return cursor();
}
function net() { return global.MOCK_UCI.network; }
function peers(iface) {
	return filter(values(net()), (x) => x['.type'] == 'wireguard_' + iface);
}
function peer(iface) { return peers(iface || 'pv_a')[0]; }
function guards() {
	return map(filter(values(net()), (x) => x.burrow_role == 'endpoint_guard'), (x) => x.dest);
}
function lines(f) { return filter(split(readfile(f) || '', '\n'), (l) => l != ''); }
function ifups() { return filter(lines(IFUP_LOG), (l) => match(l, /^ifup /)); }
function ifdowns() { return lines(IFDOWN_LOG); }

// The network configuration without what differs from run to run: the time
// of the apply and the names of anonymous sections.
function written() {
	let out = [];
	for (let name, sec in net()) {
		let o = {};
		for (let k in keys(sec))
			if (k != '.name' && k != 'burrow_last_applied')
				o[k] = sec[k];
		push(out, [ sec['.anonymous'] ? '-' : name, o ]);
	}
	return out;
}
// Every option anywhere that belongs to a relay.
const RELAY_OPTIONS = [ 'burrow_transport', 'burrow_relay_mode', 'burrow_server_host', 'burrow_server_port',
	'burrow_relay_port', 'burrow_nohostroute', 'burrow_nohostroute_was', 'burrow_hold' ];
function traces(...but) {
	let out = [];
	for (let name, sec in net()) {
		for (let o in RELAY_OPTIONS)
			if (exists(sec, o) && index(but, o) < 0)
				push(out, o);
		if (match(sec.endpoint_host || '', /^127\./) || match(sec.dest || '', /^127\./))
			push(out, 'loopback in ' + sec['.type']);
	}
	return out;
}

// The relay, as the core asks for it: `READY` null keeps the module's own
// answer; true, false or a function of the question replaces it.
const own_answer = _transport.relay_ready;
let READY = null, READY_ASKS = [];
_transport.relay_ready = function(ask) {
	push(READY_ASKS, ask);
	if (type(READY) == 'function')
		return READY(ask);
	return (READY == null) ? own_answer(ask) : READY ? { ready: true } : { ready: false, reason: 'not yet' };
};

mkdir(CDIR);
function server(name, ip) {
	return SV.server(name, { country: 'nl', city: 'Amsterdam', host: ip, load: 10, score: 1 });
}
function list(servers) {
	SV.write(SV.doc(servers, 'relayed'), _cmn.cache_file_path({ cache_dir: CDIR }, 'relayed'));
}
list([ server('NL#1', S1) ]);
writefile(IFUP_OK, '');

// ════════════════════════════════════════════════════════════════════════
// T1 — plain UDP
// ════════════════════════════════════════════════════════════════════════
{
	// Written by the core before it knew transports, from this same router:
	// every section after each step, options in the order they are written.
	const WAS = json(readfile(HERE + '/fixtures/transport_udp_uci.json'));
	for (let t in [ null, 'udp', '' ]) {
		let how = (t == null) ? 'without the option' : sprintf('with transport "%s"', t);
		let uci = reset(config({ transport: t }));
		let r = _apply.apply(uci, 'a');
		eq('T1 ' + how + ': applied', [ r.state, r.endpoint ], [ 'success', S1 + ':51820' ]);
		eq('T1 ' + how + ': an apply writes what it always wrote', written(), WAS.applied);
		eq('T1 ' + how + ': peer() is called as it always was', global.RELAYED_CALLS, [ [ 'standard', null ] ]);
		list([ server('NL#1', S1), server('NL#2', S2) ]);
		r = _rotate.rotate(uci, 'a');
		list([ server('NL#1', S1) ]);
		ok('T1 ' + how + ': rotated', r.ok === true, sprintf('%J', r));
		eq('T1 ' + how + ': a rotation writes what it always wrote', written(), WAS.rotated);
		_apply.disconnect(cursor(), 'a');
		eq('T1 ' + how + ': a disconnect writes what it always wrote', written(), WAS.disconnected);
		_apply.apply(cursor(), 'a');
		_apply.clear_credentials(cursor(), 'a');
		eq('T1 ' + how + ': a clear writes what it always wrote', written(), WAS.cleared);
		uci = reset(config({ transport: t }));
		_apply.apply(uci, 'a');
		_apply.delete_instance(cursor(), 'a');
		eq('T1 ' + how + ': a delete writes what it always wrote', written(), WAS.deleted);
	}
	eq('T1: no relay was ever asked for', READY_ASKS, []);
}

// ════════════════════════════════════════════════════════════════════════
// T2 — the settings, and what is asked of the provider
// ════════════════════════════════════════════════════════════════════════
const NOT_OFFERED = 'transport "bogus" is not offered by Local test provider with transports';
{
	let uci = reset(config({}));
	eq('T2: an instance without the option runs over udp', _cmn.load_settings(uci, 'a').transport, 'udp');
	uci = reset(config({ transport: 'stealth' }));
	eq('T2: a transport the provider offers is the instance\'s', _cmn.load_settings(uci, 'a').transport, 'stealth');
	ok('T2: and the instance is runnable', _instance.resolve(uci, 'a').ok);
	uci = reset(config({ transport: 'bogus' }));
	eq('T2: one it does not offer is read as written, never as udp', _cmn.load_settings(uci, 'a').transport, 'bogus');
	let r = _instance.resolve(uci, 'a');
	eq('T2: and the instance is not runnable', [ r.ok, r.runnable, r.error ], [ false, false, NOT_OFFERED ]);
	uci = reset(config({ transport: [ 'udp', 'stealth' ] }));
	ok('T2: a list is no transport', _cmn.load_settings(uci, 'a').transport != 'udp' && !_instance.resolve(uci, 'a').ok);
	uci = reset(config({ transport: 'udp\n' }));
	ok('T2: nor is a value of several lines', _cmn.load_settings(uci, 'a').transport != 'udp' && !_instance.resolve(uci, 'a').ok);
	uci = reset(config({ account: 'local1', transport: 'stealth' }));
	r = _instance.resolve(uci, 'a');
	eq('T2: a provider without transports offers udp only', [ r.ok, r.error ],
		[ false, 'transport "stealth" is not offered by Local test provider' ]);

	uci = reset(config({ transport: 'stealth' }));
	_apply.apply(uci, 'a');
	eq('T2: peer() receives the chosen transport after its ordinary arguments', global.RELAYED_CALLS,
		[ [ 'standard', null, 'stealth' ] ]);

	// A transport that carries only some hop modes: the pair is refused as one
	// thing the provider does not offer, and nothing is asked of peer().
	const T = _instance.provider('relayed').provider.capabilities.transports[0];
	T.hop_modes = [ 'standard' ];
	const PAIR = 'transport "stealth" does not carry hop mode "double" at Local test provider with transports';
	for (let c in [ [ null, true ], [ 'standard', true ], [ 'double', false ] ]) {
		uci = reset(config({ transport: 'stealth', hop_mode: c[0] }));
		r = _instance.resolve(uci, 'a');
		eq(sprintf('T2: hop mode %J over a transport for "standard"', c[0]), [ r.ok, r.error ], c[1] ? [ true, null ] : [ false, PAIR ]);
	}
	eq('T2: it stays what it is set to', [ r.runnable, r.s.hop_mode, r.s.transport ], [ false, 'double', 'stealth' ]);
	uci = reset(config({ hop_mode: 'double' }));
	ok('T2: over udp the hop mode is what it was', _instance.resolve(uci, 'a').ok);
	uci = reset(config({ transport: 'wrapped', hop_mode: 'double' }));
	ok('T2: and over a transport that names none', _instance.resolve(uci, 'a').ok);
	T.hop_modes = [ 'double' ];
	uci = reset(config({ transport: 'stealth' }));
	const USUAL = replace(PAIR, '"double"', '"standard"');
	eq('T2: the usual hop mode is held to it as well', _instance.resolve(uci, 'a').error, USUAL);
	r = _apply.apply(uci, 'a');
	eq('T2: such a pair is not applied, and peer() not asked', [ r.state, r.error, global.RELAYED_CALLS, length(peers('pv_a')), ifups() ],
		[ 'failure', USUAL, [], 0, [] ]);
	delete T.hop_modes;

	// An answer that does not say where the relay goes is no answer.
	for (let bad in [ null, { host: 'relay.example.net', port: 443 }, { host: '2001:db8::1', port: 443 },
	                  { host: '127.0.0.1', port: 443 }, { host: S1 }, { host: S1, port: '443' } ]) {
		uci = reset(config({ transport: 'stealth' }));
		global.RELAYED_ANSWER = bad;
		r = _apply.apply(uci, 'a');
		eq(sprintf('T2: with relay %J no peer is written and nothing is brought up', bad),
			[ r.state, length(peers('pv_a')), traces('burrow_hold'), ifups() ], [ 'failure', 0, [], [] ]);
	}
}

// ════════════════════════════════════════════════════════════════════════
// T3 — what a relay transport writes
// ════════════════════════════════════════════════════════════════════════
const PORT = '28460';
{
	let uci = reset(config({ transport: 'stealth' }));
	let r = _apply.apply(uci, 'a');
	let p = peer(), i = net().pv_a;
	eq('T3: the kernel\'s peer points at the relay on the loopback', [ p.endpoint_host, p.endpoint_port ], [ '127.0.0.1', PORT ]);
	eq('T3: the server and the transport are beside it',
		[ p.burrow_transport, p.burrow_relay_mode, p.burrow_server_host, p.burrow_server_port ],
		[ 'stealth', 'proton-tls', S1, '443' ]);
	eq('T3: everything else of the peer is as ever', [ p.public_key, p.burrow_gateway, p.persistent_keepalive ], [ KEY, 'NL#1', '25' ]);
	eq('T3: netifd makes no host route for the loopback, by burrow\'s own doing', [ i.nohostroute, i.burrow_nohostroute ], [ '1', '1' ]);
	eq('T3: and does not start the tunnel by itself: there would be no relay', i.auto, '0');
	eq('T3: the port is the interface\'s', i.burrow_relay_port, PORT);
	eq('T3: the apply names the server, not the loopback', r.endpoint, S1 + ':443');

	// A port of its own for each instance, and the same one from then on.
	uci = cursor();
	uci.set('burrow', 'b', 'transport', 'wrapped');
	_apply.apply(uci, 'b');
	eq('T3: another instance gets another port', [ peer('pv_b').endpoint_port, net().pv_b.burrow_relay_port ], [ '28461', '28461' ]);
	eq('T3: and its own mode', peer('pv_b').burrow_relay_mode, 'udp2tcp');
	_apply.apply(cursor(), 'a');
	eq('T3: the port stays over a further apply', peer().endpoint_port, PORT);
	_apply.disconnect(cursor(), 'a');
	_apply.apply(cursor(), 'a');
	eq('T3: and over a disconnect and a connect', peer().endpoint_port, PORT);
	_apply.disconnect(cursor(), 'a');
	eq('T3: a disconnected instance\'s port is not given away',
		_transport.claim_port(cursor(), 'pv_b').port, 28461);
	delete net().pv_b.burrow_relay_port;
	for (let q in peers('pv_b')) q.endpoint_port = '1';
	eq('T3: not even to an instance that needs a new one', _transport.claim_port(cursor(), 'pv_b').port, 28461);

	// A configuration that gives one port to two (copied by hand): the next
	// apply of either settles it.
	net().pv_b.burrow_relay_port = PORT;
	eq('T3: a port another interface holds as well is replaced', _transport.claim_port(cursor(), 'pv_b').port, 28461);
	// A loopback peer nobody recorded a port for counts as well.
	reset(config({}));
	net().peer_x = { '.type': 'wireguard_other', interface: 'other', endpoint_host: '127.0.0.1', endpoint_port: PORT };
	eq('T3: a port some other peer on the loopback uses is not taken', _transport.claim_port(cursor(), 'pv_a').port, 28461);
	// Written by hand or by another package, it has no option of burrow's.
	delete net().peer_x.interface;
	delete net().pv_a.burrow_relay_port;
	eq('T3: whoever wrote it', _transport.claim_port(cursor(), 'pv_a').port, 28461);
	for (let bad in [ '0', '70000', 'x', '51820', '28460x' ]) {
		reset(config({}, { burrow_relay_port: bad }));
		eq(sprintf('T3: a stored port "%s" is replaced', bad), _transport.claim_port(cursor(), 'pv_a').port, 28460);
	}

	// Two applies at once: the second one's cursor was loaded before the first
	// one claimed. The claim reads what is committed, under the lock.
	reset(config({}));
	let stale = cursor(), real_get = stale.get;
	stale.get = function(c, s, o) { return (s == 'pv_b') ? null : real_get(c, s, o); };
	stale.foreach = function() { return true; };
	_transport.claim_port(cursor(), 'pv_b');
	eq('T3: a claim made on an old view does not repeat a port just given', _transport.claim_port(stale, 'pv_a').port, 28461);
	let inside = null;
	const real_lock = _cmn.with_accounts_lock;
	reset(config({}));
	_cmn.with_accounts_lock = function(fn, ms) {
		return real_lock(function() {
			let before = net().pv_a.burrow_relay_port;
			let out = fn();
			inside = [ before, net().pv_a.burrow_relay_port ];
			return out;
		}, ms);
	};
	_transport.claim_port(cursor(), 'pv_a');
	eq('T3: the port is chosen and committed under the lock', inside, [ null, PORT ]);
	_cmn.with_accounts_lock = function(fn, ms) { return { ok: false, error: 'busy' }; };
	uci = reset(config({ transport: 'stealth' }));
	r = _apply.apply(uci, 'a');
	eq('T3: without the lock there is no port, and nothing is written', [ r.state, length(peers('pv_a')), ifups() ], [ 'failure', 0, [] ]);
	reset(config({}, { burrow_relay_port: PORT }));
	eq('T3: an instance that has its port does not wait for the lock', _transport.claim_port(cursor(), 'pv_a').port, 28460);
	_cmn.with_accounts_lock = real_lock;
	reset(config({}));
	for (let n = 28460; n <= 28715; n++)
		net()['x' + n] = { '.type': 'interface', burrow_relay_port: '' + n };
	eq('T3: with every port taken there is none', _transport.claim_port(cursor(), 'pv_a').ok, false);
}

// ════════════════════════════════════════════════════════════════════════
// T4 — where the server really is
// ════════════════════════════════════════════════════════════════════════
{
	let uci = reset(config({ transport: 'stealth' }));
	_apply.apply(uci, 'a');
	let at = _transport.server_of(cursor(), 'pv_a');
	eq('T4: one answer: the server, the transport and its mode', [ at.host, at.port, at.transport, at.mode, at.problem ],
		[ S1, '443', 'stealth', 'proton-tls', null ]);
	eq('T4: the endpoint guard is for the server', guards(), [ S1 + '/32' ]);
	eq('T4: the uplink is chosen for the server', [ net().pv_a.tunlink, net().pv_a.burrow_tunlink ], [ 'wan', 'wan' ]);
	// An uplink that reaches the server and nothing else, the loopback
	// included.
	uci = reset(config({ transport: 'stealth' }), { interface: [ ifc('wan', 'dhcp', 'eth0', []),
		ifc('wanb', 'dhcp', 'eth1', [ { target: S1, mask: 32, nexthop: '192.0.2.9', source: '0.0.0.0/0' } ]) ] });
	_apply.apply(uci, 'a');
	eq('T4: by the route that covers it', net().pv_a.tunlink, 'wanb');

	let st = _status.status(cursor(), 'a');
	eq('T4: the status shows the server and the transport', [ st.endpoint, st.transport ], [ S1 + ':443', 'stealth' ]);
	reset(config({}));
	_apply.apply(cursor(), 'a');
	st = _status.status(cursor(), 'a');
	eq('T4: and udp as udp', [ st.endpoint, st.transport ], [ S1 + ':51820', 'udp' ]);

	// Up, and the kernel sends the server's traffic into a tunnel.
	uci = reset(config({ transport: 'stealth' }));
	_apply.apply(uci, 'a');
	unlink(IFDOWN_LOG);
	DUMP = router(true, [ ifc('wg0', 'wireguard', 'wg0', []) ]);
	// Asked for the relay's own packets (test_relay.uc says which those are).
	ROUTES = { [S1]: 'pv_a', '127.0.0.1': 'wg0' };
	let relay_route = _transport.relay_route;
	_transport.relay_route = function(iface, addr) { push(ASKED, iface + ' ' + addr); return { dev: 'wg0' }; };
	ASKED = [];
	let out = _rotate.uplink_reconcile(cursor());
	_transport.relay_route = relay_route;
	eq('T4: a leak is judged by the relay\'s route to the server', [ out.a, ifdowns() ], [ 'leak', [ 'pv_a' ] ]);
	ok('T4: and the kernel is never asked about the loopback', sprintf('%J', uniq(ASKED)) == sprintf('%J', [ 'pv_a ' + S1 ]), sprintf('%J', ASKED));

	// Rotation leaves out the server it is on. Without the stamp that names it
	// the address is what is left to know it by.
	eq('T4: rotation excludes by the server\'s address', _rotate.current_key({ gateway: null, endpoint_host: '127.0.0.1', server: S1 }), S1);
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	delete peer().burrow_gateway;
	eq('T4: which the snapshot carries', _rotate.current_key(_apply.current_peer(cursor(), 'pv_a')), S1);

	// The guard follows the server through a rotation.
	READY = true;
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	let first = peer().burrow_gateway;
	let r = _rotate.rotate(cursor(), 'a');
	ok('T4: a relay transport rotates', r.ok === true && r.server != first, sprintf('%J', r));
	eq('T4: with one guard, for the new server', guards(), [ ((r.server == 'NL#1') ? S1 : S2) + '/32' ]);
	eq('T4: on the same port, with one peer', [ peer().endpoint_port, length(peers('pv_a')) ], [ PORT, 1 ]);
	list([ server('NL#1', S1) ]);
	READY = null;

	// An address on the loopback the user gave, with nothing of a relay's
	// anywhere, is the user's own endpoint and stays what it was.
	reset(config({}));
	net().peer_a = { '.type': 'wireguard_pv_a', interface: 'pv_a', public_key: KEY, endpoint_host: '127.0.0.1', endpoint_port: '4000' };
	at = _transport.server_of(cursor(), 'pv_a');
	eq('T4: a loopback endpoint of the user\'s own is theirs', [ at.host, at.port, at.transport, at.problem ], [ '127.0.0.1', '4000', 'udp', null ]);
}

// ════════════════════════════════════════════════════════════════════════
// T5 — nohostroute, the user's and burrow's
// ════════════════════════════════════════════════════════════════════════
{
	// Burrow's own is not the user saying "I route the endpoint myself": the
	// uplink is still required.
	let uci = reset(config({ transport: 'stealth' }), outage());
	READY = true;
	let r = _apply.apply(uci, 'a');
	eq('T5: with burrow\'s own, no uplink means no ifup', [ r.state, r.waiting_for_uplink, ifups() ], [ 'failure', true, [] ]);
	ok('T5: and the reason is the uplink, for the server', match(_underlay.waiting('a') || '', /^no uplink covers 198\.51\.100\.1/), _underlay.waiting('a'));
	eq('T5: the gate is not in the user\'s mode', _underlay.decide(cursor(), _cmn.load_settings(cursor(), 'a')).mode, 'managed');
	// ...and the reconcile brings it up when the uplink is back.
	DUMP = router();
	eq('T5: the reconcile treats it as an instance burrow pins', _rotate.uplink_reconcile(cursor()).a, 'brought up');
	eq('T5: on the uplink it picked', net().pv_a.tunlink, 'wan');
	delete net().pv_a.tunlink;
	delete net().pv_a.burrow_tunlink;
	DUMP = router(true);
	eq('T5: and pins one that is up without a pin', [ _rotate.uplink_reconcile(cursor()).a, net().pv_a.tunlink ], [ 'up', 'wan' ]);

	// The user's own keeps its meaning and its value.
	uci = reset(config({ transport: 'stealth' }, { nohostroute: '1' }), outage());
	r = _apply.apply(uci, 'a');
	eq('T5: with the user\'s, burrow asks for no uplink', [ r.state, ifups() ], [ 'success', [ 'ifup pv_a' ] ]);
	eq('T5: and writes neither a stamp nor a pin', [ net().pv_a.nohostroute, net().pv_a.burrow_nohostroute, net().pv_a.tunlink ], [ '1', null, null ]);
	uci = cursor();
	uci.set('burrow', 'a', 'transport', 'udp');
	_apply.apply(uci, 'a');
	eq('T5: the user\'s outlives the transport', [ net().pv_a.nohostroute, traces() ], [ '1', [] ]);
	uci = reset(config({ transport: 'stealth' }, { nohostroute: 'true' }));
	_apply.apply(uci, 'a');
	eq('T5: as netifd reads it, in either spelling', [ net().pv_a.nohostroute, net().pv_a.burrow_nohostroute ], [ 'true', null ]);
	// A tunlink of the user's is the uplink the relay is told, and is theirs.
	READY_ASKS = [];
	reset(config({ transport: 'stealth' }, { tunlink: 'wanb' }), router(false, [ ifc('wanb', 'dhcp', 'eth1', [ DEFAULT ]) ]));
	_apply.apply(cursor(), 'a');
	eq('T5: a tunlink of the user\'s is what the relay leaves by', [ READY_ASKS[0].uplink, net().pv_a.tunlink, net().pv_a.burrow_tunlink, ifups() ],
		[ 'wanb', 'wanb', null, [ 'ifup pv_a' ] ]);
	READY = null;

	// A process tunnel refuses the user's; burrow's own is no refusal.
	let refused = function(o) {
		reset(config({ transport: 'stealth' }, o));
		let s = _cmn.load_settings(cursor(), 'a');
		return length(filter(_tunnel.validate_profile(cursor(), s, {}), (x) => match(x, /^nohostroute/)));
	};
	eq('T5: a process tunnel refuses the user\'s nohostroute, not burrow\'s',
		[ refused({ nohostroute: '1' }), refused({ nohostroute: '1', burrow_nohostroute: '1' }), refused({}) ], [ 1, 0, 0 ]);

	// Burrow's on a plain peer would leave the server without its host route.
	uci = reset(config({}, { nohostroute: '1', burrow_nohostroute: '1' }));
	net().peer_a = { '.type': 'wireguard_pv_a', interface: 'pv_a', public_key: KEY, endpoint_host: S1, endpoint_port: '51820' };
	ok('T5: a plain peer is brought up', _apply.bring_up('pv_a', uci));
	eq('T5: without burrow\'s nohostroute left on it', [ net().pv_a.nohostroute, net().pv_a.burrow_nohostroute ], [ null, null ]);
}

// ════════════════════════════════════════════════════════════════════════
// T6 — is the relay ready?
// ════════════════════════════════════════════════════════════════════════
{
	let uci = reset(config({ transport: 'stealth' }));
	READY_ASKS = [];
	let r = _apply.apply(uci, 'a');
	eq('T6: without a relay the instance is not brought up', [ r.state, r.waiting_for_uplink, ifups() ], [ 'failure', true, [] ]);
	ok('T6: the reason is the relay', match(_underlay.waiting('a') || '', /^transport: .*"stealth".*relay/), _underlay.waiting('a'));
	ok('T6: the apply says that, and not that it waits for an uplink',
		match(r.error || '', /relay/) && !match(r.error, /uplink|^transport:/), r.error);
	eq('T6: nor does the log', [ said(/^a: .*"stealth".*relay/), said(/uplink/) ], [ 1, 0 ]);
	ok('T6: the status carries it', match((_status.status(cursor(), 'a').uplink_wait || {}).reason || '', /relay/));
	let ask = READY_ASKS[0];
	eq('T6: the relay is asked for with all it needs', [ ask.instance, ask.interface, ask.transport, ask.mode, ask.server, ask.listen, ask.uplink, ask.dry ],
		[ 'a', 'pv_a', 'stealth', 'proton-tls', { host: S1, port: 443 }, { host: '127.0.0.1', port: 28460 }, 'wan', false ]);

	// The tick keeps it so, quietly and without a write.
	net().pv_a.auto = '0';
	let before = sprintf('%J', global.MOCK_UCI);
	for (let n in [ 1, 2, 3 ])
		eq('T6: tick ' + n + ' leaves it waiting', _rotate.uplink_reconcile(cursor()).a, 'waiting');
	eq('T6: no ifup, no change, one line in the log', [ ifups(), sprintf('%J', global.MOCK_UCI) == before, length(filter(LOG, (l) => index(l, 'a: ') == 0)) ],
		[ [], true, 1 ]);
	// A rotation is held before it touches the peer.
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	r = _rotate.rotate(cursor(), 'a');
	eq('T6: a rotation is skipped with the same reason', [ r.skipped, r.waiting_for_uplink, !!match(r.reason, /uplink/), !!match(r.detail, /relay/) ],
		[ true, true, false, true ]);
	eq('T6: before it touches the peer', sprintf('%J', global.MOCK_UCI) == before, true);
	list([ server('NL#1', S1) ]);

	// The relay is there: the next tick brings the tunnel up, a boot (no park
	// record) included.
	READY = true;
	eq('T6: once the relay is ready the tick brings it up', [ _rotate.uplink_reconcile(cursor()).a, ifups() ], [ 'brought up', [ 'ifup pv_a' ] ]);
	unlink(IFUP_LOG);
	unlink(RUN + '/burrow/burrow_uplink_a.json');
	eq('T6: and after a boot, which netifd does not start it on', [ _rotate.uplink_reconcile(cursor()).a, ifups() ], [ 'brought up', [ 'ifup pv_a' ] ]);
	// A new registration still owed to the interface is brought up too.
	unlink(IFUP_LOG);
	_registration.record('a', 'relayed', { public_key: KEY, addresses: [ '10.64.1.2/32' ], id: 'dev-a-1',
		expires_at: time() + 86400 }, KEY, null, 7, 'relayed1');
	let c = _apply.catch_up(cursor(), 'a');
	eq('T6: a catch-up brings it up, whatever auto says', [ c.restarted, ifups() ], [ true, [ 'ifup pv_a' ] ]);

	// The relay of the current server is there, the next one's is not: the
	// rotation stops at the first candidate and puts the peer back.
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	let on = peer().burrow_server_host;
	READY = (ask) => (ask.dry || ask.server.host == on) ? { ready: true } : { ready: false, reason: 'not yet' };
	unlink(IFUP_LOG);
	r = _rotate.rotate(cursor(), 'a');
	eq('T6: a rotation whose relay does not come up goes back', [ r.skipped, !!match(r.reason, /uplink/), r.detail, r.restored,
		peer().burrow_server_host == on, ifups() ], [ true, false, 'transport: not yet', true, true, [ 'ifup pv_a' ] ]);
	list([ server('NL#1', S1) ]);
	READY = true;

	// Without an uplink nobody asks for a relay: there is no device for it.
	READY_ASKS = [];
	reset(config({ transport: 'stealth' }), outage());
	_apply.apply(cursor(), 'a');
	eq('T6: with no uplink the relay is not asked for', READY_ASKS, []);
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T7 — a section that does not fit
// ════════════════════════════════════════════════════════════════════════
{
	READY = true;
	// Every way a relay's section can be half there.
	for (let c in [
		[ 'no transport', (p, i) => { delete p.burrow_transport; } ],
		[ 'no mode', (p, i) => { delete p.burrow_relay_mode; } ],
		[ 'an unknown mode', (p, i) => { p.burrow_relay_mode = 'carrier-pigeon'; } ],
		[ 'no server address', (p, i) => { delete p.burrow_server_host; } ],
		[ 'a server name', (p, i) => { p.burrow_server_host = 'relay.example.net'; } ],
		[ 'the loopback as the server', (p, i) => { p.burrow_server_host = '127.0.0.1'; } ],
		[ 'no server port', (p, i) => { delete p.burrow_server_port; } ],
		[ 'a server port that is none', (p, i) => { p.burrow_server_port = '0'; } ],
		[ 'the server as the endpoint', (p, i) => { p.endpoint_host = S1; } ],
		[ 'another port than the instance\'s', (p, i) => { p.endpoint_port = '28470'; } ],
		[ 'no port of the instance', (p, i) => { delete i.burrow_relay_port; } ],
		[ 'a port another instance has', (p, i) => { net().pv_b.burrow_relay_port = PORT; } ],
		[ 'no nohostroute', (p, i) => { delete i.nohostroute; } ],
		[ 'only the loopback left', (p, i) => { for (let o in RELAY_OPTIONS) delete p[o]; } ]
	]) {
		reset(config({ transport: 'stealth' }));
		_apply.apply(cursor(), 'a');
		unlink(IFUP_LOG);
		unlink(IFDOWN_LOG);
		c[1](peer(), net().pv_a);
		let at = _transport.server_of(cursor(), 'pv_a');
		ok('T7 ' + c[0] + ': there is no server to name', at.host == null && at.problem != null, sprintf('%J', at));
		_rotate.uplink_reconcile(cursor());
		eq('T7 ' + c[0] + ': no guard for the loopback', filter(guards(), (g) => match(g, /^127/)), []);
		ok('T7 ' + c[0] + ': not brought up', !_apply.bring_up('pv_a', cursor()));
		eq('T7 ' + c[0] + ': no ifup at all', ifups(), []);
		ok('T7 ' + c[0] + ': parked, with what is wrong with it', index(_underlay.waiting('a') || '', 'transport: ' + at.problem) == 0, _underlay.waiting('a'));
		eq('T7 ' + c[0] + ': the status names no server', _status.status(cursor(), 'a').endpoint, null);
		DUMP = router(true);
		_rotate.uplink_reconcile(cursor());
		eq('T7 ' + c[0] + ': one that is up is taken down', ifdowns(), [ 'pv_a' ]);
		DUMP = router();
		delete net().pv_b.burrow_relay_port;
		_apply.apply(cursor(), 'a');
		eq('T7 ' + c[0] + ': the next apply writes it whole', [ (_transport.server_of(cursor(), 'pv_a') || {}).host, ifups() ], [ S1, [ 'ifup pv_a' ] ]);
	}

	// The setting changed and the peer is still the old one: neither stands in
	// for the other.
	for (let c in [ [ null, 'stealth' ], [ 'stealth', 'wrapped' ], [ 'stealth', null ], [ null, 'bogus' ] ]) {
		let how = sprintf('T7 %s to %s: ', c[0] || 'udp', c[1] || 'udp');
		reset(config({ transport: c[0] }));
		_apply.apply(cursor(), 'a');
		unlink(IFUP_LOG);
		unlink(IFDOWN_LOG);
		if (c[1]) global.MOCK_UCI.burrow.a.transport = c[1]; else delete global.MOCK_UCI.burrow.a.transport;
		DUMP = router(true);
		_rotate.uplink_reconcile(cursor());
		eq(how + 'the tunnel on the old one is taken down', ifdowns(), [ 'pv_a' ]);
		eq(how + 'and netifd is kept from starting it', net().pv_a.tunlink, _underlay.NO_UPLINK);
		DUMP = router();
		_rotate.uplink_reconcile(cursor());
		eq(how + 'it is not brought back', ifups(), []);
		ok(how + 'and says why', match(_underlay.waiting('a') || '', /^transport: /), _underlay.waiting('a'));
	}
	// An apply the transport is refused in does not leave the old tunnel up.
	reset(config({}));
	_apply.apply(cursor(), 'a');
	unlink(IFDOWN_LOG);
	global.MOCK_UCI.burrow.a.transport = 'bogus';
	let r = _apply.apply(cursor(), 'a');
	eq('T7: an apply of an unknown transport is refused, and the udp tunnel goes down', [ r.state, r.error, ifdowns() ],
		[ 'failure', NOT_OFFERED, [ 'pv_a' ] ]);
	reset(config({}));
	_apply.apply(cursor(), 'a');
	unlink(IFDOWN_LOG);
	unlink(IFUP_LOG);
	global.MOCK_UCI.burrow.a.transport = 'stealth';
	global.RELAYED_ANSWER = null;
	r = _apply.apply(cursor(), 'a');
	eq('T7: so does an apply the provider gives no relay for', [ r.state, r.restored, ifdowns(), ifups() ], [ 'failure', false, [ 'pv_a' ], [] ]);
	ok('T7: and it is parked', match(_underlay.waiting('a') || '', /^transport: /), _underlay.waiting('a'));
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T8 — nothing is left behind
// ════════════════════════════════════════════════════════════════════════
{
	READY = true;
	const WAS = json(readfile(HERE + '/fixtures/transport_udp_uci.json'));
	let applied = function() {
		reset(config({ transport: 'stealth' }));
		_apply.apply(cursor(), 'a');
	};
	// The same sections, whatever order the options were written in.
	let set_of = (list) => sort(map(list, (x) => sprintf('%J', [ x[0], sort(map(keys(x[1]), (k) => k + '=' + sprintf('%J', x[1][k]))) ])));
	applied();
	delete global.MOCK_UCI.burrow.a.transport;
	_apply.apply(cursor(), 'a');
	eq('T8: back on udp the configuration is what udp writes', set_of(written()), set_of(WAS.applied));

	applied();
	_apply.disconnect(cursor(), 'a');
	eq('T8: a disconnect leaves only the port, which stays the instance\'s', [ traces('burrow_relay_port'), peers('pv_a'), net().pv_a.nohostroute, guards() ],
		[ [], [], null, [] ]);
	applied();
	delete peer().burrow_server_host;
	_apply.disconnect(cursor(), 'a');
	eq('T8: of half a section as well', [ traces('burrow_relay_port'), peers('pv_a'), net().pv_a.nohostroute ], [ [], [], null ]);
	reset(config({}, { nohostroute: '1', burrow_nohostroute: '1', burrow_relay_port: PORT }));
	net().peer_a = { '.type': 'wireguard_pv_a', interface: 'pv_a', public_key: KEY, endpoint_host: S1, endpoint_port: '51820' };
	_apply.disconnect(cursor(), 'a');
	eq('T8: a plain peer stays, without what a relay left on its interface', [ traces(), length(peers('pv_a')), net().pv_a.nohostroute ], [ [], 1, null ]);
	applied();
	_apply.clear_credentials(cursor(), 'a');
	eq('T8: a clear leaves nothing', set_of(written()), set_of(WAS.cleared));
	applied();
	_apply.delete_instance(cursor(), 'a');
	eq('T8: nor does a delete', set_of(written()), set_of(WAS.deleted));
	applied();
	net().pv_a.vpn_type = 'other';
	_apply.delete_instance(cursor(), 'a');
	eq('T8: nor on an interface that is not burrow\'s to delete', [ traces(), net().pv_a.nohostroute, net().pv_a.proto ], [ [], null, 'wireguard' ]);
	applied();
	_apply.stop_tunnel_keep_guards(cursor(), 'pv_a');
	eq('T8: nor does the stop before a change of account', [ traces(), net().pv_a.nohostroute ], [ [], null ]);
	applied();
	_apply.tear_down_peer(cursor(), 'pv_a');
	eq('T8: a peer taken down for IPv6 leaves only the port, and the hold of an instance that is on',
		[ traces('burrow_relay_port', 'burrow_hold'), net().pv_a.nohostroute, net().pv_a.auto ], [ [], null, '0' ]);
	applied();
	net().pv_a.vpn_type = 'other';
	_routing.uninstall(cursor());
	eq('T8: a removal leaves nothing on an interface that stays', [ traces(), net().pv_a.nohostroute, peers('pv_a') ], [ [], null, [] ]);
	reset(config({ transport: 'stealth' }, { nohostroute: '1', vpn_type: 'other' }));
	_apply.apply(cursor(), 'a');
	net().pv_a.vpn_type = 'other';
	_routing.uninstall(cursor());
	eq('T8: but the user\'s own nohostroute', [ traces(), net().pv_a.nohostroute ], [ [], '1' ]);

	// A rotation whose candidates all fail, on either transport.
	list([ server('NL#1', S1), server('NL#2', S2), server('NL#3', S3) ]);
	for (let t in [ null, 'stealth' ]) {
		reset(config({ transport: t }));
		_apply.apply(cursor(), 'a');
		let before = set_of(written());
		unlink(IFUP_OK);
		let r = _rotate.rotate(cursor(), 'a');
		writefile(IFUP_OK, '');
		eq(sprintf('T8: a failed rotation over %s is put back', t || 'udp'), r.restored, true);
		eq('T8: as it was', set_of(written()), before);
	}
	// The setting changed since: the old peer is not what is asked for, and
	// is not put back.
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	delete global.MOCK_UCI.burrow.a.transport;
	unlink(RUN + '/burrow/burrow_uplink_a.json');
	let saved = _apply.current_peer(cursor(), 'pv_a');
	_apply.restore_peer(cursor(), 'pv_a', { ...saved });
	eq('T8: a snapshot over a relay is put back whole', _transport.server_of(cursor(), 'pv_a').problem, null);

	// An apply whose servers do not answer, after the transport was changed.
	for (let c in [ [ null, 'stealth' ], [ 'stealth', null ] ]) {
		reset(config({ transport: c[0] }));
		_apply.apply(cursor(), 'a');
		if (c[1]) global.MOCK_UCI.burrow.a.transport = c[1]; else delete global.MOCK_UCI.burrow.a.transport;
		unlink(IFUP_OK);
		let r = _apply.apply(cursor(), 'a');
		writefile(IFUP_OK, '');
		eq(sprintf('T8: %s to %s with no answer does not go back', c[0] || 'udp', c[1] || 'udp'),
			[ r.state, r.restored, _transport.server_of(cursor(), 'pv_a').transport ], [ 'failure', false, c[1] || 'udp' ]);
		ok('T8: and says so', match(r.error || '', /transport/), r.error);
		if (!c[1])
			eq('T8: with nothing of the relay', [ traces(), net().pv_a.nohostroute, net().pv_a.auto ], [ [], null, '1' ]);
	}
	// A snapshot of plain UDP put back over a relay's peer takes all of it away.
	reset(config({}));
	_apply.apply(cursor(), 'a');
	saved = _apply.current_peer(cursor(), 'pv_a');
	global.MOCK_UCI.burrow.a.transport = 'stealth';
	_apply.apply(cursor(), 'a');
	_apply.restore_peer(cursor(), 'pv_a', saved);
	eq('T8: a udp snapshot put back over a relay', [ traces(), net().pv_a.nohostroute, net().pv_a.auto, peer().endpoint_host ], [ [], null, '1', saved.endpoint_host ]);
	list([ server('NL#1', S1) ]);
	READY = null;

	// The change to an account that does not offer the transport is asked
	// about, never made silently.
	let caps = function(p) { return _instance.provider(p).provider.capabilities; };
	let plan = function(raw, to, confirm) {
		return _account.switch_plan(raw, caps('relayed'), caps(to), null, 'relayed', to, confirm);
	};
	let p = plan({ transport: 'stealth' }, 'local');
	eq('T8: a transport the new account does not offer needs a confirmation', p.needs, [ { what: 'transport', current: 'stealth', proposed: 'udp' } ]);
	p = plan({ transport: 'stealth' }, 'local', { transport: 'udp' });
	eq('T8: confirmed, the option goes and is said', [ p.needs, index(p.unset, 'transport') >= 0, length(filter(p.notes, (n) => match(n, /stealth/))) ], [ [], true, 1 ]);
	p = plan({ transport: 'stealth' }, 'relayed');
	eq('T8: one it does offer stays', [ p.needs, index(p.unset, 'transport') ], [ [], -1 ]);
	// Nor one that does not carry the hop mode the instance has there.
	const T = caps('relayed').transports[0];
	T.hop_modes = [ 'standard' ];
	p = plan({ transport: 'stealth', hop_mode: 'standard' }, 'relayed');
	eq('T8: a transport that carries the hop mode there stays', p.needs, []);
	p = plan({ transport: 'stealth' }, 'relayed');
	eq('T8: the usual one there included', p.needs, []);
	p = plan({ transport: 'stealth', hop_mode: 'double' }, 'relayed');
	eq('T8: one that does not needs a confirmation', p.needs, [ { what: 'transport', current: 'stealth', proposed: 'udp' } ]);
	p = plan({ transport: 'stealth', hop_mode: 'double' }, 'relayed', { transport: 'udp' });
	eq('T8: confirmed, the transport goes and the hop mode stays', [ p.needs, index(p.unset, 'transport') >= 0, exists(p.set, 'hop_mode'),
		length(filter(p.notes, (n) => match(n, /"stealth" does not carry .*"double"/))) ], [ [], true, false, 1 ]);
	delete T.hop_modes;
	p = plan({}, 'local');
	eq('T8: and without the option nothing is asked', [ p.needs, index(p.unset, 'transport') ], [ [], -1 ]);
}

// ════════════════════════════════════════════════════════════════════════
// T9 — what a power cut leaves
// ════════════════════════════════════════════════════════════════════════
// netifd starts what the file says, before anything of burrow runs. So the
// file is looked at after every commit an operation makes, not only at its
// end: the mock copies a configuration as it commits it (MOCK_UCI_STAGED),
// through json(), which is where this listens.
const real_json = json;
// With `die_at` the operation is killed right after that commit: nothing it
// would have done next is done.
const KILLED = 'killed after a commit';
function after_each_commit(fn, die_at) {
	let seen = [], disk = {};
	for (let c in [ 'burrow', 'network' ])
		disk[c] = real_json(sprintf('%J', global.MOCK_UCI[c]));
	global.MOCK_UCI_DURABLE = { ...disk };
	global.MOCK_UCI_STAGED = true;
	global.json = function(t) {
		let v = real_json(t);
		if (type(v) == 'object' && type(v.a) == 'object' && v.a['.type'] == 'instance')
			disk.burrow = real_json(t);
		else if (type(v) == 'object' && type(v.pv_b) == 'object' && v.pv_b['.type'] == 'interface')
			disk.network = real_json(t);
		else
			return v;
		push(seen, { ...disk });
		if (die_at != null && length(seen) >= die_at)
			die(KILLED);
		return v;
	};
	try {
		fn();
	} catch (e) {
		if (index('' + e, KILLED) < 0)
			die(e);
	}
	global.json = real_json;
	global.MOCK_UCI_STAGED = false;
	return seen;
}
// What netifd would start instance a's interface on at a boot from `disk`:
// the transport of its peer, 'no peer', or null when it would not start it.
function boots(disk) {
	let i = disk.network.pv_a;
	if (!i || i.auto == '0')
		return null;
	let p = filter(values(disk.network), (x) => x['.type'] == 'wireguard_pv_a')[0];
	return p ? (p.burrow_transport || 'udp') : 'no peer';
}
// The commits after which it would be started on what it is not set to.
// Over a relay netifd starts nothing by itself.
function unsafe(seen) {
	let out = [];
	for (let n, d in seen) {
		let b = boots(d), want = (d.burrow.a || {}).transport || 'udp';
		if (b != null && (want != 'udp' || b != 'udp'))
			push(out, sprintf('commit %d of %d starts it on %s', n + 1, length(seen), b));
	}
	return out;
}
function set_to(t) {
	if (t) global.MOCK_UCI.burrow.a.transport = t; else delete global.MOCK_UCI.burrow.a.transport;
}
function sorted(list) {
	return sort(map(list, (x) => sprintf('%J', [ x[0], sort(map(keys(x[1]), (k) => k + '=' + sprintf('%J', x[1][k]))) ])));
}
// What the user may have on the interface, which decides who owns the pin.
const USERS = [ [ 'nothing of the user\'s', {} ], [ 'the user\'s tunlink', { tunlink: 'wan' } ],
	[ 'the user\'s nohostroute', { nohostroute: '1' } ] ];
const HOLD = 'burrow_hold';
// A registration the interface was never brought up on.
let generation = 100;
function owe_activation() {
	_registration.record('a', 'relayed', { public_key: KEY, addresses: [ '10.64.1.2/32' ], id: 'dev-a-1',
		expires_at: time() + 86400 }, KEY, null, ++generation, 'relayed1');
}
{
	const OPS = {
		'the gate alone': () => _apply.bring_up('pv_a', cursor()),
		'an apply': () => _apply.apply(cursor(), 'a'),
		'a rotation': () => _rotate.rotate(cursor(), 'a'),
		'a tick': () => _rotate.uplink_reconcile(cursor()),
		'a tick that finds it up': () => { DUMP = router(true); _rotate.uplink_reconcile(cursor()); DUMP = router(); },
		'a tick that finds a leak': () => {
			DUMP = router(true, [ ifc('wg0', 'wireguard', 'wg0', []) ]);
			ROUTES = { [S1]: 'wg0', [S2]: 'wg0' };
			_rotate.uplink_reconcile(cursor());
			DUMP = router();
			ROUTES = {};
		},
		'a renewal': () => _apply.renew_registration(cursor(), 'a'),
		'a catch-up': () => {
			owe_activation();
			_apply.catch_up(cursor(), 'a');
		},
		'a disconnect': () => _apply.disconnect(cursor(), 'a'),
		'a clear': () => _apply.clear_credentials(cursor(), 'a'),
		'a delete': () => _apply.delete_instance(cursor(), 'a'),
		'a change of account': () => _account.set_instance_account(cursor(), 'a', 'relayed2', {})
	};
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	READY = true;
	for (let u in USERS)
		for (let c in [ [ null, 'stealth' ], [ null, 'bogus' ], [ 'stealth', null ], [ 'stealth', 'wrapped' ] ])
			for (let what, op in OPS) {
				reset(config({ transport: c[0] }, u[1]));
				global.MOCK_UCI.burrow.relayed2 = { '.type': 'account', provider: 'relayed', label: 'r2', n: '2' };
				_apply.apply(cursor(), 'a');
				// An address edited by hand is put back first, in a commit of
				// its own, before anything of the peer is.
				net().pv_a.addresses = [ '10.99.0.1/32' ];
				set_to(c[1]);
				let was = real_json(sprintf('%J', net()));
				let seen = after_each_commit(op);
				let l = sprintf('T9 %s to %s with %s, %s: ', c[0] || 'udp', c[1] || 'udp', u[0], what);
				eq(l + 'no commit leaves the wrong tunnel to be started', unsafe(seen), []);
				// These two are refused before they do anything at all; the
				// tick holds the interface.
				if (c[1] == 'bogus' && (what == 'a catch-up' || what == 'a change of account')) {
					eq(l + 'refused, nothing written', length(seen), 0);
					continue;
				}
				eq(l + 'nor does the end', unsafe([ global.MOCK_UCI ]), []);
				// Before anything else is done, a request to the provider for
				// one: the first commit is the hold and nothing but the hold.
				if (c[0] == null && what != 'the gate alone') {
					was.pv_a.auto = '0';
					was.pv_a[HOLD] = '1';
					let first = seen[0] ? seen[0].network : {};
					eq(l + 'the hold comes first, alone', sorted(map(keys(first), (k) => [ k, first[k] ])),
						sorted(map(keys(was), (k) => [ k, was[k] ])));
				}
				for (let o in keys(net().pv_a ? u[1] : {}))
					eq(l + 'their ' + o + ' is as it was', net().pv_a[o], u[1][o]);
			}
	// An instance that is not on the router yet: its interface is made by the
	// registration, before there is a peer.
	for (let t in [ 'stealth', null ]) {
		reset(config({ transport: t }));
		delete net().pv_a;
		_registration.forget('a');
		let seen = after_each_commit(() => _apply.apply(cursor(), 'a'));
		ok(sprintf('T9: a first apply over %s is made', t || 'udp'), length(peers('pv_a')) == 1 && length(seen) > 1);
		if (t)
			eq('T9: and its interface is never there for netifd to start', unsafe(seen), []);
		else
			eq('T9: and over udp nothing holds it', filter(seen, (d) => d.network.pv_a[HOLD] != null), []);
	}
	// With candidates that do not answer, the way back included.
	for (let c in [ [ null, 'stealth' ], [ 'stealth', null ], [ 'stealth', 'stealth' ] ])
		for (let what in [ 'an apply', 'a rotation' ]) {
			reset(config({ transport: c[0] }));
			_apply.apply(cursor(), 'a');
			set_to(c[1]);
			unlink(IFUP_OK);
			let seen = after_each_commit(OPS[what]);
			writefile(IFUP_OK, '');
			eq(sprintf('T9 %s to %s, %s nobody answers: no commit leaves the wrong tunnel to be started', c[0] || 'udp',
				c[1] || 'udp', what), unsafe(seen), []);
		}
	list([ server('NL#1', S1) ]);

	// The port is reserved while the peer is still the old one.
	reset(config({}, { tunlink: 'wan' }));
	_apply.apply(cursor(), 'a');
	let seen = after_each_commit(() => _transport.claim_port(cursor(), 'pv_a'));
	eq('T9: the commit that reserves the port keeps netifd from starting the old peer',
		map(seen, (d) => [ d.network.pv_a.burrow_relay_port, d.network.pv_a.auto, d.network.pv_a[HOLD] ]), [ [ PORT, '0', '1' ] ]);

	// The hold is burrow's, and is told from an auto 0 set by hand.
	reset(config({}));
	_apply.apply(cursor(), 'a');
	set_to('bogus');
	_rotate.uplink_reconcile(cursor());
	eq('T9: a held interface says who holds it', [ net().pv_a.auto, net().pv_a[HOLD] ], [ '0', '1' ]);
	for (let off in [ '0', 'false' ]) {
		reset(config({}));
		_apply.apply(cursor(), 'a');
		net().pv_a.auto = off;
		unlink(IFUP_LOG);
		eq(sprintf('T9: one the user turned off with "%s" stays off', off),
			[ _rotate.uplink_reconcile(cursor()).a, net().pv_a.auto, ifups() ], [ 'down', off, [] ]);
		set_to('bogus');
		_rotate.uplink_reconcile(cursor());
		eq('T9: and is not taken for burrow\'s hold', [ net().pv_a.auto, net().pv_a[HOLD] ], [ off, null ]);
	}

	// auto turned on by hand over a relay, whatever the setting is by then.
	for (let t in [ 'stealth', null, 'bogus' ]) {
		reset(config({ transport: 'stealth' }));
		_apply.apply(cursor(), 'a');
		net().pv_a.auto = '1';
		delete net().pv_a[HOLD];
		set_to(t);
		_rotate.uplink_reconcile(cursor());
		eq(sprintf('T9: a relay\'s peer is not left for netifd, set to %s', t || 'udp'), [ net().pv_a.auto, net().pv_a[HOLD] ], [ '0', '1' ]);
	}
	// netifd has not loaded the hold until it is told to.
	reset(config({}));
	_apply.apply(cursor(), 'a');
	set_to('stealth');
	_rotate.rotate(cursor(), 'a');
	ok('T9: a hold that was only committed is owed to netifd', _routing.network_pending());
	_rotate.uplink_reconcile(cursor());
	ok('T9: and paid by the tick', !_routing.network_pending());

	// Put back to what the peer was made for: the hold goes, the tunnel
	// comes up and the file is what it was.
	for (let u in USERS)
		for (let how in [ 'at once', 'after a boot', 'once there is an uplink', 'brought up by hand', 'after the port was reserved' ]) {
			let l = sprintf('T9 set back with %s, %s: ', u[0], how);
			reset(config({}, u[1]));
			_apply.apply(cursor(), 'a');
			let before = sorted(written());
			set_to((how == 'after the port was reserved') ? 'stealth' : 'bogus');
			_rotate.uplink_reconcile(cursor());
			if (how == 'after the port was reserved')
				_transport.claim_port(cursor(), 'pv_a');
			eq(l + 'held', net().pv_a.auto, '0');
			set_to(null);
			unlink(IFUP_LOG);
			if (how != 'at once')
				unlink(RUN + '/burrow/burrow_uplink_a.json');
			if (how == 'once there is an uplink' && u[1].nohostroute == null) {
				DUMP = outage();
				_rotate.uplink_reconcile(cursor());
				eq(l + 'not before', ifups(), []);
				unlink(RUN + '/burrow/burrow_uplink_a.json');
				DUMP = router();
			}
			if (how == 'brought up by hand') {
				DUMP = router(true);
				eq(l + 'left up', [ _rotate.uplink_reconcile(cursor()).a, ifdowns() ], [ 'up', [] ]);
			} else {
				eq(l + 'brought up', [ _rotate.uplink_reconcile(cursor()).a, ifups() ], [ 'brought up', [ 'ifup pv_a' ] ]);
				eq(l + 'and held until it is seen up', [ net().pv_a.auto, net().pv_a[HOLD] ], [ '0', '1' ]);
				unlink(IFDOWN_LOG);
				DUMP = router(true);
				eq(l + 'which lets go of it and leaves it running', [ _rotate.uplink_reconcile(cursor()).a, ifups(), ifdowns() ],
					[ 'up', [ 'ifup pv_a' ], [] ]);
			}
			// The pin of an interface that came up by hand is made at its next
			// bring-up.
			if (how == 'brought up by hand' && u[0] == USERS[0][0])
				eq(l + 'nothing holds it', [ net().pv_a.auto, net().pv_a[HOLD] ], [ '1', null ]);
			else
				eq(l + 'the file is what it was', sorted(written()), before);
		}
	// What auto was, its absence included.
	for (let was in [ null, 'true' ]) {
		reset(config({}));
		_apply.apply(cursor(), 'a');
		if (was) net().pv_a.auto = was; else delete net().pv_a.auto;
		set_to('bogus');
		_rotate.uplink_reconcile(cursor());
		eq(sprintf('T9: with auto %J the hold is there', was), net().pv_a.auto, '0');
		set_to(null);
		_rotate.uplink_reconcile(cursor());
		DUMP = router(true);
		_rotate.uplink_reconcile(cursor());
		eq(sprintf('T9: and lifted auto is %J again', was), [ net().pv_a.auto, net().pv_a[HOLD] ], [ was, null ]);
	}
	// A held udp instance is brought up on a new registration too, and that
	// is what marks it active.
	reset(config({}));
	_apply.apply(cursor(), 'a');
	set_to('bogus');
	_rotate.uplink_reconcile(cursor());
	set_to(null);
	unlink(IFUP_LOG);
	OPS['a catch-up']();
	eq('T9: a catch-up does not take burrow\'s hold for the user\'s', ifups(), [ 'ifup pv_a' ]);

	// Started, and not up yet at the next tick: the hold stays, and what does
	// not come up is started again. One that waits for an uplink is as well.
	for (let u in USERS) {
		let l = sprintf('T9 set back with %s: ', u[0]);
		reset(config({}, u[1]));
		_apply.apply(cursor(), 'a');
		set_to('bogus');
		_rotate.uplink_reconcile(cursor());
		set_to(null);
		unlink(IFUP_LOG);
		_rotate.uplink_reconcile(cursor());
		DUMP = router();
		DUMP.interface[0].pending = true;
		eq(l + 'one that is being set up is left to it, held', [ _rotate.uplink_reconcile(cursor()).a, length(ifups()), net().pv_a[HOLD] ], [ 'pending', 1, '1' ]);
		DUMP = router();
		eq(l + 'one that did not come up is started again', [ _rotate.uplink_reconcile(cursor()).a, length(ifups()), net().pv_a[HOLD] ], [ 'brought up', 2, '1' ]);
		unlink(IFUP_OK);
		eq(l + 'an ifup that fails too', [ _rotate.uplink_reconcile(cursor()).a, _rotate.uplink_reconcile(cursor()).a, length(ifups()), net().pv_a[HOLD] ], [ 'waiting', 'waiting', 4, '1' ]);
		writefile(IFUP_OK, '');
		if (u[1].nohostroute == null) {
			DUMP = outage();
			eq(l + 'without an uplink it waits', [ _rotate.uplink_reconcile(cursor()).a, length(ifups()) ], [ 'waiting', 4 ]);
			DUMP = router();
			eq(l + 'and is started once there is one', [ _rotate.uplink_reconcile(cursor()).a, length(ifups()) ], [ 'brought up', 5 ]);
		}
		// Up is what netifd says; with no handshake it is up all the same, and
		// the watchdog's like any other.
		DUMP = router(true);
		_rotate.uplink_reconcile(cursor());
		eq(l + 'up, it is an ordinary udp instance', [ net().pv_a.auto, net().pv_a[HOLD], _underlay.waiting('a') ], [ '1', null, null ]);
	}

	// Killed after any commit, with netifd running on: what is on disk is
	// carried on by the ticks, or says why it is not.
	let carry_on = function(l, wants_up) {
		for (let n = 0; n < 3; n++) {
			DUMP = router(length(ifups()) > 0);
			_rotate.uplink_reconcile(cursor());
		}
		ok(l + 'the ticks carry on', length(ifups()) > 0 || (!wants_up && _underlay.waiting('a') != null),
			sprintf('%J', [ ifups(), _underlay.waiting('a'), net().pv_a.auto, net().pv_a[HOLD] ]));
	};
	for (let u in USERS) {
		// The way back from the hold, all of it: ticks until the file is as
		// it was.
		for (let n = 1, more = true; more && n < 12; n++) {
			reset(config({}, u[1]));
			_apply.apply(cursor(), 'a');
			let before = sorted(written());
			set_to('bogus');
			_rotate.uplink_reconcile(cursor());
			set_to(null);
			unlink(IFUP_LOG);
			unlink(IFDOWN_LOG);
			let seen = after_each_commit(() => {
				for (let i = 0; i < 3; i++) {
					DUMP = router(length(ifups()) > 0);
					_rotate.uplink_reconcile(cursor());
				}
			}, n);
			more = length(seen) >= n;
			let l = sprintf('T9 set back with %s, killed after commit %d: ', u[0], n);
			carry_on(l, true);
			eq(l + 'to where it was', sorted(written()), before);
			eq(l + 'and nothing takes it down', ifdowns(), []);
		}
		// Every operation that starts a tunnel, over what it finds held.
		for (let c in [ [ null, null ], [ null, 'stealth' ], [ 'stealth', 'stealth' ] ])
			for (let what in [ 'an apply', 'a rotation', 'a renewal', 'a catch-up', 'the gate alone' ])
				for (let n = 1, more = true; more && n < 12; n++) {
					reset(config({ transport: c[0] }, u[1]));
					_apply.apply(cursor(), 'a');
					set_to('bogus');
					_rotate.uplink_reconcile(cursor());
					set_to(c[1]);
					net().pv_a.addresses = [ '10.99.0.1/32' ];
					unlink(IFUP_LOG);
					let seen = after_each_commit(OPS[what], n);
					more = length(seen) >= n;
					// A udp peer written by an apply or a rotation is no longer
					// held; the ifup after it is that operation's, as ever.
					if (net().pv_a[HOLD] == null)
						continue;
					carry_on(sprintf('T9 %s to %s with %s, %s killed after commit %d: ', c[0] || 'udp', c[1] || 'udp', u[0], what, n),
						peer().burrow_transport == c[1]);
				}
	}

	// auto changed by the user while burrow held it: the hold is over, and
	// their value stays.
	for (let now in [ 'false', '1', 'true', null ])
		for (let back in [ 'down', 'up', 'after a boot' ]) {
			let l = sprintf('T9 auto set to %J while held, %s: ', now, back);
			reset(config({}));
			_apply.apply(cursor(), 'a');
			net().pv_a.auto = 'yes';
			set_to('bogus');
			_rotate.uplink_reconcile(cursor());
			eq(l + 'held', [ net().pv_a.auto, net().pv_a[HOLD] ], [ '0', 'yes' ]);
			if (now) net().pv_a.auto = now; else delete net().pv_a.auto;
			set_to(null);
			if (back == 'after a boot')
				unlink(RUN + '/burrow/burrow_uplink_a.json');
			DUMP = router(back == 'up');
			let seen = after_each_commit(() => _rotate.uplink_reconcile(cursor()));
			eq(l + 'it stays, the stamp goes', [ net().pv_a.auto, net().pv_a[HOLD] ], [ now, null ]);
			let last = length(seen) ? seen[length(seen) - 1].network.pv_a : {};
			eq(l + 'on disk too', [ last.auto, last[HOLD], length(seen) > 0 ], [ now, null, true ]);
		}
	// The same while the hold is still needed: a yes is held again, with what
	// it is now; a no needs none and is theirs.
	for (let c in [ [ 'true', '0', 'true' ], [ 'false', 'false', null ] ])
		for (let t in [ 'bogus', 'stealth' ]) {
			reset(config({ transport: (t == 'stealth') ? t : null }));
			_apply.apply(cursor(), 'a');
			set_to(t);
			_rotate.uplink_reconcile(cursor());
			net().pv_a.auto = c[0];
			_rotate.uplink_reconcile(cursor());
			eq(sprintf('T9: auto %s over a hold for %s', c[0], t), [ net().pv_a.auto, net().pv_a[HOLD] ], [ c[1], c[2] ]);
		}
	// A relay instance the user turned off is theirs to start.
	unlink(RUN + '/burrow/burrow_uplink_a.json');
	unlink(IFUP_LOG);
	eq('T9: and one that is off is not started', [ _rotate.uplink_reconcile(cursor()).a, ifups() ], [ 'down', [] ]);

	// The file cannot be written: nothing is started on what is in it.
	for (let what in [ 'an apply', 'a rotation' ]) {
		reset(config({}, { tunlink: 'wan' }));
		_apply.apply(cursor(), 'a');
		set_to('stealth');
		unlink(IFUP_LOG);
		unlink(IFDOWN_LOG);
		global.MOCK_UCI_REFUSE = [ 'network' ];
		let r = OPS[what]();
		global.MOCK_UCI_REFUSE = [];
		ok('T9: ' + what + ' that cannot write the hold stops there', match(r.error || '', /could not be written/), sprintf('%J', r));
		eq('T9: with nothing brought up', [ ifups(), peer().burrow_transport ], [ [], null ]);
		if (what == 'an apply')
			eq('T9: and the old tunnel taken down', ifdowns(), [ 'pv_a' ]);
	}
	reset(config({ transport: 'stealth', fixed_server: 'NL#1' }));
	_apply.apply(cursor(), 'a');
	unlink(IFUP_LOG);
	global.MOCK_UCI_REFUSE = [ 'network' ];
	let r = _apply.apply(cursor(), 'a');
	global.MOCK_UCI_REFUSE = [];
	eq('T9: nor is a relay\'s peer that could not be committed', [ r.state, ifups() ], [ 'failure', [] ]);
	reset(config({ transport: 'stealth' }));
	global.MOCK_UCI_REFUSE = [ 'network' ];
	eq('T9: a port that could not be committed is not used', _transport.claim_port(cursor(), 'pv_a').ok, false);
	global.MOCK_UCI_REFUSE = [];
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T10 — what the provider offers now
// ════════════════════════════════════════════════════════════════════════
{
	READY = true;
	let caps = _instance.provider('relayed').provider.capabilities;
	const OFFERED = caps.transports;
	for (let c in [
		[ 'no longer offers any', 'stealth', () => { delete caps.transports; }, /"stealth" is not offered by Local test provider/ ],
		[ 'no longer offers this one', 'stealth', () => { caps.transports = [ OFFERED[1] ]; }, /"stealth" is not offered by/ ],
		[ 'runs it another way now', 'stealth', () => { caps.transports = [ { id: 'stealth', mode: 'proton-tcp' } ]; }, /proton-tls.*proton-tcp/ ],
		[ 'never offered it', 'bogus', () => { peer().burrow_transport = 'bogus'; set_to('bogus'); }, /"bogus" is not offered by/ ],
		[ 'no longer carries the hop mode', 'stealth', () => { caps.transports = [ { ...OFFERED[0], hop_modes: [ 'double' ] } ]; },
			/"stealth" does not carry hop mode "standard" at Local test provider/ ],
		[ 'does not carry the one it is set to', 'stealth', () => { caps.transports = [ { ...OFFERED[0], hop_modes: [ 'standard' ] } ];
			global.MOCK_UCI.burrow.a.hop_mode = 'double'; }, /"stealth" does not carry hop mode "double" at Local test provider/ ],
		[ 'has another mode for it', 'stealth', () => { peer().burrow_relay_mode = 'udp2tcp'; }, /udp2tcp.*proton-tls/ ],
		[ 'is not installed', 'stealth', () => { global.MOCK_UCI.burrow.relayed1.provider = 'gone'; }, /"gone" is not installed/ ],
		[ 'is not known', 'stealth', () => { delete global.MOCK_UCI.burrow.relayed1; }, /no provider/ ]
	]) {
		let l = 'T10 a provider that ' + c[0] + ': ';
		reset(config({ transport: 'stealth' }));
		_apply.apply(cursor(), 'a');
		unlink(IFUP_LOG);
		c[2]();
		let s = _cmn.load_settings(cursor(), 'a');
		ok(l + 'refused', match(_transport.refusal(cursor(), s) || '', c[3]), _transport.refusal(cursor(), s));
		ok(l + 'not brought up', !_apply.bring_up('pv_a', cursor()));
		_rotate.uplink_reconcile(cursor());
		unlink(RUN + '/burrow/burrow_uplink_a.json');
		_rotate.uplink_reconcile(cursor());
		eq(l + 'by the tick or after a boot either', ifups(), []);
		unlink(IFDOWN_LOG);
		DUMP = router(true);
		eq(l + 'one that is up is taken down', [ _rotate.uplink_reconcile(cursor()).a, ifdowns() ], [ 'waiting', [ 'pv_a' ] ]);
		ok(l + 'and says why', match(_underlay.waiting('a') || '', c[3]), _underlay.waiting('a'));
		if (match(c[0], /carr/)) {
			let asked = length(global.RELAYED_CALLS), was = sprintf('%J', peer());
			ok(l + 'no rotation gets past it', !_rotate.rotate(cursor(), 'a').ok);
			eq(l + 'nor asks for a peer or touches the one there is', [ length(global.RELAYED_CALLS) - asked, sprintf('%J', peer()) == was ], [ 0, true ]);
		}
		caps.transports = OFFERED;
	}
	// Plain udp does not ask the provider: one that is gone stops no tunnel
	// that is configured.
	for (let gone in [ () => { global.MOCK_UCI.burrow.relayed1.provider = 'gone'; }, () => { delete global.MOCK_UCI.burrow.relayed1; } ]) {
		reset(config({}));
		_apply.apply(cursor(), 'a');
		gone();
		unlink(IFUP_LOG);
		ok('T10: over udp the tunnel comes up without its provider', _apply.bring_up('pv_a', cursor()) && length(ifups()) == 1);
		DUMP = router(true);
		eq('T10: and stays up', [ _rotate.uplink_reconcile(cursor()).a, ifdowns(), net().pv_a.auto ], [ 'up', [], '1' ]);
	}
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T11 — up, and no relay
// ════════════════════════════════════════════════════════════════════════
{
	for (let state in [ 'up', 'being set up' ]) {
		reset(config({ transport: 'stealth' }));
		_apply.apply(cursor(), 'a');
		unlink(IFUP_LOG);
		unlink(IFDOWN_LOG);
		DUMP = router(state == 'up');
		if (state != 'up')
			DUMP.interface[0].pending = true;
		READY_ASKS = [];
		eq('T11 ' + state + ': without a relay it is taken down', [ _rotate.uplink_reconcile(cursor()).a, ifdowns(), ifups() ], [ 'waiting', [ 'pv_a' ], [] ]);
		ok('T11 ' + state + ': and stays parked for that reason', match(_underlay.waiting('a') || '', /^transport: .*relay/), _underlay.waiting('a'));
		eq('T11 ' + state + ': the question about a tunnel that is up changes nothing, the one for the next ifup may',
			map(READY_ASKS, (a) => [ a.dry, !!a.running ]), [ [ true, true ], [ false, false ] ]);
		eq('T11 ' + state + ': nobody says connected', said(/connected/), 0);
	}
	// A relay that carries it: left alone, asked by the uplink it is on.
	READY = true;
	reset(config({ transport: 'stealth' }), router(false, [ ifc('wanb', 'dhcp', 'eth1', [ { ...DEFAULT, metric: 9 } ], { metric: 9 }) ]));
	_apply.apply(cursor(), 'a');
	net().pv_a.tunlink = net().pv_a.burrow_tunlink = 'wanb';
	DUMP = router(true, [ ifc('wanb', 'dhcp', 'eth1', [ { ...DEFAULT, metric: 9 } ], { metric: 9 }) ]);
	READY_ASKS = [];
	eq('T11: with its relay it stays up', [ _rotate.uplink_reconcile(cursor()).a, ifdowns() ], [ 'up', [] ]);
	eq('T11: the relay is asked for on the uplink the tunnel is pinned to', map(READY_ASKS, (a) => [ a.uplink, a.dry ]), [ [ 'wanb', true ] ]);
	eq('T11: and netifd still may not start it', [ net().pv_a.auto, net().pv_a[HOLD] ], [ '0', '1' ]);
	READY = (ask) => (ask.dry ? { ready: false, reason: 'it stopped' } : { ready: true });
	unlink(IFUP_LOG);
	unlink(IFDOWN_LOG);
	eq('T11: a relay that died takes the tunnel with it, and both come back', [ _rotate.uplink_reconcile(cursor()).a, ifdowns(), ifups() ],
		[ 'brought up', [ 'pv_a' ], [ 'ifup pv_a' ] ]);
	READY = (ask) => ({ ready: false, reason: 'it stopped' });
	eq('T11: or wait, when it cannot be started', [ _rotate.uplink_reconcile(cursor()).a, _underlay.waiting('a') ], [ 'waiting', 'transport: it stopped' ]);
	// No uplink left: netifd takes a udp tunnel down by its tunlink, and
	// follows none over a relay.
	READY = true;
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	DUMP = outage();
	DUMP.interface[0].up = true;
	eq('T11: with no uplink left it goes down', [ _rotate.uplink_reconcile(cursor()).a, ifdowns() ], [ 'waiting', [ 'pv_a' ] ]);
	ok('T11: and waits for one', match(_underlay.waiting('a') || '', /^no uplink covers/), _underlay.waiting('a'));
	reset(config({}));
	_apply.apply(cursor(), 'a');
	DUMP = outage();
	DUMP.interface[0].up = true;
	eq('T11: which is netifd\'s to do over udp', [ _rotate.uplink_reconcile(cursor()).a, ifdowns() ], [ 'up', [] ]);
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T12 — no peer at all
// ════════════════════════════════════════════════════════════════════════
{
	READY = true;
	for (let u in USERS) {
		let l = 'T12 with ' + u[0] + ': ';
		reset(config({ transport: 'stealth' }, u[1]));
		let s = _cmn.load_settings(cursor(), 'a');
		ok(l + 'a relay transport without a connection is refused', match(_transport.refusal(cursor(), s) || '', /^transport: .*no connection/));
		ok(l + 'not brought up', !_apply.bring_up('pv_a', cursor()));
		eq(l + 'by the tick either', [ _rotate.uplink_reconcile(cursor()).a, ifups() ], [ 'waiting', [] ]);
		eq(l + 'nor by netifd', net().pv_a.auto, '0');
		unlink(IFDOWN_LOG);
		DUMP = router(true);
		_rotate.uplink_reconcile(cursor());
		eq(l + 'one that is up is taken down', ifdowns(), [ 'pv_a' ]);
	}
	for (let hand in [ 'after a disconnect', 'never applied' ]) {
		reset(config({ transport: 'stealth' }));
		if (hand == 'after a disconnect') {
			_apply.apply(cursor(), 'a');
			_apply.disconnect(cursor(), 'a');
			global.MOCK_UCI.burrow.a.enabled = '1';
		}
		owe_activation();
		unlink(IFUP_LOG);
		let c = _apply.catch_up(cursor(), 'a');
		let rec = _registration.read('a');
		eq('T12 ' + hand + ': a catch-up brings nothing up and says so', [ c.caught_up, !!match(c.waiting_for_uplink || '', /no connection/), ifups() ], [ false, true, [] ]);
		ok('T12 ' + hand + ': and the registration is not marked as brought up', rec.gen == generation && rec.active_gen !== generation, sprintf('%J', [ rec.gen, rec.active_gen ]));
	}
	// A rotation is no way around it: it writes a connection of its own, whole,
	// and the gate in front of the ifup is asked about that one.
	for (let ready in [ true, null ]) {
		READY = ready;
		reset(config({ transport: 'stealth' }));
		let seen = after_each_commit(() => _rotate.rotate(cursor(), 'a'));
		eq(sprintf('T12: a rotation without a peer makes one, and %s', ready ? 'brings it up' : 'waits for its relay'),
			[ (_transport.server_of(cursor(), 'pv_a') || {}).host, ifups(), unsafe(seen) ], [ S1, ready ? [ 'ifup pv_a' ] : [], [] ]);
	}
	READY = true;
	// Over udp it is what it was: nothing to refuse, and an interface turned
	// off is no debt.
	reset(config({}, { auto: '0' }));
	eq('T12: over udp no peer is no refusal', _transport.refusal(cursor(), _cmn.load_settings(cursor(), 'a')), null);
	owe_activation();
	eq('T12: and a catch-up leaves an interface that is off', [ _apply.catch_up(cursor(), 'a').caught_up, ifups() ], [ true, [] ]);
	READY = null;
}

// ════════════════════════════════════════════════════════════════════════
// T13 — the user's nohostroute is put back as it was
// ════════════════════════════════════════════════════════════════════════
{
	READY = true;
	const WAYS = {
		'back to udp': () => { set_to(null); _apply.apply(cursor(), 'a'); },
		'a disconnect': () => _apply.disconnect(cursor(), 'a'),
		'a clear': () => _apply.clear_credentials(cursor(), 'a'),
		'a stop before a change of account': () => _apply.stop_tunnel_keep_guards(cursor(), 'pv_a'),
		'an IPv6 teardown': () => _apply.tear_down_peer(cursor(), 'pv_a'),
		'a delete': () => { net().pv_a.vpn_type = 'other'; _apply.delete_instance(cursor(), 'a'); },
		'a removal': () => { net().pv_a.vpn_type = 'other'; _routing.uninstall(cursor()); }
	};
	for (let was in [ null, '0', 'false', '1', 'true' ])
		for (let what, way in WAYS) {
			reset(config({ transport: 'stealth' }, { nohostroute: was }));
			_apply.apply(cursor(), 'a');
			// Twice: the second one finds burrow's own.
			_apply.apply(cursor(), 'a');
			eq(sprintf('T13 nohostroute %J: over a relay netifd makes no host route', was),
				[ net().pv_a.nohostroute, net().pv_a.burrow_nohostroute ], (was == '1' || was == 'true') ? [ was, null ] : [ '1', '1' ]);
			way();
			eq(sprintf('T13 nohostroute %J: %s puts it back', was, what),
				[ net().pv_a.nohostroute, filter(keys(net().pv_a), (k) => match(k, /^burrow_nohostroute/)) ], [ was, [] ]);
		}
	// A yes of theirs in the other spelling is no less theirs beside the stamp.
	reset(config({ transport: 'stealth' }));
	_apply.apply(cursor(), 'a');
	net().pv_a.nohostroute = 'true';
	eq('T13: a value burrow does not write is not taken for burrow\'s', _transport.user_nohostroute(cursor(), 'pv_a'), true);
	// Changed by the user meanwhile: their last word is what stays.
	for (let now in [ '0', 'true', null ]) {
		reset(config({ transport: 'stealth' }, { nohostroute: 'false' }));
		_apply.apply(cursor(), 'a');
		if (now) net().pv_a.nohostroute = now; else delete net().pv_a.nohostroute;
		_apply.disconnect(cursor(), 'a');
		eq(sprintf('T13: changed to %J meanwhile, that stays', now), net().pv_a.nohostroute, now);
		reset(config({ transport: 'stealth' }, { nohostroute: 'false' }));
		_apply.apply(cursor(), 'a');
		if (now) net().pv_a.nohostroute = now; else delete net().pv_a.nohostroute;
		_apply.apply(cursor(), 'a');
		_apply.disconnect(cursor(), 'a');
		eq(sprintf('T13: over a further apply too (%J)', now), net().pv_a.nohostroute, now);
	}
	// Both spellings of yes are the same word over a relay...
	for (let yes in [ '1', 'true' ]) {
		reset(config({ transport: 'stealth' }, { nohostroute: yes }), outage());
		let r = _apply.apply(cursor(), 'a');
		eq(sprintf('T13: over a relay the user\'s "%s" asks for no uplink', yes),
			[ r.state, _underlay.decide(cursor(), _cmn.load_settings(cursor(), 'a')).mode, ifups(), net().pv_a.tunlink ],
			[ 'success', 'nohostroute', [ 'ifup pv_a' ], null ]);
		DUMP.interface[0].up = true;
		eq(sprintf('T13: and "%s" stays unpinned while it is up', yes), [ _rotate.uplink_reconcile(cursor()).a, net().pv_a.tunlink, ifdowns() ], [ 'up', null, [] ]);
	}
	// ...and over udp only "1" is, as it always was.
	reset(config({}, { nohostroute: 'true' }), outage());
	let r = _apply.apply(cursor(), 'a');
	eq('T13: over udp "true" is read as it was', [ r.state, _underlay.decide(cursor(), _cmn.load_settings(cursor(), 'a')).mode, ifups(), net().pv_a.nohostroute ],
		[ 'failure', 'managed', [], 'true' ]);
	READY = null;
}

system('rm -rf ' + CDIR);
printf('\n%s\n', fails ? sprintf('%d TRANSPORT TEST(S) FAILED', fails) : 'ALL TRANSPORT TESTS PASSED');
exit(fails ? 1 : 0);
