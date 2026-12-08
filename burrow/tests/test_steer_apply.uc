#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// A steered instance's lookup rules and its interface's routing table, through
// every path that writes one of them.
//
// The lookup rule `in <net> lookup <table>` sends a steered network into the
// table the tunnel's routes are in, and those routes are in the interface's
// ip4table (ip6table for IPv6). When the two name different tables the
// network finds no route there and falls through to the main table: with the
// kill switch off it leaves by the WAN while the tunnel shows connected, with
// it on it is cut off. So at the end of every path below, each stamped lookup
// rule names its interface's table:
//
// - an Apply that connects with a new table;
// - an Apply that changes the table and then fails before any connect;
// - the catch-up of owed routing, with a table change saved;
// - a rotation with a table change saved and not applied;
// - the daemon's reconcile pass, on a router where an earlier version left
//   them apart: it brings the rule to the interface's table and does not
//   restart the interface.
//
// The instance runs on the offline 'local' provider (tests/fixtures/loader).
// Uses the mock 'uci'/'ubus' modules; `KEY` comes from run.sh.

'use strict';

global.MOCK_UCI_ADOPT = true;

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

import { unlink, mkdir, writefile, readfile } from 'fs';
import { cursor } from 'uci';

const _cmn = require('burrow.common');
const _registration = require('burrow.registration');
const _apply = require('burrow.apply');
const SV = loadfile(HERE + '/fixtures/servers.uc')();

// Off-device `ifup` fails; the marker makes apply()'s own connect succeed
// (tests/stubs/ifup). Rotation captures _apply.connect_one when burrow.rotate
// is required, and its verify step needs `wg`, so it gets a connect that
// writes the peer the way the real one does and reports success.
writefile(STATE + '/ifup-ok', '');
_apply.connect_one = function(uci, iface, server, env) {
	env.uci = uci;
	let b = _apply.build_peer(env, server);
	env.peer = b.peer || null;
	if (b.error)
		return false;
	_apply.write_relay(uci, iface, server, b.peer, env.res.s, b.entry);
	uci.commit('network');
	return true;
};
const _rotate = require('burrow.rotate');
const _routing = require('burrow.routing');

// One plain uplink for the underlay gate, and a netifd that accepts a reload.
_routing.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp',
		l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0,
			nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
_routing.stack_refusal = function(dev) { return null; };
writefile(STATE + '/ubus-reload-ok', '');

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

// The mock names a new section from a counter of the module instance that
// made the cursor, and the product's own cursors count from 1 as well: a rule
// added through this file's cursor and a peer added through the product's
// would share a name, the later one replacing the earlier. So this file's
// counter starts far above anything the product reaches here.
{
	let c = cursor();
	for (let i = 0; i < 4096; i++)
		c.add('scratch', 'x');
	delete global.MOCK_UCI.scratch;
}

let cdir = RUN + '/psteer_' + time();
mkdir(cdir);
SV.write(SV.doc([
	SV.server('NL#1', { country: 'nl', city: 'Amsterdam', host: '1.2.3.4', key: KEY, ipv6: true }),
	SV.server('NL#2', { country: 'nl', city: 'Amsterdam', host: '5.6.7.8', key: KEY })
]), _cmn.cache_file_path({ cache_dir: cdir }, 'local'));

// A registered instance `main` on interface `burrow` that steers the guest
// network through table 101, kill switch `ks`.
//
// The configuration is replaced in place: a cursor some module opened before
// this ran reads the same store as every cursor opened later.
function device(ks) {
	let fresh = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir },
			main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1',
				hop_mode: 'standard', locations: [ 'nl' ], ipv6_mode: 'block', auto_routing: '0',
				source_network: [ 'guest' ], routing_table: '101', killswitch: ks } },
		network: { lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24' },
			wan: { '.type': 'interface', proto: 'dhcp', device: 'eth0' },
			guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24' },
			burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow' } },
		firewall: { zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
			zguest: { '.type': 'zone', name: 'guest', network: [ 'guest' ] } },
		dhcp: {}
	};
	global.MOCK_UCI = global.MOCK_UCI || {};
	for (let k in keys(global.MOCK_UCI))
		delete global.MOCK_UCI[k];
	for (let k, v in fresh)
		global.MOCK_UCI[k] = v;
	_registration.forget('main');
	_registration.record('main', 'local', { public_key: KEY, addresses: [ '10.64.1.2/32' ],
		id: 'dev-main-1', expires_at: time() + 86400 }, KEY, null, 1, 'local1');
	unlink(RUN + '/burrow_rotate_main.lock');
	unlink(STATE + '/ifup.log');
	unlink(STATE + '/ifdown.log');
	return cursor();
}

// What the steered network is sent into, and where the tunnel's routes are.
function picture() {
	let n = global.MOCK_UCI.network;
	let lookups = [], lookups6 = [];
	for (let k, sec in n)
		if (sec.burrow_managed == '1' && sec.burrow_iface == 'burrow') {
			if (sec['.type'] == 'rule' && sec.burrow_role == 'steer_lookup')
				push(lookups, sec.lookup);
			if (sec['.type'] == 'rule6' && sec.burrow_role == 'steer_v6_lookup')
				push(lookups6, sec.lookup);
		}
	return { lookups: lookups, lookups6: lookups6, ip4table: n.burrow.ip4table, ip6table: n.burrow.ip6table };
}
// Every stamped lookup names the interface's table, and there is one.
function together(p) {
	if (length(p.lookups) != 1 || p.ip4table == null)
		return false;
	for (let t in p.lookups)
		if (t != p.ip4table)
			return false;
	for (let t in p.lookups6)
		if (t != p.ip6table)
			return false;
	return true;
}
// The tables of the instance's stamped bypass routes.
function locals() {
	let out = [];
	for (let k, sec in global.MOCK_UCI.network)
		if (sec['.type'] == 'route' && sec.burrow_role == 'steer_local' && sec.burrow_iface == 'burrow')
			push(out, sec.table);
	return out;
}
function set_table(t) {
	global.MOCK_UCI.burrow.main.routing_table = t;
}
function log_of(f) {
	return trim(readfile(STATE + '/' + f) || '');
}

for (let ks in [ '0', '1' ]) {
	let tag = sprintf('kill switch %s', (ks == '1') ? 'on' : 'off');

	// Connected through 101, then an Apply that connects with 102.
	let uci = device(ks);
	let a = _apply.apply(uci, 'main');
	let p0 = picture();
	ok(tag + ': connected, the rule and the interface on 101', a.state == 'success' && together(p0) &&
		p0.ip4table == '101', sprintf('%J %J', a, p0));
	set_table('102');
	a = _apply.apply(cursor(), 'main');
	let p1 = picture();
	ok(tag + ': an Apply that connects with 102 moves both there', a.state == 'success' && together(p1) &&
		p1.ip4table == '102', sprintf('%J %J', a.error, p1));

	// The table changed together with a pin to a server the list does not
	// have: the Apply fails after the routing is enforced, before any connect.
	uci = device(ks);
	_apply.apply(uci, 'main');
	set_table('102');
	global.MOCK_UCI.burrow.main.exit_mode = 'server';
	global.MOCK_UCI.burrow.main.fixed_server = 'NL#99';
	a = _apply.apply(cursor(), 'main');
	let p2 = picture();
	ok(tag + ': the Apply with a gone server fails', a.state == 'failure', sprintf('%J', a));
	ok(tag + ': after it the rule names the interface\'s table', together(p2), sprintf('%J', p2));

	// The catch-up of owed routing, with the table change saved.
	uci = device(ks);
	_apply.apply(uci, 'main');
	set_table('102');
	let rec = _registration.read('main');
	_registration.owe_routing('main', rec.gen);
	let c = _apply.catch_up(cursor(), 'main');
	let p3 = picture();
	ok(tag + ': the catch-up ran', c.ok == true && c.caught_up == true, sprintf('%J %J', c, _registration.read('main')));
	ok(tag + ': after the catch-up the rule names the interface\'s table', together(p3), sprintf('%J', p3));

	// A rotation with the table change saved and not applied.
	uci = device(ks);
	_apply.apply(uci, 'main');
	set_table('102');
	let r = _rotate.rotate(cursor(), 'main');
	let p4 = picture();
	ok(tag + ': the rotation moved', r.ok == true, sprintf('%J', r));
	ok(tag + ': after the rotation the rule names the interface\'s table', together(p4), sprintf('%J', p4));
	ok(tag + ': and the bypass routes are in it too', length(locals()) > 0 &&
		length(filter(locals(), (t) => t != p4.ip4table)) == 0, sprintf('%J', locals()));
}

// The daemon's reconcile pass on a router an earlier version left with the
// interface on 102 and the rule on 101 (the table changed and applied there).
{
	let uci = device('0');
	_apply.apply(uci, 'main');
	set_table('102');
	global.MOCK_UCI.network.burrow.ip4table = '102';
	global.MOCK_UCI.network.burrow.ip6table = '102';
	// Another instance's bypass route, in its own table: not this one's.
	global.MOCK_UCI.network.other_local = { '.type': 'route', 'interface': 'guest', target: '10.9.2.0/24', table: '103',
		burrow_managed: '1', burrow_role: 'steer_local', burrow_iface: 'other' };
	// IPv6 through the tunnel as well, its lookup left on 101 the same way.
	global.MOCK_UCI.network.v6_lookup = { '.type': 'rule6', 'in': 'guest', lookup: '101', priority: '20000',
		burrow_managed: '1', burrow_role: 'steer_v6_lookup', burrow_iface: 'burrow' };
	unlink(STATE + '/ifup.log');
	unlink(STATE + '/ifdown.log');
	let owed = 0;
	let real_owe = _routing.owe_network;
	_routing.owe_network = function() { owed++; return real_owe(); };
	_rotate.uplink_reconcile(cursor());
	let p = picture();
	ok('the reconcile pass brings the rule to the interface\'s table', together(p) && p.ip4table == '102',
		sprintf('%J', p));
	ok('and the IPv6 rule', length(p.lookups6) == 1 && p.lookups6[0] == '102', sprintf('%J', p));
	ok('and the bypass routes', length(locals()) > 0 && length(filter(locals(), (t) => t != '102')) == 0,
		sprintf('%J', locals()));
	ok('another instance\'s bypass route keeps its table', global.MOCK_UCI.network.other_local.table == '103',
		sprintf('%J', global.MOCK_UCI.network.other_local));
	ok('it commits them and owes netifd a reload', owed > 0, owed);
	ok('and does not restart the interface', log_of('ifup.log') == '' && log_of('ifdown.log') == '',
		log_of('ifup.log') + ' / ' + log_of('ifdown.log'));
	let before = sprintf('%J', global.MOCK_UCI.network);
	owed = 0;
	_rotate.uplink_reconcile(cursor());
	_routing.owe_network = real_owe;
	ok('a second pass changes nothing and owes nothing', sprintf('%J', global.MOCK_UCI.network) == before && owed == 0,
		owed);

	// A named table: registered, or netifd ignores the name.
	uci = device('0');
	_apply.apply(uci, 'main');
	set_table('pvx');
	global.MOCK_UCI.network.burrow.ip4table = 'pvx';
	global.MOCK_UCI.network.burrow.ip6table = 'pvx';
	_rotate.uplink_reconcile(cursor());
	p = picture();
	ok('a named table: the rule follows it', together(p) && p.ip4table == 'pvx', sprintf('%J', p));
	ok('and the name is registered', match(readfile(getenv('BURROW_RT_TABLES')) || '', /[0-9]+\tpvx /) != null,
		readfile(getenv('BURROW_RT_TABLES')));
}

// A process tunnel is not the pass's: its rule and its interface's table
// are the reconcile's to bring together, through the gate of its Connect.
// The same state as above, on an instance that is a process tunnel: the
// pass leaves its rule where it is and writes nothing.
{
	let uci = device('0');
	_apply.apply(uci, 'main');
	global.MOCK_UCI.network.burrow.ip4table = '102';
	global.MOCK_UCI.network.burrow.ip6table = '102';
	global.MOCK_UCI.burrow.main.tunnel = 'process';
	let before = sprintf('%J', global.MOCK_UCI.network);
	_rotate.uplink_reconcile(cursor());
	let p = picture();
	delete global.MOCK_UCI.burrow.main.tunnel;
	ok('a process tunnel with the rule and its interface\'s table apart: the pass leaves the rule on 101',
		length(p.lookups) == 1 && p.lookups[0] == '101', sprintf('%J', p));
	ok('and writes nothing of it', sprintf('%J', global.MOCK_UCI.network) == before);
}

// An interface without a table of its own (never connected, or connected
// after the routing table was cleared): the pass leaves its rules and routes
// where they are. Reading such an interface as `main` would put a lookup into
// the main table ahead of the kill switch's prohibit, and the steered network
// would leave by the WAN.
{
	let uci = device('1');
	_apply.apply(uci, 'main');
	delete global.MOCK_UCI.network.burrow.ip4table;
	delete global.MOCK_UCI.network.burrow.ip6table;
	let before = sprintf('%J', global.MOCK_UCI.network);
	_rotate.uplink_reconcile(cursor());
	let p = picture();
	ok('an interface without a table: the pass leaves the lookup rule on 101', length(p.lookups) == 1 &&
		p.lookups[0] == '101', sprintf('%J', p));
	ok('and writes nothing at all', sprintf('%J', global.MOCK_UCI.network) == before);
}

// Another instance's stamped lookup rules, IPv4 and IPv6, keep their table
// while this instance's are brought to its interface's.
{
	let uci = device('0');
	_apply.apply(uci, 'main');
	global.MOCK_UCI.network.burrow.ip4table = '102';
	global.MOCK_UCI.network.burrow.ip6table = '102';
	global.MOCK_UCI.network.other_lookup = { '.type': 'rule', 'in': 'lan', lookup: '103', priority: '20000',
		burrow_managed: '1', burrow_role: 'steer_lookup', burrow_iface: 'other' };
	global.MOCK_UCI.network.other_lookup6 = { '.type': 'rule6', 'in': 'lan', lookup: '103', priority: '20000',
		burrow_managed: '1', burrow_role: 'steer_v6_lookup', burrow_iface: 'other' };
	_rotate.uplink_reconcile(cursor());
	let p = picture();
	ok('two instances: this one\'s rule is brought to 102', together(p) && p.ip4table == '102', sprintf('%J', p));
	ok('and the other one\'s lookup rules keep 103', global.MOCK_UCI.network.other_lookup.lookup == '103' &&
		global.MOCK_UCI.network.other_lookup6.lookup == '103',
		sprintf('%J %J', global.MOCK_UCI.network.other_lookup, global.MOCK_UCI.network.other_lookup6));
}

// A named table on an interface whose instance has no steering rule: the
// pass registers nothing. A name the enforcement dropped stays dropped.
{
	let uci = device('0');
	_apply.apply(uci, 'main');
	let gone = [];
	for (let k, sec in global.MOCK_UCI.network)
		if (sec.burrow_managed == '1' && sec.burrow_iface == 'burrow' &&
		    index([ 'rule', 'rule6', 'route' ], sec['.type']) >= 0)
			push(gone, k);
	for (let k in gone)
		delete global.MOCK_UCI.network[k];
	global.MOCK_UCI.network.burrow.ip4table = 'pvq';
	global.MOCK_UCI.network.burrow.ip6table = 'pvq';
	_rotate.uplink_reconcile(cursor());
	ok('no steering rule: the pass does not register the interface\'s table name',
		match(readfile(getenv('BURROW_RT_TABLES')) || '', /\tpvq /) == null, readfile(getenv('BURROW_RT_TABLES')));
}

// The upgrade's broken state on a router whose endpoint guard is missing
// too: one pass writes the guard and brings the rule to the interface's
// table, both.
{
	let uci = device('0');
	_apply.apply(uci, 'main');
	let guards = [];
	for (let k, sec in global.MOCK_UCI.network)
		if (sec.burrow_managed == '1' && sec.burrow_role == 'endpoint_guard')
			push(guards, k);
	for (let k in guards)
		delete global.MOCK_UCI.network[k];
	global.MOCK_UCI.network.burrow.ip4table = '102';
	global.MOCK_UCI.network.burrow.ip6table = '102';
	_rotate.uplink_reconcile(cursor());
	let p = picture();
	let back = length(filter(values(global.MOCK_UCI.network), (sec) => sec.burrow_role == 'endpoint_guard'));
	ok('a guard and a rule both owed: one pass writes the guard again', length(guards) > 0 && back == length(guards),
		sprintf('%J %J', guards, back));
	ok('and in the same pass brings the rule to 102', together(p) && p.ip4table == '102', sprintf('%J', p));
}

// The DNS payload follows runtime changes on the same paths as the other
// routing state. The first apply only learns the selected server's IPv6
// capability when it writes the peer; the periodic interface-event pass owns a
// later device move; a real rotation moves back to a server without IPv6.
{
	let uci = device('0');
	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.ipv6_mode = 'auto';
	global.MOCK_UCI.burrow.main.vpn_dns = 'standard';
	global.MOCK_UCI.burrow.main.exit_mode = 'server';
	global.MOCK_UCI.burrow.main.fixed_server = 'NL#1';
	unlink(STATE + '/firewall.log');
	let path = STATE + '/steer-dns/burrow.nft';
	let text = function() { return readfile(path) || ''; };
	let reloads = function() {
		return length(filter(split(readfile(STATE + '/firewall.log') || '', '\n'), (l) => l != ''));
	};
	let first = _apply.apply(uci, 'main');
	ok('DNS apply: the first apply succeeds', first.state == 'success', first);
	ok('DNS apply: the final peer\'s IPv6 capability is already reflected',
		global.MOCK_UCI.network.burrow.burrow_ipv6 == '1' &&
		index(text(), 'dnat ip6 to fd64::1') >= 0 && index(text(), 'meta nfproto ipv6 fib daddr type local') < 0, text());

	global.MOCK_UCI.network.guest.device = 'br-moved';
	let before = reloads();
	let event = _rotate.uplink_reconcile(cursor());
	ok('DNS event: the interface-event pass adopts the new device without another apply',
		index(text(), 'iifname "br-moved"') >= 0 && index(text(), 'br-guest') < 0, [ event, text() ]);
	ok('DNS event: the changed bytes reload fw4', reloads() > before, [ before, reloads(), event ]);

	global.MOCK_UCI.burrow.main.exit_mode = 'auto';
	global.MOCK_UCI.burrow.main.fixed_server = '';
	let rotated = _rotate.rotate(cursor(), 'main');
	ok('DNS rotation: a real rotation succeeds', rotated.ok == true && rotated.server == 'NL#2', rotated);
	ok('DNS rotation: the new peer\'s missing IPv6 capability replaces the old DNAT',
		global.MOCK_UCI.network.burrow.burrow_ipv6 == '0' && index(text(), 'dnat ip6') < 0 &&
		index(text(), 'fib daddr type local') >= 0, text());
}

// A refused fw4 activation is a durable, caller-visible failure. The event
// pass retries the unchanged installation; a resolver update is likewise owed
// until a later apply can reload the already-written bytes.
{
	let uci = device('0');
	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.vpn_dns = 'standard';
	unlink(STATE + '/firewall.log');
	let path = STATE + '/steer-dns/burrow.nft';
	let reloads = function() {
		return length(filter(split(readfile(STATE + '/firewall.log') || '', '\n'), (l) => l != ''));
	};
	writefile(STATE + '/firewall-reload-fails', '1');
	let first = _apply.apply(uci, 'main');
	ok('DNS reload: the first refused activation is reported and stays owed',
		first.state == 'partial_failure' && index('' + first.error, 'firewall') >= 0 &&
		_routing.firewall_owed() && reloads() == 1, [ first, reloads(), _routing.firewall_owed() ]);
	unlink(STATE + '/firewall-reload-fails');
	let event = _rotate.uplink_reconcile(cursor());
	ok('DNS reload: the periodic pass retries equal desired bytes and pays the debt',
		!_routing.firewall_owed() && reloads() == 2 && event.firewall == null,
		[ event, reloads(), _routing.firewall_owed() ]);

	let loaded = require('burrow.provider').load('local').provider;
	let declaration = loaded.capabilities.dns[0];
	let saved_v4 = declaration.v4;
	declaration.v4 = [ '10.66.0.1' ];
	writefile(STATE + '/firewall-reload-fails', '1');
	let update = _apply.apply(cursor(), 'main');
	ok('DNS reload: a refused resolver update is reported and stays owed',
		update.state == 'partial_failure' && _routing.firewall_owed() && reloads() == 3 &&
		index(readfile(path) || '', 'dnat ip to 10.66.0.1') >= 0,
		[ update, reloads(), _routing.firewall_owed(), readfile(path) ]);
	unlink(STATE + '/firewall-reload-fails');
	let retry = _apply.apply(cursor(), 'main');
	declaration.v4 = saved_v4;
	ok('DNS reload: an apply with no byte change retries and succeeds',
		retry.state == 'success' && !_routing.firewall_owed() && reloads() == 4,
		[ retry, reloads(), _routing.firewall_owed() ]);
	unlink(STATE + '/firewall-reload-fails');
}

// Disabling and withdrawing the instance is final for the event path too:
// a refresh that ignores active state must not recreate its DNS objects.
{
	let uci = device('0');
	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.vpn_dns = 'standard';
	let path = STATE + '/steer-dns/burrow.nft';
	_apply.apply(uci, 'main');
	global.MOCK_UCI.burrow.main.enabled = '0';
	let disabled = require('burrow.instance').resolve(cursor(), 'main').s;
	_routing.enforce(cursor(), disabled);
	_rotate.uplink_reconcile(cursor());
	let inc = filter(values(global.MOCK_UCI.firewall), (x) => x.burrow_role == 'steer_dns');
	ok('DNS event: a withdrawn disabled instance stays without include or payload',
		length(inc) == 0 && readfile(path) == null, [ inc, readfile(path) ]);
}

// Preparation failures are not successful applies. Once the refused write is
// repaired, the ordinary event pass publishes and activates the same desired
// protection without requiring another configuration change.
{
	let uci = device('0');
	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.vpn_dns = 'standard';
	let path = STATE + '/steer-dns/burrow.nft';
	unlink(path);
	let real_write = _cmn.atomic_write;
	_cmn.atomic_write = function(p, data, mode) {
		return p == path ? false : real_write(p, data, mode);
	};
	let failed = _apply.apply(uci, 'main');
	_cmn.atomic_write = real_write;
	let inc = filter(values(global.MOCK_UCI.firewall), (x) => x.burrow_role == 'steer_dns');
	ok('DNS preparation: a refused payload write is a visible apply failure',
		failed.state == 'partial_failure' && index('' + failed.error, 'firewall') >= 0 &&
		length(inc) == 0 && readfile(path) == null, [ failed, inc, readfile(path) ]);
	let event = _rotate.uplink_reconcile(cursor());
	inc = filter(values(global.MOCK_UCI.firewall), (x) => x.burrow_role == 'steer_dns');
	ok('DNS preparation: the event pass retries a refused payload write',
		event.firewall == null && length(inc) == 1 && index(readfile(path) || '', 'dnat ip to 10.64.0.1') >= 0 &&
		!_routing.firewall_owed(), [ event, inc, readfile(path), _routing.firewall_owed() ]);
}
{
	let uci = device('0');
	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.vpn_dns = 'standard';
	let path = STATE + '/steer-dns/burrow.nft';
	unlink(path);
	let real_write = _cmn.atomic_write;
	_cmn.atomic_write = function(p, data, mode) {
		return p == _routing.FIREWALL_PENDING ? false : real_write(p, data, mode);
	};
	let failed = _apply.apply(uci, 'main');
	_cmn.atomic_write = real_write;
	let inc = filter(values(global.MOCK_UCI.firewall), (x) => x.burrow_role == 'steer_dns');
	ok('DNS preparation: a refused firewall debt write is a visible apply failure',
		failed.state == 'partial_failure' && index('' + failed.error, 'firewall') >= 0 &&
		length(inc) == 0 && readfile(path) == null, [ failed, inc, readfile(path) ]);
	let event = _rotate.uplink_reconcile(cursor());
	inc = filter(values(global.MOCK_UCI.firewall), (x) => x.burrow_role == 'steer_dns');
	ok('DNS preparation: the event pass retries a refused debt write',
		event.firewall == null && length(inc) == 1 && index(readfile(path) || '', 'dnat ip to 10.64.0.1') >= 0 &&
		!_routing.firewall_owed(), [ event, inc, readfile(path), _routing.firewall_owed() ]);
}

_registration.forget('main');
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(RUN + '/burrow_rotate_main.lock');

if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
print('\nALL TESTS PASSED\n');
