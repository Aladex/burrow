#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The address of a process tunnel: the core gives every process instance an
// IPv4 /32 of its own from 172.16.219.0/24, recorded in the registration
// store next to (or, before the provider is asked, instead of) its
// registration. Two TUNs with one address would send the router's own probes
// into the wrong table, so the address must be free of everything the router
// already uses: other instances' allocations, addresses on devices and their
// connected prefixes, routes of prefix length 2 or more (but not default
// routes, and not burrow's own routes) and the configuration's addresses and
// static routes.
//
// The reservation is made under the store's lock with an owner (boot, pid,
// start time), so a crash leaves nothing behind for good: an owner that is
// gone frees the slot, a release that cannot be written leaves a reservation
// the same instance takes up again, and two processes allocating at once
// get two addresses.
//
// And every reader of the store treats a record that holds only an
// allocation (`registration: null`) as no registration at all. Run via
// tests/run.sh.

'use strict';

global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, stat, popen, mkdir } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const AL = require('burrow.alloc');
const R = require('burrow.registration');
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RT_TABLES = getenv('BURROW_RT_TABLES');
const R_WRITE = R.io.write_store;
const RT_SAVED = readfile(RT_TABLES);

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), { got: got, want: want });
}

// ── fixtures ─────────────────────────────────────────────────────────────

// What `ip -j addr` and `ip -4 -j route show table all` print, reduced to
// the fields the allocator reads.
function addr(dev, local, len, family) {
	return { ifname: dev, addr_info: [ { family: family || 'inet', local: local, prefixlen: len } ] };
}
function route(dst, extra) {
	let r = { dst: dst };
	for (let k, v in (extra || {}))
		r[k] = v;
	return r;
}
// A router: a LAN bridge, a WAN, the main default and the usual local-table
// entries.
function router() {
	return {
		addrs: [ addr('lo', '127.0.0.1', 8), addr('br-lan', '192.168.1.1', 24), addr('eth1', '203.0.113.5', 24) ],
		routes: [
			route('default', { gateway: '203.0.113.1', dev: 'eth1' }),
			route('192.168.1.0/24', { dev: 'br-lan', protocol: 'kernel' }),
			route('203.0.113.0/24', { dev: 'eth1', protocol: 'kernel' }),
			route('127.0.0.0/8', { dev: 'lo', table: 'local', type: 'local' }),
			route('192.168.1.1', { dev: 'br-lan', table: 'local', type: 'local' })
		]
	};
}
let KERNEL = router();
AL.io.read_kernel = function() { return KERNEL; };

// The process identity of a test "process": pid and start time, and the
// boot it belongs to. Processes in LIVE are alive.
let BOOT = 'b0a1f9c2-0000-4000-8000-000000000001';
let SELF = { pid: 4242, starttime: 777 };
let LIVE = { '4242': 777 };
AL.io.boot_id = function() { return BOOT; };
AL.io.self = function() { return SELF; };
AL.io.starttime = function(pid) { return LIVE['' + pid]; };

function config(burrow, network) {
	global.MOCK_UCI = { burrow: burrow || {}, network: network || {}, firewall: {}, dhcp: {} };
	return cursor();
}
function store(all) {
	writefile(R.STORE, sprintf('%J', all));
}
function reset() {
	unlink(R.STORE);
	KERNEL = router();
	SELF = { pid: 4242, starttime: 777 };
	LIVE = { '4242': 777 };
	BOOT = 'b0a1f9c2-0000-4000-8000-000000000001';
	R.io.write_store = R_WRITE;
}
const INST = {
	a: { '.type': 'instance', interface: 'pv_a' },
	b: { '.type': 'instance', interface: 'pv_b' },
	c: { '.type': 'instance', interface: 'pv_c' }
};
function alloc_rec(v4, state, owner, token) {
	return { registration: null, alloc: { v4: v4, state: state, token: token || ('t-' + v4),
		owner: owner || { boot_id: BOOT, pid: 4242, starttime: 777 }, at: time() } };
}

// ── what counts as taken ─────────────────────────────────────────────────

// The main default, burrow's blackhole floor in an instance table, and a
// second process tunnel with its default route and its /32: a free address
// is still found, and it is not the other tunnel's.
{
	reset();
	writefile(RT_TABLES, '100\tpv_a # burrow_managed\n101\tpv_b # burrow_managed\n');
	let uci = config({ a: INST.a, b: { ...INST.b, routing_table: 'pv_b' } },
		{ pv_b: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', addresses: [ '172.16.219.2/32' ],
			ip4table: 'pv_b' } });
	KERNEL.addrs = [ ...KERNEL.addrs, addr('pv_b', '172.16.219.2', 32) ];
	KERNEL.routes = [ ...KERNEL.routes,
		route('default', { type: 'blackhole', table: 'pv_b', metric: 4096 }),
		route('default', { dev: 'pv_b', table: 'pv_b' }),
		route('0.0.0.0/1', { dev: 'pv_b', table: 'pv_b' }),
		route('172.16.219.2', { dev: 'pv_b', table: 'local', type: 'local' }) ];
	store({ b: { provider: 'local', registration: { addresses: [] }, alloc: { v4: '172.16.219.2', state: 'active',
		token: 'tb', owner: { boot_id: BOOT, pid: 1, starttime: 1 }, at: time() } } });
	let p = AL.pick(uci, R.all(), KERNEL, 'a');
	eq('beside the default, a floor and another tunnel, the lowest free address is found', p, { v4: '172.16.219.3' });
	ok('default routes and split defaults are not conflicts', AL.taken(uci, R.all(), KERNEL, 'a')['172.16.219.200'] == null);
}

// Default routes and split defaults of the user's own (another VPN client's
// 0.0.0.0/1 + 128.0.0.0/1, a 0.0.0.0/0 written out) carry traffic; they claim
// no address space.
{
	reset();
	let uci = config({ a: INST.a });
	KERNEL.routes = [ ...KERNEL.routes,
		route('0.0.0.0/1', { dev: 'tun0', gateway: '10.8.0.1' }),
		route('128.0.0.0/1', { dev: 'tun0', gateway: '10.8.0.1' }),
		route('0.0.0.0/0', { dev: 'eth1', table: '300' }),
		route('default', { dev: 'tun0', table: '301' }) ];
	let t = AL.taken(uci, {}, KERNEL, 'a');
	ok('a user\'s default and split default routes take no address', length(keys(t)) == 0, t);
	eq('so the first address is free', AL.pick(uci, {}, KERNEL, 'a'), { v4: '172.16.219.2' });
}

// Another record's allocation, reserved or active, is taken.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b, c: INST.c });
	let all = { b: alloc_rec('172.16.219.2', 'reserved'), c: alloc_rec('172.16.219.3', 'active') };
	let t = AL.taken(uci, all, KERNEL, 'a');
	ok('another instance\'s reserved address is taken', t['172.16.219.2'] != null, t);
	ok('and an active one', t['172.16.219.3'] != null, t);
	eq('so the next one is free', AL.pick(uci, all, KERNEL, 'a'), { v4: '172.16.219.4' });
}

// An address on any device, and the device's connected prefix; a host route
// into the pool; a user route covering part of it; and the configuration's
// own addresses and static routes.
{
	reset();
	let uci = config({ a: INST.a });
	KERNEL.addrs = [ ...KERNEL.addrs, addr('br-guest', '172.16.219.2', 32), addr('eth2', '172.16.219.70', 27),
		addr('br-iot', '::ffff:172.16.219.3', 128, 'inet6') ];
	KERNEL.routes = [ ...KERNEL.routes, route('172.16.219.4', { dev: 'eth1', gateway: '203.0.113.1' }),
		route('172.16.219.8/29', { gateway: '203.0.113.1', dev: 'eth1', table: '200' }) ];
	let t = AL.taken(uci, {}, KERNEL, 'a');
	ok('an address on a bridge is taken', t['172.16.219.2'] != null, t);
	ok('an IPv4 address in the IPv6 view is taken', t['172.16.219.3'] != null, t);
	ok('a host route into the pool takes its address', t['172.16.219.4'] != null, t);
	ok('a user route takes every address it covers, in any table',
		t['172.16.219.8'] != null && t['172.16.219.15'] != null && t['172.16.219.16'] == null, t);
	ok('a connected prefix takes the whole network of the address',
		t['172.16.219.64'] != null && t['172.16.219.95'] != null && t['172.16.219.96'] == null, t);
	eq('and the first address none of it covers is picked', AL.pick(uci, {}, KERNEL, 'a'), { v4: '172.16.219.5' });
}
{
	reset();
	let uci = config({ a: INST.a }, {
		guest: { '.type': 'interface', proto: 'static', ipaddr: '172.16.219.5', netmask: '255.255.255.252' },
		iot: { '.type': 'interface', proto: 'static', ipaddr: [ '172.16.219.9/32' ] },
		wgx: { '.type': 'interface', proto: 'wireguard', addresses: [ '172.16.219.10/32', 'fd00::1/64' ] },
		r1: { '.type': 'route', interface: 'lan', target: '172.16.219.16', netmask: '255.255.255.240' },
		r2: { '.type': 'route', interface: 'lan', target: '172.16.219.32/28', burrow_managed: '1' },
		r3: { '.type': 'route', interface: 'lan', target: '0.0.0.0/1' }
	});
	let t = AL.taken(uci, {}, KERNEL, 'a');
	ok('a configured ipaddr with a netmask takes its network', t['172.16.219.4'] != null && t['172.16.219.7'] != null &&
		t['172.16.219.8'] == null && t['172.16.219.2'] == null, t);
	ok('a configured ipaddr in CIDR form takes its address', t['172.16.219.9'] != null, t);
	ok('a configured tunnel address takes its address', t['172.16.219.10'] != null, t);
	ok('a configured static route takes what it covers', t['172.16.219.16'] != null && t['172.16.219.31'] != null, t);
	ok('a route the package stamped is not the user\'s', t['172.16.219.32'] == null, t);
	ok('a configured split default is not a conflict', t['172.16.219.200'] == null, t);
}

// A route is not burrow's because of the table it is in or the device it
// leaves through. burrow's own routes (the floor, a tunnel's default route)
// are default routes, which claim no address space; anything else in an
// instance's table, on a burrow device or in a table an instance shares with
// the router is somebody's route into the pool, and it counts.
{
	reset();
	writefile(RT_TABLES, '100\tpv_a # burrow_managed\n');
	let uci = config({ a: { ...INST.a, routing_table: 'pv_a' }, b: { ...INST.b, routing_table: 'main' } },
		{ pv_a: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', ip4table: 'pv_a' },
		  pv_b: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', ip4table: 'main' } });
	KERNEL.routes = [ ...KERNEL.routes,
		route('default', { type: 'blackhole', table: 'pv_a', metric: 4096 }),
		route('default', { dev: 'pv_a', table: 'pv_a' }),
		route('172.16.219.2/32', { dev: 'eth9', table: '100', protocol: 'static' }),
		route('172.16.219.3', { dev: 'eth9', table: 'pv_a' }),
		route('172.16.219.128/25', { dev: 'pv_a' }),
		route('172.16.219.4', { dev: 'eth1', gateway: '203.0.113.1' }) ];
	let t = AL.taken(uci, {}, KERNEL, 'c');
	ok('a foreign host route in an instance\'s table, named by number, counts', t['172.16.219.2'] != null, t);
	ok('and one in it named by name', t['172.16.219.3'] != null, t);
	ok('a route on a burrow device counts', t['172.16.219.200'] != null, t);
	ok('a user route in main counts even when an instance uses main', t['172.16.219.4'] != null, t);
	eq('so the first free address is past all of them', AL.pick(uci, {}, KERNEL, 'c'), { v4: '172.16.219.5' });
}

// The cut-off at prefix length 2 is for routes only. An address's connected
// network, and a configured address or netmask, claim their whole network
// however short the prefix.
{
	reset();
	let uci = config({ a: INST.a });
	KERNEL.addrs = [ ...KERNEL.addrs, addr('eth5', '192.0.2.1', 1) ];
	eq('an address on a /1 that covers the pool leaves nothing free', AL.pick(uci, {}, KERNEL, 'a'),
		{ error: 'no free tunnel address in 172.16.219.0/24' });
}
for (let c in [
	[ 'a configured ipaddr with a /1 netmask', { ipaddr: '192.0.2.1', netmask: '128.0.0.0' } ],
	[ 'a configured ipaddr in /1 CIDR form', { ipaddr: '192.0.2.1/1' } ],
	[ 'a configured tunnel address on a /1', { addresses: [ '192.0.2.1/1' ] } ]
]) {
	reset();
	let uci = config({ a: INST.a }, { x: { '.type': 'interface', proto: 'static', ...c[1] } });
	eq(c[0] + ' that covers the pool leaves nothing free', AL.pick(uci, {}, KERNEL, 'a'),
		{ error: 'no free tunnel address in 172.16.219.0/24' });
}

// The instance's own address stays its own: re-reserving finds it free of
// the instance's own device and interface.
{
	reset();
	let uci = config({ a: INST.a }, { pv_a: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow',
		addresses: [ '172.16.219.5/32' ] } });
	KERNEL.addrs = [ ...KERNEL.addrs, addr('pv_a', '172.16.219.5', 32) ];
	KERNEL.routes = [ ...KERNEL.routes, route('172.16.219.5', { dev: 'pv_a', table: 'local', type: 'local' }) ];
	let t = AL.taken(uci, {}, KERNEL, 'a');
	ok('the instance\'s own address is not a conflict for it', t['172.16.219.5'] == null, t);
	let t2 = AL.taken(uci, {}, KERNEL, 'b');
	ok('but it is for another instance', t2['172.16.219.5'] != null, t2);
}

// A user /24 over the pool takes all of it: the pool is exhausted.
{
	reset();
	let uci = config({ a: INST.a });
	KERNEL.routes = [ ...KERNEL.routes, route('172.16.219.0/24', { gateway: '192.168.1.254', dev: 'br-lan' }) ];
	let p = AL.pick(uci, {}, KERNEL, 'a');
	eq('a user route over the whole pool leaves no address', p, { error: 'no free tunnel address in 172.16.219.0/24' });
}
{
	reset();
	let uci = config({ a: INST.a });
	let all = {};
	for (let i = 2; i <= 254; i++)
		all['x' + i] = alloc_rec('172.16.219.' + i, 'active');
	eq('253 allocations exhaust the pool', AL.pick(uci, all, KERNEL, 'a'),
		{ error: 'no free tunnel address in 172.16.219.0/24' });
	delete all.x254;
	eq('and the last free slot is .254', AL.pick(uci, all, KERNEL, 'a'), { v4: '172.16.219.254' });
}
{
	reset();
	let uci = config({ a: INST.a });
	KERNEL = null;
	let r = AL.reserve(uci, 'a');
	ok('when the router\'s addresses cannot be read, nothing is reserved', r.error != null && R.all().a == null, r);
}

// ── reservation, activation, release ────────────────────────────────────
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	let r = AL.reserve(uci, 'a');
	ok('a reservation names its address and token', r.v4 == '172.16.219.2' && type(r.token) == 'string' &&
		length(r.token) >= 16, r);
	let rec = R.all().a;
	ok('the store holds an allocation-only record', rec && rec.registration === null && rec.alloc &&
		rec.alloc.v4 == '172.16.219.2' && rec.alloc.state == 'reserved' && rec.alloc.token == r.token, rec);
	ok('with its owner: this boot, this pid and start time', rec && rec.alloc.owner &&
		rec.alloc.owner.boot_id == BOOT && rec.alloc.owner.pid == 4242 && rec.alloc.owner.starttime == 777, rec);
	ok('which is no registration', R.read('a') == null);
	let r2 = AL.reserve(uci, 'b');
	ok('another instance gets the next address', r2.v4 == '172.16.219.3', r2);
	ok('activation with another token is refused', AL.activate('a', 'not-the-token') == false &&
		R.all().a.alloc.state == 'reserved');
	ok('activation with its token makes it active', AL.activate('a', r.token) == true &&
		R.all().a.alloc.state == 'active');
	ok('a release with another token frees nothing', AL.release('b', 'not-the-token') == false &&
		R.all().b != null);
	ok('a release with its token frees it, and the empty record goes', AL.release('b', r2.token) == true &&
		R.all().b == null);
	eq('so its address is free again', AL.reserve(uci, 'b').v4, '172.16.219.3');
}

// A fresh reservation of the same address is a fresh reservation: its token
// is new, and the old token can neither release nor activate it.
{
	reset();
	let uci = config({ a: INST.a });
	let first = AL.reserve(uci, 'a');
	ok('reserved, then released', first.v4 == '172.16.219.2' && AL.release('a', first.token));
	let second = AL.reserve(uci, 'a');
	ok('reserved again: the same address', second.v4 == first.v4, second);
	ok('under a new token', type(second.token) == 'string' && second.token != first.token, [ first, second ]);
	ok('the old token does not release it', AL.release('a', first.token) == false &&
		R.all().a && R.all().a.alloc.token == second.token, R.all());
	ok('nor activate it', AL.activate('a', first.token) == false && R.all().a && R.all().a.alloc &&
		R.all().a.alloc.state == 'reserved', R.all());
	ok('and the new token still does', AL.activate('a', second.token) && R.all().a && R.all().a.alloc &&
		R.all().a.alloc.state == 'active', R.all());
}

// A registration recorded over an allocation keeps it.
{
	reset();
	let uci = config({ a: INST.a });
	let r = AL.reserve(uci, 'a');
	ok('a registration recorded on the instance', R.record('a', 'local', { addresses: [], expires_at: 0 }, null,
		null, 1, null));
	let rec = R.all().a;
	ok('keeps the allocation beside it', rec.alloc && rec.alloc.v4 == r.v4 && rec.alloc.token == r.token &&
		type(rec.registration) == 'object', rec);
	ok('activation still works after it', AL.activate('a', r.token) && R.all().a.alloc.state == 'active');
	ok('a release of an instance with a registration drops only the allocation',
		AL.release('a', r.token) && R.all().a && R.all().a.alloc == null && R.read('a') != null, R.all().a);
}

// Dropping an instance's allocation, whatever its token (deletion, a change
// to a WireGuard account).
{
	reset();
	let uci = config({ a: INST.a });
	AL.reserve(uci, 'a');
	ok('drop frees the instance\'s allocation', AL.drop('a') && R.all().a == null);
	ok('and dropping nothing is fine', AL.drop('a'));
}

// ── crashes, reboots, a store that cannot be written ─────────────────────

// A process that reserved and died: the next allocation reclaims its slot.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	store({ a: alloc_rec('172.16.219.2', 'reserved', { boot_id: BOOT, pid: 999, starttime: 5 }, 'ta') });
	let r = AL.reserve(uci, 'b');
	eq('a reservation whose owner died is reclaimed by the next allocation', r.v4, '172.16.219.2');
	ok('and the dead owner\'s record is gone', R.all().a == null, R.all());
}
// The pid was reused by another process: a different start time.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	LIVE['999'] = 6;
	store({ a: alloc_rec('172.16.219.2', 'reserved', { boot_id: BOOT, pid: 999, starttime: 5 }, 'ta') });
	eq('a reused pid does not keep a reservation alive', AL.reserve(uci, 'b').v4, '172.16.219.2');
}
// After a reboot, a pid and start time that happen to match are not the
// owner: the boot is another.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	LIVE['999'] = 5;
	store({ a: alloc_rec('172.16.219.2', 'reserved', { boot_id: 'old-boot', pid: 999, starttime: 5 }, 'ta') });
	eq('a reservation from another boot is reclaimed even when pid and start time match',
		AL.reserve(uci, 'b').v4, '172.16.219.2');
}
// A live owner keeps it.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	LIVE['999'] = 5;
	store({ a: alloc_rec('172.16.219.2', 'reserved', { boot_id: BOOT, pid: 999, starttime: 5 }, 'ta') });
	eq('a reservation whose owner is alive is kept', AL.reserve(uci, 'b').v4, '172.16.219.3');
	ok('and stays reserved for it', R.all().a && R.all().a.alloc.v4 == '172.16.219.2');
}
// An active allocation is never reclaimed by owner: its owner is the
// registration, not a process.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	store({ a: alloc_rec('172.16.219.2', 'active', { boot_id: 'old-boot', pid: 999, starttime: 5 }, 'ta') });
	eq('an active allocation is not reclaimed', AL.reserve(uci, 'b').v4, '172.16.219.3');
}
// The tick's sweep.
{
	reset();
	store({ a: alloc_rec('172.16.219.2', 'reserved', { boot_id: 'old-boot', pid: 999, starttime: 5 }, 'ta'),
		b: alloc_rec('172.16.219.3', 'reserved'),
		c: { provider: 'local', registration: { addresses: [] },
			alloc: { v4: '172.16.219.4', state: 'reserved', token: 'tc', owner: { boot_id: 'old-boot', pid: 1,
				starttime: 1 }, at: time() } } });
	eq('a sweep releases every reservation whose owner is gone', AL.reap(), 2);
	ok('the allocation-only record goes, a live one stays, a registration stays without its allocation',
		R.all().a == null && R.all().b != null && R.all().c && R.all().c.alloc == null &&
		type(R.all().c.registration) == 'object', R.all());
	// Nothing left to release: the store is not written (the tick sweeps
	// every half minute, on flash).
	let writes = 0, real_write = R.io.write_store;
	R.io.write_store = function(all) { writes++; return real_write(all); };
	eq('a sweep with nothing to release releases nothing', AL.reap(), 0);
	eq('and does not write the store', writes, 0);
	R.io.write_store = real_write;
}
// The provider failed and the release could not be written (store read-only
// or full): the reservation stays, the same instance takes it up again in its
// next attempt, and no other instance gets it while that owner lives.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	let r = AL.reserve(uci, 'a');
	R.io.write_store = function() { return false; };
	ok('a release that cannot be written reports it', AL.release('a', r.token) == false);
	R.io.write_store = R_WRITE;
	ok('and the reservation is still there', R.all().a && R.all().a.alloc.token == r.token);
	let r_b = AL.reserve(uci, 'b');
	ok('another instance does not get it while its owner lives', r_b.v4 == '172.16.219.3', r_b);
	SELF = { pid: 5151, starttime: 900 };
	LIVE['5151'] = 900;
	let again = AL.reserve(uci, 'a');
	ok('the same instance\'s next attempt takes the same address up again', again.v4 == r.v4, again);
	ok('under its own token, now owned by the new attempt', again.token == r.token &&
		R.all().a.alloc.owner.pid == 5151, R.all().a);
	ok('nothing leaked: two records, two addresses', length(keys(R.all())) == 2);
}
// A reservation the store cannot write is no reservation.
{
	reset();
	let uci = config({ a: INST.a });
	R.io.write_store = function() { return false; };
	let r = AL.reserve(uci, 'a');
	R.io.write_store = R_WRITE;
	ok('a reservation that cannot be written fails', r.error != null && r.v4 == null, r);
}
// The recording of the registration failed: the caller releases, and the
// slot is free.
{
	reset();
	let uci = config({ a: INST.a, b: INST.b });
	let r = AL.reserve(uci, 'a');
	R.io.write_store = function() { return false; };
	let recorded = R.record('a', 'local', { addresses: [] }, null, null, 1, null);
	R.io.write_store = R_WRITE;
	ok('a registration that cannot be recorded', recorded == false);
	ok('is followed by a release of the reservation', AL.release('a', r.token) && R.all().a == null);
	eq('and the slot is free', AL.reserve(uci, 'b').v4, r.v4);
}
// An instance's own allocation that has become a conflict (the user put its
// address on a bridge): a fresh one is reserved instead.
{
	reset();
	let uci = config({ a: INST.a });
	let r = AL.reserve(uci, 'a');
	KERNEL.addrs = [ ...KERNEL.addrs, addr('br-lan', r.v4, 32) ];
	let again = AL.reserve(uci, 'a');
	ok('an own reservation that now conflicts is replaced', again.v4 == '172.16.219.3' && again.token != r.token,
		again);
}

// ── two processes at once ────────────────────────────────────────────────
{
	reset();
	let barrier = RUN + '/alloc-barrier';
	unlink(barrier);
	unlink(barrier + '.done');
	let outs = [];
	let cmd = function(name) {
		return sprintf('%s %s -D inst=%s -D barrier=%s -S %s/alloc-reserve.uc 2>&1',
			getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', name, barrier, getenv('PVT_HELPERS'));
	};
	let procs = [];
	for (let n in [ 'a', 'b', 'c' ])
		push(procs, popen(cmd(n), 'r'));
	// Every child is waiting at the barrier before it is lifted.
	let ready = 0;
	for (let i = 0; i < 300 && ready < 3; i++) {
		ready = 0;
		for (let n in [ 'a', 'b', 'c' ])
			if (stat(barrier + '.' + n))
				ready++;
		if (ready < 3)
			popen('sleep 0.02').close();
	}
	ok('three processes are at the barrier', ready == 3, ready);
	writefile(barrier, 'go');
	// Each one holds its reservation, alive, until all three have one: an
	// owner that is gone would rightly lose it to the next.
	let done = 0;
	for (let i = 0; i < 600 && done < 3; i++) {
		done = 0;
		for (let n in [ 'a', 'b', 'c' ])
			if (stat(barrier + '.' + n + '.out'))
				done++;
		if (done < 3)
			popen('sleep 0.02').close();
	}
	for (let n in [ 'a', 'b', 'c' ])
		push(outs, trim(readfile(barrier + '.' + n + '.out') || ''));
	writefile(barrier + '.done', 'done');
	for (let p in procs) {
		p.read('all');
		p.close();
	}
	let got = {};
	for (let o in outs) {
		let j = null;
		try { j = json(o); } catch (e) {}
		if (j && j.v4)
			got[j.v4] = (got[j.v4] || 0) + 1;
	}
	ok('three processes allocating at once get three different addresses', length(keys(got)) == 3 &&
		got['172.16.219.2'] == 1 && got['172.16.219.3'] == 1 && got['172.16.219.4'] == 1, outs);
	ok('and the store holds all three', length(keys(R.all())) == 3, R.all());
}

// ── every reader of the store: an allocation-only record is no registration
{
	reset();
	let rec = alloc_rec('172.16.219.2', 'active');
	store({ main: rec });
	let now = time();
	ok('read: none', R.read('main') == null);
	ok('all: the record is listed, as it is', R.all().main && R.all().main.registration === null);
	ok('renew_at: never', R.renew_at(rec) == null);
	ok('due: not due', R.due(rec, now) == false);
	ok('expired: not expired', R.expired(rec, now) == false);
	ok('owed: nothing owed', R.owed(rec) == false);
	ok('owe_routing: no generation to owe', R.owe_routing('main', 1) && R.all().main.routing_owed == null);
	ok('routing_done: nothing to clear', R.routing_done('main', 1) && R.all().main.alloc.v4 == '172.16.219.2');
	ok('mark_active: no generation to mark', R.mark_active('main', 1) && R.all().main.active_gen == null);
	ok('settle: no mark to settle', R.settle('main', 'x') && R.all().main.alloc.v4 == '172.16.219.2');
	ok('restore: puts the record back as it was', R.restore('main', rec) &&
		sprintf('%J', R.all().main) == sprintf('%J', rec));
	ok('forget: removes it, allocation and all', R.forget('main') && R.all().main == null);
	store({ main: rec });

	let ST = require('burrow.status');
	let info = ST.registration_info('main', now);
	ok('status registration_info: no registration', info && info.present === false, info);

	let RT = require('burrow.routing');
	// The DNS variant bound to the registration: the one reader that would
	// take resolvers from it.
	let uci = config({ main: { '.type': 'instance', provider: 'local', interface: 'pv_main', enabled: '1',
		vpn_dns: 'assigned' } });
	let nets = RT.tunnel_networks(uci);
	ok('routing tunnel_networks: the allocation is one of the tunnel networks',
		index(nets, '172.16.219.2/32') >= 0, nets);

	let A = require('burrow.apply');
	let I = require('burrow.instance');
	let res = I.resolve(uci, 'main');
	ok('the instance resolves', res.ok === true, res.error);
	ok('instance fit: no resolvers from it', res.s.dns_servers == null, res.s.dns_servers);
	ok('apply owes_activation (with registration_dns): nothing owed', A.owes_activation(uci, 'main') == false);
	// Held: straight into catch_up_locked, past the unlocked first look.
	let cu = A.catch_up(uci, 'main', res, true);
	ok('apply catch_up (catch_up_locked): nothing to catch up', cu && cu.ok === true && cu.caught_up === false &&
		R.all().main.alloc.v4 == '172.16.219.2', cu);

	// renew: there is nothing to renew; ensure: registers, keeping the
	// allocation.
	let rn = R.renew(uci, res);
	ok('renew: no registration to renew', rn.ok === false && index(rn.error.message, 'no registration') >= 0, rn);
	let en = R.ensure(uci, res);
	ok('ensure: a new registration is made', en.ok === true && type(en.registration) == 'object', en);
	ok('and the allocation stays beside it', R.all().main.alloc && R.all().main.alloc.v4 == '172.16.219.2',
		R.all().main);

	// burrow-instance-owners: the instance owns an allocation, which is not
	// a registration.
	store({ main: rec });
	let cfg = RUN + '/alloc-owners-uci.json';
	writefile(cfg, sprintf('%J', global.MOCK_UCI));
	let p = popen(sprintf('BURROW_MOCK_UCI=%s %s %s -S -- %s/../files/usr/bin/burrow-instance-owners --owned main 2>&1; ' +
		'echo "rc=$?"', cfg, getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', getenv('PVT_TESTS')), 'r');
	let out = p.read('all');
	p.close();
	ok('burrow-instance-owners: the allocation is owned, as an allocation and not a registration',
		index(out, 'allocation main\n') >= 0 && index(out, 'registration main') < 0 &&
		index(out, 'rc=0') >= 0, out);
}

// The suite's state directory is shared by the test files that run after
// this one: leave no store and no table registry behind.
unlink(R.STORE);
writefile(RT_TABLES, RT_SAVED || '');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ALLOCATOR TESTS PASSED');
exit(fails ? 1 : 0);
