#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The activation commit (burrow.activation): a process instance's claims
// become protected only with their guards in the kernel and no offloaded
// conntrack entry of a host of a claimed device left. Whether a drain is
// needed is read from the kernel (conntrack, the routes through the
// device, fw4's flowtable), never from the firewall's configuration;
// failed attempts are rate-limited; the commit publishes, under the
// publication lock, the pairs that let the network forward into its
// tunnel. Anything not established leaves the claims not activated.
//
// nft, ip, the firewall reload, conntrack, proxy_ndp and the clocks are
// fakes. Run via tests/run.sh, in a child process with BURROW_TUNNEL_DIR
// relocated.

'use strict';

import { writefile, readfile, mkdir, popen, chmod, unlink, stat } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const BIN = RUN + '/act-bin';

if (getenv('PVT_ACT_CHILD') != '1') {
	// An `ip` that knows the bridges and nothing else: the publication of
	// the commit runs against it.
	mkdir(BIN);
	writefile(BIN + '/ip', '#!/bin/sh\n' +
		'case "$*" in\n' +
		'  "-d -j link show dev br-guest") echo \'[{"ifname":"br-guest","linkinfo":{"info_kind":"bridge"}}]\' ;;\n' +
		'  "-d -j link show dev lan1") echo \'[{"ifname":"lan1","link":"eth0","linkinfo":{"info_kind":"dsa"}}]\' ;;\n' +
		'  "-d -j link show dev eth0") echo \'[{"ifname":"eth0"}]\' ;;\n' +
		'  "-d -j link show dev eth1") echo \'[{"ifname":"eth1"}]\' ;;\n' +
		'  "-j link show master br-guest") echo \'[{"ifname":"lan1"}]\' ;;\n' +
		'  "-j link show master "*) echo "[]" ;;\n' +
		'  *) exit 1 ;;\n' +
		'esac\n');
	chmod(BIN + '/ip', 0o755);
	let p = popen('PVT_ACT_CHILD=1 BURROW_TUNNEL_DIR=' + RUN + '/act-tunnel BURROW_STATE_DIR=' + RUN + '/act-state ' +
		'BURROW_TEST_ROOT=' + RUN + '/act-root PATH=' + BIN + ':' + getenv('PATH') + ' ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

import { cursor } from 'uci';
const A = require('burrow.activation');
const PUB = require('burrow.publish');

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

const TD = getenv('BURROW_TUNNEL_DIR');
popen('rm -rf ' + TD + ' ' + getenv('BURROW_STATE_DIR')).close();
mkdir(TD);
mkdir(getenv('BURROW_STATE_DIR'));

// ── the configuration ────────────────────────────────────────────────────
// `offloading`: the firewall's flow_offloading option as written, or null.
// `dhcp`: the dhcp configuration's sections, or null for none.
function config(offloading, dhcp) {
	global.MOCK_UCI = {
		burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', source_network: [ 'guest' ],
			routing_table: 'pv_main' } },
		network: {
			guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
			wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
			pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', addresses: [ '172.16.219.2/32' ] }
		},
		firewall: {
			d: { '.type': 'defaults', ...((offloading != null) ? { flow_offloading: offloading } : {}) },
			zl: { '.type': 'zone', name: 'lan', network: [ 'guest' ] },
			zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] }
		},
		dhcp: dhcp || {}
	};
	return cursor();
}

// The guest's dhcp section as odhcpd reads it: ra, dhcpv6 and ndp set to
// `mode`, with `extra` options.
function relay(mode, extra) {
	return { g: { '.type': 'dhcp', '.name': 'g', interface: 'guest', ra: mode, dhcpv6: mode, ndp: mode,
		...(extra || {}) } };
}

// ── the fakes ────────────────────────────────────────────────────────────
// The kernel: the guard table (`table`, its text, as the publisher loads it
// or a test writes it), the routing rules, the routes of every table
// (`routes4`, `routes6`, as `ip -j route show table all` prints them), fw4's
// flowtable (`handle`, or null), conntrack, the device's proxy_ndp, the
// clocks.
let table = '', loads = [], load_ok = true, rules4 = [], rules6 = [], handle = 7, reload_ok = true,
	reload_renews = true, conntrack = '', conntrack_readable = true, clock = 0, reloads = 0, on_sleep = null,
	on_reload = null, dump = null, rules_readable = true, flowtables_readable = true, other_handle = 3,
	routes4 = [], routes6 = [], routes_readable = { '-4': true, '-6': true }, proxy_ndp = false, wall = 0,
	route_dumps = 0;
let fake_nft = function(args) {
	if (args[0] == '-f') {
		let batch = readfile(args[1]);
		if (!load_ok)
			return { code: 1, stdout: '', stderr: 'Error: Could not process rule' };
		push(loads, batch);
		table = replace(batch, /^table inet burrow \{\}\ndelete table inet burrow\n/, '');
		return { code: 0, stdout: '' };
	}
	let a = join(' ', args);
	if (a == 'list table inet burrow')
		return { code: length(table) ? 0 : 1, stdout: table };
	let m = match(a, /^list counter inet burrow (burrow_epoch_[0-9]+)$/);
	if (m)
		return { code: (index(table, 'counter ' + m[1] + ' {') >= 0) ? 0 : 1, stdout: '' };
	if (a == 'delete table inet burrow') {
		let had = length(table);
		table = '';
		return { code: had ? 0 : 1, stdout: '' };
	}
	if (a == '-a list flowtables') {
		if (!flowtables_readable)
			return { code: 1, stdout: '', stderr: 'Error: Operation not permitted' };
		// Another table's flowtable first: only fw4's is the one drained.
		let t = sprintf('table inet other {\n\tflowtable ft { # handle %d\n\t\thook ingress priority filter\n\t}\n}\n',
			other_handle);
		if (handle != null)
			t += sprintf('table inet fw4 {\n\tflowtable ft { # handle %d\n\t\thook ingress priority filter\n\t}\n}\n',
				handle);
		return { code: 0, stdout: t };
	}
	return { code: 1, stdout: '' };
};
A.io.nft = fake_nft;
PUB.io.nft = fake_nft;
const ip_json = function(args) {
	if (args[1] == 'route') {
		route_dumps++;
		if (join(' ', slice(args, 1)) != 'route show table all' || !routes_readable[args[0]])
			return null;
		return (args[0] == '-4') ? routes4 : routes6;
	}
	if (!rules_readable)
		return null;
	return (args[0] == '-4') ? rules4 : rules6;
};
A.io.ip_json = ip_json;
A.io.proxy_ndp = (dev) => proxy_ndp;
A.io.wall = () => wall;
A.io.firewall_reload = function() {
	reloads++;
	if (reload_ok && reload_renews)
		handle++;
	if (on_reload)
		on_reload();
	return reload_ok;
};
A.io.conntrack = () => conntrack_readable ? conntrack : null;
A.io.netifd_dump = () => dump;
PUB.io.netifd_dump = () => dump;
PUB.io.service_list = () => ({});
PUB.io.service_set = () => true;
PUB.io.service_delete = () => true;
A.io.mono_ms = () => clock;
// A barrier that would never end is let go after 10000 looks (its flows
// gone), so the row that bounds it fails instead of the suite hanging.
let sleeps = 0;
A.io.sleep = function(ms) {
	clock += ms;
	if (++sleeps > 10000)
		conntrack = '';
	if (on_sleep)
		on_sleep();
};
A.io.barrier_ms = 2000;

function stored() {
	let ps = json(readfile(TD + '/pubstate.json'));
	return (ps.instances || {}).main || {};
}
function has(t, p) {
	return t != null && index(t, p) >= 0;
}
const CLAIMED = { tun: 'pv_main', last_safe_claims: [ { net: 'guest', dev: 'br-guest' } ] };
const GUEST = 'ipv4     2 tcp      6 src=192.168.3.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
const BACKOFF = TD + '/activation-main.json';

// A published, healthy state: the guards of the claims in the kernel (the
// table the publisher renders, the prohibit rules), nothing offloaded, no
// backoff.
function healthy(offloading, dhcp) {
	config(offloading, dhcp);
	unlink(BACKOFF);
	unlink(TD + '/pubstate.json');
	table = '';
	loads = [];
	load_ok = true;
	rules4 = [ { priority: 0, src: 'all', table: 'local' }, { priority: 21000, src: 'all', iif: 'br-guest', action: 'prohibit' } ];
	rules6 = [ { priority: 21000, src: 'all', iif: 'br-guest', action: 'prohibit' } ];
	routes4 = [
		{ dst: '192.168.3.0/24', dev: 'br-guest', protocol: 'kernel', scope: 'link', prefsrc: '192.168.3.1' },
		{ type: 'local', dst: '192.168.3.1', dev: 'br-guest', table: 'local', scope: 'host' },
		{ type: 'broadcast', dst: '192.168.3.255', dev: 'br-guest', table: 'local', scope: 'link' },
		{ dst: 'default', gateway: '10.0.0.1', dev: 'eth1' },
		{ dst: '10.0.0.0/24', dev: 'eth1', scope: 'link' } ];
	routes6 = [
		{ dst: '2001:db8:3::/64', dev: 'br-guest', metric: 1024 },
		{ dst: 'fe80::/64', dev: 'br-guest', metric: 256 },
		{ type: 'anycast', dst: '2001:db8:3::', dev: 'br-guest', table: 'local' },
		{ type: 'multicast', dst: 'ff00::/8', dev: 'br-guest', table: 'local' },
		{ dst: 'default', gateway: 'fe80::1', dev: 'eth1' } ];
	routes_readable = { '-4': true, '-6': true };
	proxy_ndp = false;
	wall = time();
	route_dumps = 0;
	handle = 7;
	other_handle = 3;
	reload_ok = true;
	reload_renews = true;
	conntrack = '';
	conntrack_readable = true;
	flowtables_readable = true;
	clock = 0;
	reloads = 0;
	on_sleep = null;
	on_reload = null;
	rules_readable = true;
	dump = { interface: [
		{ interface: 'guest', up: true, proto: 'static', l3_device: 'br-guest', device: 'br-guest',
			'ipv4-address': [ { address: '192.168.3.1', mask: 24 } ],
			'ipv6-prefix-assignment': [ { address: '2001:db8:3::', mask: 64 } ] },
		{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1' } ] };
	let r = PUB.publish('update');
	if (!r.ok || type(stored().last_safe_claims) != 'array')
		die(sprintf('the healthy state cannot be published: %J %J', r, stored()));
}

// ── before the commit: guarded, and forwarding nothing ──────────────────
healthy();
ok('published, not committed: the guest is guarded and has no pair into its tunnel',
	has(table, 'set protected_devs {\n\t\ttype ifname\n\t\telements = { "br-guest" }') &&
	!has(table, '"br-guest" . "pv_main"') && !has(table, '"pv_main" . "br-guest"') &&
	stored().activated_epoch == null, table);

// ── the guards ───────────────────────────────────────────────────────────
for (let c in [
	[ 'no publication of the claims in the kernel', () => { table = replace(table, /counter burrow_epoch_/g, 'counter x_'); } ],
	[ 'the guard table gone', () => { table = ''; } ],
	[ 'the claimed device not in the guarded set', () => { table = replace(table, '{ "br-guest" }', '{ "br-kids" }'); } ],
	[ 'the device only in another set (no guarded set)', () => {
		table = replace(table, 'set protected_devs {', 'set unrelated {') + '"br-guest"\n'; } ],
	[ 'the IPv4 prohibit rule missing', () => { rules4 = [ { priority: 21000, iif: 'br-lan', action: 'prohibit' } ]; } ],
	[ 'the IPv6 prohibit rule missing', () => { rules6 = []; } ],
	[ 'a prohibit rule at another priority', () => { rules4 = [ { priority: 21001, iif: 'br-guest', action: 'prohibit' } ]; } ],
	[ 'a rule of the device that looks a table up', () => { rules6 = [ { priority: 21000, iif: 'br-guest', table: '100' } ]; } ],
	[ 'the rules cannot be read', () => { rules_readable = false; } ]
]) {
	healthy();
	c[1]();
	let r = A.activate('main');
	ok('not activated: ' + c[0], r.activated === false && r.why != null && stored().activated_epoch == null, r);
}
// A guard not yet in the kernel is not backed off: the publication that
// loads it is moments away, and nothing was reloaded.
healthy();
rules6 = [];
A.activate('main');
rules6 = [ { priority: 21000, src: 'all', iif: 'br-guest', action: 'prohibit' } ];
let r = A.activate('main');
ok('a guard missing is not backed off: the next attempt, at once, activates', r.activated === true &&
	stat(BACKOFF) == null, r);

// ── nothing offloaded: no reload (as at every boot) ─────────────────────
healthy();
r = A.activate('main');
ok('conntrack shows nothing offloaded: activated with no reload of fw4', r.activated === true && r.epoch != null &&
	stored().activated_epoch == r.epoch && reloads == 0, [ r, stored(), reloads ]);
ok('the commit publishes: the guest now forwards into its tunnel, both ways, in a publication after the checked one',
	has(table, '"br-guest" . "pv_main"') && has(table, '"pv_main" . "br-guest"') &&
	has(table, 'counter burrow_epoch_' + (r.epoch + 1) + ' {') && stored().activated_epoch == r.epoch,
	[ table, stored() ]);
let ae = stored().activated_epoch;
r = A.activate('main');
ok('already activated: answered as it is', r.activated === true && r.epoch == ae && reloads == 0, r);
healthy();
flowtables_readable = false;
handle = null;
r = A.activate('main');
ok('nothing offloaded, flowtables that cannot be listed and no fw4 flowtable: no drain needed, activated',
	r.activated === true && reloads == 0, r);
for (let c in [ [ 'no published state', null ], [ 'no claim', { tun: 'pv_main', last_safe_claims: [] } ],
                [ 'no tunnel', { last_safe_claims: CLAIMED.last_safe_claims } ] ]) {
	healthy();
	writefile(TD + '/pubstate.json', (c[1] == null) ? '{}' :
		sprintf('%J', { epoch: 5, published: true, instances: { main: c[1] } }));
	ok('not activated: ' + c[0], A.activate('main').activated === false);
}

// ── the drain: read from the kernel, whatever the option says ───────────
// An offloaded flow of the guest: fw4 reloaded (its flowtable re-created),
// the flow's entry torn down on the next look.
for (let opt in [ '1', 'on', 'true', 'yes', '0', null ]) {
	healthy(opt);
	conntrack = GUEST;
	on_reload = () => { conntrack = ''; };
	r = A.activate('main');
	let label = (opt == null) ? 'no flow_offloading option' : 'flow_offloading \'' + opt + '\'';
	ok(sprintf('%s, fw4\'s flowtable and an offloaded flow of the guest: drained (fw4 reloaded once) before the commit',
		label), r.activated === true && reloads == 1 && handle == 8, [ r, reloads, handle ]);
	healthy(opt);
	conntrack = GUEST;
	reload_renews = false;
	r = A.activate('main');
	ok(sprintf('%s, an offloaded flow of the guest that a reload does not drain: not activated, the drain named as failed', label),
		r.activated === false && stored().activated_epoch == null && index(r.why, 'offload drain failed (') == 0, r);
}
healthy('0');
conntrack = GUEST;
handle = null;
r = A.activate('main');
ok('the option off, an offloaded flow of the guest and no fw4 flowtable: not activated, nothing reloaded',
	r.activated === false && reloads == 0 && index(r.why, 'flowtable') >= 0 && index(r.why, 'not drained, nothing reloaded (') == 0, r);
for (let c in [
	[ 'fw4 does not reload', () => { reload_ok = false; } ],
	[ 'fw4\'s reload fails after its flowtable was replaced', () => {
		reload_ok = false;
		A.io.firewall_reload = function() { reloads++; handle++; return false; }; } ],
	[ 'the flowtable is not re-created (the handle is unchanged)', () => { reload_renews = false; } ],
	[ 'another table\'s flowtable re-created, fw4\'s not', () => {
		reload_renews = false;
		on_reload = () => { other_handle++; }; } ],
	[ 'fw4\'s flowtable gone after the reload', () => { on_reload = () => { handle = null; }; } ],
	[ 'an offloaded flow of the claimed network stays', () => {} ],
	[ 'a hardware-offloaded flow of the claimed network stays, by its destination', () => {
		conntrack = 'ipv4     2 udp      17 src=1.1.1.1 dst=192.168.3.20 sport=53 dport=9 [HW_OFFLOAD] mark=0\n'; } ],
	[ 'an offloaded IPv6 flow of the claimed network (its prefix assignment) stays', () => {
		conntrack = 'ipv6     10 tcp      6 src=2001:db8:3::20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'an offloaded IPv6 flow of the claimed network (its address, written in full) stays', () => {
		dump.interface[0]['ipv6-prefix-assignment'] = null;
		dump.interface[0]['ipv6-address'] = [ { address: 'fd00:3::1', mask: 64 } ];
		conntrack = 'ipv6     10 udp      17 src=2001:0db8:0009:0000:0000:0000:0000:0010 ' +
			'dst=fd00:0003:0000:0000:0000:0000:0000:0020 sport=53 dport=9 [HW_OFFLOAD] mark=0\n'; } ],
	[ 'an offloaded flow inside a prefix that ends inside a byte (/20)', () => {
		dump.interface[0]['ipv4-address'] = [ { address: '192.168.0.1', mask: 20 } ];
		conntrack = 'ipv4     2 tcp      6 src=192.168.7.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'netifd listing no IPv4 address of the network: its connected route names the host', () => {
		dump.interface[0]['ipv4-address'] = []; } ],
	[ 'a host of a subnet routed behind the guest (10.9.0.0/24 via 192.168.3.2)', () => {
		push(routes4, { dst: '10.9.0.0/24', gateway: '192.168.3.2', dev: 'br-guest' });
		conntrack = 'ipv4     2 tcp      6 src=10.9.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'a host of a subnet routed behind the guest in another table', () => {
		push(routes4, { dst: '10.9.0.0/24', gateway: '192.168.3.2', dev: 'br-guest', table: '100' });
		conntrack = 'ipv4     2 tcp      6 src=10.9.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'a host of a subnet behind the guest by one nexthop of a multipath route', () => {
		push(routes4, { dst: '10.9.0.0/24', nexthops: [ { gateway: '10.0.0.7', dev: 'eth1' },
			{ gateway: '192.168.3.2', dev: 'br-guest' } ] });
		conntrack = 'ipv4     2 tcp      6 src=10.9.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'a single host routed through the guest (a /32 written without its length)', () => {
		push(routes4, { dst: '10.9.0.5', gateway: '192.168.3.2', dev: 'br-guest' });
		conntrack = 'ipv4     2 tcp      6 src=10.9.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'IPv6 relayed, written "relay": the relayed host by odhcpd\'s host route', () => {
		config(null, relay('relay'));
		delete dump.interface[0]['ipv6-prefix-assignment'];
		push(routes6, { dst: '2001:db8:77::5', dev: 'br-guest', metric: 1024 });
		conntrack = 'ipv6     10 tcp      6 src=2001:db8:77::5 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ],
	[ 'IPv6 relayed, written "hybrid": the relayed host by odhcpd\'s host route', () => {
		config(null, { ...relay('hybrid'), w: { '.type': 'dhcp', '.name': 'w', interface: 'wan6', ra: 'relay',
			dhcpv6: 'relay', ndp: 'relay', master: '1' } });
		delete dump.interface[0]['ipv6-prefix-assignment'];
		push(routes6, { dst: '2001:db8:77::5', dev: 'br-guest', metric: 1024 });
		conntrack = 'ipv6     10 tcp      6 src=2001:db8:77::5 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n'; } ]
]) {
	healthy();
	conntrack = GUEST;
	let real_reload = A.io.firewall_reload;
	c[1]();
	r = A.activate('main');
	A.io.firewall_reload = real_reload;
	ok('not activated, ' + c[0], r.activated === false &&
		index(r.why, (reloads > 0) ? 'offload drain failed (' : 'not drained, nothing reloaded (') == 0 &&
		stored().activated_epoch == null, [ r, reloads ]);
}
// What fails before a reload could change it reloads nothing.
healthy();
conntrack_readable = false;
r = A.activate('main');
ok('conntrack cannot be read: not activated, and fw4 is not reloaded', r.activated === false && reloads == 0, r);
healthy();
conntrack = GUEST;
flowtables_readable = false;
r = A.activate('main');
ok('an offloaded flow of the guest and flowtables that cannot be listed: not activated, nothing reloaded',
	r.activated === false && reloads == 0, r);
healthy();
conntrack = 'ipv4     2 tcp      6 src=192.168.1.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n' +
	'ipv4     2 tcp      6 src=192.168.3.20 dst=1.1.1.1 sport=1 dport=443 [ASSURED] mark=0\n';
r = A.activate('main');
ok('offloaded flows of another network only: activated, nothing reloaded', r.activated === true && reloads == 0, r);
healthy();
dump.interface[0]['ipv4-address'] = [ { address: '192.168.0.1', mask: 20 } ];
conntrack = 'ipv4     2 tcp      6 src=192.168.16.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('an offloaded flow just outside a /20: activated', r.activated === true && reloads == 0, r);
healthy();
// 32.1.13.184 is 0x20 0x01 0x0d 0xb8, the first bytes of 2001:db8:3::/64;
// c0a8:3ff::1 begins with the bytes of 192.168.3.0/24.
conntrack = 'ipv4     2 tcp      6 src=32.1.13.184 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n' +
	'ipv6     10 tcp      6 src=c0a8:3ff::1 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('an address is compared with the prefixes of its own family only: activated', r.activated === true, r);
healthy();
conntrack = 'ipv6     10 tcp      6 src=2001:db8:2::2 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n' +
	'ipv6     10 tcp      6 src=2001:db8:3:1::2 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('offloaded IPv6 flows outside the claimed network\'s prefixes only: activated', r.activated === true, r);
healthy();
delete dump.interface[0]['ipv6-prefix-assignment'];
routes6 = filter(routes6, (x) => x.dst != '2001:db8:3::/64');
conntrack = 'ipv6     10 tcp      6 src=2001:db8:3::20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a claimed network with no IPv6 of the router\'s, no IPv6 route through it and no relay: no IPv6 flow is its, activated',
	r.activated === true && reloads == 0, r);
healthy();
conntrack = 'ipv4     2 tcp      6 src=10.9.9.9 dst=1.1.1.1 [OFFLOAD]\n' +
	'ipv6     10 tcp      6 src=2001:db8:77::6 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
config(null, relay('relay'));
push(routes6, { dst: '2001:db8:77::5', dev: 'br-guest', metric: 1024 });
r = A.activate('main');
ok('IPv6 relayed with host routes: flows of addresses routed elsewhere do not count, activated with no reload',
	r.activated === true && reloads == 0, r);
healthy();
conntrack = 'ipv4     2 tcp      6 src=10.9.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n' +
	'ipv6     10 tcp      6 src=ff05::2 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
push(routes4, { dst: '10.9.0.0/24', gateway: '192.168.3.9', dev: 'br-lan' });
push(routes4, { dst: '10.9.0.0/16', nexthops: [ { gateway: '10.0.0.7', dev: 'eth1' } ] });
r = A.activate('main');
ok('routes through other devices, and the broadcast, multicast and anycast routes of the guest, name no host of it',
	r.activated === true && reloads == 0, r);

// ── what the routes cannot tell: refused, nothing reloaded ──────────────
for (let c in [
	[ 'the IPv4 routes cannot be read', 'IPv4 routes cannot be read', () => { routes_readable['-4'] = false; } ],
	[ 'the IPv6 routes cannot be read', 'IPv6 routes cannot be read', () => { routes_readable['-6'] = false; } ],
	[ 'a default IPv4 route through the guest (another table)', 'default IPv4 route (default) leaves through br-guest (table 100)',
		() => { push(routes4, { dst: 'default', gateway: '192.168.3.2', dev: 'br-guest', table: '100' }); } ],
	[ 'a default IPv6 route through the guest, as ::/0', 'default IPv6 route (::/0) leaves through br-guest',
		() => { push(routes6, { dst: '::/0', gateway: 'fe80::2', dev: 'br-guest' }); } ],
	[ 'a route through the guest whose destination cannot be read', 'route through br-guest cannot be read',
		() => { push(routes4, { dst: '10.9.0.0/33', dev: 'br-guest' }); } ]
]) {
	healthy();
	conntrack = GUEST;
	on_reload = () => { conntrack = ''; };
	c[2]();
	r = A.activate('main');
	ok('not activated, nothing reloaded: ' + c[0], r.activated === false && reloads == 0 && index(r.why, c[1]) >= 0 &&
		index(r.why, 'not drained, nothing reloaded (') == 0 &&
		json(readfile(BACKOFF) || '{}').failures == 1, [ r, reloads ]);
}
// IPv6 relayed by odhcpd with its host routes off: refused whatever the
// guest's flows are, whichever option relays, however it is written.
for (let c in [
	[ 'ra, dhcpv6 and ndp "relay", ndproxy_routing "0"', relay('relay', { ndproxy_routing: '0' }) ],
	[ 'ra, dhcpv6 and ndp "hybrid", ndproxy_routing "false"', relay('hybrid', { ndproxy_routing: 'false' }) ],
	[ 'ra alone "relay", ndproxy_routing "0"', { g: { '.type': 'dhcp', '.name': 'g', interface: 'guest', ra: 'relay',
		ndproxy_routing: '0' } } ],
	[ 'dhcpv6 alone "relay", ndproxy_routing "0"', { g: { '.type': 'dhcp', '.name': 'g', interface: 'guest',
		dhcpv6: 'relay', ndproxy_routing: '0' } } ],
	[ 'ndp alone "hybrid", ndproxy_routing "0"', { g: { '.type': 'dhcp', '.name': 'g', interface: 'guest', ndp: 'hybrid',
		ndproxy_routing: '0' } } ],
	[ 'a section named after the network, with no interface option', { guest: { '.type': 'dhcp', '.name': 'guest',
		ra: 'relay', ndp: 'relay', ndproxy_routing: '0' } } ],
	[ 'ndproxy_routing written in a way odhcpd does not take ("off")', relay('relay', { ndproxy_routing: 'off' }) ]
]) {
	healthy(null, c[1]);
	r = A.activate('main');
	ok('IPv6 relay without host routes, ' + c[0] + ': refused, nothing reloaded, the reason says so',
		r.activated === false && reloads == 0 && index(r.why, 'not drained, nothing reloaded (IPv6 relay without host routes on guest') == 0, r);
}
for (let c in [
	[ 'ra, dhcpv6 and ndp "server", ndproxy_routing "0"', relay('server', { ndproxy_routing: '0' }) ],
	[ 'ra, dhcpv6 and ndp "disabled", ndproxy_routing "0"', relay('disabled', { ndproxy_routing: '0' }) ],
	[ '"relay", ndproxy_routing "1"', relay('relay', { ndproxy_routing: '1' }) ],
	[ '"relay", ndproxy_routing "true"', relay('relay', { ndproxy_routing: 'true' }) ],
	[ 'another network\'s section relays with ndproxy_routing "0"', { l: { '.type': 'dhcp', '.name': 'lan',
		interface: 'lan', ra: 'relay', ndp: 'relay', ndproxy_routing: '0' } } ]
]) {
	healthy(null, c[1]);
	r = A.activate('main');
	ok('no IPv6 relay without host routes for the guest, ' + c[0] + ': activated', r.activated === true, r);
}
// The dhcp configuration cannot be read: the kernel's proxy_ndp of the
// device tells whether odhcpd relays there.
for (let c in [ [ true, false, 'proxies NDP' ], [ null, false, 'may proxy NDP' ], [ false, true, null ] ]) {
	healthy();
	let real = A.io.dhcp_sections;
	A.io.dhcp_sections = () => null;
	proxy_ndp = c[0];
	r = A.activate('main');
	A.io.dhcp_sections = real;
	ok(sprintf('the dhcp configuration cannot be read, proxy_ndp of the guest %J: %s', c[0],
		c[1] ? 'activated' : 'refused, nothing reloaded'),
		c[1] ? r.activated === true : (r.activated === false && reloads == 0 && index(r.why, c[2]) >= 0 &&
			index(r.why, 'not drained, nothing reloaded (') == 0), r);
}

// The guest relayed (with its host routes), the LAN's IPv6 flow
// offloaded again after every reload: it is not the guest's, so it neither
// reloads fw4 nor holds the guest back.
healthy(null, relay('relay'));
delete dump.interface[0]['ipv6-prefix-assignment'];
push(dump.interface, { interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan',
	'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ],
	'ipv6-prefix-assignment': [ { address: '2001:db8:1::', mask: 64 } ] });
push(routes6, { dst: '2001:db8:1::/64', dev: 'br-lan' }, { dst: '2001:db8:77::5', dev: 'br-guest', metric: 1024 });
conntrack = 'ipv6     10 tcp      6 src=2001:db8:1::20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a relayed guest with host routes is activated while the LAN has an offloaded IPv6 flow, with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
conntrack = GUEST;
let looks = 0;
on_sleep = function() {
	if (++looks == 3)
		conntrack = '';
};
r = A.activate('main');
ok('the flag clears while the barrier waits: activated once it is gone', r.activated === true && looks == 3 &&
	reloads == 1, [ r, looks ]);
healthy();
conntrack = GUEST;
A.io.mono_ms = () => 0;
sleeps = 0;
r = A.activate('main');
A.io.mono_ms = () => clock;
ok('a clock that stands still does not hold the barrier: not activated', r.activated === false && sleeps <= 20, [ r, sleeps ]);

// ── flows the guard admits: not waited for ──────────────────────────────
// The guard lets a claimed network forward to and from the local networks
// of its set protect_local4: such a flow, offloaded before or after any
// reload, carries nothing out of the router, and fw4 offloads it again
// right after each reload. As the kernel lists the set: one element a
// line, a host without its length.
const LAN_SET = 'elements = { "br-guest" . 192.168.3.0/24,\n\t\t\t     "br-lan" . 192.168.1.0/24,\n\t\t\t     "br-lan" . 192.168.7.9 }';
function with_lan() {
	table = replace(table, 'elements = { "br-guest" . 192.168.3.0/24 }', LAN_SET);
	if (index(table, LAN_SET) < 0)
		die('the local set cannot be edited: ' + table);
	push(routes4, { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link', prefsrc: '192.168.1.1' },
		{ type: 'local', dst: '192.168.1.1', dev: 'br-lan', table: 'local', scope: 'host' },
		{ dst: '192.168.7.9', gateway: '192.168.1.2', dev: 'br-lan', protocol: 'static' });
}
// The set as `elements` lists it, and the routes besides the guest's.
function set_of(elements, routes) {
	table = replace(table, 'elements = { "br-guest" . 192.168.3.0/24 }', 'elements = { ' +
		join(',\n\t\t\t     ', elements) + ' }');
	if (index(table, elements[0]) < 0)
		die('the local set cannot be edited: ' + table);
	push(routes4, ...routes);
}
// A conntrack entry: the original tuple, then the reply's.
function ct(osrc, odst, rsrc, rdst) {
	return sprintf('ipv4     2 tcp      6 300 ESTABLISHED src=%s dst=%s sport=40001 dport=5001 src=%s dst=%s sport=5001 ' +
		'dport=40001 [OFFLOAD] mark=0 zone=0 use=3\n', osrc, odst, rsrc, rdst);
}
const TO_LAN = ct('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20');
healthy();
with_lan();
conntrack = TO_LAN;
r = A.activate('main');
ok('a flow of the guest to a LAN host the guard admits, offloaded: activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
with_lan();
conntrack = ct('192.168.1.5', '192.168.3.20', '192.168.3.20', '192.168.1.5');
r = A.activate('main');
ok('the same flow opened from the LAN host: activated with no reload', r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
with_lan();
conntrack = ct('192.168.3.20', '192.168.7.9', '192.168.7.9', '192.168.3.20');
r = A.activate('main');
ok('a flow to a single host of the set (listed without its length): activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
with_lan();
conntrack = ct('192.168.3.20', '192.168.7.10', '192.168.7.10', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow to the host next to it, not in the set: drained first (fw4 reloaded once)', r.activated === true && reloads == 1,
	[ r, reloads ]);
// The owner's media network: a set-top box streaming from the LAN and a
// proxy on the internet, both offloaded before the guard. fw4's reload
// takes both out of the fast path; the guard drops the one to the
// internet, and fw4 offloads the LAN stream again at once.
healthy();
with_lan();
conntrack = TO_LAN + GUEST;
on_reload = () => { conntrack = TO_LAN; };
r = A.activate('main');
ok('offloaded flows of the guest to the LAN and to the internet: fw4 reloaded once and activated, though the LAN ' +
	'stream is offloaded again', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
with_lan();
conntrack = TO_LAN + GUEST;
on_reload = null;
r = A.activate('main');
ok('the flow to the internet still offloaded after the reload: not activated, though the other flow is the LAN\'s',
	r.activated === false && reloads == 1 && index(r.why, 'offload drain failed (') == 0, r);
// The destination as the forward hook sees it: after the destination NAT.
healthy();
with_lan();
conntrack = ct('192.168.3.20', '8.8.8.8', '192.168.1.5', '192.168.3.20');
r = A.activate('main');
ok('a flow of the guest to a public address that a rule of the owner\'s sends to a LAN host: activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
with_lan();
conntrack = ct('203.0.113.9', '10.0.0.2', '192.168.3.20', '203.0.113.9');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow from the internet forwarded to a guest host: drained first, whatever the LAN\'s', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
with_lan();
conntrack = ct('192.168.3.20', '192.168.1.5', '1.1.1.1', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow addressed to a LAN host that a rule sends to the internet: drained first', r.activated === true && reloads == 1,
	[ r, reloads ]);
// Only the set the guard reads: the same prefix elsewhere admits nothing.
healthy();
table = replace(table, 'set protect_pairs {', 'set other4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t\t' +
	'elements = { "br-lan" . 192.168.1.0/24 }\n\t}\n\tset protect_pairs {');
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the LAN\'s prefix in another set than the guard\'s: the flow is drained first', r.activated === true && reloads == 1,
	[ r, reloads ]);
// The guard admits by device and address together; conntrack names no
// device. An address inside a local prefix that the routing sends through
// another device (a more specific route, in any table, or a main table
// that leads it elsewhere) is not admitted, and its flow is drained.
const LAN8 = [ '"br-guest" . 192.168.3.0/24', '"br-lan" . 10.0.0.0/8', '"br-lan" . 192.168.1.0/24' ];
const LAN8_ROUTES = [ { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' },
	{ dst: '10.0.0.0/8', gateway: '192.168.1.254', dev: 'br-lan', protocol: 'static' } ];
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', protocol: 'static', scope: 'link' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow of the guest to a peer\'s site inside the LAN\'s 10.0.0.0/8, routed by wg0: drained first (fw4 reloaded ' +
	'once)', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, LAN8_ROUTES);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
r = A.activate('main');
ok('the same flow, the site routed by the LAN\'s 10.0.0.0/8: activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', table: '102', protocol: 'static', scope: 'link' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the site routed by wg0 in another table only: drained first', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.0.0.0/8', dev: 'wg0', table: '102', protocol: 'static' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a route as long as the element through another device, in another table: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', nexthops: [ { gateway: '192.168.1.254', dev: 'br-lan' },
	{ dev: 'wg0' } ] } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a more specific route with one of its nexthops through another device: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { type: 'blackhole', dst: '10.20.0.0/16', table: '102' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a more specific route that sends nowhere: drained first', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', gateway: '192.168.1.253', dev: 'br-lan', table: '101' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
r = A.activate('main');
ok('a more specific route through the same device (another gateway): activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { type: 'local', dst: '10.20.0.1', dev: 'wg0', table: 'local', scope: 'host' } ]);
conntrack = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
r = A.activate('main');
ok('a local route of the router\'s inside the prefix: takes nothing away, activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
// The LAN a /16; a /24 inside it routed by the uplink's gateway, and the
// main table with no route of the LAN at all.
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.0.0/16', '"eth1" . 10.0.0.0/24' ],
	[ { dst: '192.168.0.0/16', dev: 'br-lan', protocol: 'kernel', scope: 'link' },
		{ dst: '192.168.50.0/24', gateway: '10.0.0.1', dev: 'eth1', protocol: 'static' } ]);
conntrack = ct('192.168.3.20', '192.168.50.9', '192.168.50.9', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow of the guest to 192.168.50.9, inside the LAN\'s /16 but routed by the uplink: drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.0.0/16', '"eth1" . 10.0.0.0/24' ], []);
conntrack = ct('192.168.3.20', '192.168.50.9', '192.168.50.9', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the same flow with no route of the LAN in the main table (its default leaves by the uplink): drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ], []);
conntrack = ct('192.168.1.77', '192.168.3.20', '192.168.3.20', '192.168.1.77');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow to the guest from a LAN address the main table routes by the uplink: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ],
	[ { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' },
		{ dst: '192.168.1.0/24', dev: 'eth1', metric: 10 } ]);
conntrack = ct('192.168.1.77', '192.168.3.20', '192.168.3.20', '192.168.1.77');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('two longest matches in the main table, one through the uplink: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
routes4 = filter(routes4, (x) => x.dst != 'default');
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ], []);
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('no route of the main table leads to the LAN host at all: drained first', r.activated === true && reloads == 1,
	[ r, reloads ]);
// Two longest matches shorter than the element (no route of the LAN's
// /24 itself): one through the uplink is enough to drain.
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ],
	[ { dst: '192.168.0.0/16', dev: 'br-lan', protocol: 'static' },
		{ dst: '192.168.0.0/16', gateway: '10.0.0.1', dev: 'eth1', metric: 10 } ]);
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('two longest matches of the main table, shorter than the element, one through the uplink: drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ],
	[ { dst: '192.168.0.0/16', dev: 'br-lan', protocol: 'static' } ]);
conntrack = TO_LAN;
r = A.activate('main');
ok('one longest match shorter than the element, through its device: activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
// The claimed host's own end: its route must lead to its device too.
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ],
	[ { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' },
		{ dst: '192.168.3.16/28', dev: 'eth1', table: '7', protocol: 'static' } ]);
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the guest host itself routed elsewhere by a more specific route: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
// A route that cannot be read: nothing is left out.
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ],
	[ { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' }, { dst: 'nonsense', dev: 'x' } ]);
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a route that cannot be read: the LAN flow is drained first', r.activated === true && reloads == 1, [ r, reloads ]);
// The routes unreadable when the set is read: a refusal, nothing reloaded.
healthy();
with_lan();
conntrack = TO_LAN;
let dumps4 = 0;
A.io.ip_json = function(args) {
	if (join(' ', args) == '-4 route show table all' && ++dumps4 > 1)
		return null;
	return ip_json(args);
};
r = A.activate('main');
A.io.ip_json = ip_json;
ok('the routes unreadable when the set is read: not activated, nothing reloaded, and said', r.activated === false &&
	reloads == 0 && index(r.why, 'the IPv4 routes cannot be read, so the flows the guard admits') >= 0, r);
// IPv6: the guard admits no local network, so every flow is waited for.
healthy();
push(routes6, { dst: '2001:db8:1::/64', dev: 'br-lan' });
with_lan();
conntrack = 'ipv6     10 tcp      6 300 ESTABLISHED src=2001:db8:3::20 dst=2001:db8:1::5 sport=1 dport=443 ' +
	'src=2001:db8:1::5 dst=2001:db8:3::20 sport=443 dport=1 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('an IPv6 flow of the guest to the LAN, offloaded again after each reload: not activated', r.activated === false &&
	reloads == 1, [ r, reloads ]);
// The guard table read again for its set, and unreadable then.
healthy();
with_lan();
conntrack = TO_LAN;
let lists = 0;
A.io.nft = function(args) {
	if (join(' ', args) == 'list table inet burrow' && ++lists > 1)
		return { code: 1, stdout: '' };
	return fake_nft(args);
};
r = A.activate('main');
A.io.nft = fake_nft;
ok('the guard table unreadable when its set is read: not activated, nothing reloaded, and said', r.activated === false &&
	reloads == 0 && index(r.why, 'the guard table cannot be read') >= 0, r);

// ── the rate limit ───────────────────────────────────────────────────────
// A cause that lasts: an offloaded flow no reload drains, tried at every
// tick (30 s). Each attempt looks; fw4 is reloaded 30 s after the first
// failed reload, then the wait doubles: at the ticks of 0, 60, 150 and
// 300 s.
healthy();
conntrack = GUEST;
let at_reload = [], whys = [];
for (let i = 0; i < 11; i++) {
	let n = reloads;
	r = A.activate('main');
	push(whys, r.why);
	if (reloads > n)
		push(at_reload, i * 30);
	clock = (i + 1) * 30000;
}
ok('an offloaded flow that stays, eleven ticks: fw4 reloaded at 0, 60, 150 and 300 s, never activated',
	sprintf('%J', at_reload) == '[ 0, 60, 150, 300 ]', at_reload);
let b = json(readfile(BACKOFF) || 'null');
ok('the rate limit is kept per instance in the run directory, for the claim set', b != null && b.failures == 11 &&
	b.reloads == 4 && b.claims == 'br-guest>pv_main', b);
// Between two reloads the reason is the same at every tick, and it names
// the wall-clock time of the next reload, not a countdown.
ok('between two reloads the reason is the same at every tick', whys[6] == whys[7] && whys[7] == whys[8] &&
	whys[8] == whys[9] && index(whys[6], 'not drained, nothing reloaded (offloaded flows of the claimed networks wait ' +
	'for the next fw4 reload, not before ') == 0, whys);
let held_b = json(readfile(BACKOFF));
clock = held_b.retry_at - 1000;
wall += 10;
r = A.activate('main');
ok('within the tick that failed, an attempt is held back, and says why', r.activated === false &&
	index(r.why, 'backed off until the next tick after 11 failed attempts, fw4 reloaded 4 times for these claims ' +
	'(the last: offload drain failed (') == 0 && reloads == 4, r);
ok('and the failing attempt names the wall-clock time of the next reload', index(whys[10], 'next attempt at the next tick, ' +
	'fw4 reloaded 4 times') > 0 && match(whys[9], /not before [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} UTC\)/), whys);
// The reload's wait doubles up to 10 min during the first hour of
// reloads, then waits 60 min.
let waits = [];
for (let i = 0; i < 12; i++) {
	b = json(readfile(BACKOFF) || '{}');
	clock = b.drain_at;
	A.activate('main');
	b = json(readfile(BACKOFF) || '{}');
	let end = b.retry_at - A.NEXT_TICK_MS;
	push(waits, [ int((end - b.first_at) / 1000), int((b.drain_at - end) / 1000) ]);
}
ok('the wait for the next reload doubles from 30 s and stops at 10 min in the first hour of reloads, then at 60 min',
	length(filter(waits, (w) => w[0] < 3600 && w[1] > 600)) == 0 && waits[0][1] == 480 && waits[1][1] == 600 &&
	length(filter(waits, (w) => w[0] >= 3600 && w[1] != 3600)) == 0 && waits[11][1] == 3600 && b.reloads == 16,
	waits);
ok('the hold within a tick is derived from the daemon\'s tick', A.NEXT_TICK_MS == 25000 &&
	A.NEXT_TICK_MS < require('burrow.common').TICK_MS, A.NEXT_TICK_MS);
// A cause that lasts three hours of ticks, every 30 s: about ten fw4
// reloads in the first hour, then one an hour.
healthy();
conntrack = GUEST;
let first_hour = 0;
for (let i = 0; i < 360; i++) {
	A.activate('main');
	if (i == 119)
		first_hour = reloads;
	clock += 30000;
}
b = json(readfile(BACKOFF) || '{}');
ok('a cause that lasts three hours of 30 s ticks: at most 12 fw4 reloads, about ten of them in the first hour',
	reloads <= 12 && first_hour >= 9 && first_hour <= 11 && b.reloads == reloads, [ first_hour, reloads, b ]);
r = A.activate('main');
ok('and the reason carries the reloads spent and the time of the next reload', index(r.why, 'not before ' +
	A.wall_text(b.drain_wall) + ')') > 0 && index(r.why, 'fw4 reloaded ' + reloads + ' times for these claims') > 0,
	r);
// An explicit action of the user forgets the failures: tried at once.
A.reset_backoff('main');
let at = reloads;
r = A.activate('main');
ok('an explicit action of the user (reset_backoff): the next attempt is made at once, counted afresh',
	reloads == at + 1 && json(readfile(BACKOFF) || '{}').failures == 1 && json(readfile(BACKOFF) || '{}').reloads == 1, [ r, readfile(BACKOFF) ]);
// Another claim set starts over.
let ps = json(readfile(TD + '/pubstate.json'));
ps.instances.main.last_safe_claims = [ { net: 'guest', dev: 'br-guest' }, { net: 'kids', dev: 'br-kids' } ];
writefile(TD + '/pubstate.json', sprintf('%J', ps));
let before = reloads;
r = A.activate('main');
ok('another claim set is not held by the old one\'s backoff', index(r.why || '', 'backed off') < 0 &&
	index(r.why || '', 'wait for the next fw4 reload') < 0, r);
// A success resets it.
healthy();
conntrack = GUEST;
reload_renews = false;
A.activate('main');
reload_renews = true;
on_reload = () => { conntrack = ''; };
clock += 30000;
r = A.activate('main');
ok('once the cause is gone, the next attempt after the wait activates, and the backoff is dropped',
	r.activated === true && stat(BACKOFF) == null, [ r, readfile(BACKOFF) ]);
// Causes a reload cannot change: one look per tick, never a reload.
healthy();
conntrack_readable = false;
for (let i = 0; i < 10; i++) {
	A.activate('main');
	clock += 10000;
}
ok('conntrack that cannot be read: ten attempts over 100 s, fw4 never reloaded, one look per tick (four)',
	reloads == 0 && json(readfile(BACKOFF) || '{}').failures == 4, [ reloads, readfile(BACKOFF) ]);
healthy();
conntrack = GUEST;
handle = null;
for (let i = 0; i < 10; i++) {
	A.activate('main');
	clock += 10000;
}
ok('no fw4 flowtable to drain an offloaded flow with: ten attempts, fw4 never reloaded, one look per tick',
	reloads == 0 && json(readfile(BACKOFF) || '{}').failures == 4, [ reloads, readfile(BACKOFF) ]);

// A monotonic clock that does not answer: no rate can be kept, so no
// attempt is made at all.
healthy();
conntrack = GUEST;
A.io.mono_ms = () => null;
let refused = 0;
for (let i = 0; i < 10; i++)
	if (A.activate('main').activated !== true)
		refused++;
r = A.activate('main');
A.io.mono_ms = () => clock;
ok('the clock does not answer: ten attempts in a row do not reload fw4, each is backed off',
	refused == 10 && reloads == 0 && index(r.why, 'backed off') == 0 && route_dumps == 0, [ refused, reloads, r ]);
healthy();
A.io.mono_ms = () => null;
r = A.activate('main');
A.io.mono_ms = () => clock;
ok('nor is a commit that needs no drain made without the clock', r.activated === false && stored().activated_epoch == null,
	r);

// A commit the publisher refuses: nothing of it reloaded, so it is tried
// again at the next tick (30 s on), never twice within one, and it does not
// count as a failure.
healthy();
let real_commit = PUB.commit_activation, commits = 0;
PUB.commit_activation = function() {
	commits++;
	return { ok: false, why: 'the publication changed while the claims were checked' };
};
r = A.activate('main');
clock += 1000;
let r2 = A.activate('main');
let c_same = commits;
clock += 29000;
let r3 = A.activate('main');
PUB.commit_activation = real_commit;
ok('a refused commit: not activated, the reason says so', r.activated === false &&
	index(r.why, 'the publication changed while the claims were checked') == 0, r);
ok('within the same tick it is not tried again', r2.activated === false && index(r2.why, 'backed off until the next tick') == 0 &&
	c_same == 1, [ r2, c_same ]);
ok('at the next tick it is', commits == 2, [ commits, r3 ]);
ok('a refused commit is not counted as a failed attempt', json(readfile(BACKOFF) || '{}').failures == 0, readfile(BACKOFF));
clock += 30000;
r = A.activate('main');
ok('and once the publisher takes it, activated, the record dropped', r.activated === true && stat(BACKOFF) == null, r);
// A refused commit after failed drains keeps their count.
healthy();
conntrack = GUEST;
reload_renews = false;
A.activate('main');
clock += 30000;
A.activate('main');
reload_renews = true;
on_reload = () => { conntrack = ''; };
clock += 60000;
PUB.commit_activation = () => ({ ok: false, why: 'another publication holds the lock' });
r = A.activate('main');
PUB.commit_activation = real_commit;
let bk = json(readfile(BACKOFF) || '{}');
ok('a refused commit after two failed drains: their count kept, held to the next tick only',
	r.activated === false && bk.failures == 2 && bk.retry_at - clock == 25000 && bk.commit === true, bk);
clock += 30000;
r = A.activate('main');
ok('and the next tick commits, with no reload (nothing of the guest offloaded any more)', r.activated === true &&
	reloads == 3, [ r, reloads ]);

// The guards' check on its own: the publication's counter must be in the
// kernel (the commit checks it again; this is the first look).
healthy();
let ep = json(readfile(TD + '/pubstate.json')).epoch;
let gw = A.guards_why(CLAIMED.last_safe_claims, 'pv_main', ep + 1);
ok('the guards\' check: the publication not in the kernel', gw != null && index(gw, 'epoch ' + (ep + 1)) >= 0, gw);
ok('the guards\' check: all in place, no pair needed', A.guards_why(CLAIMED.last_safe_claims, 'pv_main', ep) == null &&
	!has(table, '"br-guest" . "pv_main"'));

// ── the commit ───────────────────────────────────────────────────────────
healthy();
ep = json(readfile(TD + '/pubstate.json')).epoch;
let c1 = PUB.commit_activation('main', [ { net: 'kids', dev: 'br-kids' } ], 'pv_main', ep);
ok('the commit refuses claims that changed while they were checked', c1.ok === false && stored().activated_epoch == null, c1);
c1 = PUB.commit_activation('main', CLAIMED.last_safe_claims, 'pv_two', ep);
ok('the commit refuses another tunnel', c1.ok === false, c1);
c1 = PUB.commit_activation('main', CLAIMED.last_safe_claims, 'pv_main', ep - 1);
ok('the commit refuses another publication', c1.ok === false, c1);
let saved = table;
table = '';
c1 = PUB.commit_activation('main', CLAIMED.last_safe_claims, 'pv_main', ep);
ok('the commit refuses a publication no longer in the kernel', c1.ok === false && stored().activated_epoch == null, c1);
table = saved;
c1 = PUB.commit_activation('main', CLAIMED.last_safe_claims, 'pv_main', ep);
ok('the commit records the epoch otherwise, and publishes the pairs', c1.ok === true && stored().activated_epoch == ep &&
	type(c1.publication) == 'object' && c1.publication.ok === true && has(table, '"br-guest" . "pv_main"'),
	[ c1, stored() ]);
healthy();
ep = json(readfile(TD + '/pubstate.json')).epoch;
load_ok = false;
c1 = PUB.commit_activation('main', CLAIMED.last_safe_claims, 'pv_main', ep);
ok('a publication after the commit that fails: the commit stands, the pairs wait for the next publication',
	c1.ok === true && c1.publication.ok === false && !has(table, '"br-guest" . "pv_main"') &&
	stored().activated_epoch == ep, [ c1, stored() ]);
load_ok = true;
PUB.publish('update');
ok('and the next publication loads them', has(table, '"br-guest" . "pv_main"'), table);

// ── which hosts are the device's: the kernel's longest match ─────────────
{
	// `n` ticks of the daemon (30 s apart), the activation tried at each.
	let ticks = function(n) {
		let activated = 0, last = null;
		for (let i = 0; i < n; i++) {
			last = A.activate('main');
			if (last.activated === true)
				activated++;
			clock += 30000;
		}
		return { activated: activated, last: last };
	};
	let MASTER = { w: { '.type': 'dhcp', '.name': 'w', interface: 'wan6', ra: 'relay', dhcpv6: 'relay', ndp: 'relay',
		master: '1' } };
	let r, t;

	// A summary route through the guest (10.0.0.0/8 via a router on it), the
	// LAN 10.1.0.0/24 inside it on br-lan: the kernel sends 10.1.0.5 out
	// through br-lan, so its offloaded flow is not the guest's.
	healthy();
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' });
	push(routes4, { dst: '10.1.0.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link', prefsrc: '10.1.0.1' });
	conntrack = 'ipv4     2 tcp      6 src=10.1.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
	t = ticks(120);
	let t3 = ticks(240);
	ok('a flow of another network, inside a wider route through the guest but routed through its own device, does not hold the guest\'s activation',
		t.activated + t3.activated > 0 && reloads == 0, [ t3.last, reloads ]);
	// The same summary route: a host of it that no longer prefix takes
	// elsewhere is the guest's.
	healthy();
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' });
	push(routes4, { dst: '10.1.0.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link', prefsrc: '10.1.0.1' });
	conntrack = 'ipv4     2 tcp      6 src=10.2.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
	on_reload = () => { conntrack = ''; };
	r = A.activate('main');
	ok('a host of the wider route that the kernel sends through the guest: drained, then committed',
		r.activated === true && reloads == 1, [ r, reloads ]);
	// A longer route inside it in another table does not take the host
	// away: the longest match is within one table.
	healthy();
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' });
	push(routes4, { dst: '10.1.0.0/24', dev: 'br-lan', table: '100' });
	conntrack = 'ipv4     2 tcp      6 src=10.1.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
	on_reload = () => { conntrack = ''; };
	r = A.activate('main');
	ok('a longer route through another device in another table: the host stays the guest\'s (drained)',
		r.activated === true && reloads == 1, [ r, reloads ]);
	// A longer route that still leaves through the guest by one of its
	// nexthops, or that only throws the lookup on, takes nothing away.
	for (let c in [
		[ 'a multipath route with a nexthop through the guest', { dst: '10.1.0.0/24',
			nexthops: [ { gateway: '10.0.0.9', dev: 'eth1' }, { gateway: '192.168.3.2', dev: 'br-guest' } ] } ],
		[ 'a throw route', { type: 'throw', dst: '10.1.0.0/24' } ] ]) {
		healthy();
		push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' }, c[1]);
		conntrack = 'ipv4     2 tcp      6 src=10.1.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
		on_reload = () => { conntrack = ''; };
		r = A.activate('main');
		ok('inside the wider route, ' + c[0] + ': the host stays the guest\'s (drained)',
			r.activated === true && reloads == 1, [ r, reloads ]);
	}
	// A multipath route inside it whose nexthops all leave through other
	// devices (no `dev` of its own): the host is not the guest's.
	healthy();
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' },
		{ dst: '10.1.0.0/24', nexthops: [ { gateway: '10.0.0.9', dev: 'eth1' }, { gateway: '10.0.0.10', dev: 'eth2' } ] });
	conntrack = 'ipv4     2 tcp      6 src=10.1.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
	r = A.activate('main');
	ok('inside the wider route, a multipath route through other devices only: not the guest\'s, nothing reloaded',
		r.activated === true && reloads == 0, [ r, reloads ]);
	// A blackhole or unreachable route inside it: the kernel sends nothing
	// of it through the guest.
	healthy();
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.3.2', dev: 'br-guest' },
		{ type: 'blackhole', dst: '10.1.0.0/24' });
	conntrack = 'ipv4     2 tcp      6 src=10.1.0.5 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
	r = A.activate('main');
	ok('inside the wider route, a blackhole route: not the guest\'s, activated with nothing reloaded',
		r.activated === true && reloads == 0, [ r, reloads ]);
	// IPv6 the same way.
	healthy();
	push(routes6, { dst: '2001:db8::/32', gateway: 'fe80::2', dev: 'br-guest' },
		{ dst: '2001:db8:1::/64', dev: 'br-lan', metric: 256 });
	conntrack = 'ipv6     10 tcp      6 src=2001:db8:1::20 dst=2a00:1450::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
	r = A.activate('main');
	ok('IPv6: a flow of the LAN\'s /64 inside a wider route through the guest is not the guest\'s',
		r.activated === true && reloads == 0, [ r, reloads ]);

	// Half-default routes through the guest are a default route written
	// another way: refused, nothing reloaded.
	for (let c in [ [ routes4, [ '0.0.0.0/1', '128.0.0.0/1' ], 'IPv4',
			'ipv4     2 tcp      6 src=192.168.1.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n' ],
		[ routes6, [ '::/1', '8000::/1' ], 'IPv6',
			'ipv6     10 tcp      6 src=2001:db8:1::20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n' ] ]) {
		healthy();
		let list = (c[2] == 'IPv4') ? routes4 : routes6;
		for (let d in c[1])
			push(list, { dst: d, gateway: (c[2] == 'IPv4') ? '192.168.3.2' : 'fe80::2', dev: 'br-guest' });
		conntrack = c[3];
		r = A.activate('main');
		ok('two half-default ' + c[2] + ' routes through the guest are refused like a default route, with nothing reloaded',
			r.activated === false && reloads == 0 && index(r.why, 'not drained, nothing reloaded (') == 0 &&
			index(r.why, 'default') >= 0, [ r, reloads ]);
	}

	// A refusal that reloads nothing is tried again at the next tick, however
	// long it lasted: the network is activated soon after its cause goes.
	for (let c in [ [ 'twenty minutes', 40 ], [ 'sixty-six minutes', 132 ] ]) {
		healthy(null, { ...relay('relay', { ndproxy_routing: '0' }), ...MASTER });
		delete dump.interface[0]['ipv6-prefix-assignment'];
		routes6 = filter(routes6, (x) => x.dst != '2001:db8:3::/64');
		t = ticks(c[1]);
		global.MOCK_UCI.dhcp.g.ndproxy_routing = '1';
		let n = 0;
		for (; n < 400; n++) {
			r = A.activate('main');
			if (r.activated === true)
				break;
			clock += 30000;
		}
		ok('refused for ' + c[0] + ' with nothing reloaded, then the cause gone: activated at the next tick',
			t.activated == 0 && reloads == 0 && r.activated === true && n <= 1, [ n, r, t.last ]);
	}
	// The held reason of such a refusal names it, and the log line is written
	// once for a lasting cause, not at every tick.
	healthy(null, relay('relay', { ndproxy_routing: '0' }));
	let logged = 0;
	let _common = require('burrow.common');
	let real_log = _common.log;
	_common.log = function(m) { if (index(m, 'its protection is not activated') >= 0) logged++; };
	t = ticks(20);
	_common.log = real_log;
	ok('a refusal that lasts ten minutes of ticks is logged once', logged == 1 && t.activated == 0, [ logged, t.last ]);
	// A refusal that reloads nothing between failed drains does not undo the
	// doubling of the reloads: the next drain still waits its turn.
	healthy();
	conntrack = GUEST;
	reload_renews = false;
	r = A.activate('main');
	clock += 31000;
	r = A.activate('main');
	let after_two = reloads;
	routes_readable['-4'] = false;
	clock = json(readfile(BACKOFF)).retry_at;
	r = A.activate('main');
	routes_readable['-4'] = true;
	clock += 30000;
	r = A.activate('main');
	ok('a refusal with nothing reloaded between two failed drains: the next drain still waits the doubled time',
		after_two == 2 && reloads == 2 && r.activated === false && index(r.why, 'wait for the next fw4 reload') > 0, [ r, reloads ]);

	// netifd lists a prefix assignment of the guest for which the kernel has
	// no route (yet): a flow of that prefix is the guest's by netifd's word.
	healthy();
	routes6 = filter(routes6, (x) => x.dst != '2001:db8:3::/64');
	conntrack = 'ipv6     10 tcp      6 src=2001:db8:3::20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
	on_reload = () => { conntrack = ''; };
	r = A.activate('main');
	ok('a flow inside a prefix assignment netifd lists, with no route for it: drained, then committed',
		r.activated === true && reloads == 1, [ r, reloads ]);

	// The reason's prefix says what this attempt did, not an earlier one.
	healthy();
	conntrack = GUEST;
	reload_renews = false;
	let first = A.activate('main');
	let after_first = reloads;
	clock += 31000;
	routes_readable['-4'] = false;
	let second = A.activate('main');
	ok('a refusal that reloads nothing, after an attempt that reloaded: named as not drained, nothing reloaded',
		first.activated === false && index(first.why, 'offload drain failed (') == 0 && after_first == 1 &&
		second.activated === false && reloads == 1 && index(second.why, 'not drained, nothing reloaded (') == 0,
		[ first, second, reloads ]);
}

// netifd's connected prefix of the guest (its /24, as the dump lists the
// router's address) does not undo the kernel's longer routes inside it.
healthy();
push(routes4, { dst: '192.168.3.128/25', dev: 'br-lan', protocol: 'static', scope: 'link' });
conntrack = 'ipv4     2 tcp      6 src=192.168.3.200 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a longer route through another device inside the guest\'s connected /24 (netifd listing the /24): its host is ' +
	'not the guest\'s, activated, nothing reloaded', r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
push(routes4, { type: 'blackhole', dst: '192.168.3.128/25', protocol: 'static' });
conntrack = 'ipv4     2 tcp      6 src=192.168.3.200 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a blackhole route inside the guest\'s connected /24 (netifd listing the /24): not the guest\'s, activated',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
push(routes6, { dst: '2001:db8:3:0:8000::/65', dev: 'br-lan', metric: 1024 });
conntrack = 'ipv6     10 tcp      6 src=2001:db8:3::8000:0:0:20 dst=2001:db8:9::10 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('IPv6: a longer route through another device inside the guest\'s prefix assignment: not the guest\'s, activated',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
push(routes4, { dst: '192.168.3.128/25', dev: 'br-lan', protocol: 'static', scope: 'link' });
conntrack = 'ipv4     2 tcp      6 src=192.168.3.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('while a host of the /24 outside the longer route stays the guest\'s', r.activated === false, r);
healthy();
push(routes4, { dst: '192.168.3.128/25', dev: 'br-lan', table: '100', protocol: 'static', scope: 'link' });
conntrack = 'ipv4     2 tcp      6 src=192.168.3.200 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a longer route elsewhere in another table only: the main table still sends that host to the guest, so it stays ' +
	'the guest\'s (netifd\'s /24 does not take the other table\'s exception)', r.activated === false, r);
healthy();
dump.interface[0]['ipv4-address'] = [ { address: '192.168.0.1', mask: 20 } ];
push(routes4, { dst: '192.168.4.0/24', dev: 'br-lan', protocol: 'static', scope: 'link' });
conntrack = 'ipv4     2 tcp      6 src=192.168.4.20 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('a netifd prefix no route of the guest covers (a /20): a longer route through another device within it is not ' +
	'the guest\'s, activated', r.activated === true && reloads == 0, [ r, reloads ]);

// netifd's own prefix of the guest is the guest's, less only longer
// prefixes within it that a route sends elsewhere: one as long as it, under
// a wider route of the guest, does not take its hosts away.
healthy();
routes4 = filter(routes4, (x) => x.dst != '192.168.3.0/24');
push(routes4, { dst: '192.168.0.0/16', dev: 'br-guest', protocol: 'static' },
	{ dst: '192.168.3.0/24', dev: 'br-lan', protocol: 'static', scope: 'link' });
conntrack = 'ipv4     2 tcp      6 src=192.168.3.200 dst=1.1.1.1 sport=1 dport=443 [OFFLOAD] mark=0\n';
r = A.activate('main');
ok('netifd\'s /24 of the guest under a /16 of the guest, a /24 as long as it through another device: its host is ' +
	'still the guest\'s, its offloaded flow is drained first', r.activated === false && index(r.why || '', 'offload') >= 0,
	[ r, reloads ]);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ACTIVATION TESTS PASSED');
exit(fails ? 1 : 0);
