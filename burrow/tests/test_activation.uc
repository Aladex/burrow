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
let main_readable = true, rule_reads = 0, rules_fail_at = null;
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
		if (join(' ', slice(args, 1)) == 'route show table main' && args[0] == '-4')
			return main_readable ? filter(routes4, (x) => (x.table || 'main') == 'main') : null;
		if (join(' ', slice(args, 1)) != 'route show table all' || !routes_readable[args[0]])
			return null;
		return (args[0] == '-4') ? routes4 : routes6;
	}
	if (!rules_readable || (rules_fail_at != null && ++rule_reads > rules_fail_at))
		return null;
	return (args[0] == '-4') ? rules4 : rules6;
};
A.io.ip_json = ip_json;
// The kernel's route lookups (`ip route get`, asked in one `ip -batch`):
// the routing rules `lookups`, lowest priority first, each matched by its
// ingress, source, destination, mark and destination port as the kernel
// does, then the longest match of the table it names (the lowest metric
// first). By default the local table, then main: burrow's own table of
// the guest mirrors the local networks, and main stands for it here. A
// lookup the kernel refuses is said as `ip -force -batch` says it, on
// standard error with its line.
function v4_in(a, p) {
	let m = match(p, /^([0-9.]+)(\/([0-9]+))?$/);
	let w = iptoarr(a), n = m ? iptoarr(m[1]) : null;
	if (!w || !n || length(w) != 4 || length(n) != 4)
		return false;
	let left = (m[3] != null) ? int(m[3]) : 32;
	for (let i = 0; i < 4 && left > 0; i++, left -= 8) {
		let mask = (left >= 8) ? 0xff : ((0xff << (8 - left)) & 0xff);
		if ((w[i] & mask) != (n[i] & mask))
			return false;
	}
	return true;
}
const LOOKUPS = [ { priority: 0, table: 'local' }, { priority: 32766, table: 'main' } ];
let lookups = LOOKUPS, batches = [], batch_answer = null, refuse_from = null;
function kernel_route(q) {
	for (let rule in sort([ ...lookups ], (x, y) => x.priority - y.priority)) {
		if ((rule.iif != null && rule.iif != q.iif) || (rule.src != null && !v4_in(q.from, rule.src)) ||
		    (rule.dst != null && !v4_in(q.dst, rule.dst)) || (rule.mark != null && rule.mark != q.mark) ||
		    (rule.dport != null && rule.dport != q.dport) || (rule.sport != null && rule.sport != q.sport))
			continue;
		if (rule.action == 'prohibit')
			return 'RTNETLINK answers: Permission denied';
		let best = null, len = -1;
		for (let x in routes4) {
			if ((x.table || 'main') != rule.table)
				continue;
			if (x.dst != 'default' && !v4_in(q.dst, x.dst))
				continue;
			let m = match(x.dst, /\/([0-9]+)$/);
			let l = (x.dst == 'default') ? 0 : (m ? int(m[1]) : 32);
			if (l > len || (l == len && (x.metric || 0) < (best.metric || 0))) {
				best = x;
				len = l;
			}
		}
		if (best == null || best.type == 'throw')
			continue;
		if (best.type == 'blackhole')
			return 'RTNETLINK answers: Invalid argument';
		if (best.type == 'unreachable')
			return 'RTNETLINK answers: No route to host';
		if (best.type == 'prohibit')
			return 'RTNETLINK answers: Permission denied';
		let a = { dst: q.dst, from: q.from };
		if (best.type == 'local') {
			a.type = 'local';
			a.dev = 'lo';
		}
		else if (best.type == 'broadcast') {
			a.type = 'broadcast';
			a.dev = best.dev;
		}
		else {
			if (best.gateway)
				a.gateway = best.gateway;
			a.dev = best.dev || best.nexthops[0].dev;
			if (rule.table != 'main')
				a.table = rule.table;
		}
		a.flags = [];
		if (q.mark)
			a.mark = q.mark;
		a.cache = [];
		a.iif = q.iif;
		return a;
	}
	return 'RTNETLINK answers: Network is unreachable';
}
A.io.ip_batch = function(text) {
	push(batches, text);
	if (batch_answer != null)
		return batch_answer(text);
	let out = '', err = '', n = 0;
	for (let l in split(text, '\n')) {
		if (!length(l))
			continue;
		n++;
		let m = match(l, /^route get ([0-9.]+) from ([0-9.]+) iif ([^ ]+) mark 0x([0-9a-f]+)( ipproto ([a-z]+)( sport ([0-9]+) dport ([0-9]+))?)?$/);
		let x = !m ? 'Command line is not complete. Try option "help"' :
			(refuse_from != null && refuse_from[0] == m[2] && refuse_from[1] == m[3]) ?
				'RTNETLINK answers: Invalid cross-device link' :
			kernel_route({ dst: m[1], from: m[2], iif: m[3], mark: int(m[4], 16), proto: m[6],
				sport: (m[8] != null) ? int(m[8]) : null, dport: (m[9] != null) ? int(m[9]) : null });
		if (type(x) == 'string')
			err += sprintf('%s\nCommand failed %s/activation-routes.1.0:%d\n', x, TD, n);
		else
			out += sprintf('%J\n', [ x ]);
	}
	return { stdout: out, stderr: err };
};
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
	main_readable = true;
	rule_reads = 0;
	rules_fail_at = null;
	lookups = LOOKUPS;
	batches = [];
	batch_answer = null;
	refuse_from = null;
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
// device. The kernel is asked where it routes each direction of an entry,
// with the entry's ports and mark, from the device the set puts its
// source behind: an address inside a local prefix that the routing sends
// through another device is not admitted, and its flow is drained. The
// answer follows the routing rules, whatever table they lead to.
const LAN8 = [ '"br-guest" . 192.168.3.0/24', '"br-lan" . 10.0.0.0/8', '"br-lan" . 192.168.1.0/24' ];
const LAN8_ROUTES = [ { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' },
	{ dst: '10.0.0.0/8', gateway: '192.168.1.254', dev: 'br-lan', protocol: 'static' } ];
const LAN24 = [ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ];
const LAN24_ROUTE = { dst: '192.168.1.0/24', dev: 'br-lan', protocol: 'kernel', scope: 'link' };
// An entry with its mark and the LAN side's port.
function ctm(osrc, odst, rsrc, rdst, mark, port) {
	return sprintf('ipv4     2 tcp      6 300 ESTABLISHED src=%s dst=%s sport=40001 dport=%d packets=9 bytes=900 src=%s ' +
		'dst=%s sport=%d dport=40001 packets=9 bytes=900 [OFFLOAD] mark=%d secmark=7 zone=0 use=3\n', osrc, odst, port,
		rsrc, rdst, port, mark);
}
const SITE = ct('192.168.3.20', '10.20.0.5', '10.20.0.5', '192.168.3.20');
const FAR = ct('192.168.3.20', '192.168.1.77', '192.168.1.77', '192.168.3.20');
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', protocol: 'static', scope: 'link' } ]);
conntrack = SITE;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow of the guest to a peer\'s site inside the LAN\'s 10.0.0.0/8, routed by wg0: drained first (fw4 reloaded ' +
	'once)', r.activated === true && reloads == 1, [ r, reloads ]);
ok('and the kernel was asked where each direction goes, in one batch, with the ports and the guest\'s device',
	length(batches) == 1 && has(batches[0], 'route get 10.20.0.5 from 192.168.3.20 iif br-guest mark 0x0 ipproto tcp ' +
	'sport 40001 dport 5001\n'), batches);
healthy();
set_of(LAN8, LAN8_ROUTES);
conntrack = SITE;
r = A.activate('main');
ok('the same flow, the site routed by the LAN\'s 10.0.0.0/8: activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
ok('and both directions were asked: the reply from the device the kernel sends the site to',
	length(batches) == 1 && has(batches[0], 'route get 192.168.3.20 from 10.20.0.5 iif br-lan mark 0x0 ipproto tcp ' +
	'sport 5001 dport 40001\n'), batches);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', table: '102', protocol: 'static', scope: 'link' } ]);
conntrack = SITE;
r = A.activate('main');
ok('the site routed by wg0 in a table no rule sends the guest to: the kernel routes it by the LAN, activated with no ' +
	'reload', r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', table: '102', protocol: 'static', scope: 'link' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', table: '102' } ];
conntrack = SITE;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the same table, and a rule of the owner\'s that sends the guest there: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
// A rule of the owner's sends the guest into a table of its own, where a
// route shorter than the element leads a LAN-range address out by
// another device.
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.9.0.2', dev: 'site', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', table: '100' } ];
conntrack = FAR;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a rule of the owner\'s sends the guest into a table whose default leaves by another device: the flow to a ' +
	'LAN-range address is drained first', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: '192.168.0.0/16', gateway: '10.9.0.2', dev: 'site', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, src: '192.168.3.0/24', table: '100' } ];
conntrack = FAR;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a rule by the guest\'s source into a table with a /16 through another device: drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: '192.168.1.0/24', dev: 'eth2', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', table: '100' } ];
conntrack = FAR;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a table of the owner\'s with the LAN\'s own prefix through another device: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { type: 'blackhole', dst: '10.20.0.0/16', table: '102' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', table: '102' } ];
conntrack = SITE;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a route that sends nowhere where the guest is looked up (the kernel refuses the lookup): drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', gateway: '192.168.1.253', dev: 'br-lan', table: '101' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', table: '101' } ];
conntrack = SITE;
r = A.activate('main');
ok('a table of the owner\'s that routes the site through the same device (another gateway): activated with no ' +
	'reload', r.activated === true && reloads == 0, [ r, reloads ]);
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
set_of(LAN24, []);
conntrack = ct('192.168.1.77', '192.168.3.20', '192.168.3.20', '192.168.1.77');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a flow to the guest from a LAN address the main table routes by the uplink: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: '192.168.1.0/24', dev: 'eth1', metric: 0 } ]);
routes4 = map(routes4, (x) => (x.dst == '192.168.1.0/24' && x.dev == 'br-lan') ? { ...x, metric: 10 } : x);
conntrack = ct('192.168.1.77', '192.168.3.20', '192.168.3.20', '192.168.1.77');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the LAN\'s prefix also through the uplink, with the lower metric: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
routes4 = filter(routes4, (x) => x.dst != 'default');
set_of(LAN24, []);
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('no route to the LAN host at all (the kernel refuses the lookup): drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ { dst: '192.168.0.0/16', dev: 'br-lan', protocol: 'static' } ]);
conntrack = TO_LAN;
r = A.activate('main');
ok('one route shorter than the element, through its device: activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
// The uplink's link network reached by a second uplink too, with a
// higher metric: the kernel sends the flow to the modem by the first.
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"eth1" . 10.0.0.0/24', '"eth2" . 10.0.0.0/24' ],
	[ { dst: '10.0.0.0/24', dev: 'eth2', protocol: 'kernel', scope: 'link', metric: 20 } ]);
conntrack = ct('192.168.3.20', '10.0.0.1', '10.0.0.1', '10.0.0.2');
r = A.activate('main');
ok('a flow of the guest to the modem, its link network on a second uplink too: activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"eth1" . 10.0.0.0/24', '"eth2" . 10.0.0.0/24' ],
	[ { dst: '10.0.0.0/24', dev: 'eth2', protocol: 'kernel', scope: 'link', metric: 20 } ]);
refuse_from = [ '10.0.0.1', 'eth2' ];
conntrack = ct('192.168.3.20', '10.0.0.1', '10.0.0.1', '10.0.0.2');
r = A.activate('main');
ok('the reply asked from the uplink the kernel sends the flow to, not from the other (which a reverse-path filter ' +
	'would refuse): activated with no reload', r.activated === true && reloads == 0, [ r, reloads ]);
// The LAN's connected route in a table of its own (ip4table), with the
// rules netifd writes for it: the kernel's answer is that table's. Before
// fw4's reload the guest's side must also leave by the main table, which
// has no route of the LAN: one reload, then the streams, offloaded again
// and admitted by the kernel's answer, are not waited for.
healthy();
set_of(LAN24, [ { dst: '192.168.1.0/24', dev: 'br-lan', table: '10', protocol: 'kernel', scope: 'link' } ]);
lookups = [ ...LOOKUPS, { priority: 10000, dst: '192.168.1.0/24', table: '10' },
	{ priority: 10000, src: '192.168.1.1', table: '10' } ];
conntrack = TO_LAN + ct('192.168.1.5', '192.168.3.20', '192.168.3.20', '192.168.1.5');
r = A.activate('main');
ok('a LAN whose route is in a table of its own (not in main): its streams with the guest, offloaded again after the ' +
	'one reload, are not waited for: activated', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ { dst: '192.168.1.0/24', dev: 'br-lan', table: '10', protocol: 'kernel', scope: 'link' } ]);
lookups = [ ...LOOKUPS, { priority: 10000, dst: '192.168.1.0/24', table: '10' } ];
conntrack = ct('192.168.1.5', '192.168.3.20', '192.168.3.20', '192.168.1.5');
r = A.activate('main');
ok('the stream opened by the LAN host alone: the guest\'s replies checked against the main table too, one reload, ' +
	'activated', r.activated === true && reloads == 1, [ r, reloads ]);
// Burrow's own table of the guest routes the site by the LAN's 10.0.0.0/8,
// as the guard admits, while the main table sends it by wg0: the flow,
// offloaded before burrow's routing was there, keeps the main table's path.
// Drained first; offloaded again after the reload through burrow's table,
// it is not waited for.
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', protocol: 'static', scope: 'link' },
	{ dst: '10.0.0.0/8', gateway: '192.168.1.254', dev: 'br-lan', table: '100' },
	{ dst: '192.168.1.0/24', dev: 'br-lan', table: '100' }, { type: 'blackhole', dst: 'default', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 20000, iif: 'br-guest', table: '100' } ];
conntrack = SITE;
r = A.activate('main');
ok('the site routed by wg0 in the main table, by the LAN in burrow\'s own table of the guest: drained first (the ' +
	'flow kept the main table\'s path), then not waited for', r.activated === true && reloads == 1, [ r, reloads ]);
// The guest's own network routed by a table of its own: the LAN's packets
// to it never took burrow's routing, and the guest's to the LAN leave by
// the main table through the LAN. Committed with no reload.
healthy();
with_lan();
for (let x in routes4)
	if (x.dst == '192.168.3.0/24')
		x.table = '11';
lookups = [ ...LOOKUPS, { priority: 10000, dst: '192.168.3.0/24', table: '11' } ];
conntrack = TO_LAN + ct('192.168.1.5', '192.168.3.20', '192.168.3.20', '192.168.1.5');
r = A.activate('main');
ok('the guest\'s network routed by a table of its own: its streams with the LAN activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
healthy();
with_lan();
conntrack = TO_LAN;
main_readable = false;
r = A.activate('main');
ok('the main table unreadable: not activated, nothing reloaded, and said', r.activated === false && reloads == 0 &&
	index(r.why, 'the IPv4 routes of the main table cannot be read') >= 0, r);
healthy();
with_lan();
push(routes4, { dst: 'nonsense', dev: 'br-lan' });
conntrack = TO_LAN;
r = A.activate('main');
ok('a route of the main table that cannot be read: the LAN stream is drained first, then not waited for',
	r.activated === true && reloads == 1, [ r, reloads ]);
// A39's own flow re-routed: drained once, then the guest's table routes the
// site by the LAN's 10.0.0.0/8, as the guard admits, and fw4 offloads the
// entry again. It is not waited for.
healthy();
set_of(LAN8, [ ...LAN8_ROUTES, { dst: '10.20.0.0/16', dev: 'wg0', protocol: 'static', scope: 'link' } ]);
conntrack = SITE;
on_reload = function() {
	push(routes4, { dst: '10.0.0.0/8', gateway: '192.168.1.254', dev: 'br-lan', table: '101' });
	lookups = [ ...LOOKUPS, { priority: 20000, iif: 'br-guest', table: '101' } ];
};
r = A.activate('main');
ok('the site\'s flow drained, then routed by the LAN as the guard admits and offloaded again: activated after the ' +
	'one reload', r.activated === true && reloads == 1, [ r, reloads ]);
// The mark: a rule by the entry's mark sends it elsewhere.
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, mark: 256, table: '100' } ];
conntrack = ctm('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20', 256, 5001);
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('an entry whose mark a rule sends into a table that leaves by the uplink: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, mark: 256, table: '100' } ];
conntrack = ctm('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20', 0, 5001);
r = A.activate('main');
ok('the same rule, the entry with no mark: activated with no reload', r.activated === true && reloads == 0,
	[ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, mark: 256, table: 'main' }, { priority: 101, mark: 0, table: '100' } ];
conntrack = ctm('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20', 256, 5001);
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('an entry with a mark, while unmarked packets are sent by the uplink (whether its packets carry the mark cannot ' +
	'be told): drained first', r.activated === true && reloads == 1, [ r, reloads ]);
// The ports: a rule by the destination port.
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', dport: 8443, table: '100' } ];
conntrack = ctm('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20', 0, 8443);
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a rule of the owner\'s by the destination port sends the entry by the uplink: drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', dport: 8443, table: '100' } ];
conntrack = ctm('192.168.3.20', '192.168.1.5', '192.168.1.5', '192.168.3.20', 0, 5001);
r = A.activate('main');
ok('the same rule, the entry to another port: activated with no reload', r.activated === true && reloads == 0,
	[ r, reloads ]);
// The reply's direction: the LAN's packets to the guest.
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-lan', table: '100' } ];
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a rule sends the LAN\'s packets to the guest out by the uplink: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
set_of(LAN24, [ LAN24_ROUTE, { dst: '192.168.3.16/28', dev: 'eth1', table: '7', protocol: 'static' } ]);
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-lan', table: '7' } ];
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the guest host itself routed elsewhere for the LAN\'s packets, by a more specific route of a table a rule sends ' +
	'them to: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
// The device the guest host is asked from: the longest element's, not a
// wider one's (a lookup from there a reverse-path filter would refuse).
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"br-lan" . 192.168.0.0/16' ],
	[ { dst: '192.168.0.0/16', dev: 'br-lan', protocol: 'static' } ]);
refuse_from = [ '192.168.3.20', 'br-lan' ];
conntrack = TO_LAN;
r = A.activate('main');
ok('the guest host held by a wider element of the LAN too: asked from its own device, activated with no reload',
	r.activated === true && reloads == 0, [ r, reloads ]);
// What the kernel's answers cannot tell: nothing is left out.
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => null;
r = A.activate('main');
ok('`ip` cannot be run for the lookups: not activated, nothing reloaded, and said', r.activated === false &&
	reloads == 0 && index(r.why, 'the kernel\'s routes for the offloaded flows cannot be read') >= 0, r);
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => ({ stdout: 'Object "route" is unknown, try "ip help".\n', stderr: '' });
r = A.activate('main');
ok('answers that are not JSON: not activated, nothing reloaded', r.activated === false && reloads == 0 &&
	index(r.why, 'cannot be read') >= 0, r);
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => ({ stdout: '[{"dst":"192.168.1.5","from":"192.168.3.20","dev":"br-lan","iif":"br-guest"}]\n',
	stderr: '' });
r = A.activate('main');
ok('fewer answers than lookups, none said to have failed: not activated, nothing reloaded', r.activated === false &&
	reloads == 0 && index(r.why, 'cannot be read') >= 0, r);
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => ({ stdout: '[{"dst":"192.168.1.6","from":"192.168.3.20","dev":"br-lan","iif":"br-guest"}]\n' +
	'[{"dst":"192.168.3.20","from":"192.168.1.5","dev":"br-guest","iif":"br-lan"}]\n', stderr: '' });
r = A.activate('main');
ok('an answer that is not of the lookup it stands for: not activated, nothing reloaded', r.activated === false &&
	reloads == 0 && index(r.why, 'cannot be read') >= 0, r);
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => ({ stdout: '[{"dst":"192.168.1.5","from":"192.168.3.20","dev":"br-lan","iif":"br-guest"}]\n' +
	'[{"dst":"192.168.3.20","from":"192.168.1.5","dev":"br-guest","iif":"br-lan"}]\n' +
	'[{"dst":"192.168.3.20","from":"192.168.1.5","dev":"br-guest","iif":"br-lan"}]\n', stderr: '' });
r = A.activate('main');
ok('more answers than lookups: not activated, nothing reloaded', r.activated === false && reloads == 0 &&
	index(r.why, 'cannot be read') >= 0, r);
healthy();
with_lan();
conntrack = TO_LAN;
batch_answer = (text) => ({ stdout: '[{"dst":"192.168.3.20","from":"192.168.1.5","dev":"br-guest","iif":"br-lan"}]\n',
	stderr: 'RTNETLINK answers: Network is unreachable\nCommand failed /tmp/x:1\n' });
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('one lookup the kernel refuses (said by its line): that entry is drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
// A rule of the owner's that the kernel's answer does not show now. The
// guest's flow to 192.168.1.77, inside the LAN's /24, offloaded before
// burrow: burrow's steering rule (20000) now sends the guest's packets by
// its table to the LAN, as main does, while before it the owner's rule
// sent them out of eth1. Counted at the first look, one reload, then the
// kernel's answer decides.
const STEER = { priority: 20000, src: 'all', iif: 'br-guest', table: '101' };
const PROHIBIT = { priority: 21000, src: 'all', iif: 'br-guest', action: 'prohibit' };
const MAIN_RULES = [ { priority: 32766, src: 'all', table: 'main' }, { priority: 32767, src: 'all', table: 'default' } ];
const TO_77 = ct('192.168.3.20', '192.168.1.77', '192.168.1.77', '192.168.3.20');
function with_rules(...owner) {
	rules4 = sort([ { priority: 0, src: 'all', table: 'local' }, STEER, PROHIBIT, ...MAIN_RULES, ...owner ],
		(x, y) => x.priority - y.priority);
	push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' });
}
for (let c in [
	[ 'w1: by the guest\'s ingress, behind burrow\'s rule', { priority: 30000, src: 'all', iif: 'br-guest', table: '100' } ],
	[ 'w2: by the guest\'s source, behind burrow\'s rule', { priority: 30000, src: '192.168.3.0', srclen: 24, table: '100' } ],
	[ 'w3: added with no priority before burrow\'s rules (32765)', { priority: 32765, src: 'all', table: '100' } ],
	[ 'm1: by a mark the firewall puts on each packet, ahead of burrow\'s rule',
		{ priority: 100, src: 'all', fwmark: '0x100', table: '100' } ],
	[ 't1: by the TOS, ahead of burrow\'s rule', { priority: 100, src: 'all', tos: '0x10', table: '100' } ],
	[ 'negated, behind burrow\'s rule', { priority: 30000, not: null, src: '10.0.0.0', srclen: 8, table: '100' } ],
	[ 'by the destination, behind burrow\'s rule', { priority: 30000, src: 'all', dst: '192.168.1.0', dstlen: 25, table: '100' } ],
	[ 'a goto behind burrow\'s rule', { priority: 30000, src: 'all', iif: 'br-guest', goto: 30001 } ],
	[ 'by a mark with a mask, ahead of burrow\'s rule, bound to the guest',
		{ priority: 1001, src: 'all', iif: 'br-guest', fwmark: '0x100', fwmask: '0xff00', table: '100' } ],
	[ 'negated and bound to another ingress, behind burrow\'s rule (it holds the guest\'s packets)',
		{ priority: 30000, not: null, src: 'all', iif: 'br-lan', table: '100' } ],
	[ 'negated and bound to lo, behind burrow\'s rule (it holds every forwarded packet)',
		{ priority: 30000, not: null, src: 'all', iif: 'lo', table: '100' } ],
	[ 'negated and bound to an egress, behind burrow\'s rule (a forwarded packet has none yet)',
		{ priority: 30000, not: null, src: 'all', oif: 'eth2', table: '100' } ],
	[ 'negated with a source and another ingress, behind burrow\'s rule',
		{ priority: 30000, not: null, src: '10.9.9.0', srclen: 24, iif: 'br-lan', table: '100' } ],
	[ 'by the DSCP, ahead of burrow\'s rule', { priority: 100, src: 'all', dscp: 4, table: '100' } ],
	[ 'whose source cannot be read, behind burrow\'s rule', { priority: 30000, src: '192.168.3', srclen: 24, table: '100' } ] ]) {
	healthy();
	with_lan();
	with_rules(c[1]);
	conntrack = TO_77;
	r = A.activate('main');
	ok('the owner\'s rule ' + c[0] + ': the flow counted at the first look, one reload, then activated',
		r.activated === true && reloads == 1, [ r, reloads ]);
}
for (let c in [
	[ 'bound to another ingress', { priority: 30000, src: 'all', iif: 'br-lan', table: '100' } ],
	[ 'bound to lo', { priority: 30000, src: 'all', iif: 'lo', table: '100' } ],
	[ 'bound to an egress', { priority: 30000, src: 'all', oif: 'eth1', table: '100' } ],
	[ 'whose source does not hold the guest', { priority: 30000, src: '10.2.0.2', table: '100' } ],
	[ 'whose destination does not hold the host', { priority: 30000, src: 'all', dst: '10.0.0.0', dstlen: 8, table: '100' } ],
	[ 'behind main', { priority: 40000, src: 'all', fwmark: '0x100', table: '100' } ],
	[ 'that only refuses', { priority: 30000, src: 'all', iif: 'br-guest', action: 'unreachable' } ],
	[ 'that only drops', { priority: 30000, src: 'all', iif: 'br-guest', action: 'blackhole' } ],
	[ 'into the local table', { priority: 30000, src: 'all', iif: 'br-guest', table: 'local' } ],
	[ 'by the destination port ahead of burrow\'s (the lookups carry it)',
		{ priority: 100, src: 'all', iif: 'br-guest', ipproto: 'tcp', dport: 9999, table: '100' } ],
	[ 'by a mark into the main table (as pbr\'s)', { priority: 100, src: 'all', fwmark: '0x100', table: 'main' } ],
	[ 'ahead of burrow\'s, plain (the kernel\'s answer shows it)', { priority: 100, src: 'all', iif: 'br-guest', table: '101' } ] ]) {
	healthy();
	with_lan();
	with_rules(c[1]);
	conntrack = TO_77;
	r = A.activate('main');
	ok('the owner\'s rule ' + c[0] + ': the flow left out, activated with no reload', r.activated === true &&
		reloads == 0, [ r, reloads ]);
}
// The same rule, the stream opened by the LAN host: the guest's replies
// enter from the guest's device, and the rule decided them.
healthy();
with_lan();
with_rules({ priority: 30000, src: 'all', iif: 'br-guest', table: '100' });
conntrack = ct('192.168.1.77', '192.168.3.20', '192.168.3.20', '192.168.1.77');
r = A.activate('main');
ok('the owner\'s rule behind burrow\'s, the stream opened by the LAN host: the guest\'s replies counted at the first ' +
	'look, one reload, then activated', r.activated === true && reloads == 1, [ r, reloads ]);
// Two streams of one guest host: a rule behind burrow's holds the second
// one's destination only. The rules' answer is the pair's, not the host's.
healthy();
with_lan();
with_rules({ priority: 30000, src: 'all', dst: '192.168.1.0', dstlen: 25, table: '100' });
conntrack = ct('192.168.3.20', '192.168.1.200', '192.168.1.200', '192.168.3.20') + TO_77;
r = A.activate('main');
ok('a rule behind burrow\'s that holds the second stream\'s destination only: counted, one reload, activated',
	r.activated === true && reloads == 1, [ r, reloads ]);
// The owner's router, its rules as they are: the tunnels' tables by source
// and destination, burrow's steering and prohibit rules of both networks,
// the endpoint's unreachable rule and the tunnels' rules of lo behind main.
healthy();
with_lan();
rules4 = [ { priority: 0, src: 'all', table: 'local' }, { priority: 10000, src: '10.2.0.2', table: '107' },
	{ priority: 10000, src: '172.16.219.2', table: '108', protocol: '211' },
	{ priority: 20000, src: 'all', dst: '10.2.0.2', table: '107' },
	{ priority: 20000, src: 'all', iif: 'br-guest', table: '107', protocol: 'static' },
	{ priority: 20000, src: 'all', iif: 'br-media', table: '108' }, PROHIBIT,
	{ priority: 21000, src: 'all', iif: 'br-media', action: 'prohibit' }, ...MAIN_RULES,
	{ priority: 89999, src: 'all', dst: '146.70.170.2', action: 'unreachable' },
	{ priority: 90160, src: 'all', iif: 'lo', table: '107' }, { priority: 90163, src: 'all', iif: 'lo', table: '108' } ];
conntrack = TO_LAN + ct('192.168.1.5', '192.168.3.20', '192.168.3.20', '192.168.1.5');
r = A.activate('main');
ok('the owner\'s rules as they are: the streams with the LAN activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);
// A rule at burrow's own priority, after burrow's rule in the kernel's
// order (as netifd's for a network of ip4table may be): its destination
// holds the host, so the flow is counted once.
healthy();
with_lan();
with_rules();
push(rules4, { priority: 20000, src: 'all', dst: '192.168.1.0', dstlen: 24, table: '10' });
rules4 = sort(rules4, (x, y) => x.priority - y.priority);
conntrack = TO_77;
r = A.activate('main');
ok('a rule at burrow\'s priority after burrow\'s rule, its destination the LAN: counted once, one reload, activated',
	r.activated === true && reloads == 1, [ r, reloads ]);
// The rules in an order of their own, as the kernel lists them.
function in_order(...list) {
	rules4 = [ { priority: 0, src: 'all', table: 'local' }, ...list ];
	push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' });
}
const OWN = { priority: 30000, src: 'all', iif: 'br-guest', table: '100' };
for (let c in [
	[ 'the kernel\'s main rule moved to 50000, the owner\'s rule at 40000 ahead of it, behind burrow\'s', 1,
		[ STEER, PROHIBIT, MAIN_RULES[1], { priority: 40000, src: 'all', iif: 'br-guest', table: '100' },
		  { priority: 50000, src: 'all', table: 'main' } ] ],
	[ 'a rule of the steering rule\'s own shape and number listed after burrow\'s', 1,
		[ STEER, { priority: 20000, src: 'all', iif: 'br-guest', table: '100' }, PROHIBIT, ...MAIN_RULES ] ],
	[ 'burrow\'s steering rule carrying a protocol, the owner\'s rule behind it', 1,
		[ { ...STEER, protocol: 'static' }, PROHIBIT, OWN, ...MAIN_RULES ] ],
	[ 'two rules behind burrow\'s, only the second holding the guest\'s packets', 1,
		[ STEER, PROHIBIT, { priority: 30000, src: '10.0.0.0', srclen: 8, table: '100' },
		  { ...OWN, priority: 30001 }, ...MAIN_RULES ] ],
	[ 'a rule at 20000 ahead of burrow\'s, bound to the guest with a source host', 0,
		[ { priority: 20000, src: '10.9.0.1', iif: 'br-guest', table: '100' }, STEER, PROHIBIT, ...MAIN_RULES ] ],
	[ 'a rule at 20000 ahead of burrow\'s, bound to the guest by a port', 0,
		[ { priority: 20000, src: 'all', iif: 'br-guest', ipproto: 'tcp', dport: 9999, table: '100' }, STEER, PROHIBIT,
		  ...MAIN_RULES ] ],
	[ 'a negated rule at 20000 ahead of burrow\'s, bound to the guest', 0,
		[ { priority: 20000, not: null, src: 'all', iif: 'br-guest', table: '100' }, STEER, PROHIBIT, ...MAIN_RULES ] ],
	[ 'a rule by a mark into main ahead of burrow\'s (as pbr\'s), the owner\'s rule behind burrow\'s', 1,
		[ { priority: 100, src: 'all', fwmark: '0x100', table: 'main' }, STEER, PROHIBIT, OWN, ...MAIN_RULES ] ],
	[ 'no steering rule, the owner\'s rule ahead of main (the kernel\'s answer shows it)', 0,
		[ PROHIBIT, OWN, ...MAIN_RULES ] ],
	// Only the main rule's own shape ends the walk: a rule into main that
	// selects by anything else is not it, and the rules behind it are seen.
	[ 'a rule into main with a source network, the owner\'s rule behind burrow\'s', 1,
		[ { priority: 100, src: '10.9.0.0', srclen: 16, table: 'main' }, STEER, PROHIBIT, OWN, ...MAIN_RULES ] ],
	[ 'a rule into main with a source host, the owner\'s rule behind burrow\'s', 1,
		[ { priority: 100, src: '10.9.0.1', table: 'main' }, STEER, PROHIBIT, OWN, ...MAIN_RULES ] ],
	[ 'pbr\'s rule into main with suppress_prefixlength behind burrow\'s, the owner\'s rule behind it', 1,
		[ STEER, PROHIBIT, { priority: 29999, src: 'all', table: 'main', suppress_prefixlen: 0 }, OWN, ...MAIN_RULES ] ],
	[ 'a rule into main bound to another ingress behind burrow\'s, the owner\'s rule behind it', 1,
		[ STEER, PROHIBIT, { priority: 29999, src: 'all', iif: 'br-lan', table: 'main' }, OWN, ...MAIN_RULES ] ],
	[ 'a negated rule into main behind burrow\'s, the owner\'s rule behind it', 1,
		[ STEER, PROHIBIT, { priority: 29999, not: null, src: 'all', table: 'main' }, OWN, ...MAIN_RULES ] ],
	// And the main rule is known by its number too, and with its protocol.
	[ 'the main rule listed by its number (254), the owner\'s rule behind it', 0,
		[ STEER, PROHIBIT, { priority: 32766, src: 'all', table: '254' }, MAIN_RULES[1],
		  { priority: 40000, src: 'all', iif: 'br-guest', table: '100' } ] ],
	[ 'the main rule naming its protocol, the owner\'s rule behind it', 0,
		[ STEER, PROHIBIT, { priority: 32766, src: 'all', table: 'main', protocol: 'kernel' }, MAIN_RULES[1],
		  { priority: 40000, src: 'all', iif: 'br-guest', table: '100' } ] ] ]) {
	healthy();
	with_lan();
	in_order(...c[2]);
	conntrack = TO_77;
	r = A.activate('main');
	ok(c[0] + ': ' + (c[1] ? 'counted at the first look, one reload, then activated' : 'activated with no reload'),
		r.activated === true && reloads == c[1], [ r, reloads ]);
}
healthy();
with_lan();
with_rules();
push(rules4, 'priority 30000: from all lookup 100');
conntrack = TO_LAN;
r = A.activate('main');
ok('a rule in the list that cannot be read: not activated, nothing reloaded, and said', r.activated === false &&
	reloads == 0 && index(r.why, 'the IPv4 routing rules cannot be read') >= 0, r);
// Two claimed networks, the guest's and br-media's, each with burrow's
// steering and prohibit rules: the rules are asked for each entry's own
// ingress.
function two_claimed(owner, lines) {
	healthy();
	with_lan();
	push(routes4, { dst: '192.168.4.0/24', dev: 'br-media', protocol: 'kernel', scope: 'link' });
	rules4 = [ { priority: 0, src: 'all', table: 'local' }, STEER, PROHIBIT,
		{ priority: 20000, src: 'all', iif: 'br-media', table: '102' },
		{ priority: 21000, src: 'all', iif: 'br-media', action: 'prohibit' }, ...owner, ...MAIN_RULES ];
	push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '100' });
	let net = (a, len, dev) => [ iptoarr(a), len, dev ];
	return A.flagged_in(join('', lines), { v4: [ [ iptoarr('192.168.3.0'), 24 ], [ iptoarr('192.168.4.0'), 24 ] ], v6: [] },
		{ elements: [ net('192.168.3.0', 24, 'br-guest'), net('192.168.4.0', 24, 'br-media'), net('192.168.1.0', 24, 'br-lan') ],
		  claimed: [ 'br-guest', 'br-media' ], before: true });
}
const MEDIA_TO_LAN = ct('192.168.4.20', '192.168.1.5', '192.168.1.5', '192.168.4.20');
const MEDIA_OWN = { priority: 30000, src: 'all', iif: 'br-media', table: '100' };
for (let c in [
	[ 'the guest\'s entry alone', [ TO_LAN ], false ],
	[ 'the second network\'s entry alone', [ MEDIA_TO_LAN ], true ],
	[ 'both, the guest\'s first', [ TO_LAN, MEDIA_TO_LAN ], true ],
	[ 'both, the second network\'s first', [ MEDIA_TO_LAN, TO_LAN ], true ] ]) {
	r = two_claimed([ MEDIA_OWN ], c[1]);
	ok('two claimed networks, an owner\'s rule behind both bound to the second, ' + c[0] + ': ' +
		(c[2] ? 'counted' : 'left out') + ' at the first look', r === c[2], r);
}
r = two_claimed([], [ MEDIA_TO_LAN ]);
ok('two claimed networks, no rule of the owner\'s, the second network\'s entry: left out at the first look', r === false, r);
healthy();
with_lan();
with_rules();
conntrack = TO_LAN;
rules_fail_at = 2;
r = A.activate('main');
ok('the rules unreadable at the first look: not activated, nothing reloaded, and said', r.activated === false &&
	reloads == 0 && index(r.why, 'the IPv4 routing rules cannot be read') >= 0, r);
healthy();
with_lan();
with_rules({ priority: 30000, src: 'all', iif: 'br-guest', table: '100' });
conntrack = '';
rules_fail_at = 2;
r = A.activate('main');
ok('nothing offloaded: the rules are not read for the drain, activated with no reload', r.activated === true &&
	reloads == 0, [ r, reloads ]);

// The main table's choice, checked at the first look for the guest's side:
// burrow's own table of the guest (101) routes the LAN through br-lan, and
// main is set apart from it.
function main_apart(main) {
	lookups = [ ...LOOKUPS, { priority: 20000, iif: 'br-guest', table: '101' } ];
	push(routes4, { dst: '192.168.1.0/24', dev: 'br-lan', table: '101' }, { dst: '192.168.3.0/24', dev: 'br-guest', table: '101' });
	routes4 = filter(routes4, (x) => (x.table || 'main') != 'main' || x.dst == '192.168.3.0/24' || x.dst == '10.0.0.0/24');
	push(routes4, ...main);
}
for (let c in [
	[ 'no route for the host and no default', [], 1 ],
	[ 'the LAN\'s /24 twice with one metric, one of them out of eth1',
		[ { dst: '192.168.1.0/24', dev: 'br-lan' }, { dst: '192.168.1.0/24', dev: 'eth1' } ], 1 ],
	[ 'the lower metric out of eth1', [ { dst: '192.168.1.0/24', dev: 'br-lan', metric: 10 },
		{ dst: '192.168.1.0/24', dev: 'eth1', metric: 5 } ], 1 ],
	[ 'the lower metric through the LAN', [ { dst: '192.168.1.0/24', dev: 'br-lan', metric: 5 },
		{ dst: '192.168.1.0/24', dev: 'eth1', metric: 10 } ], 0 ],
	[ 'a blackhole inside the LAN', [ { dst: '192.168.1.0/24', dev: 'br-lan' }, { type: 'blackhole', dst: '192.168.1.0/25' } ], 1 ],
	[ 'a local route inside the LAN through its own device', [ { dst: '192.168.1.0/24', dev: 'br-lan' },
		{ type: 'local', dst: '192.168.1.0/25', dev: 'br-lan' } ], 1 ],
	[ 'a route inside the LAN with no device', [ { dst: '192.168.1.0/24', dev: 'br-lan' },
		{ dst: '192.168.1.0/25', gateway: '192.168.1.2' } ], 1 ],
	[ 'a multipath route, its second leg out of eth1', [ { dst: '192.168.1.0/24', nexthops: [ { dev: 'br-lan' }, { dev: 'eth1' } ] } ], 1 ],
	[ 'a multipath route through the LAN only', [ { dst: '192.168.1.0/24', nexthops: [ { dev: 'br-lan' }, { dev: 'br-lan' } ] } ], 0 ],
	[ 'a wider route out of eth1 only', [ { dst: '192.168.0.0/16', dev: 'eth1' } ], 1 ] ]) {
	healthy();
	with_lan();
	main_apart(c[1]);
	conntrack = TO_LAN;
	r = A.activate('main');
	ok('main set apart, ' + c[0] + ': ' + (c[2] ? 'counted at the first look, one reload, then activated' :
		'activated with no reload'), r.activated === true && reloads == c[2], [ r, reloads ]);
}
// A second local network whose element does not hold the LAN host: main
// routing the host through it does not admit it.
healthy();
set_of([ ...LAN24, '"br-media" . 192.168.9.0/24' ], [ LAN24_ROUTE ]);
main_apart([ { dst: '192.168.1.0/24', dev: 'br-media' } ]);
conntrack = TO_LAN;
r = A.activate('main');
ok('main routes the LAN host through another local network: counted at the first look, one reload',
	r.activated === true && reloads == 1, [ r, reloads ]);

// The lookups. A port forward: the guest's 8080 at the router forwarded to
// the LAN host's 80; the reply is routed with its source port 80, before
// the destination NAT is undone, and a rule by that port sends the LAN's
// replies out of eth1.
healthy();
with_lan();
push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '7' });
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-lan', sport: 80, table: '7' } ];
conntrack = 'ipv4     2 tcp      6 300 ESTABLISHED src=192.168.3.20 dst=192.168.3.1 sport=40001 dport=8080 ' +
	'src=192.168.1.5 dst=192.168.3.20 sport=80 dport=40001 [OFFLOAD] mark=0 zone=0 use=3\n';
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a port forward whose replies a rule by their source port sends out of eth1: drained first', r.activated === true &&
	reloads == 1, [ r, reloads ]);
healthy();
with_lan();
push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '7' });
lookups = [ ...LOOKUPS, { priority: 100, iif: 'br-guest', dport: 5353, table: '7' } ];
conntrack = 'ipv4     2 udp      17 30 src=192.168.3.20 dst=192.168.1.5 sport=40001 dport=5353 src=192.168.1.5 ' +
	'dst=192.168.3.20 sport=5353 dport=40001 [OFFLOAD] mark=0 zone=0 use=2\n';
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('a UDP entry a rule by its port sends out of eth1: drained first', r.activated === true && reloads == 1, [ r, reloads ]);
healthy();
set_of([ '"br-guest" . 192.168.3.0/24', '"wlan-g" . 192.168.3.0/24', '"br-lan" . 192.168.1.0/24' ], [ LAN24_ROUTE ]);
push(routes4, { dst: 'default', gateway: '10.0.0.1', dev: 'eth1', table: '7' });
lookups = [ ...LOOKUPS, { priority: 100, iif: 'wlan-g', table: '7' } ];
conntrack = TO_LAN;
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the guest\'s prefix held by two devices, the second one\'s packets out of eth1: drained first',
	r.activated === true && reloads == 1, [ r, reloads ]);
// The answers. A broadcast through a device of the set is no unicast route.
healthy();
with_lan();
push(routes4, { type: 'broadcast', dst: '192.168.1.255', dev: 'br-lan', table: 'local' });
conntrack = ct('192.168.3.20', '192.168.1.255', '192.168.1.255', '192.168.3.20');
on_reload = () => { conntrack = ''; };
r = A.activate('main');
ok('the kernel answers a broadcast through the LAN: not admitted, drained first', r.activated === true && reloads == 1,
	[ r, reloads ]);
for (let c in [ [ 'source', '"from":"192.168.3.20"', '"from":"192.168.3.21"' ],
		[ 'ingress', '"iif":"br-guest"', '"iif":"br-lan"' ] ]) {
	healthy();
	with_lan();
	conntrack = TO_LAN;
	let good = '[{"dst":"192.168.1.5","from":"192.168.3.20","dev":"br-lan","iif":"br-guest"}]';
	let bad = replace(good, c[1], c[2]);
	batch_answer = (text) => ({ stdout: bad + '\n' +
		'[{"dst":"192.168.3.20","from":"192.168.1.5","dev":"br-guest","iif":"br-lan"}]\n', stderr: '' });
	r = A.activate('main');
	ok('an answer with another ' + c[0] + ' than its lookup\'s: not activated, nothing reloaded', r.activated === false &&
		reloads == 0 && index(r.why, 'cannot be read') >= 0, r);
}
// One look asks the kernel once, whatever the number of entries, and no
// route is read for it.
healthy();
with_lan();
conntrack = '';
for (let i = 0; i < 300; i++)
	conntrack += replace(TO_LAN, 'sport=40001 ', sprintf('sport=%d ', 20000 + i));
r = A.activate('main');
ok('300 offloaded streams between the guest and the LAN: activated with no reload, the kernel asked once, the routes ' +
	'read for the claimed network and the main table once', r.activated === true && reloads == 0 &&
	length(batches) == 1 && length(split(trim(batches[0]), '\n')) == 600 && route_dumps == 3,
	[ r, reloads, length(batches), route_dumps ]);
healthy();
with_lan();
conntrack = TO_LAN + GUEST;
on_reload = () => { conntrack = TO_LAN; };
r = A.activate('main');
ok('an entry no lookup can admit beside them: the kernel is not asked before the reload', r.activated === true &&
	reloads == 1 && length(batches) == 1, [ r, reloads, batches ]);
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
