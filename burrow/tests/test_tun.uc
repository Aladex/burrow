#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The TUN of a process tunnel as the core makes and keeps it (burrow.tun),
// against an `ip` that answers the way the kernel and iproute2 do (the JSON
// shapes are iproute2's: a /32 rule source has no srclen, the table and the
// protocol are strings) and a relocated /sys, /proc and /etc. Run via
// tests/run.sh.
//
// What it must do: make a persistent, single-queue TUN owned by the engine
// user, or take one that is exactly that; turn IPv6 off on it; set its MTU
// and bring it up; give it the /32 and no other IPv4 address; the rule from
// that address into the instance's table at netifd's address priority,
// tagged so it can be found again; the default route into that table when
// the far end asks for it. Nothing is put on a device that is not ours, a
// step that fails stops there, and the removal takes back only what it made.

'use strict';

import { readfile, writefile, mkdir, popen, stat } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/tun-test';

if (getenv('PVT_TUN_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_TUN_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/tunnel BURROW_TEST_ROOT=' + W + '/root BURROW_PROC_ROOT=' +
		W + '/proc BURROW_SYS_ROOT=' +
		W + '/sys BURROW_RT_TABLES=' + W + '/rt_tables ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' +
		sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const T = require('burrow.tun');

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
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}

const SYS = W + '/sys/class/net';
const V6 = W + '/proc/sys/net/ipv6';
const UID = 427;
for (let d in [ W + '/root', W + '/root/etc', W + '/sys', W + '/sys/class', SYS, W + '/proc', W + '/proc/sys',
                W + '/proc/sys/net', V6, V6 + '/conf' ])
	mkdir(d);
writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:427:burrowtun:/var:/bin/false\n');
writefile(W + '/root/etc/group', 'root:x:0:\nburrowtun:x:427:\n');
writefile(W + '/rt_tables', '255\tlocal\n254\tmain\n253\tdefault\n0\tunspec\n101\tpv_main\n');

// ── a kernel and iproute2, as `ip` sees them ──────────────────────────────
// K.flags: the tun_flags a `tuntap add` makes (0x1801: TUN, persistent,
// no packet information); K.owner_of_new: the owner it gives (the named
// user's uid by default); K.fail: an argument string that fails.
let K;
function reset() {
	sh('rm -rf ' + SYS + '/* ' + V6 + '/conf/* ' + W + '/tunnel');
	K = { log: [], quiet: [], addrs: {}, rules: [], routes: [], tables: {}, fail: null, flags: '0x1801', owner_of_new: null };
}
function dev_put(name, o) {
	let d = SYS + '/' + name;
	mkdir(d);
	if (o.tun_flags != null)
		writefile(d + '/tun_flags', o.tun_flags + '\n');
	if (o.owner != null)
		writefile(d + '/owner', o.owner + '\n');
	writefile(d + '/flags', (o.flags || '0x1090') + '\n');
	writefile(d + '/mtu', (o.mtu || 1500) + '\n');
	mkdir(V6 + '/conf/' + name);
	writefile(V6 + '/conf/' + name + '/disable_ipv6', '0\n');
	K.addrs[name] = K.addrs[name] || [];
}
function writes() {
	return filter(K.log, (l) => index(l, '-j ') != 0);
}
T.io.ip = function(argv, quiet) {
	let a = join(' ', argv);
	push(K.log, a);
	if (quiet)
		push(K.quiet, a);
	if (K.fail != null && index(a, K.fail) == 0)
		return { code: 1, stdout: '' };
	let m;
	if ((m = match(a, /^tuntap add dev (\S+) mode tun user (\S+)$/))) {
		if (stat(SYS + '/' + m[1]) != null)
			return { code: 1, stdout: '' };
		dev_put(m[1], { tun_flags: K.flags, owner: K.owner_of_new ?? ((m[2] == 'burrowtun') ? UID : -1) });
		return { code: 0, stdout: '' };
	}
	if ((m = match(a, /^link set dev (\S+) mtu ([0-9]+)$/))) {
		writefile(SYS + '/' + m[1] + '/mtu', m[2] + '\n');
		return { code: 0, stdout: '' };
	}
	if ((m = match(a, /^link set dev (\S+) up$/))) {
		writefile(SYS + '/' + m[1] + '/flags', '0x1091\n');
		return { code: 0, stdout: '' };
	}
	if ((m = match(a, /^link del dev (\S+)$/))) {
		sh('rm -rf ' + SYS + '/' + m[1] + ' ' + V6 + '/conf/' + m[1]);
		delete K.addrs[m[1]];
		K.routes = filter(K.routes, (r) => r.dev != m[1]);
		return { code: 0, stdout: '' };
	}
	if ((m = match(a, /^-j -4 addr show dev (\S+)$/))) {
		if (K.addrs[m[1]] == null)
			return { code: 1, stdout: '' };
		return { code: 0, stdout: sprintf('%J', [ { ifname: m[1], addr_info: map(K.addrs[m[1]], (x) =>
			({ family: 'inet', local: x[0], prefixlen: x[1], scope: 'global' })) } ]) };
	}
	if ((m = match(a, /^-4 addr (add|del) ([0-9.]+)\/([0-9]+) dev (\S+)$/))) {
		if (m[1] == 'add')
			push(K.addrs[m[4]], [ m[2], int(m[3]) ]);
		else
			K.addrs[m[4]] = filter(K.addrs[m[4]], (x) => !(x[0] == m[2] && x[1] == int(m[3])));
		return { code: 0, stdout: '' };
	}
	if (a == '-j -4 rule show')
		return { code: 0, stdout: sprintf('%J', [ { priority: 0, src: 'all', table: 'local' }, ...K.rules,
			{ priority: 32766, src: 'all', table: 'main' } ]) };
	if ((m = match(a, /^-4 rule (add|del) from ([0-9.]+)\/([0-9]+) (.*)$/))) {
		let r = { priority: null, src: m[2], table: null };
		if (m[3] != '32')
			r.srclen = int(m[3]);
		let w = split(m[4], ' ');
		for (let i = 0; i < length(w); i += 2) {
			if (w[i] == 'lookup')
				r.table = w[i + 1];
			else if (w[i] == 'priority')
				r.priority = int(w[i + 1]);
			else if (w[i] == 'protocol')
				r.protocol = w[i + 1];
		}
		let same = (x) => x.src == r.src && x.priority == r.priority && x.table == r.table && x.protocol == r.protocol;
		if (m[1] == 'add')
			push(K.rules, r);
		else if (!length(filter(K.rules, same)))
			return { code: 2, stdout: '' };	// RTNETLINK answers: No such file or directory
		else
			K.rules = filter(K.rules, (x) => !same(x));
		return { code: 0, stdout: '' };
	}
	// A table the kernel never had a route in does not exist: ip prints an
	// empty list, says "FIB table does not exist" on stderr and exits 2.
	// The kernel makes it with its first route and keeps it.
	if ((m = match(a, /^-j -4 route show table ([0-9]+)$/)))
		return { code: K.tables[m[1]] ? 0 : 2,
			stdout: sprintf('%J', map(filter(K.routes, (r) => r.table == m[1]), (r) => r.json)) };
	if (a == '-j -4 route show table all')
		return { code: 0, stdout: sprintf('%J', map(K.routes, (r) => ({ ...r.json, table: r.table }))) };
	if ((m = match(a, /^-4 route (replace|del) default dev (\S+) table ([0-9]+)$/))) {
		K.routes = filter(K.routes, (r) => !(r.dev == m[2] && r.table == m[3]));
		if (m[1] == 'replace') {
			push(K.routes, { dev: m[2], table: m[3], json: { dst: 'default', dev: m[2], scope: 'link', flags: [] } });
			K.tables[m[3]] = true;
		}
		return { code: 0, stdout: '' };
	}
	return { code: 1, stdout: '' };
};
let logs = [];
T.io.log = (msg) => push(logs, msg);
const real_uid = T.io.uid;

const WANT = { uid: UID, mtu: 1280, v4: '172.16.219.2', table: 'pv_main', route: true };
function rules_of(table) {
	return filter(K.rules, (r) => r.table == table);
}

// ── what a device is ─────────────────────────────────────────────────────
{
	reset();
	ok('state: no such device is absent', T.state('pv_main', UID) == 'absent');
	dev_put('pv_main', { tun_flags: '0x1801', owner: UID });
	ok('state: a persistent TUN of the engine user is ours', T.state('pv_main', UID) == 'ours');
	for (let c in [ [ 'a TAP', '0x1802', UID ], [ 'a TUN that is not persistent', '0x1001', UID ],
	                [ 'a multi-queue TUN', '0x1901', UID ], [ 'a TUN of another owner', '0x1801', 428 ],
	                [ 'a TUN of no owner', '0x1801', -1 ] ]) {
		reset();
		dev_put('pv_main', { tun_flags: c[1], owner: c[2] });
		ok('state: ' + c[0] + ' is not ours', T.state('pv_main', UID) == 'foreign', T.state('pv_main', UID));
	}
	reset();
	dev_put('pv_main', { owner: UID });
	ok('state: a device that is no TUN at all (no tun_flags) is not ours', T.state('pv_main', UID) == 'foreign');
	reset();
	dev_put('pv_main', { tun_flags: 'garbage', owner: UID });
	ok('state: flags that cannot be read: it cannot be told', T.state('pv_main', UID) == null);
	ok('state: no engine user: it cannot be told', T.state('pv_main', 0) == null && T.state('pv_main', null) == null);
	ok('state: not an interface name: it cannot be told', T.state('../x', UID) == null);
}

// ── made, on a router where it is missing ────────────────────────────────
{
	reset();
	let r = T.ensure('pv_main', WANT);
	ok('ensure: made when missing', r.ok === true && r.created === true, [ r, K.log ]);
	ok('ensure: as a TUN of the engine user, by name', index(K.log, 'tuntap add dev pv_main mode tun user burrowtun') >= 0 &&
		T.state('pv_main', UID) == 'ours', K.log);
	ok('ensure: IPv6 off on it', trim(readfile(V6 + '/conf/pv_main/disable_ipv6') || '') == '1');
	ok('ensure: its MTU', trim(readfile(SYS + '/pv_main/mtu')) == '1280', K.log);
	ok('ensure: its link up', trim(readfile(SYS + '/pv_main/flags')) == '0x1091', K.log);
	ok('ensure: the /32 on it', sprintf('%J', K.addrs.pv_main) == '[ [ "172.16.219.2", 32 ] ]', K.addrs);
	ok('ensure: the rule from that address into the table, at netifd\'s address priority, tagged as burrow\'s',
		length(K.rules) == 1 && K.rules[0].src == '172.16.219.2' && K.rules[0].table == '101' &&
		K.rules[0].priority == 10000 && K.rules[0].protocol == '' + T.RULE_PROTO, K.rules);
	ok('ensure: the default route into the table (by its number)', length(K.routes) == 1 && K.routes[0].dev == 'pv_main' &&
		K.routes[0].table == '101', K.routes);
	let order = map([ 'tuntap add', 'link set dev pv_main mtu', 'link set dev pv_main up', '-4 addr add', '-4 rule add',
		'-4 route replace' ], (p) => { for (let i = 0; i < length(K.log); i++) if (index(K.log[i], p) == 0) return i; return -1; });
	ok('ensure: in that order: device, MTU, link, address, rule, route', order[0] >= 0 &&
		sprintf('%J', order) == sprintf('%J', sort([ ...order ], (a, b) => a - b)), [ order, K.log ]);
	K.log = [];
	r = T.ensure('pv_main', WANT);
	ok('ensure: again, with everything in place: nothing is written', r.ok === true && r.created === false &&
		!length(writes()), K.log);
}

// ── a device by that name that is not ours ───────────────────────────────
for (let c in [ [ 'a TAP', '0x1802', UID ], [ 'another user\'s TUN', '0x1801', 428 ], [ 'a multi-queue TUN', '0x1901', UID ],
                [ 'a device that is no TUN', null, UID ] ]) {
	reset();
	dev_put('pv_main', { tun_flags: c[1], owner: c[2] });
	let r = T.ensure('pv_main', WANT);
	ok('ensure: ' + c[0] + ' by that name: refused, nothing is put on it', r.ok === false &&
		r.code == 'FOREIGN_DEVICE' && !length(K.log) && !length(K.addrs.pv_main) && !length(K.rules) &&
		!length(K.routes) && trim(readfile(V6 + '/conf/pv_main/disable_ipv6')) == '0', [ r, K.log ]);
	ok('ensure: ' + c[0] + ': the reason says how to remedy it', index(r.why || '', 'ip link del pv_main') >= 0, r);
}
{
	reset();
	dev_put('pv_main', { tun_flags: 'garbage', owner: UID });
	let r = T.ensure('pv_main', WANT);
	ok('ensure: a device that cannot be told: refused, nothing is done', r.ok === false && !length(K.log), r);
	reset();
	K.owner_of_new = 428;
	r = T.ensure('pv_main', WANT);
	ok('ensure: a TUN made that is not the one asked for (another owner): refused there, nothing put on it',
		r.ok === false && r.code == 'DEVICE_FAILED' && length(K.log) == 1, [ r, K.log ]);
	reset();
	K.flags = '0x1001';
	r = T.ensure('pv_main', WANT);
	ok('ensure: a TUN made that is not persistent: refused there', r.ok === false && r.code == 'DEVICE_FAILED', r);
}

// ── a kernel that never had the instance's table (every real boot) ─────────
{
	reset();
	let r = T.ensure('pv_main', WANT);
	ok('ensure: the table does not exist yet (its routes cannot be listed): no failure, the route makes it',
		r.ok === true && length(filter(K.routes, (x) => x.table == '101' && x.dev == 'pv_main')) == 1, [ r, K.log ]);
	ok('ensure: and ip\'s complaint about the missing table is not passed on (that listing, and only it, quiet)',
		length(K.quiet) >= 1 && !length(filter(K.quiet, (l) => l != '-j -4 route show table 101')), [ K.quiet, K.log ]);
	reset();
	r = T.ensure('pv_main', { ...WANT, route: false });
	ok('ensure: no table yet and no route asked for: nothing to take out, ready', r.ok === true &&
		!length(filter(K.log, (l) => index(l, '-4 route ') == 0)), [ r, K.log ]);
	// The default route of the TUN, seen in the listing of every table when
	// its own table cannot be listed.
	reset();
	push(K.routes, { dev: 'pv_main', table: '101', json: { dst: 'default', dev: 'pv_main', scope: 'link', flags: [] } });
	dev_put('pv_main', { tun_flags: '0x1801', owner: UID });
	r = T.ensure('pv_main', { ...WANT, route: false });
	ok('ensure: its own table not listed, every table is: the route found there is taken out', r.ok === true &&
		!length(K.routes) && length(filter(K.log, (l) => l == '-4 route del default dev pv_main table 101')) == 1,
		[ r, K.log ]);
	// A default route of the TUN in another table is not one in its own.
	reset();
	push(K.routes, { dev: 'pv_main', table: '102', json: { dst: 'default', dev: 'pv_main', scope: 'link', flags: [] } });
	K.tables['102'] = true;
	r = T.ensure('pv_main', WANT);
	ok('ensure: no table of its own yet, a default route of the TUN in another one: its own is still put', r.ok === true &&
		length(filter(K.routes, (x) => x.table == '101' && x.dev == 'pv_main')) == 1, [ r, K.routes, K.log ]);
}

// ── a step that fails stops there ────────────────────────────────────────
for (let c in [ [ 'tuntap add', 'DEVICE_FAILED', 'tuntap add' ], [ 'link set dev pv_main mtu', 'MTU_FAILED', 'link set dev pv_main up' ],
                [ 'link set dev pv_main up', 'LINK_FAILED', '-4 addr add' ], [ '-4 addr add', 'ADDRESS_FAILED', '-4 rule add' ],
                [ '-j -4 addr', 'ADDRESS_FAILED', '-4 rule add' ], [ '-4 rule add', 'RULE_FAILED', '-4 route' ],
                [ '-j -4 rule', 'RULE_FAILED', '-4 route' ], [ '-4 route replace', 'ROUTE_FAILED', null ],
                [ '-j -4 route', 'ROUTE_FAILED', null ] ]) {
	reset();
	K.fail = c[0];
	let r = T.ensure('pv_main', WANT);
	let later = (c[2] != null) ? length(filter(K.log, (l) => index(l, c[2]) == 0 && c[2] != c[0])) : 0;
	ok('ensure: `ip ' + c[0] + '` fails: ' + c[1] + ', and nothing after it', r.ok === false && r.code == c[1] &&
		later == 0, [ r, K.log ]);
}
{
	reset();
	dev_put('pv_main', { tun_flags: '0x1801', owner: UID });
	sh('rm -rf ' + V6 + '/conf/pv_main');
	let r = T.ensure('pv_main', WANT);
	ok('ensure: IPv6 cannot be turned off on it: IPV6_NOT_DISABLED, nothing after it', r.ok === false &&
		r.code == 'IPV6_NOT_DISABLED' && !length(writes()), [ r, K.log ]);
	reset();
	sh('mv ' + V6 + ' ' + V6 + '.off');
	r = T.ensure('pv_main', WANT);
	ok('ensure: a system without IPv6: nothing to turn off, the rest is done', r.ok === true &&
		length(K.routes) == 1, [ r, K.log ]);
	sh('mv ' + V6 + '.off ' + V6);
}

// ── what it asks for ─────────────────────────────────────────────────────
{
	for (let c in [ [ 'main', 'NO_TABLE' ], [ '254', 'NO_TABLE' ], [ 'local', 'NO_TABLE' ], [ 'default', 'NO_TABLE' ],
	                [ 'nowhere', 'NO_TABLE' ] ]) {
		reset();
		let r = T.ensure('pv_main', { ...WANT, table: c[0] });
		ok('ensure: table ' + c[0] + ' is not one of its own: refused before anything', r.ok === false &&
			r.code == c[1] && !length(K.log), r);
	}
	reset();
	let r = T.ensure('pv_main', { ...WANT, v4: '300.1.1.1' });
	ok('ensure: no usable address: refused before anything', r.ok === false && r.code == 'NO_ADDRESS' && !length(K.log));
	// A dotted quad that is no host's unicast address (a hand edit of
	// `addresses`): this network, loopback, multicast and above, a leading
	// zero (read as octal by some tools).
	for (let a in [ '0.0.0.0', '0.1.2.3', '127.0.0.1', '224.0.0.1', '239.1.1.1', '240.0.0.1', '255.255.255.255',
	                '172.016.219.2' ]) {
		reset();
		r = T.ensure('pv_main', { ...WANT, v4: a });
		ok('ensure: ' + a + ' is no tunnel address: refused before anything', r.ok === false && r.code == 'NO_ADDRESS' &&
			!length(K.log), [ r, K.log ]);
	}
	reset();
	r = T.ensure('pv_main', { ...WANT, v4: '10.0.0.1' });
	ok('ensure: 10.0.0.1 is one', r.ok === true, [ r, K.log ]);
	reset();
	r = T.ensure('pv_main', { ...WANT, uid: 0 });
	ok('ensure: the engine user root: refused before anything', r.ok === false && r.code == 'NO_ENGINE_USER' &&
		!length(K.log));
	r = T.ensure('pv_main', { ...WANT, mtu: 100 });
	ok('ensure: no usable MTU: refused before anything', r.ok === false && !length(K.log));
	r = T.ensure('../etc', WANT);
	ok('ensure: not an interface name: refused before anything', r.ok === false && !length(K.log));
	r = T.ensure('pv_main', { ...WANT, table: '101' });
	ok('ensure: the table by its number', r.ok === true && K.rules[0].table == '101', [ r, K.rules ]);
}

// ── what is put right ────────────────────────────────────────────────────
{
	reset();
	dev_put('pv_main', { tun_flags: '0x1801', owner: UID, mtu: 1500, flags: '0x1090' });
	K.addrs.pv_main = [ [ '172.16.219.7', 32 ], [ '10.0.0.1', 24 ] ];
	push(K.rules, { priority: 10000, src: '172.16.219.7', table: '101', protocol: '' + T.RULE_PROTO });
	push(K.rules, { priority: 10000, src: '172.16.219.8', table: '101' });
	push(K.rules, { priority: 10000, src: '172.16.219.9', table: '102', protocol: '' + T.RULE_PROTO });
	let r = T.ensure('pv_main', WANT);
	ok('ensure: an existing TUN of ours is taken as it is', r.ok === true && r.created === false &&
		index(K.log, 'tuntap add dev pv_main mode tun user burrowtun') < 0, r);
	ok('ensure: its other IPv4 addresses (an old allocation) are taken off', sprintf('%J', K.addrs.pv_main) ==
		'[ [ "172.16.219.2", 32 ] ]', K.addrs);
	ok('ensure: the rule of an old address into the same table, ours, is taken out',
		length(filter(K.rules, (x) => x.src == '172.16.219.7')) == 0, K.rules);
	ok('ensure: a rule into the same table that is not ours stays', length(filter(K.rules, (x) => x.src == '172.16.219.8')) == 1,
		K.rules);
	ok('ensure: a rule of ours into another table (another instance\'s) stays',
		length(filter(K.rules, (x) => x.src == '172.16.219.9')) == 1, K.rules);
	ok('ensure: its MTU and link put right', trim(readfile(SYS + '/pv_main/mtu')) == '1280' &&
		trim(readfile(SYS + '/pv_main/flags')) == '0x1091');
	r = T.ensure('pv_main', { ...WANT, route: false });
	ok('ensure: the far end asks for no route: the default route of the TUN is taken out', r.ok === true &&
		!length(K.routes), [ r, K.routes ]);
	push(K.routes, { dev: 'other', table: '101', json: { dst: 'default', dev: 'other', scope: 'link', flags: [] } });
	push(K.routes, { dev: null, table: '101', json: { type: 'blackhole', dst: 'default', metric: 4096, flags: [] } });
	K.log = [];
	r = T.ensure('pv_main', WANT);
	ok('ensure: another device\'s default route in the table or the floor is not taken for the TUN\'s',
		r.ok === true && index(K.log, '-4 route replace default dev pv_main table 101') >= 0, K.log);
}

// ── what the configuration asks for ──────────────────────────────────────
{
	global.MOCK_UCI = { network: {
		pv_main: { '.type': 'interface', proto: 'none', device: 'pv_main', burrow_tunnel: 'process',
			addresses: [ '172.16.219.2/32' ], ip4table: 'pv_main', mtu: '1400' },
		far: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
			route_allowed_ips: '1' },
		pv_bare: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', addresses: '172.16.219.3/32',
			ip4table: '102' },
		pv_noaddr: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', ip4table: '102' },
		pv_notable: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', addresses: [ '172.16.219.4/32' ] } } };
	let uci = cursor();
	let w = T.want_of(uci, 'pv_main', UID);
	ok('want_of: the address, the table, the MTU, the route the far end asks for', w.v4 == '172.16.219.2' &&
		w.table == 'pv_main' && w.mtu == 1400 && w.route === true && w.uid == UID, w);
	w = T.want_of(uci, 'pv_bare', UID);
	ok('want_of: no MTU: 1280; no far end: no route', w.mtu == 1280 && w.route === false && w.v4 == '172.16.219.3', w);
	ok('want_of: no address, or no table: it says so', T.want_of(uci, 'pv_noaddr', UID).why != null &&
		T.want_of(uci, 'pv_notable', UID).why != null);
}

// ── taken back ───────────────────────────────────────────────────────────
{
	reset();
	T.ensure('pv_main', WANT);
	T.ensure('pv_two', { ...WANT, v4: '172.16.219.3', table: '102' });
	push(K.rules, { priority: 10000, src: '172.16.219.2', table: '101' });
	ok('remove: deleted', T.remove('pv_main') === true && stat(SYS + '/pv_main') == null, K.log);
	ok('remove: the rule made for its address goes with it', !length(filter(K.rules, (x) => x.src == '172.16.219.2' &&
		x.protocol != null)), K.rules);
	ok('remove: a rule from that address that is not ours stays, and the other TUN\'s rule',
		length(filter(K.rules, (x) => x.src == '172.16.219.2' && x.protocol == null)) == 1 &&
		length(filter(K.rules, (x) => x.src == '172.16.219.3')) == 1, K.rules);
	K.fail = 'link del';
	ok('remove: a deletion `ip` refuses is said', T.remove('pv_two') === false);
	K.fail = null;
	// Another tool's rule of the same protocol number, which nothing here
	// recorded: it is not burrow's to take.
	push(K.rules, { priority: 10000, src: '172.16.219.9', table: '103', protocol: '' + T.RULE_PROTO });
	ok('withdraw_all: every rule recorded as made here goes; one of the same protocol nobody here made stays',
		T.withdraw_all() === true && !length(filter(K.rules, (x) => x.src == '172.16.219.3')) &&
		length(filter(K.rules, (x) => x.src == '172.16.219.9')) == 1 &&
		length(filter(K.rules, (x) => x.protocol == null)) == 1, K.rules);
	ok('withdraw_all: and nothing is left recorded', T.withdraw_all() === true &&
		length(filter(K.rules, (x) => x.src == '172.16.219.9')) == 1, K.rules);
}

// ── what was made, kept as recorded ──────────────────────────────────────
// The rule of a TUN's address is keyed on what ensure recorded for the
// interface: a change of the table or the address on a live TUN takes the
// old rule out (and the TUN's default route in the old table), and a stop
// that leaves the device (not the core's) still takes its rule.
{
	reset();
	T.ensure('pv_main', WANT);
	let r = T.ensure('pv_main', { ...WANT, table: '102' });
	ok('a table change on a live TUN: the rule into the old table goes, the new one is put', r.ok === true &&
		length(filter(K.rules, (x) => x.src == '172.16.219.2')) == 1 && length(rules_of('102')) == 1 &&
		!length(rules_of('101')), [ r, K.rules ]);
	ok('and its default route in the old table goes', !length(filter(K.routes, (x) => x.table == '101')) &&
		length(filter(K.routes, (x) => x.table == '102' && x.dev == 'pv_main')) == 1, K.routes);
	r = T.ensure('pv_main', { ...WANT, table: '102', v4: '172.16.219.7' });
	ok('then an address change: the old address\'s rule goes too, one rule is left', r.ok === true &&
		length(filter(K.rules, (x) => x.protocol != null)) == 1 && length(filter(K.rules, (x) => x.src == '172.16.219.7')) == 1,
		[ r, K.rules ]);
	// A stop that leaves the device under the name (not the core's): its
	// rule still goes, the device stays.
	dev_put('pv_main', { tun_flags: '0x1901', owner: UID });
	ok('forget: the rule recorded for the interface goes, the device under the name is left',
		T.forget('pv_main') === true && !length(filter(K.rules, (x) => x.protocol != null)) && stat(SYS + '/pv_main') != null,
		[ K.rules, K.log ]);
	// The recorded rule already gone (netifd's start flushed it), another
	// rule of the same protocol into the same table from another address:
	// that one is not the recorded one, and stays.
	reset();
	T.ensure('pv_main', WANT);
	K.rules = [ { priority: 10000, src: '172.16.219.9', table: '101', protocol: '' + T.RULE_PROTO } ];
	ok('forget: the recorded rule gone already: done, and a rule from another address into its table stays',
		T.forget('pv_main') === true && length(K.rules) == 1 && K.rules[0].src == '172.16.219.9', [ K.rules, K.log ]);
	// A rule of the core's from before anything was recorded (an upgrade):
	// found in place by ensure, it is recorded from then on.
	reset();
	dev_put('pv_main', { tun_flags: '0x1801', owner: UID });
	push(K.rules, { priority: 10000, src: '172.16.219.2', table: '101', protocol: '' + T.RULE_PROTO });
	T.ensure('pv_main', WANT);
	ok('a rule of ours found in place is recorded: the removal takes it', T.withdraw_all() === true &&
		!length(filter(K.rules, (x) => x.protocol != null)), K.rules);
}

// ── the record kept while its rule stays ───────────────────────────────────
// A rule ip refuses to take out keeps its record: the removal's
// withdraw_all goes by the records, and a record dropped would leave the
// rule nobody's.
{
	reset();
	T.ensure('pv_main', WANT);
	K.fail = '-4 rule del';
	ok('forget: ip refuses to take the rule out: not done, and the record stays', T.forget('pv_main') === false &&
		readfile(W + '/tunnel/tun-rules/pv_main.json') != null && length(filter(K.rules, (x) => x.protocol != null)) == 1,
		[ K.rules, K.log ]);
	ok('withdraw_all: the same: not done', T.withdraw_all() === false, K.log);
	K.fail = null;
	ok('once ip takes it out, the record goes with it', T.withdraw_all() === true &&
		readfile(W + '/tunnel/tun-rules/pv_main.json') == null && !length(filter(K.rules, (x) => x.protocol != null)),
		[ K.rules, K.log ]);
}

// ── the records' directory is checked before it is used ────────────────────
// As the rest of the run directory: one that is not the core's (a symlink,
// another user's, another mode) is neither read, written nor cleaned.
{
	let RD = W + '/tunnel/tun-rules';
	let forged = function() {
		writefile(W + '/elsewhere/pv_main.json', sprintf('%J', { src: '172.16.219.5', table: 102 }));
	};
	for (let c in [
		[ 'a symlink', function() { sh('mkdir -p ' + W + '/tunnel ' + W + '/elsewhere && ln -s ' + W + '/elsewhere ' + RD); } ],
		[ 'mode 0755', function() { sh('mkdir -p ' + RD + ' && chmod 0755 ' + RD); } ],
		[ 'under a symlinked run directory', function() {
			sh('mkdir -p ' + W + '/elsewhere-top/tun-rules && chmod 0700 ' + W + '/elsewhere-top/tun-rules && ln -s ' +
				W + '/elsewhere-top ' + W + '/tunnel');
		} ],
		[ 'another user\'s', function() { sh('mkdir -p ' + RD + ' && chmod 0700 ' + RD); T.io.uid = () => UID + 4242; } ],
		[ 'of a user this process cannot tell', function() { sh('mkdir -p ' + RD + ' && chmod 0700 ' + RD); T.io.uid = () => null; } ],
		[ 'mode 0500 (less than the owner\'s 0700)', function() { sh('mkdir -p ' + RD + ' && chmod 0700 ' + RD); },
			function() { sh('chmod 0500 ' + RD); } ]
	]) {
		reset();
		sh('rm -rf ' + W + '/elsewhere');
		c[1]();
		sh('mkdir -p ' + W + '/elsewhere');
		forged();
		writefile(RD + '/pv_two.json', sprintf('%J', { src: '172.16.219.5', table: 102 }));
		if (c[2])
			c[2]();
		logs = [];
		// A rule of the protocol in another table: what a forged record
		// would have taken out.
		push(K.rules, { priority: 10000, src: '172.16.219.5', table: '102', protocol: '' + T.RULE_PROTO });
		let r = T.ensure('pv_main', WANT);
		ok('records\' directory ' + c[0] + ': ensure refuses to record (RULE_FAILED) and says why',
			r.ok === false && r.code == 'RULE_FAILED' && length(filter(logs, (l) => index(l, 'records of the TUN rules') >= 0)) == 1,
			[ r, logs ]);
		let before = length(K.rules);
		ok('records\' directory ' + c[0] + ': nothing recorded there is taken out, nothing in it deleted',
			T.forget('pv_main') === true && T.forget('pv_two') === true && T.withdraw_all() === true &&
			length(filter(K.rules, (x) => x.src == '172.16.219.5')) == 1 && length(K.rules) == before &&
			readfile(RD + '/pv_two.json') != null, [ K.rules, K.log ]);
		T.io.uid = real_uid;
		sh('chmod 0700 ' + RD + ' 2>/dev/null; rm -rf ' + RD + ' ' + W + '/elsewhere ' + W + '/elsewhere-top ' + W + '/tunnel');
	}
}

// ── the address, exactly ─────────────────────────────────────────────────
// The tunnel's address with another prefix length is not the tunnel's: it
// is taken off and the /32 put.
{
	reset();
	T.ensure('pv_main', WANT);
	K.addrs.pv_main = [ [ '172.16.219.2', 24 ] ];
	let r = T.ensure('pv_main', WANT);
	ok('the address with another prefix length is replaced by the /32', r.ok === true &&
		sprintf('%J', K.addrs.pv_main) == sprintf('%J', [ [ '172.16.219.2', 32 ] ]), [ r, K.addrs.pv_main, K.log ]);
}

// ── only a process tunnel's interface ────────────────────────────────────
// An instance of the process kind whose interface is not a process
// tunnel's (a hand edit, another network under its name): nothing is made
// on it.
{
	reset();
	global.MOCK_UCI = {
		burrow: { a: { '.type': 'instance', enabled: '1', interface: 'pv_a', tunnel: 'process' } },
		network: {
			pv_a: { '.type': 'interface', proto: 'static', device: 'pv_a', addresses: [ '172.16.219.2/32' ],
				ip4table: '101' },
			fa: { '.type': 'burrowtun_pv_a', interface: 'pv_a', endpoint_host: '192.0.2.10' } } };
	let r = T.ensure_instance(cursor(), 'a', { uid: UID });
	ok('ensure_instance: an interface that is not a process tunnel\'s: skipped, nothing made', r.ok === true &&
		r.skipped === true && !length(K.log) && stat(SYS + '/pv_a') == null, [ r, K.log ]);
}

// ── at boot ──────────────────────────────────────────────────────────────
{
	reset();
	global.MOCK_UCI = {
		burrow: {
			a: { '.type': 'instance', enabled: '1', interface: 'pv_a', tunnel: 'process', routing_table: 'pv_main' },
			b: { '.type': 'instance', enabled: '0', interface: 'pv_b', tunnel: 'process' },
			c: { '.type': 'instance', enabled: '1', interface: 'pv_c', tunnel: 'process' },
			w: { '.type': 'instance', enabled: '1', interface: 'wg0' },
			d: { '.type': 'instance', enabled: '1', interface: 'pv_d', tunnel: 'process' } },
		network: {
			pv_a: { '.type': 'interface', proto: 'none', device: 'pv_a', burrow_tunnel: 'process',
				addresses: [ '172.16.219.2/32' ], ip4table: '101' },
			fa: { '.type': 'burrowtun_pv_a', interface: 'pv_a', endpoint_host: '192.0.2.10', route_allowed_ips: '1' },
			pv_b: { '.type': 'interface', proto: 'none', device: 'pv_b', burrow_tunnel: 'process',
				addresses: [ '172.16.219.3/32' ], ip4table: '102' },
			fb: { '.type': 'burrowtun_pv_b', interface: 'pv_b', endpoint_host: '192.0.2.10' },
			pv_c: { '.type': 'interface', proto: 'none', device: 'pv_c', burrow_tunnel: 'process',
				addresses: [ '172.16.219.4/32' ], ip4table: '103' },
			wg0: { '.type': 'interface', proto: 'wireguard' },
			pv_d: { '.type': 'interface', proto: 'none', device: 'pv_d', burrow_tunnel: 'process', ip4table: '104' },
			fd: { '.type': 'burrowtun_pv_d', interface: 'pv_d', endpoint_host: '192.0.2.10' } } };
	let failed = T.boot(() => cursor());
	ok('boot: the TUN of an enabled process instance whose tunnel is written is made, with its address and route',
		T.state('pv_a', UID) == 'ours' && length(K.addrs.pv_a) == 1 && length(filter(K.routes, (x) => x.dev == 'pv_a')) == 1,
		K.log);
	ok('boot: none for a disabled one, one whose tunnel is not written yet, or a WireGuard one',
		stat(SYS + '/pv_b') == null && stat(SYS + '/pv_c') == null && stat(SYS + '/wg0') == null, K.log);
	ok('boot: one that cannot be made is said', length(failed) == 1 && failed[0].name == 'd' && failed[0].why != null,
		failed);
	// An operation of the instance holds its lock (the postinst's boot
	// beside the tick): that operation puts the TUN; nothing is made here,
	// and it is no failure.
	reset();
	failed = require('burrow.registration').with_instance('a', () => T.boot(() => cursor()), 0);
	ok('boot: an instance whose lock an operation holds: nothing made for it, and no failure',
		type(failed) == 'array' && !length(filter(failed, (f) => f.name == 'a')) && stat(SYS + '/pv_a') == null,
		[ failed, K.log ]);
	// The package is being removed: nothing is made.
	reset();
	T.io.uninstalling = () => true;
	failed = T.boot(() => cursor());
	T.io.uninstalling = () => false;
	ok('boot during the package\'s removal: nothing is made, nothing failed', type(failed) == 'array' &&
		!length(failed) && !length(K.log), [ failed, K.log ]);
	// The lock fails for another reason than an operation holding it: that
	// is said, not taken for busy.
	reset();
	let REG = require('burrow.registration');
	let real_with = REG.with_instance;
	REG.with_instance = (n, fn, w) => ({ ok: false, error: { code: 'lock_failed', message: 'the lock cannot be taken' } });
	failed = T.boot(() => cursor());
	REG.with_instance = real_with;
	ok('boot: a lock that fails for another reason than busy is said, for that instance',
		length(filter(failed, (f) => f.name == 'a' && index(f.why, 'the lock cannot be taken') >= 0)) == 1 &&
		stat(SYS + '/pv_a') == null, failed);
	// The configuration is read again once the lock is held: an instance
	// disabled by the operation that held it gets no TUN.
	reset();
	let first = json(sprintf('%J', global.MOCK_UCI));
	let later = json(sprintf('%J', global.MOCK_UCI));
	later.burrow.a.enabled = '0';
	let reads = 0;
	failed = T.boot(function() {
		reads++;
		global.MOCK_UCI = json(sprintf('%J', (reads == 1) ? first : later));
		return cursor();
	});
	global.MOCK_UCI = first;
	ok('boot: the configuration is read again under the lock: an instance disabled meanwhile gets no TUN',
		reads > 1 && stat(SYS + '/pv_a') == null && !length(filter(failed, (f) => f.name == 'a')), [ reads, failed, K.log ]);
}

// ── put back once netifd brought the interface up (its hotplug event) ────
{
	const PROC = {
		burrow: { a: { '.type': 'instance', enabled: '1', interface: 'pv_a', tunnel: 'process' } },
		network: {
			pv_a: { '.type': 'interface', proto: 'none', device: 'pv_a', burrow_tunnel: 'process', ipv6: '0',
				addresses: [ '172.16.219.2/32' ], ip4table: '101' },
			fa: { '.type': 'burrowtun_pv_a', interface: 'pv_a', endpoint_host: '192.0.2.10', route_allowed_ips: '1' },
			lan: { '.type': 'interface', proto: 'static', device: 'br-lan' } } };
	reset();
	global.MOCK_UCI = json(sprintf('%J', PROC));
	let r = T.ensure_iface('lan', () => cursor());
	ok('ensure_iface: an interface that is no process instance\'s: nothing done', r.ok === true && r.skipped === true &&
		!length(K.log), [ r, K.log ]);
	r = T.ensure_iface('pv_a', () => cursor());
	ok('ensure_iface: a process instance\'s: its TUN with its address, rule and route', r.ok === true &&
		T.state('pv_a', UID) == 'ours' && length(K.addrs.pv_a) == 1 && length(K.rules) == 1 && length(K.routes) == 1,
		[ r, K.log ]);
	// What netifd does when it takes the device over: the address and the
	// route gone; at its start, the rules.
	K.addrs.pv_a = [];
	K.routes = [];
	K.rules = [];
	r = T.ensure_iface('pv_a', () => cursor());
	ok('ensure_iface: what netifd cleared is put back', r.ok === true && length(K.addrs.pv_a) == 1 &&
		length(K.rules) == 1 && length(K.routes) == 1, [ r, K.log ]);
	reset();
	let held = require('burrow.registration').with_instance('a', () => T.ensure_iface('pv_a', () => cursor(), 0), 0);
	ok('ensure_iface: an operation of the instance holds its lock: busy, nothing done (that operation puts it)',
		held.ok === true && held.busy === true && !length(K.log), [ held, K.log ]);
	reset();
	let n = 0;
	r = T.ensure_iface('pv_a', function() {
		if (++n > 1)
			global.MOCK_UCI.burrow.a.enabled = '0';
		return cursor();
	});
	ok('ensure_iface: the configuration read again once the lock is held: disabled meanwhile, nothing made',
		r.ok === true && r.skipped === true && !length(K.log) && n >= 2, [ r, K.log, n ]);
	reset();
	global.MOCK_UCI = json(sprintf('%J', PROC));
	n = 0;
	r = T.ensure_iface('pv_a', function() {
		if (++n > 1) {
			// Meanwhile the instance moved to another interface.
			global.MOCK_UCI.burrow.a.interface = 'pv_b';
			global.MOCK_UCI.network.pv_b = { ...global.MOCK_UCI.network.pv_a, device: 'pv_b',
				addresses: [ '172.16.219.5/32' ] };
			global.MOCK_UCI.network.fb = { '.type': 'burrowtun_pv_b', interface: 'pv_b', endpoint_host: '192.0.2.10' };
		}
		return cursor();
	});
	ok('ensure_iface: the instance moved to another interface while it waited: nothing made for either',
		r.ok === true && r.skipped === true && !length(K.log), [ r, K.log ]);
	reset();
	global.MOCK_UCI = json(sprintf('%J', PROC));
	global.MOCK_UCI.burrow.a.interface = 'pv_b';
	r = T.ensure_iface('pv_a', () => cursor());
	ok('ensure_iface: an interface no instance uses any more: nothing done', r.ok === true && r.skipped === true &&
		!length(K.log), [ r, K.log ]);
	r = T.ensure_iface('../x', () => cursor());
	ok('ensure_iface: not an interface name: refused', r.ok === false && !length(K.log), r);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL TUN TESTS PASSED');
exit(fails ? 1 : 0);
