// SPDX-License-Identifier: MIT
// The TUN of a process tunnel, made and kept by the core (root).
//
// The interface netifd runs on it is `proto none` on the device (netifd
// has that protocol built in, so nothing new has to be loaded into a netifd
// that was running when the package was installed). netifd brings the
// device up and gives it to the firewall zones; it puts no address or route
// on it. What netifd does to the device (netifd 24.10, device.c and
// system-linux.c), and what follows from it:
//
//   * When it makes its object for a device that already exists (its own
//     start, or a reload that names the device for the first time) it
//     clears the device: link down, every address and route on it removed,
//     IPv6 back on. When it brings the interface up it applies the
//     interface's device options (`mtu`, `ipv6 '0'`, which the
//     registration writes) and sets the link up; when it takes it down it
//     sets the link down and puts those options back as it found them.
//   * At its own start it flushes every policy rule.
//
// So what is put here is put again after netifd brought the interface up:
// by the interface's hotplug event (ensure_iface), by the reconcile of the
// instance (rule 6, every tick and before an engine is let attach), and at
// Connect. In between the TUN has no address and no route, and the
// instance's table only its floor: nothing leaves through it. The core puts
// the rest, here:
//
//   1. the device: a persistent, single-queue TUN named after the
//      interface and owned by the engine user, made when it is missing
//      (`ip tuntap add ... user burrowtun`; the engine attaches to it
//      without any capability), or an existing one that is exactly that.
//      Anything else by that name (a TAP, another owner's TUN, any other
//      kind of device, flags that cannot be read) is not ours: nothing is
//      done to it and nothing is put on it;
//   2. IPv6 off on it (nothing to do on a system without IPv6);
//   3. its MTU and its link up: the unprivileged engine cannot do either;
//   4. its address: the core-allocated /32, and no other IPv4 address;
//   5. `from <address> lookup <table>` at netifd's address priority, which
//      the router's own probe through the tunnel needs under a strict
//      rp_filter. Tagged with RULE_PROTO, so that a stale one (an address
//      the instance no longer has) is found again and removed;
//   6. the default route into the instance's table, when the far-end
//      section asks for it (route_allowed_ips).
//
// Why netifd does not put the address and the route (`proto static`): it
// adopts whatever device of that name appears and brings the interface up
// on it again, so a device that replaced the TUN would get the address and
// the route into the instance's table, and the guard table passes the
// steered traffic by the device's name. Here nothing is put on a device
// that is not ours: one that replaces the TUN gets nothing, and the table
// holds only its floor.
//
// What ensure made for an interface's address (its source and table) is
// recorded, and only that is taken out again: by ensure when the table or
// the address changed, by forget() at a stop that leaves the device, by
// remove() with the TUN (the publisher's stop has established it is ours),
// by withdraw_all() at the package's removal. A rule of the same protocol
// number nothing here recorded is someone else's. The address and the
// route go with the device.
//
// BURROW_SYS_ROOT and BURROW_PROC_ROOT relocate /sys and /proc for the
// tests; io.ip is what runs `ip`.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, writefile, lstat, stat, error, mkdir, unlink, lsdir } from 'fs';

const _common = require('burrow.common');

const ENGINE_USER = 'burrowtun';
// netifd's priority for the rule of an interface address into its table
// (iprule.h IPRULE_PRIORITY_ADDR).
const ADDR_PRIORITY = 10000;
// The protocol number the rules made here carry (FRA_PROTOCOL): theirs to
// find again, never anyone else's.
const RULE_PROTO = 211;
// tun_flags as the kernel shows them.
const IFF_TUN = 0x1, IFF_TAP = 0x2, IFF_MULTI_QUEUE = 0x100, IFF_PERSIST = 0x800;
const IFF_UP = 0x1;

const io = {
	// { code, stdout } of `ip` with these arguments; `quiet`: its standard
	// error discarded.
	ip: function(argv, quiet) { return quiet ? _common.run_ip_quiet(argv) : _common.run_ip(argv); },
	log: function(msg) { _common.log(msg); },
	// Whether the package is being removed (burrow.common uninstall_held).
	uninstalling: function() { return _common.uninstall_held(); },
	// This process's user (root on a router).
	uid: function() { return _common.self_uid(); }
};

// What the core made for each interface's address, so that what it takes
// out is what it made and nothing else of the same protocol number: one
// file per interface, { src, table }, in the guards' run directory (tmpfs:
// gone at a reboot, like the rules themselves).
function rec_top() {
	return getenv('BURROW_TUNNEL_DIR') || '/tmp/burrow-tunnel';
}

function rec_dir() {
	return rec_top() + '/tun-rules';
}

// Why the records cannot be trusted, or null: the run directory and the
// records' own directory are checked as the rest of the run directory is
// (burrow.engine own_dir): real directories, no symlink, this process's
// user's (root's on a router), the records' own 0700. One made or replaced
// by anyone else is never used: nothing is read from it, written to it or
// deleted in it. `make`: made first when missing.
function rec_dir_why(make) {
	let top = rec_top(), d = rec_dir();
	if (make && lstat(d) == null) {
		if (lstat(top) == null)
			mkdir(top, 0o710);
		mkdir(d, 0o700);
	}
	let me = io.uid();
	if (me == null)
		return 'this process\'s user cannot be told';
	for (let p in [ top, d ]) {
		let s = lstat(p);
		if (s == null)
			return p + ' is not there';
		if (s.type != 'directory')
			return p + ' is not a directory';
		if (s.uid != me)
			return p + ' is not this process\'s user\'s';
	}
	let m = lstat(d).mode & 0o7777;
	return (m != 0o700) ? sprintf('%s is %o, not 0700', d, m) : null;
}

// The records' directory refused: said once per cause in this process.
let rec_said = null;
function rec_usable(make) {
	let why = rec_dir_why(make);
	if (why != null && why != rec_said && !(why == rec_top() + ' is not there' || why == rec_dir() + ' is not there'))
		io.log('the records of the TUN rules are not used: ' + why);
	rec_said = why;
	return why == null;
}

function rec_read(iface) {
	if (!rec_usable(false))
		return null;
	let raw = readfile(rec_dir() + '/' + iface + '.json');
	let v = null;
	try { v = (raw != null) ? json(raw) : null; } catch (e) { v = null; }
	return (type(v) == 'object' && type(v.src) == 'string' && type(v.table) == 'int') ? v : null;
}

function rec_write(iface, src, table) {
	if (!rec_usable(true))
		return false;
	return _common.atomic_write(rec_dir() + '/' + iface + '.json', sprintf('%J\n', { src: src, table: table }), 0o600);
}

function sys_root() {
	return getenv('BURROW_SYS_ROOT') || '/sys';
}

function proc_root() {
	return getenv('BURROW_PROC_ROOT') || '/proc';
}

function absent(path) {
	if (lstat(path) != null)
		return false;
	return error() == 'No such file or directory';
}

function hex_of(raw) {
	let v = trim(raw || '');
	return (_common.one_line(v) && match(v, /^0x[0-9a-fA-F]{1,8}$/)) ? hex(substr(v, 2)) : null;
}

function int_of(raw) {
	let v = trim(raw || '');
	return (_common.one_line(v) && match(v, /^-?[0-9]+$/)) ? int(v) : null;
}

function dev_ok(dev) {
	return _common.validate_interface(dev) && dev != '.' && dev != '..';
}

// What device `dev` is: 'absent', 'ours' (a TUN, not a TAP, persistent,
// single-queue, owned by `uid`), 'foreign' (positively anything else), or
// null when that cannot be established.
function state(dev, uid) {
	if (!dev_ok(dev) || type(uid) != 'int' || uid <= 0)
		return null;
	let base = sys_root() + '/class/net/' + dev;
	if (lstat(base) == null)
		return absent(base) ? 'absent' : null;
	let raw = readfile(base + '/tun_flags');
	if (raw == null)
		return absent(base + '/tun_flags') ? 'foreign' : null;
	let f = hex_of(raw);
	if (f == null)
		return null;
	if ((f & IFF_TUN) == 0 || (f & IFF_TAP) != 0 || (f & IFF_PERSIST) == 0 || (f & IFF_MULTI_QUEUE) != 0)
		return 'foreign';
	let owner = int_of(readfile(base + '/owner'));
	if (owner == null)
		return null;
	return (owner == uid) ? 'ours' : 'foreign';
}

function ip_ok(argv) {
	let r = io.ip(argv);
	return type(r) == 'object' && r.code == 0;
}

function ip_json(argv, quiet) {
	let r = io.ip([ '-j', ...argv ], quiet);
	if (type(r) != 'object' || r.code != 0)
		return null;
	try {
		let v = json(r.stdout || '');
		return (type(v) == 'array') ? v : null;
	} catch (e) {
		return null;
	}
}

// A host's unicast IPv4 address, written plainly: four octets without a
// leading zero (read as octal by some tools), not this network (0/8), not
// loopback (127/8), not multicast or above (224/3).
function valid_v4(a) {
	if (type(a) != 'string' || !match(a, /^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/))
		return false;
	let o = map(split(a, '.'), (x) => int(x));
	for (let x in o)
		if (x > 255)
			return false;
	return o[0] != 0 && o[0] != 127 && o[0] < 224;
}

// The number of routing table `t` (a number, or a name rt_tables lists), or
// null.
function table_number(t) {
	if (type(t) == 'int')
		return (t > 0) ? t : null;
	let id = require('burrow.tunnel').table_id('' + t);
	return (type(id) == 'int' && id > 0) ? id : null;
}

function same_table(t, id) {
	return t != null && (('' + t) === ('' + id) || table_number(t) === id);
}

function is_ours_rule(r) {
	return type(r) == 'object' && ('' + r.protocol) === ('' + RULE_PROTO);
}

// The rule of address `src` into table `tid` made here, taken out if it is
// in `rules` (the kernel's listing). Bool: false when `ip` refused.
function rule_out(rules, src, tid) {
	for (let r in rules)
		if (is_ours_rule(r) && r.priority === ADDR_PRIORITY && r.src == src && (r.srclen == null || r.srclen === 32) &&
		    same_table(r.table, tid))
			return ip_ok([ '-4', 'rule', 'del', 'from', src + '/32', 'lookup', '' + tid, 'priority', '' + ADDR_PRIORITY,
				'protocol', '' + RULE_PROTO ]);
	return true;
}

function fail(code, why) {
	return { ok: false, code: code, why: why };
}

// What interface `iface` needs, from the configuration: { uid, mtu, v4,
// table, route } or { why }. `uid` is the engine user's.
function want_of(uci, iface, uid) {
	if (!dev_ok(iface))
		return { why: 'not an interface name: ' + iface };
	let a = uci.get('network', iface, 'addresses');
	let first = (type(a) == 'array') ? a[0] : a;
	let v4 = (type(first) == 'string') ? replace(first, /\/32$/, '') : null;
	if (!valid_v4(v4))
		return { why: 'the interface has no tunnel address' };
	let table = uci.get('network', iface, 'ip4table');
	if (table == null || table == '')
		return { why: 'the interface has no routing table' };
	let m = uci.get('network', iface, 'mtu');
	let mtu = (m != null && match('' + m, /^[0-9]+$/)) ? int(m) : 1280;
	let route = false;
	let sec = require('burrow.tunnel').section(uci, iface);
	if (sec != null && uci.get('network', sec, 'route_allowed_ips') == '1')
		route = true;
	return { uid: uid, mtu: mtu, v4: v4, table: table, route: route };
}

// Makes the TUN `iface` and what is put on it as `want` says ({ uid, mtu,
// v4, table, route }). { ok: true, created } or { ok: false, code, why }:
// a failed step stops there.
function ensure(iface, want) {
	if (!dev_ok(iface))
		return fail('INVALID', 'not an interface name: ' + iface);
	if (type(want) != 'object' || type(want.uid) != 'int' || want.uid <= 0)
		return fail('NO_ENGINE_USER', 'the engine user is not known');
	if (type(want.mtu) != 'int' || want.mtu < 576 || want.mtu > 65535)
		return fail('INVALID', 'not an MTU: ' + want.mtu);
	if (!valid_v4(want.v4))
		return fail('NO_ADDRESS', 'no tunnel address');
	let tid = table_number(want.table);
	if (tid == null || index([ 253, 254, 255 ], tid) >= 0)
		return fail('NO_TABLE', 'routing table ' + want.table + ' is not one of its own');
	let base = sys_root() + '/class/net/' + iface;
	// 1. The device.
	let st = state(iface, want.uid);
	let created = false;
	if (st == null)
		return fail('UNKNOWN_DEVICE', 'what ' + iface + ' is cannot be told');
	if (st == 'foreign')
		return fail('FOREIGN_DEVICE', iface + ' is a device that is not burrow\'s TUN (a TUN, persistent, ' +
			'single-queue, owned by the engine user): nothing is put on it; remove it (ip link del ' + iface +
			') and burrow makes its own');
	if (st == 'absent') {
		if (!ip_ok([ 'tuntap', 'add', 'dev', iface, 'mode', 'tun', 'user', ENGINE_USER ]))
			return fail('DEVICE_FAILED', 'the TUN ' + iface + ' could not be made');
		created = true;
		st = state(iface, want.uid);
		if (st != 'ours')
			return fail('DEVICE_FAILED', 'the TUN ' + iface + ' that was made is not the one asked for (' +
				(st || 'cannot be told') + ')');
	}
	// 2. IPv6 off. A kernel without IPv6 has no /proc/sys/net/ipv6 at all.
	let v6 = proc_root() + '/sys/net/ipv6';
	if (stat(v6) != null) {
		let ctl = v6 + '/conf/' + iface + '/disable_ipv6';
		if (trim(readfile(ctl) || '') != '1' && !writefile(ctl, '1'))
			return fail('IPV6_NOT_DISABLED', 'IPv6 could not be turned off on ' + iface);
	}
	// 3. Its MTU and its link.
	if (int_of(readfile(base + '/mtu')) !== want.mtu && !ip_ok([ 'link', 'set', 'dev', iface, 'mtu', '' + want.mtu ]))
		return fail('MTU_FAILED', 'the MTU of ' + iface + ' could not be set to ' + want.mtu);
	let lf = hex_of(readfile(base + '/flags'));
	if ((lf == null || (lf & IFF_UP) == 0) && !ip_ok([ 'link', 'set', 'dev', iface, 'up' ]))
		return fail('LINK_FAILED', iface + ' could not be brought up');
	// 4. Its address, and no other.
	let addrs = ip_json([ '-4', 'addr', 'show', 'dev', iface ]);
	if (addrs == null)
		return fail('ADDRESS_FAILED', 'the addresses of ' + iface + ' cannot be read');
	let have = false;
	for (let l in addrs)
		for (let a in ((type(l) == 'object' && type(l.addr_info) == 'array') ? l.addr_info : [])) {
			if (type(a) != 'object' || a.family != 'inet')
				continue;
			if (a.local == want.v4 && a.prefixlen === 32) {
				have = true;
				continue;
			}
			if (!ip_ok([ '-4', 'addr', 'del', a.local + '/' + a.prefixlen, 'dev', iface ]))
				return fail('ADDRESS_FAILED', 'an old address (' + a.local + ') could not be taken off ' + iface);
		}
	if (!have && !ip_ok([ '-4', 'addr', 'add', want.v4 + '/32', 'dev', iface ]))
		return fail('ADDRESS_FAILED', 'the address ' + want.v4 + ' could not be put on ' + iface);
	// 5. The rule of its address into its table; stale ones of that table
	// taken out.
	let rules = ip_json([ '-4', 'rule', 'show' ]);
	if (rules == null)
		return fail('RULE_FAILED', 'the routing rules cannot be read');
	// What was recorded for this interface and is not what is wanted now (a
	// table or an address changed on a live TUN): its rule, and its default
	// route in a table that is no longer its own, taken out.
	let rec = rec_read(iface);
	if (rec != null && (rec.src != want.v4 || rec.table !== tid)) {
		if (!rule_out(rules, rec.src, rec.table))
			return fail('RULE_FAILED', 'the rule of an old address (' + rec.src + ') could not be taken out');
		if (rec.table !== tid && index([ 253, 254, 255 ], rec.table) < 0) {
			for (let r in (ip_json([ '-4', 'route', 'show', 'table', '' + rec.table ]) || []))
				if (type(r) == 'object' && r.dst == 'default' && r.dev == iface &&
				    !ip_ok([ '-4', 'route', 'del', 'default', 'dev', iface, 'table', '' + rec.table ]))
					return fail('ROUTE_FAILED', 'the default route into the old table ' + rec.table + ' could not be taken out');
		}
		rules = ip_json([ '-4', 'rule', 'show' ]);
		if (rules == null)
			return fail('RULE_FAILED', 'the routing rules cannot be read');
	}
	// Stale rules of this table (the table is this instance's alone): one of
	// another address taken out.
	let rule = false;
	for (let r in rules) {
		if (!is_ours_rule(r) || r.priority !== ADDR_PRIORITY || !same_table(r.table, tid))
			continue;
		if (r.src == want.v4 && (r.srclen == null || r.srclen === 32)) {
			rule = true;
			continue;
		}
		if (!ip_ok([ '-4', 'rule', 'del', 'from', r.src + '/' + (r.srclen ?? 32), 'lookup', '' + tid, 'priority',
		    '' + ADDR_PRIORITY, 'protocol', '' + RULE_PROTO ]))
			return fail('RULE_FAILED', 'the rule of an old address (' + r.src + ') could not be taken out');
	}
	if (!rule && !ip_ok([ '-4', 'rule', 'add', 'from', want.v4 + '/32', 'lookup', '' + tid, 'priority',
	    '' + ADDR_PRIORITY, 'protocol', '' + RULE_PROTO ]))
		return fail('RULE_FAILED', 'the rule from ' + want.v4 + ' into table ' + want.table + ' could not be put');
	// Recorded once it is there (also one found in place, made before
	// anything was recorded).
	let r0 = rec_read(iface);
	if ((r0 == null || r0.src != want.v4 || r0.table !== tid) && !rec_write(iface, want.v4, tid))
		return fail('RULE_FAILED', 'what was made for ' + iface + ' could not be recorded');
	// 6. The default route into its table. A table the kernel never had a
	// route in does not exist, and ip refuses to list it (every boot, before
	// netifd puts the floor route): its routes are then read from the
	// listing of every table, where it has none. ip's complaint about it is
	// not passed on.
	let routes = ip_json([ '-4', 'route', 'show', 'table', '' + tid ], true);
	if (routes == null) {
		let all = ip_json([ '-4', 'route', 'show', 'table', 'all' ]);
		routes = (all == null) ? null : filter(all, (r) => type(r) == 'object' && same_table(r.table, tid));
	}
	if (routes == null)
		return fail('ROUTE_FAILED', 'the routes of table ' + want.table + ' cannot be read');
	let route = false;
	for (let r in routes)
		if (type(r) == 'object' && r.dst == 'default' && r.dev == iface && (r.type == null || r.type == 'unicast') &&
		    (r.metric == null || r.metric === 0))
			route = true;
	if (want.route && !route && !ip_ok([ '-4', 'route', 'replace', 'default', 'dev', iface, 'table', '' + tid ]))
		return fail('ROUTE_FAILED', 'the default route into table ' + want.table + ' could not be put');
	if (!want.route && route && !ip_ok([ '-4', 'route', 'del', 'default', 'dev', iface, 'table', '' + tid ]))
		return fail('ROUTE_FAILED', 'the default route into table ' + want.table + ' could not be taken out');
	return { ok: true, created: created };
}

// The rule recorded for interface `iface` taken out, and the record. Bool.
function forget(iface) {
	if (!dev_ok(iface))
		return false;
	let rec = rec_read(iface);
	let path = rec_dir() + '/' + iface + '.json';
	if (rec == null) {
		if (rec_usable(false))
			unlink(path);
		return true;
	}
	let rules = ip_json([ '-4', 'rule', 'show' ]);
	if (rules == null || !rule_out(rules, rec.src, rec.table))
		return false;
	unlink(path);
	return true;
}

// Deletes device `dev` and the rule made here for its address. The caller
// has established that it is the engine user's TUN (the engine's stop,
// through tun_state). True when `ip` deleted it.
function remove(dev) {
	if (!dev_ok(dev))
		return false;
	if (!forget(dev))
		io.log(sprintf('%s: the rule of its address could not be taken out', dev));
	return ip_ok([ 'link', 'del', 'dev', dev ]);
}

// Every rule recorded as made here taken out (the package's removal); a
// rule of the same protocol number that nothing here recorded is someone
// else's and stays. Bool.
function withdraw_all() {
	let ok = true;
	for (let f in (rec_usable(false) ? (lsdir(rec_dir()) || []) : [])) {
		let m = match(f, /^(.+)\.json$/);
		if (m && !forget(m[1]))
			ok = false;
	}
	return ok;
}

// The TUN of instance `name` made ready, as the configuration says, when
// it is an enabled process instance whose interface is a process tunnel's
// with its far-end section written: { ok: true } (also when there is
// nothing to make: `skipped`), or { ok: false, why }. `user`: the engine
// user's preflight (burrow.engine), asked when not given.
function ensure_instance(uci, name, user) {
	let T = require('burrow.tunnel');
	if (!T.is_process(uci, name))
		return { ok: true, skipped: true };
	let s = _common.load_settings(uci, name);
	let iface = s.interface;
	if (!s.enabled || !dev_ok(iface) || !T.is_process_iface(uci, iface) || T.section(uci, iface) == null)
		return { ok: true, skipped: true };
	user = user || require('burrow.engine').preflight(ENGINE_USER);
	if (user.why != null)
		return fail('NO_ENGINE_USER', user.why);
	let want = want_of(uci, iface, user.uid);
	return (want.why != null) ? fail('INVALID', want.why) : ensure(iface, want);
}

// The process instance whose interface is `iface`, enabled: its name, or
// null.
function owner_of(uci, iface) {
	for (let name in _common.list_instances(uci))
		if (require('burrow.tunnel').is_process(uci, name)) {
			let s = _common.load_settings(uci, name);
			if (s.enabled && s.interface == iface)
				return name;
		}
	return null;
}

// netifd brought interface `iface` up (its hotplug event): what it cleared
// put back on the TUN, under the instance's lock, the configuration read
// again once it is held. An operation that holds the lock (a Connect, a
// rotation) puts it there itself: busy is { ok: true, busy }. An interface
// that is no enabled process instance's: { ok: true, skipped }.
function ensure_iface(iface, uci_of, wait_ms) {
	if (!dev_ok(iface))
		return fail('INVALID', 'not an interface name: ' + iface);
	let name = owner_of(uci_of(), iface);
	if (name == null)
		return { ok: true, skipped: true };
	let r = require('burrow.registration').with_instance(name, function() {
		let uci = uci_of();
		if (owner_of(uci, iface) != name)
			return { ok: true, skipped: true };
		return ensure_instance(uci, name);
	}, wait_ms ?? 2000);
	if (type(r) == 'object' && r.ok === false && type(r.error) == 'object')
		return (r.error.code == 'busy') ? { ok: true, busy: true } : fail('LOCK', r.error.message);
	return r;
}

// At boot, after the guards are published and before netifd: the TUN of
// every enabled process instance whose tunnel is written, so that netifd
// finds the device when it brings the interface up. What is put on it,
// netifd's start clears; the hotplug event of the interface puts it back.
// Each under the instance's lock, as the hotplug's ensure (the postinst
// and the migration run this beside the tick): an operation that holds it
// puts the TUN itself, and that is no failure; once the lock is held the
// configuration is read again (`uci_of()`, a fresh cursor), so what an
// operation that held it committed (a Disable, a Delete) is what is acted
// on. Nothing while the package is being removed. The ones that could not
// be made: [ { name, why } ] (the reconcile's next tick makes them).
function boot(uci_of) {
	let failed = [];
	if (io.uninstalling())
		return failed;
	let user = null;
	let uci = uci_of();
	for (let name in _common.list_instances(uci)) {
		if (!require('burrow.tunnel').is_process(uci, name))
			continue;
		user = user || require('burrow.engine').preflight(ENGINE_USER);
		let r = require('burrow.registration').with_instance(name, () => ensure_instance(uci_of(), name, user), 2000);
		if (type(r) == 'object' && r.ok === false && type(r.error) == 'object') {
			if (r.error.code != 'busy')
				push(failed, { name: name, why: r.error.message });
			continue;
		}
		if (!r.ok)
			push(failed, { name: name, why: r.why });
	}
	return failed;
}

return { io, ENGINE_USER, ADDR_PRIORITY, RULE_PROTO, state, want_of, ensure, remove, forget, withdraw_all, ensure_instance,
	ensure_iface, boot };
