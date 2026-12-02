// SPDX-License-Identifier: MIT
// The address of a process tunnel.
//
// A WireGuard instance gets its tunnel address from the provider's
// registration. A process tunnel's engine leaves the addressing to the core,
// so the core gives every process instance an IPv4 /32 of its own from
// POOL (172.16.219.2 to .254, the engine's own default network). It must be
// unique: netifd adds `from <addr> lookup <table>` for every address of an
// interface with its own table, and two TUNs with one address would send the
// router's own probes into the wrong table.
//
// The allocation lives in the registration store (registrations.json, under
// its lock) as `alloc: { v4, state, token, owner, at }` on the instance's
// record. Before the provider is asked the record holds only the allocation
// (`registration: null`), which every reader of the store treats as no
// registration.
//
// The order, with a durable point at each step:
//
//   1. reserve(): under the store lock, with no network call held, pick the
//      lowest free address and write it `reserved`, with a random token and
//      the owner's identity (this boot, pid and start time);
//   2. the provider is asked (outside the store lock, inside the instance
//      lock);
//   3. activate(): the registration recorded, the allocation `active`;
//   4. the interface is written.
//
// A failure after 1 releases by token (release()). A release that cannot be
// written leaves the reservation, and the same instance takes it up again on
// its next attempt; nobody else does while its owner is alive. A crash after
// 1 leaves a reservation whose owner is gone: the next reservation, or the
// tick's reap(), releases it. The boot id makes sure a reboot never lets a
// stale owner look alive because its pid and start time happen to recur.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile } from 'fs';

const _common = require('burrow.common');
const R = require('burrow.registration');

const POOL = { prefix: '172.16.219.', first: 2, last: 254, cidr: '172.16.219.0/24' };
const EXHAUSTED = 'no free tunnel address in ' + POOL.cidr;

// The process identity and the kernel's view, in one object so a test can
// replace each of them.
const io = {
	// { addrs: `ip -j addr`, routes: `ip -4 -j route show table all` }, or
	// null when either cannot be read.
	read_kernel: function() {
		let a = _common.run([ 'ip', '-j', 'addr', 'show' ]);
		let r = _common.run([ 'ip', '-4', '-j', 'route', 'show', 'table', 'all' ]);
		if (a.code != 0 || r.code != 0)
			return null;
		let addrs = null, routes = null;
		try {
			addrs = json(a.stdout || '');
			routes = json(r.stdout || '');
		} catch (e) {
			return null;
		}
		return (type(addrs) == 'array' && type(routes) == 'array') ? { addrs: addrs, routes: routes } : null;
	},
	boot_id: function() {
		let b = readfile('/proc/sys/kernel/random/boot_id');
		return b ? trim(b) : null;
	},
	// The start time of process `pid` (field 22 of /proc/<pid>/stat), or
	// null when there is no such process.
	starttime: function(pid) {
		let raw = readfile('/proc/' + pid + '/stat');
		if (!raw)
			return null;
		// The command name is in parentheses and may hold spaces: the fields
		// are counted after its closing one, where field 3 is the first.
		let rest = substr(raw, rindex(raw, ')') + 2);
		let f = split(rest, ' ');
		return (length(f) > 19 && match(f[19], /^[0-9]+$/)) ? int(f[19]) : null;
	},
	self: function() {
		let raw = readfile('/proc/self/stat');
		let pid = raw ? int(split(raw, ' ')[0]) : null;
		return { pid: pid, starttime: pid ? this.starttime(pid) : null };
	}
};

// ── addresses as numbers ─────────────────────────────────────────────────

function v4num(s) {
	let m = match(s, /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	if (!m)
		return null;
	let n = 0;
	for (let i = 1; i <= 4; i++) {
		let o = int(m[i]);
		if (o > 255)
			return null;
		n = n * 256 + o;
	}
	return n;
}

function mask_len(netmask) {
	let n = v4num(netmask);
	if (n == null)
		return null;
	let len = 0;
	for (let bit = 31; bit >= 0; bit--) {
		if (!(n & (1 << bit)))
			break;
		len++;
	}
	return len;
}

// 'a.b.c.d', 'a.b.c.d/len' or an IPv4-mapped IPv6 address: { net, len }, or
// null for anything else. `def` is the length of a bare address.
function prefix_of(s, def) {
	if (type(s) != 'string')
		return null;
	let m = match(s, /^(::ffff:)?([0-9.]+)(\/([0-9]+))?$/);
	if (!m)
		return null;
	let n = v4num(m[2]);
	if (n == null)
		return null;
	let len = (m[4] != null) ? int(m[4]) : def;
	if (m[1] != null)
		len = (m[4] != null) ? len - 96 : 32;
	if (len < 0 || len > 32)
		return null;
	return { net: n, len: len };
}

function covers(p, n) {
	if (p.len == 0)
		return true;
	let shift = 32 - p.len;
	return int(p.net / (1 << shift)) == int(n / (1 << shift));
}

function as_list(v) {
	return (type(v) == 'array') ? v : ((v == null || v == '') ? [] : [ v ]);
}

// ── what is taken ────────────────────────────────────────────────────────

// Every pool address that instance `instance` may not have, as
// { 'a.b.c.d': why }. `all` is the store, `kernel` the kernel's view
// (io.read_kernel()).
function taken(uci, all, kernel, instance) {
	let out = {};
	let own_iface = _common.validate_instance(instance) ? _common.load_settings(uci, instance).interface : null;
	// The addresses the instance itself holds: its allocation and what its
	// interface carries. On its own device they are its own.
	let own_addr = {};
	let mine = (type(all) == 'object' && type(all[instance]) == 'object') ? all[instance].alloc : null;
	if (type(mine) == 'object' && type(mine.v4) == 'string')
		own_addr[mine.v4] = true;
	if (own_iface != null)
		for (let a in as_list(uci.get('network', own_iface, 'addresses'))) {
			let p = prefix_of(a, 32);
			if (p && p.len == 32)
				own_addr[split(a, '/')[0]] = true;
		}
	let base = v4num(POOL.prefix + '0');
	let mark = function(p, why) {
		if (p == null)
			return;
		for (let i = POOL.first; i <= POOL.last; i++) {
			let a = POOL.prefix + i;
			if (out[a] == null && covers(p, base + i))
				out[a] = why;
		}
	};

	// Other instances' allocations, in any state.
	for (let n, rec in (all || {})) {
		if (n == instance || type(rec) != 'object' || type(rec.alloc) != 'object')
			continue;
		let p = prefix_of(rec.alloc.v4, 32);
		if (p)
			mark({ net: p.net, len: 32 }, 'allocated to ' + n);
	}

	// Addresses on devices, with their connected prefixes; the instance's own
	// device is its own.
	for (let d in (kernel.addrs || [])) {
		if (type(d) != 'object' || (own_iface != null && d.ifname == own_iface))
			continue;
		for (let ai in (d.addr_info || [])) {
			if (type(ai) != 'object')
				continue;
			let p = prefix_of(ai.local, 32);
			if (p == null || (ai.family != 'inet' && ai.family != 'inet6'))
				continue;
			if (ai.family == 'inet6') {
				// Only an IPv4-mapped address names an IPv4 one.
				if (index(ai.local, '::ffff:') != 0)
					continue;
				mark({ net: p.net, len: 32 }, 'assigned on ' + d.ifname);
				continue;
			}
			mark({ net: p.net, len: 32 }, 'assigned on ' + d.ifname);
			// The connected network counts at any prefix length.
			let len = (type(ai.prefixlen) == 'int' && ai.prefixlen >= 0 && ai.prefixlen <= 32) ? ai.prefixlen : 32;
			mark({ net: p.net, len: len }, 'connected on ' + d.ifname);
		}
	}

	// Routes of prefix length 2 or more, in any table. Default routes and
	// split defaults carry traffic and claim no address space; that is also
	// all burrow's own routes are (the floor, a tunnel's default route), so
	// nothing is excused by its table or its device. The one exception is
	// the instance's own address on its own device (the kernel's local route
	// for it).
	for (let r in (kernel.routes || [])) {
		if (type(r) != 'object' || r.dst == 'default')
			continue;
		let p = prefix_of(r.dst, 32);
		if (p != null && p.len == 32 && own_iface != null && r.dev == own_iface && own_addr[r.dst])
			continue;
		if (p != null && p.len >= 2)
			mark(p, 'routed (' + r.dst + ')');
	}

	// The configuration's addresses and static routes, except the instance's
	// own interface and the routes the package stamped.
	uci.foreach('network', 'interface', function(sec) {
		if (own_iface != null && sec['.name'] == own_iface)
			return;
		let mlen = mask_len(sec.netmask);
		// A configured address claims its whole network, at any length.
		for (let a in as_list(sec.ipaddr)) {
			let p = prefix_of(a, (mlen != null) ? mlen : 32);
			if (p) {
				mark({ net: p.net, len: 32 }, 'configured on ' + sec['.name']);
				mark(p, 'configured on ' + sec['.name']);
			}
		}
		for (let a in as_list(sec.addresses)) {
			let p = prefix_of(a, 32);
			if (p) {
				mark({ net: p.net, len: 32 }, 'configured on ' + sec['.name']);
				mark(p, 'configured on ' + sec['.name']);
			}
		}
	});
	uci.foreach('network', 'route', function(sec) {
		if (sec.burrow_managed == '1')
			return;
		let mlen = mask_len(sec.netmask);
		let p = prefix_of(sec.target, (mlen != null) ? mlen : 32);
		if (p != null && p.len >= 2)
			mark(p, 'a static route (' + sec.target + ')');
	});
	return out;
}

// The lowest free address for `instance`: { v4 } or { error }.
function pick(uci, all, kernel, instance) {
	let t = taken(uci, all, kernel, instance);
	for (let i = POOL.first; i <= POOL.last; i++)
		if (t[POOL.prefix + i] == null)
			return { v4: POOL.prefix + i };
	return { error: EXHAUSTED };
}

// ── owners ───────────────────────────────────────────────────────────────

function owner_alive(owner) {
	if (type(owner) != 'object' || type(owner.pid) != 'int')
		return false;
	let boot = io.boot_id();
	// Without a boot id nothing can be told apart: keep the reservation
	// rather than hand its address out twice.
	if (boot == null)
		return true;
	if (owner.boot_id != boot)
		return false;
	let st = io.starttime(owner.pid);
	return st != null && st === owner.starttime;
}

function stale(rec) {
	return type(rec) == 'object' && type(rec.alloc) == 'object' && rec.alloc.state == 'reserved' &&
		!owner_alive(rec.alloc.owner);
}

// Remove the allocation of `all[n]`, and the record with it when it holds
// nothing else.
function unset(all, n) {
	if (type(all[n]) != 'object')
		return;
	if (type(all[n].registration) != 'object')
		delete all[n];
	else
		delete all[n].alloc;
}

// A random reservation id, or null when the kernel's randomness cannot be
// read (nothing is reserved then).
function new_token() {
	let raw = readfile('/dev/urandom', 12);
	if (raw == null || length(raw) != 12)
		return null;
	let out = '';
	for (let i = 0; i < length(raw); i++)
		out += sprintf('%02x', ord(raw, i));
	return out;
}

// ── the protocol ─────────────────────────────────────────────────────────

// Reserve an address for `instance`: { v4, token } or { error }. An
// allocation the instance already has is taken up again (a reservation
// under its own token, now owned by this process) as long as nothing else
// has come to use its address; reservations whose owner is gone are
// released first.
function reserve(uci, instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return { error: 'invalid instance name' };
	let kernel = io.read_kernel();
	if (kernel == null)
		return { error: 'the router\'s addresses and routes could not be read' };
	let me = io.self();
	let owner = { boot_id: io.boot_id(), pid: me.pid, starttime: me.starttime };
	let out = null;
	let wrote = R.update(function(all) {
		for (let k, rec in all)
			if (k != n && stale(rec)) {
				_common.log(sprintf('released the tunnel address %s reserved for %s: its owner is gone',
					rec.alloc.v4, k));
				unset(all, k);
			}
		let t = taken(uci, all, kernel, n);
		let mine = (type(all[n]) == 'object') ? all[n].alloc : null;
		if (type(mine) == 'object' && type(mine.v4) == 'string' && t[mine.v4] == null) {
			if (mine.state == 'reserved')
				mine.owner = owner;
			out = { v4: mine.v4, token: mine.token, state: mine.state };
			return;
		}
		if (type(mine) == 'object')
			unset(all, n);
		let p = pick(uci, all, kernel, n);
		if (p.error) {
			out = p;
			return;
		}
		let token = new_token();
		if (token == null) {
			out = { error: 'no random reservation id could be made' };
			return;
		}
		let alloc = { v4: p.v4, state: 'reserved', token: token, owner: owner, at: time() };
		if (type(all[n]) == 'object')
			all[n].alloc = alloc;
		else
			all[n] = { registration: null, alloc: alloc };
		out = { v4: alloc.v4, token: alloc.token, state: alloc.state };
	});
	if (!wrote)
		return { error: 'the registration store could not be written' };
	return out || { error: 'the registration store could not be read' };
}

// The reservation `token` of `instance` becomes active. Bool.
function activate(instance, token) {
	let n = _common.validate_instance(instance);
	if (!n || type(token) != 'string')
		return false;
	let done = false;
	let wrote = R.update(function(all) {
		let a = (type(all[n]) == 'object') ? all[n].alloc : null;
		if (type(a) == 'object' && a.token === token) {
			a.state = 'active';
			delete a.owner;
			done = true;
		}
	});
	return wrote && done;
}

// Release the allocation `token` of `instance` (compare and swap on the
// token: a newer allocation stays). Bool: false also when the store could
// not be written, and the reservation then stays.
function release(instance, token) {
	let n = _common.validate_instance(instance);
	if (!n || type(token) != 'string')
		return false;
	let done = false;
	let wrote = R.update(function(all) {
		let a = (type(all[n]) == 'object') ? all[n].alloc : null;
		if (type(a) == 'object' && a.token === token) {
			unset(all, n);
			done = true;
		}
	});
	return wrote && done;
}

// Release whatever allocation `instance` has (deletion, a change to a
// WireGuard account). Bool.
function drop(instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return false;
	let rec = R.all()[n];
	if (type(rec) != 'object' || rec.alloc == null)
		return true;
	return R.update(function(all) {
		if (type(all[n]) == 'object' && all[n].alloc != null)
			unset(all, n);
	});
}

// Release every reservation whose owner is gone (the tick). Returns how
// many were released. The store is written only when there is one: the
// tick runs this every half minute, on flash.
function reap() {
	let any = false;
	for (let k, rec in (R.all() || {}))
		if (stale(rec))
			any = true;
	if (!any)
		return 0;
	let count = 0;
	let wrote = R.update(function(all) {
		for (let k, rec in all)
			if (stale(rec)) {
				unset(all, k);
				count++;
			}
	});
	return wrote ? count : 0;
}

// The allocation of `instance`: { v4, state, token } or null.
function of(instance) {
	let n = _common.validate_instance(instance);
	let rec = n ? R.all()[n] : null;
	return (type(rec) == 'object' && type(rec.alloc) == 'object') ? rec.alloc : null;
}

return {
	POOL, EXHAUSTED, io,
	taken, pick, owner_alive, reserve, activate, release, drop, reap, of
};
