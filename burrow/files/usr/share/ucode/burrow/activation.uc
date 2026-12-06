// SPDX-License-Identifier: MIT
// The activation commit of a process instance's claims: the moment its
// protected networks become *protected*, may forward into their tunnel, and
// after which its engine may be admitted. Until then the publisher guards
// each claimed network and lets it forward to nothing but the router's
// local networks (protect_local4), not even its own tunnel (the tunnel's
// forward pairs are rendered for committed claims only), so no flow of the
// network out of the router can enter a fast path while it waits.
//
//   1. The guards are in the kernel: the table of the publication that
//      holds the claims (its epoch counter, burrow_epoch_<n>, is in the same
//      batch, so its presence proves the batch), each claimed device in its
//      guarded set, and netifd's prohibit rules (iif <dev> prohibit at
//      21000, IPv4 and IPv6).
//   2. Whether a drain is needed is read from the kernel, never from the
//      configuration: conntrack is read (a table that cannot be read is a
//      refusal, and nothing is reloaded); an entry flagged [OFFLOAD] or
//      [HW_OFFLOAD] with an address of a host of a claimed device needs
//      one. The hosts of a device are what the kernel routes through it, in
//      every table and both families: its connected prefixes, a subnet
//      behind a gateway on it, the host routes odhcpd's NDP relay installs
//      for the neighbours it learned (ndproxy_routing, on unless set off);
//      and, besides, the addresses and prefix assignments netifd lists for
//      the network. A route dump that fails, a default route through the
//      device, and IPv6 relayed with no host routes (a dhcp section of the
//      network with ra, dhcpv6 or ndp other than server or disabled, and
//      ndproxy_routing off; or a dhcp configuration that cannot be read
//      while the device proxies NDP) are refusals with nothing reloaded:
//      the hosts of the device cannot be told apart. With nothing of them
//      flagged, no reload: the commit follows (this is the case at every
//      boot). An IPv4 entry whose two ends (the original source and the
//      reply's source, as the forward hook sees them) the guard in the
//      kernel admits is not counted: fw4 offloads such a flow again right
//      after any reload while it sends, and it carries nothing out of the
//      router. The guard admits by device and address (its protect_local4
//      set), and the entry names no device, so an end is admitted only
//      when an element holds it, the main table's longest match for it
//      leaves through that element's device, and no route of any table as
//      long as the element or longer takes it to another device. A flow
//      to an address inside a local prefix that the routing sends
//      elsewhere is drained.
//   3. The drain: fw4's flowtable must be there (flowtables that cannot be
//      listed, or none of fw4's, is a refusal with nothing reloaded); fw4 is
//      reloaded, which re-creates its flowtable (a different handle proves
//      the object was replaced), then a completion barrier: no flagged entry
//      of a claimed network left (the kernel clears the flag only once the
//      entry's teardown, hardware included, has run). Bounded.
//   4. The commit: the publisher records activated_epoch and publishes, if
//      the claims and the table are still the ones checked.
//
// Anything not established leaves the claims not activated: the guards
// stay, the engine is not admitted, and the reconcile tries again. Every
// refused attempt is tried again at the next tick (held NEXT_TICK_MS, so
// never twice in one tick); what is rate-limited is the fw4 reload of
// step 3: 30 s after the first reloading failure, doubling with each
// reload, at most 10 min during the first hour of failures of one claim set
// and 60 min after it, so a cause that lasts costs about ten fw4 reloads in
// its first hour and one an hour after. A refusal that reloaded nothing
// (step 2, a cause a reload cannot change, or a reload not yet due) leaves
// the spacing as it is. The state is in the run directory, reset by a
// success, by another claim set, or by an explicit action of the user
// (reset_backoff), never by netifd's events. The reason, and the log,
// carry the fw4 reloads spent on the claim set and the wall-clock time of
// the next reload; the log is written once per reason, and on every
// reload. A commit the publisher refuses (step 4) is tried again at the
// next tick like the rest. A monotonic clock that does not answer holds
// every attempt back. The reasons name wall-clock times, not countdowns,
// so that they read the same on every tick.
//
// BURROW_CONNTRACK relocates /proc/net/nf_conntrack for the tests; nothing
// on a router sets it.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, unlink, access } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const _routing = require('burrow.routing');
const PUB = require('burrow.publish');

const PROHIBIT_PRIORITY = 21000;
const BARRIER_MS = 30000;
const STEP_MS = 200;
// The fw4 reloads of one claim set: 30 s after the first failed one,
// doubling, at most 10 min during the first hour and 60 min after it.
const BACKOFF_FIRST_MS = 30000;
const BACKOFF_MOST_MS = 600000;
const HOUR_MS = 3600000;
const BACKOFF_LATER_MS = 3600000;
// Any attempt that failed is tried again at the next tick of the daemon,
// not sooner: within a tick it is held back. Derived from the tick, so the
// two cannot drift apart.
const NEXT_TICK_MS = int(_common.TICK_MS * 5 / 6);

// The bytes of address `a`: 4 for IPv4, 16 for IPv6, or null.
function ip_bytes(a) {
	if (type(a) != 'string' || !_common.one_line(a) || !match(a, /^[0-9a-fA-F:.]+$/))
		return null;
	let w = iptoarr(a);
	return (type(w) == 'array' && (length(w) == 4 || length(w) == 16)) ? w : null;
}

// What a test may replace.
const io = {
	nft: function(args) { return _common.run([ 'nft', ...args ]); },
	ip_json: function(args) {
		let r = _common.run_ip([ '-j', ...args ]);
		if (r.code != 0)
			return null;
		try { return json(r.stdout || ''); } catch (e) { return null; }
	},
	// The dhcp sections of the configuration (odhcpd's), or null when the
	// configuration is there and cannot be read. No configuration at all is
	// no section: nothing relays by it.
	dhcp_sections: function() {
		let uci = cursor();
		let out = [];
		let r = uci.foreach('dhcp', 'dhcp', function(s) { push(out, s); });
		if (r == null && access('/etc/config/dhcp'))
			return null;
		return out;
	},
	// Whether the kernel proxies NDP on device `dev` (odhcpd's NDP relay
	// sets it): true, false, or null when that cannot be read.
	proxy_ndp: function(dev) {
		let v = readfile('/proc/sys/net/ipv6/conf/' + dev + '/proxy_ndp');
		if (v == null)
			return access('/proc/sys/net/ipv6/conf/' + dev) ? null : false;
		return trim(v) != '0';
	},
	wall: time,
	firewall_reload: function() { return _routing.reload_firewall().code == 0; },
	conntrack: function() { return readfile(getenv('BURROW_CONNTRACK') || '/proc/net/nf_conntrack'); },
	netifd_dump: function() { return _routing.netifd_dump(); },
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	sleep: function(ms) { sleep(ms); },
	barrier_ms: BARRIER_MS
};

function load_json(path) {
	let raw = readfile(path);
	if (raw == null)
		return null;
	try {
		let v = json(raw);
		return (type(v) == 'object') ? v : null;
	} catch (e) {
		return null;
	}
}

function devs(claims) {
	return join(',', sort(map(claims || [], (c) => c.dev)));
}

// The elements block of set `name` in `nft list table` output, or null.
function set_text(text, name) {
	let at = index(text, 'set ' + name + ' {');
	if (at < 0)
		return null;
	let rest = substr(text, at);
	let end = index(rest, '\n\t}');
	return (end >= 0) ? substr(rest, 0, end) : rest;
}

// Why the guards of `claims` (on tunnel `tun`, published at `epoch`) are
// not all in the kernel, or null when they are.
function guards_why(claims, tun, epoch) {
	if (type(epoch) != 'int' || epoch <= 0)
		return 'no publication holds the claims';
	if (io.nft([ 'list', 'counter', 'inet', 'burrow', 'burrow_epoch_' + epoch ]).code != 0)
		return 'the publication of epoch ' + epoch + ' is not in the kernel';
	let t = io.nft([ 'list', 'table', 'inet', 'burrow' ]);
	if (t.code != 0)
		return 'the guard table cannot be read';
	let guarded = set_text(t.stdout || '', 'protected_devs');
	for (let c in claims)
		if (guarded == null || index(guarded, sprintf('"%s"', c.dev)) < 0)
			return 'the guards of ' + c.dev + ' are not in the kernel';
	for (let fam in [ '-4', '-6' ]) {
		let rules = io.ip_json([ fam, 'rule' ]);
		if (type(rules) != 'array')
			return 'the routing rules cannot be read (' + fam + ')';
		for (let c in claims) {
			let found = false;
			for (let r in rules)
				if (type(r) == 'object' && r.iif === c.dev && r.priority === PROHIBIT_PRIORITY && r.action === 'prohibit')
					found = true;
			if (!found)
				return sprintf('the %s prohibit rule of %s is not in the kernel', (fam == '-4') ? 'IPv4' : 'IPv6', c.dev);
		}
	}
	return null;
}

// The handle of fw4's flowtable, or null when there is none or the
// flowtables cannot be listed.
function flowtable_handle() {
	let r = io.nft([ '-a', 'list', 'flowtables' ]);
	if (r.code != 0)
		return null;
	let in_fw4 = false;
	for (let line in split(r.stdout || '', '\n')) {
		if (match(line, /^table /))
			in_fw4 = (trim(line) == 'table inet fw4 {');
		let m = in_fw4 ? match(line, /^[ \t]*flowtable [A-Za-z0-9_]+ \{ # handle ([0-9]+)[ \t]*$/) : null;
		if (m)
			return int(m[1]);
	}
	return null;
}

// A route's destination as [ bytes, len ] of family `bits` (32 or 128),
// 'default' for a default route, or null when it cannot be read.
function route_dst(dst, bits) {
	if (dst == 'default')
		return 'default';
	if (type(dst) != 'string' || !_common.one_line(dst))
		return null;
	let m = match(dst, /^([0-9a-fA-F:.]+)(\/([0-9]+))?$/);
	let w = m ? ip_bytes(m[1]) : null;
	if (!w || length(w) * 8 != bits)
		return null;
	let len = (m[3] != null) ? int(m[3]) : bits;
	if (len < 0 || len > bits)
		return null;
	return (len == 0) ? 'default' : [ w, len ];
}

// Whether route `r` (one entry of `ip -j route show`) leaves through `dev`,
// itself or as one of its nexthops.
function route_via(r, dev) {
	if (r.dev === dev)
		return true;
	for (let n in ((type(r.nexthops) == 'array') ? r.nexthops : []))
		if (type(n) == 'object' && n.dev === dev)
			return true;
	return false;
}

// Why the IPv6 hosts of claim `c`'s network cannot be told from the
// kernel's routes, or null when they can. odhcpd relays IPv6 for a network
// with ra, dhcpv6 or ndp other than server or disabled (relay, and hybrid,
// which relays whenever the master does), and installs a host route for
// each neighbour it learns there unless ndproxy_routing is off (odhcpd
// takes only '0' and 'false' as off; anything but '1' and 'true' is taken
// as off here). A section is the network's by its interface option, or by
// its name when it has none.
function relay_why(c, sections) {
	if (sections == null) {
		let p = io.proxy_ndp(c.dev);
		return (p !== false) ? sprintf('the dhcp configuration cannot be read while %s %s NDP: IPv6 relay ' +
			'without known host routes, the network\'s IPv6 hosts cannot be told apart', c.dev,
			(p == null) ? 'may proxy' : 'proxies') : null;
	}
	for (let s in sections) {
		if (type(s) != 'object')
			continue;
		if (s.interface != null ? s.interface != c.net : s['.name'] != c.net)
			continue;
		let relays = false;
		for (let o in [ 'ra', 'dhcpv6', 'ndp' ])
			if (s[o] != null && s[o] != 'server' && s[o] != 'disabled')
				relays = true;
		let routing = s.ndproxy_routing;
		if (relays && routing != null && routing != '1' && routing != 'true')
			return sprintf('IPv6 relay without host routes on %s (ndproxy_routing off): the network\'s IPv6 ' +
				'hosts cannot be told apart', c.net);
	}
	return null;
}

// Whether address `addr` is in prefix `p` ([ bytes, len ], same family).
function in_prefix(addr, p) {
	let w = ip_bytes(addr);
	if (!w || length(w) != length(p[0]))
		return false;
	let left = p[1];
	for (let i = 0; i < length(w) && left > 0; i++) {
		let m = (left >= 8) ? 0xff : ((0xff << (8 - left)) & 0xff);
		if ((w[i] & m) != (p[0][i] & m))
			return false;
		left -= 8;
	}
	return true;
}

// Whether route `q` takes the addresses it covers away from device `dev`
// in its table: a unicast route that leaves through other devices only, or
// one that sends nowhere (blackhole, unreachable, prohibit). A throw route
// sends the lookup on, which may end at the device: it takes nothing away.
function elsewhere(q, dev) {
	if (index([ 'blackhole', 'unreachable', 'prohibit' ], q.type) >= 0)
		return true;
	if (q.type != null && q.type != 'unicast')
		return false;
	return !route_via(q, dev) && (q.dev != null || type(q.nexthops) == 'array');
}

// The hosts of the claimed devices: { v4, v6 }, each a list of [ bytes,
// len, except ] (`except`, when there, the longer prefixes within it that
// the kernel sends elsewhere), or { why } when they cannot be told apart.
// From the kernel's routes through each device (every table; its own
// entries, and multipath nexthops, matched here rather than by `ip route
// show dev`): an address is a host of the device when the longest match in
// that route's table leaves through it. Besides, the addresses and prefix
// assignments netifd's dump `data` lists for the claimed networks, less the
// longer prefixes within each that a route of any table sends elsewhere:
// within a route of the device they add no host that route does not (its
// own exceptions are those of its table, a subset of these); a prefix
// assignment no route names counts by itself.
// Local routes (the router's own addresses, which no forwarded flow
// carries), broadcast, multicast and anycast routes name no host; a route of length
// 0 or 1 through a device (a default route, or half of one) is refused.
function claim_prefixes(claims, data) {
	let v4 = [], v6 = [];
	// Per family, the routes read.
	let all = { [32]: [], [128]: [] };
	let add = function(out, list, bits, dev) {
		for (let a in ((type(list) == 'array') ? list : [])) {
			let w = (type(a) == 'object') ? ip_bytes(a.address) : null;
			if (!w || length(w) * 8 != bits || type(a.mask) != 'int' || a.mask < 0 || a.mask > bits)
				continue;
			let p = [ w, a.mask ];
			let except = [];
			for (let q in all[bits]) {
				if (type(q) != 'object' || !elsewhere(q, dev))
					continue;
				let e = route_dst(q.dst, bits);
				if (type(e) == 'array' && e[1] > p[1] && in_prefix(arrtoip(e[0]), p))
					push(except, e);
			}
			push(out, length(except) ? [ p[0], p[1], except ] : p);
		}
	};
	let sections = null, sections_read = false;
	for (let fam in [ [ '-4', 32, v4, 'IPv4' ], [ '-6', 128, v6, 'IPv6' ] ]) {
		let routes = io.ip_json([ fam[0], 'route', 'show', 'table', 'all' ]);
		if (type(routes) != 'array')
			return { why: 'the ' + fam[3] + ' routes cannot be read, so the hosts of the claimed devices cannot be told' };
		all[fam[1]] = routes;
		for (let c in claims)
			for (let r in routes) {
				if (type(r) != 'object' || !route_via(r, c.dev))
					continue;
				if (r.type != null && r.type != 'unicast')
					continue;
				let p = route_dst(r.dst, fam[1]);
				if (p == null)
					return { why: sprintf('a %s route through %s cannot be read (%J)', fam[3], c.dev, r.dst) };
				if (p == 'default' || p[1] <= 1)
					return { why: sprintf('a default %s route (%s) leaves through %s (table %s): the hosts behind ' +
						'it cannot be told apart', fam[3], r.dst, c.dev, r.table || 'main') };
				let except = [];
				for (let q in routes) {
					if (type(q) != 'object' || (q.table || 'main') != (r.table || 'main') || !elsewhere(q, c.dev))
						continue;
					let e = route_dst(q.dst, fam[1]);
					if (type(e) == 'array' && e[1] > p[1] && in_prefix(arrtoip(e[0]), p))
						push(except, e);
				}
				push(fam[2], length(except) ? [ p[0], p[1], except ] : p);
			}
	}
	for (let c in claims) {
		for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : [])) {
			if (type(ifc) != 'object' || ifc.interface != c.net)
				continue;
			add(v4, ifc['ipv4-address'], 32, c.dev);
			add(v6, ifc['ipv6-address'], 128, c.dev);
			add(v6, ifc['ipv6-prefix-assignment'], 128, c.dev);
		}
		if (!sections_read) {
			sections = io.dhcp_sections();
			sections_read = true;
		}
		let why = relay_why(c, sections);
		if (why != null)
			return { why: why };
	}
	return { v4: v4, v6: v6 };
}

// Whether route `q` may take an address it covers to a device other than
// `dev`: a route of any type with a device or a nexthop other than `dev`
// (or with neither), or one that sends nowhere or on (blackhole,
// unreachable, prohibit, throw). Stricter than elsewhere(): a route only
// partly through `dev` counts, and so does one of the router's own
// addresses on another device (no forwarded flow ends there, so it costs
// nothing).
function off_dev(q, dev) {
	if (index([ 'blackhole', 'unreachable', 'prohibit', 'throw' ], q.type) >= 0)
		return true;
	if (q.dev != null && q.dev !== dev)
		return true;
	let hops = (type(q.nexthops) == 'array') ? q.nexthops : [];
	for (let n in hops)
		if (type(n) != 'object' || n.dev !== dev)
			return true;
	return q.dev == null && !length(hops);
}

// The local networks the guard in the kernel lets a claimed device forward
// to and from, as it admits them: by device and address together
// (`iifname . ip saddr` and `oifname . ip daddr` in its set
// protect_local4): { elements, routes }, IPv4 only, each element
// [ bytes, len, dev, except ] where `except` are the routes as long as the
// element or longer, in any table, that may take a part of it to another
// device; routes, the kernel's IPv4 routes of every table. Null when the
// table cannot be read, { why } when the routes cannot. A route that
// cannot be read leaves no element: nothing is left out of the drain then.
function guard_locals() {
	let t = io.nft([ 'list', 'table', 'inet', 'burrow' ]);
	if (t.code != 0)
		return null;
	let routes = io.ip_json([ '-4', 'route', 'show', 'table', 'all' ]);
	if (type(routes) != 'array')
		return { why: 'the IPv4 routes cannot be read, so the flows the guard admits cannot be told apart' };
	let text = set_text(t.stdout || '', 'protect_local4');
	let out = [];
	for (let m in ((text != null) ? (match(text, /"([^"]+)" \. ([0-9.]+)(\/([0-9]+))?/g) || []) : [])) {
		let w = ip_bytes(m[2]);
		let len = (m[4] != null) ? int(m[4]) : 32;
		if (w && length(w) == 4 && len >= 0 && len <= 32)
			push(out, [ w, len, m[1], [] ]);
	}
	for (let q in routes) {
		let e = (type(q) == 'object') ? route_dst(q.dst, 32) : null;
		if (e == null)
			return { elements: [], routes: [] };
		if (e == 'default')
			continue;
		for (let p in out)
			if (e[1] >= p[1] && in_prefix(arrtoip(e[0]), p) && off_dev(q, p[2]))
				push(p[3], e);
	}
	return { elements: out, routes: routes };
}

// Whether the guard admits IPv4 address `a` as a local host, by
// `locals` (guard_locals): an element holds it, no route of any table as
// long as the element or longer takes it to another device, and the
// longest match of the main table leaves through the element's device
// only. Anything else is not admitted (the entry is drained).
function guard_admits(a, locals) {
	if (type(locals) != 'object' || type(locals.elements) != 'array')
		return false;
	let best = -1, via = [];
	for (let q in locals.routes) {
		if ((q.table || 'main') != 'main')
			continue;
		if (q.type != null && index([ 'unicast', 'blackhole', 'unreachable', 'prohibit', 'throw' ], q.type) < 0)
			continue;
		let e = route_dst(q.dst, 32);
		let len = (e == 'default') ? 0 : e[1];
		if (e != 'default' && !in_prefix(a, e))
			continue;
		if (len > best) {
			best = len;
			via = [ q ];
		}
		else if (len == best)
			push(via, q);
	}
	if (best < 0)
		return false;
	for (let p in locals.elements) {
		if (!in_prefix(a, p) || length(filter(p[3], (e) => in_prefix(a, e))))
			continue;
		if (!length(filter(via, (q) => off_dev(q, p[2]))))
			return true;
	}
	return false;
}

// Whether conntrack text `raw` holds an offloaded entry with an address in
// `prefixes` (as claim_prefixes gives them): true, false, or null when
// there is no text. An IPv4 entry whose two ends as the forward hook sees
// them (the original source and the reply's source, that is after the
// destination NAT) are both admitted by the guard (guard_admits) is left
// out: the guard forwards it, so it is offloaded again after any reload,
// and it carries nothing out of the router. An end inside a local prefix
// that the routing sends through another device is not admitted, as the
// guard does not admit it.
function flagged_in(raw, prefixes, locals) {
	if (raw == null)
		return null;
	for (let line in split(raw, '\n')) {
		if (index(line, '[OFFLOAD]') < 0 && index(line, '[HW_OFFLOAD]') < 0)
			continue;
		let fam = (substr(line, 0, 4) == 'ipv6') ? 'v6' : 'v4';
		let known = (type(prefixes) == 'object' && type(prefixes[fam]) == 'array') ? prefixes[fam] : [];
		let found = match(line, /(src|dst)=([0-9a-fA-F:.]+)/g) || [];
		let claimed = false;
		for (let m in found)
			for (let p in known)
				if (in_prefix(m[2], p) && !length(filter((type(p[2]) == 'array') ? p[2] : [], (e) => in_prefix(m[2], e))))
					claimed = true;
		if (!claimed)
			continue;
		let srcs = map(filter(found, (m) => m[1] == 'src'), (m) => m[2]);
		if (fam == 'v4' && length(srcs) == 2 && guard_admits(srcs[0], locals) && guard_admits(srcs[1], locals))
			continue;
		return true;
	}
	return false;
}

// Whether conntrack still holds an offloaded entry of the claimed networks
// (flagged_in): true, false, or null when the table cannot be read.
function offloaded(prefixes, locals) {
	return flagged_in(io.conntrack(), prefixes, locals);
}

// The drain: why the claims cannot be committed, or null when no offloaded
// entry of theirs is left. Reloads fw4 only when an entry of theirs is
// flagged, the rate limit lets it (`held`: why it does not, or null) and
// fw4's flowtable is there to re-create, and counts the reload in
// `reloads.n`.
function drain(claims, reloads, held) {
	let prefixes = claim_prefixes(claims, io.netifd_dump());
	if (prefixes.why != null)
		return prefixes.why;
	let locals = guard_locals();
	if (locals == null)
		return 'the guard table cannot be read, so the flows it admits cannot be told apart';
	if (locals.why != null)
		return locals.why;
	let o = offloaded(prefixes, locals);
	if (o == null)
		return 'conntrack cannot be read, so the offloaded flows cannot be told gone';
	if (o === false)
		return null;
	if (held != null)
		return held;
	let before = flowtable_handle();
	if (before == null)
		return 'offloaded flows of the claimed networks, and fw4\'s flowtable cannot be found to drain them';
	reloads.n++;
	if (!io.firewall_reload())
		return 'fw4 did not reload';
	let after = flowtable_handle();
	if (after == null)
		return 'fw4\'s flowtable cannot be found after the reload';
	if (after == before)
		return 'fw4\'s flowtable was not re-created (handle ' + before + ' unchanged)';
	let start = io.mono_ms(), left = io.barrier_ms, last = start, looks = 0;
	let most = int(io.barrier_ms / STEP_MS) + 2;
	for (;;) {
		o = offloaded(prefixes, locals);
		if (o == null)
			return 'conntrack cannot be read, so the offloaded flows cannot be told gone';
		if (o === false)
			return null;
		let t = io.mono_ms();
		if (type(t) != 'int' || type(last) != 'int')
			return 'the clock did not answer';
		if (t > last)
			left -= t - last;
		else
			looks++;
		last = t;
		if (left <= 0 || looks >= most)
			return 'offloaded flows of the claimed networks are still in conntrack';
		io.sleep(STEP_MS);
	}
}

// ── the rate limit ───────────────────────────────────────────────────────
// One file per instance in the publisher's run directory (tmpfs), for the
// claim set `claims` ("devs>tun"): { claims, failures, reloads, first_at,
// retry_at, drain_at, drain_wall, why, commit? }. On the monotonic clock in
// ms: retry_at, the next attempt of any kind (the next tick); drain_at, the
// next fw4 reload these claims may cost; first_at, the first failed attempt
// that reloaded fw4. drain_wall is drain_at in wall-clock seconds, for the
// reason only. reloads counts the fw4 reloads spent on this claim set; why
// is the last refusal; commit is set when that was a refused commit.
//
// A refusal that reloaded nothing costs nothing to try again, so it is
// tried at every tick: once its cause is gone the network is activated at
// the next one. Only the reloads are spaced out.
function backoff_path(name) {
	return PUB.TUNNEL_DIR + '/activation-' + name + '.json';
}

function backoff_of(name, key) {
	let b = load_json(backoff_path(name));
	if (b == null || b.claims !== key || type(b.failures) != 'int' || type(b.retry_at) != 'int')
		return null;
	return b;
}

// A wall-clock time for a reason: 'YYYY-MM-DD hh:mm:ss UTC'.
function wall_text(t) {
	let g = (type(t) == 'int') ? gmtime(t) : null;
	return g ? sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC', g.year, g.mon, g.mday, g.hour, g.min, g.sec) : 'unknown';
}

// Why a drain of claim set `b` may not reload fw4 at `now`, or null.
function drain_held(b, now) {
	if (b == null || type(b.drain_at) != 'int' || now >= b.drain_at)
		return null;
	return 'offloaded flows of the claimed networks wait for the next fw4 reload, not before ' +
		wall_text(b.drain_wall);
}

// Records attempt `now` of claim set `key` as failed: `b` is the record
// before it, `reloaded` the fw4 reloads it made, `commit` whether it was a
// refused commit (which keeps the failures, not adding to them). The next
// attempt is at the next tick; when this one reloaded fw4, the next reload
// waits 30 s doubling with each reload, at most 10 min during the first
// hour of reloads and 60 min after it. Returns the record.
function record_failure(name, key, b, now, reloaded, why, commit) {
	let t = io.mono_ms();
	let end = (type(t) == 'int') ? t : now;
	let w = io.wall();
	let rec = { claims: key, failures: ((b != null) ? b.failures : 0) + (commit ? 0 : 1),
		reloads: ((b != null && type(b.reloads) == 'int') ? b.reloads : 0) + reloaded,
		first_at: (b != null && type(b.first_at) == 'int') ? b.first_at : null,
		retry_at: end + NEXT_TICK_MS,
		drain_at: (b != null && type(b.drain_at) == 'int') ? b.drain_at : null,
		drain_wall: (b != null && type(b.drain_wall) == 'int') ? b.drain_wall : null, why: why };
	if (reloaded > 0) {
		if (rec.first_at == null)
			rec.first_at = end;
		let most = (end - rec.first_at >= HOUR_MS) ? BACKOFF_LATER_MS : BACKOFF_MOST_MS;
		let wait = BACKOFF_FIRST_MS;
		for (let i = 1; i < rec.reloads && wait < most; i++)
			wait *= 2;
		if (wait > most)
			wait = most;
		rec.drain_at = end + wait;
		rec.drain_wall = (type(w) == 'int') ? w + int((wait + 999) / 1000) : null;
	}
	if (commit)
		rec.commit = true;
	_common.atomic_write(backoff_path(name), sprintf('%J', rec), 0o600);
	return rec;
}

// What record `b` says of the reloads so far.
function spent(b) {
	return sprintf('fw4 reloaded %d times for these claims', (type(b.reloads) == 'int') ? b.reloads : 0);
}

// Why an attempt is held back by record `b` within the tick that failed.
function held_why(b) {
	if (b.commit === true)
		return sprintf('backed off until the next tick: the commit was refused (%s); %s', b.why, spent(b));
	return sprintf('backed off until the next tick after %d failed attempts, %s (the last: %s)', b.failures,
		spent(b), b.why);
}

// The record of instance `name`'s failed attempts for the claims pubstate
// holds now, or null (none, or not activated yet only because nothing was
// tried). For the status.
function pending(name) {
	if (!_common.validate_instance(name))
		return null;
	// None is told from a state that is unknown.
	let pb = PUB.pub_instance(name);
	let inst = pb.inst;
	if (pb.why != null || inst == null || type(inst.last_safe_claims) != 'array' || !_common.validate_interface(inst.tun))
		return null;
	return backoff_of(name, devs(inst.last_safe_claims) + '>' + inst.tun);
}

// Forgets instance `name`'s failed attempts: an explicit action of the user
// (apply, Connect) tries again at once.
function reset_backoff(name) {
	if (_common.validate_instance(name))
		unlink(backoff_path(name));
}

// Activates the claims of process instance `name`: { activated: true,
// epoch, publication? } or { activated: false, why }. Already activated is
// answered as it is. `publication` is what the commit's own publication
// answered. `opts.before_commit`, when given, is called just before the
// commit; a reason it returns refuses the commit (held to the next tick).
function activate(name, opts) {
	opts = opts || {};
	if (!_common.validate_instance(name))
		return { activated: false, why: 'not an instance' };
	let rd = PUB.read_pubstate();
	if (rd.state == 'unknown')
		return { activated: false, why: rd.why };
	let ps = rd.ps;
	let inst = (rd.state == 'valid') ? ps.instances[name] : null;
	if (inst == null)
		return { activated: false, why: 'the instance has no published state' };
	let claims = (type(inst.last_safe_claims) == 'array') ? inst.last_safe_claims : [];
	if (!length(claims))
		return { activated: false, why: 'the instance has no admitted claim' };
	let tun = _common.validate_interface(inst.tun);
	if (!tun)
		return { activated: false, why: 'the instance has no tunnel interface' };
	if (type(inst.activated_epoch) == 'int')
		return { activated: true, epoch: inst.activated_epoch };
	let key = devs(claims) + '>' + tun;
	let now = io.mono_ms();
	// Without the clock no rate can be kept: nothing is tried.
	if (type(now) != 'int')
		return { activated: false, why: 'backed off: the monotonic clock does not answer' };
	let b = backoff_of(name, key);
	if (b != null && now < b.retry_at)
		return { activated: false, why: held_why(b) };
	let why = guards_why(claims, tun, ps.epoch);
	if (why != null)
		return { activated: false, why: why };
	let reloads = { n: 0 };
	why = drain(claims, reloads, drain_held(b, now));
	if (why != null) {
		// Only an attempt that reloaded fw4 was a drain that failed.
		why = ((reloads.n > 0) ? 'offload drain failed (' : 'not drained, nothing reloaded (') + why + ')';
		let rec = record_failure(name, key, b, now, reloads.n, why, false);
		let text = sprintf('%s; next attempt at the next tick, %s', why, spent(rec));
		// A refusal that lasts is logged when it begins or changes, not at
		// every tick; every reload is.
		if (b == null || b.why != why || reloads.n > 0)
			_common.log(sprintf('%s: its protection is not activated: %s', name, text));
		return { activated: false, why: text };
	}
	let cut = (type(opts.before_commit) == 'function') ? opts.before_commit() : null;
	let r = (cut != null) ? { ok: false, why: cut } : PUB.commit_activation(name, claims, tun, ps.epoch);
	if (r.ok) {
		unlink(backoff_path(name));
		return { activated: true, epoch: ps.epoch, publication: r.publication };
	}
	// The commit was refused (the claims or the publication changed
	// meanwhile): the commit itself reloads nothing, and the next tick tries
	// again; the failures so far are kept, not added to.
	let rec = record_failure(name, key, b, now, reloads.n, r.why, true);
	return { activated: false, why: sprintf('%s; next attempt at the next tick, %s', r.why, spent(rec)) };
}

return { io, activate, reset_backoff, pending, guards_why, flowtable_handle, offloaded, flagged_in, claim_prefixes, wall_text,
	PROHIBIT_PRIORITY, NEXT_TICK_MS };
