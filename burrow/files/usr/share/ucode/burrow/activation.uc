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
//      set), and the entry names no device, so the kernel is asked where
//      it routes each direction of the entry (`ip route get`, with the
//      entry's protocol, ports and mark, from the device the set puts its
//      source behind; every lookup of a look in one `ip -batch`): the
//      entry is left out only when both of its ends are in the set and
//      every answer leaves through a device whose element holds the
//      destination. The answer follows the kernel's own routing rules (a
//      rule of the owner's, a table of its own, a mark), so a flow to an
//      address inside a local prefix that the routing sends elsewhere is
//      drained. It is the routing as it is now, though, and an entry
//      offloaded before the guard keeps the path it was given before
//      burrow's own routing of the claimed device was there: until fw4's
//      flowtable has been re-created, a direction from a claimed device
//      must also leave by the main table's choice through such a device,
//      and no routing rule may have decided it that the answer does not
//      show: one behind burrow's steering rule of the device (it wins now)
//      and ahead of main, or one ahead of it by a mark or the TOS (the
//      lookups carry neither a mark the firewall puts on each packet nor
//      the TOS). After that, the kernel's answer alone (an entry offloaded
//      again was routed by it, through the guard). A lookup the kernel
//      refuses counts the entry; answers, a main table or rules that
//      cannot be read are a refusal with nothing reloaded.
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

import { readfile, unlink, access, open, lsdir } from 'fs';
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
	// `ip -j -force -batch` over `text` (one command a line, written to a
	// file of its own in the run directory): { stdout, stderr }, or null
	// when it cannot be run. Its exit code says only that a command failed.
	ip_batch: function(text) {
		// A look killed while `ip` ran leaves its two files behind: the
		// next look removes those older than a minute (their name carries
		// the time they were made), not one a look running now may hold.
		let now = time();
		for (let f in (lsdir(PUB.TUNNEL_DIR) || [])) {
			let m = match(f, /^activation-routes\.([0-9]+)\.[0-9]+(\.err)?$/);
			if (m && int(m[1]) < now - 60)
				unlink(PUB.TUNNEL_DIR + '/' + f);
		}
		let base = null, fh = null, eh = null;
		for (let n = 0; n < 100 && !fh; n++) {
			base = sprintf('%s/activation-routes.%d.%d', PUB.TUNNEL_DIR, now, n);
			fh = open(base, 'wx', 0600);
		}
		if (!fh)
			return null;
		eh = open(base + '.err', 'wx', 0600);
		if (!eh) {
			fh.close();
			unlink(base);
			return null;
		}
		eh.close();
		let w = fh.write(text);
		fh.close();
		let r = (w === length(text)) ?
			_common.run([ 'sh', '-c', 'ip -j -force -batch "$1" 2>"$1.err"', 'sh', base ]) : null;
		let err = readfile(base + '.err');
		unlink(base);
		unlink(base + '.err');
		return (r != null && err != null) ? { stdout: r.stdout, stderr: err } : null;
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

// IPv4 address bytes `w` cut to their first `len` bits, as a key.
function masked_key(w, len) {
	let out = [], left = len;
	for (let i = 0; i < 4; i++, left -= 8)
		push(out, w[i] & ((left >= 8) ? 0xff : ((left > 0) ? ((0xff << (8 - left)) & 0xff) : 0)));
	return len + ':' + join('.', out);
}

// The main table's IPv4 routes, read and indexed once for a look: { at,
// seen }, `at` keyed by prefix (masked_key), each route { metric, devs,
// unicast }; { bad: true } when one of them cannot be read (then it admits
// nothing); null when the table cannot be read. `seen` keeps main_admits'
// answers by address.
function main_routes() {
	let routes = io.ip_json([ '-4', 'route', 'show', 'table', 'main' ]);
	if (type(routes) != 'array')
		return null;
	let at = {};
	for (let q in routes) {
		let e = (type(q) == 'object') ? route_dst(q.dst, 32) : null;
		if (e == null)
			return { bad: true };
		let p = (e == 'default') ? [ [ 0, 0, 0, 0 ], 0 ] : e;
		let devs = [];
		if (q.dev != null)
			push(devs, q.dev);
		for (let n in ((type(q.nexthops) == 'array') ? q.nexthops : []))
			push(devs, (type(n) == 'object') ? n.dev : null);
		let k = masked_key(p[0], p[1]);
		at[k] = at[k] || [];
		push(at[k], { metric: (type(q.metric) == 'int') ? q.metric : 0, devs: devs,
			unicast: q.type == null || q.type == 'unicast' });
	}
	return { at: at, seen: {} };
}

// Whether the main table's choice for IPv4 address `a` (its longest match,
// the lowest metric among those; all of them when they tie) leaves only
// through devices of `devs`, by `main` (main_routes). No match, a route
// that sends nowhere or on, or a table that could not be read: not.
function main_admits(a, devs, main) {
	if (type(main) != 'object' || main.bad)
		return false;
	let key = a + '|' + join(',', devs);
	if (main.seen[key] != null)
		return main.seen[key];
	let w = ip_bytes(a), best = null;
	for (let len = 32; w && length(w) == 4 && len >= 0 && best == null; len--)
		best = main.at[masked_key(w, len)];
	let ok = best != null;
	if (ok) {
		let low = best[0].metric;
		for (let r in best)
			if (r.metric < low)
				low = r.metric;
		for (let r in best)
			if (r.metric == low && (!r.unicast || !length(r.devs) || length(filter(r.devs, (d) => index(devs, d) < 0))))
				ok = false;
	}
	main.seen[key] = ok;
	return ok;
}

// The IPv4 routing rules, in the kernel's order, as `ip -j rule` lists
// them, read once for a look: { rules, cand }, `cand` keeping the rules
// that could decide each claimed device's packets (rules_unseen); null when
// they cannot be read.
function rule_list() {
	let rules = io.ip_json([ '-4', 'rule' ]);
	if (type(rules) != 'array')
		return null;
	for (let r in rules)
		if (type(r) != 'object')
			return null;
	return { rules: rules, cand: {}, seen: {} };
}

// Whether `r` is burrow's own steering rule of device `dev`: `iif <dev>
// lookup <table> priority 20000`, nothing else.
function steering_rule(r, dev) {
	if (r.iif !== dev || r.priority !== 20000 || r.table == null || r.action != null || r.goto != null ||
	    ('not' in r))
		return false;
	for (let k in keys(r))
		if (index([ 'priority', 'src', 'iif', 'table', 'protocol' ], k) < 0)
			return false;
	return r.src == null || r.src == 'all';
}

// A rule's `from` or `to` as ip lists it (`p`, and its length `len`): null
// when it has none (it holds every address), 'bad' when it cannot be read
// (it may hold any), else [ bytes, len ].
function rule_prefix(p, len) {
	if (p == null || p == 'all')
		return null;
	let w = ip_bytes(p);
	if (!w || length(w) != 4 || (len != null && (type(len) != 'int' || len < 0 || len > 32)))
		return 'bad';
	return [ w, (len != null) ? len : 32 ];
}

// Whether `r` is the kernel's main rule: the main table looked up for every
// packet, `from all lookup main`, nothing else. It is known by its shape,
// not by its number, which an owner may change.
function main_rule(r) {
	if (r.table != 'main' && r.table != '254')
		return false;
	for (let k in keys(r))
		if (index([ 'priority', 'src', 'table', 'protocol' ], k) < 0)
			return false;
	return r.src == null || r.src == 'all';
}

// The rules that could have decided the packets entering from claimed
// device `dev` before burrow's routing of it was there, without the
// kernel's answer showing it now (`rl`, rule_list): ahead of the kernel's
// main rule, not the local or main table, not one that only refuses, not
// bound to another ingress or to an egress unless negated (the kernel
// inverts the whole match: `not iif lo` holds every forwarded packet, `not
// oif X` too, as a forwarded packet has no egress when the rules are
// walked); and either behind burrow's steering rule of `dev` (it wins now,
// so the answer is its table's), or ahead of it selecting by something the
// lookups do not carry: a mark the firewall may put on each packet, or the
// TOS. Their `from` and `to` are left for rules_unseen.
function unseen_candidates(rl, dev) {
	if (rl.cand[dev] != null)
		return rl.cand[dev];
	let steer = -1;
	for (let i = 0; i < length(rl.rules); i++)
		if (steering_rule(rl.rules[i], dev)) {
			steer = i;
			break;
		}
	let out = [];
	for (let i = 0; i < length(rl.rules); i++) {
		let r = rl.rules[i];
		if (main_rule(r))
			break;
		if (i == steer || r.table == 'local' || r.table == 'main' || r.table == '254' || r.table == '255' ||
		    index([ 'prohibit', 'unreachable', 'blackhole' ], r.action) >= 0 ||
		    (!('not' in r) && ((r.iif != null && r.iif !== dev) || r.oif != null)))
			continue;
		let unseen = r.fwmark != null || r.tos != null || r.dsfield != null || r.dscp != null;
		if ((steer >= 0 && i > steer) || unseen)
			push(out, { any: ('not' in r), src: rule_prefix(r.src, r.srclen), dst: rule_prefix(r.dst, r.dstlen) });
	}
	rl.cand[dev] = out;
	return out;
}

// Whether a rule of unseen_candidates could have decided the packets from
// IPv4 address `src` to `dst` that enter from `dev`: its `from` and `to`, when
// it has them, hold them (a negated rule, or one whose prefix cannot be
// read, always may).
function rules_unseen(rl, dev, src, dst) {
	let cand = unseen_candidates(rl, dev);
	if (!length(cand))
		return false;
	let key = dev + '|' + src + '|' + dst;
	if (rl.seen[key] != null)
		return rl.seen[key];
	let holds = (addr, p) => p == null || p == 'bad' || in_prefix(addr, p);
	let found = false;
	for (let r in cand)
		if (r.any || (holds(src, r.src) && holds(dst, r.dst))) {
			found = true;
			break;
		}
	rl.seen[key] = found;
	return found;
}

// The local networks the guard in the kernel lets a claimed device forward
// to and from, as it admits them: by device and address together
// (`iifname . ip saddr` and `oifname . ip daddr` in its set
// protect_local4): { elements, claimed }, IPv4 only, each element
// [ bytes, len, dev ]; `claimed`, the devices of `claims`. Null when the
// table cannot be read. An element whose device name could not be handed
// to `ip` as one word is left out: it admits nothing here.
function guard_locals(claims) {
	let t = io.nft([ 'list', 'table', 'inet', 'burrow' ]);
	if (t.code != 0)
		return null;
	let text = set_text(t.stdout || '', 'protect_local4');
	let out = [];
	for (let m in ((text != null) ? (match(text, /"([^"]+)" \. ([0-9.]+)(\/([0-9]+))?/g) || []) : [])) {
		let w = ip_bytes(m[2]);
		let len = (m[4] != null) ? int(m[4]) : 32;
		if (w && length(w) == 4 && len >= 0 && len <= 32 && match(m[1], /^[A-Za-z0-9_.@:+-]+$/))
			push(out, [ w, len, m[1] ]);
	}
	return { elements: out, claimed: map(claims || [], (c) => c.dev) };
}

// The devices of the elements of `locals` (guard_locals) that hold IPv4
// address `a`: of all of them, or of the longest only (`longest`), the
// device the address lives behind as far as the set can tell.
function holders(a, locals, longest) {
	let best = -1, out = [];
	for (let p in ((type(locals) == 'object' && type(locals.elements) == 'array') ? locals.elements : [])) {
		if (!in_prefix(a, p))
			continue;
		if (longest && p[1] > best) {
			best = p[1];
			out = [];
		}
		if ((!longest || p[1] == best) && index(out, p[2]) < 0)
			push(out, p[2]);
	}
	return out;
}

// The kernel's answers to the route lookups `queries` (each { dst, from,
// iif, mark, proto, sport, dport }), asked in one `ip -batch`: for each,
// the answer of `ip -j route get` (an object), or null when the kernel
// refused that lookup (no route, a route that sends nowhere, a prohibit
// rule). A string says why the answers cannot be read; then none is. `ip`
// prints one answer a line for each lookup that succeeds, in order, and
// names each one that fails by its line in the batch; an answer that is
// not of the lookup it stands for is not read either.
function route_answers(queries) {
	if (!length(queries))
		return [];
	let why = 'the kernel\'s routes for the offloaded flows cannot be read, so the flows the guard admits cannot be told ' +
		'apart';
	let lines = [];
	for (let q in queries) {
		let l = sprintf('route get %s from %s iif %s mark 0x%x', q.dst, q.from, q.iif, q.mark);
		if (q.proto != null)
			l += ' ipproto ' + q.proto + ((q.sport != null) ? sprintf(' sport %d dport %d', q.sport, q.dport) : '');
		push(lines, l);
	}
	let r = io.ip_batch(join('\n', lines) + '\n');
	if (type(r) != 'object' || type(r.stdout) != 'string' || type(r.stderr) != 'string')
		return why;
	let failed = {};
	for (let l in split(r.stderr, '\n')) {
		let m = match(l, /^Command failed .*:([0-9]+)$/);
		if (m)
			failed[m[1]] = true;
	}
	let said = filter(split(r.stdout, '\n'), (l) => length(trim(l)) > 0);
	let out = [], k = 0;
	for (let i = 0; i < length(queries); i++) {
		if (failed['' + (i + 1)]) {
			push(out, null);
			continue;
		}
		if (k >= length(said))
			return why;
		let a = null;
		try { a = json(said[k++]); } catch (e) { return why; }
		let q = queries[i];
		if (type(a) != 'array' || length(a) != 1 || type(a[0]) != 'object' || a[0].dst !== q.dst ||
		    a[0].from !== q.from || a[0].iif !== q.iif)
			return why;
		push(out, a[0]);
	}
	return (k == length(said)) ? out : why;
}

// An offloaded IPv4 entry of conntrack line `line` that the guard may
// admit, as the forward hook sees its two directions: { a, b, near, a_all,
// b_all, proto, a_port, b_port, marks }, or null when it may not (an end
// that no element holds). `a` is the original source and `b` the reply's
// source (the original destination after the destination NAT); the reply
// is routed to `a` (its destination NAT undone before routing). `near`,
// the devices `a` lives behind (the longest elements that hold it): the
// ingress its packets are routed from. The marks: none, and the entry's
// when it has one (whether something restores it onto the packets cannot
// be told). The ports, of TCP and UDP only, as the routing sees them.
function exempt_entry(line, locals) {
	let found = match(line, /(src|dst)=([0-9.]+)/g) || [];
	let srcs = map(filter(found, (m) => m[1] == 'src'), (m) => m[2]);
	if (length(srcs) != 2)
		return null;
	let a = ip_bytes(srcs[0]), b = ip_bytes(srcs[1]);
	if (!a || !b || length(a) != 4 || length(b) != 4)
		return null;
	a = arrtoip(a);
	b = arrtoip(b);
	let e = { a: a, b: b, near: holders(a, locals, true), a_all: holders(a, locals, false),
		b_all: holders(b, locals, false), proto: null, marks: [ 0 ] };
	if (!length(e.near) || !length(e.b_all))
		return null;
	let p = match(line, /^ipv4[ \t]+[0-9]+[ \t]+([a-z]+)[ \t]/);
	let sports = match(line, /sport=([0-9]+)/g) || [], dports = match(line, /dport=([0-9]+)/g) || [];
	if (p && (p[1] == 'tcp' || p[1] == 'udp') && length(sports) == 2 && length(dports) == 2) {
		e.proto = p[1];
		e.a_port = int(sports[0][1]);
		e.b_port = int(sports[1][1]);
	}
	let mk = match(line, /[ \t]mark=([0-9]+)([ \t]|$)/);
	if (mk && int(mk[1]) != 0)
		push(e.marks, int(mk[1]));
	return e;
}

// The route lookups that tell whether the guard admits entry `e`
// (exempt_entry), each { q, dir, dev } with dir 'out' (a's packets,
// from each device of `near`) or 'back' (b's, from each device that
// holds b).
function entry_lookups(e) {
	let out = [];
	for (let mark in e.marks) {
		for (let dev in e.near)
			push(out, { dir: 'out', dev: dev, q: { dst: e.b, from: e.a, iif: dev, mark: mark, proto: e.proto,
				sport: e.a_port, dport: e.b_port } });
		for (let dev in e.b_all)
			push(out, { dir: 'back', dev: dev, q: { dst: e.a, from: e.b, iif: dev, mark: mark, proto: e.proto,
				sport: e.b_port, dport: e.a_port } });
	}
	return out;
}

// Whether the kernel's answers admit entry `e` as the guard does: every
// answer for a's packets leaves through a device whose element holds b, and
// every answer for b's packets, from the devices the first answers lead to,
// leaves through a device whose element holds a. `answer(l)` is the
// kernel's answer to lookup `l`, or null.
//
// The kernel answers for the routing as it is now, and an entry offloaded
// before the guard keeps the path it was given then, before burrow's own
// routing of the claimed device (its steering rule and table) was there.
// Until fw4's flowtable has been re-created (`locals.before`; `locals.main`,
// the main table's routes; `locals.rules`, the routing rules), a direction
// from a claimed device must also leave by the main table's choice through
// such a device (main_admits), and no rule may have decided it that the
// answer does not show (rules_unseen: one behind burrow's steering rule,
// or one ahead of it by a mark or the TOS): the path the claimed network
// had without burrow. Once it has been, an entry offloaded again was routed
// as the kernel answers, and passed the guard.
function entry_admitted(e, lookups, answer, locals) {
	let before = type(locals) == 'object' && locals.before === true;
	let claimed = (type(locals) == 'object' && type(locals.claimed) == 'array') ? locals.claimed : [];
	let main_ok = (src, dst, dev, devs) => main_admits(dst, devs, locals.main) &&
		!rules_unseen(locals.rules, dev, src, dst);
	let unicast = (x) => type(x) == 'object' && (x.type == null || x.type == 'unicast') && type(x.dev) == 'string';
	let far = [];
	for (let l in lookups) {
		if (l.dir != 'out')
			continue;
		let x = answer(l);
		if (!unicast(x) || index(e.b_all, x.dev) < 0)
			return false;
		if (before && index(claimed, l.dev) >= 0 && !main_ok(e.a, e.b, l.dev, e.b_all))
			return false;
		push(far, x.dev);
	}
	for (let l in lookups) {
		if (l.dir != 'back' || index(far, l.dev) < 0)
			continue;
		let x = answer(l);
		if (!unicast(x) || index(e.a_all, x.dev) < 0)
			return false;
		if (before && index(claimed, l.dev) >= 0 && !main_ok(e.b, e.a, l.dev, e.a_all))
			return false;
	}
	return true;
}

// Whether conntrack text `raw` holds an offloaded entry with an address in
// `prefixes` (as claim_prefixes gives them): true, false, null when there
// is no text, or a string why the kernel's routes for its entries cannot
// be read. An IPv4 entry whose two directions the guard admits (both ends
// held by its set, and the kernel routes each direction through a device
// whose element holds its destination: entry_admitted) is left out: the
// guard forwards it, so it is offloaded again after any reload, and it
// carries nothing out of the router. The kernel is asked once for the
// whole text, and only when every other entry of the claims would be left
// out.
function flagged_in(raw, prefixes, locals) {
	if (raw == null)
		return null;
	let asks = [];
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
		let e = (fam == 'v4') ? exempt_entry(line, locals) : null;
		if (e == null)
			return true;
		push(asks, [ e, entry_lookups(e) ]);
	}
	if (!length(asks))
		return false;
	let queries = [], at = {};
	for (let x in asks)
		for (let l in x[1]) {
			l.key = sprintf('%J', l.q);
			if (at[l.key] == null) {
				at[l.key] = length(queries);
				push(queries, l.q);
			}
		}
	let answers = route_answers(queries);
	if (type(answers) == 'string')
		return answers;
	if (type(locals) == 'object' && locals.before === true && locals.main == null) {
		locals.main = main_routes();
		if (locals.main == null)
			return 'the IPv4 routes of the main table cannot be read, so the paths of the offloaded flows cannot be ' +
				'told apart';
		locals.rules = rule_list();
		if (locals.rules == null)
			return 'the IPv4 routing rules cannot be read, so the paths of the offloaded flows cannot be told apart';
	}
	let answer = (l) => answers[at[l.key]];
	for (let x in asks)
		if (!entry_admitted(x[0], x[1], answer, locals))
			return true;
	return false;
}

// Whether conntrack still holds an offloaded entry of the claimed networks
// (flagged_in): true, false, null when the table cannot be read, or why the
// kernel's routes cannot be.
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
	let locals = guard_locals(claims);
	if (locals == null)
		return 'the guard table cannot be read, so the flows it admits cannot be told apart';
	let o = offloaded(prefixes, { ...locals, before: true });
	if (o == null)
		return 'conntrack cannot be read, so the offloaded flows cannot be told gone';
	if (type(o) == 'string')
		return o;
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
		if (type(o) == 'string')
			return o;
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

return { io, activate, reset_backoff, pending, guards_why, flowtable_handle, offloaded, flagged_in, route_answers,
	claim_prefixes, wall_text, PROHIBIT_PRIORITY, NEXT_TICK_MS };
