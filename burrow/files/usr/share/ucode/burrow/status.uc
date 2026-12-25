// SPDX-License-Identifier: MIT
// Runtime status for the UI/RPC. Combines UCI config, netifd (ubus)
// interface state, the WireGuard handshake age and the credential state
// (the provider's session_status, the key registration's expiry). Never
// returns any secret.

'use strict';

import { connect } from 'ubus';
import { readfile } from 'fs';
const _common = require('burrow.common');
const load_settings = _common.load_settings,
      run = _common.run;
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _routing = require('burrow.routing');
const _tunnel = require('burrow.tunnel');
const _file = require('burrow.cachefile');
const _select = require('burrow.select');
const ipv6_state = _routing.ipv6_state,
      detect_routing = _routing.detect;

// Newest WireGuard handshake age in seconds for device `dev`, or null.
function handshake_age(dev) {
	let res = run([ 'wg', 'show', dev, 'latest-handshakes' ]);
	if (res.code != 0)
		return null;
	let best = 0;
	for (let line in split(trim(res.stdout || ''), '\n')) {
		let parts = split(line, '\t');
		if (length(parts) >= 2) {
			let ts = int(parts[1]);
			if (ts > best)
				best = ts;
		}
	}
	if (best == 0)
		return null;
	let age = time() - best;
	return age < 0 ? 0 : age;
}

const find_peer = _tunnel.section;

// The session of the instance's provider, as the provider reports it
// (session_status is local by contract: the UI polls this). No token is ever
// returned. An instance whose provider cannot be loaded has no session to
// report and says why.
function session_info(uci, res) {
	if (!res.ok)
		return { logged_in: false, action: res.action || 'set_account', error: res.error };
	let st = _instance.call(res.provider, 'session_status', { uci: uci, scope: res.s.scope }, []);
	if (type(st) != 'object' || type(st.logged_in) != 'bool')
		return { logged_in: false, action: 'login', error: 'the provider reported no session state' };
	let out = { logged_in: st.logged_in, action: st.logged_in ? null : (st.action || 'login') };
	if (st.expires_at != null)
		out.expires_at = st.expires_at;
	if (st.account != null)
		out.account = st.account;
	return out;
}

// The instance's key registration, as the core stored it. Its expiry is the
// real deadline: a dead session only blocks API calls, while an expired
// registration means the tunnel cannot come up at all.
function registration_info(instance, now) {
	let rec = _registration.read(instance);
	if (!rec)
		return { present: false, expires_at: 0, expired: false, days_left: null };
	let reg = rec.registration;
	let exp = (type(reg.expires_at) == 'int') ? reg.expires_at : 0;
	let left = exp ? exp - now : null;
	return {
		present: true,
		provider: rec.provider,
		// The account the registration was made under, as its record says —
		// never the instance's configured account, which differs while a
		// change of account is unfinished. Null when the record names none
		// or names something that is no account id: unknown, and treated as
		// possibly anyone's by whoever decides on ownership.
		account: _common.validate_account_id(rec.account),
		id: reg.id || null,
		expires_at: exp,
		renew_at: _registration.renew_at(rec) || 0,
		// An earlier key operation stopped between the store and the
		// interface; the daemon's next tick repairs it.
		repair_pending: rec.pending != null,
		expired: exp > 0 && left <= 0,
		days_left: (left == null) ? null : (left > 0 ? int(left / 86400) : 0)
	};
}

// What the user must do, if anything, ordered by urgency: an instance
// without a usable provider cannot run at all, an expired registration stops
// the tunnel, a missing session only stops API work. The session's action
// ('login', 'second_factor' or a provider's own id) is passed on as it is.
function required_action(session, reg) {
	if (index([ 'set_account', 'account_unavailable', 'account_change' ], session.action) >= 0)
		return session.action;
	if (session.logged_in !== true)
		return session.action || 'login';
	if (reg.present && reg.expired)
		return 'renew_key';
	return null;
}

function uplink_wait(name) {
	let st = require('burrow.underlay').park_state(name);
	return (st && st.reason != null) ? { reason: st.reason, since: st.since || 0 } : null;
}

// Runtime status of one instance. Return shape:
//   { instance, configured, enabled, fixed, interface, provider, runnable, hop_mode, transport,
//     ipv6: { mode, active, gateway_ipv6, reason },
//     state: 'not_configured'|'disconnected'|'connecting'|'connected'|'degraded',
//     location: { country, city }, gateway, entry, endpoint ('host:port' or null),
//     latest_handshake_seconds (null or int),
//     session: {...}, registration: {...}, action_required, uplink_wait,
//     rotation: { enabled, mode, interval, time, next_run: null } }
// State machine: no key -> 'not_configured'; interface down -> 'disconnected';
// no handshake -> 'connecting'; handshake <= 180 s -> 'connected'; else
// 'degraded'. `next_run` is filled in by the caller.
// The plan of the instance's account, for a provider whose plans differ
// (capabilities.tiered): { tier, known, note }, null otherwise. `tier` is
// what the selection offers (the lowest plan while none is known); `note`
// says why the servers offered may be fewer than the plan has: the plan was
// never read, or the shared list was last fetched with a lower one and is
// being completed (burrow.service due_lists).
function plan_info(s) {
	if (s.tier == null)
		return null;
	let note = null;
	if (!s.tier_known) {
		note = 'plan not known yet: free servers only';
	} else if (s.list_key != null) {
		let h = _file.head(_common.cache_file_path(s, s.list_key));
		if (h && (type(h.fetched_tier) != 'int' || h.fetched_tier < s.tier))
			note = 'the server list is being completed for this plan';
	}
	return { tier: s.tier, known: s.tier_known === true, note: note };
}

// The entry of a multi-hop peer, beyond its id: { country, city, basis,
// same_country, zone }. `basis` is how it was chosen (burrow.select
// pick_entry: 'near', 'chosen' or 'anywhere'); `same_country` that it is in
// the exit's own country, which happens only when nothing else was left;
// `zone` the router's time zone it was chosen by, null when that zone named
// no place (or the locations were chosen). All as stamped when the entry was
// picked: a zone set since changes the next choice, not why this one was
// made. Null without an entry.
function entry_detail(uci, peer, iface) {
	let id = peer ? uci.get('network', peer, 'burrow_entry') : null;
	if (!id)
		return null;
	let country = uci.get('network', peer, 'burrow_entry_country');
	return {
		country: country,
		city: uci.get('network', peer, 'burrow_entry_city'),
		basis: uci.get('network', peer, 'burrow_entry_basis'),
		same_country: (country != null && country == uci.get('network', iface, 'burrow_country_code')),
		zone: uci.get('network', peer, 'burrow_entry_zone')
	};
}

// The pinned entry of a mode whose entry the core selects, and whether the
// live peer enters through it: { server, unmet }, null without a pin.
// `unmet` is the reason the last apply or rotation stamped when the pin could
// not be used (burrow.apply entry_pin_refusal), else 'no_peer' without any
// peer, 'not_applied' when the peer enters elsewhere or nowhere, 'unchecked'
// when that cannot be told, null when it enters through the pin.
// The peer is stamped with the server's id; the pin may be an older name of
// it (an alias), so the names are compared as the selection compares them,
// on the server list. A pin equal to the stamp, or a one-hop peer, needs no
// list. Without a readable list an alias cannot be told from another server,
// so the answer is 'unchecked' rather than a guess either way: calling a
// working pinned entry unapplied would send the user to fix what works.
function entry_pin_info(uci, s, iface, peer) {
	let pin = s.entry_fixed_server;
	if (s.mode_entry != 'select' || s.entry_mode != 'server' || pin == null || pin == '')
		return null;
	let out = { server: pin, unmet: uci.get('network', iface, 'burrow_entry_pin_unmet') };
	if (out.unmet)
		return out;
	let live = peer ? uci.get('network', peer, 'burrow_entry') : null;
	if (!peer)
		out.unmet = 'no_peer';
	else if (!live)
		out.unmet = 'not_applied';
	else if (live != pin) {
		// Best effort: no queueing for a reader slot (the watchdog runs this
		// every tick); a list that cannot be read now leaves it unchecked.
		let cache = { path: _common.cache_file_path(s), wait_ms: 0 };
		let relay = _select.by_id(cache, pin);
		out.unmet = relay ? (_select.names(relay, live) ? null : 'not_applied')
			: (cache.error ? 'unchecked' : 'not_applied');
	}
	return out;
}

// ── a process instance ───────────────────────────────────────────────────
// How long the read of the drop counter may take.
const DROPS_MOST_MS = 2000;
// How long each read of the ruleset may take, and how much of it is read.
const RULESET_MOST_MS = 2000;
const RULESET_MOST_BYTES = 4194304;

// What the process branch reads besides files, for a test to replace.
const process_io = {
	// The packets the engine uid's filter dropped (the counter of the
	// published table), or null; nft gets at most DROPS_MOST_MS.
	drops: function() {
		let r = _common.run_bounded([ 'nft', 'list', 'counter', 'inet', 'burrow', 'burrow_engine_drops' ],
			DROPS_MOST_MS, 4096);
		let m = (r.code == 0) ? match(r.stdout || '', /packets ([0-9]+)/) : null;
		return m ? int(m[1]) : null;
	},
	// What `nft -j <args>` prints (its nftables list), or null; nft gets
	// at most RULESET_MOST_MS and RULESET_MOST_BYTES.
	nft_json: function(args) {
		let r = _common.run_bounded([ 'nft', '-j', ...args ], RULESET_MOST_MS, RULESET_MOST_BYTES);
		if (r.code != 0)
			return null;
		let j = null;
		try {
			j = json(r.stdout);
		} catch (e) {
			return null;
		}
		return (type(j) == 'object' && type(j.nftables) == 'array') ? j.nftables : null;
	},
	// The kernel's ruleset as the status needs it (an nftables list), or
	// null. Every table's chains and rules, without the elements of named
	// sets (`-t`): another package's set (a block list of 100 000
	// addresses) would make the listing megabytes long. A NAT rule's own
	// anonymous sets are part of the rule and stay. burrow's table, the
	// elements of its sets included, is read by name and put in place of
	// its terse listing. Null when either read fails.
	ruleset: function() {
		let all = this.nft_json([ '-t', 'list', 'ruleset' ]);
		if (all == null)
			return null;
		let mine = (o) => type(o) == 'object' && length(filter(values(o), (v) => type(v) == 'object' &&
			v.family == 'inet' && (v.table == 'burrow' || (v.table == null && v.name == 'burrow')))) > 0;
		if (!length(filter(all, (o) => type(o) == 'object' && type(o.table) == 'object' && mine(o))))
			return all;
		let own = this.nft_json([ 'list', 'table', 'inet', 'burrow' ]);
		if (own == null)
			return null;
		return [ ...filter(all, (o) => !mine(o)), ...filter(own, (o) => type(o) == 'object' && o.metainfo == null) ];
	},
	guards_why: function(claims, tun, epoch) { return require('burrow.activation').guards_why(claims, tun, epoch); },
	identity: function(pid) { return require('burrow.engine').identity(pid); },
	mono_ms: function() { return require('burrow.probe').io.mono_ms(); },
	now: time
};

// A tagged success at most this old (seconds) is connected; older, degraded.
const CONNECTED_S = 90;

// Whether IPv4 address `a` is one no internet route reaches: a private,
// shared, link-local or loopback address, which a resolver on the router's
// own networks has.
function private4(a) {
	let x = iptoarr(a);
	if (type(x) != 'array' || length(x) != 4)
		return false;
	return x[0] == 10 || x[0] == 127 || (x[0] == 172 && x[1] >= 16 && x[1] < 32) || (x[0] == 192 && x[1] == 168) ||
		(x[0] == 100 && x[1] >= 64 && x[1] < 128) || (x[0] == 169 && x[1] == 254);
}

// Whether port 53 is in `right`, the right-hand side of a port match as
// `nft -j` prints it: a number, a range, an anonymous set of either; null
// when it cannot be told (a named set, a name).
function port_has_dns(right) {
	if (type(right) == 'int')
		return right == 53;
	if (type(right) == 'object' && type(right.range) == 'array' && length(right.range) == 2 &&
	    type(right.range[0]) == 'int' && type(right.range[1]) == 'int')
		return right.range[0] <= 53 && right.range[1] >= 53;
	if (type(right) == 'object' && type(right.set) == 'array') {
		let unknown = false;
		for (let x in right.set) {
			let h = port_has_dns(x);
			if (h === true)
				return true;
			if (h == null)
				unknown = true;
		}
		return unknown ? null : false;
	}
	return null;
}

// Whether device `dev` is in `right`, the right-hand side of an iifname
// match: a name, a name with a trailing wildcard, an anonymous set of
// them; null when it cannot be told.
function name_has(right, dev) {
	if (type(right) == 'string') {
		if (substr(right, -1) == '*')
			return substr(dev, 0, length(right) - 1) == substr(right, 0, -1);
		return right == dev;
	}
	if (type(right) == 'object' && type(right.set) == 'array') {
		let unknown = false;
		for (let x in right.set) {
			let h = name_has(x, dev);
			if (h === true)
				return true;
			if (h == null)
				unknown = true;
		}
		return unknown ? null : false;
	}
	return null;
}

// Where burrow's own NAT chain for DNS sits (burrow.guards protect_pre:
// dstnat + 5). A NAT chain of the prerouting hook before it NATs a flow
// first, and burrow's never sees that flow.
const BURROW_DNS_PRIO = -95;

// The rules of the kernel's ruleset `rs` (`nft -j list ruleset`, its
// nftables list), by family, table and chain, in the order the kernel runs
// them; and its NAT base chains of the prerouting hook before burrow's, in
// the order of their priority.
function nat_index(rs) {
	let rules = {}, bases = [];
	for (let o in rs) {
		if (type(o) != 'object')
			continue;
		if (type(o.chain) == 'object') {
			let c = o.chain;
			if (c.type == 'nat' && c.hook == 'prerouting' && type(c.prio) == 'int' && c.prio < BURROW_DNS_PRIO &&
			    (c.family == 'inet' || c.family == 'ip') && !(c.family == 'inet' && c.table == 'burrow'))
				push(bases, { key: c.family + ' ' + c.table + ' ' + c.name, family: c.family, table: c.table,
					prio: c.prio, n: length(bases) });
		} else if (type(o.rule) == 'object' && type(o.rule.expr) == 'array') {
			let k = o.rule.family + ' ' + o.rule.table + ' ' + o.rule.chain;
			if (rules[k] == null)
				rules[k] = [];
			push(rules[k], o.rule);
		}
	}
	return { rules: rules, bases: sort(bases, (a, b) => (a.prio != b.prio) ? a.prio - b.prio : a.n - b.n) };
}

// The DNS protocols (of 'tcp', 'udp') a meta l4proto match's right-hand
// side names: a name, a number, a set of them; null when it cannot be told.
function l4_names(right) {
	if (type(right) == 'string')
		return (right == 'tcp' || right == 'udp') ? [ right ] : [];
	if (type(right) == 'int')
		return (right == 6) ? [ 'tcp' ] : ((right == 17) ? [ 'udp' ] : []);
	if (type(right) == 'object' && type(right.set) == 'array') {
		let out = [];
		for (let x in right.set) {
			let n = l4_names(x);
			if (n == null)
				return null;
			push(out, ...n);
		}
		return out;
	}
	return null;
}

// The NAT rules that take IPv4 DNS entering by device `dev` before
// burrow's chain sees it, from the kernel's ruleset `rs`: a list of
// { rule, target, scoped, hosts, protos, rest }, in the order the kernel
// tries them, ending with the one that takes the last of it. `rule` names
// it (its comment, fw4's prefix left out, or its table and chain);
// `target` is the address it sends DNS to, null for the router itself (a
// redirect); `scoped` is true when it takes only some of the network's
// DNS: `hosts` when it also
// matches a source address, a MAC, a mark, or something that cannot be
// told, or `protos` (of 'tcp', 'udp') names one protocol only; `rest`
// when it takes all that the rules before it left. A rule's matches are
// followed through jumps and gotos; a port match without 53 or a device
// match without `dev` leaves the rule out.
function live_redirects(rs, dev) {
	let ix = nat_index(rs);
	let out = [];
	let done = false;
	let walk;
	// The DNS protocols ({ tcp, udp }) whose flows no rule has NATed yet.
	// A rule that matches one of them (tcp dport, meta l4proto udp) takes
	// only part of the network's DNS: the other protocol goes on past it,
	// as a rule for one host leaves the others, and the walk ends once
	// both are taken.
	let left = { tcp: true, udp: true };
	let drop_from = function(set, pr) {
		for (let p in [ 'tcp', 'udp' ])
			if (pr[p])
				delete set[p];
		return !set.tcp && !set.udp;
	};
	// `entry`: the protocols of the flows that come into this chain; `open`:
	// those still in the base chain (a verdict takes them out of it).
	walk = function(family, table, chain, scoped, entry, open, depth, seen) {
		let key = family + ' ' + table + ' ' + chain;
		if (depth > 16 || seen[key])
			return;
		seen = { ...seen, [key]: true };
		let here = { ...entry };
		for (let r in (ix.rules[key] || [])) {
			if (done)
				return;
			let pr = {};
			for (let p in [ 'tcp', 'udp' ])
				if (here[p] && open[p] && left[p])
					pr[p] = true;
			if (!pr.tcp && !pr.udp)
				return;
			let sc = scoped, applies = true;
			let only = function(names, neg) {
				for (let p in [ 'tcp', 'udp' ])
					if ((index(names, p) >= 0) == neg)
						delete pr[p];
				if (!pr.tcp && !pr.udp)
					applies = false;
			};
			for (let e in r.expr) {
				if (!applies || done || type(e) != 'object')
					break;
				if (type(e.match) == 'object') {
					let m = e.match, l = m.left;
					let neg = (m.op == '!=');
					if (m.op != '==' && m.op != '!=' && m.op != 'in') {
						sc = true;
						continue;
					}
					if (type(l) == 'object' && type(l.meta) == 'object' && l.meta.key == 'iifname') {
						let h = name_has(m.right, dev);
						if (h == null)
							sc = true;
						else if (h == neg)
							applies = false;
					} else if (type(l) == 'object' && type(l.payload) == 'object' && l.payload.field == 'dport' &&
					           index([ 'th', 'udp', 'tcp' ], l.payload.protocol) >= 0) {
						let h = port_has_dns(m.right);
						if (h == null)
							sc = true;
						else if (h == neg)
							applies = false;
						// A port of TCP's header or UDP's: that protocol's flows only.
						if (applies && l.payload.protocol != 'th')
							only([ l.payload.protocol ], false);
					} else if (type(l) == 'object' && type(l.meta) == 'object' && l.meta.key == 'nfproto') {
						if ((m.right == 'ipv6') != neg)
							applies = false;
					} else if (type(l) == 'object' && type(l.meta) == 'object' && l.meta.key == 'l4proto') {
						let n = l4_names(m.right);
						if (n == null)
							sc = true;
						else
							only(n, neg);
					} else {
						sc = true;
					}
				} else if (type(e.jump) == 'object' || type(e.goto) == 'object') {
					let t = (type(e.jump) == 'object') ? e.jump.target : e.goto.target;
					if (type(t) == 'string')
						walk(family, table, t, sc, pr, open, depth + 1, seen);
					// A goto does not come back: what it took leaves this chain.
					if (type(e.goto) == 'object' && !sc && drop_from(here, pr))
						return;
				} else if ('dnat' in e || 'redirect' in e) {
					let to = null;
					if ('dnat' in e)
						to = (type(e.dnat) == 'object' && type(e.dnat.addr) == 'string') ? e.dnat.addr : '?';
					let name = (type(r.comment) == 'string' && length(r.comment))
						? replace(r.comment, /^!fw4: /, '') : (table + ' ' + chain);
					let protos = filter([ 'tcp', 'udp' ], (p) => pr[p]);
					push(out, { rule: name, target: to, scoped: sc || length(protos) < 2, hosts: sc, protos: protos,
						rest: !sc && !length(filter([ 'tcp', 'udp' ], (p) => left[p] && !pr[p])) });
					if (!sc) {
						drop_from(open, pr);
						drop_from(here, pr);
						if (drop_from(left, pr)) {
							done = true;
							return;
						}
					}
					break;
				} else if ('accept' in e || 'drop' in e) {
					// The base chain's verdict: those flows leave it un-NATed.
					if (!sc && drop_from(open, pr))
						return;
					if (!sc)
						drop_from(here, pr);
					break;
				} else if ('return' in e) {
					if (!sc && drop_from(here, pr))
						return;
					break;
				}
			}
		}
	};
	for (let b in ix.bases) {
		if (done)
			break;
		// A NAT chain that accepted a flow without NATing it leaves it to
		// the next one: each base chain is tried.
		let parts = split(b.key, ' ');
		walk(b.family, b.table, parts[2], false, { tcp: true, udp: true }, { tcp: true, udp: true }, 0, {});
	}
	return out;
}

// What burrow's table does with DNS now, from the kernel's ruleset `rs`:
// { table } false when it is not there; else { table: true, guarded: {dev},
// resolver: {dev: addr} }. In the minimal table (no protect_dns_devs) the
// DNS of every protected device is refused.
function live_guard(rs) {
	let out = { table: false, guarded: {}, resolver: {} };
	let protected = {}, dns_devs = null;
	for (let o in rs) {
		if (type(o) != 'object')
			continue;
		if (type(o.table) == 'object' && o.table.family == 'inet' && o.table.name == 'burrow')
			out.table = true;
		let st = (type(o.set) == 'object') ? o.set : null;
		if (st != null && st.family == 'inet' && st.table == 'burrow') {
			let el = {};
			for (let x in ((type(st.elem) == 'array') ? st.elem : []))
				if (type(x) == 'string')
					el[x] = true;
			if (st.name == 'protected_devs')
				protected = el;
			else if (st.name == 'protect_dns_devs')
				dns_devs = el;
		}
		let mp = (type(o.map) == 'object') ? o.map : null;
		if (mp != null && mp.family == 'inet' && mp.table == 'burrow' && mp.name == 'protect_dns4')
			for (let x in ((type(mp.elem) == 'array') ? mp.elem : []))
				if (type(x) == 'array' && type(x[0]) == 'string' && type(x[1]) == 'string')
					out.resolver[x[0]] = x[1];
	}
	out.guarded = (dns_devs != null) ? dns_devs : protected;
	if (dns_devs == null)
		out.resolver = {};
	return out;
}

// Which way each source network's DNS goes, one entry per network, read
// from the kernel's rules (`rs`, `nft -j list ruleset`; null when they
// cannot be read) for the device each network is claimed on (`claims`, the
// published { net, dev }; netifd's device for one not claimed): { net,
// path, line, ... }, path
//   'redirect'   a NAT rule of the user's takes it before burrow's (with
//                rule, target, target_local, and scope 'some' when it
//                takes only some of it, with protocols ['tcp'] or
//                ['udp'] when that is one protocol's). Two rules, one for
//                each protocol, that send all of it to the same place (as
//                fw4 writes a redirect for TCP and UDP) are one redirect
//                that takes all of it, with both in `rules`;
//   'provider'   burrow sends it to the provider's resolver, through the
//                tunnel (with resolver);
//   'refused'    burrow refuses it at the router (a variant whose
//                resolver is not known, or the minimal table);
//   'off'        burrow does not touch it, and VPN DNS is off;
//   'unguarded'  burrow does not touch it now, though VPN DNS is not off
//                (its table not loaded, or not yet published);
//   'unknown'    the rules could not be read.
function dns_paths(uci, s, rs, claims) {
	let out = [];
	let off = _tunnel.dns_off(s);
	let live = (rs != null) ? live_guard(rs) : null;
	for (let net in (s.source_networks || [])) {
		let e = { net: net };
		if (live == null) {
			e.path = 'unknown';
			e.line = sprintf('DNS of %s: cannot be told: the firewall\'s rules could not be read', net);
			push(out, e);
			continue;
		}
		let dev = null;
		for (let c in (claims || []))
			if (type(c) == 'object' && c.net == net && type(c.dev) == 'string')
				dev = c.dev;
		if (dev == null)
			dev = _routing.net_device(uci, net);
		let reds = (type(dev) == 'string') ? live_redirects(rs, dev) : [];
		let own;
		if (type(dev) == 'string' && live.guarded[dev])
			own = (live.resolver[dev] != null) ? 'provider' : 'refused';
		else
			own = off ? 'off' : 'unguarded';
		let own_line = {
			provider: sprintf('the provider\'s resolver %s, through the tunnel; names only the router knows ' +
				'(its hosts, leases, local domains) do not resolve', live.resolver[dev]),
			refused: 'refused at the router until the provider\'s resolver is known',
			off: 'not touched by burrow (VPN DNS off): lookups go wherever the network\'s own settings send them, ' +
				'not necessarily through the tunnel',
			unguarded: 'not guarded by burrow right now: lookups go wherever the network\'s own settings send them, ' +
				'not necessarily through the tunnel'
		}[own];
		if (length(reds)) {
			let red = reds[0];
			// The second of two rules, one protocol each, that takes the
			// rest (a rule that matches some hosts never does) to the same
			// place: with the first, all of it.
			let pair = (length(reds) == 2 && !red.hosts && reds[1].rest === true && reds[1].target === red.target)
				? reds[1] : null;
			e.path = 'redirect';
			e.rule = red.rule;
			if (pair != null)
				e.rules = uniq([ red.rule, pair.rule ]);
			e.target = red.target;
			e.target_local = (red.target == null) || private4(red.target);
			if (red.scoped && pair == null)
				e.scope = 'some';
			if (red.scoped && !red.hosts && pair == null)
				e.protocols = red.protos;
			let says = function(rd, names) {
				let to = (rd.target == null) ? 'the router' : rd.target;
				let local = (rd.target == null) || private4(rd.target);
				let who = (length(names) == 2) ? sprintf('your firewall rules "%s" and "%s" send', names[0], names[1])
					: sprintf('your firewall rule "%s" sends', rd.rule);
				return local
					? sprintf('%s it to %s; names it does not know itself go wherever it forwards them, not ' +
						'necessarily through the tunnel', who, to)
					: sprintf('%s it to %s, through the tunnel', who, to);
			};
			// What the rest goes to: a later rule that takes all that is
			// left (a TCP rule after a UDP one), else burrow's own way.
			let rest = null;
			for (let i = 1; i < length(reds); i++)
				if (reds[i].rest === true)
					rest = reds[i];
			let which = red.hosts ? 'for some of its hosts' :
				sprintf('over %s only', join(' and ', map(red.protos, uc)));
			e.line = (pair != null) ? sprintf('DNS of %s: %s', net, says(red, e.rules))
				: red.scoped
				? sprintf('DNS of %s: %s, %s; for the rest, %s', net, which, says(red), rest ? says(rest) : own_line)
				: sprintf('DNS of %s: %s', net, says(red));
		} else {
			e.path = own;
			if (own == 'provider')
				e.resolver = live.resolver[dev];
			e.line = sprintf('DNS of %s: %s', net, own_line);
		}
		push(out, e);
	}
	return out;
}

// The state of process instance `s` on top of `result` (the fields every
// instance has): tunnel_kind, protection { confirmed, missing, activation },
// engine { running, pid, since, restarts, gave_up, backoff_until,
// blocked_packets, reason }, liveness { age_seconds, misses }, and the
// state: disconnected (guards not confirmed, the engine not to run, not
// running, given up or backed off; engine.reason says why), connecting
// (running the desired generation, no tagged success yet), connected (a
// tagged success at most 90 s old), degraded (older). One sample of it:
// { result, coherent }, coherent when the published engine and its process
// are, after every read, what they were before them.
function process_sample(uci, s, result) {
	const PUB = require('burrow.publish');
	const E = require('burrow.engine');
	const P = require('burrow.probe');
	const A = require('burrow.activation');
	let now = process_io.now();
	let iface = _common.validate_interface(s.interface);
	// States that are unknown (burrow.publish read_pubstate, read_intent)
	// are said as such: nothing of them is shown as confirmed.
	let rd = PUB.read_pubstate();
	let ps_why = (rd.state == 'unknown') ? rd.why : null;
	let ps = (rd.state == 'valid') ? rd.ps : { instances: {} };
	let inst = (type(ps.instances[s.name]) == 'object') ? ps.instances[s.name] : {};
	let ri = iface ? PUB.read_intent(iface) : { state: 'absent' };
	let intent_why = (ri.state == 'unknown') ? ri.why : null;
	let intent = (ri.state == 'valid') ? ri.intent : {};
	result.tunnel_kind = 'process';

	// The protection of the claimed networks.
	let claims = (type(inst.last_safe_claims) == 'array') ? inst.last_safe_claims : [];
	let missing = [];
	if (ps_why != null)
		push(missing, ps_why);
	for (let c in ((type(inst.claim_refused) == 'array') ? inst.claim_refused : []))
		if (type(c) == 'object')
			push(missing, sprintf('%s is refused: %s', c.net, c.why));
	if (!length(claims)) {
		if (ps_why == null)
			push(missing, 'no network is claimed');
	}
	else {
		let gw = process_io.guards_why(claims, inst.tun, ps.epoch);
		if (gw != null)
			push(missing, gw);
		if (type(inst.activated_epoch) != 'int')
			push(missing, 'the activation is not committed');
	}
	let act = A.pending(s.name);
	let activation = null;
	if (act != null) {
		let mono = process_io.mono_ms();
		activation = { reason: act.why, failures: act.failures, reloads: act.reloads,
			next_attempt: (type(mono) == 'int' && type(act.retry_at) == 'int')
				? now + ((act.retry_at > mono) ? int((act.retry_at - mono + 999) / 1000) : 0) : null,
			next_reload: act.drain_wall };
	}
	result.protection = { confirmed: !length(missing), missing: missing, activation: activation };
	result.dns = dns_paths(uci, s, process_io.ruleset(), claims);

	// The engine.
	let tag = P.tag_of(inst.engine);
	let id = (tag != null) ? process_io.identity(tag.pid) : null;
	let running = tag != null && type(id) == 'object' && id.start === tag.start && id.boot === tag.boot;
	let backoff = (type(inst.backoff_until) == 'int' && inst.backoff_until > now) ? inst.backoff_until : null;
	let gave_up = type(inst.gave_up_at) == 'int' && backoff != null;
	let reason = null;
	if (ps_why != null || intent_why != null)
		reason = (ps_why != null) ? ps_why : intent_why;
	else if (ps.own_bad != null)
		reason = ps.own_bad;
	else if (inst.stop_debt != null)
		reason = 'a stop is owed: ' + inst.stop_debt;
	else if (intent.run !== true)
		reason = (type(intent.reason) == 'string') ? intent.reason : 'no intent to run';
	else if (gave_up)
		reason = 'procd gave up on the engine; backed off';
	else if (backoff != null)
		reason = 'backed off';
	else if (type(inst.refused) == 'object' && inst.refused.gen == intent.gen)
		reason = 'refused after its start: ' + inst.refused.why;
	else if (!running && type(inst.unjudged) == 'object' && inst.unjudged.gen == intent.gen)
		reason = 'started, not judged yet: ' + inst.unjudged.why + '; looked at again at the next check';
	else if (!running)
		reason = 'not running yet';
	else if (tag.gen != intent.gen)
		reason = 'an older generation runs; the new one waits for it to stop';
	result.engine = { running: running, pid: running ? tag.pid : null,
		since: (running && type(inst.engine.since) == 'int') ? inst.engine.since : null,
		restarts: (tag != null && type(inst.engine.restarts) == 'int') ? inst.engine.restarts : 0,
		gave_up: gave_up, backoff_until: backoff, blocked_packets: process_io.drops(), reason: reason };

	// Liveness: the probe record of the engine that runs, no other; a
	// success timed after now is no result.
	let rec = (running && iface) ? P.read_record(iface) : null;
	if (rec != null && !P.same_tag(rec.tag, tag))
		rec = null;
	let mono = process_io.mono_ms();
	let age = (rec != null && type(rec.ok_at) == 'int' && type(mono) == 'int' && rec.ok_at <= mono)
		? int((mono - rec.ok_at) / 1000) : null;
	result.liveness = { age_seconds: age, misses: (rec != null) ? rec.misses : 0 };

	// The same engine published, and its process the same, after the reads.
	// Unknown now: no engine is published that is known.
	let pb2 = PUB.pub_instance(s.name);
	let tag2 = (pb2.why == null && pb2.inst != null) ? P.tag_of(pb2.inst.engine) : null;
	let coherent = ((tag == null) ? tag2 == null : P.same_tag(tag, tag2));
	if (coherent && running) {
		let id2 = process_io.identity(tag.pid);
		coherent = type(id2) == 'object' && id2.start === tag.start && id2.boot === tag.boot;
	}

	if (result.configured) {
		if (!result.protection.confirmed || intent.run !== true || !running || backoff != null)
			result.state = 'disconnected';
		else if (tag.gen != intent.gen || age == null)
			result.state = 'connecting';
		else if (age <= CONNECTED_S)
			result.state = 'connected';
		else
			result.state = 'degraded';
	}
	return { result: result, coherent: coherent };
}

// The state of process instance `s` (process_sample): a sample that is not
// coherent is taken once more; when that one is not either, it says no
// liveness (never connected or degraded) and no running process (no pid,
// no since).
function process_state(uci, s, result) {
	// A Connect owed (burrow.process connect_owed): the daemon finishes it
	// once the networks are protected. true, or null.
	result = { ...result, connect_owed: require('burrow.process').connect_owed(s.name) ? true : null };
	let r = process_sample(uci, s, { ...result });
	if (r.coherent)
		return r.result;
	r = process_sample(uci, s, { ...result });
	if (r.coherent)
		return r.result;
	r.result.liveness = { age_seconds: null, misses: 0 };
	if (r.result.state == 'connected' || r.result.state == 'degraded')
		r.result.state = 'connecting';
	// Nor is any process said to run: which one it is could not be read.
	if (type(r.result.engine) == 'object')
		r.result.engine = { ...r.result.engine, running: null, pid: null, since: null,
			reason: 'the engine changed while it was read; asked again, it reads differently' };
	return r.result;
}

function status(uci, instance) {
	let res = _instance.resolve(uci, instance);
	let s = res.s;
	let iface = s.interface;
	let now = time();

	let has_key = _tunnel.configured(uci, iface);
	let peer = find_peer(uci, iface);
	// The server itself, not a relay on this router.
	let at = require('burrow.transport').server_of(uci, iface);
	let endpoint_host = at ? at.host : null;
	let endpoint_port = at ? at.port : null;

	let session = session_info(uci, res);
	let reg = registration_info(s.name, now);
	// Detected once and handed to both ipv6_state() calls below, so asking the
	// same question twice costs nothing extra on a path the watchdog runs on
	// every tick.
	let routing_mode = detect_routing(uci, s, false).mode;

	let result = {
		instance: s.name,
		configured: has_key,
		// Administrative master switch, distinct from the runtime state: a
		// disabled instance is deliberately down, not merely disconnected.
		enabled: s.enabled,
		// A pinned server disables rotation, so the UI hides "Rotate now".
		fixed: _common.exit_pinned(s),
		exit_mode: s.exit_mode,
		state: has_key ? 'disconnected' : 'not_configured',
		interface: iface,
		provider: s.provider,
		account: s.account,
		account_label: s.account ? uci.get('burrow', s.account, 'label') : null,
		account_pending: s.account_pending,
		// The way the provider's API calls last went when the uplink could
		// not reach it (burrow.apipath state): { path, via, since } or null.
		api_path: require('burrow.apipath').state(s.provider),
		plan: plan_info(s),
		runnable: res.ok,
		hop_mode: s.hop_mode,
		// As the instance is set; a connection made for another one is held
		// down, and uplink_wait says so.
		transport: s.transport,
		location: {
			country: uci.get('network', iface, 'burrow_country_code'),
			city: uci.get('network', iface, 'burrow_city_code')
		},
		gateway: peer ? uci.get('network', peer, 'burrow_gateway') : null,
		entry: peer ? uci.get('network', peer, 'burrow_entry') : null,
		entry_detail: entry_detail(uci, peer, iface),
		entry_pin: entry_pin_info(uci, s, iface, peer),
		// A mode whose entry the core selects, on a peer without an entry: the
		// live configuration is still the one-hop one from before.
		entry_missing: (s.mode_entry == 'select' && peer != null && !uci.get('network', peer, 'burrow_entry')) ? true : null,
		// Whether IPv6 goes through the tunnel and, when it does not, why —
		// the answer depends on the gateway, so it cannot be read off the
		// configuration alone. Re-answered below once the state machine has
		// run; nothing is connected yet at this point.
		ipv6: ipv6_state(uci, s, routing_mode, false),
		endpoint: endpoint_host ? (((index(endpoint_host, ':') >= 0) ? '[' + endpoint_host + ']' : endpoint_host) +
			':' + (endpoint_port || '')) : null,
		latest_handshake_seconds: null,
		session: session,
		registration: reg,
		action_required: required_action(session, reg),
		// Parked by the underlay gate: no real uplink covers the endpoint,
		// so the tunnel is kept down rather than resolved through another
		// one. { reason, since } or null.
		uplink_wait: uplink_wait(s.name),
		rotation: {
			enabled: s.rotation_enabled,
			mode: s.rotation_mode,
			interval: s.rotation_interval,
			time: s.rotation_time,
			next_run: null
		}
	};

	if (_tunnel.is_process(uci, s.name))
		return process_state(uci, s, result);

	// Only of an instance over a relay: { running, device, error }, whether its
	// relay runs, the device it leaves by, and its last failure in one sentence.
	if (require('burrow.transport').wanted_relay(uci, s))
		result.relay = require('burrow.relay').status(iface);

	if (!has_key)
		return result;

	// Interface up? and its L3 device name, via netifd. The connection is closed
	// immediately: status() runs on every daemon tick once the watchdog is on,
	// and one leaked connection per tick exhausts ubusd's descriptors within
	// hours — after which nothing on the router can reach ubus at all. That
	// exact bug has shipped in a router VPN client before; do not repeat it here.
	let ifup = false, l3dev = iface;
	let ub = connect();
	if (ub) {
		let st = ub.call('network.interface.' + iface, 'status', {});
		if (st) {
			ifup = st.up ? true : false;
			if (st.l3_device)
				l3dev = st.l3_device;
		}
		ub.disconnect();
	}

	let hs = handshake_age(l3dev);
	if (hs != null)
		result.latest_handshake_seconds = hs;

	if (!ifup)
		result.state = 'disconnected';
	else if (hs == null)
		result.state = 'connecting';
	else if (hs <= 180)
		result.state = 'connected';
	else
		result.state = 'degraded';

	// Now that the runtime state is known, ask again: the v6 rules can be
	// installed and entirely correct while the tunnel is down, and the card
	// must not report IPv6 as working on a tunnel that is not passing traffic.
	result.ipv6 = ipv6_state(uci, s, routing_mode, result.state == 'connected');

	return result;
}

return { status, session_info, registration_info, required_action, plan_info, process_io, CONNECTED_S, live_guard,
	live_redirects };
