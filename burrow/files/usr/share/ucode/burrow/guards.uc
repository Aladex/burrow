// SPDX-License-Identifier: MIT
// `table inet burrow`: the guards of the networks process tunnels protect,
// and the egress filter of their engines, rendered as one nft batch.
//
// The batch replaces the whole table in one transaction and carries its own
// epoch (a counter named after it, and the table's comment), so a table in
// the kernel always says which publication it is. burrow.publish is the only
// caller and the only loader.
//
// What every rendering keeps, and check() refuses to load otherwise:
//
//   * a base chain has policy accept and holds nothing but jumps on a
//     positive match of an identity burrow owns: `iifname @protected_devs`
//     or `oifname @protected_devs` (devices that passed claim admission),
//     `meta skuid <engine uid>` (the engine's own sockets). Forwarded
//     traffic of any other network, kernel WireGuard and the kernel's own
//     tunnel encapsulation carry neither and never enter a chain that can
//     drop;
//   * no negated test anywhere, so no drop can follow a non-match;
//   * protocols by number: `meta l4proto 4` is IPv4-in-IP;
//   * no loopback exemption in the engine's egress.
//
// The guards (protected network N on device D, its instance's tunnel T):
//
//   protect_fwd  forwarded from D only into T or to one of the router's
//                local networks (protect_out), forwarded to D only from T or
//                from one of them (protect_back), at a priority before fw4's
//                forward chain, so neither its flow offload nor its
//                established-accept sees anything else of D. A local
//                network is a device and an IPv4 network together
//                (protect_local4): the destinations a WireGuard instance's
//                table routes locally (burrow.routing forward_locals),
//                never an address alone, so an address that looks local
//                but leaves through an uplink is not one. A flow passes
//                only between two of them: its source local on the device
//                it came in through, its destination local on the device it
//                leaves through (so the LAN's internet traffic, routed into
//                D when D becomes the way out, is not let through). These
//                accepts end only this chain: fw4 still decides what may
//                pass among the local networks. What protect_out refuses
//                is rejected, so a client fails at once, when the router's
//                answer goes back into a protected network; else it is
//                dropped (REFUSE_OUT);
//   protect_pre  new DNS flows from D, when its instance has one of the
//                provider's DNS variants (protect_dns_devs; not when its
//                VPN DNS is off), are sent to the instance's resolver, at a
//                priority after fw4's dstnat: a flow a rule of the user's
//                already redirected is NATed once, by that rule, and is left
//                to it, and never reaches this chain. One that does reach it
//                and has no resolver to go to is refused here when it is for
//                the router itself (any address type but unicast: local,
//                broadcast, multicast), since nothing redirected it;
//   protect_in   DNS that reaches the router itself from such a D: a new
//                flow got there only by a rule of the user's (protect_pre
//                refused every other one), even one that left its
//                destination as it was (no dnat status), so it passes and
//                its conntrack entry is marked (DNS_CT_MARK); the later
//                packets of a marked flow pass; anything else (a flow older
//                than the guard) is refused;
//   engine_out   the engine uid may send only to its endpoints through its
//                bound device, and the outer packets of the uplink's own
//                tunnel (the envelope); everything else of it is dropped and
//                counted.
//
// CommonJS return, like the other core modules.

'use strict';

const IFNAME = /^[A-Za-z0-9._@:+-]{1,15}$/;

function ifname(s) {
	return (type(s) == 'string' && match(s, IFNAME)) ? s : null;
}

// Canonical text of an IPv4 (4) or IPv6 (16) address, or null.
function addr(s, len) {
	if (type(s) != 'string')
		return null;
	let a = iptoarr(s);
	return (type(a) == 'array' && length(a) == len) ? arrtoip(a) : null;
}

function quoted(s) {
	return '"' + s + '"';
}

function uniq(list) {
	let seen = {}, out = [];
	for (let x in list)
		if (!seen[x]) {
			seen[x] = true;
			push(out, x);
		}
	return out;
}

// A 32-bit FNV-1a of a string, as 8 hex digits: the snapshot's short name in
// the table comment.
function fnv(s) {
	let h = 0x811c9dc5;
	for (let i = 0; i < length(s); i++) {
		h = h ^ ord(s, i);
		h = (h * 0x01000193) & 0xffffffff;
	}
	return sprintf('%08x', h);
}

// The model, with everything that is not what it claims to be left out:
// { claims: [ { dev, tun, dns4, committed } ], engines: [ { bound_if, endpoints, envelope } ],
//   uid }. A claim is committed only when it says so (committed === true):
// only a committed claim's network may forward into its tunnel.
function clean(model) {
	let claims = [];
	for (let c in ((type(model.claims) == 'array') ? model.claims : [])) {
		if (type(c) != 'object' || !ifname(c.dev) || !ifname(c.tun))
			continue;
		push(claims, { dev: c.dev, tun: c.tun, dns4: addr(c.dns4, 4), committed: c.committed === true,
			dns_off: c.dns_off === true });
	}
	// A local network: a device and an IPv4 network (host bits cleared), never
	// /0.
	let locals = [];
	for (let l in ((type(model.locals) == 'array') ? model.locals : [])) {
		if (type(l) != 'object' || !ifname(l.dev) || type(l.net) != 'string')
			continue;
		let nm = match(l.net, /^([0-9.]+)\/([0-9]{1,2})$/);
		let a = nm ? iptoarr(nm[1]) : null;
		let len = nm ? int(nm[2]) : 0;
		if (type(a) != 'array' || length(a) != 4 || len < 1 || len > 32)
			continue;
		let ip = (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3];
		let mask = (0xffffffff << (32 - len)) & 0xffffffff;
		ip = ip & mask;
		let net = sprintf('%d.%d.%d.%d/%d', (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, len);
		push(locals, { dev: l.dev, net: net, ip: ip, mask: mask, len: len });
	}
	let engines = [];
	for (let e in ((type(model.engines) == 'array') ? model.engines : [])) {
		if (type(e) != 'object' || !ifname(e.bound_if))
			continue;
		let eps = [], env = [];
		for (let p in ((type(e.endpoints) == 'array') ? e.endpoints : [])) {
			let a = (type(p) == 'object') ? addr(p.addr, 4) : null;
			if (a && type(p.port) == 'int' && p.port > 0 && p.port < 65536)
				push(eps, { addr: a, port: p.port });
		}
		for (let x in ((type(e.envelope) == 'array') ? e.envelope : [])) {
			if (type(x) != 'object' || !ifname(x.dev) || type(x.proto) != 'int' || x.proto < 0 || x.proto > 255)
				continue;
			let a = addr(x.addr, (x.family == 'ipv6') ? 16 : 4);
			if (a && (x.family == 'ipv6' || x.family == 'ipv4'))
				push(env, { dev: x.dev, family: x.family, addr: a, proto: x.proto });
		}
		push(engines, { bound_if: e.bound_if, endpoints: eps, envelope: env });
	}
	let uid = (type(model.uid) == 'int' && model.uid > 0) ? model.uid : null;
	return { claims: claims, engines: engines, uid: uid, locals: locals };
}

function set_block(name, typ, elements, kind, flags) {
	let s = '\t' + (kind || 'set') + ' ' + name + ' {\n\t\ttype ' + typ + '\n';
	if (flags)
		s += '\t\tflags ' + flags + '\n';
	if (length(elements))
		s += '\t\telements = { ' + join(', ', elements) + ' }\n';
	return s + '\t}\n';
}

function chain_block(name, lines) {
	return '\tchain ' + name + ' {\n' + join('', map(lines, (l) => '\t\t' + l + '\n')) + '\t}\n';
}

function header(epoch, snapshot) {
	return 'table inet burrow {}\ndelete table inet burrow\ntable inet burrow {\n' +
		'\tcomment "burrow epoch ' + epoch + ' ' + fnv(snapshot) + '"\n' +
		'\tcounter burrow_epoch_' + epoch + ' {\n\t}\n';
}

function devs_of(m) {
	return uniq(map(m.claims, (c) => quoted(c.dev)));
}

// The end of protect_out. A refused packet is answered with an ICMP error
// only when the router routes its answer into a protected network: the
// answer is the router's own packet, it quotes the refused one, and the
// routing rules route it with that packet's TOS, so an owner's rule by TOS
// (with no ingress, or bound to the router's own packets) may send it out
// through an uplink, as may a source address the network does not hold.
// The lookup is the one the answer gets: to the packet's source, from the
// router itself, with its TOS and no mark. Anything else is dropped.
const REFUSE_OUT = [
	'fib saddr oifname @protected_devs reject with icmpx type admin-prohibited',
	'drop'
];

const PROTECT_FWD = [
	'type filter hook forward priority filter - 20; policy accept;',
	'iifname @protected_devs jump protect_out',
	'oifname @protected_devs jump protect_back'
];
const PROTECT_IN = [
	'type filter hook input priority filter - 5; policy accept;',
	'iifname @protect_dns_devs jump protect_in_check'
];
// The minimal table guards the DNS of every protected device.
const PROTECT_IN_ALL = [
	'type filter hook input priority filter - 5; policy accept;',
	'iifname @protected_devs jump protect_in_check'
];
// The conntrack mark bit of a DNS flow to the router that a rule of the
// user's handled: set and read under its mask, every other bit left as it
// is (outside the masks mwan3, pbr and the usual DSCP-in-ctmark recipes take
// by default). Another package that overwrites the whole mark clears it, and
// the flow is then refused: closed, never open.
const DNS_CT_MARK = '0x00004000';
// A flow a DNAT of the user's sent to the router (fw4's dstnat runs before
// protect_pre, and a flow is NATed once) is the user's choice and passes;
// burrow's own redirect never sends DNS to the router. So does a new flow
// the user's rule took without changing its destination: protect_pre
// refuses every other new one for the router.
const PROTECT_IN_CHECK = [
	'ct status dnat accept',
	'meta l4proto { tcp, udp } th dport 53 ct mark & ' + DNS_CT_MARK + ' == ' + DNS_CT_MARK + ' accept',
	'meta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | ' + DNS_CT_MARK + ' accept',
	'tcp dport 53 reject with tcp reset',
	'udp dport 53 reject'
];
// The minimal table has no NAT chain of its own to tell a flow nobody
// redirected from one the user's rule left as it was: only a changed
// destination passes there.
const PROTECT_IN_CHECK_ALL = [
	'ct status dnat accept',
	'tcp dport 53 reject with tcp reset',
	'udp dport 53 reject'
];
const PROTECT_DNS = [
	'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4',
	'fib daddr type != unicast tcp dport 53 reject with tcp reset',
	'fib daddr type != unicast udp dport 53 reject'
];

// The full batch for `model` ({ epoch, uid, claims, engines }), or null when
// there is nothing to protect and no engine to filter: then no table at all.
// The local networks of the model, as the set's elements: no element
// inside another of the same device (an interval set refuses overlaps),
// sorted.
function local_elements(m) {
	let out = [];
	for (let l in m.locals) {
		let inside = false;
		for (let o in m.locals)
			if (o !== l && o.dev == l.dev && o.len <= l.len && (o.len < l.len || o.net < l.net) &&
			    (l.ip & o.mask) == o.ip)
				inside = true;
		if (!inside)
			push(out, quoted(l.dev) + ' . ' + l.net);
	}
	return sort(uniq(out));
}

function dns_devs_of(m) {
	return uniq(map(filter(m.claims, (c) => !c.dns_off), (c) => quoted(c.dev)));
}

function render(model) {
	let m = clean(model);
	if (!length(m.claims) && !length(m.engines))
		return null;
	let snap = sprintf('%J', m);
	let t = header(model.epoch, snap);
	t += '\tcounter burrow_engine_drops {\n\t}\n';

	t += set_block('protected_devs', 'ifname', devs_of(m));
	t += set_block('protect_dns_devs', 'ifname', dns_devs_of(m));
	t += set_block('protect_local4', 'ifname . ipv4_addr', local_elements(m), 'set', 'interval');
	// The pairs of committed claims only: until its claims are committed a
	// network forwards nothing, not even into its own tunnel.
	let committed = filter(m.claims, (c) => c.committed);
	t += set_block('protect_pairs', 'ifname . ifname', uniq(map(committed, (c) => quoted(c.dev) + ' . ' + quoted(c.tun))));
	t += set_block('protect_rpairs', 'ifname . ifname', uniq(map(committed, (c) => quoted(c.tun) + ' . ' + quoted(c.dev))));
	t += set_block('protect_dns4', 'ifname : ipv4_addr',
		uniq(map(filter(m.claims, (c) => c.dns4 != null), (c) => quoted(c.dev) + ' : ' + c.dns4)), 'map');

	t += chain_block('protect_fwd', PROTECT_FWD);
	t += chain_block('protect_out', [
		'iifname . oifname @protect_pairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		...REFUSE_OUT
	]);
	t += chain_block('protect_back', [
		'iifname . oifname @protect_rpairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		'drop'
	]);
	t += chain_block('protect_pre', [
		'type nat hook prerouting priority dstnat + 5; policy accept;',
		'iifname @protect_dns_devs jump protect_dns'
	]);
	t += chain_block('protect_dns', PROTECT_DNS);
	t += chain_block('protect_in', PROTECT_IN);
	t += chain_block('protect_in_check', PROTECT_IN_CHECK);

	if (m.uid != null) {
		let eps = [], ifs = [], env6 = [], env4 = [];
		for (let e in m.engines) {
			push(ifs, quoted(e.bound_if));
			for (let p in e.endpoints)
				push(eps, p.addr + ' . ' + p.port);
			for (let x in e.envelope)
				push((x.family == 'ipv6') ? env6 : env4, quoted(x.dev) + ' . ' + x.addr + ' . ' + x.proto);
		}
		t += set_block('engine_ep4', 'ipv4_addr . inet_service', uniq(eps));
		t += set_block('engine_if', 'ifname', uniq(ifs));
		t += set_block('engine_env6', 'ifname . ipv6_addr . inet_proto', uniq(env6));
		t += set_block('engine_env4', 'ifname . ipv4_addr . inet_proto', uniq(env4));
		t += chain_block('engine_out', [
			'type filter hook output priority filter - 10; policy accept;',
			'meta skuid ' + m.uid + ' jump engine_egress'
		]);
		t += chain_block('engine_egress', [
			'oifname @engine_if ip daddr . tcp dport @engine_ep4 accept',
			'oifname @engine_if ip daddr . udp dport @engine_ep4 accept',
			'oifname . ip6 daddr . meta l4proto @engine_env6 accept',
			'oifname . ip daddr . meta l4proto @engine_env4 accept',
			'counter name burrow_engine_drops drop'
		]);
	}
	return t + '}\n';
}

// The minimal batch, for when the full one does not load: the claimed
// devices are cut off from forwarding in both directions and their DNS to
// the router is refused. No maps, no sets but the devices'. No engine is
// admitted while it is in place, but one may still be running: the engine
// uid keeps its filter, and every packet of it is dropped and counted. Null
// when nothing is claimed.
function render_fallback(model) {
	let m = clean(model);
	if (!length(m.claims))
		return null;
	let t = header(model.epoch, 'fallback ' + sprintf('%J', m.claims));
	t += '\tcounter burrow_engine_drops {\n\t}\n';
	t += set_block('protected_devs', 'ifname', devs_of(m));
	t += chain_block('protect_fwd', PROTECT_FWD);
	t += chain_block('protect_out', REFUSE_OUT);
	t += chain_block('protect_back', [ 'drop' ]);
	t += chain_block('protect_in', PROTECT_IN_ALL);
	t += chain_block('protect_in_check', PROTECT_IN_CHECK_ALL);
	// An engine may still be running: its uid stays confined, to nothing.
	if (m.uid != null) {
		t += chain_block('engine_out', [
			'type filter hook output priority filter - 10; policy accept;',
			'meta skuid ' + m.uid + ' jump engine_egress'
		]);
		t += chain_block('engine_egress', [ 'counter name burrow_engine_drops drop' ]);
	}
	return t + '}\n';
}

// ── the load gate ────────────────────────────────────────────────────────
//
// check() decides whether a batch may be loaded, and it does not trust the
// renderer: what a batch may say is written out here a second time, on
// purpose, as a closed grammar of the format render() and render_fallback()
// produce. Every line has to be one this grammar knows, in the place it
// knows it; anything else, a comment, a hook in an unexpected place, a verdict
// map, a rule over two lines, a second table, fails the batch. Each chain's
// rules must be exactly one of the bodies listed for it, and every identity
// in a set must be one the model admits.

const UID_RULE = /^meta skuid ([1-9][0-9]*) jump engine_egress$/;
const ALLOWED_CHAINS = {
	protect_fwd: [ [
		'type filter hook forward priority filter - 20; policy accept;',
		'iifname @protected_devs jump protect_out',
		'oifname @protected_devs jump protect_back' ] ],
	protect_out: [
		[ 'iifname . oifname @protect_pairs accept',
			'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
			'fib saddr oifname @protected_devs reject with icmpx type admin-prohibited', 'drop' ],
		[ 'fib saddr oifname @protected_devs reject with icmpx type admin-prohibited', 'drop' ] ],
	protect_back: [
		[ 'iifname . oifname @protect_rpairs accept',
			'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept', 'drop' ],
		[ 'drop' ] ],
	protect_pre: [ [
		'type nat hook prerouting priority dstnat + 5; policy accept;',
		'iifname @protect_dns_devs jump protect_dns' ] ],
	protect_dns: [ [
		'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4',
		'fib daddr type != unicast tcp dport 53 reject with tcp reset',
		'fib daddr type != unicast udp dport 53 reject' ] ],
	protect_in: [ [
		'type filter hook input priority filter - 5; policy accept;',
		'iifname @protect_dns_devs jump protect_in_check' ], [
		'type filter hook input priority filter - 5; policy accept;',
		'iifname @protected_devs jump protect_in_check' ] ],
	protect_in_check: [ [
		'ct status dnat accept',
		'meta l4proto { tcp, udp } th dport 53 ct mark & 0x00004000 == 0x00004000 accept',
		'meta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | 0x00004000 accept',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ], [
		'ct status dnat accept',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ] ],
	// The uid line is checked apart (UID_RULE, and the model's uid).
	engine_out: [ [
		'type filter hook output priority filter - 10; policy accept;',
		'UID' ] ],
	engine_egress: [
		[ 'oifname @engine_if ip daddr . tcp dport @engine_ep4 accept',
			'oifname @engine_if ip daddr . udp dport @engine_ep4 accept',
			'oifname . ip6 daddr . meta l4proto @engine_env6 accept',
			'oifname . ip daddr . meta l4proto @engine_env4 accept',
			'counter name burrow_engine_drops drop' ],
		[ 'counter name burrow_engine_drops drop' ] ]
};
// What each chain needs declared before it may be loaded.
const CHAIN_NEEDS = {
	protect_fwd: [ 'protected_devs', 'protect_out', 'protect_back' ],
	protect_pre: [ 'protect_dns_devs', 'protect_dns' ],
	protect_dns: [ 'protect_dns4' ],
	protect_in: [ 'protect_in_check' ],
	engine_out: [ 'engine_egress' ],
	engine_egress: [ 'burrow_engine_drops' ]
};
const ALLOWED_SETS = {
	protected_devs: [ 'set', 'ifname' ],
	protect_dns_devs: [ 'set', 'ifname' ],
	protect_local4: [ 'set', 'ifname . ipv4_addr', 'interval' ],
	protect_pairs: [ 'set', 'ifname . ifname' ],
	protect_rpairs: [ 'set', 'ifname . ifname' ],
	protect_dns4: [ 'map', 'ifname : ipv4_addr' ],
	engine_ep4: [ 'set', 'ipv4_addr . inet_service' ],
	engine_if: [ 'set', 'ifname' ],
	engine_env6: [ 'set', 'ifname . ipv6_addr . inet_proto' ],
	engine_env4: [ 'set', 'ifname . ipv4_addr . inet_proto' ]
};

function q_ifname(x) {
	let m = match(x, /^"([A-Za-z0-9._@:+-]{1,15})"$/);
	return m ? m[1] : null;
}
function int_in(x, lo, hi) {
	return match(x, /^[0-9]{1,10}$/) && int(x) >= lo && int(x) <= hi;
}
// One element of a set of type `typ`, as its canonical string, or null.
function element(typ, x) {
	let p;
	if (typ == 'ifname')
		return q_ifname(x);
	if (typ == 'ifname . ifname') {
		p = split(x, ' . ');
		return (length(p) == 2 && q_ifname(p[0]) && q_ifname(p[1])) ? q_ifname(p[0]) + '>' + q_ifname(p[1]) : null;
	}
	if (typ == 'ifname . ipv4_addr') {
		p = split(x, ' . ');
		let nm = (length(p) == 2 && q_ifname(p[0])) ? match(p[1], /^([0-9.]+)\/([0-9]{1,2})$/) : null;
		return (nm && addr(nm[1], 4) == nm[1] && int_in(nm[2], 1, 32)) ? q_ifname(p[0]) + '|' + p[1] : null;
	}
	if (typ == 'ifname : ipv4_addr') {
		p = split(x, ' : ');
		return (length(p) == 2 && q_ifname(p[0]) && addr(p[1], 4) == p[1]) ? q_ifname(p[0]) + ':' + p[1] : null;
	}
	if (typ == 'ipv4_addr . inet_service') {
		p = split(x, ' . ');
		return (length(p) == 2 && addr(p[0], 4) == p[0] && int_in(p[1], 1, 65535)) ? p[0] + ':' + int(p[1]) : null;
	}
	if (typ == 'ifname . ipv6_addr . inet_proto' || typ == 'ifname . ipv4_addr . inet_proto') {
		p = split(x, ' . ');
		let len = (typ == 'ifname . ipv6_addr . inet_proto') ? 16 : 4;
		return (length(p) == 3 && q_ifname(p[0]) && addr(p[1], len) == p[1] && int_in(p[2], 0, 255))
			? q_ifname(p[0]) + '|' + p[1] + '|' + int(p[2]) : null;
	}
	return null;
}

// The elements of every set the model admits, keyed like element().
function admitted(model) {
	let m = clean(model);
	let out = { protected_devs: {}, protect_dns_devs: {}, protect_local4: {}, protect_pairs: {}, protect_rpairs: {},
		protect_dns4: {}, engine_ep4: {}, engine_if: {}, engine_env6: {}, engine_env4: {} };
	for (let x in local_elements(m)) {
		let p = split(x, ' . ');
		out.protect_local4[q_ifname(p[0]) + '|' + p[1]] = true;
	}
	for (let c in m.claims) {
		out.protected_devs[c.dev] = true;
		if (!c.dns_off)
			out.protect_dns_devs[c.dev] = true;
		if (c.committed) {
			out.protect_pairs[c.dev + '>' + c.tun] = true;
			out.protect_rpairs[c.tun + '>' + c.dev] = true;
		}
		if (c.dns4)
			out.protect_dns4[c.dev + ':' + c.dns4] = true;
	}
	for (let e in m.engines) {
		out.engine_if[e.bound_if] = true;
		for (let p in e.endpoints)
			out.engine_ep4[p.addr + ':' + p.port] = true;
		for (let x in e.envelope)
			out[(x.family == 'ipv6') ? 'engine_env6' : 'engine_env4'][x.dev + '|' + x.addr + '|' + x.proto] = true;
	}
	return { sets: out, uid: m.uid };
}

// Why batch `text` must not be loaded: a list of problems, empty when every
// line is one the grammar knows. With `model` ({ uid, claims, engines }),
// every identity in the batch must also be one the model admits.
function check(text, model) {
	if (type(text) != 'string' || !length(text))
		return [ 'no batch' ];
	let out = [];
	let want = (model != null) ? admitted(model) : null;
	let lines = split(text, '\n');
	if (lines[length(lines) - 1] != '')
		return [ 'the batch does not end with a line break' ];
	if (lines[0] != 'table inet burrow {}' || lines[1] != 'delete table inet burrow' || lines[2] != 'table inet burrow {')
		return [ 'the batch does not replace table inet burrow as one transaction' ];
	let declared = {}, needs = [], epoch = null, counter_epoch = null;
	let in_all = false, in_marks = false;
	let i = 3, closed = false;
	let n = length(lines) - 1;
	while (i < n && !closed) {
		let l = lines[i];
		let m;
		if (l == '}') {
			closed = true;
			i++;
			break;
		}
		if ((m = match(l, /^\tcomment "burrow epoch ([0-9]+) [0-9a-f]{8}"$/))) {
			if (epoch != null)
				push(out, 'a second comment');
			epoch = m[1];
			i++;
			continue;
		}
		if ((m = match(l, /^\tcounter (burrow_epoch_([0-9]+)|burrow_engine_drops) \{$/))) {
			if (declared[m[1]])
				push(out, 'counter ' + m[1] + ' declared twice');
			declared[m[1]] = true;
			if (m[2] != null) {
				if (counter_epoch != null)
					push(out, 'a second epoch counter');
				counter_epoch = m[2];
			}
			if (lines[i + 1] != '\t}')
				push(out, 'counter ' + m[1] + ' has a body');
			i += 2;
			continue;
		}
		if ((m = match(l, /^\t(set|map) ([a-z0-9_]+) \{$/))) {
			let kind = m[1], name = m[2];
			let spec = ALLOWED_SETS[name];
			if (!spec || spec[0] != kind) {
				push(out, 'unknown ' + kind + ' ' + name);
				i++;
				continue;
			}
			if (declared[name])
				push(out, name + ' declared twice');
			declared[name] = true;
			if (lines[i + 1] != '\t\ttype ' + spec[1])
				push(out, name + ': not of type ' + spec[1]);
			i += 2;
			if (spec[2] != null) {
				if (lines[i] != '\t\tflags ' + spec[2])
					push(out, name + ': not flagged ' + spec[2]);
				else
					i++;
			}
			if ((m = match(lines[i], /^\t\telements = \{ (.*) \}$/))) {
				for (let x in split(m[1], ', ')) {
					let e = element(spec[1], x);
					if (e == null)
						push(out, name + ': not an element of its type: ' + x);
					else if (want && !want.sets[name][e])
						push(out, name + ': ' + x + ' is not admitted');
				}
				i++;
			}
			if (lines[i] != '\t}')
				push(out, name + ': unexpected line: ' + lines[i]);
			i++;
			continue;
		}
		if ((m = match(l, /^\tchain ([a-z_]+) \{$/))) {
			let name = m[1];
			let bodies = ALLOWED_CHAINS[name];
			let body = [];
			i++;
			while (i < n && lines[i] != '\t}') {
				push(body, lines[i]);
				i++;
			}
			i++;
			if (!bodies) {
				push(out, 'unknown chain ' + name);
				continue;
			}
			if (declared[name])
				push(out, 'chain ' + name + ' declared twice');
			declared[name] = true;
			let fits = false;
			for (let b in bodies) {
				if (length(b) != length(body))
					continue;
				let same = true;
				for (let k = 0; k < length(b); k++) {
					if (b[k] == 'UID') {
						let um = match(body[k], /^\t\t(.*)$/);
						let u = um ? match(um[1], UID_RULE) : null;
						if (!u || (want && (want.uid == null || int(u[1]) != want.uid)))
							same = false;
					} else if (body[k] != '\t\t' + b[k]) {
						same = false;
					}
				}
				if (same)
					fits = true;
			}
			if (!fits)
				push(out, 'chain ' + name + ' is not one the grammar knows: ' + join(' | ', map(body, (x) => trim(x))));
			for (let x in (CHAIN_NEEDS[name] || []))
				push(needs, [ name, x ]);
			// Every set a rule of the chain names must be declared too.
			for (let bl in body)
				for (let sm in match(bl, /@([a-z0-9_]+)/g))
					push(needs, [ name, sm[1] ]);
			if (index(body, '\t\tiifname . oifname @protect_pairs accept') >= 0)
				push(needs, [ name, 'protect_pairs' ]);
			if (index(body, '\t\tiifname . oifname @protect_rpairs accept') >= 0)
				push(needs, [ name, 'protect_rpairs' ]);
			if (length(body) == 5 && name == 'engine_egress')
				for (let x in [ 'engine_if', 'engine_ep4', 'engine_env6', 'engine_env4' ])
					push(needs, [ name, x ]);
			// A new DNS flow to the router passes protect_in_check only
			// because protect_pre refused every one nobody redirected: that
			// check needs burrow's NAT chain, over the same devices.
			if (name == 'protect_in_check' && index(body, '\t\t' + PROTECT_IN_CHECK[2]) >= 0) {
				in_marks = true;
				push(needs, [ name, 'protect_pre' ], [ name, 'protect_dns' ]);
			}
			if (name == 'protect_in' && index(body, '\t\t' + PROTECT_IN_ALL[1]) >= 0)
				in_all = true;
			continue;
		}
		push(out, 'a line the grammar does not know: ' + l);
		i++;
	}
	if (!closed)
		push(out, 'the table is not closed');
	for (; i < n; i++)
		push(out, 'text after the table: ' + lines[i]);
	if (epoch == null || counter_epoch == null || epoch != counter_epoch)
		push(out, 'the epoch counter and the comment do not name one epoch');
	for (let x in needs)
		if (!declared[x[1]])
			push(out, 'chain ' + x[0] + ' needs ' + x[1] + ', which is not declared');
	if (in_marks && in_all)
		push(out, 'chain protect_in_check lets new DNS flows of every protected device through, ' +
			'but protect_pre refuses them only for the devices with a resolver variant');
	return out;
}

return { render, render_fallback, check, fnv };
