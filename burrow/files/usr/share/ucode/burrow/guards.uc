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
//     `meta skuid <engine uid>` (the engine's own sockets), `ip daddr
//     @protect_nets4` / `ip6 daddr @protect_nets6` (the protected networks'
//     own prefixes, for the router's own packets). Forwarded traffic of any
//     other network, kernel WireGuard and the kernel's own tunnel
//     encapsulation carry none of them and never enter a chain that can
//     drop;
//   * no negated test anywhere, so no drop can follow a non-match of
//     anything but a refusal's own source (protect_src) or of the device a
//     router's packet into a protected network leaves by (protect_own);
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
//                is rejected, so a client fails at once, when its source is
//                an address of the network it came from (protect_src);
//                anything else is dropped;
//   protect_own_out  the router's own packets addressed into a protected
//                network leave only by that network's device (or stay on
//                the router): an answer of the router's (an ICMP error that
//                quotes a refused packet, a DNS refusal, an echo reply)
//                that a routing rule of the owner's would send out through
//                an uplink is dropped where it leaves, whatever the rule
//                keys on (TOS, protocol, a reflected mark);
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
//                than the guard) is refused. Both DNS refusals, like
//                protect_out's, answer only a source of D's own network
//                (protect_src) and drop the rest;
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

// A network as `addr/len` (IPv4 or IPv6): { fam: 4|6, bytes, len, net }
// with the host bits cleared and `net` in canonical text, or null.
function prefix(s) {
	let m = (type(s) == 'string') ? match(s, /^([0-9A-Fa-f:.]+)\/([0-9]{1,3})$/) : null;
	let a = m ? iptoarr(m[1]) : null;
	if (type(a) != 'array' || (length(a) != 4 && length(a) != 16))
		return null;
	let len = int(m[2]), bits = length(a) * 8;
	if (len > bits)
		return null;
	let left = len;
	for (let i = 0; i < length(a); i++, left -= 8)
		a[i] = a[i] & ((left >= 8) ? 0xff : ((left > 0) ? ((0xff << (8 - left)) & 0xff) : 0));
	return { fam: (bits == 32) ? 4 : 6, bytes: a, len: len, net: arrtoip(a) + '/' + len };
}

// Whether prefix `o` holds every address of prefix `p`.
function holds(o, p) {
	if (o.fam != p.fam || o.len > p.len)
		return false;
	let left = o.len;
	for (let i = 0; left > 0; i++, left -= 8) {
		let mask = (left >= 8) ? 0xff : ((0xff << (8 - left)) & 0xff);
		if ((p.bytes[i] & mask) != o.bytes[i])
			return false;
	}
	return true;
}

// A protected network's own prefix, as the guard may name it: an IPv4
// network no wider than /8 outside 0/8, loopback, link-local, multicast and
// above; an IPv6 network no wider than /16 in global unicast (2000::/3) or
// unique local (fc00::/7) space. A link-local prefix is the same on every
// link and never one network's own.
function own_prefix(s) {
	let p = prefix(s);
	if (p == null)
		return null;
	let b = p.bytes;
	if (p.fam == 4)
		return (p.len >= 8 && b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254)) ? p : null;
	return (p.len >= 16 && ((b[0] & 0xe0) == 0x20 || (b[0] & 0xfe) == 0xfc)) ? p : null;
}

// The own networks of the claimed devices, from netifd's dump `data`: each
// interface of a claim (by its name, or by its device) gives its IPv4 and
// IPv6 addresses and IPv6 prefix assignments, as networks. A network that
// overlaps one of another device's is left out: the router's own packets
// to it may rightly leave by that device. [ { dev, net } ].
function claimed_nets(claims, data) {
	let by_net = {}, devs = {};
	for (let c in ((type(claims) == 'array') ? claims : [])) {
		if (type(c) != 'object' || !ifname(c.dev))
			continue;
		devs[c.dev] = true;
		if (type(c.net) == 'string')
			by_net[c.net] = c.dev;
	}
	let mine = [], other = [];
	for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : [])) {
		if (type(ifc) != 'object')
			continue;
		let dev = by_net[ifc.interface] || (devs[ifc.l3_device] ? ifc.l3_device : null);
		for (let k in [ 'ipv4-address', 'ipv6-address', 'ipv6-prefix-assignment' ])
			for (let a in ((type(ifc[k]) == 'array') ? ifc[k] : [])) {
				let p = (type(a) == 'object' && type(a.mask) == 'int') ? prefix(a.address + '/' + a.mask) : null;
				if (p == null)
					continue;
				if (dev == null)
					push(other, p);
				else if (own_prefix(p.net) != null)
					push(mine, { dev: dev, p: p });
			}
	}
	let out = [], seen = {};
	for (let x in mine) {
		if (seen[x.dev + ' ' + x.p.net])
			continue;
		let clash = false;
		for (let o in other)
			if (holds(o, x.p) || holds(x.p, o))
				clash = true;
		for (let y in mine)
			if (y.dev != x.dev && (holds(y.p, x.p) || holds(x.p, y.p)))
				clash = true;
		if (clash)
			continue;
		seen[x.dev + ' ' + x.p.net] = true;
		push(out, { dev: x.dev, net: x.p.net });
	}
	return out;
}

// The model, with everything that is not what it claims to be left out:
// { claims: [ { dev, tun, dns4, committed } ], engines: [ { bound_if, endpoints, envelope } ],
//   uid, locals: [ { dev, net } ], nets: [ { dev, net } ] }. A net is a
// claimed device's own network (own_prefix). A claim is committed only when it says so (committed === true):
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
	let claimed = {};
	for (let c in claims)
		claimed[c.dev] = true;
	let nets = [];
	for (let x in ((type(model.nets) == 'array') ? model.nets : [])) {
		let p = (type(x) == 'object' && ifname(x.dev) && claimed[x.dev]) ? own_prefix(x.net) : null;
		if (p != null)
			push(nets, { dev: x.dev, ...p });
	}
	return { claims: claims, engines: engines, uid: uid, locals: locals, nets: nets };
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

// A refusal is answered (an ICMP error, a TCP reset) so that a client fails
// at once. The answer is the router's own packet and quotes the refused one,
// so it is sent only to a source of the network the packet came in from:
// one that network does not hold is routed elsewhere, out through an
// uplink. protect_src passes such a source back to the refusal and drops
// anything else. That the answer to a source of the network leaves by that
// network's device, whatever the owner's routing rules do with the router's
// own packets, is protect_own_out's.
const PROTECT_SRC = [
	'iifname . ip saddr @protect_own4 return',
	'iifname . ip6 saddr @protect_own6 return',
	'drop'
];
const REFUSE_OUT = [
	'jump protect_src',
	'reject with icmpx type admin-prohibited'
];
// The router's own packets into a protected network: checked after they
// are routed, at the device they leave by, so nothing about their route is
// predicted. Into the network's own device, or to the router's own address
// (loopback), they pass; by any other device they are dropped.
const PROTECT_OWN_OUT = [
	'type filter hook output priority filter - 20; policy accept;',
	'ip daddr @protect_nets4 jump protect_own',
	'ip6 daddr @protect_nets6 jump protect_own'
];
const PROTECT_OWN = [
	'oifname "lo" accept',
	'oifname . ip daddr @protect_own4 accept',
	'oifname . ip6 daddr @protect_own6 accept',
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
const DNS_REFUSE = [
	'meta l4proto { tcp, udp } th dport 53 jump protect_src',
	'tcp dport 53 reject with tcp reset',
	'udp dport 53 reject'
];
const PROTECT_IN_CHECK = [
	'ct status dnat accept',
	'meta l4proto { tcp, udp } th dport 53 ct mark & ' + DNS_CT_MARK + ' == ' + DNS_CT_MARK + ' accept',
	'meta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | ' + DNS_CT_MARK + ' accept',
	...DNS_REFUSE
];
// The minimal table has no NAT chain of its own to tell a flow nobody
// redirected from one the user's rule left as it was: only a changed
// destination passes there.
const PROTECT_IN_CHECK_ALL = [
	'ct status dnat accept',
	...DNS_REFUSE
];
const PROTECT_DNS = [
	'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4',
	'fib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src',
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

// The protected networks of family `fam` as set elements: with their
// device (`by_dev`) or alone. No element inside another of the same set (an
// interval set refuses overlaps), sorted.
function net_elements(m, fam, by_dev) {
	let out = [];
	for (let x in m.nets) {
		if (x.fam != fam)
			continue;
		let inside = false;
		for (let o in m.nets)
			if (o !== x && (!by_dev || o.dev == x.dev) && holds(o, x) && (o.len < x.len || o.net < x.net))
				inside = true;
		if (!inside)
			push(out, by_dev ? quoted(x.dev) + ' . ' + x.net : x.net);
	}
	return sort(uniq(out));
}

// The sets and chains of the router's own answers, in both batches.
function answer_blocks(m) {
	return set_block('protect_own4', 'ifname . ipv4_addr', net_elements(m, 4, true), 'set', 'interval') +
		set_block('protect_own6', 'ifname . ipv6_addr', net_elements(m, 6, true), 'set', 'interval') +
		set_block('protect_nets4', 'ipv4_addr', net_elements(m, 4, false), 'set', 'interval') +
		set_block('protect_nets6', 'ipv6_addr', net_elements(m, 6, false), 'set', 'interval') +
		chain_block('protect_src', PROTECT_SRC) +
		chain_block('protect_own_out', PROTECT_OWN_OUT) +
		chain_block('protect_own', PROTECT_OWN);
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
	t += answer_blocks(m);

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
// the router is refused, answered as in the full one (protect_src,
// protect_own_out). No maps. No engine is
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
	t += answer_blocks(m);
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
			'jump protect_src', 'reject with icmpx type admin-prohibited' ],
		[ 'jump protect_src', 'reject with icmpx type admin-prohibited' ] ],
	protect_src: [ [
		'iifname . ip saddr @protect_own4 return',
		'iifname . ip6 saddr @protect_own6 return',
		'drop' ] ],
	protect_own_out: [ [
		'type filter hook output priority filter - 20; policy accept;',
		'ip daddr @protect_nets4 jump protect_own',
		'ip6 daddr @protect_nets6 jump protect_own' ] ],
	protect_own: [ [
		'oifname "lo" accept',
		'oifname . ip daddr @protect_own4 accept',
		'oifname . ip6 daddr @protect_own6 accept',
		'drop' ] ],
	protect_back: [
		[ 'iifname . oifname @protect_rpairs accept',
			'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept', 'drop' ],
		[ 'drop' ] ],
	protect_pre: [ [
		'type nat hook prerouting priority dstnat + 5; policy accept;',
		'iifname @protect_dns_devs jump protect_dns' ] ],
	protect_dns: [ [
		'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4',
		'fib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src',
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
		'meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ], [
		'ct status dnat accept',
		'meta l4proto { tcp, udp } th dport 53 jump protect_src',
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
// A refusal answers only through protect_src, and only with the check of
// the router's own packets in place: protect_src needs protect_own_out.
const CHAIN_NEEDS = {
	protect_fwd: [ 'protected_devs', 'protect_out', 'protect_back' ],
	protect_out: [ 'protect_src' ],
	protect_src: [ 'protect_own_out' ],
	protect_own_out: [ 'protect_own' ],
	protect_pre: [ 'protect_dns_devs', 'protect_dns' ],
	protect_dns: [ 'protect_dns4', 'protect_src' ],
	protect_in: [ 'protect_in_check' ],
	protect_in_check: [ 'protect_src' ],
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
	protect_own4: [ 'set', 'ifname . ipv4_addr', 'interval' ],
	protect_own6: [ 'set', 'ifname . ipv6_addr', 'interval' ],
	protect_nets4: [ 'set', 'ipv4_addr', 'interval' ],
	protect_nets6: [ 'set', 'ipv6_addr', 'interval' ],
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
	if (typ == 'ifname . ipv6_addr' || typ == 'ipv4_addr' || typ == 'ipv6_addr') {
		let dev = null;
		if (typ == 'ifname . ipv6_addr') {
			p = split(x, ' . ');
			if (length(p) != 2 || !q_ifname(p[0]))
				return null;
			dev = q_ifname(p[0]);
			x = p[1];
		}
		let q = own_prefix(x);
		if (q == null || q.net != x || q.fam != ((typ == 'ipv4_addr') ? 4 : 6))
			return null;
		return (dev != null) ? dev + '|' + x : x;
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
		protect_dns4: {}, protect_own4: {}, protect_own6: {}, protect_nets4: {}, protect_nets6: {},
		engine_ep4: {}, engine_if: {}, engine_env6: {}, engine_env4: {} };
	for (let x in local_elements(m)) {
		let p = split(x, ' . ');
		out.protect_local4[q_ifname(p[0]) + '|' + p[1]] = true;
	}
	for (let x in m.nets) {
		out[(x.fam == 4) ? 'protect_own4' : 'protect_own6'][x.dev + '|' + x.net] = true;
		out[(x.fam == 4) ? 'protect_nets4' : 'protect_nets6'][x.net] = true;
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

return { render, render_fallback, check, fnv, claimed_nets };
