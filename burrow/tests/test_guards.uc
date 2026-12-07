#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The renderer of `table inet burrow` (burrow.guards): the guards of the
// protected networks of process tunnels and the egress filter of their
// engines, as one nft batch that replaces the table atomically and carries
// its own epoch.
//
// The rules every rendering keeps, and the static check enforces:
//
//   * a base chain has policy accept and nothing but jumps on a positive
//     match of an identity burrow owns: `iifname @protected_devs`,
//     `oifname @protected_devs`, `meta skuid <engine uid>`, the protected
//     networks' own prefixes (`ip daddr @protect_nets4`);
//   * no negated test anywhere, and no drop or reject in a base chain;
//   * protocols by number (`meta l4proto 4` is IPv4-in-IP);
//   * the engine's egress has no loopback exemption.
//
// Run via tests/run.sh; the same tables are loaded into a real kernel by
// tests/netns/run.sh.

'use strict';

const G = require('burrow.guards');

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
function has(text, piece) {
	return index(text, piece) >= 0;
}
// The lines of chain `name` in a rendered batch, read independently of the
// module: from its opening line to the first lone closing brace.
function chain_lines(text, name) {
	let lines = split(text, '\n');
	let i = index(lines, '\tchain ' + name + ' {');
	if (i < 0)
		return null;
	let out = [];
	i++;
	while (i < length(lines) && lines[i] != '\t}') {
		if (trim(lines[i]) != '')
			push(out, trim(lines[i]));
		i++;
	}
	return out;
}

function eq_chain(name, text, want) {
	let got = chain_lines(text, name);
	ok('chain ' + name + ': ' + join(' | ', want), sprintf('%J', got) == sprintf('%J', want), { got: got });
}

const MODEL = {
	epoch: 7,
	uid: 427,
	claims: [
		{ instance: 'main', dev: 'br-guest', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
		{ instance: 'main', dev: 'br-iot', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
		{ instance: 'kids', dev: 'br-kids', tun: 'pv_kids', dns4: null, committed: true }
	],
	engines: [
		{ instance: 'main', bound_if: 'ds-wan_4', endpoints: [ { addr: '185.199.0.10', port: 443 } ],
			envelope: [ { dev: 'eth1', family: 'ipv6', addr: '2001:db8::af7', proto: 4 } ] },
		{ instance: 'kids', bound_if: 'eth2', endpoints: [ { addr: '198.51.100.20', port: 443 } ],
			envelope: [ { dev: 'eth2', family: 'ipv4', addr: '198.51.100.99', proto: 4 } ] }
	],
	nets: [ { dev: 'br-guest', net: '192.168.3.0/24' }, { dev: 'br-guest', net: 'fd00:3::/64' },
		{ dev: 'br-iot', net: '192.168.4.0/24' }, { dev: 'br-iot', net: '2001:db8:4::/64' },
		{ dev: 'br-kids', net: '10.20.0.0/16' } ]
};

// ── the full batch ───────────────────────────────────────────────────────
{
	let t = G.render(MODEL);
	ok('the batch replaces the table in one transaction',
		index(t, 'table inet burrow {}\ndelete table inet burrow\ntable inet burrow {') == 0, t);
	ok('and names its own epoch: a counter and the table comment',
		has(t, '\tcounter burrow_epoch_7 {\n\t}') && match(t, /\tcomment "burrow epoch 7 [0-9a-f]{8}"/) != null, t);
	ok('the drop counter is declared', has(t, '\tcounter burrow_engine_drops {\n\t}'), t);
	ok('protected_devs holds the admitted devices',
		has(t, 'set protected_devs {\n\t\ttype ifname\n\t\telements = { "br-guest", "br-iot", "br-kids" }'), t);
	ok('protect_pairs maps each device to its own tunnel only',
		has(t, 'elements = { "br-guest" . "pv_main", "br-iot" . "pv_main", "br-kids" . "pv_kids" }'), t);
	ok('protect_rpairs is the reverse direction',
		has(t, 'elements = { "pv_main" . "br-guest", "pv_main" . "br-iot", "pv_kids" . "br-kids" }'), t);
	// A claim not committed: its device is guarded, and forwards nowhere,
	// not into its own tunnel either.
	let m = json(sprintf('%J', MODEL));
	m.claims[2].committed = false;
	m.claims[1].committed = 'yes';
	let u = G.render(m);
	ok('an uncommitted claim\'s device is guarded like the others',
		has(u, 'set protected_devs {\n\t\ttype ifname\n\t\telements = { "br-guest", "br-iot", "br-kids" }'), u);
	ok('but has no pair in either direction (committed is true, nothing else)',
		has(u, 'set protect_pairs {\n\t\ttype ifname . ifname\n\t\telements = { "br-guest" . "pv_main" }') &&
		has(u, 'set protect_rpairs {\n\t\ttype ifname . ifname\n\t\telements = { "pv_main" . "br-guest" }'), u);
	ok('and the static check accepts the batch, and refuses a pair of an uncommitted claim',
		!length(G.check(u, m)) && length(G.check(replace(u, '{ "br-guest" . "pv_main" }',
			'{ "br-guest" . "pv_main", "br-kids" . "pv_kids" }'), m)) > 0, G.check(u, m));
	m.claims = map(m.claims, (c) => ({ ...c, committed: false }));
	u = G.render(m);
	ok('no claim committed: both pair sets are declared, empty, and the batch passes the check',
		has(u, 'set protect_pairs {\n\t\ttype ifname . ifname\n\t}') &&
		has(u, 'set protect_rpairs {\n\t\ttype ifname . ifname\n\t}') && !length(G.check(u)), [ u, G.check(u) ]);
	ok('the DNS map holds a resolver only where one is known',
		has(t, 'map protect_dns4 {\n\t\ttype ifname : ipv4_addr\n\t\telements = { "br-guest" : 94.140.14.14, ' +
			'"br-iot" : 94.140.14.14 }'), t);
	ok('the engine endpoints, by address and port',
		has(t, 'set engine_ep4 {\n\t\ttype ipv4_addr . inet_service\n\t\telements = { 185.199.0.10 . 443, ' +
			'198.51.100.20 . 443 }'), t);
	ok('the engines\' bound devices', has(t, 'set engine_if {\n\t\ttype ifname\n\t\telements = { "ds-wan_4", "eth2" }'), t);
	ok('the IPv4-in-IPv6 envelope: device, remote, protocol 4',
		has(t, 'set engine_env6 {\n\t\ttype ifname . ipv6_addr . inet_proto\n\t\telements = { "eth1" . 2001:db8::af7 . 4 }'), t);
	ok('the IPv4-in-IPv4 envelope', has(t, 'set engine_env4 {\n\t\ttype ifname . ipv4_addr . inet_proto\n\t\t' +
		'elements = { "eth2" . 198.51.100.99 . 4 }'), t);

	eq_chain('protect_fwd', t, [
		'type filter hook forward priority filter - 20; policy accept;',
		'iifname @protected_devs jump protect_out',
		'oifname @protected_devs jump protect_back' ]);
	eq_chain('protect_out', t, [
		'iifname . oifname @protect_pairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		'jump protect_src',
		'reject with icmpx type admin-prohibited' ]);
	eq_chain('protect_back', t, [
		'iifname . oifname @protect_rpairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		'drop' ]);
	eq_chain('protect_pre', t, [
		'type nat hook prerouting priority dstnat + 5; policy accept;',
		'iifname @protect_dns_devs jump protect_dns' ]);
	eq_chain('protect_dns', t, [
		'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4',
		'fib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'fib daddr type != unicast tcp dport 53 reject with tcp reset',
		'fib daddr type != unicast udp dport 53 reject' ]);
	eq_chain('protect_in', t, [
		'type filter hook input priority filter - 5; policy accept;',
		'iifname @protect_dns_devs jump protect_in_check' ]);
	eq_chain('protect_in_check', t, [
		'ct status dnat accept',
		'meta l4proto { tcp, udp } th dport 53 ct mark & 0x00004000 == 0x00004000 accept',
		'meta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | 0x00004000 accept',
		'meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ]);
	eq_chain('engine_out', t, [
		'type filter hook output priority filter - 10; policy accept;',
		'meta skuid 427 jump engine_egress' ]);
	eq_chain('engine_egress', t, [
		'oifname @engine_if ip daddr . tcp dport @engine_ep4 accept',
		'oifname @engine_if ip daddr . udp dport @engine_ep4 accept',
		'oifname . ip6 daddr . meta l4proto @engine_env6 accept',
		'oifname . ip daddr . meta l4proto @engine_env4 accept',
		'counter name burrow_engine_drops drop' ]);
	eq_chain('protect_src', t, [
		'iifname . ip saddr @protect_own4 return',
		'iifname . ip6 saddr @protect_own6 return',
		'drop' ]);
	eq_chain('protect_own_out', t, [
		'type filter hook output priority filter - 20; policy accept;',
		'ip daddr @protect_nets4 jump protect_own',
		'ip6 daddr @protect_nets6 jump protect_own' ]);
	eq_chain('protect_own', t, [
		'oifname "lo" accept',
		'oifname . ip daddr @protect_own4 accept',
		'oifname . ip6 daddr @protect_own6 accept',
		'drop' ]);
	ok('the protected networks\' own prefixes, with their devices and alone',
		has(t, 'set protect_own4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t\telements = { "br-guest" . 192.168.3.0/24, ' +
			'"br-iot" . 192.168.4.0/24, "br-kids" . 10.20.0.0/16 }') &&
		has(t, 'set protect_own6 {\n\t\ttype ifname . ipv6_addr\n\t\tflags interval\n\t\telements = { "br-guest" . fd00:3::/64, ' +
			'"br-iot" . 2001:db8:4::/64 }') &&
		has(t, 'set protect_nets4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 10.20.0.0/16, 192.168.3.0/24, ' +
			'192.168.4.0/24 }') &&
		has(t, 'set protect_nets6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { 2001:db8:4::/64, fd00:3::/64 }'), t);
	let p = G.check(t, MODEL);
	ok('the full batch passes the static check, against its own model', length(p) == 0, p);
}

// ── shapes ───────────────────────────────────────────────────────────────
{
	let t = G.render({ epoch: 1, uid: 427, claims: MODEL.claims, engines: [] });
	ok('claims and no admitted engine: the engine filter is still there, admitting nothing',
		has(t, 'meta skuid 427 jump engine_egress') && has(t, 'set engine_ep4 {\n\t\ttype ipv4_addr . inet_service\n\t}'),
		t);
	t = G.render({ epoch: 1, uid: null, claims: MODEL.claims, engines: [] });
	ok('no engine user: no engine chains at all', !has(t, 'skuid') && !has(t, 'engine_egress'), t);
	ok('and the protect chains stay', has(t, 'chain protect_fwd'), t);
	ok('no claims and no engines: nothing to render', G.render({ epoch: 1, uid: 427, claims: [], engines: [] }) == null);
}

// ── inputs that are not what they claim are left out ─────────────────────
{
	let t = G.render({ epoch: 2, uid: 427, claims: [
		{ instance: 'a', dev: 'br-guest', tun: 'pv_a', dns4: '94.140.14.14' },
		{ instance: 'a', dev: 'bad"dev', tun: 'pv_a' },
		{ instance: 'a', dev: 'br-x', tun: 'pv_a', dns4: '1.2.3.4; drop' },
		{ instance: 'a', dev: 'thisnameiswaytoolong', tun: 'pv_a' }
	], engines: [ { instance: 'a', bound_if: 'eth1', endpoints: [ { addr: '1.2.3.4 } drop {', port: 443 },
		{ addr: '192.0.2.1', port: 70000 } ], envelope: [ { dev: 'eth1', family: 'ipv6', addr: 'nonsense', proto: 4 } ] } ] });
	ok('an ifname with a quote is never rendered', !has(t, 'bad'), t);
	ok('nor one longer than 15 characters', !has(t, 'thisnameis'), t);
	ok('a resolver that is no address is left out, the device stays', has(t, '"br-x"') && !has(t, '1.2.3.4;'), t);
	ok('an endpoint that is no address, or a port out of range, is left out', !has(t, '} drop {') && !has(t, '70000'), t);
	ok('an envelope element that is no address is left out', !has(t, 'nonsense'), t);
	ok('and the result still passes the check', length(G.check(t)) == 0, G.check(t));
	ok('an engine uid of 0 renders no engine filter', !has(G.render({ epoch: 1, uid: 0, claims: MODEL.claims,
		engines: [] }), 'skuid'));
}

// ── the minimal fallback batch ───────────────────────────────────────────
{
	let t = G.render_fallback(MODEL);
	ok('the fallback replaces the table too, with its epoch',
		index(t, 'table inet burrow {}\ndelete table inet burrow\ntable inet burrow {') == 0 &&
		has(t, 'counter burrow_epoch_7 {'), t);
	ok('and only the device set and the protected networks\' own: no maps, no pairs, no engine sets',
		has(t, 'set protected_devs') && has(t, 'set protect_own4') && has(t, 'set protect_nets6') &&
		!has(t, 'map ') && !has(t, 'protect_pairs') && !has(t, 'engine_ep4') && !has(t, 'engine_if'), t);
	ok('the engine uid stays confined: everything of it is dropped and counted', has(t, 'counter burrow_engine_drops {'),
		t);
	eq_chain('engine_out', t, [
		'type filter hook output priority filter - 10; policy accept;',
		'meta skuid 427 jump engine_egress' ]);
	eq_chain('engine_egress', t, [ 'counter name burrow_engine_drops drop' ]);
	eq_chain('protect_fwd', t, [
		'type filter hook forward priority filter - 20; policy accept;',
		'iifname @protected_devs jump protect_out',
		'oifname @protected_devs jump protect_back' ]);
	eq_chain('protect_out', t, [ 'jump protect_src', 'reject with icmpx type admin-prohibited' ]);
	eq_chain('protect_src', t, [ 'iifname . ip saddr @protect_own4 return', 'iifname . ip6 saddr @protect_own6 return',
		'drop' ]);
	eq_chain('protect_own_out', t, [
		'type filter hook output priority filter - 20; policy accept;',
		'ip daddr @protect_nets4 jump protect_own',
		'ip6 daddr @protect_nets6 jump protect_own' ]);
	eq_chain('protect_own', t, [ 'oifname "lo" accept', 'oifname . ip daddr @protect_own4 accept',
		'oifname . ip6 daddr @protect_own6 accept', 'drop' ]);
	eq_chain('protect_back', t, [ 'drop' ]);
	eq_chain('protect_in_check', t, [ 'ct status dnat accept', 'meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'tcp dport 53 reject with tcp reset', 'udp dport 53 reject' ]);
	ok('the fallback passes the check', length(G.check(t, MODEL)) == 0, G.check(t, MODEL));
	// The minimal table at a cold boot: netifd has not answered, so no
	// network is known. Nothing is answered then: every refusal is dropped.
	let cold = G.render_fallback({ ...MODEL, nets: [] });
	ok('a cold boot\'s minimal table: the sets are empty, and it passes the check',
		has(cold, 'set protect_own4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t}') &&
		has(cold, 'set protect_nets6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t}') &&
		!length(G.check(cold, { ...MODEL, nets: [] })), [ cold, G.check(cold, { ...MODEL, nets: [] }) ]);
	// What the minimal table must keep, checked on its own text.
	for (let c in [
		[ 'a minimal table whose refusal answers every source', 'jump protect_src\n\t\treject', 'reject' ],
		[ 'a minimal table that lets a refusal through', 'jump protect_src\n\t\treject with icmpx type admin-prohibited',
			'jump protect_src\n\t\taccept' ],
		[ 'a minimal table that ends protect_out with a drop and no answer',
			'jump protect_src\n\t\treject with icmpx type admin-prohibited', 'drop' ],
		[ 'a minimal table that answers a source of no protected network',
			'iifname . ip6 saddr @protect_own6 return\n\t\tdrop', 'iifname . ip6 saddr @protect_own6 return' ],
		[ 'a minimal table without the check of the router\'s own packets',
			'\tchain protect_own_out {\n\t\ttype filter hook output priority filter - 20; policy accept;\n' +
			'\t\tip daddr @protect_nets4 jump protect_own\n\t\tip6 daddr @protect_nets6 jump protect_own\n\t}\n', '' ],
		[ 'a minimal table whose DNS refusal answers every source',
			'\t\tmeta l4proto { tcp, udp } th dport 53 jump protect_src\n', '' ]
	]) {
		let bad = replace(t, c[1], c[2]);
		ok('the check refuses ' + c[0], bad != t && length(G.check(bad, MODEL)) > 0, G.check(bad, MODEL));
	}
	let nou = G.render_fallback({ ...MODEL, uid: null });
	ok('a fallback without an engine user has no engine chain', !has(nou, 'skuid'), nou);
	ok('no claims: no fallback either', G.render_fallback({ epoch: 1, uid: 427, claims: [], engines: [] }) == null);
}

// ── the static check catches what must never be loaded ───────────────────
{
	let base = G.render(MODEL);
	for (let c in [
		[ 'a negated identity in a base chain', 'meta skuid 427 jump engine_egress',
			'meta skuid != 427 jump engine_egress' ],
		[ 'a drop in a base chain', 'oifname @protected_devs jump protect_back',
			'oifname @protected_devs jump protect_back\n\t\tdrop' ],
		[ 'a base chain with policy drop', 'type filter hook forward priority filter - 20; policy accept;',
			'type filter hook forward priority filter - 20; policy drop;' ],
		[ 'a base chain matching something other than an owned identity', 'iifname @protect_dns_devs jump protect_dns',
			'ip daddr 0.0.0.0/0 jump protect_dns' ],
		[ 'a loopback exemption in the engine egress', 'oifname @engine_if ip daddr . tcp dport @engine_ep4 accept',
			'oifname "lo" accept\n\t\toifname @engine_if ip daddr . tcp dport @engine_ep4 accept' ],
		[ 'a negated test in a regular chain', 'iifname . oifname @protect_pairs accept',
			'iifname != "x" iifname . oifname @protect_pairs accept' ],
		[ 'a protocol by name that means something else', 'oifname . ip daddr . meta l4proto @engine_env4 accept',
			'meta l4proto ipip accept' ],
		[ 'a negated test in a chain whose rules hold braces', 'th dport 53 dnat ip to iifname map @protect_dns4',
			'th dport != 53 dnat ip to iifname map @protect_dns4' ],
		[ 'a refusal that answers every source', 'jump protect_src\n\t\treject', 'reject' ],
		[ 'a refusal let through', 'jump protect_src\n\t\treject with icmpx type admin-prohibited',
			'jump protect_src\n\t\taccept' ],
		[ 'a source of no protected network passed to the refusal',
			'iifname . ip6 saddr @protect_own6 return\n\t\tdrop', 'iifname . ip6 saddr @protect_own6 return' ],
		[ 'a source checked without its device', 'iifname . ip saddr @protect_own4 return', 'ip saddr @protect_nets4 return' ],
		[ 'a DNS refusal (input) that answers every source',
			'ct mark | 0x00004000 accept\n\t\tmeta l4proto { tcp, udp } th dport 53 jump protect_src\n',
			'ct mark | 0x00004000 accept\n' ],
		[ 'a DNS refusal (prerouting) that answers every source',
			'\t\tfib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src\n', '' ],
		[ 'the router\'s own packets into a protected network let out by any protected device',
			'oifname . ip daddr @protect_own4 accept', 'oifname @protected_devs accept' ],
		[ 'the router\'s own packets into a protected network let out by any device',
			'oifname . ip6 daddr @protect_own6 accept\n\t\tdrop', 'oifname . ip6 daddr @protect_own6 accept' ],
		[ 'the check of the router\'s own packets keyed on something else',
			'ip daddr @protect_nets4 jump protect_own', 'ip daddr 0.0.0.0/0 jump protect_own' ],
		[ 'the check of the router\'s own packets after another output chain',
			'type filter hook output priority filter - 20;', 'type filter hook output priority filter + 20;' ],
		[ 'answers without the check of the router\'s own packets',
			'\tchain protect_own_out {\n\t\ttype filter hook output priority filter - 20; policy accept;\n' +
			'\t\tip daddr @protect_nets4 jump protect_own\n\t\tip6 daddr @protect_nets6 jump protect_own\n\t}\n', '' ],
		[ 'a protected network that is link-local', '"br-guest" . fd00:3::/64', '"br-guest" . fe80::/64' ],
		[ 'a protected network that is the whole address space', '10.20.0.0/16, 192.168.3.0/24', '0.0.0.0/0' ]
	]) {
		let bad = replace(base, c[1], c[2]);
		ok('the check refuses ' + c[0], bad != base && length(G.check(bad)) > 0, G.check(bad));
	}
}

// ── the check is a closed grammar, not a recogniser ──────────────────────
// Valid nft that the kernel would load, each of which the check must refuse
// before anything is loaded: a base chain on one line, a comment before a
// chain's hook, verdict maps, uid ranges, and text it does not know at all.
{
	let base = G.render(MODEL);
	let tail = function(extra) {
		return replace(base, /\}\n$/, extra + '}\n');
	};
	for (let c in [
		[ 'a one-line base chain that drops everything',
			'table inet burrow { chain ordinary { type filter hook output priority -300; policy accept; drop; }; }\n' ],
		[ 'a chain whose hook follows a comment, then drops',
			tail('\tchain sneaky {\n\t\t# a comment first\n\t\ttype filter hook output priority -300; policy accept;\n\t\tdrop\n\t}\n') ],
		[ 'a forward chain with a verdict map that drops',
			tail('\tchain sneaky {\n\t\t# x\n\t\ttype filter hook forward priority -300; policy accept;\n' +
				'\t\tmeta nfproto vmap { ipv4 : drop, ipv6 : drop }\n\t}\n') ],
		[ 'a uid range that takes root and every user',
			tail('\tchain sneaky {\n\t\t# x\n\t\ttype filter hook output priority -300; policy accept;\n' +
				'\t\tmeta skuid 0-4294967294 drop\n\t}\n') ],
		[ 'an extra rule in a known chain', replace(base, '\t\tudp dport 53 reject\n', '\t\tudp dport 53 reject\n\t\tdrop\n') ],
		[ 'a known chain redefined', tail('\tchain protect_fwd {\n\t\ttype filter hook forward priority filter - 20; policy accept;\n\t\tdrop\n\t}\n') ],
		[ 'text the grammar does not know', tail('\tflowtable ft {\n\t\thook ingress priority 0;\n\t}\n') ],
		[ 'a rule spread over two lines', replace(base, '\t\tudp dport 53 reject\n', '\t\tudp dport 53 \\\n\t\treject\n') ],
		[ 'a negation spelled with a keyword', replace(base, 'meta skuid 427 jump engine_egress',
			'meta skuid ne 427 jump engine_egress') ],
		[ 'nothing at all', '' ],
		[ 'only the header', 'table inet burrow {}\ndelete table inet burrow\n' ],
		[ 'a second table', base + 'table inet other {\n}\n' ]
	]) {
		let p = G.check(c[1], MODEL);
		ok('the check refuses ' + c[0], length(p) > 0, p);
	}
	// Against the model: the identities in the table must be the admitted
	// ones.
	let other_uid = G.render({ ...MODEL, uid: 0 + 1000 });
	ok('the check refuses an engine uid that is not the model\'s', length(G.check(other_uid, MODEL)) > 0);
	let other_dev = G.render({ ...MODEL, claims: [ ...MODEL.claims, { instance: 'x', dev: 'eth1', tun: 'pv_x' } ] });
	ok('the check refuses a protected device the model does not admit', length(G.check(other_dev, MODEL)) > 0);
	ok('the check refuses an endpoint the model does not admit', length(G.check(G.render({ ...MODEL, engines: [
		{ instance: 'main', bound_if: 'eth9', endpoints: [ { addr: '203.0.113.1', port: 443 } ], envelope: [] } ] }),
		MODEL)) > 0);
}

// ── the router's local networks, as a WireGuard instance's table has them ──
// A protected network forwards into its tunnel and to the router's local
// networks (the destinations a WireGuard instance's table routes locally),
// keyed on the device and the address together; fw4 still decides what is
// allowed among them. Everything else is refused, an uplink first.
const LMODEL = { ...MODEL, locals: [
	{ dev: 'br-lan', net: '192.168.1.0/24' },
	{ dev: 'wg0', net: '10.28.0.0/24' },
	{ dev: 'eth1', net: '192.168.100.0/24' }
] };
{
	let t = G.render(LMODEL);
	ok('the local networks are one interval set of device and network',
		has(t, 'set protect_local4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t\telements = { ' +
			'"br-lan" . 192.168.1.0/24, "eth1" . 192.168.100.0/24, "wg0" . 10.28.0.0/24 }\n\t}'), t);
	eq_chain('protect_out', t, [
		'iifname . oifname @protect_pairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		'jump protect_src',
		'reject with icmpx type admin-prohibited' ]);
	eq_chain('protect_back', t, [
		'iifname . oifname @protect_rpairs accept',
		'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept',
		'drop' ]);
	let p = G.check(t, LMODEL);
	ok('and the batch passes the check against its model', length(p) == 0, p);
	ok('the check refuses a local network the model does not have',
		length(G.check(replace(t, '"wg0" . 10.28.0.0/24', '"wg0" . 10.28.0.0/24, "ds-wan" . 0.0.0.0/1'), LMODEL)) > 0);
	ok('and one on another device than the model\'s',
		length(G.check(replace(t, '"eth1" . 192.168.100.0/24', '"eth2" . 192.168.100.0/24'), LMODEL)) > 0);
	ok('and the set without its interval flag',
		length(G.check(replace(t, '\t\tflags interval\n', ''), LMODEL)) > 0);
	ok('and a local accept keyed on the address alone',
		length(G.check(replace(t, 'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept', 'ip daddr 192.168.1.0/24 accept'),
			LMODEL)) > 0);
	ok('and one that asks only where a flow goes, not where it comes from',
		length(G.check(replace(t, 'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept', 'oifname . ip daddr @protect_local4 accept'),
			LMODEL)) > 0);
	let none = G.render(MODEL);
	ok('no local networks: the set is declared empty, the rules stay, and it passes',
		has(none, 'set protect_local4 {\n\t\ttype ifname . ipv4_addr\n\t\tflags interval\n\t}') &&
		has(none, 'iifname . ip saddr @protect_local4 oifname . ip daddr @protect_local4 accept') && !length(G.check(none, MODEL)), none);
	let f = G.render_fallback(LMODEL);
	ok('the minimal table has no local networks: cut off, as before',
		!has(f, 'protect_local4') && sprintf('%J', chain_lines(f, 'protect_out')) ==
			sprintf('%J', [ 'jump protect_src', 'reject with icmpx type admin-prohibited' ]), f);
	ok('and the minimal table passes the check', !length(G.check(f, LMODEL)), G.check(f, LMODEL));
}
{
	let t = G.render({ ...MODEL, locals: [
		{ dev: 'br-lan', net: '192.168.1.0/24' },
		{ dev: 'br-lan', net: '192.168.1.0/24' },
		{ dev: 'br-lan', net: '192.168.1.128/25' },
		{ dev: 'wg0', net: '10.0.0.0/8' },
		{ dev: 'wg0', net: '10.1.0.0/16' },
		{ dev: 'br-iot', net: '10.1.0.0/16' },
		{ dev: 'br-x', net: '10.9.9.9/24' },
		{ dev: 'ds-wan', net: '0.0.0.0/0' },
		{ dev: 'br-y', net: '1.2.3.4/33' },
		{ dev: 'br-y', net: '1.2.3.4' },
		{ dev: 'bad"dev', net: '10.5.0.0/16' },
		{ dev: 'br-z', net: '10.6.0.0/16 } drop {' },
		'br-lan . 10.7.0.0/16',
		{ dev: 'br-h', net: '198.51.100.7/32' }
	] });
	ok('the local networks: one element each, a network inside another of the same device left out, ' +
		'host bits cleared, nothing that is no network, no /0',
		has(t, 'elements = { "br-h" . 198.51.100.7/32, "br-iot" . 10.1.0.0/16, "br-lan" . 192.168.1.0/24, ' +
			'"br-x" . 10.9.9.0/24, "wg0" . 10.0.0.0/8 }'), t);
	ok('and it passes the check', !length(G.check(t)), G.check(t));
}

// ── DNS: only the networks whose instance has one of the provider's
// variants are touched; burrow's redirect comes after fw4's ──────────────
{
	let m = { ...MODEL, claims: [
		{ instance: 'main', dev: 'br-guest', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
		{ instance: 'main', dev: 'br-iot', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
		{ instance: 'kids', dev: 'br-kids', tun: 'pv_kids', dns4: null, committed: true },
		{ instance: 'off', dev: 'br-media', tun: 'pv_off', dns4: null, dns_off: true, committed: true },
		{ instance: 'odd', dev: 'br-odd', tun: 'pv_odd', dns4: '94.140.14.14', dns_off: 'yes', committed: true }
	] };
	let t = G.render(m);
	ok('the devices whose DNS burrow guards: all but those whose VPN DNS is off (dns_off is true, nothing else)',
		has(t, 'set protect_dns_devs {\n\t\ttype ifname\n\t\telements = { "br-guest", "br-iot", "br-kids", "br-odd" }'), t);
	ok('a network whose VPN DNS is off is still guarded for forwarding',
		has(t, 'set protected_devs {\n\t\ttype ifname\n\t\telements = { "br-guest", "br-iot", "br-kids", "br-media", "br-odd" }'), t);
	ok('and has no resolver in the map', !match(t, /"br-media" : /), t);
	eq_chain('protect_pre', t, [
		'type nat hook prerouting priority dstnat + 5; policy accept;',
		'iifname @protect_dns_devs jump protect_dns' ]);
	eq_chain('protect_in', t, [
		'type filter hook input priority filter - 5; policy accept;',
		'iifname @protect_dns_devs jump protect_in_check' ]);
	eq_chain('protect_in_check', t, [
		'ct status dnat accept',
		'meta l4proto { tcp, udp } th dport 53 ct mark & 0x00004000 == 0x00004000 accept',
		'meta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | 0x00004000 accept',
		'meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ]);
	ok('it passes the check against its model', !length(G.check(t, m)), G.check(t, m));
	ok('the check refuses a device in protect_dns_devs whose DNS is off',
		length(G.check(replace(t, '{ "br-guest", "br-iot", "br-kids", "br-odd" }',
			'{ "br-guest", "br-iot", "br-kids", "br-media", "br-odd" }'), m)) > 0);
	ok('and burrow\'s redirect before fw4\'s',
		length(G.check(replace(t, 'priority dstnat + 5;', 'priority dstnat - 5;'), m)) > 0);
	ok('and an accept of every DNS flow to the router',
		length(G.check(replace(t, 'ct status dnat accept', 'ct state new accept'), m)) > 0);
	// A new DNS flow to the router passes protect_in_check only because
	// protect_pre refused every one nobody redirected.
	ok('and a NAT chain that no longer refuses an unredirected query for the router',
		length(G.check(replace(t, '\t\tfib daddr type != unicast udp dport 53 reject\n', ''), m)) > 0 &&
		length(G.check(replace(t, 'fib daddr type != unicast tcp', 'fib daddr type != local tcp'), m)) > 0);
	ok('and the refusal after the redirect to the resolver, never before it',
		length(G.check(replace(t, 'meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map ' +
			'@protect_dns4\n\t\tfib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src',
			'fib daddr type != unicast meta l4proto { tcp, udp } th dport 53 jump protect_src\n\t\tmeta nfproto ipv4 ' +
			'meta l4proto { tcp, udp } th dport 53 dnat ip to iifname map @protect_dns4'), m)) > 0);
	ok('and a mark of another bit, or one set over the whole mark',
		length(G.check(replace(t, 'ct mark | 0x00004000', 'ct mark | 0x00008000'), m)) > 0 &&
		length(G.check(replace(t, 'ct mark set ct mark | 0x00004000', 'ct mark set 0x00004000'), m)) > 0);
	ok('and the new-flow accept for every port, not DNS only',
		length(G.check(replace(t, 'meta l4proto { tcp, udp } th dport 53 ct state new', 'ct state new'), m)) > 0);
	// The two NAT chains cut out of the batch, by their text.
	let cut = function(text, name) {
		let i = index(text, '\tchain ' + name + ' {\n');
		if (i < 0)
			return text;
		let j = index(substr(text, i), '\n\t}\n');
		return substr(text, 0, i) + substr(text, i + j + 4);
	};
	let nonat = cut(cut(t, 'protect_pre'), 'protect_dns');
	ok('and the marking check without burrow\'s NAT chain', nonat != t && length(G.check(nonat, m)) > 0, G.check(nonat, m));
	let allin = replace(t, 'iifname @protect_dns_devs jump protect_in_check', 'iifname @protected_devs jump protect_in_check');
	ok('and the marking check over every protected device (the NAT chain refuses only for the guarded ones)',
		allin != t && length(G.check(allin, m)) > 0, G.check(allin, m));
	let f = G.render_fallback(m);
	eq_chain('protect_in', f, [
		'type filter hook input priority filter - 5; policy accept;',
		'iifname @protected_devs jump protect_in_check' ]);
	eq_chain('protect_in_check', f, [
		'ct status dnat accept',
		'meta l4proto { tcp, udp } th dport 53 jump protect_src',
		'tcp dport 53 reject with tcp reset',
		'udp dport 53 reject' ]);
	ok('the minimal table passes the check', !length(G.check(f, m)), G.check(f, m));
	let fm = replace(f, '\t\tct status dnat accept\n', '\t\tct status dnat accept\n' +
		'\t\tmeta l4proto { tcp, udp } th dport 53 ct mark & 0x00004000 == 0x00004000 accept\n' +
		'\t\tmeta l4proto { tcp, udp } th dport 53 ct state new ct mark set ct mark | 0x00004000 accept\n');
	ok('the minimal table may not let new DNS flows to the router through: it has no NAT chain to refuse the rest',
		fm != f && length(G.check(fm, m)) > 0, G.check(fm, m));
	ok('only VPN DNS off everywhere: the DNS chains are there and jump on an empty set',
		has(G.render({ ...MODEL, claims: [ m.claims[3] ] }), 'set protect_dns_devs {\n\t\ttype ifname\n\t}'));
}

// ── the protected networks' own prefixes, from netifd's dump ────────────
// A refusal is answered only to a source of its own network, and the
// router's own packets into a protected network leave only by its device:
// both need the network's prefixes, read from netifd's answer.
{
	let data = { interface: [
		{ interface: 'guest', l3_device: 'br-guest',
			'ipv4-address': [ { address: '192.168.3.1', mask: 24 } ],
			'ipv6-address': [ { address: 'fd00:3::1', mask: 64 } ],
			'ipv6-prefix-assignment': [ { address: '2001:db8:0:3::', mask: 64 } ] },
		// An alias interface on the same device, found by the device.
		{ interface: 'guest2', l3_device: 'br-guest', 'ipv4-address': [ { address: '172.16.9.200', mask: 28 } ] },
		{ interface: 'iot', l3_device: 'br-iot', 'ipv4-address': [ { address: '172.20.4.1', mask: 16 },
			{ address: '10.1.2.3', mask: 32 } ] },
		{ interface: 'lan', l3_device: 'br-lan', 'ipv4-address': [ { address: '172.20.5.1', mask: 24 } ],
			'ipv6-address': [ { address: 'fe80::1', mask: 64 } ] },
		{ interface: 'odd', l3_device: 'br-odd', 'ipv4-address': [ { address: '127.0.0.9', mask: 8 },
			{ address: '169.254.1.1', mask: 16 }, { address: '10.0.0.1', mask: 7 } ],
			'ipv6-address': [ { address: 'fe80::1', mask: 64 }, { address: 'ff02::1', mask: 16 },
				{ address: '2001:db8::1', mask: 15 } ] },
		{ interface: 'junk', l3_device: 'br-junk', 'ipv4-address': [ { address: 'x', mask: 24 }, 'nonsense',
			{ address: '192.168.7.1', mask: '24' } ] }
	] };
	let claims = [ { net: 'guest', dev: 'br-guest' }, { net: 'iot', dev: 'br-iot' }, { net: 'odd', dev: 'br-odd' },
		{ net: 'junk', dev: 'br-junk' } ];
	let n = G.claimed_nets(claims, data);
	ok('a claimed device\'s networks: its addresses and prefix assignments, by its interface and by its device, ' +
		'host bits cleared; another device\'s overlapping network leaves it out; link-local, loopback, multicast, ' +
		'too wide and unreadable ones never count',
		sprintf('%J', n) == sprintf('%J', [
			{ dev: 'br-guest', net: '192.168.3.0/24' }, { dev: 'br-guest', net: 'fd00:3::/64' },
			{ dev: 'br-guest', net: '2001:db8:0:3::/64' }, { dev: 'br-guest', net: '172.16.9.192/28' },
			{ dev: 'br-iot', net: '10.1.2.3/32' } ]), n);
	ok('nothing without netifd\'s answer', length(G.claimed_nets(claims, null)) == 0);
	// The LAN's network inside a guest network that is wider: the router's
	// own packets to the LAN must never meet the guest's check.
	let wide = G.claimed_nets([ { net: 'guest', dev: 'br-guest' } ], { interface: [
		{ interface: 'guest', l3_device: 'br-guest', 'ipv4-address': [ { address: '192.168.0.1', mask: 16 } ] },
		{ interface: 'lan', l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] } ] });
	ok('a protected network that holds another device\'s network is left out', length(wide) == 0, wide);
	let two = G.claimed_nets([ { net: 'guest', dev: 'br-guest' }, { net: 'iot', dev: 'br-iot' } ], { interface: [
		{ interface: 'guest', l3_device: 'br-guest', 'ipv4-address': [ { address: '192.168.3.1', mask: 24 } ] },
		{ interface: 'iot', l3_device: 'br-iot', 'ipv4-address': [ { address: '192.168.0.1', mask: 16 },
			{ address: '192.168.9.1', mask: 32 } ] } ] });
	ok('and so are two protected networks of two devices, one inside the other; the rest of them stays',
		sprintf('%J', two) == sprintf('%J', [ { dev: 'br-iot', net: '192.168.9.1/32' } ]), two);
	// The model is cleaned again where the table is rendered.
	let t = G.render({ ...MODEL, nets: [ ...MODEL.nets, { dev: 'br-lan', net: '192.168.5.0/24' },
		{ dev: 'br-guest', net: 'fe80::/64' }, { dev: 'br-guest', net: '0.0.0.0/0' }, { dev: 'br-kids', net: '10.20.30.0/24' },
		{ dev: 'br-guest', net: '192.168.3.77/24' } ] });
	ok('a network of an unclaimed device, a link-local or whole-space one are never rendered; one inside another of ' +
		'the same device is left to the wider; host bits are cleared',
		has(t, 'elements = { "br-guest" . 192.168.3.0/24, "br-iot" . 192.168.4.0/24, "br-kids" . 10.20.0.0/16 }') &&
		has(t, 'elements = { 10.20.0.0/16, 192.168.3.0/24, 192.168.4.0/24 }') && !has(t, 'fe80') && !has(t, 'br-lan') &&
		!has(t, '0.0.0.0/0') && !length(G.check(t, MODEL)), [ t, G.check(t, MODEL) ]);
	ok('the check refuses a protected network the model does not have',
		length(G.check(replace(t, '"br-kids" . 10.20.0.0/16', '"br-kids" . 10.20.0.0/16, "br-kids" . 10.99.0.0/16'), MODEL)) > 0 &&
		length(G.check(replace(t, '10.20.0.0/16, 192.168.3.0/24', '10.20.0.0/16, 10.99.0.0/16, 192.168.3.0/24'), MODEL)) > 0);
	ok('and one on another device than the model\'s',
		length(G.check(replace(t, '"br-iot" . 2001:db8:4::/64', '"br-guest" . 2001:db8:4::/64'), MODEL)) > 0);
	ok('and an element that is not the network\'s canonical text',
		length(G.check(replace(t, '"br-guest" . fd00:3::/64', '"br-guest" . fd00:3:0::/64'), MODEL)) > 0 &&
		length(G.check(replace(t, '"br-guest" . 192.168.3.0/24', '"br-guest" . 192.168.3.1/24'), MODEL)) > 0);
	let none = G.render({ ...MODEL, nets: null });
	ok('no networks known: the sets are declared empty, and the batch passes',
		has(none, 'set protect_own6 {\n\t\ttype ifname . ipv6_addr\n\t\tflags interval\n\t}') &&
		has(none, 'set protect_nets4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}') && !length(G.check(none, MODEL)), none);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL GUARD RENDER TESTS PASSED');
exit(fails ? 1 : 0);
