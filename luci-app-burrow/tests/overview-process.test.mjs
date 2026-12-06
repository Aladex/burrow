// SPDX-License-Identifier: MIT
// An instance of a provider whose tunnel is a process on a TUN of its own
// (capability tunnel.kind 'process'), against a made-up provider: the page
// reads that from the provider's capabilities, never from a status field,
// so a draft or an instance that is down reads the same. Its routing is the
// one supported shape (steered networks, the kill switch on, IPv6 blocked,
// one of the provider's resolvers); the status card says what the core
// says of its engine, its protection and its last check through the tunnel,
// and the refusals with what to do. A WireGuard-kind instance keeps its own
// wording throughout.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadView, El, text, findAllClass, htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const NOW = () => Math.floor(Date.now() / 1000);

// The provider: one hop mode without IPv6, two resolvers, and a tunnel
// that is a process.
function procCaps(over) {
	return F.caps(Object.assign({
		tunnel: { kind: 'process', engine: 'acme-engine' },
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
		ipv6: 'none',
		dns: [ { id: 'filtered', v4: [ '10.9.0.1' ] }, { id: 'plain', v4: [ '10.9.0.2' ] } ]
	}, over || {}));
}
function procRecord(over) {
	return F.record(Object.assign({ caps: procCaps(), plugin: F.plugin({
		hopModes: { standard: { label: 'Standard' } },
		dns: { filtered: 'Acme filtering resolver', plain: 'Acme plain resolver' }
	}) }, over || {}));
}

// What the core answers for a process instance "main" in each of its
// states (burrow.status, its process branch: tunnel_kind, protection,
// engine, liveness; never a handshake), as the core itself produced it.
const CORE = JSON.parse(readFileSync(new URL('./process-status.json', import.meta.url), 'utf8'));

// The core's status `name`, its times moved onto this run's clock, on the
// account of the page; `over` on top.
function core(name, over) {
	const c = structuredClone(CORE[name]);
	const shift = NOW() - c._wall;
	delete c._wall;
	const move = (o, k) => {
		if (o && typeof o[k] === 'number')
			o[k] += shift;
	};
	move(c.engine, 'since');
	move(c.engine, 'backoff_until');
	move(c.protection && c.protection.activation, 'next_attempt');
	move(c.protection && c.protection.activation, 'next_reload');
	return Object.assign(c, { provider: 'acme', account: 'acme1', action_required: null, session: { logged_in: true } },
		over || {});
}

// The connected instance, with a server, a registration and its routing.
function procStatus(over) {
	return core('connected', Object.assign({ gateway: 'srv-1', hop_mode: 'standard',
		registration: { present: true, expired: false, days_left: 25 },
		routing: { mode: 'steered', networks: [ 'lan', 'guest' ], killswitch: true, recommended_mtu: 1420, wan_mtu: 1500 }
	}, over || {}));
}

// A page with one instance `main` on the account, its status `status`.
function view(opts) {
	opts = opts || {};
	const L = loadView({ uci: F.uciWith(opts.uci || {}), rpc: Object.assign({
		status: opts.status || procStatus(),
		instances: { instances: [ opts.status || procStatus() ] },
		session_state: { logged_in: true }
	}, opts.rpc || {}) });
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	if (opts.uciExtra)
		Object.assign(L.uciData.burrow, opts.uciExtra);
	const rec = opts.record || procRecord();
	const ctx = F.ctxWith(L.spec, Object.assign({ status: opts.status === undefined ? procStatus() : opts.status,
		instances: opts.instances || [ opts.status || procStatus() ] }, opts.state || {}), rec);
	ctx.provListEl = El('div', {});
	ctx.instancesNode = El('div', {});
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	return { L, ctx };
}
const wgView = (opts) => view(Object.assign({ record: F.record(),
	status: Object.assign(procStatus({ tunnel_kind: undefined, protection: undefined, engine: undefined,
		liveness: undefined, latest_handshake_seconds: 30 }), (opts || {}).statusOver || {}) }, opts || {}));

function card(ctx) {
	ctx.updateStatusBand();
	return ctx.stateEl;
}
function facts(ctx) {
	const out = {};
	for (const f of findAllClass(card(ctx), 'bw-fact'))
		out[text(f.children[0])] = text(f.children[1]);
	return out;
}
const notes = (ctx) => findAllClass(card(ctx), 'bw-state-note').map(text).join('\n');
function sections(ctx) {
	return El('div', {}, [ ctx.buildRoutingSection(), ctx.buildAdvanced() ]);
}
function rowIn(root, title) {
	return findAllClass(root, 'cbi-value').find((r) => text(r.children[0]) === title) || null;
}
const buttonsOf = (node) => findAllClass(node, 'cbi-button').filter((b) => b.tag === 'button');
// A note of the card without the quieter line of the core's own words.
function mainLine(note) {
	const quiet = findAllClass(note, 'bw-srv-sub')[0];
	const all = text(note);
	return quiet ? all.slice(0, all.length - text(quiet).length) : all;
}

// ── which instances are process instances ────────────────────────────────

test('the provider\'s capability decides: a draft with no status of its own reads as a process instance', () => {
	const { ctx } = view({ status: { instance: 'main', provider: 'acme', configured: false, enabled: false,
		state: 'not_configured', routing: { mode: 'none', networks: [ 'lan', 'guest' ] } } });
	assert.equal(ctx.processTunnel(), true);
	const root = sections(ctx);
	assert.match(text(rowIn(root, 'Kill switch')), /Always on for this provider/);
});

test('a status field never makes an instance a process instance: a WireGuard-kind provider keeps its controls', () => {
	const { ctx } = view({ record: F.record(), status: procStatus() });
	assert.equal(ctx.processTunnel(), false);
	const root = sections(ctx);
	assert.ok(findAllClass(rowIn(root, 'Kill switch'), 'bw-check').length, 'the kill switch lost its checkbox');
	assert.doesNotMatch(text(root), /Always on for this provider/);
	assert.equal(facts(ctx)['Checked through the tunnel'], undefined);
});

// ── the routing panel ────────────────────────────────────────────────────

test('routing: all-LAN routing is disabled with the reason; the kill switch is always on; IPv6 is blocked with no choice', () => {
	const { ctx } = view();
	const root = sections(ctx);
	const auto = rowIn(root, 'Traffic routing');
	const box = findAllClass(auto, 'bw-check')[0].children.find((c) => c.tag === 'input');
	assert.equal(box.disabled, true);
	assert.equal(box.checked, false);
	assert.match(text(auto), /not available for this provider/i);
	assert.match(text(auto), /manual routing/i);
	const ks = rowIn(root, 'Kill switch');
	assert.match(text(ks), /Always on for this provider/);
	assert.equal(findAllClass(ks, 'bw-check').length, 0, 'the kill switch can still be turned off');
	const v6 = rowIn(root, 'IPv6');
	assert.match(text(v6), /Blocked/);
	assert.equal(findAllClass(v6, 'cbi-input-select').length, 0, 'IPv6 still offers a choice');
	assert.match(text(root), /Networks routed through this provider reach only the tunnel \(not your other local networks\)\./);
	assert.doesNotMatch(text(root), /hostroute/i);
});

test('routing: a manual scheme detected on the interface is said to be unsupported, under the same panel', () => {
	const { ctx } = view({ status: procStatus({ routing: { mode: 'manual', user_routes: 2, networks: [ 'lan' ] } }) });
	const root = sections(ctx);
	assert.match(text(root), /Routes or rules of your own on this interface are not supported for this provider/);
	assert.match(text(rowIn(root, 'Kill switch')), /Always on for this provider/);
	assert.ok(rowIn(root, 'Steered networks'), 'the steered networks are not offered');
});

test('DNS: Off is offered as on WireGuard, with its hint, and the note about local names', () => {
	const { ctx } = view({ uci: { vpn_dns: 'plain' } });
	const root = sections(ctx);
	const sel = ctx.dnsSel;
	assert.deepEqual(sel.children.map((o) => o.attrs.value), [ 'off', 'filtered', 'plain' ]);
	assert.equal(text(sel.children[0]), 'Off: use the system resolver');
	assert.equal(sel.value, 'plain');
	const hint = text(rowIn(root, 'DNS'));
	assert.match(hint, /Which resolver to use while connected\. The provider's resolvers only work through the tunnel\./);
	assert.match(hint, /With one of them, names only the router knows do not resolve, unless a firewall rule of yours sends DNS to a local resolver; with Off, burrow does not touch DNS\./);
});

test('DNS: Off kept and saved for a process instance', () => {
	const { ctx, L } = view({ uci: { vpn_dns: 'off' } });
	sections(ctx);
	assert.equal(ctx.dnsSel.value, 'off');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.vpn_dns, 'off');
});

test('the card says which way each protected network\'s DNS goes', () => {
	const one = (dns) => facts(view({ status: procStatus({ dns: dns }) }).ctx);
	assert.equal(one([ { net: 'guest', path: 'provider', resolver: '94.140.14.14' } ]).DNS,
		'the provider\'s resolver 94.140.14.14, through the tunnel; names only the router knows do not resolve');
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'Force-DNS', target: '192.168.1.1', target_local: true } ]).DNS,
		'your firewall rule "Force-DNS" sends it to 192.168.1.1; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'Force-DNS', target: null, target_local: true } ]).DNS,
		'your firewall rule "Force-DNS" sends it to the router; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'Public', target: '9.9.9.9', target_local: false } ]).DNS,
		'your firewall rule "Public" sends it to 9.9.9.9, through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'off' } ]).DNS,
		'not touched (VPN DNS off): lookups go wherever the network\'s own settings send them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'refused' } ]).DNS, 'refused until the provider\'s resolver is known');
	assert.equal(one([ { net: 'guest', path: 'unguarded' } ]).DNS,
		'not guarded by burrow right now: lookups go wherever the network\'s own settings send them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'unknown' } ]).DNS, 'cannot be told: the firewall\'s rules could not be read');
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'One host', target: '192.168.1.1', target_local: true, scope: 'some' } ]).DNS,
		'for some of its hosts: your firewall rule "One host" sends it to 192.168.1.1; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	// A rule for one protocol: said as such, not as one for some hosts.
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'TCP', target: null, target_local: true, scope: 'some',
		protocols: [ 'tcp' ] } ]).DNS,
		'over TCP only: your firewall rule "TCP" sends it to the router; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'guest', path: 'redirect', rule: 'U', target: null, target_local: true, scope: 'some',
		protocols: [ 'udp', 'nonsense' ] } ]).DNS,
		'for some of its hosts: your firewall rule "U" sends it to the router; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	// fw4's Force-DNS written once for each protocol: one redirect, both
	// rules named, as the core says it.
	assert.equal(one([ { net: 'media', path: 'redirect', rule: 'Force-DNS-media-udp',
		rules: [ 'Force-DNS-media-udp', 'Force-DNS-media-tcp' ], target: '10.207.83.1', target_local: true } ]).DNS,
		'your firewall rules "Force-DNS-media-udp" and "Force-DNS-media-tcp" send it to 10.207.83.1; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	// One fw4 redirect for TCP and UDP, two rules under one name, as the
	// core reads it: all of the network's DNS, nothing said about a protocol.
	assert.equal(one([ { net: 'media', path: 'redirect', rule: 'Force-DNS', rules: [ 'Force-DNS' ], target: '10.207.83.1',
		target_local: true } ]).DNS,
		'your firewall rule "Force-DNS" sends it to 10.207.83.1; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	assert.equal(one([ { net: 'media', path: 'redirect', rule: 'A', rules: [ 'A', 'B' ], target: '9.9.9.9',
		target_local: false } ]).DNS, 'your firewall rules "A" and "B" send it to 9.9.9.9, through the tunnel');
	assert.equal(one([ { net: 'media', path: 'redirect', rule: 'nat pre', rules: [ 'nat pre' ], target: null,
		target_local: true } ]).DNS,
		'your firewall rule "nat pre" sends it to the router; names it does not know itself go wherever it forwards them, not necessarily through the tunnel');
	const two = one([ { net: 'guest', path: 'off' }, { net: 'iot', path: 'refused' } ]);
	assert.equal(two.DNS, undefined);
	assert.match(two['DNS (guest)'], /^not touched/);
	assert.match(two['DNS (iot)'], /^refused/);
	assert.equal(one([]).DNS, undefined);
	assert.equal(one([ { net: 'guest', path: 'nonsense' } ]).DNS, undefined);
});

test('DNS: a resolver handed out with the registration is not described so for a process instance', () => {
	const rec = procRecord({ caps: procCaps({ dns: [ { id: 'filtered', from_registration: true } ] }) });
	const { ctx } = view({ record: rec, uci: { vpn_dns: 'filtered' } });
	assert.doesNotMatch(text(sections(ctx)), /from the key registration/);
	const wg = view({ record: F.record({ caps: F.caps({ dns: [ { id: 'plain', from_registration: true } ] }) }), uci: { vpn_dns: 'plain' } });
	assert.match(text(sections(wg.ctx)), /from the key registration/);
});

// ── a draft ──────────────────────────────────────────────────────────────

const DRAFT = core('draft', { routing: { mode: 'none', networks: [ 'lan', 'guest' ] } });
// What a draft needs before Connect can set it up: a network and a location.
const READY = { enabled: '0', tunnel: 'process', source_network: [ 'guest' ], locations: [ 'de' ] };

test('a draft opens steered, with the table pv_<name> proposed and the first resolver chosen', () => {
	const { ctx } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process' } });
	sections(ctx);
	assert.equal(ctx.autoRouting.checked, false);
	assert.equal(ctx.refs.routing_table.value, 'pv_main');
	assert.equal(ctx.dnsSel.value, 'filtered');
});

test('the draft saved: steered networks, the kill switch on, IPv6 blocked, its own table and the resolver', () => {
	const { ctx, L } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process', killswitch: '0', ipv6_mode: 'off', auto_routing: '1' } });
	sections(ctx);
	assert.equal(ctx.autoRouting.checked, false, 'a stored all-LAN routing is shown as if it applied');
	ctx.steerBoxes.guest.checked = true;
	ctx.collectIntoUci();
	const m = L.uciData.burrow.main;
	assert.equal(m.auto_routing, '0');
	assert.equal(m.killswitch, '1');
	assert.equal(m.ipv6_mode, 'block');
	assert.equal(m.routing_table, 'pv_main');
	assert.equal(m.vpn_dns, 'filtered');
	assert.deepEqual([].concat(m.source_network), [ 'guest' ]);
});

test('the draft\'s card offers Connect, which applies it; a WireGuard-kind instance not set up offers none', async () => {
	const { ctx } = view({ status: DRAFT, uci: READY });
	const btn = buttonsOf(card(ctx)).find((b) => text(b) === 'Connect');
	assert.ok(btn, 'no Connect on the draft');
	let applied = null;
	ctx.applyAsync = (inst) => { applied = inst; return Promise.resolve({ state: 'success', gateway: 'srv-1' }); };
	ctx.refreshStatus = () => Promise.resolve();
	ctx.registrationChanged = () => Promise.resolve();
	await btn.attrs.click();
	assert.equal(applied, 'main');
	const wg = view({ record: F.record(), status: Object.assign({}, DRAFT) });
	assert.ok(!buttonsOf(card(wg.ctx)).some((b) => text(b) === 'Connect'));
});

// ── the status card ──────────────────────────────────────────────────────

test('the card: checked through the tunnel instead of the handshake, the engine, the protection, the credentials', () => {
	const { ctx } = view();
	const f = facts(ctx);
	assert.equal(f.Handshake, undefined);
	assert.equal(f['Checked through the tunnel'], '14 s ago');
	assert.match(f.Engine, /^running since .+ · restarted 2× · blocked packets: 12$/);
	assert.equal(f.Protection, 'confirmed');
	assert.equal(f.Key, undefined);
	assert.equal(f.Credentials, 'expire in 25 days');
});

// The card for each state the core reports, from the core's own statuses.
// That the networks are blocked is said only where the core holds them so:
// after the guards were activated, or while their activation is retried.
const KS = 'The kill switch is blocking guest.';
for (const [ name, opts, said ] of [
	[ 'disabled-released', { enabled: '0' }, 'Disabled: its networks use your internet connection directly.' ],
	[ 'disabled-claims-still-published', { enabled: '0' }, 'Disabled: its networks use your internet connection directly once it has stopped.' ],
	[ 'enabled-nothing-claimed', {}, 'None of its networks is protected: no network is claimed by this instance.' ],
	[ 'guards-missing-engine-running', {}, 'Warning: the protection of its networks is not confirmed while the tunnel runs. If the tunnel stops, their traffic may use your internet connection directly.' ],
	[ 'prohibit-rule-missing', {}, 'Warning: the protection of its networks is not confirmed while the tunnel runs. If the tunnel stops, their traffic may use your internet connection directly.' ],
	[ 'pubstate-unknown', {}, 'The state of its protection cannot be read, so whether its networks are blocked is unknown.' ],
	[ 'claim-refused', {}, 'This instance cannot take guest for the reason below. Untick it under Steered networks, or remove that reason, then connect again.' ],
	[ 'not-activated', {}, /^Could not switch protection on safely\. The kill switch is blocking guest\. Next automatic attempt at \d/ ],
	[ 'guards-missing-engine-stopped', {}, 'Could not switch protection on safely. The kill switch is blocking guest. The router tries again by itself.' ],
	[ 'uplink-unsupported', {}, 'The tunnel cannot run over this internet connection. The kill switch is blocking guest. Reach the server over another uplink, or disable the instance to give its networks back.' ],
	[ 'profile-invalid', {}, 'The router refuses the settings of this instance. The kill switch is blocking guest. Correct them under Advanced settings and save.' ],
	[ 'uplink-unresolved', {}, 'The tunnel is not running. ' + KS ],
	[ 'gave-up', {}, 'The tunnel is not running. ' + KS ],
	[ 'enabled-guarded-not-configured', {}, 'The tunnel is not running. ' + KS ]
]) {
	test('the card says what the core reports: ' + name, () => {
		const { ctx } = view({ status: core(name), uci: Object.assign({ source_network: 'guest', locations: [ 'de' ], tunnel: 'process' }, opts) });
		const shown = findAllClass(card(ctx), 'bw-state-note').map(mainLine);
		const first = shown[0] || '';
		if (said instanceof RegExp)
			assert.match(first, said, JSON.stringify(shown));
		else
			assert.equal(first, said, JSON.stringify(shown));
		const all = notes(ctx);
		const blocked = (CORE[name].enabled === true && CORE[name].engine.running !== true) &&
			(CORE[name].protection.confirmed === true || /^protection_not_activated/.test(CORE[name].engine.reason || ''));
		assert.equal(all.includes('kill switch is blocking'), blocked, all);
		assert.equal(all.split('kill switch is blocking').length <= 2, true, 'the kill switch said twice: ' + all);
		assert.doesNotMatch(all, /not leaking|blocking LAN traffic/);
	});
}

test('a draft is not said to block anything, and shows no engine nor protection yet', () => {
	const { ctx } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process' } });
	const f = facts(ctx);
	assert.equal(f.Engine, undefined);
	assert.equal(f.Protection, undefined);
	assert.doesNotMatch(notes(ctx), /blocked|blocking/);
});

test('a refusal is said once, in plain words, the core\'s own words below it in a quieter line', () => {
	for (const [ name, raw ] of [ [ 'not-activated', 'offload drain failed' ], [ 'claim-refused', 'the network has a default route' ] ]) {
		const { ctx } = view({ status: core(name), uci: { source_network: 'guest' } });
		const c = card(ctx);
		assert.equal(text(c).split(raw).length, 2, name + ': said ' + (text(c).split(raw).length - 1) + ' times: ' + text(c));
		const note = findAllClass(c, 'bw-state-note')[0];
		const quiet = findAllClass(note, 'bw-srv-sub');
		assert.equal(quiet.length, 1);
		assert.match(text(quiet[0]), new RegExp(raw));
		const main = text(note).replace(text(quiet[0]), '');
		assert.doesNotMatch(main, /_|conntrack|committed/, main);
		const f = facts(ctx);
		assert.equal(f.Engine, 'not running · blocked packets: 12');
		assert.equal(f.Protection, 'not confirmed');
	}
});

test('a network refused because an instance on the page holds it is marked at its box by that instance', () => {
	const media = { instance: 'media', provider: 'acme', account: 'acme1', configured: true, enabled: true, state: 'connected' };
	const st = core('claim-refused-by-instance', { routing: { mode: 'steered', networks: [ 'lan', 'guest' ] } });
	const { ctx } = view({ status: st, instances: [ st, media ], uci: { source_network: 'guest' },
		uciExtra: { media: { '.type': 'instance', account: 'acme1', source_network: 'guest' } } });
	assert.match(notes(ctx), /^guest is already steered by media, so this instance cannot take it\. Untick it under Steered networks here or in media, then connect again\./);
	sections(ctx);
	const box = ctx.steerBoxes.guest;
	assert.equal(box.checked, true);
	assert.equal(box.disabled, false, 'the refused network cannot be unticked');
	const label = findAllClass(ctx.steerWrap, 'bw-check').find((l) => l.children.includes(box));
	assert.match(text(label), /^guest\(steered by media\)$/);
	// A reason that names no instance on the page is said as the core says it.
	const other = view({ status: core('claim-refused', { routing: { mode: 'steered', networks: [ 'lan', 'guest' ] } }), uci: { source_network: 'guest' } });
	sections(other.ctx);
	const l2 = findAllClass(other.ctx.steerWrap, 'bw-check').find((l) => l.children.includes(other.ctx.steerBoxes.guest));
	assert.equal(text(l2), 'guest(refused: the network has a default route)');
	// An instance named that is not on the page is not taken for one.
	const gone = view({ status: st, uci: { source_network: 'guest' } });
	assert.match(notes(gone.ctx), /^This instance cannot take guest for the reason below\./);
	sections(gone.ctx);
	const l3 = findAllClass(gone.ctx.steerWrap, 'bw-check').find((l) => l.children.includes(gone.ctx.steerBoxes.guest));
	assert.equal(text(l3), 'guest(refused: device br-guest is claimed by instance media)');
});

test('the router\'s text is shown as text, never as markup', () => {
	const { ctx } = view({ status: core('markup-in-reason'), uci: { source_network: 'guest' } });
	const c = card(ctx);
	assert.deepEqual(htmlAssignments(c), []);
	assert.match(text(c), /<img src=x onerror=alert\(1\)> & <b>bold<\/b>/);
});

test('fields the core could not read are said to be unknown, never taken for values', () => {
	const drops = view({ status: core('drops-unknown'), uci: { source_network: 'guest' } });
	assert.match(facts(drops.ctx).Engine, /blocked packets: unknown$/);
	const act = core('not-activated');
	act.protection.activation.next_attempt = 'soon';
	const odd = view({ status: Object.assign(act, { liveness: { age_seconds: -5, misses: 0 } }), uci: { source_network: 'guest' } });
	assert.doesNotMatch(notes(odd.ctx), /Invalid Date|NaN/);
	assert.match(notes(odd.ctx), /The router tries again by itself\./);
	assert.equal(facts(odd.ctx)['Checked through the tunnel'], undefined);
	for (const missing of [ 'the guards are gone', { a: 1 }, 7 ]) {
		const bad = core('guards-missing-engine-running');
		bad.protection.missing = missing;
		const { ctx } = view({ status: bad });
		assert.doesNotThrow(() => card(ctx));
	}
});

test('an engine whose state is not known is not shown as running', () => {
	for (const running of [ null, undefined, 'yes', 1 ]) {
		const st = procStatus();
		st.engine.running = running;
		const { ctx } = view({ status: st });
		assert.doesNotMatch(facts(ctx).Engine, /^running/, String(running));
	}
});

test('only a protection the core confirms reads as confirmed', () => {
	for (const confirmed of [ 1, 'true', {}, null, undefined ]) {
		const st = procStatus();
		st.protection.confirmed = confirmed;
		const { ctx } = view({ status: st });
		assert.equal(facts(ctx).Protection, 'unknown', String(confirmed));
	}
});

test('a reason left beside a running engine raises no refusal', () => {
	const st = procStatus();
	st.engine.reason = 'claim refused: guest the network has a default route';
	const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
	assert.equal(notes(ctx), '');
	sections(ctx);
	assert.equal(text(findAllClass(ctx.steerWrap, 'bw-check').find((l) => l.children.includes(ctx.steerBoxes.guest))), 'guest');
});

test('the kill switch names the networks it blocks while the core holds them blocked', () => {
	const st = procStatus({ state: 'disconnected' });
	Object.assign(st.engine, { running: false, pid: null, reason: null });
	const { ctx } = view({ status: st, uci: { source_network: [ 'guest', 'iot' ] } });
	assert.equal(notes(ctx), 'The kill switch is blocking guest and iot.');
	// A WireGuard-kind instance keeps its sentence.
	const wg = wgView({ statusOver: { state: 'disconnected' } });
	assert.match(notes(wg.ctx), /The kill switch is blocking LAN traffic\./);
});

// ── the capability ───────────────────────────────────────────────────────

test('only a declared process tunnel makes an instance a process instance, whatever its stored kind', () => {
	for (const tunnel of [ { kind: 'tun' }, { kind: 'Process' }, 'process', [ 'process' ], null ]) {
		const { ctx } = view({ record: procRecord({ caps: procCaps({ tunnel }) }), uci: { tunnel: 'process' } });
		assert.equal(ctx.processTunnel(), false, JSON.stringify(tunnel));
	}
});

// ── a provider that is gone ──────────────────────────────────────────────

const STORED = { tunnel: 'process', source_network: [ 'guest' ], vpn_dns: 'filtered', routing_table: 'pv_main',
	auto_routing: '0', killswitch: '1', ipv6_mode: 'block' };
for (const [ how, opts ] of [
	[ 'its package cannot be loaded', { record: procRecord({ unavailable: true, caps: null }) } ],
	[ 'its package is removed', { state: { providers: {}, accts: { acme1: F.account() } } } ]
]) {
	test('a process instance whose provider ' + how + ' is kept as stored: routing and resolver read-only, and saved unchanged', () => {
		const { ctx, L } = view(Object.assign({ status: procStatus({ state: 'disconnected' }), uci: STORED }, opts));
		assert.equal(ctx.processTunnel(), true);
		const root = sections(ctx);
		assert.match(text(root), /The provider package for this instance is not installed or cannot be loaded; its settings cannot be changed until it is back\./);
		assert.ok(Object.values(ctx.steerBoxes).every((b) => b.disabled), 'a steered network can be changed');
		assert.equal(ctx.autoRouting.disabled, true);
		assert.match(text(rowIn(root, 'Kill switch')), /Always on/);
		assert.equal(ctx.dnsSel.disabled, true);
		assert.equal(ctx.dnsSel.value, 'filtered');
		ctx.autoRouting.checked = true;
		ctx.collectIntoUci();
		const m = L.uciData.burrow.main;
		assert.equal(m.vpn_dns, 'filtered');
		assert.equal(m.auto_routing, '0');
		assert.deepEqual([].concat(m.source_network), [ 'guest' ]);
		assert.equal(m.killswitch, '1');
		assert.equal(m.ipv6_mode, 'block');
		// A stored network the page does not list now is not dropped.
		const more = view(Object.assign({ status: procStatus({ state: 'disconnected' }),
			uci: Object.assign({}, STORED, { source_network: [ 'guest', 'lab' ] }) }, opts));
		sections(more.ctx);
		more.ctx.collectIntoUci();
		assert.deepEqual([].concat(more.L.uciData.burrow.main.source_network), [ 'guest', 'lab' ]);
		// No resolver stored: none is made up.
		const bare = view(Object.assign({ status: procStatus({ state: 'disconnected' }),
			uci: Object.assign({}, STORED, { vpn_dns: undefined }) }, opts));
		sections(bare.ctx);
		bare.ctx.collectIntoUci();
		assert.equal(bare.L.uciData.burrow.main.vpn_dns, undefined);
	});
}

test('a WireGuard-kind instance whose provider is gone stays a WireGuard-kind instance', () => {
	const { ctx } = view({ record: F.record({ unavailable: true, caps: null }), uci: { source_network: [ 'guest' ] } });
	assert.equal(ctx.processTunnel(), false);
	assert.doesNotMatch(text(sections(ctx)), /provider package for this instance/);
});

// ── the routing table ────────────────────────────────────────────────────

test('a routing table the core refuses is stopped before the save, with why', () => {
	const { ctx } = view({ uciExtra: { other: { '.type': 'instance', account: 'acme1', routing_table: 'pv_other' } } });
	sections(ctx);
	for (const [ t, why ] of [
		[ 'main', /one of the router's own tables/ ], [ 'local', /own tables/ ], [ 'default', /own tables/ ], [ 'unspec', /own tables/ ],
		[ '0', /own tables/ ], [ '253', /own tables/ ], [ '254', /own tables/ ], [ '255', /own tables/ ], [ '0254', /own tables/ ],
		[ 'pv_other', /already used by instance other/ ], [ '', /needs a routing table of its own/ ], [ 'pv main', /letters, digits and underscores/ ]
	]) {
		ctx.refs.routing_table.value = t;
		assert.match(ctx.saveProblem() || '', why, JSON.stringify(t));
	}
	ctx.refs.routing_table.value = 'pv_main';
	assert.equal(ctx.saveProblem(), null);
	const wg = view({ record: F.record() });
	sections(wg.ctx);
	wg.ctx.refs.routing_table.value = 'main';
	assert.equal(wg.ctx.saveProblem(), null);
});

test('a process instance is never saved without a routing table: an emptied field takes the interface name', () => {
	const { ctx, L } = view({ uci: { source_network: [ 'guest' ], routing_table: 'pv_main', interface: 'pv_main' } });
	sections(ctx);
	ctx.refs.routing_table.value = '';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.routing_table, 'pv_main');
});

test('a stored profile the core refuses can be saved again without another edit; the remedy names where', () => {
	const st = core('profile-invalid');
	const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
	ctx.saveBtn = El('button', {});
	ctx.saveBtn.disabled = true;
	assert.match(notes(ctx), /Correct them under Advanced settings and save\./);
	assert.equal(ctx.saveBtn.disabled, false);
	st.engine.reason = 'profile invalid: at least one source network to steer is needed';
	assert.match(notes(ctx), /Choose Steered networks under Traffic routing and save\./);
});

// ── Connect on a draft ───────────────────────────────────────────────────

test('Connect on the card with changes not saved asks for them to be saved first, and connects nothing', async () => {
	const { ctx } = view({ status: DRAFT, uci: READY });
	let applied = 0;
	ctx.applyAsync = () => { applied++; return Promise.resolve({ state: 'success' }); };
	ctx._dirty = true;
	await buttonsOf(card(ctx)).find((b) => text(b) === 'Connect').attrs.click();
	assert.equal(applied, 0);
	assert.ok(ctx._notices.some((n) => /^Save the changes first/.test(n.text)), JSON.stringify(ctx._notices));
});

// The owner's Apply: the drain of offloaded flows failed within it, so
// the protection of its networks was not on; the core owes the rest of the
// Connect to its tick.
const DRAIN = 'offload drain failed (offloaded flows of the claimed networks are still in conntrack); next attempt at ' +
	'the next tick, fw4 reloaded 1 times for these claims';
const OWED = 'protection_not_activated: ' + DRAIN + '; its networks stay blocked, and the router finishes connecting by ' +
	'itself once they are protected';

test('a Connect stopped while offloaded connections drain says so once, and that it finishes by itself', async () => {
	const { ctx } = view({ status: DRAFT, uci: READY });
	ctx.applyAsync = () => Promise.resolve({ state: 'failure', error: OWED, protected: true, connect_owed: true });
	await buttonsOf(card(ctx)).find((b) => text(b) === 'Connect').attrs.click();
	for (let i = 0; i < 4; i++)
		await new Promise((r) => setTimeout(r, 0));
	const said = ctx._notices.map((n) => n.text).find((t) => /stay blocked/.test(t));
	assert.equal(said, 'Its networks stay blocked while the connections the firewall offloads (flow ' +
		'offloading) drain. burrow keeps trying by itself and finishes connecting once they are protected. The router\'s ' +
		'reason: ' + DRAIN, JSON.stringify(ctx._notices));
	assert.equal(said.split('protection_not_activated').length, 1);
});

test('a Connect stopped before the protection is on, with nothing owed, asks to connect again', () => {
	const { ctx } = view({ status: DRAFT, uci: READY });
	assert.equal(ctx.engineReasonText('protection_not_activated: the guards of br-guest are not in the kernel; its ' +
		'networks stay blocked; connect again once it is activated'), 'Its networks stay blocked: their protection is not ' +
		'on yet. burrow keeps trying to switch it on; connect again once it is on. The router\'s reason: the guards of ' +
		'br-guest are not in the kernel');
	assert.equal(ctx.engineReasonText('protection_not_activated: the guards of br-guest are not in the kernel; its ' +
		'networks stay blocked, and the router finishes connecting by itself once they are protected'), 'Its networks ' +
		'stay blocked: their protection is not on yet. burrow keeps trying by itself and finishes connecting once they ' +
		'are protected. The router\'s reason: the guards of br-guest are not in the kernel');
});

test('an enabled process instance left not set up by a Connect that stopped gets Connect again', () => {
	const { ctx } = view({ status: core('enabled-guarded-not-configured'), uci: Object.assign({}, READY, { enabled: '1' }) });
	assert.ok(buttonsOf(card(ctx)).some((b) => text(b) === 'Connect'));
});

test('a draft that cannot connect yet says what it lacks instead of offering Connect', () => {
	const { ctx } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process' } });
	assert.ok(!buttonsOf(card(ctx)).some((b) => text(b) === 'Connect'));
	assert.match(notes(ctx), /^It cannot connect yet: no network is ticked under Steered networks; no location is chosen under Server\./);
	const net = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process', source_network: 'guest' } });
	assert.match(notes(net.ctx), /^It cannot connect yet: no location is chosen under Server\./);
});

test('a draft has one name in the card and in the instances list, and no fault light', () => {
	const { ctx } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process' } });
	const c = card(ctx);
	assert.equal(text(findAllClass(c, 'bw-line-label')[0]), ctx.stateInfo(ctx.dispState(DRAFT)).label);
	const led = findAllClass(c, 'bw-led')[0];
	assert.doesNotMatch(led.attrs.class, /bw-led-bad/);
	const wg = view({ record: F.record(), status: Object.assign({}, DRAFT) });
	assert.equal(text(findAllClass(card(wg.ctx), 'bw-line-label')[0]), 'Not set up yet');
});

test('the expired registration: Refresh credentials, said in credentials wording', async () => {
	const { ctx, L } = view({ status: procStatus({ action_required: 'renew_key', state: 'disconnected',
		registration: { present: true, expired: true, days_left: 0 } }),
	rpc: { key_renew: { ok: true } } });
	const btns = buttonsOf(card(ctx)).map(text);
	assert.ok(btns.includes('Refresh credentials'), JSON.stringify(btns));
	assert.ok(!btns.includes('Renew key'));
	assert.equal(facts(ctx).Credentials, 'expired');
	assert.match(notes(ctx), /The credentials of this instance have expired, so the tunnel cannot come up\. Refresh credentials gets new ones from the provider\./);
	await ctx.handleRenewKey();
	assert.ok(ctx._notices.some((n) => n.text === 'Refreshing the credentials…'), JSON.stringify(ctx._notices));
	assert.ok(ctx._notices.some((n) => n.text === 'The credentials of "main" were refreshed.'), JSON.stringify(ctx._notices));
	assert.ok(L.rpcCalls.some((c) => c.method === 'key_renew'));
});

test('a refresh of the credentials that fails is said in credentials wording', async () => {
	const { ctx } = view({ status: procStatus({ action_required: 'renew_key' }), rpc: { key_renew: { ok: false, error: 'the service refused' } } });
	await ctx.handleRenewKey();
	assert.ok(ctx._notices.some((n) => n.text === 'The credentials could not be refreshed: the service refused'), JSON.stringify(ctx._notices));
});

// The sentence follows what the instance has now (the old account's kind)
// and what it gets (the new one's).
const WG2 = () => F.record({ id: 'wg', name: 'Wire VPN' });
for (const [ kind, from, to, said ] of [
	[ 'process to process', () => procRecord(), () => procRecord({ id: 'acme2p', name: 'Other VPN' }),
		/^Its credentials are taken off the old account, and .+ gives it its own at the next connection\.$/ ],
	[ 'WireGuard to WireGuard', () => F.record(), WG2, /^Its key is taken off the old account and registered with .+ at the next connection\.$/ ],
	[ 'WireGuard to process', () => F.record(), () => procRecord({ id: 'acme2p', name: 'Other VPN' }),
		/^Its key is taken off the old account, and .+ gives it credentials of its own at the next connection\.$/ ],
	[ 'process to WireGuard', () => procRecord(), WG2,
		/^Its credentials are taken off the old account, and its key is registered with .+ at the next connection\.$/ ]
]) {
	test('moving an instance ' + kind + ' says what happens to its registration', () => {
		const a = from(), b = to();
		const { L, ctx } = view({ record: a, uci: { enabled: '1' }, state: { providers: { [a.id]: a, [b.id]: b } } });
		ctx.showAccountChangeModal('main', b.id + '1', null, []);
		const ps = L.modals[L.modals.length - 1].children.filter((n) => n && n.tag === 'p').map(text);
		assert.ok(ps.some((t) => said.test(t)), JSON.stringify(ps));
	});
}

// ── connecting ───────────────────────────────────────────────────────────

test('connecting says what is checked in the tunnel\'s terms', async () => {
	const { ctx } = view({ rpc: { apply_start: { started: true }, apply_status: { state: 'done', result: { state: 'partial_failure', gateway: 'srv-1' } } } });
	ctx.applyAsync = () => Promise.resolve({ state: 'partial_failure', gateway: 'srv-1' });
	ctx.refreshStatus = () => Promise.resolve();
	ctx.registrationChanged = () => Promise.resolve();
	await ctx.handleConnect();
	const said = ctx._notices.map((n) => n.text);
	assert.ok(said.includes('Connecting. This checks that traffic passes through the tunnel and can take a few seconds.'), JSON.stringify(said));
	assert.ok(said.some((t) => /^The tunnel came up on srv-1, but no traffic passed through it\./.test(t)), JSON.stringify(said));
	assert.ok(!said.some((t) => /handshake|WireGuard/.test(t)), JSON.stringify(said));
});

for (const [ kind, opts, said ] of [
	[ 'a process instance', {}, 'Settings saved, but no traffic passed through the tunnel. Try reconnecting or pick another location.' ],
	[ 'a WireGuard-kind instance', { record: F.record() }, 'Settings saved, but the server never answered the handshake. The interface is up. Try reconnecting or pick another location.' ]
]) {
	test('a save whose apply came up without traffic says so in the terms of ' + kind, async () => {
		const { ctx } = view(Object.assign({ rpc: { apply: {} } }, opts));
		ctx.formNode = El('div', {});
		ctx.saveProblem = () => null;
		ctx.collectIntoUci = () => {};
		ctx.buildFormSections = () => [];
		ctx.applyAsync = () => Promise.resolve({ state: 'partial_failure', gateway: 'srv-1' });
		ctx.refreshStatus = () => Promise.resolve();
		ctx.registrationChanged = () => Promise.resolve();
		await ctx.save();
		assert.ok(ctx._notices.some((n) => n.text === said), JSON.stringify(ctx._notices));
	});
}

// ── help texts ───────────────────────────────────────────────────────────

test('help: the MTU default of the provider, no recommendation, the tunnel interface, the wait and the recovery', () => {
	const { ctx } = view();
	const root = sections(ctx);
	const mtu = rowIn(root, 'MTU');
	assert.match(text(mtu), /1280 by default for this provider/);
	assert.equal(ctx.refs.mtu.attrs.placeholder, '1280');
	assert.doesNotMatch(text(mtu), /recommended|Recommended/);
	assert.ok(!buttonsOf(mtu).some((b) => text(b) === 'Use recommended'));
	assert.match(text(rowIn(root, 'Interface name')), /the tunnel interface/);
	assert.doesNotMatch(text(root), /WireGuard|handshake/);
	assert.match(text(rowIn(root, 'Connection wait (seconds)')), /How long to wait for traffic to pass through the tunnel/);
	assert.match(text(rowIn(root, 'Auto-reconnect (watchdog)')),
		/Restarts the engine and refreshes credentials when the tunnel stops passing traffic; changes server only when this is on and no server is pinned/);
});

// ── a WireGuard-kind instance is unchanged ───────────────────────────────

test('a WireGuard-kind instance keeps its handshake, key, recommendation and WireGuard help', () => {
	const { ctx } = wgView({ statusOver: { registration: { present: true, expired: false, days_left: 25 } } });
	const f = facts(ctx);
	assert.equal(f.Handshake, '30 seconds ago');
	assert.equal(f.Key, 'expires in 25 days');
	assert.equal(f.Engine, undefined);
	const root = sections(ctx);
	assert.ok(buttonsOf(rowIn(root, 'MTU')).some((b) => text(b) === 'Use recommended'));
	assert.match(text(rowIn(root, 'Interface name')), /WireGuard interface/);
	assert.match(text(rowIn(root, 'Connection wait (seconds)')), /WireGuard handshake/);
	assert.ok(ctx.dnsSel.children.some((o) => o.attrs.value === 'off'));
});

// ── the account: a sign-in in progress, and a session about to end ──────

test('a signed-in account with a sign-in in progress shows it, with the plugin\'s action and Cancel', () => {
	const rec = procRecord({ plugin: F.plugin({ statusAction(action) {
		if (action !== 'device_pending')
			return null;
		return { label: 'Show code', detail: 'sign-in in progress', alongside: 'a new sign-in is waiting', explain: 'A code waits.',
			handler() { return 'shown'; }, cancel: { label: 'Cancel', handler() { return 'cancelled'; } } };
	} }) });
	const { ctx } = view({ record: rec });
	ctx.accts.acme1.session = { logged_in: true, pending_action: 'device_pending', expires_at: NOW() + 86400 * 30 };
	const s = ctx.accountStatus('acme1');
	assert.match(s.short, /^signed in, session until .+ · a new sign-in is waiting$/);
	assert.deepEqual(s.actions.map((a) => a.label).slice(0, 2), [ 'Show code', 'Cancel' ]);
	assert.ok(s.actions.some((a) => a.label === 'Sign out'));
});

for (const [ name, recOf ] of [ [ 'a process-kind provider', () => procRecord() ], [ 'a WireGuard-kind provider', () => F.record() ] ]) {
	test('a session that ends within three days is warned of, with Sign in again: ' + name, () => {
		const { ctx } = view({ record: recOf() });
		for (const left of [ 2 * 86400 + 43200, 2 * 86400 ]) {
			ctx.accts.acme1.session = { logged_in: true, expires_at: NOW() + left };
			const s = ctx.accountStatus('acme1');
			assert.equal(s.led, 'bw-led-warn', String(left));
			assert.match(text(s.explain), /The session ends on .+\. Sign in again before then: signing in again keeps the tunnels running/);
			// What the tunnels do once it has ended: they keep running
			// until their keys or credentials expire.
			assert.match(text(s.explain), /Once it has ended, the tunnels keep running until their keys or credentials expire, since renewing those needs a session\./);
			assert.ok(s.actions.some((a) => a.label === 'Sign in again'));
		}
		const s = ctx.accountStatus('acme1');
		assert.match(s.short, /^signed in, session until /);
		// A provider renews its session by itself ahead of its end (Proton
		// five days before): a session further away is not warned of.
		ctx.accts.acme1.session = { logged_in: true, expires_at: NOW() + 4 * 86400 };
		const later = ctx.accountStatus('acme1');
		assert.equal(later.led, 'bw-led-ok');
		assert.doesNotMatch(text(later.explain || ''), /The session end/);
		assert.ok(!later.actions.some((a) => a.label === 'Sign in again'));
	});
}

test('a session whose stated end is long past is still warned of, as ended', () => {
	const { ctx } = view();
	ctx.accts.acme1.session = { logged_in: true, expires_at: NOW() - 10 * 86400 };
	const s = ctx.accountStatus('acme1');
	assert.equal(s.led, 'bw-led-warn');
	assert.match(text(s.explain), /^The session ended on .+\. Sign in again: the tunnels keep running until their keys or credentials expire, since renewing those needs a session\./);
});

test('the warning keeps the provider\'s note on signing out, on a line of its own, and Sign in again away from Sign out', () => {
	const { ctx } = view({ record: procRecord({ plugin: F.plugin({ signOutNote: 'Signing out leaves the token valid.' }) }) });
	ctx.accts.acme1.session = { logged_in: true, expires_at: NOW() + 86400 };
	const s = ctx.accountStatus('acme1');
	assert.ok(Array.isArray(s.explain) && s.explain.length === 2, JSON.stringify(s.explain));
	assert.match(text(s.explain[0]), /^The session ends on/);
	assert.equal(text(s.explain[1]), 'Signing out leaves the token valid.');
	const order = s.actions.map((a) => a.label);
	assert.ok(order.indexOf('Sign out') - order.indexOf('Sign in again') > 1, JSON.stringify(order));
});

// ── an instance without an account ───────────────────────────────────────

// As `ubus call burrow create_instance` leaves one created without an
// account: disabled, no stored kind.
const NO_ACCOUNT = { routing: { mode: 'none', networks: [ 'lan', 'guest' ] }, account: null, configured: false, enabled: false,
	state: 'not_configured', action_required: 'set_account' };
test('an instance without an account that takes a process provider\'s account is stored as a process instance, as the core stores one', () => {
	const { ctx, L } = view({ status: core('draft', NO_ACCOUNT), uci: { account: undefined, enabled: '0', locations: [ 'de' ] } });
	ctx.formAccount = 'acme1';
	sections(ctx);
	ctx.steerBoxes.guest.checked = true;
	ctx.collectIntoUci();
	const m = L.uciData.burrow.main;
	assert.equal(m.account, 'acme1');
	assert.equal(m.tunnel, 'process');
	assert.equal(m.enabled, '0');
	// The account of a WireGuard-kind provider: no kind is stored.
	const wg = view({ record: F.record(), status: core('draft', NO_ACCOUNT), uci: { account: undefined, enabled: '0', locations: [ 'de' ] } });
	wg.ctx.formAccount = 'acme1';
	sections(wg.ctx);
	wg.ctx.collectIntoUci();
	assert.equal(wg.L.uciData.burrow.main.account, 'acme1');
	assert.ok(!('tunnel' in wg.L.uciData.burrow.main) || wg.L.uciData.burrow.main.tunnel === undefined);
	// An instance with an account keeps what it has: a move is the core's.
	const bound = view({ status: DRAFT, uci: { enabled: '0' } });
	sections(bound.ctx);
	bound.ctx.collectIntoUci();
	assert.equal(bound.L.uciData.burrow.main.tunnel, undefined);
});

// ── a provider that is gone: the rest of the form ───────────────────────

for (const [ how, opts ] of [
	[ 'its package cannot be loaded', { record: procRecord({ unavailable: true, caps: null }) } ],
	[ 'its package is removed', { state: { providers: {}, accts: { acme1: F.account() } } } ]
]) {
	test('a process instance whose provider ' + how + ' keeps its interface, table and the rest of Advanced settings as stored', () => {
		const stored = Object.assign({}, STORED, { interface: 'pv_main', mtu: '1400', verify_timeout: '20', max_retries: '3', watchdog: '1',
			rotation_enabled: '0' });
		const { ctx, L } = view(Object.assign({ status: procStatus({ state: 'disconnected' }), uci: stored }, opts));
		const root = sections(ctx);
		const adv = El('div', {}, [ ctx.buildAdvanced(), ctx.buildRotation() ]);
		assert.ok(ctx.rotEnable && ctx.wdBox);
		assert.doesNotMatch(text(root), /Both can be changed under Advanced settings/);
		for (const k of [ 'interface', 'routing_table', 'mtu', 'verify_timeout', 'max_retries' ])
			if (ctx.refs[k])
				assert.equal(ctx.refs[k].disabled, true, k + ' can be changed');
		if (ctx.wdBox)
			assert.equal(ctx.wdBox.disabled, true, 'the watchdog can be changed');
		if (ctx.rotEnable)
			assert.equal(ctx.rotEnable.disabled, true, 'rotation can be changed');
		assert.ok(text(adv).length > 0);
		// A table the form would refuse is no reason to stop a save that
		// leaves it as stored.
		for (const [ k, v ] of [ [ 'interface', 'pv_renamed' ], [ 'routing_table', 'main' ], [ 'mtu', '1300' ], [ 'verify_timeout', '9' ], [ 'max_retries', '7' ] ])
			if (ctx.refs[k])
				ctx.refs[k].value = v;
		if (ctx.wdBox)
			ctx.wdBox.checked = false;
		if (ctx.rotEnable)
			ctx.rotEnable.checked = true;
		assert.equal(ctx.saveProblem(), null);
		ctx.collectIntoUci();
		const m = L.uciData.burrow.main;
		for (const k of [ 'interface', 'routing_table', 'mtu', 'verify_timeout', 'max_retries', 'watchdog', 'rotation_enabled' ])
			assert.equal(m[k], stored[k], k);
	});
}

test('a Connect the router owes is said on the card, after a reload of the page too; none owed, nothing said', () => {
	const st = core('uplink-unresolved');
	st.connect_owed = true;
	const { ctx } = view({ status: st, uci: STORED });
	assert.equal(facts(ctx).Connect,
		'not finished yet: burrow finishes connecting by itself once its networks are protected');
	const none = view({ status: core('uplink-unresolved'), uci: STORED });
	assert.equal(facts(none.ctx).Connect, undefined);
	const off = core('uplink-unresolved');
	off.connect_owed = true;
	off.enabled = false;
	assert.equal(facts(view({ status: off, uci: STORED }).ctx).Connect, undefined);
});

test('a process instance whose provider is gone: no Reconnect nor Rotate now, its blocked networks said as blocked', () => {
	const st = core('uplink-unresolved');
	st.engine.reason = 'the provider is unavailable';
	const { ctx } = view({ status: st, uci: STORED, state: { providers: {}, accts: { acme1: F.account() } } });
	const labels = buttonsOf(card(ctx)).map(text);
	assert.ok(!labels.includes('Reconnect'), JSON.stringify(labels));
	assert.ok(!labels.includes('Rotate now'), JSON.stringify(labels));
	assert.ok(!labels.includes('Enable') && !labels.includes('Connect'), JSON.stringify(labels));
	assert.ok(labels.includes('Refresh status'), JSON.stringify(labels));
	assert.equal(facts(ctx).Protection, 'its networks are blocked');
	// The same instance with its provider back offers them again.
	const back = view({ status: core('uplink-unresolved'), uci: STORED });
	assert.ok(buttonsOf(card(back.ctx)).map(text).includes('Reconnect'));
});

test('the line about a provider package that is gone says what brings it back, for a process instance', () => {
	const { ctx } = view({ status: procStatus({ state: 'disconnected' }), uci: STORED,
		record: procRecord({ unavailable: true, caps: null }) });
	ctx.accts.acme1.available = false;
	ctx.attnEl = El('div', {});
	ctx.renderAttention();
	const said = text(ctx.attnEl);
	assert.match(said, /^Acme VPN: its provider package \(burrow-acme\) is not installed or cannot be loaded\. Install it again, then reload this page; until then main cannot connect nor be changed\./, said);
});

// ── a disabled instance ──────────────────────────────────────────────────

test('a disabled process instance: the kill switch is said to hold while it is enabled, and no drop count of an engine that is not running', () => {
	const { ctx } = view({ status: core('disabled-released'), uci: Object.assign({}, STORED, { enabled: '0' }) });
	const root = sections(ctx);
	assert.match(text(rowIn(root, 'Kill switch')), /While the instance is enabled, its networks are blocked whenever its tunnel is down, so they never go around it\./);
	assert.equal(facts(ctx).Engine, 'not running');
});

// ── refusals of the stored profile ──────────────────────────────────────

test('a stored profile the core refuses is sent to what settles it, whether or not its networks are held blocked', () => {
	for (const confirmed of [ true, false ]) {
		for (const [ reason, said ] of [
			[ 'automatic routing is not supported for a process tunnel: choose steered routing', 'Save the settings of this instance again: they are saved in the one shape its tunnel runs in.' ],
			[ 'the kill switch must be on', 'Save the settings of this instance again: they are saved in the one shape its tunnel runs in.' ],
			[ 'a routing table of its own is needed', 'Correct them under Advanced settings and save.' ],
			[ 'routing table pv_x is also used by instance media', 'Correct them under Advanced settings and save.' ],
			[ 'at least one source network to steer is needed', 'Choose Steered networks under Traffic routing and save.' ],
			[ 'routes or rules of your own on interface pv_main (manual routing) are not supported for a process tunnel',
				'Remove them from its interface in the router\'s network settings, then save.' ]
		]) {
			const st = core('profile-invalid');
			st.engine.reason = 'profile invalid: ' + reason;
			st.protection.confirmed = confirmed;
			if (!confirmed)
				st.protection.missing = [ 'the guards of br-guest are not in the kernel' ];
			const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
			const line = mainLine(findAllClass(card(ctx), 'bw-state-note')[0]);
			assert.ok(line.startsWith('The router refuses the settings of this instance. '), line);
			assert.ok(line.endsWith(said), confirmed + ' ' + reason + ' -> ' + line);
			assert.equal(/kill switch is blocking/.test(notes(ctx)), confirmed, line);
		}
	}
});

test('a stopped engine whose protection the core does not confirm is not said to be blocked', () => {
	for (const reason of [ 'uplink unresolved: the interface has no endpoint section', 'profile invalid: a routing table of its own is needed',
		'uplink unsupported: the uplink (pppoe, device pppoe-wan) is not supported: an unknown kind' ]) {
		const st = core('uplink-unresolved');
		st.engine.reason = reason;
		st.protection.confirmed = false;
		st.protection.missing = [ 'the guards of br-guest are not in the kernel' ];
		const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
		assert.equal(facts(ctx).Protection, 'not confirmed');
		assert.doesNotMatch(notes(ctx), /block/i, reason);
	}
});

// ── what the core holds ──────────────────────────────────────────────────

test('the kill switch names the networks the core claims: never all of the LAN, never a network it refused', () => {
	const st = core('uplink-unresolved');
	const { ctx } = view({ status: st, uci: { source_network: [ 'guest' ], auto_routing: '1' } });
	assert.match(notes(ctx), /The kill switch is blocking guest\./);
	assert.doesNotMatch(notes(ctx), /All LAN/);
	const refused = core('uplink-unresolved');
	refused.protection.missing = [ 'iot is refused: the network has a default route' ];
	const two = view({ status: refused, uci: { source_network: [ 'guest', 'iot' ] } });
	assert.match(notes(two.ctx), /The kill switch is blocking guest\./);
});

test('an engine whose state is neither running nor stopped reads as unknown, and nothing is said to be blocked', () => {
	for (const running of [ null, undefined, 'yes', 1 ]) {
		const st = core('uplink-unresolved');
		st.engine.running = running;
		const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
		assert.match(facts(ctx).Engine, /^unknown/, String(running));
		assert.match(notes(ctx), /^Whether the tunnel is running is unknown\./, String(running));
		assert.doesNotMatch(notes(ctx), /kill switch is blocking/);
	}
});

test('the engine line leaves out a start time that is no time, and counts a restart count the core does not give as 0', () => {
	for (const since of [ 'yesterday', {}, true, -5 ]) {
		const st = procStatus();
		st.engine.since = since;
		const { ctx } = view({ status: st });
		assert.match(facts(ctx).Engine, /^running · restarted/, JSON.stringify(since));
	}
	for (const restarts of [ undefined, null ]) {
		const st = procStatus();
		if (restarts === undefined) delete st.engine.restarts; else st.engine.restarts = restarts;
		const { ctx } = view({ status: st });
		assert.match(facts(ctx).Engine, /restarted 0×/);
	}
});

test('a `missing` that is no list leaves the routing panel whole', () => {
	for (const missing of [ 'guest is refused: x', { a: 1 }, 7, true ]) {
		const st = core('claim-refused', { routing: { mode: 'steered', networks: [ 'lan', 'guest' ] } });
		st.protection.missing = missing;
		const { ctx } = view({ status: st, uci: { source_network: 'guest' } });
		sections(ctx);
		assert.ok(ctx.steerBoxes.guest, JSON.stringify(missing));
	}
});

// ── Save, Connect and the table on a healthy instance ───────────────────

test('a healthy process instance opens with Save closed', () => {
	const { ctx } = view({ uci: { source_network: 'guest' } });
	ctx.saveBtn = El('button', {});
	ctx.saveBtn.disabled = true;
	card(ctx);
	assert.equal(ctx.saveBtn.disabled, true);
});

test('an instance is saved again with its own table, another instance beside it', () => {
	const { ctx } = view({ uci: { source_network: 'guest', routing_table: 'pv_main' },
		uciExtra: { other: { '.type': 'instance', account: 'acme1', routing_table: 'pv_other', tunnel: 'process' } } });
	sections(ctx);
	ctx.refs.routing_table.value = 'pv_main';
	assert.equal(ctx.saveProblem(), null);
});

test('a WireGuard-kind instance\'s Connect applies over unsaved changes, as it always has', async () => {
	const st = Object.assign(wgView().ctx.status, { enabled: false, state: 'disabled' });
	const { ctx } = wgView({ statusOver: { enabled: false, state: 'disabled' }, uci: { enabled: '0', auto_routing: '1' } });
	let applied = 0;
	ctx.applyAsync = () => { applied++; return Promise.resolve({ state: 'success', gateway: 'x' }); };
	ctx.refreshStatus = () => Promise.resolve();
	ctx.registrationChanged = () => Promise.resolve();
	ctx._dirty = true;
	await ctx.handleConnect();
	assert.ok(st);
	assert.equal(applied, 1, JSON.stringify(ctx._notices));
	assert.ok(!ctx._notices.some((n) => /Save the changes first/.test(n.text)));
});

// ── the steered boxes ────────────────────────────────────────────────────

const boxLabel = (ctx, n) => text(findAllClass(ctx.steerWrap, 'bw-check').find((l) => l.children.includes(ctx.steerBoxes[n])));
test('a network no longer ticked carries no mark of an old refusal', () => {
	const { ctx } = view({ status: core('claim-refused', { routing: { mode: 'steered', networks: [ 'lan', 'guest', 'iot' ] } }), uci: { source_network: [ 'iot' ] } });
	sections(ctx);
	assert.equal(ctx.steerBoxes.guest.checked, false);
	assert.equal(boxLabel(ctx, 'guest'), 'guest');
});

test('the instance the core names as holding a network is the one shown at its box', () => {
	const why = 'device br-guest is claimed by instance media';
	const st = core('claim-refused', { routing: { mode: 'steered', networks: [ 'lan', 'guest', 'iot' ] } });
	st.engine.reason = 'claim refused: guest ' + why;
	st.protection.missing = [ 'guest is refused: ' + why ];
	const media = { instance: 'media', provider: 'acme', account: 'acme1', configured: true, enabled: true, state: 'connected' };
	// media steers another logical network on the same bridge: its uci does not list guest.
	const { ctx } = view({ status: st, instances: [ st, media ], uci: { source_network: 'guest' },
		uciExtra: { media: { '.type': 'instance', account: 'acme1', source_network: 'iot' } } });
	sections(ctx);
	assert.equal(boxLabel(ctx, 'guest'), 'guest(steered by media)');
});

test('a draft pinned to a server lacks no location', () => {
	const { ctx } = view({ status: DRAFT, uci: { enabled: '0', tunnel: 'process', exit_mode: 'server', fixed_server: 'srv-1', source_network: [ 'guest' ] } });
	assert.doesNotMatch(notes(ctx), /cannot connect yet/);
	assert.ok(buttonsOf(card(ctx)).some((b) => text(b) === 'Connect'));
});
