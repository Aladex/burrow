// SPDX-License-Identifier: MIT
// The transport of an instance: what carries a WireGuard tunnel to the server
// besides plain UDP (capabilities.transports). The form offers it beside the
// hop mode, the status card says which one is in use and what keeps its relay
// (status.relay) from running, and nothing changes for an instance without.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, findAllClass, text, htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const TRANSPORTS = [ { id: 'veil', mode: 'proton-tls' },
	{ id: 'tcp', mode: 'udp2tcp', hop_modes: [ 'standard' ] } ];
const LABELS = { veil: { label: 'Veil (TLS)' },
	tcp: { label: 'TCP', limit: 'Double picks the exit by its port, which TCP does not carry.' } };
const MISSING = 'the relay is not installed on this router: install the package burrow-relay';

function walk(node, test, out) {
	if (Array.isArray(node))
		node.forEach((c) => walk(c, test, out));
	else if (node && typeof node === 'object') {
		if (test(node))
			out.push(node);
		walk(node.children, test, out);
	}
	return out;
}
const byId = (root, id) => walk(root, (n) => n.attrs && n.attrs.id === id, [])[0] || null;
const rowTitles = (root) => findAllClass(root, 'cbi-value-title').map(text);

// The form and the card of instance `main`. o: transports (null: the provider
// declares none), labels, uci (options of the instance), status, caps.
function page(o) {
	o = o || {};
	const uci = F.uciWith(o.uci);
	const L = loadView({ uci });
	const over = Object.assign({}, o.caps || {});
	if (o.transports !== null)
		over.transports = o.transports || TRANSPORTS;
	const rec = F.record({ caps: F.caps(over), plugin: F.plugin({ transports: o.labels || LABELS }) });
	const ctx = F.ctxWith(L.spec, {
		locations: F.tree([ F.row('se', 'SE', { standard: { count: 2 }, double: { count: 2 } }) ]),
		locationsFor: 'acme'
	}, rec);
	if (o.status)
		ctx.status = Object.assign({ provider: 'acme', account: 'acme1', instance: 'main', interface: 'pv_main',
			configured: true, enabled: true, state: 'connected' }, o.status);
	const form = ctx.buildConnection();
	return { L, ctx, form, uci: uci.burrow.main, tree: uci.burrow };
}

const select = (p) => byId(p.form, 'bw-transport');
const options = (p) => select(p).children.filter((c) => c && c.tag === 'option')
	.map((c) => [ c.attrs.value, text(c), c.attrs.disabled != null || c.disabled === true ]);
const why = (p) => {
	const el = findAllClass(p.form, 'bw-transport-why')[0];
	return (!el || el.classList.contains('hidden')) ? '' : text(el);
};
function choose(p, value) {
	select(p).value = value;
	select(p).attrs.change({ target: select(p) });
}
// The whole row of the field, label and help included.
const field = (p) => findAllClass(p.form, 'cbi-value').filter((r) => byId(r, 'bw-transport'))[0];

test('a provider with transports gets the field beside the hop mode, UDP first and chosen', () => {
	const p = page();
	const titles = rowTitles(p.form);
	assert.equal(titles[titles.indexOf('Hop mode') + 1], 'Transport');
	assert.deepEqual(options(p), [ [ 'udp', 'UDP', false ], [ 'veil', 'Veil (TLS)', false ], [ 'tcp', 'TCP', false ] ]);
	assert.equal(select(p).value, 'udp');
	const help = text(field(p));
	assert.match(help, /block WireGuard/);
	assert.match(help, /slower than UDP/);
	assert.match(help, /burrow-relay/);
	assert.equal(why(p), '');
});

test('the field is there for a provider with one hop mode too', () => {
	const p = page({ caps: { hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ] } });
	assert.ok(!rowTitles(p.form).includes('Hop mode'));
	assert.ok(select(p), 'no transport field');
});

test('a provider without transports has no field, and saving writes nothing of one', () => {
	const p = page({ transports: null });
	assert.equal(select(p), null);
	assert.ok(!rowTitles(p.form).includes('Transport'));
	p.ctx.collectIntoUci();
	assert.ok(!('transport' in p.uci));
});

test('an id the plugin does not label shows as the id', () => {
	const p = page({ labels: {} });
	assert.deepEqual(options(p).map((o) => o[1]), [ 'UDP', 'veil', 'tcp' ]);
});

test('a label is text on the page, never markup', () => {
	const p = page({ labels: { veil: { label: '<img src=x>' } } });
	assert.equal(options(p)[1][1], '<img src=x>');
	assert.deepEqual(htmlAssignments(p.form), []);
});

test('someone who never touched the field gets nothing written', () => {
	const p = page();
	p.ctx.collectIntoUci();
	assert.ok(!('transport' in p.uci), 'an option was written: ' + p.uci.transport);
	const udp = page({ uci: { transport: 'udp' } });
	udp.ctx.collectIntoUci();
	assert.equal(udp.uci.transport, 'udp', 'a value of the user\'s own was removed');
});

test('a chosen transport is saved, and UDP takes the option away again', () => {
	const p = page();
	choose(p, 'veil');
	p.ctx.collectIntoUci();
	assert.equal(p.uci.transport, 'veil');

	const back = page({ uci: { transport: 'veil' } });
	assert.equal(select(back).value, 'veil');
	choose(back, 'udp');
	back.ctx.collectIntoUci();
	assert.ok(!('transport' in back.uci), 'the option stayed: ' + back.uci.transport);
});

test('choosing a transport marks the form changed', () => {
	const p = page();
	let dirty = 0;
	p.ctx.markDirty = () => { dirty++; };
	choose(p, 'veil');
	assert.equal(dirty, 1);
});

test('a hop mode the transport does not carry disables it in the list, not the mode', () => {
	const p = page();
	p.ctx.setHopMode('double');
	assert.deepEqual(options(p).map((o) => o[2]), [ false, false, true ]);
	assert.equal(select(p).value, 'udp');
	assert.equal(why(p), '');
	assert.ok(!p.ctx.hopButtons.double.attrs.disabled, 'the hop mode gives way');
	p.ctx.setHopMode('standard');
	assert.deepEqual(options(p).map((o) => o[2]), [ false, false, false ]);
});

test('a chosen transport stays when the hop mode changes, says why and cannot be saved', () => {
	const p = page({ uci: { locations: [ 'se' ] } });
	choose(p, 'tcp');
	assert.equal(p.ctx.saveProblem(), null);
	p.ctx.setHopMode('double');
	assert.equal(select(p).value, 'tcp', 'the choice was changed behind the user\'s back');
	assert.equal(options(p)[2][2], false, 'the chosen option reads as unavailable');
	assert.equal(why(p), LABELS.tcp.limit);
	assert.equal(p.ctx.saveProblem(), LABELS.tcp.limit);
	p.ctx.save();
	assert.ok(!('transport' in p.uci) && p.uci.hop_mode === undefined, 'it was saved');
	p.ctx.setHopMode('standard');
	assert.equal(why(p), '');
	assert.equal(p.ctx.saveProblem(), null);
	p.ctx.setHopMode('double');
	choose(p, 'udp');
	assert.equal(why(p), '');
	assert.equal(p.ctx.saveProblem(), null);
});

test('an existing configuration in that state is shown as it is', () => {
	const p = page({ uci: { locations: [ 'se' ], transport: 'tcp', hop_mode: 'double' } });
	assert.equal(select(p).value, 'tcp');
	assert.equal(why(p), LABELS.tcp.limit);
	assert.equal(p.ctx.saveProblem(), LABELS.tcp.limit);
	assert.deepEqual([ p.uci.transport, p.uci.hop_mode ], [ 'tcp', 'double' ]);
});

test('without a sentence of the plugin\'s the page names the transport and the mode', () => {
	const p = page({ labels: { tcp: { label: 'TCP' } }, uci: { transport: 'tcp', hop_mode: 'double' } });
	assert.match(why(p), /^TCP does not work with the Double hop mode/);
	assert.match(why(p), /UDP/);
});

test('a stored transport the provider does not offer is shown by its id and cannot be saved', () => {
	const p = page({ uci: { locations: [ 'se' ], transport: 'wrap' } });
	assert.equal(select(p).value, 'wrap');
	assert.deepEqual(options(p).map((o) => o[0]), [ 'udp', 'veil', 'tcp', 'wrap' ]);
	assert.match(why(p), /Acme VPN does not offer the transport wrap/);
	assert.equal(p.ctx.saveProblem(), why(p));
});

test('such a value can be taken away from a provider that offers none', () => {
	const p = page({ transports: null, uci: { locations: [ 'se' ], transport: 'tcp' } });
	assert.deepEqual(options(p).map((o) => o[0]), [ 'udp', 'tcp' ]);
	assert.match(why(p), /does not offer the transport TCP/);
	choose(p, 'udp');
	assert.equal(p.ctx.saveProblem(), null);
	p.ctx.collectIntoUci();
	assert.ok(!('transport' in p.uci));
});

// A process tunnel runs the provider's own program: no transport applies to
// it, but one stored by hand or left over would stop it for good.
const PROCESS = { tunnel: { kind: 'process', engine: 'e', device_prefix: 'bw', config: 'toml' } };

test('a process instance without a stored transport has no field', () => {
	const p = page({ caps: PROCESS, transports: null, uci: { tunnel: 'process' } });
	assert.equal(select(p), null);
	const udp = page({ caps: PROCESS, transports: null, uci: { tunnel: 'process', transport: 'udp' } });
	assert.equal(select(udp), null);
});

test('a stored transport of a process instance is shown, and can be taken away', () => {
	for (const transports of [ null, TRANSPORTS ]) {
		const p = page({ caps: PROCESS, transports, uci: { tunnel: 'process', transport: 'tcp' } });
		assert.deepEqual(options(p).map((o) => o[0]), [ 'udp', 'tcp' ], 'a process tunnel offers none');
		assert.equal(select(p).value, 'tcp');
		assert.match(why(p), /does not offer the transport TCP/);
		assert.equal(p.ctx.saveProblem(), why(p));
		choose(p, 'udp');
		assert.equal(why(p), '');
		p.ctx.collectIntoUci();
		assert.ok(!('transport' in p.uci), 'the option stayed: ' + p.uci.transport);
	}
});

test('a form built again for another instance keeps nothing of the first one\'s field', () => {
	const p = page({ uci: { transport: 'tcp' } });
	assert.ok(select(p));
	// Another instance, of a provider that declares no transports.
	p.tree.second = { '.type': 'instance', account: 'acme1' };
	delete p.ctx.providers.acme.caps.transports;
	p.ctx.instance = 'second';
	const form = p.ctx.buildConnection();
	assert.equal(byId(form, 'bw-transport'), null);
	assert.equal(p.ctx.transportProblem(), null, 'the first one\'s field still stops a save');
	p.ctx.collectIntoUci();
	assert.ok(!('transport' in p.tree.second), 'it wrote the first one\'s choice');
});

// ── the status card ─────────────────────────────────────────────────────

function card(o) {
	const p = page(o);
	p.ctx.updateStatusBand();
	const facts = findAllClass(p.ctx.stateEl, 'bw-fact').map((f) => [ text(f.children[0]), text(f.children[1]) ]);
	const notes = findAllClass(p.ctx.stateEl, 'bw-state-note').map(text);
	return { p, facts, notes, all: text(p.ctx.stateEl) };
}
const transportFact = (c) => (c.facts.filter((f) => f[0] === 'Transport')[0] || [])[1];

test('an instance without a transport shows what it showed before', () => {
	const before = card({ status: {} });
	for (const status of [ { transport: 'udp' }, { transport: null } ]) {
		const after = card({ status });
		assert.deepEqual([ after.facts, after.notes ], [ before.facts, before.notes ]);
	}
});

test('a relayed instance says which transport, and nothing more while its relay runs', () => {
	const before = card({ status: {} });
	const c = card({ status: { transport: 'veil', relay: { running: true, device: 'eth1', error: null } } });
	assert.equal(transportFact(c), 'Veil (TLS)');
	assert.deepEqual(c.notes, before.notes);
});

test('what stops the relay is said, in the core\'s words', () => {
	const said = 'the relay ended by itself (exit code 1); the system log says why';
	const c = card({ status: { transport: 'tcp', state: 'disconnected',
		relay: { running: false, device: null, error: said } } });
	assert.equal(transportFact(c), 'TCP');
	assert.ok(c.notes.includes('The relay is not running: ' + said), JSON.stringify(c.notes));
});

test('an error of a relay that runs again is still said', () => {
	const c = card({ status: { transport: 'tcp', relay: { running: true, device: 'eth1', error: 'it stopped once' } } });
	assert.ok(c.notes.includes('The relay reports: it stopped once'), JSON.stringify(c.notes));
});

test('a missing package leads to installing it, said once', () => {
	for (const enabled of [ true, false ]) {
		const c = card({ status: { transport: 'veil', state: 'disconnected', enabled,
			relay: { running: false, device: null, error: MISSING } } });
		const note = c.notes.filter((n) => /burrow-relay/.test(n))[0];
		assert.match(note, /^The package burrow-relay, which this transport needs, is not installed\. Install it /);
		assert.match(note, /installation instructions/);
		assert.equal(note, c.p.ctx.relayMissingLine());
		assert.ok(!c.all.includes(MISSING), 'the same is said twice: ' + c.all);
	}
});

// The page knows a missing package by the start of the core's sentence, and
// no test of either side alone would see the two drift apart.
test('the sentence the page knows a missing package by is the core\'s', () => {
	const here = dirname(fileURLToPath(import.meta.url));
	const read = (f) => readFileSync(join(here, f), 'utf8');
	const known = read('../htdocs/luci-static/resources/view/burrow/overview.js')
		.match(/^var RELAY_MISSING = '([^']+)';$/m)[1];
	const core = read('../../burrow/files/usr/share/ucode/burrow/relay.uc');
	const mayRun = core.slice(core.indexOf('\nfunction may_run()')).split('\n}\n')[0];
	const said = mayRun.match(/if \(bin == null\)\s*return \{ why: sprintf\('([^']+)', PACKAGE\) \};/);
	assert.ok(said, 'may_run() no longer says it this way');
	const sentence = said[1].replace('%s', core.match(/PACKAGE = '([^']+)'/)[1]);
	assert.ok(sentence.startsWith(known), sentence);
	const c = card({ status: { transport: 'tcp', state: 'disconnected',
		relay: { running: false, device: null, error: sentence } } });
	assert.ok(c.notes.includes(c.p.ctx.relayMissingLine()), JSON.stringify(c.notes));
});

test('a relay that is only not running is said so, unless the instance is off', () => {
	const off = { running: false, device: null, error: null };
	const on = card({ status: { transport: 'tcp', state: 'disconnected', relay: off } });
	assert.ok(on.notes.includes('The relay is not running.'), JSON.stringify(on.notes));
	const disabled = card({ status: { transport: 'tcp', state: 'disconnected', enabled: false, relay: off } });
	assert.ok(!/relay/i.test(disabled.notes.join(' ')), JSON.stringify(disabled.notes));
});

test('without an error of the relay, why the core keeps it down is the reason', () => {
	const off = { running: false, device: null, error: null };
	const held = 'transport: "tcp" cannot connect: port 28460 of this router, which the relay needs, is used by another program';
	const c = card({ status: { transport: 'tcp', state: 'disconnected', relay: off,
		uplink_wait: { reason: held, since: 1 } } });
	assert.ok(c.notes.includes('The relay is not running: ' + held.slice('transport: '.length)), JSON.stringify(c.notes));
});

// The core keeps a relay's last failure; what holds the tunnel down now is in
// uplink_wait, and comes first.
const waiting = (reason, error, more) => card({ status: Object.assign({ transport: 'tcp', state: 'disconnected',
	relay: { running: false, device: null, error: error || null }, uplink_wait: { reason, since: 1 } }, more || {}) });
const relayNotes = (c) => c.notes.filter((n) => /relay|tunnel is kept down/i.test(n));
const OLD = 'the relay ended by itself (exit code 1); the system log says why';

test('a wait that is not the relay\'s is said as the tunnel\'s, whatever its kind', () => {
	for (const reason of [ 'no uplink covers 192.0.2.7', 'no default route', 'netifd did not answer',
		'leak: the server is reached through pv_main' ]) {
		assert.deepEqual(relayNotes(waiting(reason)), [ 'The tunnel is kept down: ' + reason ]);
		assert.deepEqual(relayNotes(waiting(reason, OLD)), [ 'The tunnel is kept down: ' + reason ],
			'an older failure stood in for the wait');
	}
});

test('the relay\'s own wait comes before its older failure too', () => {
	const held = 'transport: "tcp" cannot connect: its relay is not running';
	assert.deepEqual(relayNotes(waiting(held, OLD)),
		[ 'The relay is not running: ' + held.slice('transport: '.length) ]);
});

test('a missing package is still said beside a wait for an uplink', () => {
	const c = waiting('no default route', MISSING);
	assert.deepEqual(relayNotes(c),
		[ 'The tunnel is kept down: no default route', c.p.ctx.relayMissingLine() ]);
});

// A stop that is not finished is current, whatever else is said, and the
// relay may still run: nothing may say that it does not.
const STOP = 'it could not be stopped: ';
const stopping = (why) => 'Stopping the relay is not finished: ' + why + '. burrow goes on trying.';
const stop = (why, running, wait, enabled) => card({ status: { transport: 'tcp', state: 'disconnected',
	enabled: enabled !== false, uplink_wait: wait ? { reason: wait, since: 1 } : null,
	relay: { running, device: null, error: STOP + why } } });
const saysNotRunning = (c) => c.notes.some((n) => /relay is not running/i.test(n));
const NO_UPLINK = 'no uplink covers 198.51.100.1; refused: pv_a (it is a WireGuard tunnel)';

test('a stop that is not finished is shown beside a wait, after it', () => {
	for (const why of [ 'it is still there', 'its tunnel is still up' ]) {
		const c = stop(why, true, NO_UPLINK);
		assert.deepEqual(relayNotes(c), [ 'The tunnel is kept down: ' + NO_UPLINK, stopping(why) ]);
	}
});

test('a stop that is not finished is never called a relay that is not running', () => {
	for (const why of [ 'process 1000 may be it and cannot be told', 'procd did not answer' ]) {
		for (const enabled of [ false, true ]) {
			const c = stop(why, false, null, enabled);
			assert.deepEqual(relayNotes(c), [ stopping(why) ], JSON.stringify(c.notes));
			assert.ok(!saysNotRunning(c), JSON.stringify(c.notes));
		}
	}
	assert.deepEqual(relayNotes(stop('it is still there', true)), [ stopping('it is still there') ]);
});

test('the relay\'s own wait stands before a stop that is not finished, without saying it does not run', () => {
	const held = 'the relay that ran before could not be stopped';
	for (const running of [ false, true ]) {
		const c = stop('it is still there', running, 'transport: ' + held);
		assert.deepEqual(relayNotes(c), [ 'The tunnel is kept down: ' + held, stopping('it is still there') ]);
		assert.ok(!saysNotRunning(c), JSON.stringify(c.notes));
	}
	const c = stop('procd did not answer', false, 'transport: ' + MISSING);
	assert.deepEqual(relayNotes(c), [ c.p.ctx.relayMissingLine(), stopping('procd did not answer') ]);
});

// As with a missing package: the page knows an unfinished stop by the words of
// the core's sentence.
test('the words the page knows an unfinished stop by are the core\'s', () => {
	const here = dirname(fileURLToPath(import.meta.url));
	const read = (f) => readFileSync(join(here, f), 'utf8');
	const known = read('../htdocs/luci-static/resources/view/burrow/overview.js')
		.match(/^var RELAY_STOPPING = '([^']+)';$/m)[1];
	const core = read('../../burrow/files/usr/share/ucode/burrow/relay.uc');
	const owe = core.slice(core.indexOf('\nfunction owe(')).split('\n}\n')[0];
	const said = owe.match(/^\s*why = '([^']+)' \+ why;$/m);
	assert.ok(said, 'owe() no longer says it this way');
	assert.equal(said[1], known);
	assert.match(core, /error: \(rec \? rec\.pending : null\)/, 'status() no longer answers it first');
});

test('an instance switched off says nothing of a wait', () => {
	assert.deepEqual(relayNotes(waiting('no default route', null, { enabled: false })), []);
});

test('the words of a wait are text on the card, never markup', () => {
	const c = waiting('<img src=x>');
	assert.ok(c.all.includes('<img src=x>'));
	assert.deepEqual(htmlAssignments(c.p.ctx.stateEl), []);
});

test('an instance over UDP says nothing new of a wait', () => {
	const before = card({ status: { state: 'disconnected' } });
	const after = card({ status: { state: 'disconnected', transport: 'udp',
		uplink_wait: { reason: 'no default route', since: 1 } } });
	assert.deepEqual([ after.facts, after.notes ], [ before.facts, before.notes ]);
});

test('an instance set back to UDP while its connection is still a relay\'s says why it is held', () => {
	const held = 'transport: the instance is set to "udp" and its connection was made for "tcp"; apply the settings of the instance again';
	const c = card({ status: { transport: 'udp', state: 'disconnected', relay: { running: false, device: null, error: null },
		uplink_wait: { reason: held, since: 1 } } });
	assert.equal(transportFact(c), undefined);
	assert.ok(c.notes.includes('The relay is not running: ' + held.slice('transport: '.length)), JSON.stringify(c.notes));
});

test('the core\'s words about a relay are text on the card, never markup', () => {
	for (const error of [ '<img src=x>', 'port taken by <img src=x>' ]) {
		const c = card({ status: { transport: 'tcp', state: 'disconnected',
			relay: { running: false, device: null, error } } });
		assert.ok(c.all.includes('<img src=x>'));
		assert.deepEqual(htmlAssignments(c.p.ctx.stateEl), [], error);
	}
});

// ── a change of account ─────────────────────────────────────────────────

test('the change of account asks about the transport by its name', () => {
	const p = page({ uci: { transport: 'veil' } });
	const say = p.ctx.planSentences('main', 'acme1', { set: {}, unset: [], needs: [] },
		[ { what: 'transport', current: 'veil', proposed: 'udp' } ]);
	assert.deepEqual(say.confirms, [ 'Acme VPN cannot carry this instance over Veil (TLS), so it goes back to UDP.' ]);
	assert.deepEqual(say.changes, []);
});

test('once answered it is listed among the changes', () => {
	const p = page({ uci: { transport: 'veil' } });
	const say = p.ctx.planSentences('main', 'acme1', { set: {}, unset: [ 'transport' ] }, []);
	assert.deepEqual(say.changes, [ 'The transport goes back to UDP.' ]);
});

// ── an apply ────────────────────────────────────────────────────────────

test('an apply stopped by a missing package says to install it', () => {
	const p = page();
	const err = 'the tunnel is kept down: "tcp" cannot connect: ' + MISSING;
	const said = p.ctx.engineReasonText(err);
	assert.match(said, /^The package burrow-relay, which this transport needs, is not installed\. Install it /);
	assert.ok(said.includes(err), 'the router\'s own words are lost: ' + said);
});
