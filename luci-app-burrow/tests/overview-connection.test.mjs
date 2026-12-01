// SPDX-License-Identifier: MIT
// The Connection section in the order traffic takes: the hop mode with its
// route, then an Entry group (in a mode whose entry the core selects) and an
// Exit group, or one Server group in a one-hop mode. Each group has one
// Selection, the active mode's control under it, a line of help, and the
// server the tunnel uses now. The exit's pin is a mode of its own
// (`exit_mode`), like the entry's, and the server chooser is a tree with a
// search over the whole catalogue.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findAllClass, findOneClass, text, fakeDocument, resetFocus } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const EV = { stopPropagation() {}, preventDefault() {} };
const city = (code, name, multihop) => ({ code, name, modes: { standard: { count: 1 }, multihop: { count: multihop } } });

const RELAYS = [
	{ id: 'SE#1', name: 'SE#1', country: 'se', city: 'Stockholm', city_code: 'se-sto', load: 20, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'SE#2', name: 'SE#2', country: 'se', city: 'Gothenburg', city_code: 'se-got', load: 60, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'NL#1', name: 'NL#1', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', load: 40, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'NL#10', name: 'NL#10', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'NL#9', name: 'NL#9', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', load: 10, hop_modes: [ 'standard' ] }
];
function servers(aid, codes, hop) {
	return { available: true, relays: RELAYS.filter((r) => codes.some((c) => c === r.country || c === r.city_code) &&
		(!hop || r.hop_modes.includes(hop))) };
}
const tick = () => new Promise((r) => setTimeout(r, 0));

function build(uciOpts, status) {
	const L = loadView({ uci: F.uciWith(uciOpts), rpc: { servers } });
	const rec = F.record({ caps: F.caps({ hop_modes: [
		{ id: 'standard', entry: 'none', ipv6: true },
		{ id: 'multihop', entry: 'select', ipv6: true }
	] }), plugin: F.plugin({ hopModes: { standard: { label: 'Standard' }, multihop: { label: 'Multihop' } } }) });
	const ctx = F.ctxWith(L.spec, { status: status || null, locations: F.tree([
		F.row('se', 'SE', { standard: { count: 2 }, multihop: { count: 2 } }, 0,
			[ city('se-sto', 'Stockholm', 1), city('se-got', 'Gothenburg', 1) ]),
		F.row('nl', 'NL', { standard: { count: 3 }, multihop: { count: 2 } }, 0, [ city('nl-ams', 'Amsterdam', 2) ])
	]), locationsFor: 'acme' }, rec);
	ctx.buildFormSections();
	return { L, ctx };
}

function byKey(root, key) {
	let hit = null;
	const walk = (n) => {
		if (hit || !n || typeof n !== 'object')
			return;
		if (n.attrs && n.attrs['data-bw-focus'] === key) {
			hit = n;
			return;
		}
		for (const c of n.children || [])
			walk(c);
	};
	walk(root);
	return hit;
}
const shown = (n) => !n.classList.contains('hidden');
const title = (row) => text(row.children[0]);
function setExit(ctx, mode) {
	ctx.exitMode.value = mode;
	ctx.exitMode.attrs.change();
}
function setEntry(ctx, mode) {
	ctx.entryMode.value = mode;
	ctx.entryMode.attrs.change();
}
function expandAll(ctx, v) {
	v._srvExp = {};
	for (const c of ctx.skTree(v)) {
		v._srvExp[c.cc] = true;
		for (const ci of c.cities)
			v._srvExp[ci.key] = true;
	}
	ctx.skRenderList(v);
}
function useServer(ctx, v, id) {
	ctx.skOpenPanel(v);
	expandAll(ctx, v);
	const pre = v === ctx ? '' : 'entry-';
	byKey(v.srvPanel, pre + 'srv:' + id).attrs.change();
	byKey(v.srvPanel, pre + 'srv-use').attrs.click(EV);
}

// ── order and groups ─────────────────────────────────────────────────────

test('in multihop the section reads Account, Hop mode with its route, then Entry, then Exit', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	await tick();
	assert.equal(text(ctx.hopRoute), 'Router → Entry → Exit → Internet');
	assert.equal(text(ctx.entryGroup.head), 'Entrywhere traffic enters the VPN');
	assert.equal(text(ctx.exitGroup.head), 'Exitwhere traffic leaves to the internet');
	assert.equal(ctx.entryGroup.head.tag, 'h3', 'a group heading is a plain subheading');
	assert.ok(shown(ctx.entryGroup.head) && shown(ctx.entryGroup.selRow));
	assert.deepEqual([ title(ctx.entryGroup.selRow), title(ctx.exitGroup.selRow) ], [ 'Selection', 'Selection' ]);
	assert.deepEqual([ title(ctx.poolRow), title(ctx.srvRow) ], [ 'Exit locations', 'Exit server' ]);
	assert.equal(ctx.exitMode.attrs['aria-label'], 'Exit selection');
	assert.equal(ctx.entryMode.attrs['aria-label'], 'Entry selection');
});

test('in Standard there is one group, Server, and it is the same settings as the exit', async () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'nl' ], fixed_server: 'NL#1' });
	await tick();
	assert.equal(text(ctx.hopRoute), 'Router → Server → Internet');
	assert.ok(ctx.entryGroup.nodes.every((n) => !shown(n)), 'an Entry group in Standard');
	assert.equal(text(ctx.exitGroup.head), 'Server');
	assert.deepEqual([ title(ctx.poolRow), title(ctx.srvRow) ], [ 'Locations', 'Server' ]);
	assert.equal(ctx.exitMode.attrs['aria-label'], 'Server selection');
	// Switching to Multihop makes it the exit, values and all.
	ctx.setHopMode('multihop');
	await tick();
	assert.equal(text(ctx.exitGroup.head), 'Exitwhere traffic leaves to the internet');
	assert.equal(ctx.exitMode.value, 'server');
	assert.equal(ctx._serverChosen, 'NL#1', 'the pin did not carry over to the exit');
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'nl' ], 'the locations did not carry over');
	ctx.setHopMode('standard');
	assert.equal(ctx._serverChosen, 'NL#1');
});

// ── one Selection per group, the exit's pin a mode ───────────────────────

test('the exit offers Chosen locations or Specific server, and only the active one shows', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	await tick();
	assert.deepEqual(ctx.exitMode.children.map((o) => [ o.attrs.value, text(o) ]),
		[ [ 'chosen', 'Chosen locations' ], [ 'server', 'Specific server' ] ]);
	assert.equal(ctx.exitMode.value, 'chosen');
	assert.deepEqual([ shown(ctx.poolRow), shown(ctx.srvRow) ], [ true, false ]);
	setExit(ctx, 'server');
	assert.deepEqual([ shown(ctx.poolRow), shown(ctx.srvRow) ], [ false, true ]);
	assert.deepEqual(ctx.entryMode.children.map((o) => o.attrs.value), [ 'auto', 'chosen', 'server' ]);
});

test('a stored configuration reads as the backend reads it', () => {
	assert.equal(build({ locations: [ 'nl' ], fixed_server: 'NL#1' }).ctx.exitMode.value, 'server',
		'a pin and no mode is a specific server');
	assert.equal(build({ locations: [ 'nl' ] }).ctx.exitMode.value, 'chosen');
	assert.equal(build({ locations: [ 'nl' ], fixed_server: 'NL#1', exit_mode: 'locations' }).ctx.exitMode.value, 'chosen',
		'an explicit mode wins over a stored pin');
	assert.equal(build({ locations: [ 'nl' ], exit_mode: 'server' }).ctx.exitMode.value, 'server');
});

test('each mode keeps its value: the locations while pinned, the pin while on locations', async () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	await tick();
	setExit(ctx, 'server');
	useServer(ctx, ctx, 'SE#2');
	ctx.collectIntoUci();
	const m = L.uciData.burrow.main;
	assert.deepEqual([ m.exit_mode, m.fixed_server, m.locations ], [ 'server', 'SE#2', [ 'nl' ] ]);
	setExit(ctx, 'chosen');
	ctx.collectIntoUci();
	assert.deepEqual([ m.exit_mode, m.fixed_server, m.locations ], [ 'locations', 'SE#2', [ 'nl' ] ],
		'Chosen locations erased the pin');
	setExit(ctx, 'server');
	assert.equal(ctx._serverChosen, 'SE#2', 'switching back did not find the pin');
});

test('rotation is off only while the exit is a specific server', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], rotation_enabled: '1', fixed_server: 'NL#1',
		exit_mode: 'locations' });
	await tick();
	assert.equal(ctx.rotEnable.disabled, false, 'a pin kept aside turned rotation off');
	setExit(ctx, 'server');
	assert.equal(ctx.rotEnable.disabled, true, 'a specific exit server left rotation on');
	setExit(ctx, 'chosen');
	assert.equal(ctx.rotEnable.disabled, false);
	// A specific server with nothing pinned yet is still the mode that stops
	// rotation.
	const b = build({ hop_mode: 'multihop', locations: [ 'nl' ], rotation_enabled: '1', exit_mode: 'server' });
	await tick();
	assert.equal(b.ctx.rotEnable.disabled, true);
});

test('Save is refused for a specific server with none pinned, or one the list does not have', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	await tick();
	setExit(ctx, 'server');
	assert.equal(ctx.saveProblem(), 'Pick the exit server, or set the exit to Chosen locations.');
	ctx.srvSetChosen('GONE#1');
	assert.match(ctx.saveProblem() || '', /The server GONE#1 is not in the server list/);
	ctx.srvSetChosen('SE#1');
	assert.equal(ctx.saveProblem(), null);
	setExit(ctx, 'chosen');
	ctx.poolEntries = [];
	ctx.rebuildPoolWidget();
	assert.equal(ctx.saveProblem(), 'Pick at least one exit location that has servers in this mode.');
	const s = build({ hop_mode: 'standard', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	assert.equal(s.ctx.saveProblem(), 'Pick the server, or set it to Chosen locations.');
});

// ── the server chooser ───────────────────────────────────────────────────

test('the chooser names its role, and the closed control shows flag, place and the whole id', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', entry_mode: 'server' });
	await tick();
	assert.equal(text(ctx.srvTrigger), 'Choose an exit server');
	assert.equal(text(ctx.entrySrv.srvTrigger), 'Choose an entry server');
	ctx.srvOpenPanel();
	assert.equal(text(findOneClass(ctx.srvPanel, 'bw-pool-head').children[0]), 'Choose exit server');
	assert.equal(ctx.srvPanel.attrs['aria-label'], 'Choose exit server');
	ctx.srvClosePanel();
	ctx.skOpenPanel(ctx.entrySrv);
	assert.equal(text(findOneClass(ctx.entrySrv.srvPanel, 'bw-pool-head').children[0]), 'Choose entry server');
	ctx.skClosePanel(ctx.entrySrv);
	useServer(ctx, ctx, 'NL#10');
	const place = findOneClass(ctx.srvTrigger, 'bw-srv-place'), id = findOneClass(ctx.srvTrigger, 'bw-sid');
	assert.equal(text(place), 'Netherlands, Amsterdam');
	assert.equal(text(id), 'NL#10', 'the id is cut or missing');
	assert.equal(findAllClass(ctx.srvTrigger, 'bw-flag').length, 1);
	const s = build({ hop_mode: 'standard', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	s.ctx.srvOpenPanel();
	assert.equal(text(findOneClass(s.ctx.srvPanel, 'bw-pool-head').children[0]), 'Choose server');
	assert.equal(text(s.ctx.srvTrigger), 'Choose a server');
});

test('the tree: countries and cities only expand, one city skips its level, servers are radios', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	ctx.srvOpenPanel();
	const rows = () => findAllClass(ctx._srvListEl, 'bw-tree-row').map((r) => text(r).replace(/^[^A-Za-z]+/, ''));
	assert.deepEqual(rows(), [ 'Netherlands2', 'Sweden2' ], 'not two collapsed countries with their counts');
	byKey(ctx._srvListEl, 'srv-exp:se').attrs.click(EV);
	assert.deepEqual(rows(), [ 'Netherlands2', 'Sweden2', 'Gothenburg1', 'Stockholm1' ]);
	assert.equal(findAllClass(ctx._srvListEl, 'bw-tree-srv').length, 0, 'a city that opened by itself');
	byKey(ctx._srvListEl, 'srv-exp:se/se-got').attrs.click(EV);
	assert.ok(byKey(ctx._srvListEl, 'srv:SE#2'), 'the server of an opened city is missing');
	byKey(ctx._srvListEl, 'srv-exp:nl').attrs.click(EV);
	// One city: its servers straight under the country, sorted as numbers.
	assert.equal(findAllClass(ctx._srvListEl, 'bw-tree-city').length, 2, 'Amsterdam got a level of its own');
	const nl = findAllClass(ctx._srvListEl, 'bw-tree-srv').map((l) => l.children[0].attrs.value).filter((v) => /^NL/.test(v));
	assert.deepEqual(nl, [ 'NL#1', 'NL#10' ]);
	assert.equal(byKey(ctx._srvListEl, 'srv:NL#9'), null, 'a server without the mode is offered');
	assert.equal(findAllClass(ctx._srvListEl, 'bw-tree-exp').filter((b) => b.attrs.type !== 'button').length, 0);
});

test('the search covers the whole catalogue, several words, an exact id first, at most 50 shown', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	ctx.srvOpenPanel();
	const filt = findOneClass(ctx.srvPanel, 'bw-pool-filter');
	const search = (q) => {
		filt.value = q;
		filt.listeners.input.forEach((fn) => fn());
		return findAllClass(ctx._srvListEl, 'bw-tree-srv');
	};
	let hits = search('sweden got');
	assert.deepEqual(hits.map((l) => l.children[0].attrs.value), [ 'SE#2' ], 'every word has to match');
	assert.equal(text(findOneClass(hits[0], 'bw-srv-sub')).replace(/^[^A-Za-z]+/, ''), 'Sweden, Gothenburg');
	assert.equal(text(findOneClass(ctx._srvListEl, 'bw-srv-count')), '1 server');
	hits = search('nl#10');
	assert.equal(hits[0].children[0].attrs.value, 'NL#10', 'the exact id is not first');
	hits = search('amsterdam');
	assert.deepEqual(hits.map((l) => l.children[0].attrs.value), [ 'NL#1', 'NL#10' ]);
	assert.equal(text(findOneClass(ctx._srvListEl, 'bw-srv-count')), '2 servers');
	assert.match(text(search('nowhere')[0] || ctx._srvListEl), /No servers match "nowhere"\./);
	// An exact id comes first even where the tree would put it later.
	ctx._serverData = { relays: [
		{ id: 'AU-US#5', name: 'AU-US#5', country: 'au', city: 'Sydney', city_code: 'au-syd', hop_modes: [ 'multihop' ] },
		{ id: 'US#5', name: 'US#5', country: 'us', city: 'Chicago', city_code: 'us-chi', hop_modes: [ 'multihop' ] } ],
	query: 'y' };
	assert.deepEqual(search('us#5').map((l) => l.children[0].attrs.value), [ 'US#5', 'AU-US#5' ]);
	// A catalogue the size of a large provider's: capped and counted.
	const many = [];
	for (let i = 0; i < 120; i++)
		many.push({ id: 'US#' + i, name: 'US#' + i, country: 'us', city: 'Chicago', city_code: 'us-chi', hop_modes: [ 'multihop' ] });
	ctx._serverData = { relays: many, query: 'x' };
	hits = search('chicago');
	assert.equal(hits.length, 50);
	assert.equal(text(findOneClass(ctx._srvListEl, 'bw-srv-count')), 'Showing 50 of 120');
});

test('nothing changes until "Use server"; Close, Cancel and Escape are a cancel', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'NL#1' });
	await tick();
	for (const how of [ 'close', 'cancel', 'escape' ]) {
		ctx.srvOpenPanel();
		expandAll(ctx, ctx);
		byKey(ctx.srvPanel, 'srv:SE#1').attrs.change();
		assert.equal(text(findOneClass(ctx.srvPanel, 'bw-srv-sel')), 'Selected: SE#1');
		if (how === 'close')
			byKey(ctx.srvPanel, 'srv-panel-close').attrs.click(EV);
		else if (how === 'cancel')
			byKey(ctx.srvPanel, 'srv-cancel').attrs.click(EV);
		else
			ctx.srvPanel.listeners.keydown.forEach((fn) => fn({ key: 'Escape', preventDefault() {}, stopPropagation() {} }));
		assert.equal(ctx._srvOpen, false, how + ' left the chooser open');
		assert.equal(ctx._serverChosen, 'NL#1', how + ' changed the pin');
	}
	useServer(ctx, ctx, 'SE#1');
	assert.equal(ctx._serverChosen, 'SE#1');
});

test('reopening expands the path to the chosen server', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2' });
	await tick();
	ctx.srvOpenPanel();
	const radio = byKey(ctx._srvListEl, 'srv:SE#2');
	assert.ok(radio && radio.checked, 'the chosen server is not shown selected');
	assert.equal(byKey(ctx._srvListEl, 'srv-exp:se').attrs['aria-expanded'], 'true');
	assert.equal(byKey(ctx._srvListEl, 'srv-exp:nl').attrs['aria-expanded'], 'false');
});

test('a server row says Connected now for this role\'s live server, and its load where given', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', entry_mode: 'server' },
		{ state: 'connected', gateway: 'NL#1', entry: 'SE#2' });
	await tick();
	ctx.srvOpenPanel();
	expandAll(ctx, ctx);
	const row = (v, id) => byKey(v.srvPanel, (v === ctx ? '' : 'entry-') + 'srv:' + id);
	const label = (v, id) => findAllClass(v._srvListEl, 'bw-tree-srv').find((l) => l.children[0] === row(v, id));
	assert.match(text(label(ctx, 'NL#1')), /● Connected now/);
	assert.doesNotMatch(text(label(ctx, 'SE#2')), /Connected now/, 'the entry\'s server marked live in the exit list');
	assert.match(text(label(ctx, 'NL#1')), /40% load/);
	assert.doesNotMatch(text(label(ctx, 'NL#10')), /load/, 'a load the provider never gave');
	ctx.skOpenPanel(ctx.entrySrv);
	expandAll(ctx, ctx.entrySrv);
	assert.match(text(label(ctx.entrySrv, 'SE#2')), /● Connected now/);
});

test('the chooser opens and searches a list of Proton\'s size quickly', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	const relays = [];
	const ccs = [ 'us', 'de', 'nl', 'se', 'gb', 'fr', 'ch', 'jp', 'ca', 'au' ];
	for (let i = 0; i < 18000; i++) {
		const cc = ccs[i % ccs.length];
		relays.push({ id: cc.toUpperCase() + '#' + i, name: cc.toUpperCase() + '#' + i, country: cc,
			city: 'City' + (i % 40), city_code: cc + '-c' + (i % 40), load: i % 100, hop_modes: [ 'multihop' ] });
	}
	ctx._serverData = { relays, query: 'big' };
	let t0 = performance.now();
	ctx.srvOpenPanel();
	const open = performance.now() - t0;
	assert.ok(findAllClass(ctx._srvListEl, 'bw-tree-srv').length === 0, 'opening drew collapsed branches');
	const filt = findOneClass(ctx.srvPanel, 'bw-pool-filter');
	t0 = performance.now();
	for (const q of [ 'u', 'us', 'us#1', 'us#17' ]) {
		filt.value = q;
		filt.listeners.input.forEach((fn) => fn());
	}
	const typing = (performance.now() - t0) / 4;
	assert.ok(findAllClass(ctx._srvListEl, 'bw-tree-srv').length <= 50);
	console.log(`proton-size: open ${open.toFixed(1)} ms, one keystroke ${typing.toFixed(1)} ms`);
	assert.ok(open < 1000 && typing < 500, `open ${open} ms, keystroke ${typing} ms`);
});

// ── help and what the tunnel uses now ────────────────────────────────────

test('one line of help under each Selection, by its mode', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], rotation_enabled: '1', rotation_mode: 'time',
		rotation_time: '05:00' }, { state: 'connected', entry_detail: { zone: 'Europe/Berlin' } });
	await tick();
	const help = (g) => text(g.helpText);
	assert.equal(help(ctx.entryGroup), 'Picked near this router by its time zone, Europe/Berlin.');
	setEntry(ctx, 'chosen');
	assert.equal(help(ctx.entryGroup), 'The entry is picked from these places.');
	setEntry(ctx, 'server');
	assert.equal(help(ctx.entryGroup), 'The entry stays on this server; the exit keeps rotating.');
	assert.equal(help(ctx.exitGroup), 'The exit is picked from these places. Rotation: daily at 05:00.');
	setExit(ctx, 'server');
	assert.equal(help(ctx.exitGroup), 'Rotation is off while the exit is pinned.');
	assert.equal(ctx.entryGroup.q.attrs['aria-label'], 'More about the entry selection');
	assert.match(text(ctx.entryGroup.more), /kept when you switch away/);
});

test('each group says what the tunnel uses now, or that it is not connected', async () => {
	const st = { state: 'connected', gateway: 'NL#1', location: { country: 'nl', city: 'nl-ams' },
		entry: 'SE#2', entry_detail: { country: 'se', city: 'se-got' } };
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] }, st);
	await tick();
	assert.equal(text(ctx.entryGroup.live).replace(/\s+/g, ' '), 'Connected now: \u{1F1F8}\u{1F1EA} Sweden, Gothenburg SE#2');
	assert.equal(text(ctx.exitGroup.live).replace(/\s+/g, ' '), 'Connected now: \u{1F1F3}\u{1F1F1} Netherlands, Amsterdam NL#1');
	ctx.status = { state: 'disconnected' };
	ctx.updateStatusBand();
	assert.equal(text(ctx.entryGroup.live), 'Not connected');
	assert.equal(text(ctx.exitGroup.live), 'Not connected');
	const s = build({ hop_mode: 'standard', locations: [ 'nl' ] }, st);
	await tick();
	assert.match(text(s.ctx.exitGroup.live), /Connected now: .*Netherlands, Amsterdam NL#1/u,
		'Standard does not show its live server');
});

test('a move that sends the exit back to its locations says so in the preview', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], fixed_server: 'NL#1' });
	const out = ctx.planSentences('main', 'acme1',
		{ set: { exit_mode: 'locations' }, unset: [ 'fixed_server' ], notes: [], needs: [] }, []);
	assert.ok(out.changes.includes('The exit goes back to chosen locations.'), JSON.stringify(out.changes));
});

// ── pins kept aside, live marks, help, focus and scrolling ───────────────

test('the IPv6 requirement drops only a pin in effect, and Save names IPv6 as the reason', async () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'locations', fixed_server: 'NL#1' });
	await tick();
	ctx.requireV6Active = () => true;
	ctx.relayHasV6 = () => false;
	ctx.onRoutingToggle(false);
	assert.equal(ctx._serverChosen, 'NL#1', 'a pin kept aside was dropped for what it cannot carry');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.fixed_server, 'NL#1');
	// In effect, the same pin is refused on Save, saying why.
	ctx.onRoutingToggle = () => {};
	setExit(ctx, 'server');
	assert.equal(ctx.saveProblem(), 'NL#1 does not carry IPv6, which this instance requires. Pick another server, or set it to Chosen locations.');
});

test('a server is marked Connected now only while the tunnel is up, for both roles', async () => {
	const st = { state: 'disconnected', gateway: 'NL#1', entry: 'SE#2' };
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', entry_mode: 'server' }, st);
	await tick();
	const marked = (v) => {
		ctx.skOpenPanel(v);
		expandAll(ctx, v);
		const n = findAllClass(v._srvListEl, 'bw-srv-cur').length;
		ctx.skClosePanel(v);
		return n;
	};
	assert.deepEqual([ marked(ctx), marked(ctx.entrySrv) ], [ 0, 0 ], 'a down tunnel\'s servers marked Connected now');
	for (const state of [ 'connected', 'degraded' ]) {
		ctx.status = Object.assign({}, st, { state });
		assert.deepEqual([ marked(ctx), marked(ctx.entrySrv) ], [ 1, 1 ], state);
	}
});

test('a pinned entry promises the exit keeps rotating only while the exit uses its locations', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'server' });
	await tick();
	assert.equal(text(ctx.entryGroup.helpText), 'The entry stays on this server; the exit keeps rotating.');
	setExit(ctx, 'server');
	assert.equal(text(ctx.entryGroup.helpText), 'The entry stays on this server.');
	assert.match(text(ctx.entryGroup.more),
		/No automatic or chosen-locations entry is in the exit's country while another is left; a pinned entry is used as pinned\./);
	assert.doesNotMatch(text(ctx.entryGroup.more), /No mode enters/);
});

test('expanding a country or a city keeps the keyboard on it', async () => {
	const doc = { activeElement: null };
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server' });
	await tick();
	ctx.srvOpenPanel();
	// The harness's focus: an element is focused through its focus(), and a
	// container finds it through ownerDocument.activeElement.
	const focusable = (n) => {
		if (!n || typeof n !== 'object')
			return;
		n.ownerDocument = doc;
		n.focus = () => { doc.activeElement = n; };
		(n.children || []).forEach(focusable);
	};
	focusable(ctx._srvListEl);
	const se = byKey(ctx._srvListEl, 'srv-exp:se');
	se.focus();
	const real = ctx.skRenderList.bind(ctx);
	ctx.skRenderList = (v) => { real(v); focusable(v._srvListEl); };
	se.attrs.click(EV);
	const now = doc.activeElement;
	assert.ok(now && now !== se, 'the rebuild did not replace the branch, or focus stayed on a detached node');
	assert.equal(now.attrs['data-bw-focus'], 'srv-exp:se', 'focus left the branch the user expanded');
	assert.equal(now.attrs['aria-expanded'], 'true');
});

// Browser geometry for a chooser's list: the list at 100 px, 200 px tall;
// the chosen row 900 px further down, 30 px tall. Returns what was rendered.
function geometry(ctx) {
	const seen = { row: null };
	const real = ctx.skRenderList.bind(ctx);
	ctx.skRenderList = (v) => {
		real(v);
		seen.row = v._srvChosenRow;
		v._srvListEl.clientHeight = 200;
		v._srvListEl.scrollTop = 0;
		v._srvListEl.getBoundingClientRect = () => ({ top: 100 });
		if (seen.row)
			seen.row.getBoundingClientRect = () => ({ top: 1000, height: 30 });
	};
	return seen;
}

test('reopening scrolls the chosen server into the middle of the list, the list only, for both roles', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2',
		entry_mode: 'server', entry_fixed_server: 'NL#10' });
	await tick();
	const seen = geometry(ctx);
	for (const [ v, id ] of [ [ ctx, 'SE#2' ], [ ctx.entrySrv, 'NL#10' ] ]) {
		seen.row = null;
		ctx.skOpenPanel(v);
		assert.ok(seen.row, 'the chosen row was not known to the chooser');
		assert.equal(seen.row.children[0].attrs.value, id);
		assert.equal(v._srvListEl.scrollTop, 900 - 85, 'the chosen row is not centred in the list (' + id + ')');
		ctx.skClosePanel(v);
	}
});

test('by touch the chooser opens without focusing the search; with a keyboard on it', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2',
		entry_mode: 'server' });
	await tick();
	const real = globalThis.window.matchMedia;
	try {
		for (const coarse of [ false, true ]) {
			globalThis.window.matchMedia = (q) => ({ matches: coarse && q === '(pointer: coarse)' });
			for (const v of [ ctx, ctx.entrySrv ]) {
				resetFocus();
				ctx.skOpenPanel(v);
				await tick();
				const now = fakeDocument.activeElement;
				const filter = findOneClass(v.srvPanel, 'bw-pool-filter');
				const role = v === ctx ? 'exit' : 'entry';
				if (!coarse)
					assert.equal(now, filter, 'with a keyboard the search is not focused (' + role + ')');
				else if (v === ctx)
					assert.equal(now && now.attrs.value, 'SE#2', 'by touch the checked server is not focused');
				else
					assert.equal(now, v.srvPanel, 'by touch with nothing chosen the dialog is not focused');
				if (coarse)
					assert.notEqual(now, filter, 'by touch the search was focused (' + role + ')');
				if (coarse)
					assert.equal(now && now.focusOptions && now.focusOptions.preventScroll, true,
						'by touch the focus moved the page (' + role + ')');
				ctx.skClosePanel(v);
			}
		}
	} finally {
		globalThis.window.matchMedia = real;
	}
});

test('a list that arrives with the chooser open shows the saved choice, unless the user moved on', async () => {
	for (const touched of [ false, 'search', 'draft' ]) {
		const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2',
			entry_mode: 'server', entry_fixed_server: 'NL#10' });
		await tick();
		for (const [ v, id ] of [ [ ctx, 'SE#2' ], [ ctx.entrySrv, 'NL#10' ] ]) {
			// Opened before the list is there: nothing to expand yet.
			v._serverData = null;
			ctx.skOpenPanel(v);
			assert.deepEqual(v._srvExp, {});
			if (touched === 'search') {
				v._srvFilter = 'stock';
			} else if (touched === 'draft') {
				v._srvDraft = 'SE#1';
			}
			const seen = geometry(ctx);
			await ctx.skRefresh(v);
			if (!touched) {
				assert.ok(seen.row && seen.row.children[0].attrs.value === id && seen.row.children[0].checked,
					'the saved server is not shown once the list arrives (' + id + ')');
				assert.equal(v._srvListEl.scrollTop, 900 - 85, 'and not scrolled to');
			} else {
				assert.equal(v._srvDraft, touched === 'draft' ? 'SE#1' : id === 'SE#2' ? 'SE#2' : 'NL#10');
				assert.equal(v._srvFilter, touched === 'search' ? 'stock' : '', 'the search was changed');
				if (touched === 'draft')
					assert.equal(v._srvDraft, 'SE#1', 'the user\'s choice was replaced');
				assert.equal(v._srvListEl.scrollTop, 0, 'the list was moved under the user');
			}
			ctx.skClosePanel(v);
		}
	}
});

test('a search typed and cleared again still keeps a late list from moving the chooser', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2',
		entry_mode: 'server', entry_fixed_server: 'NL#10' });
	await tick();
	for (const v of [ ctx, ctx.entrySrv ]) {
		const role = v === ctx ? 'exit' : 'entry';
		v._serverData = null;
		ctx.skOpenPanel(v);
		const filter = findOneClass(v.srvPanel, 'bw-pool-filter');
		for (const value of [ 'SE#5', '' ]) {
			filter.value = value;
			(filter.listeners.input || []).forEach((fn) => fn({ target: filter }));
		}
		const seen = geometry(ctx);
		await ctx.skRefresh(v);
		assert.deepEqual(v._srvExp, {}, 'the saved path was expanded under the user (' + role + ')');
		assert.equal(v._srvListEl.scrollTop, 0, 'the list was moved under the user (' + role + ')');
		assert.ok(!seen.row, 'the saved row was revealed (' + role + ')');
		ctx.skClosePanel(v);
	}
});

test('a late list keeps the caret and selection in the search', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'SE#2',
		entry_mode: 'server', entry_fixed_server: 'NL#10' });
	await tick();
	const real = globalThis.window.matchMedia;
	globalThis.window.matchMedia = () => ({ matches: false });
	try {
		for (const [ v, range ] of [ [ ctx, [ 1, 2, 'backward' ] ], [ ctx.entrySrv, [ 1, 2, 'backward' ] ],
			[ ctx, [ 3, 3, 'none' ] ], [ ctx.entrySrv, [ 3, 3, 'none' ] ] ]) {
			const role = (v === ctx ? 'exit' : 'entry') + ' ' + range.join(',');
			v._serverData = null;
			resetFocus();
			ctx.skOpenPanel(v);
			await tick();
			const filter = findOneClass(v.srvPanel, 'bw-pool-filter');
			filter.value = 'SE#5';
			(filter.listeners.input || []).forEach((fn) => fn({ target: filter }));
			filter.focus();
			filter.setSelectionRange(range[0], range[1], range[2]);
			await ctx.skRefresh(v);
			const now = fakeDocument.activeElement;
			assert.equal(now && now.attrs['data-bw-focus'], filter.attrs['data-bw-focus'],
				'the search lost the focus (' + role + ')');
			assert.deepEqual([ now.selectionStart, now.selectionEnd, now.selectionDirection ], range,
				'the caret and selection were lost (' + role + ')');
			ctx.skClosePanel(v);
		}
	} finally {
		globalThis.window.matchMedia = real;
	}
});
