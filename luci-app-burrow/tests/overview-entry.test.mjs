// SPDX-License-Identifier: MIT
// The entry of a hop mode whose entry server the core selects
// (capabilities.hop_modes[].entry 'select'). The form offers one choice:
// Automatic (no `entry_locations`: the backend enters near this router), or
// chosen countries and cities, saved as `list entry_locations`. The status
// card says where the entry is and, when it is worth a sentence, why.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findAllClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

function selectCaps() {
	return F.caps({ hop_modes: [
		{ id: 'standard', entry: 'none', ipv6: true },
		{ id: 'multihop', entry: 'select', ipv6: true }
	] });
}

const city = (code, name, multihop) => ({ code, name, modes: { standard: { count: 1 }, multihop: { count: multihop } } });

// The servers a `servers` call answers, by country; NL#9 serves only the
// standard mode.
const RELAYS = [
	{ id: 'SE#1', name: 'SE#1', country: 'se', city: 'Stockholm', city_code: 'se-sto', load: 20, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'SE#2', name: 'SE#2', country: 'se', city: 'Gothenburg', city_code: 'se-got', load: 60, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'NL#1', name: 'NL#1', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', load: 40, hop_modes: [ 'standard', 'multihop' ] },
	{ id: 'NL#9', name: 'NL#9', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', load: 10, hop_modes: [ 'standard' ] }
];
const serverCalls = [];
function servers(aid, codes, hop) {
	serverCalls.push([ codes.slice().sort(), hop ]);
	return { available: true, relays: RELAYS.filter((r) => codes.some((c) => c === r.country || c === r.city_code) &&
		(!hop || r.hop_modes.includes(hop))) };
}
const tick = () => new Promise((r) => setTimeout(r, 0));

function build(uciOpts) {
	const L = loadView({ uci: F.uciWith(uciOpts), rpc: { servers } });
	const rec = F.record({ caps: selectCaps(), plugin: F.plugin({ hopModes: {
		standard: { label: 'Standard' }, multihop: { label: 'Multihop' } } }) });
	const ctx = F.ctxWith(L.spec, { locations: F.tree([
		F.row('se', 'SE', { standard: { count: 2 }, multihop: { count: 2 } }, 0,
			[ city('se-sto', 'Stockholm', 1), city('se-got', 'Gothenburg', 1) ]),
		F.row('ch', 'CH', { standard: { count: 1 }, multihop: { count: 0 } }, 0, [ city('ch-zrh', 'Zurich', 0) ]),
		F.row('nl', 'NL', { standard: { count: 3 }, multihop: { count: 1 } }, 0, [ city('nl-ams', 'Amsterdam', 1) ])
	]), locationsFor: 'acme' }, rec);
	ctx.buildFormSections();
	return { L, ctx };
}

const EV = { stopPropagation() {}, preventDefault() {} };

// The element under `root` whose data-bw-focus is `key`.
function byKey(root, key) {
	let hit = null;
	const walk = (n) => {
		if (hit || !n || typeof n !== 'object')
			return;
		if (n.attrs && n.attrs['data-bw-focus'] === key) {
			hit = n;
			return;
		}
		(n.children || []).forEach(walk);
	};
	walk(root);
	return hit;
}
// What the entry picker has picked, in order.
const picked = (ctx) => ctx.entryPool.poolEntries.map((e) => e.code);
// The names on the entry picker's picked rows.
const rows = (ctx) => findAllClass(ctx.entryPool.poolChips, 'bw-selname').map(text);
// Every branch of a chooser's tree open, and its list drawn again.
function expandAll(ctx, v) {
	v._srvExp = {};
	for (const c of ctx.skTree(v)) {
		v._srvExp[c.cc] = true;
		for (const ci of c.cities)
			v._srvExp[ci.key] = true;
	}
	ctx.skRenderList(v);
}
// Choose server `id` in an open chooser and press "Use server".
function useServer(ctx, v, id) {
	expandAll(ctx, v);
	byKey(v.srvPanel, (v === ctx ? '' : 'entry-') + 'srv:' + id).attrs.change();
	byKey(v.srvPanel, (v === ctx ? '' : 'entry-') + 'srv-use').attrs.click(EV);
}
function setMode(ctx, mode) {
	ctx.entryMode.value = mode;
	ctx.entryMode.attrs.change();
}
// Open the entry picker's panel with its trigger, as a click does.
function openEntry(ctx) {
	ctx.entryPool.poolTrigger.attrs.click(EV);
	return ctx.entryPool.poolPanel;
}

test('a mode without a selected entry shows no entry choice', () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'se' ] });
	assert.ok(ctx.entryRow.classList.contains('hidden'));
});

test('with no entry locations saved the entry is Automatic, near this router, and no picker shows', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	assert.ok(!ctx.entryRow.classList.contains('hidden'));
	assert.equal(ctx.entryMode.value, 'auto');
	assert.match(text(ctx.entryMode), /Automatic \(near this router\)/);
	assert.ok(ctx.entryPool.poolRow.classList.contains('hidden'), 'a picker under Automatic');
	assert.match(text(ctx.entryRow), /time zone/);
	assert.match(text(ctx.entryRow), /entry is in the exit's country while another is left/);
});

test('chosen entry locations use the page\'s location picker: picked rows with flags, a trigger, a panel', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se', 'nl-ams' ] });
	assert.equal(ctx.entryMode.value, 'chosen');
	assert.ok(!ctx.entryPool.poolRow.classList.contains('hidden'));
	assert.equal(findAllClass(ctx.entryRow, 'cbi-input-select').filter((s) => s.attrs.multiple).length, 0,
		'a bare multiple select is still there');
	assert.ok(ctx.entryPool.poolChips.attrs.class.split(' ').includes('bw-pool'));
	assert.ok(ctx.entryPool.poolTrigger.attrs.class.split(' ').includes('bw-pool-trigger'));
	assert.ok(ctx.entryPool.poolPanel.attrs.class.split(' ').includes('bw-pool-panel'));
	assert.deepEqual(rows(ctx), [ 'Sweden', 'Netherlands: Amsterdam' ]);
	assert.equal(findAllClass(ctx.entryPool.poolChips, 'bw-selrow').length, 2);
	assert.ok(findAllClass(ctx.entryPool.poolChips, 'bw-selrow').every((r) => r.children.length >= 4),
		'a picked row without its flag, name, detail and remove');
});

test('the entry panel offers what the hop mode carries, with each country\'s cities', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	const panel = openEntry(ctx);
	assert.ok(!panel.classList.contains('hidden'));
	assert.ok(byKey(panel, 'entry-cc:se') && byKey(panel, 'entry-cc:nl'));
	assert.equal(byKey(panel, 'entry-cc:ch'), null, 'a country without servers of the mode was offered');
	byKey(panel, 'entry-exp:se').attrs.click(EV);
	assert.ok(byKey(panel, 'entry-city:se-got') && byKey(panel, 'entry-city:se-sto'));
	byKey(panel, 'entry-city:se-got').attrs.click(EV);
	assert.deepEqual(picked(ctx), [ 'se-sto' ], 'unticking a city of a whole country keeps the others');
});

test('two pickers on one form keep their own state', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	const exitBefore = ctx.poolEntries.map((e) => e.code);
	const panel = openEntry(ctx);
	byKey(panel, 'entry-cc:nl').attrs.click(EV);
	assert.deepEqual(picked(ctx), [ 'se', 'nl' ]);
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), exitBefore, 'a pick in the entry picker changed the exit');
	assert.ok(!ctx._poolOpen, 'opening the entry panel opened the exit\'s');
	assert.ok(ctx.poolPanel.classList.contains('hidden'));
	ctx.poolOpenPanel();
	byKey(ctx.poolPanel, 'cc:se').attrs.click(EV);
	assert.deepEqual(ctx.poolEntries.map((e) => e.code).sort(), [ 'nl', 'se' ]);
	assert.deepEqual(picked(ctx), [ 'se', 'nl' ], 'a pick in the exit picker changed the entry');
	ctx.poolRemoveCountry('nl');
	assert.deepEqual(picked(ctx), [ 'se', 'nl' ]);
	assert.equal(byKey(ctx.poolPanel, 'entry-cc:se'), null, 'the exit panel carries the entry\'s keys');
});

test('saved entry locations round-trip unchanged, countries and cities alike', () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se', 'nl-ams' ] });
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'se', 'nl-ams' ]);
	byKey(openEntry(ctx), 'entry-cc:se').attrs.click(EV);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'nl-ams' ]);
	setMode(ctx, 'auto');
	assert.ok(ctx.entryPool.poolRow.classList.contains('hidden'));
	ctx.collectIntoUci();
	assert.deepEqual([ L.uciData.burrow.main.entry_mode, L.uciData.burrow.main.entry_locations ], [ 'auto', [ 'nl-ams' ] ],
		'Automatic erased the chosen locations instead of keeping them for a switch back');
});

test('choosing locations from Automatic shows the picker, and a Save with none picked is refused', () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	assert.equal(ctx.saveProblem(), null);
	setMode(ctx, 'chosen');
	assert.ok(!ctx.entryPool.poolRow.classList.contains('hidden'));
	assert.match(ctx.saveProblem() || '', /at least one entry location, or set the entry to Automatic/);
	const panel = openEntry(ctx);
	byKey(panel, 'entry-exp:se').attrs.click(EV);
	byKey(panel, 'entry-city:se-sto').attrs.click(EV);
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'se-sto' ]);
});

test('the mode select and a pick in the entry picker mark the form changed', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	let dirty = 0;
	ctx.markDirty = () => { dirty++; };
	setMode(ctx, 'chosen');
	assert.ok(!ctx.entryPool.poolRow.classList.contains('hidden'));
	assert.equal(dirty, 1);
	byKey(openEntry(ctx), 'entry-cc:se').attrs.click(EV);
	assert.equal(dirty, 2);
});

test('outside a select-entry mode the saved entry locations are left alone', () => {
	const { L, ctx } = build({ hop_mode: 'standard', locations: [ 'se' ], entry_locations: [ 'ch' ] });
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'ch' ]);
});

// ── the entry server ─────────────────────────────────────────────────────

test('one Entry control with three choices; each shows only its own part', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	await tick();
	assert.deepEqual(ctx.entryMode.children.map((o) => o.attrs.value), [ 'auto', 'chosen', 'server' ]);
	assert.match(text(ctx.entryMode), /Specific server/);
	const shown = () => [ !ctx.entryPool.poolRow.classList.contains('hidden'),
		!ctx.entrySrv.srvRow.classList.contains('hidden') ];
	assert.deepEqual(shown(), [ false, false ], 'Automatic shows more than the choice');
	setMode(ctx, 'chosen');
	assert.deepEqual(shown(), [ true, false ]);
	setMode(ctx, 'server');
	assert.deepEqual(shown(), [ false, true ]);
	assert.ok(ctx.entrySrv.srvTrigger.attrs.class.split(' ').includes('bw-srv-trigger'), 'not the exit\'s Server control');
	assert.equal(text(ctx.entrySrv.srvTrigger), 'Choose an entry server');
	assert.equal(text(ctx.entrySrv.srvRow.children[0]), 'Entry server', 'no Entry server row under the Selection');
	assert.match(text(ctx.entryRow), /exit keeps rotating/, 'the help says what a pinned entry does to rotation');
});

test('in multihop the exit\'s row is "Exit server"; in Standard it stays "Server"', async () => {
	let { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	const title = () => text(ctx.srvRow.children[0]);
	assert.equal(title(), 'Exit server');
	ctx.setHopMode('standard');
	assert.equal(title(), 'Server');
	ctx.setHopMode('multihop');
	assert.equal(title(), 'Exit server', 'back in multihop the exit row lost its role');
});

test('a configuration from before the mode reads as it meant: a pin is a specific server, locations are chosen', () => {
	assert.equal(build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_fixed_server: 'SE#1' }).ctx.entryMode.value, 'server');
	assert.equal(build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] }).ctx.entryMode.value, 'chosen');
	assert.equal(build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'auto', entry_fixed_server: 'SE#1' })
		.ctx.entryMode.value, 'auto');
});

test('the entry server list is every server that carries the mode, grouped by country with flags', async () => {
	serverCalls.length = 0;
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'server' });
	await tick();
	assert.ok(serverCalls.some((c) => JSON.stringify(c) === JSON.stringify([ [ 'nl', 'se' ], 'multihop' ])),
		'the entry list was not asked for every country of the mode: ' + JSON.stringify(serverCalls));
	ctx.skOpenPanel(ctx.entrySrv);
	const panel = ctx.entrySrv.srvPanel;
	const groups = findAllClass(panel, 'bw-tree-row').map(text);
	assert.deepEqual(groups.map((g) => g.replace(/^[^A-Za-z]+/, '')), [ 'Netherlands1', 'Sweden2' ],
		'the countries of the mode, each with its count: ' + groups.join(' | '));
	assert.ok(findAllClass(panel, 'bw-tree-exp').every((b) => findAllClass(b, 'bw-flag').length === 1),
		'a country without its flag');
	expandAll(ctx, ctx.entrySrv);
	assert.equal(byKey(panel, 'entry-srv:NL#9'), null, 'a server without the mode was offered');
	assert.ok(byKey(panel, 'entry-srv:NL#1'), 'a server of the mode is missing');
});

test('the mode is saved, every mode\'s value is kept, and switching back finds it', async () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], fixed_server: 'NL#1',
		entry_locations: [ 'se' ] });
	await tick();
	assert.equal(ctx.entryMode.value, 'chosen');
	setMode(ctx, 'server');
	ctx.skOpenPanel(ctx.entrySrv);
	useServer(ctx, ctx.entrySrv, 'SE#2');
	assert.equal(ctx.entrySrv._serverChosen, 'SE#2');
	assert.equal(ctx._serverChosen, 'NL#1', 'pinning the entry changed the exit pin');
	assert.match(text(ctx.entrySrv.srvTrigger), /Sweden, GothenburgSE#2/);
	ctx.collectIntoUci();
	const m = L.uciData.burrow.main;
	assert.deepEqual([ m.entry_mode, m.entry_fixed_server, m.entry_locations, m.fixed_server ],
		[ 'server', 'SE#2', [ 'se' ], 'NL#1' ]);
	setMode(ctx, 'auto');
	ctx.collectIntoUci();
	assert.deepEqual([ m.entry_mode, m.entry_fixed_server, m.entry_locations ], [ 'auto', 'SE#2', [ 'se' ] ],
		'Automatic erased what the other modes had');
	setMode(ctx, 'chosen');
	assert.deepEqual(picked(ctx), [ 'se' ]);
	setMode(ctx, 'server');
	assert.equal(ctx.entrySrv._serverChosen, 'SE#2');
});

test('a specific server with none picked, or the exit\'s own server, is refused on Save', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], fixed_server: 'NL#1' });
	await tick();
	setMode(ctx, 'server');
	assert.match(ctx.saveProblem() || '', /Pick the entry server, or set the entry to Automatic/);
	ctx.skSetChosen(ctx.entrySrv, 'NL#1');
	assert.match(ctx.saveProblem() || '', /entry and the exit are the same server/);
	ctx.skSetChosen(ctx.entrySrv, 'SE#1');
	assert.equal(ctx.saveProblem(), null);
	setMode(ctx, 'chosen');
	assert.match(ctx.saveProblem() || '', /at least one entry location/, 'a pin kept aside satisfies Chosen locations');
	setMode(ctx, 'auto');
	assert.equal(ctx.saveProblem(), null);
});

test('a choice not saved yet survives the entry list arriving again, and a mode round trip', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_fixed_server: 'SE#1' });
	await tick();
	ctx.skSetChosen(ctx.entrySrv, 'SE#2');
	await ctx.skRefresh(ctx.entrySrv);
	assert.equal(ctx.entrySrv._serverChosen, 'SE#2', 'a refresh brought the saved pin back');
	ctx.setHopMode('standard');
	ctx.setHopMode('multihop');
	await tick();
	assert.equal(ctx.entrySrv._serverChosen, 'SE#2', 'a mode round trip brought the saved pin back');
});

test('a list that arrives after sign-in makes the entry server control usable, as the exit\'s', async () => {
	const L = loadView({ uci: F.uciWith({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'server' }),
		rpc: { servers, session_state: { logged_in: true }, account: { ok: false },
			locations: F.tree([ F.row('se', 'SE', { standard: { count: 2 }, multihop: { count: 2 } }, 0, []),
				F.row('nl', 'NL', { standard: { count: 3 }, multihop: { count: 1 } }, 0, []) ]) } });
	const rec = F.record({ caps: selectCaps(), plugin: F.plugin({ hopModes: {
		standard: { label: 'Standard' }, multihop: { label: 'Multihop' } } }) });
	const ctx = F.ctxWith(L.spec, { locations: { available: false, countries: [] }, locationsFor: 'acme' }, rec);
	ctx.buildFormSections();
	await tick();
	assert.ok(ctx.entrySrv.srvTrigger.disabled, 'usable without a list');
	await ctx.afterLogin(F.AID || ctx.accountId());
	await tick();
	await tick();
	assert.ok(!ctx.srvTrigger.disabled, 'the exit control did not come alive');
	assert.ok(!ctx.entrySrv.srvTrigger.disabled, 'the entry control stayed disabled');
	assert.ok(ctx.entrySrv._serverData && ctx.entrySrv._serverData.relays.length > 0);
});

test('a pinned entry gone from the list is kept while its mode is inactive, and saved as it was', async () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'auto',
		entry_fixed_server: 'GONE#1', entry_locations: [ 'se' ] });
	await tick();
	ctx.setHopMode('standard');
	ctx.setHopMode('multihop');
	await ctx.skRefresh(ctx.entrySrv);
	assert.equal(ctx.entrySrv._serverChosen, 'GONE#1', 'a list refresh dropped the inactive pin');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.entry_fixed_server, 'GONE#1', 'Save unset the inactive pin');
});

test('an active pinned entry gone from the list shows as missing and Save is refused', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'server', entry_fixed_server: 'GONE#1' });
	await tick();
	await ctx.skRefresh(ctx.entrySrv);
	assert.equal(ctx.entrySrv._serverChosen, 'GONE#1');
	assert.match(text(ctx.entrySrv.srvTrigger), /GONE#1 \(not in the set\)/);
	assert.match(ctx.saveProblem() || '', /entry server GONE#1 is not in the server list/);
});

test('a pinned entry server leaves rotation on, unlike a pinned exit', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], rotation_enabled: '1', entry_mode: 'server' });
	await tick();
	ctx.skSetChosen(ctx.entrySrv, 'SE#1');
	assert.equal(ctx.rotEnable.disabled, false, 'an entry pin turned rotation off');
	assert.equal(ctx.rotEnable.checked, true);
});

test('the entry server trigger opens the entry\'s list, and the exit\'s stays closed', async () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_mode: 'server' });
	await tick();
	ctx.entrySrv.srvTrigger.attrs.click(EV);
	assert.ok(ctx.entrySrv._srvOpen && !ctx.entrySrv.srvPanel.classList.contains('hidden'));
	assert.ok(!ctx._srvOpen && ctx.srvPanel.classList.contains('hidden'), 'the exit\'s server list opened');
	assert.ok(byKey(ctx.entrySrv.srvPanel, 'entry-srv-exp:se'), 'the entry list carries the exit\'s keys');
});

test('outside a select-entry mode the row hides and the stored entry values stay', async () => {
	const b = build({ hop_mode: 'standard', locations: [ 'se' ], entry_mode: 'server', entry_fixed_server: 'SE#1' });
	await tick();
	assert.ok(b.ctx.entryRow.classList.contains('hidden'));
	b.ctx.collectIntoUci();
	assert.deepEqual([ b.L.uciData.burrow.main.entry_fixed_server, b.L.uciData.burrow.main.entry_mode ], [ 'SE#1', 'server' ]);
});

test('the two location pickers have their own accessible names', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	const exitName = ctx.poolTrigger.attrs['aria-label'];
	const entryName = ctx.entryPool.poolTrigger.attrs['aria-label'];
	assert.ok(exitName && entryName && exitName !== entryName, JSON.stringify([ exitName, entryName ]));
	assert.equal(text(ctx.poolTrigger), text(ctx.entryPool.poolTrigger), 'the visible text changed');
});

test('a click outside closes the entry panel, and only it', () => {
	let captured = null;
	const before = globalThis.document;
	globalThis.document = { addEventListener: (ev, fn, capture) => { if (ev === 'click' && capture) captured = fn; } };
	try {
		const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
		ctx._outsideBound = false;
		ctx.bindOutsideClose();
		assert.ok(captured, 'no document click listener');
		openEntry(ctx);
		assert.ok(ctx.entryPool._poolOpen);
		const outside = { contains: () => false };
		captured({ target: outside });
		assert.ok(!ctx.entryPool._poolOpen, 'the entry panel stayed open');
		assert.ok(ctx.entryPool.poolPanel.classList.contains('hidden'));
		ctx.poolOpenPanel();
		openEntry(ctx);
		captured({ target: ctx.poolPanel });
		assert.ok(ctx._poolOpen, 'a click inside the exit panel closed it');
		assert.ok(!ctx.entryPool._poolOpen, 'a click in the exit panel left the entry panel open');
	} finally {
		globalThis.document = before;
	}
});

// ── the status card ──────────────────────────────────────────────────────

function card(detail, over) {
	const { spec } = loadView();
	const status = Object.assign({
		instance: 'main', provider: F.PID, configured: true, enabled: true, state: 'connected',
		gateway: 'nl-ams-wg-001', endpoint: '192.0.2.1:3001', latest_handshake_seconds: 5, hop_mode: 'multihop',
		location: { country: 'nl', city: 'nl-ams' }, entry: detail ? 'se-sto-wg-002' : null,
		entry_detail: detail, routing: { mode: 'auto' }, ipv6: { mode: 'block' }
	}, over || {});
	const ctx = F.ctxWith(spec, { status, locations: F.tree([
		F.row('se', 'SE', { multihop: { count: 2 } }, 0, [ city('se-sto', 'Stockholm', 1) ]),
		F.row('nl', 'NL', { multihop: { count: 1 } }, 0, [ city('nl-ams', 'Amsterdam', 1) ])
	]) });
	ctx.updateStatusBand();
	const facts = {};
	findAllClass(ctx.stateEl, 'bw-fact').forEach((f) => { facts[text(f.children[0])] = text(f.children[1]); });
	return { facts, notes: findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' | ') };
}

test('the card names the entry: its place and its server', () => {
	const { facts, notes } = card({ country: 'se', city: 'se-sto', basis: 'near', same_country: false,
		zone: 'Europe/Berlin' });
	assert.match(facts.Entry || '', /Stockholm/);
	assert.match(facts.Entry || '', /\(se-sto-wg-002\)/);
	assert.doesNotMatch(notes, /entry/i, 'a note for an entry that is near and in another country');
});

test('a pinned entry reads as pinned on the card, and one that cannot be used says why', () => {
	let { facts, notes } = card({ country: 'se', city: 'se-sto', basis: 'pinned', same_country: false, zone: null },
		{ entry_pin: { server: 'se-sto-wg-002', unmet: null } });
	assert.match(facts.Entry || '', /\(se-sto-wg-002\), pinned/);
	assert.doesNotMatch(notes, /picked anywhere|cannot be used/);
	({ notes } = card(null, { entry_pin: { server: 'xx-gone-wg-9',
		unmet: 'the pinned entry server xx-gone-wg-9 is not in the server list' } }));
	assert.match(notes, /pinned entry server xx-gone-wg-9 cannot be used: the pinned entry server xx-gone-wg-9 is not in the server list/);
});

test('a configured entry not in use yet says the previous connection is still up, and Reconnect applies it', () => {
	const ed = { country: 'se', city: 'se-sto', basis: 'chosen', same_country: false, zone: null };
	for (const state of [ 'connected', 'degraded', 'connecting' ]) {
		let { notes } = card(ed, { state, entry_pin: { server: 'us-nyc-wg-001', unmet: 'not_applied' } });
		assert.match(notes, /The pinned entry is not in use yet; the previous connection is still up\. Press Reconnect to apply it\./);
		assert.doesNotMatch(notes, /cannot be used/);
		({ notes } = card(null, { state, entry_missing: true }));
		assert.match(notes, /Multihop is not in use yet; the previous one-hop connection is still up\. Press Reconnect to apply it\./);
	}
});

test('with the tunnel down the card claims no previous connection', () => {
	const ed = { country: 'se', city: 'se-sto', basis: 'chosen', same_country: false, zone: null };
	let { notes } = card(ed, { state: 'disconnected', latest_handshake_seconds: null,
		entry_pin: { server: 'us-nyc-wg-001', unmet: 'not_applied' } });
	assert.match(notes, /The live configuration does not use the pinned entry\. Press Reconnect to apply it\./);
	assert.doesNotMatch(notes, /still up/);
	({ notes } = card(null, { state: 'disconnected', latest_handshake_seconds: null, entry_missing: true }));
	assert.match(notes, /The live configuration is still one-hop\. Press Reconnect to apply it\./);
	assert.doesNotMatch(notes, /still up/);
});

test('a pin with no peer, or one that cannot be checked, says so plainly', () => {
	let { notes } = card(null, { state: 'disconnected', latest_handshake_seconds: null, gateway: null,
		entry_pin: { server: 'us-nyc-wg-001', unmet: 'no_peer' } });
	assert.match(notes, /The pinned entry is not in use: nothing is set up to connect yet\./);
	assert.doesNotMatch(notes, /still up|cannot be used/);
	({ notes } = card({ country: 'se', city: 'se-sto', basis: 'pinned', same_country: false, zone: null },
		{ entry_pin: { server: 'old-name', unmet: 'unchecked' } }));
	assert.match(notes, /Whether the pinned entry old-name is in use cannot be checked until the server list can be read\./);
	assert.doesNotMatch(notes, /cannot be used/);
});

test('a one-hop tunnel has no entry on the card', () => {
	const { facts } = card(null, { hop_mode: 'standard' });
	assert.equal(facts.Entry, undefined);
});

test('an entry in the exit\'s country is said, with the reason', () => {
	let { notes } = card({ country: 'nl', city: 'nl-ams', basis: 'chosen', same_country: true, zone: 'Europe/Berlin' });
	assert.match(notes, /entry and the exit are both in .*chosen entry locations leave no other country/);
	({ notes } = card({ country: 'nl', city: 'nl-ams', basis: 'near', same_country: true, zone: 'Europe/Berlin' }));
	assert.match(notes, /entry and the exit are both in .*no other country has a server for this mode/);
});

test('an entry picked anywhere says why: no time zone, or no positions', () => {
	let { notes } = card({ country: 'se', city: 'se-sto', basis: 'anywhere', same_country: false, zone: null });
	assert.match(notes, /picked anywhere outside the exit's country: this router's time zone did not say where it is/);
	({ notes } = card({ country: 'se', city: 'se-sto', basis: 'anywhere', same_country: false, zone: 'Europe/Berlin' }));
	assert.match(notes, /picked anywhere outside the exit's country: the server list gives no positions/);
	({ notes } = card({ country: 'se', city: 'se-sto', basis: 'chosen', same_country: false, zone: null }));
	assert.doesNotMatch(notes, /picked anywhere|both in/);
});
