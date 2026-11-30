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

function build(uciOpts) {
	const L = loadView({ uci: F.uciWith(uciOpts), rpc: { servers: { relays: [], available: true } } });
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

function opts(ctx) {
	return ctx.entrySel.children.map((o) => [ o.value, o.selected === true ]);
}
function pick(ctx, codes) {
	ctx.entrySel.children.forEach((o) => { o.selected = codes.includes(o.value); });
}
function setMode(ctx, mode) {
	ctx.entryMode.value = mode;
	ctx.updateEntryMode();
}

test('a mode without a selected entry shows no entry choice', () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'se' ] });
	assert.ok(ctx.entryRow.classList.contains('hidden'));
});

test('with no entry locations saved the entry is Automatic, near this router, and no list shows', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	assert.ok(!ctx.entryRow.classList.contains('hidden'));
	assert.equal(ctx.entryMode.value, 'auto');
	assert.match(text(ctx.entryMode), /Automatic \(near this router\)/);
	assert.ok(ctx.entrySel.classList.contains('hidden'), 'a list of locations under Automatic');
	assert.match(text(ctx.entryRow), /time zone/);
});

test('saved entry locations are chosen locations: countries, each followed by its cities that carry the mode', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se', 'nl-ams' ] });
	assert.equal(ctx.entryMode.value, 'chosen');
	assert.ok(!ctx.entrySel.classList.contains('hidden'));
	assert.deepEqual(opts(ctx).map((o) => o[0]), [ 'nl', 'nl-ams', 'se', 'se-got', 'se-sto' ],
		'a country or city without servers of the mode was offered, or the order is off');
	assert.deepEqual(opts(ctx).filter((o) => o[1]).map((o) => o[0]), [ 'se', 'nl-ams' ].sort());
});

test('switching into a select-entry mode shows the choice', () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'se' ] });
	ctx.setHopMode('multihop');
	assert.ok(!ctx.entryRow.classList.contains('hidden'));
});

test('chosen countries and cities are saved as entry_locations, and Automatic removes them', () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	pick(ctx, [ 'nl', 'se-got' ]);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'nl', 'se-got' ]);
	setMode(ctx, 'auto');
	assert.ok(ctx.entrySel.classList.contains('hidden'));
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.entry_locations, undefined, 'Automatic kept a list of entry locations');
});

test('choosing locations from Automatic shows the list, and a Save with none picked is refused', () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	assert.equal(ctx.saveProblem(), null);
	setMode(ctx, 'chosen');
	assert.ok(!ctx.entrySel.classList.contains('hidden'));
	assert.match(ctx.saveProblem() || '', /at least one entry location, or set the entry to Automatic/);
	pick(ctx, [ 'se-sto' ]);
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'se-sto' ]);
});

test('the mode select changes the list and marks the form changed', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ] });
	let dirty = 0;
	ctx.markDirty = () => { dirty++; };
	ctx.entryMode.value = 'chosen';
	ctx.entryMode.attrs.change();
	assert.ok(!ctx.entrySel.classList.contains('hidden'));
	assert.equal(dirty, 1);
});

test('outside a select-entry mode the saved entry locations are left alone', () => {
	const { L, ctx } = build({ hop_mode: 'standard', locations: [ 'se' ], entry_locations: [ 'ch' ] });
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'ch' ]);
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
