// SPDX-License-Identifier: MIT
// The entry-location choice of a hop mode whose entry server the core
// selects (capabilities.hop_modes[].entry 'select'). It appears only in such
// a mode, offers the countries that carry the mode, and is saved as
// `list entry_locations`; nothing selected means any entry.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

function selectCaps() {
	return F.caps({ hop_modes: [
		{ id: 'standard', entry: 'none', ipv6: true },
		{ id: 'multihop', entry: 'select', ipv6: true }
	] });
}

function build(uciOpts) {
	const L = loadView({ uci: F.uciWith(uciOpts), rpc: { servers: { relays: [], available: true } } });
	const rec = F.record({ caps: selectCaps(), plugin: F.plugin({ hopModes: {
		standard: { label: 'Standard' }, multihop: { label: 'Multihop' } } }) });
	const ctx = F.ctxWith(L.spec, { locations: F.tree([
		F.row('se', 'SE', { standard: { count: 2 }, multihop: { count: 2 } }, 0),
		F.row('ch', 'CH', { standard: { count: 1 }, multihop: { count: 0 } }, 0),
		F.row('nl', 'NL', { standard: { count: 3 }, multihop: { count: 1 } }, 0)
	]), locationsFor: 'acme' }, rec);
	ctx.buildFormSections();
	return { L, ctx };
}

function opts(ctx) {
	return ctx.entrySel.children.map((o) => [ o.value, o.selected === true ]);
}

test('a mode without a selected entry shows no entry choice', () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'se' ] });
	assert.ok(ctx.entryRow.classList.contains('hidden'));
});

test('a select-entry mode offers the countries that carry it, with the saved ones selected', () => {
	const { ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	assert.ok(!ctx.entryRow.classList.contains('hidden'));
	assert.deepEqual(opts(ctx).map((o) => o[0]).sort(), [ 'nl', 'se' ],
		'a country without servers of the mode was offered as an entry');
	assert.deepEqual(opts(ctx).filter((o) => o[1]).map((o) => o[0]), [ 'se' ]);
	assert.match(text(ctx.entryRow), /Entry locations/);
});

test('switching into a select-entry mode shows the choice', () => {
	const { ctx } = build({ hop_mode: 'standard', locations: [ 'se' ] });
	ctx.setHopMode('multihop');
	assert.ok(!ctx.entryRow.classList.contains('hidden'));
});

test('the selection is saved as entry_locations, and nothing selected removes it', () => {
	const { L, ctx } = build({ hop_mode: 'multihop', locations: [ 'nl' ], entry_locations: [ 'se' ] });
	ctx.entrySel.children.forEach((o) => { o.selected = (o.value === 'nl'); });
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'nl' ]);
	ctx.entrySel.children.forEach((o) => { o.selected = false; });
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.entry_locations, undefined);
});

test('outside a select-entry mode the saved entry locations are left alone', () => {
	const { L, ctx } = build({ hop_mode: 'standard', locations: [ 'se' ], entry_locations: [ 'ch' ] });
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'ch' ]);
});
