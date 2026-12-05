// SPDX-License-Identifier: MIT
// A provider whose server stands for its whole location (capability
// `pooled`): behind each address is a pool the service balances itself, one
// per city. The page counts locations for it, never servers: the cities of a
// country in the picker and none on a city, locations in the server-list
// lines. It offers no specific server for a new choice; an instance that has
// one pinned from an earlier version shows it as a pinned location and can
// switch back. Rotation moves between the chosen locations, and with one
// location there is nothing to rotate: it is off and says why. A provider
// that is not pooled keeps its servers throughout.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findAllClass, findOneClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const EV = { stopPropagation() {}, preventDefault() {} };
const tick = () => new Promise((r) => setTimeout(r, 0));

// One hop mode, as a process provider has it; `pooled` on top.
function poolCaps(pooled) {
	const over = { hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ], ipv6: 'none' };
	if (pooled !== undefined)
		over.pooled = pooled;
	return F.caps(over);
}

const one = { standard: { count: 1 } };
// DE with two cities, NL with one: three locations, one server each.
function tree() {
	const t = F.tree([
		F.row('de', 'DE', { standard: { count: 2 } }, 0, [
			{ code: 'de-fra', name: 'Frankfurt', modes: one, ipv6_count: 0 },
			{ code: 'de-ber', name: 'Berlin', modes: one, ipv6_count: 0 } ]),
		F.row('nl', 'NL', { standard: { count: 1 } }, 0, [
			{ code: 'nl-ams', name: 'Amsterdam', modes: one, ipv6_count: 0 } ])
	]);
	t.stats = { countries: 2, cities: 3, gateways: 3, endpoints: 4 };
	return t;
}

const RELAYS = [
	{ id: 'de-fra-1', name: 'Frankfurt', country: 'de', city: 'Frankfurt', city_code: 'de-fra', hop_modes: [ 'standard' ] },
	{ id: 'de-ber-1', name: 'Berlin', country: 'de', city: 'Berlin', city_code: 'de-ber', hop_modes: [ 'standard' ] },
	{ id: 'nl-ams-1', name: 'Amsterdam', country: 'nl', city: 'Amsterdam', city_code: 'nl-ams', hop_modes: [ 'standard' ] }
];
function servers(aid, codes) {
	return { available: true, relays: RELAYS.filter((r) => codes.some((c) => c === r.country || c === r.city_code)) };
}

// The whole form of instance `main`, its provider pooled or not.
function build(uciOpts, pooled) {
	const L = loadView({ uci: F.uciWith(uciOpts), rpc: { servers } });
	const rec = F.record({ caps: poolCaps(pooled), plugin: F.plugin({ hopModes: { standard: { label: 'Standard' } } }) });
	const ctx = F.ctxWith(L.spec, { status: null, locations: tree(), locationsFor: 'acme' }, rec);
	ctx.buildFormSections();
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	return { L, ctx };
}
const pooled = (uciOpts) => build(uciOpts, true);
const plain = (uciOpts) => build(uciOpts);

const shown = (n) => !String((n.attrs && n.attrs.class) || '').split(/\s+/).includes('hidden') &&
	!(n.classList && n.classList.contains('hidden'));
function has(node, cls) {
	return String((node && node.attrs && node.attrs.class) || '').split(/\s+/).includes(cls);
}

// The accordion row of a place, by the name in its .grow cell.
function accRow(ctx, label) {
	const row = findAllClass(ctx._poolListEl, 'bw-acc-row').find((r) => {
		const g = findOneClass(r, 'grow');
		return g && (g.children || []).filter((c) => !has(c, 'bw-flag')).map(text).join('').trim() === label;
	});
	assert.ok(row, 'no row renders ' + label);
	return row;
}
const meta = (row) => findOneClass(row, 'bw-acc-meta');
function expand(ctx, cc) {
	(ctx._poolExpanded = ctx._poolExpanded || {})[cc] = true;
	ctx.poolRenderCountryList();
}
function setLocations(ctx, codes) {
	ctx.poolEntries = codes.map((c) => ctx.poolResolve(c));
	ctx.rebuildPoolWidget();
}
const selRows = (ctx) => findAllClass(ctx.poolChips, 'bw-selrow').map((r) => text(findOneClass(r, 'bw-seldetail')));
function setExit(ctx, mode) {
	ctx.exitMode.value = mode;
	ctx.exitMode.attrs.change();
}
// The words beside the rotation checkbox: its label.
const rotLabel = (ctx) => text(ctx.rotEnable.parentNode);

// ── the picker counts locations ──────────────────────────────────────────

test('picker: a country counts its cities, a city has no count, and the legend says so', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	ctx.poolOpenPanel();
	assert.equal(text(meta(accRow(ctx, 'Germany'))), '(2)');
	assert.equal(findOneClass(accRow(ctx, 'Germany'), 'bw-acc-meta').children[0].attrs.title, 'Number of cities');
	expand(ctx, 'de');
	assert.equal(text(meta(accRow(ctx, 'Frankfurt'))), '', 'a city shows a count of one server');
	assert.equal(text(findOneClass(ctx.poolPanel, 'bw-pool-legend')), 'Average load, and the number of cities in brackets.');
	assert.doesNotMatch(text(ctx.poolPanel), /server/i);
});

test('picker: the cities are counted, not the servers, where the two differ', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	ctx.locations.countries[0].modes.standard.count = 5;
	ctx.poolOpenPanel();
	assert.equal(text(meta(accRow(ctx, 'Germany'))), '(2)');
});

test('picker: a provider that is not pooled keeps its server counts', async () => {
	const { ctx } = plain({ locations: [ 'nl' ] });
	await tick();
	ctx.poolOpenPanel();
	assert.equal(text(meta(accRow(ctx, 'Germany'))), '(2)');
	assert.equal(findOneClass(accRow(ctx, 'Germany'), 'bw-acc-meta').children[0].attrs.title, 'Number of servers');
	expand(ctx, 'de');
	assert.equal(text(meta(accRow(ctx, 'Frankfurt'))), '(1)');
	assert.equal(text(findOneClass(ctx.poolPanel, 'bw-pool-legend')), 'Average server load, and the number of servers in brackets.');
});

test('the chosen set counts cities: a whole country, some of its cities, and several countries', async () => {
	const { ctx } = pooled({ locations: [ 'de' ] });
	await tick();
	assert.deepEqual(selRows(ctx), [ '2 cities' ]);
	assert.equal(text(ctx.poolCount), '');
	setLocations(ctx, [ 'de-fra', 'nl' ]);
	assert.deepEqual(selRows(ctx), [ '1 city', '1 city' ]);
	assert.equal(text(ctx.poolCount), '2 countries, 2 cities');
	setLocations(ctx, [ 'de', 'nl' ]);
	assert.equal(text(ctx.poolCount), '2 countries, 3 cities');
	assert.doesNotMatch(text(ctx.poolChips), /server/i);
	const p = plain({ locations: [ 'de', 'nl' ] });
	await tick();
	assert.deepEqual(selRows(p.ctx), [ '2 servers', '1 servers' ]);
	assert.equal(text(p.ctx.poolCount), '2 locations, about 3 servers');
});

test('the server-list lines count locations', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	assert.match(ctx.cacheSummary(), /^3 locations, updated /);
	ctx.locations.cached_at = null;
	assert.equal(ctx.cacheSummary(), '3 locations');
	ctx.locations.stats = { countries: 1, cities: 1, gateways: 1, endpoints: 1 };
	assert.equal(ctx.cacheSummary(), '1 location');
	// A city in two hop modes is two records and still one location.
	ctx.locations.stats = { countries: 2, cities: 3, gateways: 6, endpoints: 6 };
	assert.equal(ctx.cacheSummary(), '3 locations');
	const p = plain({ locations: [ 'nl' ] });
	p.ctx.locations.cached_at = null;
	assert.equal(p.ctx.cacheSummary(), '3 servers');
});

test('the notice after an update of the list counts locations', async () => {
	for (const [ pool, want ] of [ [ true, 'Server list updated: 3 locations.' ], [ undefined, 'Server list updated: 3 servers.' ] ]) {
		const { ctx } = build({ locations: [ 'nl' ] }, pool);
		assert.equal(ctx.listUpdatedText('acme1', { stats: tree().stats }), want);
	}
});

// ── the Selection: no specific server ────────────────────────────────────

test('exit: a pooled provider offers no specific server, and the selection says how the location is picked', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	assert.equal(text(ctx.exitGroup.head), 'Location', 'the group is named for a server');
	assert.equal(ctx.exitMode.attrs['aria-label'], 'Location selection');
	assert.equal(ctx.exitGroup.q.attrs['aria-label'], 'More about the location selection');
	assert.deepEqual(ctx.exitMode.children.map((o) => o.attrs.value), [ 'chosen' ]);
	assert.equal(ctx.exitMode.value, 'chosen');
	assert.equal(shown(ctx.exitMode), false, 'a selection of one choice is shown');
	assert.equal(shown(ctx.poolRow), true);
	assert.equal(shown(ctx.srvRow), false);
	assert.equal(text(ctx.exitGroup.helpText), 'The location is picked from these places. Rotation: off.');
	assert.doesNotMatch(text(ctx.exitGroup.more), /Specific server/);
	assert.match(text(ctx.exitGroup.more), /one of these locations/);
	const p = plain({ locations: [ 'nl' ] });
	await tick();
	assert.deepEqual(p.ctx.exitMode.children.map((o) => text(o)), [ 'Chosen locations', 'Specific server' ]);
	assert.equal(text(p.ctx.exitGroup.head), 'Server');
	assert.equal(shown(p.ctx.exitMode), true);
});

test('exit: a server pinned by an earlier build shows as a pinned location, and the instance can switch back', async () => {
	const { L, ctx } = pooled({ locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'de-fra-1', rotation_enabled: '1' });
	await tick();
	assert.deepEqual(ctx.exitMode.children.map((o) => [ o.attrs.value, text(o) ]),
		[ [ 'chosen', 'Chosen locations' ], [ 'server', 'Pinned location' ] ]);
	assert.equal(ctx.exitMode.value, 'server');
	assert.equal(shown(ctx.exitMode), true);
	assert.equal(shown(ctx.srvRow), true);
	assert.equal(text(ctx.srvRow.children[0]), 'Location');
	assert.equal(text(ctx.exitGroup.helpText), 'Rotation is off while the location is pinned.');
	assert.equal(shown(ctx.rotFixedNote), true);
	assert.equal(text(ctx.rotFixedNote), 'Automatic rotation is unavailable while a location is pinned.');
	// Kept as stored: the core takes it as it always did.
	ctx.collectIntoUci();
	assert.deepEqual([ L.uciData.burrow.main.exit_mode, L.uciData.burrow.main.fixed_server ], [ 'server', 'de-fra-1' ]);
	setExit(ctx, 'chosen');
	assert.equal(shown(ctx.poolRow), true);
	assert.equal(shown(ctx.srvRow), false);
	ctx.collectIntoUci();
	assert.deepEqual([ L.uciData.burrow.main.exit_mode, L.uciData.burrow.main.locations ], [ 'locations', [ 'nl' ] ]);
});

// ── rotation ─────────────────────────────────────────────────────────────

test('rotation: a pooled provider moves between the chosen locations', async () => {
	const { ctx } = pooled({ locations: [ 'de' ] });
	await tick();
	assert.equal(rotLabel(ctx), 'Move between the chosen locations on a schedule');
	const p = plain({ locations: [ 'de' ] });
	await tick();
	assert.equal(rotLabel(p.ctx), 'Change server automatically on a schedule');
});

test('rotation: with one location there is nothing to rotate, said in one line; a second one turns it back on', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ], rotation_enabled: '1', watchdog: '1' });
	await tick();
	assert.equal(ctx.rotEnable.disabled, true);
	assert.equal(ctx.rotEnable.checked, false);
	assert.equal(shown(ctx.rotSingleNote), true);
	assert.equal(text(ctx.rotSingleNote), 'There is one location to use: choose more locations to rotate between them.');
	assert.equal(shown(ctx.rotModeRow), false);
	assert.equal(shown(ctx.wdRow), true, 'the watchdog went with rotation');
	setLocations(ctx, [ 'nl', 'de-ber' ]);
	assert.equal(ctx.rotEnable.disabled, false);
	assert.equal(shown(ctx.rotSingleNote), false);
	setLocations(ctx, [ 'de-ber' ]);
	assert.equal(ctx.rotEnable.disabled, true);
	setLocations(ctx, [ 'de' ]);
	assert.equal(ctx.rotEnable.disabled, false, 'a country of two cities is two locations');
});

test('rotation: a provider that is not pooled keeps rotation with one location', async () => {
	const { ctx } = plain({ locations: [ 'nl' ], rotation_enabled: '1' });
	await tick();
	assert.equal(ctx.rotEnable.disabled, false);
	assert.equal(ctx.rotEnable.checked, true);
	assert.ok(!ctx.rotSingleNote || !shown(ctx.rotSingleNote));
});

test('rotation: an empty set or a list not loaded yet is no one-location case', async () => {
	const { ctx } = pooled({ locations: [], rotation_enabled: '1' });
	await tick();
	assert.equal(ctx.rotEnable.disabled, false);
	const b = pooled({ locations: [ 'nl' ], rotation_enabled: '1' });
	b.ctx.locations = { available: false };
	setLocations(b.ctx, [ 'nl' ]);
	assert.equal(b.ctx.rotEnable.disabled, false);
});
