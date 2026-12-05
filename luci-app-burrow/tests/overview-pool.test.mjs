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
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { loadView, findAllClass, findOneClass, text, El as L_El } from './luci-harness.mjs';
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
	assert.equal(text(findOneClass(ctx.poolPanel, 'bw-pool-legend')), 'The number of cities in brackets.');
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
	// The chosen cities are named in the row already: no count repeats them.
	assert.deepEqual(selRows(ctx), [ '', '1 city' ]);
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

// ── keeping what the user chose, and what the page says ──────────────────

const saved = (L) => L.uciData.burrow.main;

test('rotation: one location greys the box out but keeps the stored choice, and a second location brings it back', async () => {
	const { L, ctx } = pooled({ locations: [ 'nl' ], rotation_enabled: '1' });
	await tick();
	assert.equal(ctx.rotEnable.disabled, true);
	assert.equal(ctx.rotEnable.checked, false);
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '1', 'opening the form turned rotation off');
	setLocations(ctx, [ 'nl', 'de-ber' ]);
	assert.equal(ctx.rotEnable.disabled, false);
	assert.equal(ctx.rotEnable.checked, true, 'the stored choice is not in force again');
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '1');
});

test('rotation: replacing a city, removed first and added then, keeps rotation on', async () => {
	const { L, ctx } = pooled({ locations: [ 'de-fra', 'de-ber' ], rotation_enabled: '1' });
	await tick();
	assert.equal(ctx.rotEnable.checked, true);
	setLocations(ctx, [ 'de-fra' ]);
	setLocations(ctx, [ 'de-fra', 'nl' ]);
	assert.equal(ctx.rotEnable.checked, true);
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '1');
});

test('rotation: what the user unticks stays unticked across the one-location gate', async () => {
	const { L, ctx } = pooled({ locations: [ 'de-fra', 'de-ber' ], rotation_enabled: '1' });
	await tick();
	ctx.rotEnable.checked = false;
	ctx.rotEnable.attrs.change();
	setLocations(ctx, [ 'de-fra' ]);
	setLocations(ctx, [ 'de-fra', 'nl' ]);
	assert.equal(ctx.rotEnable.checked, false);
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '0');
});

test('rotation: a pinned server greys the box out and keeps the stored choice; switching back brings it back', async () => {
	const { L, ctx } = plain({ locations: [ 'nl' ], rotation_enabled: '1' });
	await tick();
	ctx._serverChosen = 'nl-ams-1';
	setExit(ctx, 'server');
	assert.equal(ctx.rotEnable.disabled, true);
	assert.equal(ctx.rotEnable.checked, false);
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '1');
	setExit(ctx, 'chosen');
	assert.equal(ctx.rotEnable.disabled, false);
	assert.equal(ctx.rotEnable.checked, true);
});

// The status card's buttons for a connected instance, by focus key.
function cardButtons(ctx) {
	const st = { instance: 'main', provider: 'acme', account: 'acme1', configured: true, enabled: true,
		state: 'connected', fixed: false };
	const b = ctx.actionButtons(st, 'connected', false, [], false);
	return b.primary.concat(b.secondary);
}
const rotateBtn = (ctx) => cardButtons(ctx).find((b) => b.attrs['data-bw-focus'] === 'rotate');

test('the card: Rotate now is greyed out, saying why, when the saved set is one location', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ], rotation_enabled: '1' });
	await tick();
	let b = rotateBtn(ctx);
	assert.ok(b, 'Rotate now is gone');
	assert.equal(b.attrs.disabled, true);
	assert.equal(b.attrs.title, 'There is one location to use: choose more locations to rotate between them.');
	const two = pooled({ locations: [ 'de' ] });
	await tick();
	b = rotateBtn(two.ctx);
	assert.notEqual(b.attrs.disabled, true);
	assert.equal(b.attrs.title, undefined);
	const p = plain({ locations: [ 'nl' ] });
	await tick();
	b = rotateBtn(p.ctx);
	assert.notEqual(b.attrs.disabled, true);
	assert.equal(b.attrs.title, undefined);
});

test('the card: the set that counts is the saved one, not an edit in the form', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	setLocations(ctx, [ 'nl', 'de' ]);
	assert.equal(rotateBtn(ctx).attrs.disabled, true);
});

const ID = 'REUtRlJBLTAx';
function connected(ctx, id) {
	ctx.status = { instance: 'main', provider: 'acme', account: 'acme1', configured: true, enabled: true,
		state: 'connected', gateway: id, location: { country: 'de', city: 'de-fra' }, endpoint: '198.51.100.7:443' };
	ctx.instances = [ ctx.status ];
}

test('the opaque location id is not shown where the city has a name', async () => {
	const { ctx } = pooled({ locations: [ 'de' ] });
	await tick();
	connected(ctx, ID);
	ctx.updateStatusBand();
	assert.doesNotMatch(text(ctx.stateEl), new RegExp(ID));
	assert.match(text(ctx.stateEl), /Frankfurt/);
	assert.doesNotMatch(text(ctx.exitGroup.live), new RegExp(ID));
	assert.match(text(ctx.exitGroup.live), /Connected now: .*Frankfurt/);
	ctx.instancesNode = L_El('div');
	ctx.updateInstancesTable();
	assert.doesNotMatch(text(ctx.instancesNode), new RegExp(ID));
	assert.match(text(ctx.instancesNode), /Frankfurt/);
});

test('a provider that is not pooled keeps its server ids', async () => {
	const { ctx } = plain({ locations: [ 'de' ] });
	await tick();
	connected(ctx, 'DE#12');
	ctx.updateStatusBand();
	assert.match(text(ctx.stateEl), /DE#12/);
	assert.match(text(ctx.exitGroup.live), /DE#12/);
	ctx.instancesNode = L_El('div');
	ctx.updateInstancesTable();
	assert.match(text(ctx.instancesNode), /DE#12/);
});

test('a pinned location shows its city, not its id', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'de-fra-1' });
	await tick();
	ctx.refreshServerList();
	await tick();
	await tick();
	ctx.srvRenderTrigger();
	assert.match(text(ctx.srvTrigger), /Frankfurt/);
	assert.doesNotMatch(text(ctx.srvTrigger), /de-fra-1/);
	const p = plain({ locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'de-fra-1' });
	await tick();
	p.ctx.refreshServerList();
	await tick();
	await tick();
	p.ctx.srvRenderTrigger();
	assert.match(text(p.ctx.srvTrigger), /de-fra-1/);
});

function noticing(ctx, status) {
	ctx.dismiss = () => {};
	ctx.forgetExternalIp = () => {};
	ctx.registrationChanged = () => Promise.resolve();
	ctx.refreshStatus = () => { if (status) connected(ctx, status); return Promise.resolve(); };
	return ctx;
}

test('Rotate now and Connect name the city a pooled provider moved to, never its id', async () => {
	const L1 = loadView({ uci: F.uciWith({ locations: [ 'de' ] }), rpc: { servers, rotate_now: { ok: true, server: ID } } });
	const rec = F.record({ caps: poolCaps(true), plugin: F.plugin({ hopModes: { standard: { label: 'Standard' } } }) });
	const ctx = noticing(F.ctxWith(L1.spec, { status: null, locations: tree(), locationsFor: 'acme' }, rec), ID);
	ctx.buildFormSections();
	ctx._notices = [];
	await ctx.handleRotateNow();
	assert.ok(ctx._notices.some((n) => n.text === 'Rotated to Germany, Frankfurt.'), JSON.stringify(ctx._notices));
	ctx._notices = [];
	ctx.applyAsync = () => Promise.resolve({ state: 'success', gateway: ID });
	await ctx.handleConnect();
	assert.ok(ctx._notices.some((n) => n.text === 'Connected via Germany, Frankfurt.'), JSON.stringify(ctx._notices));
	assert.ok(!ctx._notices.some((n) => n.text.includes(ID)), JSON.stringify(ctx._notices));
	// Where the place cannot be told, the notice says so without the id.
	ctx.refreshStatus = () => Promise.resolve();
	ctx.status = {};
	ctx._notices = [];
	await ctx.handleRotateNow();
	assert.ok(ctx._notices.some((n) => n.text === 'Rotated to another of the chosen locations.'), JSON.stringify(ctx._notices));
	ctx._notices = [];
	await ctx.handleConnect();
	assert.ok(ctx._notices.some((n) => n.text === 'Connected.'), JSON.stringify(ctx._notices));
});

test('the picker: no load in the legend where no row has one', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	ctx.poolOpenPanel();
	assert.equal(text(findOneClass(ctx.poolPanel, 'bw-pool-legend')), 'The number of cities in brackets.');
	const b = pooled({ locations: [ 'nl' ] });
	b.ctx.locations.countries[0].modes.standard.load = 40;
	b.ctx.poolOpenPanel();
	assert.equal(text(findOneClass(b.ctx.poolPanel, 'bw-pool-legend')), 'Average load, and the number of cities in brackets.');
});

test('the Selection row has no label while there is nothing to select', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	assert.equal(text(ctx.exitGroup.selRow.children[0]).trim(), '');
	const pin = pooled({ locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'de-fra-1' });
	await tick();
	assert.equal(text(pin.ctx.exitGroup.selRow.children[0]), 'Selection');
	const p = plain({ locations: [ 'nl' ] });
	await tick();
	assert.equal(text(p.ctx.exitGroup.selRow.children[0]), 'Selection');
});

test('a pooled city IPv6 mark does not start with a comma', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ] });
	await tick();
	ctx.requireV6Active = () => true;
	const kids = ctx.pkMetaKids(ctx, null, undefined, { ipv6_count: 1, modes: one });
	assert.equal(kids.map(text).join(''), '1/1 IPv6');
});

test('the summary of several countries declines each number on its own', async () => {
	const { ctx } = pooled({ locations: [ 'de', 'nl' ] });
	await tick();
	assert.equal(text(ctx.poolCount), '2 countries, 3 cities');
	// Each number its own plural msgid, so a language can decline both.
	const pot = readFileSync(new URL('../po/templates/burrow.pot', import.meta.url), 'utf8');
	assert.match(pot, /msgid "%d country"\nmsgid_plural "%d countries"/);
	assert.doesNotMatch(pot, /msgid "%d countries, %d cities"/);
});

// ── what the picker, the exit and the notices already promise ─────────

test('a pin stored without a mode keeps its Pinned location option and the way back', async () => {
	const { L, ctx } = pooled({ locations: [ 'nl' ], fixed_server: 'de-fra-1' });
	await tick();
	assert.deepEqual(ctx.exitMode.children.map((o) => [ o.attrs.value, text(o) ]),
		[ [ 'chosen', 'Chosen locations' ], [ 'server', 'Pinned location' ] ]);
	assert.equal(ctx.exitMode.value, 'server');
	assert.equal(shown(ctx.exitMode), true);
	setExit(ctx, 'chosen');
	ctx.collectIntoUci();
	assert.equal(saved(L).exit_mode, 'locations');
});

test('the notice after an update of the list follows the account provider and counts locations, not records', async () => {
	const { ctx } = plain({ locations: [ 'nl' ] });
	ctx.providers.pool = F.record({ id: 'pool', name: 'Pool', caps: poolCaps(true) });
	ctx.accts.pool1 = F.account({ id: 'pool1', provider: 'pool', label: 'Pool' });
	const stats = { countries: 2, cities: 3, gateways: 6, endpoints: 6 };
	assert.equal(ctx.listUpdatedText('pool1', { stats }), 'Server list updated: 3 locations.');
	assert.equal(ctx.listUpdatedText('acme1', { stats }), 'Server list updated: 6 servers.');
	const b = pooled({ locations: [ 'nl' ] });
	b.ctx.providers.wgp = F.record({ id: 'wgp', name: 'WG', caps: F.caps() });
	b.ctx.accts.wgp1 = F.account({ id: 'wgp1', provider: 'wgp', label: 'WG' });
	assert.equal(b.ctx.listUpdatedText('wgp1', { stats }), 'Server list updated: 6 servers.');
	assert.equal(b.ctx.listUpdatedText('acme1', { stats }), 'Server list updated: 3 locations.');
});

test('chosen cities are named, not coded', async () => {
	const { ctx } = pooled({ locations: [ 'de-fra', 'nl' ] });
	await tick();
	const names = findAllClass(ctx.poolChips, 'bw-selname').map(text);
	assert.deepEqual(names, [ 'Germany: Frankfurt', 'Netherlands' ]);
});

test('only pooled exactly true makes a provider pooled', async () => {
	for (const v of [ 'true', 1, 'yes' ]) {
		const { ctx } = build({ locations: [ 'nl' ] }, v);
		await tick();
		assert.equal(ctx.pooled(), false, String(v));
		assert.deepEqual(ctx.exitMode.children.map((o) => text(o)), [ 'Chosen locations', 'Specific server' ]);
	}
});

test('a country the tree gives no cities counts its gateways', async () => {
	const { ctx } = pooled({ locations: [ 'jp' ] });
	ctx.locations.countries.push(Object.assign(F.row('jp', 'JP', { standard: { count: 3 } }, 0, []), { gateway_count: 3 }));
	ctx.rebuildPoolWidget();
	assert.deepEqual(selRows(ctx), [ '3 cities' ]);
	ctx.poolOpenPanel();
	assert.equal(text(meta(accRow(ctx, 'Japan'))), '(3)');
});

test('a rotation choice kept but not in force is not announced on the card or in the list', async () => {
	for (const [ uci, over ] of [ [ { locations: [ 'nl' ], rotation_enabled: '1' }, {} ],
		[ { locations: [ 'de' ], exit_mode: 'server', fixed_server: 'de-fra-1', rotation_enabled: '1' }, { fixed: true } ] ]) {
		const { ctx } = pooled(uci);
		await tick();
		connected(ctx, ID);
		Object.assign(ctx.status, { rotation: { enabled: true, next_run: null } }, over);
		ctx.updateStatusBand();
		assert.doesNotMatch(text(ctx.stateEl), /Rotation/, JSON.stringify(uci));
		ctx.instancesNode = L_El('div');
		ctx.updateInstancesTable();
		assert.doesNotMatch(text(ctx.instancesNode), /rotation/, JSON.stringify(uci));
	}
	const { ctx } = pooled({ locations: [ 'de' ], rotation_enabled: '1' });
	await tick();
	connected(ctx, ID);
	ctx.status.rotation = { enabled: true, next_run: null };
	ctx.updateStatusBand();
	assert.match(text(ctx.stateEl), /Rotation/);
	ctx.instancesNode = L_El('div');
	ctx.updateInstancesTable();
	assert.match(text(ctx.instancesNode), /rotation on schedule/);
});

test('rotation: a box unticked and saved with no gate saves rotation off', async () => {
	const { L, ctx } = pooled({ locations: [ 'de' ], rotation_enabled: '1' });
	await tick();
	ctx.rotEnable.checked = false;
	ctx.rotEnable.attrs.change();
	ctx.collectIntoUci();
	assert.equal(saved(L).rotation_enabled, '0');
	const p = plain({ locations: [ 'nl' ] });
	await tick();
	p.ctx.rotEnable.checked = true;
	p.ctx.rotEnable.attrs.change();
	p.ctx.collectIntoUci();
	assert.equal(saved(p.L).rotation_enabled, '1');
});

test('the card: an empty saved set or a list not loaded is no one-location case', async () => {
	const { ctx } = pooled({ locations: [] });
	await tick();
	assert.notEqual(rotateBtn(ctx).attrs.disabled, true);
	const b = pooled({ locations: [ 'nl' ] });
	await tick();
	b.ctx.locations = { countries: [] };
	assert.notEqual(rotateBtn(b.ctx).attrs.disabled, true);
});

test('Rotate now names the server a provider that is not pooled moved to', async () => {
	const L1 = loadView({ uci: F.uciWith({ locations: [ 'de' ] }), rpc: { servers, rotate_now: { ok: true, server: 'DE#12' } } });
	const ctx = noticing(F.ctxWith(L1.spec, { status: null, locations: tree(), locationsFor: 'acme' }, F.record()), 'DE#12');
	ctx.buildFormSections();
	ctx._notices = [];
	await ctx.handleRotateNow();
	assert.deepEqual(ctx._notices.map((n) => n.text), [ 'Rotating…', 'Rotated to DE#12.' ]);
});

test('rotation: under a pin the pin note speaks, not the one-location line', async () => {
	const { ctx } = pooled({ locations: [ 'nl' ], exit_mode: 'server', fixed_server: 'de-fra-1', rotation_enabled: '1' });
	await tick();
	assert.equal(shown(ctx.rotFixedNote), true);
	assert.equal(shown(ctx.rotSingleNote), false);
});

test('opening the form of one location leaves it unedited', async () => {
	const L1 = loadView({ uci: F.uciWith({ locations: [ 'nl' ], rotation_enabled: '1' }), rpc: { servers } });
	const rec = F.record({ caps: poolCaps(true), plugin: F.plugin({ hopModes: { standard: { label: 'Standard' } } }) });
	const ctx = F.ctxWith(L1.spec, { status: null, locations: tree(), locationsFor: 'acme' }, rec);
	delete ctx.markDirty;
	ctx.buildFormSections();
	await tick();
	assert.equal(!!ctx._dirty, false);
	assert.equal(ctx.rotEnable.disabled, true);
	// Nor does the list arriving late, which grey the box out only then.
	const late = F.ctxWith(L1.spec, { status: null, locations: { countries: [] }, locationsFor: 'acme' }, rec);
	delete late.markDirty;
	late.buildFormSections();
	await tick();
	assert.equal(late.rotEnable.disabled, false);
	late.locations = tree();
	late.rebuildPoolWidget();
	assert.equal(late.rotEnable.disabled, true);
	assert.equal(!!late._dirty, false);
});
