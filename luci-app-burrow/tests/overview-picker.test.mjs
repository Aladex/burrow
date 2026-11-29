// SPDX-License-Identifier: MIT
// What the location picker renders as an accordion, executed against the real
// overview.js (see luci-harness.mjs).
//
// The row body selects, a separate right-hand cell expands the country's
// cities in place: the list is never swapped for a city page. These tests pin
// the two hit targets per row (a button that toggles, with its mark, and the
// chevron that expands), whole-country toggle, per-city narrowing, the partial
// (mixed) state, the selected-row click as the edit-mode entry, edit
// mode with its remove action, the filter driven through its own input
// listener, the per-hop-mode counters and average loads on country and city
// rows, the IPv6 count label, the metadata as a flex:none sibling of the
// ellipsising name, and the view filters that come from the provider's
// capabilities (hop modes, per-server IPv6).
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, findClass, findAllClass, findOneClass, text, El } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

const { spec, src } = loadView();

const EV = { stopPropagation() {} };

// The tree row of one place, in the backend's shape: per hop mode a count
// and an average load.
function modes(counts, loads) {
	const out = {};
	for (const m of Object.keys(counts))
		out[m] = { count: counts[m], load: (loads && m in loads) ? loads[m] : null };
	return out;
}

// Fresh fixture per test: DE with two cities, NL with one. Names come back
// as the raw ISO codes (no window, so no Intl.DisplayNames in the harness),
// which keeps the row labels short and unambiguous.
function locations() {
	return { available: true, countries: [
		{ code: 'de', modes: modes({ standard: 4 }), ipv6_count: 0, cities: [
			{ code: 'de-fra', name: 'Frankfurt', modes: modes({ standard: 2 }), ipv6_count: 0 },
			{ code: 'de-ber', name: 'Berlin', modes: modes({ standard: 2 }), ipv6_count: 0 } ] },
		{ code: 'nl', modes: modes({ standard: 3 }), ipv6_count: 0, cities: [
			{ code: 'nl-ams', name: 'Amsterdam', modes: modes({ standard: 3 }), ipv6_count: 0 } ] }
	] };
}

// Set one mode's count (and optionally load) on a tree row.
function setMode(row, hop, count, load) {
	row.modes = row.modes || {};
	row.modes[hop] = { count, load: load === undefined ? null : load };
}

// The state buildConnection() would have put on the context before the user
// opens anything: list anchors present, entries resolved, _ccData filled.
function pickerCtx(state, rec) {
	const ctx = F.ctxWith(spec, Object.assign({
		locations: locations(),
		poolChips: El('div', { class: 'bw-pool' }),
		poolCount: El('span', { class: 'bw-pool-count' }),
		poolNote: El('div', { class: 'cbi-value-description' }),
		poolTrigger: El('button', { class: 'cbi-button bw-pool-trigger' }),
		poolPanel: El('div', { class: 'bw-pool-panel bw-pool-acc hidden' })
	}, state), rec);
	ctx.rebuildPoolWidget();
	return ctx;
}

function has(node, cls) {
	return String((node && node.attrs && node.attrs.class) || '')
		.split(/\s+/).includes(cls);
}

function accRows(el) {
	return findAllClass(el, 'bw-acc-row');
}

// The acc row for a location, matched on its name cell (the .grow span). The
// counter, load figure and IPv6 label live in the separate bw-acc-meta
// sibling, so matching on the flattened row text would tie the lookup to a
// layout instead of to the row's identity.
//
// A country's name cell starts with its flag; the name is what follows it.
function nameOf(g) {
	return (g.children || []).filter((c) => !has(c, 'bw-flag')).map(text).join('').trim();
}

function mustRow(el, label) {
	const row = accRows(el).find((r) => {
		const g = findOneClass(r, 'grow');
		return g && nameOf(g) === label;
	});
	assert.ok(row, 'no acc row renders ' + label);
	return row;
}

function cell(row, cls) {
	return (row.children || []).find((c) => has(c, cls)) || null;
}

// The hit cell of a row: the button that toggles it.
function hitOf(row) {
	const hit = cell(row, 'bw-acc-hit');
	assert.ok(hit, 'the row has a hit cell');
	return hit;
}

// What the row says about itself: aria-pressed for a screen reader, and the
// mark in its box cell for everyone else. The two must agree.
function stateOf(row) {
	const hit = hitOf(row);
	const mark = text(findOneClass(hit, 'box'));
	const pressed = hit.attrs['aria-pressed'];
	const want = { 'true': '\u2611', 'mixed': '\u25AA', 'false': has(row, 'bw-acc-city') ? '\u2610' : '' };
	assert.equal(mark, want[pressed], 'the mark ' + JSON.stringify(mark) + ' says other than ' + pressed);
	return pressed;
}

function press(row) {
	hitOf(row).attrs.click(EV);
}

// The chevron of a country row.
function expand(row) {
	const exp = cell(row, 'bw-acc-exp');
	assert.ok(exp && typeof exp.attrs.click === 'function', 'the row has an expander');
	exp.attrs.click(EV);
}

// The metadata sibling of a row's hit cell.
function metaOf(row) {
	const meta = findOneClass(cell(row, 'bw-acc-hit'), 'bw-acc-meta');
	assert.ok(meta, 'the hit cell carries a bw-acc-meta sibling');
	return meta;
}

function codes(ctx) {
	return (ctx.poolEntries || []).map((e) => e.code);
}

// ── row structure ──────────────────────────────────────────────────────────

test('the Locations description matches the accordion picker', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(s2, { locations: locations() });
	ctx._building = true;
	const node = ctx.buildConnection();
	ctx._building = false;
	const loc = findAllClass(node, 'cbi-value').find((r) => {
		const title = findOneClass(r, 'cbi-value-title');
		return title && text(title) === 'Locations';
	});
	assert.ok(loc, 'the connection section renders no Locations row');
	const desc = findAllClass(loc, 'cbi-value-description').map(text).join(' ');
	assert.match(desc, /Picking a country adds all of it/, desc);
	assert.match(desc, /the arrow at its right end shows its cities/,
		'the description never says how a country is expanded: ' + desc);
	assert.doesNotMatch(desc, /chip/i,
		'the description still sends the user to the chips: ' + desc);
	assert.doesNotMatch(desc, /back/i,
		'the description still mentions a screen to go back from: ' + desc);
});

test('country rows are acc rows built from a hit cell and a separate expand cell', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	assert.equal(accRows(ctx._poolListEl).length, 2, 'one acc row per country');
	const de = mustRow(ctx._poolListEl, 'DE');
	assert.ok(has(de, 'bw-pool-row'), 'acc rows keep the base row class');
	assert.equal((de.children || []).length, 2,
		'a country row has exactly two cells (hit + exp)');
	const hit = cell(de, 'bw-acc-hit');
	assert.equal(hit.tag, 'button', 'the hit cell is a real button');
	assert.equal(stateOf(de), 'false');
	const exp = cell(de, 'bw-acc-exp');
	assert.equal(exp.tag, 'button', 'the expander is a real button');
	assert.equal(text(exp), '\u203A', 'a closed country shows the chevron');
	assert.equal(exp.attrs['aria-label'], 'Show the cities of DE', 'and says what it opens, in words');
});

test('the hit cell toggles the whole country; the exp cell does not select', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.deepEqual(codes(ctx), [],
		'expanding must not put the country in the set by itself');
	press(mustRow(ctx._poolListEl, 'DE'));
	assert.deepEqual(codes(ctx), [ 'de' ], 'the hit adds the whole country');
	assert.equal(stateOf(mustRow(ctx._poolListEl, 'DE')), 'true',
		'a whole country renders ticked');
	press(mustRow(ctx._poolListEl, 'DE'));
	assert.deepEqual(codes(ctx), [], 'a second hit takes it back out');
});

// ── inline expansion ───────────────────────────────────────────────────────

test('the exp cell expands and collapses the cities inline, never swapping the list', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	const el = ctx._poolListEl;
	assert.ok(has(mustRow(el, 'DE'), 'bw-acc-open'),
		'the expanded country carries bw-acc-open');
	assert.equal(text(cell(mustRow(el, 'DE'), 'bw-acc-exp')), '\u25BE',
		'the open expander points down');
	assert.equal(cell(mustRow(el, 'DE'), 'bw-acc-exp').attrs['aria-label'], 'Hide the cities of DE');
	assert.equal(cell(mustRow(el, 'DE'), 'bw-acc-exp').attrs['aria-expanded'], 'true');
	assert.equal(accRows(el).filter((r) => has(r, 'bw-acc-city')).length, 2,
		'DE shows its two cities inline');
	assert.ok(mustRow(el, 'NL'), 'the rest of the country list stays on screen');
	assert.ok(text(el).indexOf('Back to countries') < 0,
		'the page-swap head must not come back');
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.equal(accRows(ctx._poolListEl).filter((r) => has(r, 'bw-acc-city')).length, 0,
		'a second exp click collapses the cities');
	assert.ok(!has(mustRow(ctx._poolListEl, 'DE'), 'bw-acc-open'));
});

test('a city hit narrows the country and the row shows the partial state', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	press(mustRow(ctx._poolListEl, 'Frankfurt'));
	assert.deepEqual(codes(ctx), [ 'de-fra' ], 'one city hit narrows to that city');
	const de = mustRow(ctx._poolListEl, 'DE');
	// A row in the set is drawn muted, the way the picker always marked
	// what is already taken; the mark and aria-pressed carry which state.
	assert.ok(has(de, 'is-in'), 'a picked country is drawn as taken');
	assert.equal(stateOf(de), 'mixed', 'the partial country reports mixed');
	assert.equal(stateOf(mustRow(ctx._poolListEl, 'Frankfurt')), 'true');
	assert.ok(has(mustRow(ctx._poolListEl, 'Frankfurt'), 'is-in'));
	assert.equal(stateOf(mustRow(ctx._poolListEl, 'Berlin')), 'false');
	assert.ok(!has(mustRow(ctx._poolListEl, 'Berlin'), 'is-in'), 'a city not picked is not muted');
	assert.ok(!has(mustRow(ctx._poolListEl, 'NL'), 'is-in'), 'a country not picked is not muted');
});

test('unchecking a city from a whole country keeps the other cities', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'de', kind: 'country' } ] });
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	press(mustRow(ctx._poolListEl, 'Frankfurt'));
	assert.deepEqual(codes(ctx), [ 'de-ber' ],
		'from a whole country, one unchecked city leaves the others');
});

test('the city exp cell is an inert spacer that keeps the column aligned', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	const fra = mustRow(ctx._poolListEl, 'Frankfurt');
	assert.ok(has(fra, 'bw-acc-city'), 'city rows carry bw-acc-city');
	const spacer = cell(fra, 'bw-acc-exp');
	assert.ok(spacer, 'the city row keeps the exp column');
	assert.equal(spacer.tag, 'span', 'the spacer is not a control');
	assert.equal(text(spacer), '', 'the spacer stays empty');
	assert.ok(!spacer.attrs.click, 'the spacer is not a click target');
});

// ── selected-set edit mode ─────────────────────────────────────────────────

test('the selected set renders inspectable rows, and a row click opens edit mode', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	const rows = findAllClass(ctx.poolChips, 'bw-selrow');
	assert.equal(rows.length, 1, 'one row per picked country');
	assert.ok(text(rows[0]).indexOf('NL') >= 0, 'the row shows its country');
	assert.equal(typeof rows[0].attrs.click, 'function',
		'the row is a click target (the edit-mode entry path)');
	rows[0].attrs.click(EV);
	assert.equal(ctx._poolOpen, true, 'the panel opens');
	assert.equal(ctx._poolEdit, true, 'in edit mode');
	assert.equal(ctx._poolCountry, 'nl', 'for the row country');
	assert.ok(has(mustRow(ctx._poolListEl, 'NL'), 'bw-acc-open'),
		'with that country expanded');
});

test('edit mode opens the same accordion with that country expanded', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolOpenCountry('nl', true);
	assert.deepEqual(codes(ctx), [ 'nl' ], 'edit mode does not duplicate the entry');
	assert.ok(has(mustRow(ctx._poolListEl, 'NL'), 'bw-acc-open'),
		'the edited country arrives expanded');
	assert.ok(mustRow(ctx._poolListEl, 'DE'),
		'edit mode renders the whole accordion, not a single country');
	assert.ok(accRows(ctx._poolListEl).some((r) => has(r, 'bw-acc-city')),
		'the edited country shows its cities');
	assert.ok(text(ctx._poolListEl).indexOf('Back to countries') < 0,
		'edit mode has no back head either');
});

test('edit mode on a country outside the set adds it whole', () => {
	const ctx = pickerCtx();
	ctx.poolOpenCountry('de', true);
	assert.deepEqual(codes(ctx), [ 'de' ]);
});

test('the remove row keeps the hit+exp structure and removes the country', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolOpenCountry('nl', true);
	const rm = accRows(ctx._poolListEl).filter((r) => has(r, 'bw-pool-remove'));
	assert.equal(rm.length, 1, 'edit mode offers exactly one remove row');
	assert.ok(has(rm[0], 'bw-acc-row'), 'the remove row is an acc row');
	assert.equal((rm[0].children || []).length, 2, 'with the hit+exp structure');
	assert.match(text(cell(rm[0], 'bw-acc-hit')), /Remove this country/);
	cell(rm[0], 'bw-acc-hit').attrs.click(EV);
	assert.deepEqual(codes(ctx), [], 'the remove action drops the country');
	assert.equal(ctx._poolOpen, false, 'and closes the panel');
});

test('the plain add flow offers no remove row', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	assert.equal(accRows(ctx._poolListEl).filter((r) => has(r, 'bw-pool-remove')).length, 0,
		'remove is an edit-mode-only affordance');
});

// ── the filter ─────────────────────────────────────────────────────────────

test('typing in the filter input narrows the list through its own listener', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	assert.ok(filt, 'the panel carries the filter input');
	assert.ok(filt.listeners && filt.listeners.input && filt.listeners.input.length,
		'the filter input has an input listener');
	filt.value = 'nl';
	filt.listeners.input.forEach((fn) => fn());
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'the matching country stays');
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 1,
		'typing narrows the accordion to the match');
});

test('the filter still narrows the accordion to matching countries', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	ctx._poolFilter = 'nl';
	ctx.poolRenderCountryList();
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'the matching country stays');
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 1,
		'only the matching country is listed');
});

test('a filter with no hits keeps the plain no-matches row', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	ctx._poolFilter = 'zzz';
	ctx.poolRenderCountryList();
	const plain = findAllClass(ctx._poolListEl, 'bw-pool-row')
		.filter((r) => !has(r, 'bw-acc-row'));
	assert.equal(plain.length, 1, 'exactly one plain row');
	assert.ok(has(plain[0], 'is-in'), 'it keeps the muted state');
	assert.equal(text(plain[0]), 'No matches');
});

// ── counters and labels ────────────────────────────────────────────────────

test('rows keep the per-hop-mode server counters', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(4\)/);
	ctx.hopValue = 'double';
	setMode(ctx.locations.countries[0], 'double', 9);
	ctx.poolRenderCountryList();
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(9\)/,
		'the double mode uses its own count, not the standard one');
});

test('a third hop mode counts its own servers on country and city rows', () => {
	const ctx = pickerCtx();
	ctx.hopValue = 'onion';
	setMode(ctx.locations.countries[0], 'onion', 7);
	setMode(ctx.locations.countries[0].cities[0], 'onion', 5);
	setMode(ctx.locations.countries[0].cities[1], 'onion', 2);
	ctx.poolOpenPanel();
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(7\)/,
		'the country row shows the onion count');
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'Frankfurt'))), /\(5\)/,
		'city rows count that mode too');
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'Berlin'))), /\(2\)/);
});

test('city rows carry their own counter, not the country total', () => {
	const ctx = pickerCtx();
	setMode(ctx.locations.countries[0].cities[1], 'standard', 1);
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'Frankfurt'))), /\(2\)/);
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'Berlin'))), /\(1\)/,
		'Berlin shows its own count');
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(4\)/,
		'the country keeps the total');
});

// ── the metadata sibling and the average load ──────────────────────────────

test('only the name ellipsises; the metadata is a flex:none sibling', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const hit = cell(mustRow(ctx._poolListEl, 'DE'), 'bw-acc-hit');
	const grow = findOneClass(hit, 'grow');
	assert.ok(grow, 'the name keeps its grow span');
	assert.ok(!/\(\d+\)/.test(text(grow)), 'the counter is not inside the ellipsised name');
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(4\)/,
		'the counter lives in the metadata sibling');
	assert.ok(/\.bw-pool-acc \.bw-acc-meta\{[^}]*flex:none/.test(src),
		'the metadata never shrinks (flex:none)');
	assert.ok(/\.bw-pool-row \.grow\{[^}]*flex:1[^}]*text-overflow:ellipsis/.test(src),
		'the name span is the one that ellipsises');
	expand(mustRow(ctx._poolListEl, 'DE'));
	const cityHit = cell(mustRow(ctx._poolListEl, 'Frankfurt'), 'bw-acc-hit');
	assert.ok(findOneClass(cityHit, 'bw-acc-meta'),
		'city rows split name and metadata the same way');
	assert.ok(!/\(\d+\)/.test(text(findOneClass(cityHit, 'grow'))),
		'the city name ellipsises alone too');
});

test('rows show the cache average load as a coloured dot and figure', () => {
	const ctx = pickerCtx();
	setMode(ctx.locations.countries[0], 'standard', 4, 23);
	setMode(ctx.locations.countries[0].cities[0], 'standard', 2, 81);
	ctx.poolOpenPanel();
	const deMeta = metaOf(mustRow(ctx._poolListEl, 'DE'));
	assert.match(text(deMeta), /23%/, 'the country row shows the average load');
	const deDot = findAllClass(deMeta, 'bw-dot')[0];
	assert.ok(deDot && has(deDot, 'bw-dot-lo'), 'a low average takes the green dot');
	expand(mustRow(ctx._poolListEl, 'DE'));
	const fraMeta = metaOf(mustRow(ctx._poolListEl, 'Frankfurt'));
	assert.match(text(fraMeta), /81%/, 'city rows carry their own average');
	const fraDot = findAllClass(fraMeta, 'bw-dot')[0];
	assert.ok(fraDot && has(fraDot, 'bw-dot-hi'), 'a high average takes the red dot');
});

test('the load figure follows the hop mode like the counter does', () => {
	const ctx = pickerCtx();
	ctx.hopValue = 'onion';
	setMode(ctx.locations.countries[0], 'standard', 4, 10);
	setMode(ctx.locations.countries[0], 'onion', 7, 96);
	setMode(ctx.locations.countries[0].cities[0], 'onion', 5);
	setMode(ctx.locations.countries[0].cities[1], 'onion', 2);
	ctx.poolOpenPanel();
	const meta = metaOf(mustRow(ctx._poolListEl, 'DE'));
	assert.match(text(meta), /96%/, 'the onion mode shows its own load');
	assert.ok(!/10%/.test(text(meta)), 'not the standard figure');
});

test('every hop mode reads its own load, on country and city rows', () => {
	const ctx = pickerCtx();
	const de = ctx.locations.countries[0];
	const fra = de.cities[0];
	// Distinct figure per mode and per row, so reading the wrong mode (or the
	// wrong row) always shows a number the assertions can name.
	setMode(de, 'standard', 4, 10); setMode(de, 'double', 4, 42); setMode(de, 'onion', 4, 96);
	setMode(fra, 'standard', 2, 11); setMode(fra, 'double', 2, 43); setMode(fra, 'onion', 2, 97);
	ctx.poolOpenPanel();
	expand(mustRow(ctx._poolListEl, 'DE'));
	[ { hop: 'standard', country: 10, city: 11 },
		{ hop: 'double', country: 42, city: 43 },
		{ hop: 'onion', country: 96, city: 97 } ].forEach((m) => {
		ctx.hopValue = m.hop;
		ctx.poolRenderCountryList();
		const all = [ 10, 42, 96, 11, 43, 97 ];
		const deMeta = text(metaOf(mustRow(ctx._poolListEl, 'DE')));
		assert.ok(deMeta.indexOf(m.country + '%') >= 0, m.hop + ' shows its own country load');
		all.filter((v) => v !== m.country).forEach((v) =>
			assert.ok(deMeta.indexOf(v + '%') < 0, m.hop + ' country row never shows ' + v + '%'));
		const fraMeta = text(metaOf(mustRow(ctx._poolListEl, 'Frankfurt')));
		assert.ok(fraMeta.indexOf(m.city + '%') >= 0, m.hop + ' shows its own city load');
		all.filter((v) => v !== m.city).forEach((v) =>
			assert.ok(fraMeta.indexOf(v + '%') < 0, m.hop + ' city row never shows ' + v + '%'));
	});
});

test('an explicit null load renders like a missing one; a real zero renders 0%', () => {
	const ctx = pickerCtx();
	// The backend emits null for a mode without load figures.
	setMode(ctx.locations.countries[0], 'standard', 4, null);
	setMode(ctx.locations.countries[0].cities[0], 'standard', 2, 0);
	setMode(ctx.locations.countries[0].cities[1], 'standard', 2, null);
	ctx.poolOpenPanel();
	const deMeta = metaOf(mustRow(ctx._poolListEl, 'DE'));
	assert.equal(findAllClass(deMeta, 'bw-dot').length, 0, 'explicit null renders no dot');
	assert.ok(!/\d+%/.test(text(deMeta)), 'null is not turned into a 0% figure');
	assert.match(text(deMeta), /\(4\)/, 'the counter still shows');
	expand(mustRow(ctx._poolListEl, 'DE'));
	const fraMeta = metaOf(mustRow(ctx._poolListEl, 'Frankfurt'));
	assert.match(text(fraMeta), /0%/, 'a real 0% is data and renders');
	const fraDot = findAllClass(fraMeta, 'bw-dot')[0];
	assert.ok(fraDot && has(fraDot, 'bw-dot-lo'), 'zero load takes the green dot');
	const berMeta = metaOf(mustRow(ctx._poolListEl, 'Berlin'));
	assert.equal(findAllClass(berMeta, 'bw-dot').length, 0, 'city-level null renders no dot either');
	assert.ok(!/\d+%/.test(text(berMeta)), 'no invented city figure');
});

test('the metadata rule carries no clipping declarations', () => {
	const rule = src.match(/\.bw-pool-acc \.bw-acc-meta\{([^}]*)\}/);
	assert.ok(rule, 'the metadata rule exists');
	assert.ok(/flex:none/.test(rule[1]), 'the metadata never shrinks');
	assert.ok(!/max-width|overflow|text-overflow/.test(rule[1]),
		'the metadata is never width-capped, clipped or ellipsised');
});

test('a cache without load figures renders the count alone, no invented number', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const meta = metaOf(mustRow(ctx._poolListEl, 'DE'));
	assert.equal(findAllClass(meta, 'bw-dot').length, 0, 'no dot without data');
	assert.ok(!/\d+%/.test(text(meta)), 'no percentage is invented');
	assert.match(text(meta), /\(4\)/, 'the counter still shows');
});

test('the IPv6 count label still lands in country and city rows', () => {
	const ctx = pickerCtx({
		v6Only: { checked: true },
		v6Sel: { value: 'auto' },
		autoRouting: { checked: false },
		steerBoxes: { guest: { checked: true } }
	});
	ctx.locations.countries[0].ipv6_count = 1;
	ctx.locations.countries[0].cities[0].ipv6_count = 0;
	ctx.poolOpenPanel();
	// The requirement defaults the IPv6-only filter on, and Frankfurt has no
	// IPv6 servers: turn the filter off so the zero-IPv6 label can show.
	const v6t = v6Toggle(ctx.poolPanel);
	v6t.box.checked = false;
	v6t.box.attrs.change();
	assert.match(text(mustRow(ctx._poolListEl, 'DE')), /1\/4 IPv6/);
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.match(text(mustRow(ctx._poolListEl, 'Frankfurt')), /no IPv6/);
});

// ── stylesheet, scoped so server-picker rows are untouched ─────────────────

test('the accordion panel geometry is scoped to the picker panel', () => {
	assert.ok(src.includes('.bw-pool-acc{width:100%;max-width:460px}'),
		'the picker panel widens to 460px');
	assert.ok(src.includes(
		'.bw-pool-acc .bw-acc-row{display:flex;align-items:stretch;gap:0;padding:0}'),
		'acc rows switch to stretched, unpadded flex');
	assert.ok(src.includes('.bw-pool-acc .bw-acc-row:hover{background:transparent}'),
		'the base row hover is neutralised inside the panel');
	assert.ok(src.includes('.bw-pool-acc .bw-acc-row.bw-acc-open{'),
		'the expanded row keeps its tint');
	assert.ok(src.includes("class: 'bw-pool-panel bw-pool-acc hidden'"),
		'the location panel element carries bw-pool-acc');
	assert.ok(src.includes("class: 'bw-pool-panel bw-srv-panel hidden'"),
		'the server panel keeps the plain panel class, without the accordion geometry');
});

test('the hit and exp cells carry their own hover and column geometry', () => {
	assert.ok(/\.bw-pool-acc \.bw-acc-hit\{[^}]*flex:1/.test(src),
		'the hit takes the row width (flex:1)');
	assert.ok(src.includes('.bw-pool-acc .bw-acc-hit:hover{'), 'the hit has its own hover');
	assert.ok(/\.bw-pool-acc \.bw-acc-exp\{[^}]*flex:none/.test(src) &&
		/\.bw-pool-acc \.bw-acc-exp\{[^}]*width:/.test(src) &&
		/\.bw-pool-acc \.bw-acc-exp\{[^}]*border-left/.test(src) &&
		/\.bw-pool-acc \.bw-acc-exp\{[^}]*align-self:stretch/.test(src),
		'the exp cell is a fixed-width bordered column');
	assert.ok(src.includes('.bw-pool-acc .bw-acc-exp:hover{'), 'the exp cell has its own hover');
	assert.ok(/\.bw-acc-city \.bw-acc-hit\{[^}]*padding-left:2\.1em/.test(src),
		'city hits are indented to sit under the country name');
});

// ── the "IPv6 only" view filter ─────────────────────────────────────────
// A view filter, not a setting: it narrows what the accordion lists, never
// what the backend will connect to (that is require_ipv6's job), and it is
// never silent: the list says how many countries were dropped.

function v6Toggle(panel) {
	const tog = findOneClass(panel, 'bw-pool-v6only');
	assert.ok(tog, 'the panel head carries the IPv6-only toggle');
	const b = (tog.children || []).find((c) => c && c.tag === 'input');
	assert.ok(b, 'the toggle has no checkbox');
	return { label: tog, box: b };
}

function v6HiddenLine(el) {
	const n = findAllClass(el, 'bw-pool-v6hidden').map(text);
	return n.length ? n.join(' ') : null;
}

test('IPv6 only drops countries without IPv6 servers and says how many', () => {
	const ctx = pickerCtx();
	ctx.locations.countries[0].ipv6_count = 2;
	ctx.locations.countries[1].ipv6_count = 0;
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	assert.equal(b.checked, false, 'the toggle defaults to off without the requirement');
	b.checked = true;
	b.attrs.change();
	assert.ok(mustRow(ctx._poolListEl, 'DE'), 'the country with IPv6 stays');
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 1,
		'the zero-IPv6 country is still listed');
	assert.match(v6HiddenLine(ctx._poolListEl) || '', /1 country is hidden/i,
		'the narrowing happens silently: no line says how much is hidden');
	// The user explicitly asked to look at IPv6, so the count shows even
	// though the requirement is off.
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /2\/4 IPv6/,
		'the N/M IPv6 count is gated on the requirement even while filtering by it');
	b.checked = false;
	b.attrs.change();
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'toggling back off restores the list');
	assert.equal(v6HiddenLine(ctx._poolListEl), null, 'the hidden-count line outlives the filter');
});

test('IPv6 only drops zero-IPv6 cities inside an expanded country', () => {
	const ctx = pickerCtx();
	ctx.locations.countries[0].ipv6_count = 1;
	ctx.locations.countries[0].cities[0].ipv6_count = 1;
	ctx.locations.countries[0].cities[1].ipv6_count = 0;
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.ok(mustRow(ctx._poolListEl, 'Frankfurt'), 'the city with IPv6 stays');
	assert.equal(accRows(ctx._poolListEl).filter((r) => has(r, 'bw-acc-city')).length, 1,
		'the zero-IPv6 city is still listed');
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'Frankfurt'))), /1\/2 IPv6/);
});

test('the text filter and IPv6 only compose', () => {
	const ctx = pickerCtx();
	ctx.locations.countries[0].ipv6_count = 2;
	ctx.locations.countries[1].ipv6_count = 0;
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	filt.value = 'nl';
	filt.listeners.input.forEach((fn) => fn());
	// 'nl' matches NL by text, but NL has no IPv6: both conditions narrowed it.
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 0,
		'a row survived the combination of text filter and toggle');
	assert.match(text(ctx._poolListEl), /No matches/);
	assert.match(v6HiddenLine(ctx._poolListEl) || '', /1 country is hidden/i);
});

test('the toggle is disabled in a mode without IPv6, names the mode, and never empties the list', () => {
	const ctx = pickerCtx();
	ctx.hopValue = 'double';
	ctx.locations.countries.forEach((c) => {
		setMode(c, 'double', c.modes.standard.count);
		c.ipv6_count = 0;
	});
	ctx.poolOpenPanel();
	const { label, box: b } = v6Toggle(ctx.poolPanel);
	assert.equal(b.disabled, true, 'the toggle stays clickable in a mode without IPv6');
	assert.match(label.attrs.title || '', /No Double server forwards IPv6/,
		'the disabled toggle does not say why, in the plugin\'s words: ' + label.attrs.title);
	// A toggle left on from Standard must not empty the other modes' lists.
	ctx._poolV6Only = true;
	ctx.poolRenderCountryList();
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'the carried-over toggle emptied the list');
});

test('switching hop mode with the toggle on re-renders the panel without an empty list', () => {
	const ctx = pickerCtx();
	ctx.locations.countries[0].ipv6_count = 2;
	ctx.locations.countries[1].ipv6_count = 0;
	ctx.locations.countries.forEach((c) => { setMode(c, 'double', c.modes.standard.count); });
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 1,
		'setup: the toggle is filtering');
	ctx.setHopMode('double');
	assert.ok(mustRow(ctx._poolListEl, 'NL'),
		'the mode switch left the toggle silently filtering a mode without IPv6');
	const after = v6Toggle(ctx.poolPanel);
	assert.equal(after.box.disabled, true,
		'the toggle is not re-rendered disabled after the mode switch');
});

test('the toggle defaults to on when the IPv6 requirement already applies', () => {
	const ctx = pickerCtx({
		v6Only: { checked: true },
		v6Sel: { value: 'auto' },
		autoRouting: { checked: false },
		steerBoxes: { guest: { checked: true } }
	});
	ctx.locations.countries[0].ipv6_count = 2;
	ctx.locations.countries[1].ipv6_count = 0;
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	assert.equal(b.checked, true,
		'the requirement is on but the picker still lists zero-IPv6 countries');
	assert.equal(accRows(ctx._poolListEl).filter((r) => !has(r, 'bw-acc-city')).length, 1);
	b.checked = false;
	b.attrs.change();
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'the user cannot turn the filter back off');
});

test('IPv6 only says how many cities it hides, even when no country is hidden', () => {
	const ctx = pickerCtx();
	// Both countries have IPv6; only cities inside them lack it, so the
	// narrowing is city-only and a country count could only lie.
	ctx.locations.countries.forEach((c) => { c.ipv6_count = 1; });
	ctx.locations.countries[0].cities[0].ipv6_count = 1; // Frankfurt
	ctx.locations.countries[0].cities[1].ipv6_count = 0; // Berlin
	ctx.locations.countries[1].cities[0].ipv6_count = 0; // Amsterdam
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	expand(mustRow(ctx._poolListEl, 'DE'));
	assert.ok(mustRow(ctx._poolListEl, 'Frankfurt'), 'the city with IPv6 stays');
	assert.equal(accRows(ctx._poolListEl).filter((r) => has(r, 'bw-acc-city')).length, 1,
		'the zero-IPv6 city is still listed');
	const line = v6HiddenLine(ctx._poolListEl);
	assert.match(line || '', /1 city is hidden/i,
		'Berlin vanished with zero hidden countries and the list says nothing');
	assert.doesNotMatch(line || '', /country is hidden|countries are hidden/i,
		'a country is reported hidden when none is');
	// Expanding the second country drops its zero-IPv6 city too.
	expand(mustRow(ctx._poolListEl, 'NL'));
	assert.match(v6HiddenLine(ctx._poolListEl) || '', /2 cities are hidden/i,
		'the hidden-city count stops at one');
	// The cities already expanded when the toggle flips: the same narrowing.
	b.checked = false;
	b.attrs.change();
	assert.ok(mustRow(ctx._poolListEl, 'Berlin'), 'toggling off restores hidden cities');
	b.checked = true;
	b.attrs.change();
	assert.match(v6HiddenLine(ctx._poolListEl) || '', /2 cities are hidden/i,
		'expand-then-enable narrows silently');
	// And the count follows the matched subset when a text filter applies.
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	filt.value = 'de';
	filt.listeners.input.forEach((fn) => fn());
	assert.match(v6HiddenLine(ctx._poolListEl) || '', /1 city is hidden/i,
		'the hidden-city count does not follow the matched subset');
});

test('the hidden-country count is exact for several countries and follows the text filter', () => {
	const ctx = pickerCtx();
	ctx.locations.countries[0].ipv6_count = 0;
	ctx.locations.countries[1].ipv6_count = 0;
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	assert.equal(v6HiddenLine(ctx._poolListEl),
		'2 countries are hidden because they have no IPv6 servers.',
		'the plural line does not give the exact count');
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	filt.value = 'de';
	filt.listeners.input.forEach((fn) => fn());
	assert.equal(v6HiddenLine(ctx._poolListEl),
		'1 country is hidden because it has no IPv6 servers.',
		'the count does not follow the matched subset');
});

test('a toggle carried into another mode without IPv6 goes inert, names it, and keeps the list', () => {
	const ctx = pickerCtx();
	ctx.locations.countries.forEach((c) => {
		setMode(c, 'onion', c.modes.standard.count);
		c.ipv6_count = 0;
	});
	ctx.poolOpenPanel();
	const { box: b } = v6Toggle(ctx.poolPanel);
	b.checked = true;
	b.attrs.change();
	ctx.setHopMode('onion');
	const after = v6Toggle(ctx.poolPanel);
	assert.equal(after.box.disabled, true, 'the toggle stays clickable in a mode without IPv6');
	assert.match(after.label.attrs.title || '', /No Onion server/,
		'the disabled toggle does not say why: ' + after.label.attrs.title);
	assert.ok(mustRow(ctx._poolListEl, 'DE'), 'the carried-over toggle emptied the list');
	assert.ok(mustRow(ctx._poolListEl, 'NL'), 'the carried-over toggle emptied the list');
});

test('the view filter is never written to uci', () => {
	const { spec: spec2, uciData } = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(spec2, {
		refs: {},
		autoRouting: { checked: false },
		ksBox: { checked: false },
		v6Sel: { value: 'block' },
		v6Only: { checked: false },
		dnsSel: { value: 'off' },
		steerBoxes: { guest: { checked: true } },
		hopValue: 'standard',
		poolEntries: [],
		_serverChosen: '',
		_poolV6Only: true
	});
	ctx.collectIntoUci();
	const stored = uciData.burrow.main;
	assert.equal(stored.ipv6_only, undefined, 'the view filter leaked into uci');
	assert.equal(stored.require_ipv6, '0', 'the view filter flipped the real requirement');
});

// ── what the provider declares decides what the picker offers ──────────

test('a provider without IPv6 gets no IPv6-only toggle', () => {
	const ctx = pickerCtx({}, F.record({ caps: F.caps({ ipv6: 'none' }) }));
	ctx.poolOpenPanel();
	assert.equal(findOneClass(ctx.poolPanel, 'bw-pool-v6only'), null,
		'an IPv6 filter offered by a provider that has none');
});

test('a provider with IPv6 on every server gets no IPv6-only toggle either', () => {
	const ctx = pickerCtx({}, F.record({ caps: F.caps({ ipv6: 'all' }) }));
	ctx.poolOpenPanel();
	assert.equal(findOneClass(ctx.poolPanel, 'bw-pool-v6only'), null,
		'a filter that could narrow nothing is still offered');
});

test('a hop mode the provider does not declare is never shown or used', () => {
	const ctx = pickerCtx({ hopValue: 'double' }, F.record({ caps: F.caps({
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ] }) }));
	setMode(ctx.locations.countries[0], 'double', 9);
	assert.equal(ctx.hopMode(), 'standard',
		'an undeclared saved mode is used instead of the provider default');
	ctx.poolOpenPanel();
	assert.match(text(metaOf(mustRow(ctx._poolListEl, 'DE'))), /\(4\)/,
		'the counts of an undeclared mode are read');
});

function hopRowOf(node) {
	return findAllClass(node, 'cbi-value').find((r) => {
		const t = findOneClass(r, 'cbi-value-title');
		return t && text(t) === 'Hop mode';
	}) || null;
}

test('the hop-mode options come from the capabilities, labelled by the plugin', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(s2, { locations: locations() });
	ctx._building = true;
	const node = ctx.buildConnection();
	ctx._building = false;
	const row = hopRowOf(node);
	assert.ok(row, 'no Hop mode row');
	const seg = findOneClass(row, 'bw-seg');
	assert.ok(seg, 'the hop mode is a segmented control');
	assert.equal(seg.attrs.role, 'group');
	assert.equal(seg.attrs['aria-label'], 'Hop mode', 'the group is named for a screen reader');
	const btns = (seg.children || []).filter((c) => c && c.tag === 'button');
	assert.deepEqual(btns.map((b) => b.attrs['data-bw-focus']), [ 'hop:standard', 'hop:double', 'hop:onion' ],
		'the segments are not the declared modes, in order');
	assert.deepEqual(btns.map(text), [ 'Standard', 'Double', 'Onion' ],
		'the segments are not labelled by the plugin');
	assert.ok(btns.every((b) => b.attrs.type === 'button'), 'a segment must not submit the form');
	assert.deepEqual(btns.map((b) => b.attrs['aria-pressed']), [ 'true', 'false', 'false' ],
		'the first declared mode is the default, and says so');
	assert.deepEqual(btns.map((b) => has(b, 'active')), [ true, false, false ]);
});

test('a segment picks its mode, and the fill and aria-pressed follow it', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(s2, { locations: locations() });
	ctx._building = true;
	const node = ctx.buildConnection();
	ctx._building = false;
	const btns = findOneClass(hopRowOf(node), 'bw-seg').children;
	let prevented = false;
	btns[2].attrs.click({ preventDefault() { prevented = true; } });
	assert.ok(prevented, 'the click must not reach the surrounding form');
	assert.equal(ctx.hopMode(), 'onion');
	assert.deepEqual(btns.map((b) => b.attrs['aria-pressed']), [ 'false', 'false', 'true' ]);
	assert.deepEqual(btns.map((b) => has(b, 'active')), [ false, false, true ]);
	btns[0].attrs.click(EV);
	assert.equal(ctx.hopMode(), 'standard');
	assert.deepEqual(btns.map((b) => b.attrs['aria-pressed']), [ 'true', 'false', 'false' ]);
});

test('a saved mode is the pressed segment when the form opens', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith({ hop_mode: 'double' }) });
	const ctx = F.ctxWith(s2, { locations: locations() });
	ctx._building = true;
	const node = ctx.buildConnection();
	ctx._building = false;
	const btns = findOneClass(hopRowOf(node), 'bw-seg').children;
	assert.deepEqual(btns.map((b) => b.attrs['aria-pressed']), [ 'false', 'true', 'false' ]);
	assert.deepEqual(btns.map((b) => has(b, 'active')), [ false, true, false ]);
});

test('a mode the plugin has no label for falls back to its id, and a single mode needs no selector', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith() });
	const two = F.record({ caps: F.caps({ hop_modes: [
		{ id: 'standard', entry: 'none', ipv6: true }, { id: 'multihop', entry: 'select', ipv6: true } ] }) });
	const ctx = F.ctxWith(s2, { locations: locations() }, two);
	ctx._building = true;
	const node = ctx.buildConnection();
	ctx._building = false;
	const opts = (findOneClass(hopRowOf(node), 'bw-seg').children || [])
		.filter((c) => c && c.tag === 'button');
	assert.deepEqual(opts.map(text), [ 'Standard', 'multihop' ]);

	const one = F.record({ caps: F.caps({ hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ] }) });
	const ctx1 = F.ctxWith(s2, { locations: locations() }, one);
	ctx1._building = true;
	const node1 = ctx1.buildConnection();
	ctx1._building = false;
	assert.equal(hopRowOf(node1), null, 'a control with one choice is offered');
});

test('the hop-mode description is the plugin\'s, and switching modes shows it', () => {
	const { spec: s2 } = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(s2, { locations: locations() });
	ctx._building = true;
	ctx.buildConnection();
	ctx._building = false;
	assert.ok(has(ctx.hopNote, 'hidden'), 'a mode without a description shows a note');
	ctx.hopButtons.double.attrs.click(EV);
	assert.equal(ctx.hopMode(), 'double');
	assert.equal(text(ctx.hopNote), 'Through two countries.');
	assert.ok(!has(ctx.hopNote, 'hidden'));
});
