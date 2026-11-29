// SPDX-License-Identifier: MIT
// What the router's theme decides, asserted against the real overview.js:
//
//  1. Marks. The location picker marks a whole country with a ticked box, a
//     partly picked one with a small square and a city not picked with an
//     empty box. The partial mark used to be U+25D0, which the theme font on
//     the router has no glyph for, so it came out as tofu; U+25AA is known to
//     be covered. Flags are in overview-flags.test.mjs.
//  2. Colours. Every state colour sits on the theme's CSS custom properties
//     with the old literal as the fallback, so a dark theme is respected.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, findAllClass, findOneClass, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const { spec, src } = loadView();

// ── the selection marks ────────────────────────────────────────────────────

function renderCountryList(poolEntries) {
	const ctx = F.ctxWith(spec, {
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 20 } }, 0, [
			{ code: 'nl-amsterdam', name: 'Amsterdam', modes: { standard: { count: 3 } }, ipv6_count: 0 },
			{ code: 'nl-rotterdam', name: 'Rotterdam', modes: { standard: { count: 2 } }, ipv6_count: 0 } ]) ]),
		poolEntries: poolEntries,
		_poolExpanded: { nl: true }
	});
	ctx._ccData = { nl: { cities: ctx.filteredCountries()[0].cities } };
	ctx._poolListEl = El('div', {});
	ctx.poolRenderCountryList();
	return ctx._poolListEl;
}

const marks = (el) => findAllClass(el, 'bw-acc-hit').map((hit) => text(findOneClass(hit, 'box')));

test('a partially selected country is marked with \u25AA, not the tofu \u25D0', () => {
	// One city of the country picked: the partial state.
	const [ country, ams, rtm ] = marks(renderCountryList([ { code: 'nl-amsterdam', kind: 'city' } ]));
	assert.equal(country, '\u25AA', 'the partial mark must be U+25AA, got ' + JSON.stringify(country));
	assert.equal(ams, '\u2611');
	assert.equal(rtm, '\u2610');
});

test('a whole country keeps its ticked box, and so does every one of its cities', () => {
	assert.deepEqual(marks(renderCountryList([ { code: 'nl', kind: 'country' } ])),
		[ '\u2611', '\u2611', '\u2611' ]);
});

test('a country not picked has a blank box cell, its cities an empty box', () => {
	assert.deepEqual(marks(renderCountryList([])), [ '', '\u2610', '\u2610' ]);
});

test('country names come from the browser, by ISO code', () => {
	const ctx = F.ctxWith(spec, {});
	const want = new Intl.DisplayNames([ 'en' ], { type: 'region' });
	assert.equal(ctx.countryLabel('de'), want.of('DE'));
	assert.equal(ctx.countryLabel('nl'), want.of('NL'));
	assert.equal(ctx.countryLabel(''), '');
});

test('without Intl.DisplayNames a country is named by its code', () => {
	// A fresh evaluation of the view, so its cached formatter is built while
	// the browser has none.
	const { spec: fresh } = loadView();
	const saved = Intl.DisplayNames;
	Intl.DisplayNames = function () { throw new Error('unsupported'); };
	try {
		const ctx = F.ctxWith(fresh, {});
		assert.equal(ctx.countryLabel('de'), 'DE');
	} finally {
		Intl.DisplayNames = saved;
	}
});

// ── theme colours in the stylesheet ────────────────────────────────────────
// The stylesheet is a string constant inside the view, so these assert on
// the source. Each rule is matched whole, so a failure names the rule.

test('bw-srv-cur takes its green from the theme success colour', () => {
	assert.ok(src.includes(
		'.bw-srv-cur{color:var(--success-color-medium,#3c8c3c);' +
		'font-weight:600;flex:none}'),
	'bw-srv-cur color must be var(--success-color-medium,#3c8c3c)');
});

test('the load dots follow the success/warn/error theme colours', () => {
	assert.ok(src.includes(
		'.bw-dot-lo{background:var(--success-color-medium,#3c8c3c)}'),
	'bw-dot-lo background must be var(--success-color-medium,#3c8c3c)');
	assert.ok(src.includes(
		'.bw-dot-mid{background:var(--warn-color-medium,#c79100)}'),
	'bw-dot-mid background must be var(--warn-color-medium,#c79100)');
	assert.ok(src.includes(
		'.bw-dot-hi{background:var(--error-color-medium,#c0392b)}'),
	'bw-dot-hi background must be var(--error-color-medium,#c0392b)');
});

test('the row remove button takes its red from the theme error colour', () => {
	assert.ok(/\.bw-selrow \.bw-selx\{[^}]*color:var\(--error-color-medium,#c0392b\)\}/
		.test(src),
	'bw-selx color must be var(--error-color-medium,#c0392b)');
});

test('the card state lights and borders follow the theme colours too', () => {
	for (const rule of [
		'.bw-led-ok{background:var(--success-color-medium,#3c8c3c)}',
		'.bw-led-warn{background:var(--warn-color-medium,#c79100)}',
		'.bw-led-bad{background:var(--error-color-medium,#c0392b)}',
		'.bw-acct-warn{border-color:var(--warn-color-medium,#c79100)}',
		'.bw-acct-bad{border-color:var(--error-color-medium,#c0392b)}'
	])
		assert.ok(src.includes(rule), 'missing or hard-coded: ' + rule);
});

test('no gradient, glow or shadow is drawn', () => {
	assert.doesNotMatch(src, /gradient\(|box-shadow:(?!none)|text-shadow/,
		'decoration the router theme does not use');
});
