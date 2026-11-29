// SPDX-License-Identifier: MIT
// What the router's theme decides, asserted against the real overview.js:
//
//  1. Marks and icons. The page draws no emoji and no glyph icons: a
//     selection state is a native checkbox (checked, unchecked or
//     indeterminate), an action is a button with a word on it, and a
//     country is its name. Glyphs either render as tofu in the theme font
//     (U+25D0 did) or read as decoration; flags were emoji, and providers
//     send ISO codes already mapped (contract §7), so no flag table is kept.
//  2. Colours. Every state colour sits on the theme's CSS custom properties
//     with the old literal as the fallback, so a dark theme is respected.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, El, findAllClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const here = dirname(fileURLToPath(import.meta.url));
const PLUGINS = join(here, '../../providers');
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

const boxes = (el) => findAllClass(el, 'bw-acc-hit')
	.map((hit) => (hit.children || []).find((c) => c && c.tag === 'input'));

test('a partially selected country is an indeterminate checkbox, not a glyph', () => {
	// One city of the country picked: the partial state.
	const [ country, ams, rtm ] = boxes(renderCountryList([ { code: 'nl-amsterdam', kind: 'city' } ]));
	assert.equal(country.attrs.type, 'checkbox');
	assert.equal(country.indeterminate, true, 'the partial state is the native mixed state');
	assert.equal(country.checked, false);
	assert.equal(ams.checked, true);
	assert.equal(rtm.checked, false);
});

test('a whole country is a checked box, and so is every one of its cities', () => {
	const [ country, ams, rtm ] = boxes(renderCountryList([ { code: 'nl', kind: 'country' } ]));
	assert.equal(country.checked, true);
	assert.equal(country.indeterminate, false);
	assert.equal(ams.checked, true);
	assert.equal(rtm.checked, true);
});

// ── no emoji, no glyph icons ───────────────────────────────────────────────

// Regional indicators (flags), pictographic emoji, and the glyphs this page
// family used for marks, arrows and buttons.
const GLYPHS = /[\u{1F1E6}-\u{1F1FF}]|\p{Extended_Pictographic}|[☑▪☐◐›▾✕×⋯●⚡⚠✓▸⟳→]/u;

function strings(node, out) {
	out = out || [];
	if (node == null || node === false)
		return out;
	if (typeof node === 'string' || typeof node === 'number') {
		out.push(String(node));
		return out;
	}
	if (Array.isArray(node)) {
		node.forEach((n) => strings(n, out));
		return out;
	}
	if (typeof node.__html === 'string')
		out.push(node.__html);
	for (const v of Object.values(node.attrs || {}))
		if (typeof v === 'string')
			out.push(v);
	return strings(node.children, out);
}

test('the sources carry no emoji and no glyph icons', () => {
	const files = [
		join(here, '../htdocs/luci-static/resources/view/burrow/overview.js'),
		join(PLUGINS, 'proton/htdocs/luci-static/resources/burrow/provider/proton.js')
	];
	for (const f of files) {
		const lines = readFileSync(f, 'utf8').split('\n');
		const hits = lines.map((l, i) => [ i + 1, l ]).filter(([ , l ]) => GLYPHS.test(l));
		assert.deepEqual(hits, [], f + ' draws a glyph');
	}
});

test('the rendered page, with both pickers open, carries no emoji and no glyph icons', async () => {
	const L = loadView({
		uci: F.uciWith({ locations: [ 'nl' ], fixed_server: 'NL#1' }),
		plugins: { 'burrow.provider.acme': F.plugin() },
		rpc: {
			providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 1,
				capabilities: F.caps(), rpc: [] } ] },
			instances: { instances: [ { instance: 'main', provider: 'acme', state: 'connected',
				configured: true, enabled: true, gateway: 'NL#1', rotation: { enabled: true },
				routing: { mode: 'steered', networks: [ 'lan' ] } } ] },
			session_state: { logged_in: true, provider: 'acme',
				expires_at: Math.floor(Date.now() / 1000) + 86400 },
			locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1, [
				{ code: 'nl-amsterdam', name: 'Amsterdam', modes: { standard: { count: 3, load: 40 } }, ipv6_count: 1 } ]) ]),
			servers: { available: true, relays: [ { id: 'NL#1', name: 'NL#1', country: 'nl',
				city: 'Amsterdam', load: 30, hop_modes: [ 'standard' ], ipv6: true, features: [ 'p2p', 'free' ] } ] },
			account: { ok: true, account: { plan: 'Plus', devices_max: 10 } }
		}
	});
	const ctx = Object.create(L.spec);
	const page = ctx.render(await ctx.load());
	await new Promise((r) => setTimeout(r, 0));
	ctx.poolOpenCountry('nl', true);
	ctx.srvOpenPanel();
	const hits = strings(page).filter((s) => GLYPHS.test(s));
	assert.deepEqual(hits, [], 'the page draws a glyph');
	assert.match(strings(page).join(' '), /Remove this country/, 'precondition: the panels rendered');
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
