// SPDX-License-Identifier: MIT
// Flags: which country codes may become a flag, what is drawn when a code
// cannot, and that every place a country is listed carries one.
//
// Unicode assigns a flag only to the officially assigned ISO 3166-1 codes.
// Any other pair of regional indicators renders as the white flag with a
// question mark on it, which reads as a broken picture where a country should
// be. Providers map their own non-ISO codes before the page sees them
// (contract §7: Proton's and Nord's UK is gb, and so is a WireGuard server
// entered as UK); a code nobody maps, such as Kosovo's XK or whatever a user
// typed for a WireGuard server, gets the code itself as a badge.
//
// The oracles here are deliberately not the view's own table:
//
//   * ICU, through Intl.DisplayNames with fallback:'none', knows which
//     two-letter codes name a region. Its set is a strict superset of the
//     flag set (it also carries withdrawn codes, EU/UN and the CLDR
//     pseudo-locales), so "ICU does not know this pair" is an independent
//     proof that no flag exists for it.
//   * iso-codes, the package distributions use for ISO 3166-1, pins the other
//     direction exactly: every officially assigned alpha-2 code gets a flag,
//     and nothing else does. CI installs it; locally the test skips without it.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { loadView, El, text, findAllClass, findOneClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const { spec } = loadView();
const ctx = F.ctxWith(spec, {});

const ISO_JSON = '/usr/share/iso-codes/json/iso_3166-1.json';

// The regional-indicator pair for a code, computed from first principles:
// this is what a flag is, independent of anything the view does.
function indicators(cc) {
	cc = cc.toUpperCase();
	return String.fromCodePoint(
		0x1F1E6 + cc.charCodeAt(0) - 65,
		0x1F1E6 + cc.charCodeAt(1) - 65);
}

function allPairs() {
	const out = [];
	for (let a = 65; a <= 90; a++)
		for (let b = 65; b <= 90; b++)
			out.push(String.fromCharCode(a) + String.fromCharCode(b));
	return out;
}

const icu = new Intl.DisplayNames([ 'en' ], { type: 'region', fallback: 'none' });
const icuKnows = (cc) => {
	try {
		return icu.of(cc) != null;
	} catch (e) {
		return false;
	}
};

const has = (n, cls) => String((n && n.attrs && n.attrs.class) || '').split(/\s+/).includes(cls);

// ── which codes are flags ──────────────────────────────────────────────────

test('the codes the server lists carry, in lower case, become their flags', () => {
	for (const cc of [ 'nl', 'de', 'ch', 'se', 'us', 'gb' ])
		assert.equal(ctx.countryFlag(cc), indicators(cc), cc);
	assert.equal(ctx.countryFlag('NL'), indicators('nl'), 'the case does not matter');
});

test('UK is mapped by the providers, not here: the page draws no flag for it', () => {
	// There is no UK flag sequence; the British flag is GB's. The page draws
	// exactly what it was sent, so a provider that forgot its mapping shows
	// up as a "UK" badge rather than as a flag nobody sent.
	assert.equal(ctx.countryFlag('uk'), '');
	assert.equal(text(ctx.flagNode('uk')), 'UK');
	assert.equal(ctx.countryFlag('gb'), indicators('GB'));
});

test('Kosovo gets no phantom flag: XK has no flag sequence at all', () => {
	assert.equal(ctx.countryFlag('xk'), '',
		'XK must not be turned into a regional-indicator pair');
});

test('no pair ICU refuses to name as a region ever becomes a flag', () => {
	const wrong = allPairs().filter((cc) => !icuKnows(cc) && ctx.countryFlag(cc) !== '');
	assert.deepEqual(wrong, [],
		'these pairs are not regions at all and must not render as flags');
});

test('every officially assigned ISO 3166-1 code gets a flag, and only those', {
	// In CI the data is installed, so a missing file is a failure there.
	skip: (existsSync(ISO_JSON) || process.env.CI) ? false : 'iso-codes is not installed'
}, () => {
	const assigned = new Set(JSON.parse(readFileSync(ISO_JSON, 'utf8'))['3166-1']
		.map((e) => e.alpha_2));
	const missing = [ ...assigned ].filter((cc) => ctx.countryFlag(cc.toLowerCase()) !== indicators(cc));
	const extra = allPairs().filter((cc) => !assigned.has(cc) && ctx.countryFlag(cc) !== '');
	assert.deepEqual(missing, [], 'assigned ISO countries that lost their flag');
	assert.deepEqual(extra, [], 'codes ISO does not assign that still render a flag');
});

test('garbage never reaches the page as a flag', () => {
	for (const bad of [ '', 'a', 'abc', 'g1', '  ', null, undefined, 42, {} ])
		assert.equal(ctx.countryFlag(bad), '', JSON.stringify(bad));
});

// ── what is drawn ──────────────────────────────────────────────────────────

test('a code without a flag is drawn as the code itself, not as nothing', () => {
	// The flag sits in its own column, and an empty cell in a list of
	// countries reads as a rendering failure.
	const node = ctx.flagNode('xk');
	assert.equal(text(node), 'XK');
	assert.ok(has(node, 'bw-flag-code'), 'the fallback carries its own class, styled as a badge');
	assert.ok(node.attrs.title, 'and says why there is no flag');
	assert.equal(text(ctx.flagNode('')), '??');
});

test('a real country gets its flag from flagNode(), hidden from a screen reader', () => {
	// The country's name follows the flag, so reading the flag out as well
	// would say the country twice.
	const node = ctx.flagNode('nl');
	assert.equal(text(node), indicators('NL'));
	assert.ok(has(node, 'bw-flag') && !has(node, 'bw-flag-code'));
	assert.equal(node.attrs['aria-hidden'], 'true');
});

// ── where flags are drawn ──────────────────────────────────────────────────

function pickerCtx(countries, state) {
	const c = F.ctxWith(spec, Object.assign({
		locations: F.tree(countries),
		poolChips: El('div', { class: 'bw-pool' }),
		poolCount: El('span', { class: 'bw-pool-count' }),
		poolNote: El('div', { class: 'cbi-value-description' }),
		poolTrigger: El('button', { class: 'cbi-button bw-pool-trigger' }),
		poolPanel: El('div', { class: 'bw-pool-panel bw-pool-acc hidden' })
	}, state || {}));
	c.rebuildPoolWidget();
	return c;
}

const KOSOVO = F.row('xk', 'XK', { standard: { count: 4, load: 30 } }, 0, []);
const NETHERLANDS = F.row('nl', 'NL', { standard: { count: 3, load: 20 } }, 0, [
	{ code: 'nl-amsterdam', name: 'Amsterdam', modes: { standard: { count: 3, load: 20 } }, ipv6_count: 0 } ]);

test('the picker draws a flag on every country row, and the badge for a code with none', () => {
	const c = pickerCtx([ NETHERLANDS, KOSOVO ]);
	c.poolOpenPanel();
	const rows = findAllClass(c._poolListEl, 'bw-acc-row');
	const rowOf = (cc) => rows.find((r) => findOneClass(r, 'bw-acc-hit').attrs['data-bw-focus'] === 'cc:' + cc);
	const flagOf = (cc) => findOneClass(findOneClass(rowOf(cc), 'grow'), 'bw-flag');
	assert.equal(text(flagOf('nl')), indicators('NL'));
	assert.ok(has(flagOf('xk'), 'bw-flag-code'), 'the XK row must use the code badge');
	assert.equal(text(flagOf('xk')), 'XK');
	assert.ok(!JSON.stringify(rows).includes(indicators('XK')),
		'the XK row must not contain the XK regional-indicator pair');
	// City rows carry no flag: they sit under their country's.
	c.poolToggleExpand('nl');
	const city = findAllClass(c._poolListEl, 'bw-acc-city')[0];
	assert.equal(findOneClass(city, 'bw-flag'), null);
});

test('the picked-location list starts each row with the flag', () => {
	const c = pickerCtx([ NETHERLANDS, KOSOVO ], {
		poolEntries: [ { code: 'nl', kind: 'country' }, { code: 'xk', kind: 'country' } ] });
	c.rebuildPoolWidget();
	const rows = findAllClass(c.poolChips, 'bw-selrow');
	assert.equal(rows.length, 2);
	assert.ok(has(rows[0].children[0], 'bw-flag'), 'the flag is the first cell');
	assert.equal(text(rows[0].children[0]), indicators('NL'));
	assert.ok(has(rows[1].children[0], 'bw-flag-code'));
});

test('the panel opened from a picked row names the country with its flag', () => {
	const c = pickerCtx([ NETHERLANDS ], { poolEntries: [ { code: 'nl', kind: 'country' } ] });
	c.poolOpenCountry('nl', true);
	assert.match(text(findOneClass(c.poolPanel, 'bw-pool-head')), new RegExp('^' + indicators('NL') + ' '));
});

function serverCtx(relays, chosen) {
	const c = F.ctxWith(spec, {
		locations: F.tree([ NETHERLANDS ]),
		_serverData: { available: true, relays },
		_serverChosen: chosen || '',
		srvTrigger: El('button', { class: 'cbi-button bw-pool-trigger bw-srv-trigger' }),
		srvPanel: El('div', { class: 'bw-pool-panel bw-srv-panel hidden' })
	});
	return c;
}

const RELAYS = [
	{ id: 'NL#1', name: 'NL#1', country: 'nl', city: 'Amsterdam', load: 30, hop_modes: [ 'standard' ], ipv6: false },
	{ id: 'XK#1', name: 'XK#1', country: 'xk', city: 'Pristina', load: 40, hop_modes: [ 'standard' ], ipv6: false }
];

test('the server picker heads each country group with its flag', () => {
	const c = serverCtx(RELAYS);
	c.srvOpenPanel();
	const heads = findAllClass(c._srvListEl, 'bw-tree-exp').map(text);
	assert.ok(heads.some((h) => h.includes(indicators('NL') + ' Netherlands')), JSON.stringify(heads));
	// A group header is one line of text; a code without a flag is named
	// by the country label alone, never by an invented flag.
	const xk = heads.find((h) => /XK|Kosovo/.test(h));
	assert.ok(xk && !xk.includes(indicators('XK')), JSON.stringify(heads));
});

test('a pinned server shows its flag on the trigger', () => {
	const c = serverCtx(RELAYS, 'NL#1');
	c.srvRenderTrigger();
	assert.ok(text(c.srvTrigger).startsWith(indicators('NL') + 'Netherlands, Amsterdam'), text(c.srvTrigger));
	assert.ok(text(c.srvTrigger).endsWith('NL#1'), text(c.srvTrigger));
	const x = serverCtx(RELAYS, 'XK#1');
	x.srvRenderTrigger();
	assert.ok(!text(x.srvTrigger).includes(indicators('XK')));
	assert.ok(text(x.srvTrigger).includes('Pristina') && text(x.srvTrigger).endsWith('XK#1'), text(x.srvTrigger));
});

test('the status card puts the flag before the country of the tunnel', async () => {
	const L = loadView({
		uci: F.uciWith({ locations: [ 'nl' ] }),
		plugins: { 'burrow.provider.acme': F.plugin() },
		rpc: {
			providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2,
				capabilities: F.caps(), rpc: [] } ] },
			instances: { instances: [ { instance: 'main', provider: 'acme', state: 'connected',
				configured: true, enabled: true, gateway: 'NL#1',
				location: { country: 'nl', city: 'nl-amsterdam' } } ] },
			status: { instance: 'main', provider: 'acme', state: 'connected', configured: true,
				enabled: true, gateway: 'NL#1', location: { country: 'nl', city: 'nl-amsterdam' } },
			session_state: { logged_in: true, provider: 'acme',
				expires_at: Math.floor(Date.now() / 1000) + 86400 },
			locations: F.tree([ NETHERLANDS ]),
			servers: { available: true, relays: RELAYS }
		}
	});
	const c = Object.create(L.spec);
	c.render(await c.load());
	await new Promise((r) => setTimeout(r, 0));
	const detail = text(findOneClass(c.stateEl, 'bw-grow'));
	assert.ok(detail.includes(indicators('NL') + ' '), detail);
	assert.ok(detail.indexOf(indicators('NL')) < detail.indexOf('Amsterdam'), detail);
});
