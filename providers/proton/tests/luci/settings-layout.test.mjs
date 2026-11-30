// SPDX-License-Identifier: MIT
// How the Proton client version setting sits in the Proton row's detail:
// behind a disclosure that names the value in force, in one select-and-button
// row that cannot wrap, with one sentence of help. The plugin renders it;
// the app places it on the card and owns the row's stylesheet.
//
// Run: node --test providers/proton/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, makeCtx, text, findOneClass, findAllClass, El }
	from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/proton.js');

const DAY = 24 * 60 * 60 * 1000;
const inDays = (n) => Math.floor((Date.now() + n * DAY) / 1000);

// The capabilities the Proton module declares, as rpcd `providers` hands
// them to the page: the option's pattern travels as its source text.
const CAPS = {
	login: 'browser_srp',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true },
		{ id: 'secure_core', entry: 'fixed', ipv6: false },
		{ id: 'tor', entry: 'none', ipv6: false } ],
	ipv6: 'per_server', dns: [ { id: 'standard', v4: [ '10.2.0.1' ] } ],
	device_limit: null, key_source: 'provider', servers_need_login: true,
	features: [ 'p2p', 'streaming', 'free' ],
	options: [ { name: 'app_version', scope: 'account', type: 'string', default: '',
		pattern: '/^linux-vpn-[a-z0-9-]+@[0-9]+\\.[0-9]+\\.[0-9]+$/' } ]
};

// The Proton row on the Providers tab, rendered with the real plugin. `builtin` is what
// the plugin's local `app_version` call answers, or nothing.
function card(opts) {
	opts = opts || {};
	const view = loadView({
		uci: opts.uci || { burrow: { proton1: { '.type': 'account', provider: 'proton', label: 'Proton VPN' },
			main: { '.type': 'instance', account: 'proton1' } } },
		rpc: { provider_rpc: (provider, method) => (method === 'app_version' && opts.builtin)
			? { ok: true, builtin: opts.builtin, configured: opts.builtin } : null }
	});
	const plugin = view.loadPlugin(PLUGIN);
	const rec = { id: 'proton', name: 'Proton VPN', caps: CAPS, rpc: [], contract_version: 2,
		unavailable: false, problems: [], plugin, pluginProblem: null,
		session: { logged_in: true, expires_at: inDays(26) } };
	const ctx = makeCtx(view.spec, { providers: { proton: rec }, providerIds: [ 'proton' ], accts: { proton1: { id: 'proton1', label: 'Proton VPN', provider: 'proton', available: true, held: false,
			instances: [ 'main' ], session: rec.session } }, accountIds: [ 'proton1' ],
		formAccount: '', status: { provider: 'proton', account: 'proton1' }, refs: {} });
	ctx.provListEl = El('div', { class: 'bw-accounts' });
	ctx.renderBand();
	return { ctx, plugin: ctx.accountPlugin('proton1'), card: ctx._provRows.proton1.wrap, src: view.src };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test('the client version sits under a disclosure that names the current value', () => {
	const { card: c } = card();
	const sum = findOneClass(c, 'bw-more-summary');
	assert.ok(sum, 'the client version must be behind a summary, not standing open');
	assert.match(text(sum), /Client version/);
	assert.match(text(sum), /[Bb]uilt into the package/,
		'the summary must say which version is in force without being opened');
});

test('the summary names the built-in version once the router says it', async () => {
	const { card: c } = card({ builtin: 'linux-vpn-gtk@4.19.1' });
	await tick();
	assert.match(text(findOneClass(c, 'bw-more-summary')), /linux-vpn-gtk@4\.19\.1/,
		'the built-in version is known from a local call and should be named');
});

test('the disclosure summary follows a configured override', () => {
	const { card: c } = card({ uci: { burrow: {
		proton1: { '.type': 'account', provider: 'proton', label: 'Proton VPN', proton_app_version: 'linux-vpn-gtk@4.18.1' },
		main: { '.type': 'instance', account: 'proton1' } } } });
	assert.match(text(findOneClass(c, 'bw-more-summary')),
		/linux-vpn-gtk@4\.18\.1/,
		'an override in force must be visible without opening the disclosure');
});

test('the built-in option names what it is instead of calling itself recommended', () => {
	const { plugin } = card();
	const opt = plugin.appVerSel.children[0];
	assert.match(text(opt), /^Built into the package/);
	assert.ok(!/recommended/i.test(text(opt)),
		'"recommended" says nothing the user can act on');
});

test('the version row is the grid row, so the select shrinks and the button cannot wrap', () => {
	const { card: c, src } = card();
	const row = findOneClass(c, 'bw-verrow');
	assert.ok(row, 'the select and its button must share an explicit grid row');
	assert.equal(row.children.filter((k) => k && k.tag).map((k) => k.tag).join(','), 'select,button');
	assert.ok(!findAllClass(c, 'bw-inline').length,
		'.bw-inline is flex-wrap, the very thing that broke this row onto two lines');
	assert.ok(src.includes('.bw-verrow{display:grid;grid-template-columns:minmax(0,1fr) auto;'),
		'the app stylesheet must carry the grid the row relies on');
});

test('the client-version help is one sentence, not five lines', () => {
	const { plugin } = card();
	const help = plugin.CLIENT_VERSION_HELP;
	assert.ok(help.length < 200,
		'the note was 570 characters of permanent furniture; got ' + help.length);
	assert.ok(help.includes('5003'),
		'the one code this control actually fixes still has to be named');
});
