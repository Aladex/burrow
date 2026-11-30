// SPDX-License-Identifier: MIT
// The whole page, loaded and rendered through the harness the way LuCI
// loads it: load() asks rpcd for the providers, the accounts and the
// instances and requires each provider's plugin, render() builds every card
// and section. What the user sees is asserted, so a view that throws,
// renders the wrong account, or loses one of two fails here, not on a
// router.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text, findAllClass, htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

function backend(over) {
	return Object.assign({
		providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2,
			capabilities: F.caps(), rpc: [] } ] },
		instances: { instances: [ { instance: 'main', provider: 'acme', account: 'acme1', state: 'connected',
			configured: true, enabled: true, gateway: 'AC#1' } ] },
		session_state: { logged_in: false, action: 'login', provider: 'acme' },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' }
	}, over || {});
}

async function page(opts) {
	const L = loadView(Object.assign({ uci: F.uciWith({ locations: [ 'nl' ] }) }, opts));
	const ctx = Object.create(L.spec);
	const data = await ctx.load();
	const node = ctx.render(data);
	return { L, ctx, node };
}

test('the page renders the two tabs: the providers, and the state card, the instances and the form', async () => {
	const { node, ctx } = await page({ rpc: backend(), plugins: { 'burrow.provider.acme': F.plugin() } });
	const cards = findAllClass(node, 'bw-prov').filter((n) => n.attrs['data-provider']);
	assert.equal(cards.length, 1);
	assert.match(text(cards[0]), /Acme VPN/);
	assert.match(text(cards[0]), /not signed in/);
	assert.ok(ctx.tabPanels.providers.contains(cards[0]), 'the provider is on the Providers tab');
	assert.ok(ctx.tabPanels.instances.contains(ctx.stateEl) && ctx.tabPanels.instances.contains(ctx.instancesNode));
	assert.match(text(node), /VPN instances/);
	assert.match(text(node), /Connection/);
	assert.match(text(node), /Save and reconnect/);
	assert.deepEqual(htmlAssignments(node), [], 'nothing on the page may go through innerHTML');
});

test('the view hides the form buttons LuCI would otherwise add', () => {
	const { spec } = loadView();
	assert.equal(spec.handleSave, null);
	assert.equal(spec.handleSaveApply, null);
	assert.equal(spec.handleReset, null);
});

test('the plugin is required by the provider id the backend reports', async () => {
	const { ctx } = await page({ rpc: backend(), plugins: { 'burrow.provider.acme': F.plugin() } });
	assert.equal(ctx.providerLabel('acme'), 'Acme VPN');
	assert.ok(ctx.usable('acme'));
});

test('a provider whose plugin is missing is shown with the reason, and cannot be picked', async () => {
	const { ctx, node } = await page({ rpc: backend(), plugins: {} });
	assert.equal(ctx.usable('acme'), false);
	assert.match(text(node), /web interface plugin of this provider is missing/);
	assert.deepEqual(ctx.creatableProviders(), []);
});

test('a plugin written for another contract version is refused', async () => {
	const { ctx, node } = await page({ rpc: backend(),
		plugins: { 'burrow.provider.acme': F.plugin({ contract_version: 1 }) } });
	assert.equal(ctx.usable('acme'), false);
	assert.equal(ctx.prov('acme').pluginProblem, 'version');
	assert.match(text(node), /written for another version of burrow/);
});

test('an account whose provider the backend cannot load says why, and offers Remove', async () => {
	const { node, ctx } = await page({ rpc: backend({
		providers: { providers: [ { id: 'acme', unavailable: true, problems: [ 'capabilities.login is missing' ] } ] },
		accounts: { accounts: [ { id: 'acme1', label: 'Acme VPN', provider: 'acme', available: false,
			reason: 'capabilities.login is missing', held: false, instances: [ 'main' ] } ] } }),
	plugins: { 'burrow.provider.acme': F.plugin() } });
	assert.match(text(node), /cannot be loaded: capabilities\.login is missing/);
	const row = findAllClass(ctx.provListEl, 'bw-prov')[0];
	assert.deepEqual(findAllClass(findAllClass(row, 'bw-prov-act')[0], 'cbi-button').map(text), [ 'Remove' ]);
	assert.equal(ctx.accountUsable('acme1'), false);
	assert.deepEqual(ctx.creatableAccounts(), [], 'an unavailable account was offered for an instance');
});

test('instances of two accounts live side by side, each named with its account', async () => {
	const two = backend({
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] },
			{ id: 'zeta', name: 'Zeta', contract_version: 2, capabilities: F.caps({ login: 'account_number' }), rpc: [] }
		] },
		instances: { instances: [
			{ instance: 'main', provider: 'acme', account: 'acme1', state: 'connected', configured: true, enabled: true },
			{ instance: 'media', provider: 'zeta', account: 'zeta1', state: 'disconnected', configured: true, enabled: true }
		] }
	});
	const uci = F.uciWith({ locations: [ 'nl' ] });
	uci.burrow.zeta1 = { '.type': 'account', provider: 'zeta', label: 'Zeta' };
	uci.burrow.media = { '.type': 'instance', account: 'zeta1' };
	const { node, ctx } = await page({ uci, rpc: two, plugins: {
		'burrow.provider.acme': F.plugin(),
		'burrow.provider.zeta': F.plugin({ id: 'zeta', label: 'Zeta' })
	} });
	const cards = findAllClass(node, 'bw-prov').filter((n) => n.attrs['data-account']);
	assert.deepEqual(cards.map((c) => c.attrs['data-account']), [ 'acme1', 'zeta1' ]);
	const rows = findAllClass(ctx.instancesNode, 'bw-inst-row').map(text);
	assert.match(rows[0], /main.*Acme VPN/);
	assert.match(rows[1], /media.*Zeta/);
});

test('a provider without a sign-in gets a row with no sign-in, and nothing asks for one', async () => {
	const { node, ctx } = await page({ rpc: backend({ providers: { providers: [
		{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: F.caps({ login: 'none' }), rpc: [] } ] } }),
		plugins: { 'burrow.provider.acme': F.plugin() } });
	const rows = findAllClass(node, 'bw-prov').filter((n) => n.attrs['data-provider']);
	assert.equal(rows.length, 1);
	assert.match(text(rows[0]), /no sign-in needed/);
	assert.doesNotMatch(text(rows[0]), /Sign in/);
	assert.equal(findAllClass(ctx.attnEl, 'bw-attn').length, 0);
});

test('with no provider installed the page says what to install, on both tabs', async () => {
	const { ctx } = await page({ uci: { burrow: { main: { '.type': 'instance', account: '' } } },
		rpc: backend({ providers: { providers: [] } }), plugins: {} });
	assert.match(text(ctx.attnEl), /Install one \(burrow-<provider>\)/);
	assert.match(text(ctx.tabPanels.providers), /Nothing added yet, and no provider package is installed/);
	assert.match(text(ctx.tabPanels.providers), /packages named burrow-<name>/);
});

test('with a provider installed and no account added, the tab says so and offers Add account', async () => {
	const { ctx } = await page({ uci: { burrow: { main: { '.type': 'instance', account: '' } } },
		rpc: backend(), plugins: { 'burrow.provider.acme': F.plugin() } });
	assert.equal(text(findAllClass(ctx.provListEl, 'bw-prov-none')[0]), 'Nothing added yet.');
	assert.equal(findAllClass(ctx.provListEl, 'bw-prov').length, 0, 'an installed provider shows as a row of its own');
	assert.equal(text(ctx.addAcctBtn), '+ Add account');
	assert.ok(ctx.tabPanels.providers.contains(ctx.addAcctBtn));
});
