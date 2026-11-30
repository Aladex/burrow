// SPDX-License-Identifier: MIT
// Choosing the provider: creating an instance asks for it, from the
// providers that can actually be used, and sends it to the backend; an
// instance that has none yet (a fresh install's 'main') chooses it in the
// form, and the save writes it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, text, findAllClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

function twoProviders() {
	return {
		acme: F.record(),
		zeta: F.record({ id: 'zeta', name: 'Zeta', plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) }),
		gone: F.record({ id: 'gone', name: 'Gone', plugin: null, pluginProblem: 'missing' })
	};
}

function ctxFor(L, provs, state) {
	return F.ctxWith(L.spec, Object.assign({
		providers: provs, providerIds: Object.keys(provs)
	}, state || {}));
}

function options(sel) {
	return sel.children.filter((c) => c && c.tag === 'option')
		.map((o) => [ o.attrs.value, text(o) ]);
}

test('the add dialog offers every usable provider and nothing else', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	ctx.showAddInstanceModal();
	const body = L.modals[0].children;
	const sel = findAllClass(body, 'cbi-input-select')[0];
	const opts = options(sel);
	assert.deepEqual(opts.map((o) => o[0]), [ '', 'acme', 'zeta' ]);
	assert.equal(opts[0][1], 'Choose a provider');
	// Each option says the provider's state, the Providers tab's words.
	assert.match(opts[1][1], /^Acme VPN, signed in, session until /);
	assert.match(opts[2][1], /^Zeta, signed in, session until /);
	assert.match(text(body), /Provider/);
});

test('with one usable provider it is chosen already', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, { acme: F.record() });
	const sel = ctx.providerSelect('');
	assert.deepEqual(options(sel).map((o) => o[0]), [ 'acme' ]);
	assert.equal(sel.value, 'acme');
});

test('creating an instance sends the chosen provider', async () => {
	const L = loadView({ uci: F.uciWith(), rpc: {
		create_instance: { ok: true, instance: 'media', provider: 'zeta' },
		instances: { instances: [ { instance: 'main', provider: 'acme' }, { instance: 'media', provider: 'zeta' } ] },
		status: { instance: 'media', provider: 'zeta' },
		session_state: { logged_in: true },
		locations: { available: false }
	} });
	const ctx = ctxFor(L, twoProviders());
	ctx.formNode = El('div', {});
	ctx.updateInstancesTable = () => {};
	ctx.updateStatusBand = () => {};
	const input = El('input', { value: 'media' });
	const err = El('div', {});
	const sel = ctx.providerSelect('zeta');
	await ctx.addInstance(input, err, sel);
	const call = L.rpcCalls.find((c) => c.method === 'create_instance');
	assert.ok(call, 'create_instance was never called');
	assert.deepEqual(call.args, [ 'media', 'zeta' ]);
	assert.equal(text(err), '');
});

test('an instance is not created without a provider', async () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'media' }), err, ctx.providerSelect(''));
	assert.equal(L.rpcCalls.filter((c) => c.method === 'create_instance').length, 0);
	assert.match(text(err), /Choose the provider/);
});

test('the backend refusing a provider is shown in the dialog', async () => {
	const L = loadView({ uci: F.uciWith(), rpc: {
		create_instance: { error: 'Zeta allows 1 device(s) and 1 instance(s) already use them; remove a device or an instance first', code: 'device_limit' }
	} });
	const ctx = ctxFor(L, twoProviders());
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'media' }), err, ctx.providerSelect('zeta'));
	assert.match(text(err), /allows 1 device/);
});

test('an instance without a provider chooses one in the form, and the save writes it', async () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', provider: '' } } },
		rpc: { locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
			servers: { relays: [], available: true } } });
	const ctx = ctxFor(L, twoProviders(), { status: {}, locations: {}, locationsFor: null });
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();
	assert.ok(ctx.providerSel, 'no provider choice on an instance without one');
	assert.equal(ctx.poolChips, null, 'locations before a provider is chosen');
	await ctx.onProviderPick('acme');
	assert.equal(ctx.providerId(), 'acme');
	assert.ok(ctx.poolChips, 'the locations appear once the provider is chosen');
	ctx.poolSetWhole('nl');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.provider, 'acme');
});

test('a save is refused while the instance has no provider', () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', provider: '' } } } });
	const ctx = ctxFor(L, twoProviders(), { status: {} });
	assert.match(ctx.saveProblem(), /Choose the provider/);
});

test('an instance with a provider shows it, and offers no choice', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	const row = ctx.buildProviderRow();
	assert.equal(ctx.providerSel, null);
	assert.match(text(row), /Acme VPN/);
});
