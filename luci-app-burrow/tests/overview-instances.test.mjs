// SPDX-License-Identifier: MIT
// Choosing the account: creating an instance asks for it, from the accounts
// that can actually be used (two of one service among them), and sends it to
// the backend; an instance that has none yet chooses it in the form, and the
// save writes it; with no account added the way to add one is offered
// instead.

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

// The accounts: two of Acme (one signed out), one of Zeta, one of a provider
// without its plugin, one being removed and one whose package is gone.
function accounts() {
	const now = Math.floor(Date.now() / 1000);
	const list = [
		F.account(),
		F.account({ id: 'acme2', label: 'Family', session: { logged_in: false, action: 'login' } }),
		F.account({ id: 'zeta1', provider: 'zeta', label: 'Zeta', provider_name: 'Zeta',
			session: { logged_in: true, expires_at: now + 86400 } }),
		F.account({ id: 'gone1', provider: 'gone', label: 'Gone' }),
		F.account({ id: 'acme3', label: 'Old', held: true }),
		F.account({ id: 'nord1', provider: 'nord', label: 'Nord', available: false, reason: 'not installed' })
	];
	const out = {};
	for (const a of list)
		out[a.id] = a;
	return out;
}

function ctxFor(L, provs, state) {
	const accts = (state && state.accts) || accounts();
	return F.ctxWith(L.spec, Object.assign({
		providers: provs, providerIds: Object.keys(provs), accts, accountIds: Object.keys(accts)
	}, state || {}));
}

function options(sel) {
	return sel.children.filter((c) => c && c.tag === 'option')
		.map((o) => [ o.attrs.value, text(o) ]);
}

test('the add dialog offers every usable account and nothing else', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	ctx.showAddInstanceModal();
	const body = L.modals[0].children;
	const sel = findAllClass(body, 'cbi-input-select')[0];
	const opts = options(sel);
	assert.deepEqual(opts.map((o) => o[0]), [ '', 'acme1', 'zeta1', 'acme2' ],
		'an account being removed, one without its package or without its plugin was offered');
	assert.equal(opts[0][1], 'Choose an account');
	// Each option says the account's state, the Providers tab's words, and
	// the service when the label does not name it.
	assert.match(opts[1][1], /^Acme VPN, signed in, session until /);
	assert.match(opts[2][1], /^Zeta, signed in, session until /);
	assert.equal(opts[3][1], 'Family (Acme VPN), not signed in');
	assert.match(text(body), /Account/);
});

test('with one usable account it is chosen already', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, { acme: F.record() }, { accts: { acme1: F.account() } });
	const sel = ctx.accountSelect('');
	assert.deepEqual(options(sel).map((o) => o[0]), [ 'acme1' ]);
	assert.equal(sel.value, 'acme1');
});

test('creating an instance sends the chosen account', async () => {
	const L = loadView({ uci: F.uciWith(), rpc: {
		create_instance: { ok: true, instance: 'media', account: 'acme2' },
		instances: { instances: [ { instance: 'main', account: 'acme1' }, { instance: 'media', account: 'acme2' } ] },
		status: { instance: 'media', account: 'acme2' },
		session_state: { logged_in: true },
		locations: { available: false }
	} });
	const ctx = ctxFor(L, twoProviders());
	ctx.formNode = El('div', {});
	ctx.updateInstancesTable = () => {};
	ctx.updateStatusBand = () => {};
	const input = El('input', { value: 'media' });
	const err = El('div', {});
	const sel = ctx.accountSelect('acme2');
	await ctx.addInstance(input, err, sel);
	const call = L.rpcCalls.find((c) => c.method === 'create_instance');
	assert.ok(call, 'create_instance was never called');
	assert.deepEqual(call.args, [ 'media', 'acme2' ], 'the second account of a provider was taken for the first');
	assert.equal(text(err), '');
});

test('an instance is not created without an account', async () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'media' }), err, ctx.accountSelect(''));
	assert.equal(L.rpcCalls.filter((c) => c.method === 'create_instance').length, 0);
	assert.match(text(err), /Choose the account/);
});

test('the backend refusing an account is shown in the dialog', async () => {
	for (const [ res, want ] of [
		[ { error: 'Zeta allows 1 device(s) and 1 instance(s) already use them; remove a device or an instance first',
			code: 'device_limit' }, /allows 1 device/ ],
		[ { error: 'the account is being removed', code: 'account_removed' }, /being removed/ ],
		[ 6, /refused the call \(status 6\)/ ]
	]) {
		const L = loadView({ uci: F.uciWith(), rpc: { create_instance: res } });
		const ctx = ctxFor(L, twoProviders());
		const err = El('div', {});
		await ctx.addInstance(El('input', { value: 'media' }), err, ctx.accountSelect('zeta1'));
		assert.match(text(err), want);
		assert.equal(L.modals.filter((m) => m.open).length, 0, 'the dialog was closed on a refusal');
	}
});

// ── a full account, said before it fails ─────────────────────────────────

const tick = () => new Promise((r) => setTimeout(r, 0));
// Zeta limits its devices; its account answers the count its rpc returns.
function limitedProviders() {
	const p = twoProviders();
	p.zeta = F.record({ id: 'zeta', name: 'Zeta', caps: F.caps({ device_limit: 5 }),
		plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) });
	return p;
}
function pick(sel, value) {
	sel.value = value;
	(sel.listeners && sel.listeners.change || []).forEach((fn) => fn({ target: sel }));
}

test('the add dialog says how many of a limited account\'s devices are in use, asked each time it is picked', async () => {
	let used = 3;
	const L = loadView({ uci: F.uciWith(), rpc: { account: (aid) => (aid === 'zeta1'
		? { ok: true, account: { devices_used: used, devices_max: 5 } } : { ok: true, account: {} }) } });
	const ctx = ctxFor(L, limitedProviders());
	ctx.showAddInstanceModal();
	const body = L.modals[0].children;
	const sel = findAllClass(body, 'cbi-input-select')[0];
	const line = findAllClass(body, 'bw-add-devices')[0];
	pick(sel, 'zeta1');
	await tick();
	assert.equal(text(line), '3 of 5 devices in use');
	used = 4;
	pick(sel, 'acme1');
	await tick();
	assert.equal(text(line), '', 'a count for an account whose provider limits nothing');
	pick(sel, 'zeta1');
	await tick();
	assert.equal(text(line), '4 of 5 devices in use', 'the count was not asked again');
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'account').map((c) => c.args[0]), [ 'zeta1', 'zeta1' ]);
	// An answer that comes after another account was picked is dropped.
	pick(sel, 'zeta1');
	pick(sel, 'acme1');
	await tick();
	assert.equal(text(line), '', 'the count of an account no longer picked was shown');
});

test('the dialog reads a provider\'s maximum as the core does: 0 is none, a missing one the declared limit', async () => {
	for (const [ account, want ] of [
		[ { devices_used: 7, devices_max: 0 }, '' ],
		[ { devices_used: 2 }, '2 of 5 devices in use' ],
		[ { devices_used: 2, devices_max: '9' }, '2 of 5 devices in use' ],
		[ { devices_used: 2, devices_max: 8 }, '2 of 8 devices in use' ]
	]) {
		const L = loadView({ uci: F.uciWith(), rpc: { account: { ok: true, account } } });
		const ctx = ctxFor(L, limitedProviders());
		ctx.showAddInstanceModal();
		const body = L.modals[0].children;
		pick(findAllClass(body, 'cbi-input-select')[0], 'zeta1');
		await tick();
		assert.equal(text(findAllClass(body, 'bw-add-devices')[0]), want, JSON.stringify(account));
	}
});

test('a count that cannot be had shows nothing and blocks nothing', async () => {
	const L = loadView({ uci: F.uciWith(), rpc: { account: { ok: false, error: 'offline' },
		create_instance: { ok: true, instance: 'media' } } });
	const ctx = ctxFor(L, limitedProviders());
	ctx.selectInstance = () => Promise.resolve();
	ctx.refreshStatus = () => Promise.resolve();
	ctx.showAddInstanceModal();
	const body = L.modals[0].children;
	const sel = findAllClass(body, 'cbi-input-select')[0];
	pick(sel, 'zeta1');
	await tick();
	assert.equal(text(findAllClass(body, 'bw-add-devices')[0]), '');
	await ctx.addInstance(El('input', { value: 'media' }), El('div', {}), sel);
	assert.equal(L.rpcCalls.filter((c) => c.method === 'create_instance').length, 1);
});

test('a full account\'s refusal names the numbers and leads to the account\'s devices', async () => {
	const L = loadView({ uci: F.uciWith(), rpc: { create_instance: {
		error: '5 of 5 devices are in use on this Zeta account; remove a device or an instance first',
		code: 'device_limit', devices: { used: 5, max: 5, source: 'provider' } } } });
	const ctx = ctxFor(L, limitedProviders());
	let opened = null;
	ctx.openAccount = (aid) => { opened = aid; };
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'media' }), err, ctx.accountSelect('zeta1'));
	assert.match(text(err), /5 of 5 devices are in use/);
	const lead = findAllClass(err, 'cbi-button')[0];
	assert.ok(lead, 'no way to the account\'s devices');
	assert.equal(text(lead), 'Devices of Zeta');
	lead.attrs.click({ preventDefault() {} });
	assert.equal(opened, 'zeta1');
});

test('with no account added the dialog offers to add one, and adds no instance', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders(), { accts: {} });
	let opened = 0;
	ctx.showAddAccountModal = () => { opened++; };
	ctx.showTab = (t) => { ctx.shown = t; };
	ctx.showAddInstanceModal();
	const body = L.modals[0].children;
	assert.equal(findAllClass(body, 'cbi-input-select').length, 0);
	assert.match(text(body), /Add a provider account first\./);
	const add = findAllClass(body, 'cbi-button-add')[0];
	assert.equal(text(add), 'Add account');
	const go = findAllClass(body, 'cbi-button-action')[0];
	assert.equal(go.attrs.disabled, true, 'Add instance stays usable without an account');
	add.attrs.click({ preventDefault() {} });
	assert.equal(opened, 1);
	assert.equal(ctx.shown, 'providers', 'the account is added where accounts are');
});

test('without any provider package it says so instead', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, {}, { accts: {} });
	ctx.showAddInstanceModal();
	assert.match(text(L.modals[0].children), /No provider package is installed/);
	assert.equal(findAllClass(L.modals[0].children, 'cbi-button-add').length, 0);
});

test('an instance without an account chooses one in the form, and the save writes it', async () => {
	const L = loadView({ uci: { burrow: { acme1: { '.type': 'account', provider: 'acme', label: 'Acme VPN' },
		acme2: { '.type': 'account', provider: 'acme', label: 'Family' },
		main: { '.type': 'instance', account: '' } } },
	rpc: { locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true } } });
	const ctx = ctxFor(L, twoProviders(), { status: {}, locations: {}, locationsFor: null });
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();
	assert.ok(ctx.accountSel, 'no account choice on an instance without one');
	assert.equal(ctx.accountSel.value, '', 'an account was chosen for the user among several');
	assert.equal(ctx.poolChips, null, 'locations before an account is chosen');
	await ctx.onAccountChoice('acme2');
	assert.equal(ctx.accountId(), 'acme2');
	assert.equal(ctx.providerId(), 'acme');
	assert.ok(ctx.poolChips, 'the locations appear once the account is chosen');
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'locations').map((c) => c.args[0]), [ 'acme2' ],
		'the locations are the account\'s, as its plan sees them');
	assert.equal(L.rpcCalls.filter((c) => c.method === 'set_instance_account').length, 0,
		'an instance without an account was moved instead of given one');
	ctx.poolSetWhole('nl');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.account, 'acme2');
});

test('an instance whose account is gone chooses another in the form too', () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: 'acme9' } } } });
	const ctx = ctxFor(L, twoProviders(), { status: {} });
	assert.equal(ctx.boundAccount(), '');
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();
	assert.ok(ctx.accountSel);
	assert.match(ctx.saveProblem(), /Choose the account/);
});

test('a save is refused while the instance has no account', () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: '' } } } });
	const ctx = ctxFor(L, twoProviders(), { status: {} });
	assert.match(ctx.saveProblem(), /Choose the account/);
});

test('an instance with an account shows it chosen in the select, and the save leaves it alone', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = ctxFor(L, twoProviders());
	const row = ctx.buildAccountRow();
	assert.ok(ctx.accountSel);
	assert.equal(ctx.accountSel.value, 'acme1');
	assert.deepEqual(options(ctx.accountSel).map((o) => o[0]), [ 'acme1', 'zeta1', 'acme2' ],
		'a bound instance is offered "Choose an account"');
	assert.match(text(row), /Choosing another shows what changes before anything does/);
	L.uciData.burrow.main.account = 'acme1';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.account, 'acme1');
});

test('an instance on an account that cannot be used still shows that account', () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: 'nord1' } } } });
	const ctx = ctxFor(L, twoProviders(), { status: {} });
	const row = ctx.buildAccountRow();
	assert.equal(ctx.accountSel.value, 'nord1');
	assert.deepEqual(options(ctx.accountSel).map((o) => o[0]), [ 'nord1', 'acme1', 'zeta1', 'acme2' ]);
	assert.match(text(row), /cannot be used from this page/);
});
