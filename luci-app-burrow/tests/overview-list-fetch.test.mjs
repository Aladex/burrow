// SPDX-License-Identifier: MIT
// An account whose provider has no server list on the router yet: the
// instance form fetches the list the way Update server list does, says it
// is loading, and fills the location picker when the list arrives; a failure
// is said in words. Once per account and page.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const settle = async () => {
	for (let i = 0; i < 20; i++)
		await new Promise((r) => setImmediate(r));
};
const TREE = F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]);
const MISSING = { available: false, state: 'missing', provider: 'acme', fetch: null };

afterEach(() => mock.timers.reset());

// main on acme1; `opts.missing` accounts have no list until it is fetched.
async function page(opts) {
	opts = opts || {};
	const have = { acme1: !opts.missing, acme2: true };
	const asked = [];
	let updated = null;
	const uci = { burrow: {
		acme1: { '.type': 'account', provider: 'acme', label: 'Work' },
		acme2: { '.type': 'account', provider: 'acme', label: 'Family' },
		main: { '.type': 'instance', account: opts.on || 'acme1', enabled: '1', locations: [ 'nl' ] },
		globals: { '.type': 'globals' }
	} };
	const L = loadView({ uci, plugins: { 'burrow.provider.acme': F.plugin() }, rpc: Object.assign({
		providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2,
			capabilities: F.caps({ servers_need_login: opts.needLogin === true }), rpc: [] } ] },
		instances: () => ({ instances: [ { instance: 'main', provider: 'acme', account: uci.burrow.main.account,
			configured: true, enabled: true, state: 'connected' } ] }),
		status: () => ({ instance: 'main', provider: 'acme', account: uci.burrow.main.account, configured: true,
			enabled: true, state: 'connected' }),
		session_state: opts.session || { logged_in: true },
		locations: (aid) => have[aid] ? TREE : MISSING,
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' },
		refresh_status: () => ({ state: updated ? 'done' : 'running', updated_at: updated }),
		refresh_locations: (aid) => {
			asked.push(aid);
			if (opts.refused)
				return { error: opts.refused };
			// The list arrives with the next look at the status.
			setTimeout(() => { have[aid] = true; updated = 'now'; }, 0);
			return { ok: true, started: true };
		}
	}, opts.rpc || {}) });
	L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(L.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	ctx.render(await ctx.load());
	await settle();
	return { L, ctx, asked, uci };
}

const advance = async (ms) => {
	mock.timers.tick(ms);
	await settle();
};

test('a form whose account has no list fetches it, says it is loading, and fills the picker', async () => {
	const r = await page({ missing: true });
	assert.deepEqual(r.asked, [ 'acme1' ], 'the list was not fetched');
	assert.match(text(r.ctx.poolNote), /Loading the server list of Work \(Acme VPN\)…/);
	assert.equal(r.ctx.poolTrigger.disabled, true);
	await advance(2000);
	await advance(2000);
	assert.equal(r.ctx.locations.available, true, 'the list did not reach the form');
	assert.equal(r.ctx.poolTrigger.disabled, false, 'the picker stays closed');
	assert.doesNotMatch(text(r.ctx.poolNote), /Loading|not loaded/);
});

test('moving an instance to an account without a list fetches that account\'s list', async () => {
	const r = await page({ on: 'acme2', rpc: { locations: (aid) => (aid === 'acme2') ? TREE : MISSING } });
	assert.deepEqual(r.asked, []);
	r.uci.burrow.main.account = 'acme1';
	r.ctx.formAccount = '';
	await r.ctx.ensureLocations();
	await settle();
	assert.deepEqual(r.asked, [ 'acme1' ]);
});

test('the list is fetched once per account, however often the form asks', async () => {
	const r = await page({ missing: true, refused: 'the provider is busy' });
	r.ctx.locationsFor = null;
	await r.ctx.ensureLocations();
	r.ctx.locationsFor = null;
	await r.ctx.ensureLocations();
	await settle();
	assert.deepEqual(r.asked, [ 'acme1' ]);
});

test('a fetch the router refuses is said in its words, and the form says how to try again', async () => {
	const r = await page({ missing: true, refused: 'the server list cannot be downloaded now' });
	await settle();
	assert.ok(r.ctx._notices.some((n) => /the server list cannot be downloaded now/.test(n.text)), JSON.stringify(r.ctx._notices));
	assert.match(text(r.ctx.poolNote), /Update server list/);
});

test('an account with a list fetches nothing', async () => {
	const r = await page();
	assert.deepEqual(r.asked, []);
	assert.equal(r.ctx.locations.available, true);
});

test('a provider that lists servers only for a signed-in account waits for the sign-in', async () => {
	const r = await page({ missing: true, needLogin: true, session: { logged_in: false, action: 'login' } });
	assert.deepEqual(r.asked, []);
	mock.timers.reset();
	const s = await page({ missing: true, needLogin: true });
	assert.deepEqual(s.asked, [ 'acme1' ], 'a signed-in account of such a provider was not fetched');
});

test('a download the router refuses with a status number is said at once, and nothing is waited for', async () => {
	let looks = 0;
	const r = await page({ missing: true, rpc: { refresh_locations: () => 6,
		refresh_status: () => { looks++; return { state: 'running', updated_at: null }; } } });
	assert.ok(r.ctx._notices.some((n) => n.kind === 'warning' &&
		/The server list could not be updated: the router refused the call \(status 6\)/.test(n.text)), JSON.stringify(r.ctx._notices));
	assert.ok(!r.ctx._notices.some((n) => /Downloading/.test(n.text)), 'a refused download is said as running');
	const before = looks;
	for (let i = 0; i < 70; i++)
		await advance(2000);
	assert.equal(looks, before, 'the status was polled after a refused download');
	assert.match(text(r.ctx.poolNote), /Update server list/);
});

test('Update server list refused with a status number says so at once, too', async () => {
	let looks = 0;
	const r = await page({ rpc: { refresh_locations: () => 6,
		refresh_status: () => { looks++; return { state: 'running', updated_at: null }; } } });
	await r.ctx.handleRefreshLocations('acme1');
	await settle();
	assert.ok(r.ctx._notices.some((n) => /refused the call \(status 6\)/.test(n.text)), JSON.stringify(r.ctx._notices));
	const before = looks;
	await advance(10000);
	assert.equal(looks, before);
});

test('a "missing" answer that a newer list overtook fetches nothing', async () => {
	// The form's read of the list is on its way when a newer read (a sign-in,
	// Update server list) brings the account's list; then the old read
	// answers "missing".
	let hold = null, release = null;
	const r = await page({ rpc: { locations: () => hold || TREE } });
	hold = new Promise((res) => { release = res; });
	r.ctx.locationsFor = null;
	const running = r.ctx.ensureLocations();
	await settle();
	const newer = r.ctx.locRequest('acme1');
	assert.equal(r.ctx.locAccept(newer, TREE), true);
	release(MISSING);
	await running;
	await settle();
	assert.deepEqual(r.asked, [], 'a list the form already has was fetched again');
	assert.equal(r.ctx.locations.available, true);
});
