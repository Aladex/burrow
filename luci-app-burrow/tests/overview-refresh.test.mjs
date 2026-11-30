// SPDX-License-Identifier: MIT
// Refreshing a provider's server list. The page starts the worker and
// follows rpcd `refresh_status` until the worker reports back. The status
// file outlives a run, so the one left by the previous refresh says "done"
// before the new worker has written anything: taken at its word, the page
// would announce the old list as the new one and never see the new run's
// outcome. It is told apart by its `updated_at`, read before the start.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

const ISO = (offsetS) => new Date(Date.now() + offsetS * 1000).toISOString();

// The poll waits between reads; here every wait is over at once.
function withInstantTimers(fn) {
	const real = globalThis.setTimeout;
	globalThis.setTimeout = (cb) => { Promise.resolve().then(cb); return 0; };
	return Promise.resolve().then(fn).finally(() => { globalThis.setTimeout = real; });
}

function view(statuses, over) {
	let i = 0;
	const L = loadView({ uci: F.uciWith(), rpc: Object.assign({
		refresh_status: () => statuses[Math.min(i++, statuses.length - 1)],
		refresh_locations: { started: true },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ])
	}, over || {}) });
	const ctx = F.ctxWith(L.spec);
	return { L, ctx };
}

function order(L) {
	return L.rpcCalls.map((c) => c.method).filter((m) =>
		m === 'refresh_status' || m === 'refresh_locations' || m === 'locations');
}

test('an earlier finished refresh is not taken for the one just started', async () => {
	const before = ISO(-600);
	const { L, ctx } = view([
		{ state: 'done', updated_at: before },          // read before the start
		{ state: 'done', updated_at: before },          // the worker has not written yet
		{ state: 'running', updated_at: ISO(0) },
		{ state: 'done', updated_at: ISO(1), gateways: 3 }
	]);
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	assert.deepEqual(order(L), [ 'refresh_status', 'refresh_locations',
		'refresh_status', 'refresh_status', 'refresh_status', 'locations' ],
		'the list was reloaded before this refresh had finished');
	assert.ok(ctx._notices.some((n) => /Server list updated/.test(n.text)));
});

test('a refresh that fails says why, and does not announce a new list', async () => {
	const before = ISO(-600);
	const { L, ctx } = view([
		{ state: 'done', updated_at: before },
		{ state: 'done', updated_at: before },
		{ state: 'error', updated_at: ISO(0), error: 'the provider returned no usable server' }
	]);
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	assert.equal(order(L).filter((m) => m === 'locations').length, 0);
	assert.ok(ctx._notices.some((n) => n.kind === 'warning' &&
		/could not be updated: the provider returned no usable server/.test(n.text)));
	assert.ok(!ctx._notices.some((n) => /Server list updated/.test(n.text)));
});

test('a first refresh, with no status left by an earlier one, is followed too', async () => {
	const { L, ctx } = view([
		{ state: 'idle' },
		{ state: 'running', updated_at: ISO(0) },
		{ state: 'done', updated_at: ISO(1) }
	]);
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	assert.equal(order(L).filter((m) => m === 'locations').length, 1);
	assert.ok(ctx._notices.some((n) => /Server list updated/.test(n.text)));
});

test('a refresh the backend refuses is said, and nothing is polled', async () => {
	const { L, ctx } = view([ { state: 'idle' } ],
		{ refresh_locations: { error: 'not logged in', code: 'not_logged_in' } });
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	assert.deepEqual(order(L), [ 'refresh_status', 'refresh_locations' ]);
	assert.ok(ctx._notices.some((n) => n.kind === 'warning' && /not logged in/.test(n.text)));
});

test('a refresh that never reports back gives up and says so', async () => {
	const before = ISO(-600);
	const { ctx } = view([ { state: 'done', updated_at: before } ]);
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	assert.ok(ctx._notices.some((n) => /did not arrive in time/.test(n.text)));
});

test('a refresh queued behind another list says it waits, then follows the download', async () => {
	const before = ISO(-600);
	const { L, ctx } = view([
		{ state: 'done', updated_at: before },
		{ state: 'queued', updated_at: ISO(0) },
		{ state: 'queued', updated_at: ISO(0) },
		{ state: 'running', updated_at: ISO(0) },
		{ state: 'done', updated_at: ISO(1) }
	]);
	await withInstantTimers(() => ctx.handleRefreshLocations('acme1'));
	const said = ctx._notices.map((n) => n.text);
	assert.equal(said.filter((t) => /^Waiting for another list: the server list of Acme VPN downloads after it\.$/.test(t)).length, 1,
		'the wait in the queue was not said, or said on every poll');
	assert.ok(said.indexOf('Downloading the server list of Acme VPN…', said.findIndex((t) => /Waiting/.test(t))) > 0,
		'the download was not said once it started');
	assert.ok(said.some((t) => /Server list updated/.test(t)));
	assert.ok(L.rpcCalls.filter((c) => /refresh/.test(c.method)).every((c) => c.args[0] === 'acme1'),
		'the refresh was not the account\'s');
});

test('a refresh of an account removed meanwhile stops following it', async () => {
	const before = ISO(-600);
	const { L, ctx } = view([ { state: 'done', updated_at: before }, { state: 'running', updated_at: ISO(0) } ]);
	const run = withInstantTimers(() => {
		const p = ctx.handleRefreshLocations('acme1');
		ctx.accts = {};
		ctx.accountIds = [];
		return p;
	});
	await run;
	assert.equal(L.rpcCalls.filter((c) => c.method === 'locations').length, 0);
	assert.ok(!ctx._notices.some((n) => /did not arrive in time|Server list updated/.test(n.text)));
});
