// SPDX-License-Identifier: MIT
// The day an account's session ends, on its row: a date of another year
// says its year, one of this year keeps the short day and month.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const DAY = 86400;
const NOW = Math.floor(Date.now() / 1000);

async function rowFor(expires) {
	const L = loadView({ uci: { burrow: { acme1: { '.type': 'account', provider: 'acme', label: 'Acme' } } },
		plugins: { 'burrow.provider.acme': F.plugin() },
		rpc: {
			providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] } ] },
			instances: { instances: [] },
			session_state: { logged_in: true, expires_at: expires },
			account: { ok: false, error: 'no' }
		} });
	const ctx = Object.create(L.spec);
	ctx.bindOutsideClose = () => {};
	ctx.render(await ctx.load());
	return ctx.accountStatus('acme1').short;
}

// The year as the reader's locale writes it in a date.
function yearOf(epoch) {
	return String(new Date(epoch * 1000).getFullYear());
}

test('a session that ends in another year says the year', async () => {
	for (const at of [ NOW + 3 * 365 * DAY, NOW + 800 * DAY ]) {
		const short = await rowFor(at);
		assert.match(short, /^signed in, session until /);
		assert.ok(short.includes(yearOf(at)), 'no year in "' + short + '"');
	}
});

test('a session that ends this year keeps the day and month alone', async () => {
	// Any end of the current year that is still ahead; on the last day of
	// the year the next hour may already be next year's, then it says so.
	for (const at of [ NOW + 3600, NOW + 2 * DAY, NOW + 20 * DAY ]) {
		const short = await rowFor(at);
		const sameYear = yearOf(at) === yearOf(NOW);
		assert.equal(short.includes(yearOf(at)), !sameYear, short);
	}
});
