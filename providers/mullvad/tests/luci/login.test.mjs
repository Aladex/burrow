// SPDX-License-Identifier: MIT
// The Mullvad account-number sign-in, relayed through the real page:
// exactly one payload `{ account_number }` (digits only) reaches rpcd
// `login`; a number of the wrong shape is refused in the browser and costs
// no pause; Mullvad's refusal is shown and paced; a rate limit with
// Retry-After holds the button for that long; the number is never echoed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { mullvadPage } from './page.mjs';

const NUMBER = '7362918450627319';

async function dialog(loginAnswer) {
	const r = await mullvadPage({ session: { logged_in: false, action: 'login' }, rpc: { login: loginAnswer } });
	r.ctx.showLoginModal('mullvad1', '');
	return r;
}

function logins(L) {
	return L.rpcCalls.filter((c) => c.method === 'login');
}

function typeNumber(ctx, v) {
	ctx.accountPlugin('mullvad1').numberEl.value = v;
}

test('the number is relayed as { account_number }, digits only, and signs in', async () => {
	const { L, ctx } = await dialog({ ok: true });
	typeNumber(ctx, '7362 9184-5062 7319');
	await ctx.submitLogin();
	assert.deepEqual(logins(L).map((c) => c.args), [ [ 'mullvad1', { account_number: NUMBER } ] ]);
	assert.equal(L.modals[0].open, false);
	assert.ok(ctx._notices.some((n) => /Signed in to Mullvad VPN/.test(n.text)));
});

test('a number of the wrong shape never leaves the browser, and costs no pause', async () => {
	for (const bad of [ '', '1234', NUMBER + '0', NUMBER.slice(1) + 'a', 'abcd efgh ijkl mnop' ]) {
		const { L, ctx } = await dialog({ ok: true });
		typeNumber(ctx, bad);
		await ctx.submitLogin();
		assert.equal(logins(L).length, 0, 'relayed ' + JSON.stringify(bad));
		assert.match(text(ctx.loginErr), /16-digit account number/);
		assert.equal(ctx.loginBtn.disabled, false);
	}
});

test('a number Mullvad does not know is shown and paced', async () => {
	const { ctx } = await dialog({ ok: false, error: 'Mullvad does not know this account number (Bad account number)',
		code: 'bad_credentials' });
	typeNumber(ctx, NUMBER);
	const before = Date.now();
	await ctx.submitLogin();
	assert.match(text(ctx.loginErr), /does not know this account number/);
	const until = ctx.loginRec('mullvad1').cooldownUntil;
	assert.ok(until >= before + 4000 && until <= Date.now() + 5000);
	clearTimeout(ctx.loginCooldownTimer);
});

test('a rate limit holds the button for as long as Mullvad asked', async () => {
	const { ctx } = await dialog({ ok: false, error: 'rate limited', code: 'rate_limited', retry_after: 90 });
	typeNumber(ctx, NUMBER);
	const before = Date.now();
	await ctx.submitLogin();
	const until = ctx.loginRec('mullvad1').cooldownUntil;
	assert.ok(until >= before + 90000 && until <= Date.now() + 90000, 'pause ' + (until - before));
	clearTimeout(ctx.loginCooldownTimer);
});

test('the number is masked and never echoed on the page', async () => {
	const { ctx, page } = await dialog({ ok: false, error: 'refused', code: 'bad_credentials' });
	typeNumber(ctx, NUMBER);
	await ctx.submitLogin();
	clearTimeout(ctx.loginCooldownTimer);
	assert.equal(ctx.accountPlugin('mullvad1').numberEl.attrs.type, 'password');
	assert.ok(!text(page).includes(NUMBER));
	assert.ok(!text(ctx.loginBody).includes(NUMBER));
	assert.ok(!ctx._notices.some((n) => n.text.includes(NUMBER)));
});
