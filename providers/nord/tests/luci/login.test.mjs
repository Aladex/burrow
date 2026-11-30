// SPDX-License-Identifier: MIT
// The NordVPN token sign-in, relayed through the real page: exactly one
// payload `{ token }` reaches rpcd `login`; a token of the wrong shape is
// refused in the browser and costs no pause; the provider's refusal is shown
// and paced; a rate limit with Retry-After holds the button for that long;
// the token itself is never echoed on the page.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { nordPage } from './page.mjs';

const TOKEN = 'ab'.repeat(32);

async function dialog(loginAnswer) {
	const r = await nordPage({ session: { logged_in: false, action: 'login' },
		rpc: { login: loginAnswer } });
	r.ctx.showLoginModal('nord1', '');
	return r;
}

function logins(L) {
	return L.rpcCalls.filter((c) => c.method === 'login');
}

function typeToken(ctx, v) {
	ctx.accountPlugin('nord1').tokenEl.value = v;
}

test('a token is relayed as { token } and signs in', async () => {
	const { L, ctx } = await dialog({ ok: true });
	typeToken(ctx, '  ' + TOKEN + '\n');
	await ctx.submitLogin();
	assert.deepEqual(logins(L).map((c) => c.args), [ [ 'nord1', { token: TOKEN } ] ]);
	assert.equal(L.modals[0].open, false, 'the dialog stayed open after a sign-in');
	assert.ok(ctx._notices.some((n) => /Signed in to NordVPN/.test(n.text)));
	assert.equal(ctx.loginRec('nord1').inFlight, 0);
});

test('a token of the wrong shape never leaves the browser, and costs no pause', async () => {
	for (const bad of [ '', 'abc', TOKEN.slice(1), TOKEN + 'a', 'zz'.repeat(32) ]) {
		const { L, ctx } = await dialog({ ok: true });
		typeToken(ctx, bad);
		await ctx.submitLogin();
		assert.equal(logins(L).length, 0, 'relayed a malformed token: ' + JSON.stringify(bad));
		assert.match(text(ctx.loginErr), /64-character hexadecimal access token/);
		assert.equal(ctx.loginBtn.disabled, false, 'a local refusal held the button');
	}
});

test('a token the provider refuses is shown and paced', async () => {
	const { ctx } = await dialog({ ok: false, error: 'NordVPN refused the access token (HTTP 401)', code: 'bad_credentials' });
	typeToken(ctx, TOKEN);
	const before = Date.now();
	await ctx.submitLogin();
	assert.match(text(ctx.loginErr), /refused the access token/);
	assert.equal(ctx.loginBtn.disabled, true);
	const until = ctx.loginRec('nord1').cooldownUntil;
	assert.ok(until >= before + 4000 && until <= Date.now() + 5000, 'not the usual pause: ' + (until - before));
	assert.equal(ctx.loginRec('nord1').step, '', 'a refused token moved the dialog on');
});

test('a rate limit holds the button for as long as NordVPN asked', async () => {
	const { ctx } = await dialog({ ok: false, error: 'too many requests', code: 'rate_limited', retry_after: 120 });
	typeToken(ctx, TOKEN);
	const before = Date.now();
	await ctx.submitLogin();
	const until = ctx.loginRec('nord1').cooldownUntil;
	assert.ok(until >= before + 120000 && until <= Date.now() + 120000,
		'the pause did not follow Retry-After: ' + (until - before));
	assert.match(text(ctx.loginBtn), /Try again in 1[12][0-9]s/);
	clearTimeout(ctx.loginCooldownTimer);
});

test('a transport failure is reported and the attempt ends', async () => {
	const { ctx } = await dialog(() => Promise.reject(new Error('XHR timed out')));
	typeToken(ctx, TOKEN);
	await ctx.submitLogin();
	assert.match(text(ctx.loginErr), /XHR timed out/);
	assert.equal(ctx.loginRec('nord1').inFlight, 0);
	clearTimeout(ctx.loginCooldownTimer);
});

test('the token is never echoed on the page', async () => {
	const { ctx, page } = await dialog({ ok: false, error: 'refused', code: 'bad_credentials' });
	typeToken(ctx, TOKEN);
	await ctx.submitLogin();
	clearTimeout(ctx.loginCooldownTimer);
	assert.ok(!text(page).includes(TOKEN));
	assert.ok(!text(ctx.loginBody).includes(TOKEN));
	assert.ok(!ctx._notices.some((n) => n.text.includes(TOKEN)));
	assert.equal(ctx.accountPlugin('nord1').tokenEl.attrs.type, 'password', 'the token field is not masked');
});
