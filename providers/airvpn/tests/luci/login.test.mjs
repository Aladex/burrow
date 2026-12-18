// SPDX-License-Identifier: MIT
// The AirVPN sign-in inside the real page: one API key field, checked here
// for its shape before anything is sent, sent as `{ token }` and never shown
// back.
//
// Run: node --test providers/airvpn/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text, findOneClass } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { airvpnPage, settle } from './page.mjs';

const EV = { preventDefault() {}, stopPropagation() {} };
const KEY = 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6';
const lastModal = (L) => L.modals[L.modals.length - 1];
const logins = (L) => L.rpcCalls.filter((c) => c.method === 'login').map((c) => c.args[1]);
const inputs = (node) => {
	const out = [];
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === 'input')
			out.push(n);
		walk(n.children);
	};
	walk(node);
	return out;
};

async function signIn(value, login) {
	const r = await airvpnPage({ session: { logged_in: false, action: 'login' },
		rpc: { login: login || { ok: true } } });
	r.ctx.showLoginModal('airvpn1');
	const m = lastModal(r.L);
	const fields = inputs(m.children);
	assert.equal(fields.length, 1, 'the sign-in has one field');
	fields[0].value = value;
	await findOneClass(m.children, 'bw-login-go').attrs.click(EV);
	await settle();
	return Object.assign(r, { modal: m, field: fields[0] });
}

test('the sign-in is one password field for the API key, with where to find it', async () => {
	const r = await airvpnPage({ session: { logged_in: false, action: 'login' } });
	r.ctx.showLoginModal('airvpn1');
	const m = lastModal(r.L);
	const f = inputs(m.children);
	assert.equal(f.length, 1);
	assert.equal(f[0].attrs.type, 'password');
	assert.equal(f[0].attrs.autocomplete, 'off');
	assert.match(text(m.children), /API key/);
	assert.match(text(m.children), /Client Area/);
});

test('a well-formed key is sent as { token } and nothing else, trimmed', async () => {
	const r = await signIn('  ' + KEY + '\n');
	assert.deepEqual(logins(r.L), [ { token: KEY } ]);
});

test('a malformed key is refused here, before any request', async () => {
	for (const bad of [ '', 'short', 'a'.repeat(129), KEY.slice(0, 15), KEY + '!', 'with space ' + KEY ]) {
		const r = await signIn(bad);
		assert.deepEqual(logins(r.L), [], 'sent: ' + JSON.stringify(bad));
		assert.match(text(r.modal.children), /16 to 128 letters or digits/, 'no reason given for ' + JSON.stringify(bad));
	}
});

test('a refused key is said in the router\'s words; the key itself is never shown', async () => {
	const r = await signIn(KEY, { ok: false, error: 'the service refused the API key', code: 'bad_credentials' });
	assert.equal(logins(r.L).length, 1);
	const shown = text(r.modal.children) + JSON.stringify(r.ctx._notices) + JSON.stringify(r.L.notices);
	assert.match(shown, /the service refused the API key/);
	assert.ok(!shown.includes(KEY), 'the key was shown back');
});

test('the rate limit the router reports is passed on with its wait', async () => {
	const r = await signIn(KEY, { ok: false, error: 'the service is rate limiting requests; wait before trying again',
		code: 'rate_limited', retry_after: 2 });
	assert.match(text(r.modal.children), /rate limiting/);
});
