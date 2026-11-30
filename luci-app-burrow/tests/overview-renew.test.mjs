// SPDX-License-Identifier: MIT
// An expired key registration. The status says so (action_required
// 'renew_key'); a reconnect reuses the registration it has, so the card
// offers what actually helps: renewing it with the provider through rpcd
// `key_renew`, and then showing what the status says about it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, text, findAllClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const EXPIRED = {
	instance: 'main', provider: 'acme', configured: true, enabled: true, state: 'disconnected',
	action_required: 'renew_key',
	registration: { present: true, expired: true, days_left: 0 }
};

function view(rpc) {
	const L = loadView({ uci: F.uciWith(), rpc: Object.assign({
		status: Object.assign({}, EXPIRED, { action_required: null,
			registration: { present: true, expired: false, days_left: 30 } }),
		instances: { instances: [ { instance: 'main', provider: 'acme' } ] },
		session_state: { logged_in: true }
	}, rpc || {}) });
	// LuCI binds the method name and its arguments; so does this.
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	const ctx = F.ctxWith(L.spec, { status: Object.assign({}, EXPIRED) });
	ctx.provListEl = El('div', {});
	ctx.instancesNode = El('div', {});
	return { L, ctx };
}

function buttons(node) {
	return findAllClass(node, 'cbi-button').filter((b) => b.tag === 'button');
}

test('an expired registration offers Renew key as the action, not a reconnect', () => {
	const { ctx } = view();
	ctx.updateStatusBand();
	const acts = findAllClass(ctx.stateEl, 'bw-acts')[0];
	assert.deepEqual(buttons(acts).map(text).filter((t) => t !== 'More'), [ 'Renew key' ]);
	assert.ok(!buttons(ctx.stateEl).some((b) => text(b) === 'Reconnect'),
		'a reconnect cannot renew the registration and must not be offered for it');
	const note = findAllClass(ctx.stateEl, 'bw-state-note').map(text).join(' ');
	assert.match(note, /expired/);
	assert.doesNotMatch(note, /Reconnect/);
});

test('pressing Renew key calls key_renew for this instance, then reloads the status', async () => {
	const { L, ctx } = view({ key_renew: { ok: true, registration: { id: 'x' } } });
	ctx.updateStatusBand();
	const btn = buttons(ctx.stateEl).find((b) => text(b) === 'Renew key');
	await btn.attrs.click();
	const order = L.rpcCalls.map((c) => c.method);
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'key_renew').args, [ 'main' ]);
	assert.ok(order.indexOf('status') > order.indexOf('key_renew'), 'the status was not reloaded after the renewal');
	assert.equal(ctx.status.action_required, null);
	assert.ok(ctx._notices.some((n) => /was renewed/.test(n.text)));
	assert.ok(!buttons(ctx.stateEl).some((b) => text(b) === 'Renew key'), 'the action stayed after a renewal');
});

test('a refused renewal says why, from either error shape', async () => {
	for (const res of [
		{ ok: false, error: 'the account has no session', code: 'not_logged_in' },
		{ ok: false, error: { code: 'network', message: 'no response from the provider' } }
	]) {
		const { ctx } = view({ key_renew: res });
		await ctx.handleRenewKey();
		const msg = typeof res.error === 'string' ? res.error : res.error.message;
		assert.ok(ctx._notices.some((n) => n.kind === 'error' && n.text.includes(msg)),
			'the refusal was not shown: ' + msg);
		assert.ok(!ctx._notices.some((n) => /was renewed/.test(n.text)));
	}
});

test('a renewal call that fails in transport is reported, and the page stays usable', async () => {
	const { ctx } = view({ key_renew: () => Promise.reject(new Error('XHR failed')) });
	await ctx.handleRenewKey();
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /XHR failed/.test(n.text)));
});

test('a registration that is not expired offers no renewal', () => {
	const { ctx } = view();
	ctx.status = Object.assign({}, EXPIRED, { action_required: null, state: 'connected' });
	ctx.updateStatusBand();
	assert.ok(!buttons(ctx.stateEl).some((b) => text(b) === 'Renew key'));
	assert.ok(buttons(ctx.stateEl).some((b) => text(b) === 'Reconnect'));
});
