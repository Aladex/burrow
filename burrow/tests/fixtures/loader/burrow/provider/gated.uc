// SPDX-License-Identifier: MIT
// A test provider whose server list needs a session (servers_need_login),
// signed in with a token, with one read and one write rpc method. Offline:
// the token is checked against a constant, the session lives in ctx.secrets.

'use strict';

const local = require('burrow.provider.local');
const TOKEN = 'gated-token-Rk47Tz19Qw83';

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function session_status(ctx) {
	return ctx.secrets.get('session') ? { logged_in: true } : { logged_in: false, action: 'login' };
}

function login(ctx, payload) {
	if (type(payload) != 'object' || payload.token != TOKEN)
		return fail('bad_credentials', 'unknown token');
	ctx.secrets.set('session', { token: payload.token });
	return { ok: true };
}

function logout(ctx) {
	ctx.secrets.delete('session');
	return { ok: true };
}

let caps = { ...local.capabilities, login: 'token', servers_need_login: true };

return {
	...local,
	id: 'gated',
	name: 'Gated test provider',
	capabilities: caps,
	session_status, login, logout,
	rpc: {
		plan: { access: 'read', call: function(ctx, args) { return { ok: true, plan: 'test plan' }; } },
		reset: { access: 'write', call: function(ctx, args) {
			ctx.secrets.set('reset', true);
			return { ok: true };
		} }
	},
	TOKEN: TOKEN
};
