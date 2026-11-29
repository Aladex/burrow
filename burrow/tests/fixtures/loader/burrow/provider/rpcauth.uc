// SPDX-License-Identifier: MIT
// An offline provider with everything the 'local' one leaves out, for the
// rpcd and status tests: a sign-in with a second factor, a session that can be
// missing or pending, an account card, a device limit with its device list,
// and provider rpc methods of both access classes. Nothing reaches the
// network; the session lives in the provider-scope secret store.
//
//   login { token: 'good' }         → signed in
//   login { token: 'twofa' }        → { ok: false, next: { step: 'totp' } },
//                                     session pending (action second_factor)
//   login { step: 'totp', code }    → '123456' completes it, anything else
//                                     is second_factor and the session stays
//   login { token: <other> }        → bad_credentials
//   register_key / account_info     → not_logged_in without a session
//   rpc.echo (read), rpc.bump (write)

'use strict';

const LIFETIME = 30 * 86400;
const CODE = '123456';

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function count(ctx, what) {
	let n = ctx.secrets.get('calls') || {};
	n[what] = (n[what] || 0) + 1;
	ctx.secrets.set('calls', n);
	return n[what];
}

function session(ctx) {
	let s = ctx.secrets.get('session');
	return (type(s) == 'object') ? s : null;
}

function signed_in(ctx) {
	let s = session(ctx);
	return s != null && !s.pending;
}

// `extra` is not a contract field: the status must not pass it on.
function session_status(ctx) {
	let s = session(ctx);
	if (!s)
		return { logged_in: false, action: 'login' };
	if (s.pending)
		return { logged_in: false, action: 'second_factor', extra: 'pending' };
	return { logged_in: true, expires_at: s.expires_at, account: 'tester', extra: 'signed in' };
}

function login(ctx, payload) {
	count(ctx, 'login');
	if (type(payload) != 'object')
		return fail('invalid_input', 'the payload must be an object');
	if (payload.step == 'totp') {
		let s = session(ctx);
		if (!s || !s.pending)
			return fail('not_logged_in', 'no sign-in is waiting for a code');
		if (payload.code != CODE)
			return fail('second_factor', 'wrong code');
		delete s.pending;
		ctx.secrets.set('session', s);
		return { ok: true };
	}
	if (payload.step != null && payload.step != 'token')
		return fail('invalid_input', 'unknown sign-in stage');
	if (type(payload.token) != 'string')
		return fail('invalid_input', 'a token is required');
	if (payload.token != 'good' && payload.token != 'twofa')
		return fail('bad_credentials', 'token refused');
	let s = { token: 'sess-' + payload.token + '-Qz81Lw', expires_at: ctx.now() + LIFETIME };
	if (payload.token == 'twofa') {
		s.pending = true;
		ctx.secrets.set('session', s);
		return { ok: false, next: { step: 'totp', data: { digits: 6 } } };
	}
	ctx.secrets.set('session', s);
	return { ok: true };
}

function logout(ctx) {
	ctx.secrets.delete('session');
	return { ok: true };
}

function maintain(ctx, opts) {
	let forced = type(opts) == 'object' && opts.force === true;
	count(ctx, forced ? 'maintain_forced' : 'maintain');
	if (forced && !signed_in(ctx))
		return fail('not_logged_in', 'not logged in');
	return { ok: true };
}

function account_info(ctx) {
	if (!signed_in(ctx))
		return fail('not_logged_in', 'not logged in');
	return { ok: true, account: { tier: 'test', devices_max: 1 } };
}

function list_devices(ctx) {
	if (!signed_in(ctx))
		return fail('not_logged_in', 'not logged in');
	return { ok: true, devices: [ { id: 'dev-1', name: 'router' } ] };
}

function remove_device(ctx, id) {
	if (!signed_in(ctx))
		return fail('not_logged_in', 'not logged in');
	if (id != 'dev-1')
		return fail('invalid_input', 'unknown device');
	count(ctx, 'remove_device');
	return { ok: true };
}

function fetch_servers(ctx) {
	count(ctx, 'fetch_servers');
	return { ok: true, servers: [] };
}

function register_key(ctx, key, prev) {
	if (!signed_in(ctx))
		return fail('not_logged_in', 'not logged in');
	if (type(key) != 'object' || type(key.public_key) != 'string')
		return fail('invalid_input', 'the core makes the key; its public half is required');
	count(ctx, prev ? 'renew' : 'register');
	return { ok: true, registration: {
		public_key: key.public_key,
		addresses: [ '10.65.0.2/32' ],
		id: 'dev-1',
		expires_at: ctx.now() + LIFETIME
	} };
}

function unregister_key(ctx, registration) {
	count(ctx, 'unregister');
	return { ok: true };
}

function peer(ctx, server, hop_mode, entry) {
	if (hop_mode != 'standard' || type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return fail('invalid_input', 'this server does not serve hop mode ' + hop_mode);
	let ep = server.endpoints[0];
	return { ok: true, peer: { endpoint_host: ep.host, endpoint_port: ep.port,
		public_key: ep.public_key, allowed_ips: [ '0.0.0.0/0' ] } };
}

return {
	contract_version: 1,
	id: 'rpcauth',
	name: 'Sign-in test provider',
	capabilities: {
		login: 'token',
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
		ipv6: 'none',
		dns: [],
		device_limit: 1,
		key_source: 'core',
		servers_need_login: true,
		features: [],
		// Two provider-wide options and one per instance; validate_options
		// refuses one region by name and one combination without a name.
		options: [
			{ name: 'region', scope: 'globals', type: 'string', default: '', pattern: /^[a-z]+$/ },
			{ name: 'tier', scope: 'globals', type: 'int', default: 1, min: 1, max: 3 },
			{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 }
		]
	},
	validate_options: function(o) {
		if (o.region == 'nowhere')
			return [ 'region nowhere is not served' ];
		if (o.tier == 3 && o.region == '')
			return [ 'the third tier needs a region' ];
		return [];
	},
	session_status, login, logout, maintain, account_info, list_devices, remove_device,
	fetch_servers, register_key, unregister_key, peer,
	rpc: {
		echo: { access: 'read', call: function(ctx, args) {
			return { ok: true, echo: args };
		} },
		bump: { access: 'write', call: function(ctx, args) {
			return { ok: true, count: count(ctx, 'bump') };
		} }
	}
};
