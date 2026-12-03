// SPDX-License-Identifier: MIT
// A small but complete process-tunnel provider for the contract suite: the
// tunnel is a userspace engine on a TUN rather than a WireGuard peer. Against
// the scripted API in fake_process_api.uc it implements
//
//   * the device-code sign-in (start, poll, resume, cancel) over
//     form-encoded requests,
//   * a location list whose endpoints carry an IPv4 address, a port and a
//     TLS name instead of a WireGuard key,
//   * account-wide proxy credentials, obtained by register_key() and handed
//     to the core by credentials(), with a revision that follows them,
//   * tunnel(): the non-secret half of what the engine needs,
//   * the error model, mapped from what the API answers,
//   * the same strict calling contexts as the WireGuard fake.
//
// It knows nothing the suite needs to know: every check reads capabilities
// or the fixture.

'use strict';

const BASE = 'https://api.fakeproc.invalid';
const AUTH = 'https://auth.fakeproc.invalid';
const CLIENT_ID = 'fakeproc-cli';
const RENEW_MARGIN = 2 * 86400;

// ── calling contexts and errors ──────────────────────────────────────────

function fail(code, message, extra) {
	let e = { code: code, message: message };
	for (let k, v in (extra || {}))
		e[k] = v;
	return { ok: false, error: e };
}

function account_call(ctx) {
	return (ctx.instance == null) ? null
		: fail('invalid_input', 'an account-wide call was given the context of instance ' + ctx.instance);
}

function instance_call(ctx) {
	return (type(ctx.instance) == 'string' && length(ctx.instance)) ? null
		: fail('invalid_input', 'this call is about an instance and got an account-wide context');
}

function api_failure(ctx, res, what) {
	if (res.status == 0)
		return fail('network', what + ': the API could not be reached');
	if (res.status == 429) {
		let ra = int(res.headers['retry-after'] || '0');
		return fail('rate_limited', what + ': the API asks to slow down', (ra > 0) ? { retry_after: ra } : null);
	}
	if (res.status >= 500)
		return fail('network', sprintf('%s: the API answered HTTP %d', what, res.status));
	if (res.status == 401) {
		ctx.secrets.delete('session');
		ctx.secrets.delete('cred');
		return fail('session_expired', what + ': the session is no longer valid; sign in again');
	}
	let msg = (res.json && type(res.json.error) == 'string') ? res.json.error : ('HTTP ' + res.status);
	return fail('provider', what + ': ' + msg);
}

// ── session ──────────────────────────────────────────────────────────────

function session(ctx) {
	let s = ctx.secrets.get('session');
	return (type(s) == 'object' && type(s.token) == 'string') ? s : null;
}

function live_session(ctx) {
	let s = session(ctx);
	return (s && !(s.expires_at && s.expires_at <= ctx.now())) ? s : null;
}

function pending(ctx) {
	let a = ctx.secrets.get('auth');
	return (type(a) == 'object' && type(a.device_code) == 'string') ? a : null;
}

function confirm_data(a) {
	return { user_code: a.user_code, verification_uri: a.verification_uri,
		verification_uri_complete: a.verification_uri_complete, expires_at: a.expires_at,
		interval: a.interval };
}

function session_status(ctx) {
	if (ctx.instance != null)
		die('session_status is account-wide');
	let s = session(ctx);
	let st = { logged_in: false };
	if (pending(ctx))
		st.pending_action = 'device_pending';
	if (s) {
		st.session_epoch = s.epoch;
		st.expires_at = s.expires_at;
		if (s.expires_at > ctx.now()) {
			st.logged_in = true;
			st.account = 'fake process account';
		}
	}
	if (!st.logged_in && !st.pending_action)
		st.action = 'login';
	return st;
}

// One poll of the token endpoint for the pending code: the account signed in,
// still waiting, or refused.
function poll(ctx, a) {
	// The service asks for one poll per interval (RFC 8628 §3.5): an early
	// one is answered from what is known, without a request.
	if (a.next_poll_at != null && ctx.now() < a.next_poll_at)
		return { ok: false, next: { step: 'confirm', data: confirm_data(a) } };
	a.next_poll_at = ctx.now() + a.interval;
	if (!ctx.secrets.set('auth', a))
		return fail('provider', 'could not save the pending sign-in');
	let res = ctx.http({ method: 'POST', url: AUTH + '/oauth/token',
		headers: { Authorization: 'Basic ' + b64enc(CLIENT_ID + ':') },
		form: { grant_type: 'device_code', device_code: a.device_code } });
	if (res.status == 200 && res.json && type(res.json.access_token) == 'string') {
		let old = session(ctx);
		let epoch = (old && type(old.epoch) == 'int') ? old.epoch + 1 : 1;
		ctx.secrets.set('session', { token: res.json.access_token, epoch: epoch,
			expires_at: ctx.now() + (int(res.json.expires_in) || 3600) });
		ctx.secrets.delete('cred');
		ctx.secrets.delete('auth');
		return { ok: true, account: 'fake process account' };
	}
	let err = (res.json && type(res.json.error) == 'string') ? res.json.error : null;
	if (res.status == 400 && (err == 'authorization_pending' || err == 'slow_down')) {
		if (err == 'slow_down') {
			a.interval += 5;
			a.next_poll_at = ctx.now() + a.interval;
			ctx.secrets.set('auth', a);
		}
		return { ok: false, next: { step: 'confirm', data: confirm_data(a) } };
	}
	if (res.status == 400 && (err == 'expired_token' || err == 'access_denied' || err == 'invalid_grant')) {
		ctx.secrets.delete('auth');
		return fail('bad_credentials', 'the sign-in code was refused (' + err + '); start again');
	}
	return api_failure(ctx, res, 'sign-in');
}

// payload: { step: 'start' | 'poll' | 'resume' | 'cancel' }
function login(ctx, payload) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	if (type(payload) != 'object')
		return fail('invalid_input', 'the login payload must be an object');
	let step = payload.step;
	if (step == 'start') {
		let res = ctx.http({ method: 'POST', url: AUTH + '/oauth/device_authorization',
			form: { client_id: CLIENT_ID, scope: 'trust', response_type: 'device_code' } });
		if (res.status != 200 || !res.json || type(res.json.device_code) != 'string')
			return api_failure(ctx, res, 'device authorization');
		let a = { device_code: res.json.device_code, user_code: res.json.user_code,
			verification_uri: res.json.verification_uri,
			verification_uri_complete: res.json.verification_uri_complete,
			expires_at: ctx.now() + (int(res.json.expires_in) || 600),
			interval: int(res.json.interval) || 5 };
		if (!ctx.secrets.set('auth', a))
			return fail('provider', 'could not save the pending sign-in');
		return { ok: false, next: { step: 'confirm', data: confirm_data(a) } };
	}
	let a = pending(ctx);
	if (step == 'cancel') {
		ctx.secrets.delete('auth');
		return fail('not_logged_in', 'the sign-in was cancelled');
	}
	if (!a)
		return fail('bad_credentials', 'no sign-in is in progress; start again');
	if (a.expires_at <= ctx.now()) {
		ctx.secrets.delete('auth');
		return fail('bad_credentials', 'the sign-in code expired; start again');
	}
	if (step == 'resume')
		return { ok: false, next: { step: 'confirm', data: confirm_data(a) } };
	if (step == 'poll')
		return poll(ctx, a);
	return fail('invalid_input', 'unknown sign-in step');
}

function logout(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	for (let k in [ 'session', 'auth', 'cred' ])
		ctx.secrets.delete(k);
	return { ok: true };
}

// The background half of the sign-in: a pending code is polled here too, so
// a sign-in completes when the browser that showed the code was closed.
function maintain(ctx, opts) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let a = pending(ctx);
	if (!a)
		return { ok: true };
	let r = poll(ctx, a);
	if (r.ok || r.next)
		return { ok: true };
	return r;
}

// ── servers ──────────────────────────────────────────────────────────────

function fetch_servers(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in to fetch the location list');
	let res = ctx.http({ url: BASE + '/v1/locations', headers: { Authorization: 'Bearer ' + s.token } });
	if (res.status != 200 || !res.json || type(res.json.locations) != 'array')
		return api_failure(ctx, res, 'location list');
	let out = [];
	for (let l in res.json.locations) {
		let cc = lc(l.cc);
		push(out, { id: l.id, name: l.city, country: cc, city: l.city,
			city_code: cc + '-' + lc(l.city), hop_modes: [ 'standard' ], ipv6: false,
			endpoints: [ { host: l.ip, port: 443, server_name: l.host } ] });
	}
	return { ok: true, servers: out };
}

// ── credentials ──────────────────────────────────────────────────────────

function cred_meta(c) {
	return { id: 'account-credentials', expires_at: c.expires_at, refresh_at: c.expires_at - RENEW_MARGIN };
}

// The account's proxy credentials, fetched when due or when the core forces
// it (opts.force), under a new app id when it asks for one
// (opts.new_app_id). Every instance of the account shares them.
function register_key(ctx, key, prev, opts) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	if (key != null)
		return fail('invalid_input', 'a process tunnel takes no key');
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	let force = (type(opts) == 'object' && opts.force === true);
	let c = ctx.secrets.get('cred');
	if (!force && type(c) == 'object' && c.session_epoch == s.epoch && c.expires_at - ctx.now() > RENEW_MARGIN)
		return { ok: true, registration: cred_meta(c), changed: false };
	// A new app id, when the core asks for one, is the service's to give:
	// the request says so.
	let fresh_app = (type(opts) == 'object' && opts.new_app_id === true);
	let res = ctx.http({ method: 'POST', url: BASE + '/v1/credentials',
		headers: { Authorization: 'Bearer ' + s.token }, body: fresh_app ? { new_app_id: true } : {} });
	if (res.status != 200 || !res.json || type(res.json.credentials) != 'string')
		return api_failure(ctx, res, 'credentials');
	let changed = !(type(c) == 'object' && c.password == res.json.credentials && c.session_epoch == s.epoch);
	let rev = (type(c) == 'object' && type(c.rev) == 'int') ? c.rev + (changed ? 1 : 0) : 1;
	let n = { password: res.json.credentials, session_epoch: s.epoch, rev: rev,
		expires_at: ctx.now() + (int(res.json.expires_in) || 86400) };
	if (!ctx.secrets.set('cred', n))
		return fail('provider', 'could not save the credentials');
	return { ok: true, registration: cred_meta(n), changed: changed };
}

// Nothing is held at the service per instance: the credentials are the
// account's, and they go with the session.
function unregister_key(ctx, registration) {
	let wrong = instance_call(ctx);
	return wrong || { ok: true };
}

function credentials(ctx) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	let s = session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	let c = ctx.secrets.get('cred');
	if (type(c) != 'object' || c.session_epoch != s.epoch)
		return fail('provider', 'no credentials for this session yet');
	return { ok: true, credentials: { username: s.token, password: c.password,
		revision: sprintf('%d.%d', s.epoch, c.rev) } };
}

// ── tunnel ───────────────────────────────────────────────────────────────

function tunnel(ctx, server, hop_mode, entry) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	if (hop_mode != 'standard')
		return fail('invalid_input', 'unknown hop mode ' + hop_mode);
	if (type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return fail('invalid_input', 'the server does not carry hop mode ' + hop_mode);
	if (entry != null)
		return fail('invalid_input', 'hop mode standard takes no entry server');
	let e = (server.endpoints || [])[0];
	if (type(e) != 'object')
		return fail('invalid_input', 'the server lists no endpoint');
	return { ok: true, tunnel: { endpoint_host: e.host, endpoint_port: e.port, server_name: e.server_name,
		options: { mode: ctx.options.speed } } };
}

return {
	contract_version: 2,
	id: 'fakeproc',
	name: 'Fake process VPN',
	capabilities: {
		login: 'device_code',
		tunnel: { kind: 'process', engine: 'fake' },
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
		ipv6: 'none',
		dns: [ { id: 'plain', v4: [ '198.51.100.53' ] } ],
		device_limit: null,
		servers_need_login: true,
		features: [],
		options: [ { name: 'speed', scope: 'instance', type: 'enum', values: [ 'fast', 'slow' ], default: 'fast' } ]
	},
	session_status, login, logout, maintain,
	fetch_servers, register_key, unregister_key, credentials, tunnel
};
