// SPDX-License-Identifier: MIT
// A deliberately small but complete provider for the contract suite. It
// implements every function of the contract against the scripted API in
// fake_api.uc, the way a real provider would against its real one:
//
//   * token login with an optional second factor (a `next` step),
//   * a public server list of three servers in three hop modes — 'standard'
//     (one hop), 'double' (the entry is fixed by the server record) and
//     'multi' (the core picks the entry server), fetched as a large,
//     raw-only response the way a provider with a big list must,
//   * device-style key registration (the core makes the key) with a limit,
//   * the full error model, mapped from what the API answers,
//   * strict calling contexts: an account-wide function refuses an instance
//     context and an instance function refuses an account-wide one, so the
//     suite has to call each the way the core will.
//
// It knows nothing the suite needs to know: every check reads capabilities or
// the fixture. That is the point — the suite must work unchanged against the
// proton, nord and mullvad providers later.

'use strict';

const BASE = 'https://api.fake.invalid';
const SESSION_KEY = 'session';

// ── calling contexts ─────────────────────────────────────────────────────

// The contract says which calls are account-wide (ctx.instance null) and
// which are about one instance. Being strict about it is what makes the fake
// a useful reference: a suite that hands the wrong context fails here.
function account_call(ctx) {
	return (ctx.instance == null) ? null
		: fail('invalid_input', 'an account-wide call was given the context of instance ' + ctx.instance);
}

function instance_call(ctx) {
	return (type(ctx.instance) == 'string' && length(ctx.instance)) ? null
		: fail('invalid_input', 'this call is about an instance and got an account-wide context');
}

// ── errors ───────────────────────────────────────────────────────────────

function fail(code, message, extra) {
	let e = { code: code, message: message };
	for (let k, v in (extra || {}))
		e[k] = v;
	return { ok: false, error: e };
}

// One place that turns an API answer into the contract's error codes, so
// every call reacts the same way to the same failure.
function api_failure(ctx, res, what) {
	if (res.status == 0)
		return fail('network', what + ': the API could not be reached');
	if (res.status == 429) {
		let ra = int(res.headers['retry-after'] || '0');
		return fail('rate_limited', what + ': the API asks to slow down',
			(ra > 0) ? { retry_after: ra } : null);
	}
	if (res.status >= 500)
		return fail('network', sprintf('%s: the API answered HTTP %d', what, res.status));
	if (res.status == 401) {
		// The API refused the session: it is over, and saying otherwise
		// would keep the UI showing a login that no longer works.
		ctx.secrets.delete(SESSION_KEY);
		return fail('session_expired', what + ': the session is no longer valid; sign in again');
	}
	let msg = (res.json && type(res.json.error) == 'string') ? res.json.error : ('HTTP ' + res.status);
	return fail('provider', what + ': ' + msg);
}

// ── session ──────────────────────────────────────────────────────────────

function session(ctx) {
	let s = ctx.secrets.get(SESSION_KEY);
	if (type(s) != 'object' || type(s.token) != 'string')
		return null;
	return s;
}

function live_session(ctx) {
	let s = session(ctx);
	if (!s || s.needs_code || (s.expires_at && s.expires_at <= ctx.now()))
		return null;
	return s;
}

function auth(s) {
	return { Authorization: 'Bearer ' + s.token };
}

function session_status(ctx) {
	// No result envelope to answer in, and a wrong context is a core bug.
	if (ctx.instance != null)
		die('session_status is account-wide');
	let s = session(ctx);
	if (!s)
		return { logged_in: false, action: 'login' };
	if (s.needs_code)
		return { logged_in: false, action: 'second_factor' };
	if (s.expires_at && s.expires_at <= ctx.now())
		return { logged_in: false, action: 'login', expires_at: s.expires_at };
	return { logged_in: true, account: 'fake account', expires_at: s.expires_at };
}

// payload: { token } to start; { step: 'code', code } for the second factor.
function login(ctx, payload) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	if (type(payload) != 'object')
		return fail('invalid_input', 'the login payload must be an object');

	if (payload.step == 'code') {
		let s = session(ctx);
		if (!s || !s.needs_code)
			return fail('invalid_input', 'no login is waiting for a code');
		let res = ctx.http({ method: 'POST', url: BASE + '/v1/session/code',
			headers: auth(s), body: { code: '' + payload.code } });
		if (res.status == 403)
			return fail('second_factor', 'the code was not accepted; try again');
		if (res.status != 200)
			return api_failure(ctx, res, 'sign-in');
		s.needs_code = false;
		ctx.secrets.set(SESSION_KEY, s);
		ctx.log('signed in');
		return { ok: true };
	}

	if (type(payload.token) != 'string' || !length(payload.token))
		return fail('invalid_input', 'a token is required');
	let res = ctx.http({ method: 'POST', url: BASE + '/v1/session',
		body: { token: payload.token } });
	if (res.status == 401)
		return fail('bad_credentials', 'the token was not accepted');
	if (res.status != 200 || !res.json || type(res.json.session) != 'string')
		return api_failure(ctx, res, 'sign-in');

	let s = {
		token: res.json.session,
		expires_at: ctx.now() + (+res.json.expires_in || 86400),
		needs_code: res.json.needs_code ? true : false
	};
	ctx.secrets.set(SESSION_KEY, s);
	if (s.needs_code)
		return { ok: false, next: { step: 'code' } };
	ctx.log('signed in');
	return { ok: true };
}

function logout(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let s = session(ctx);
	// Best effort: whatever the API says, the local session is gone.
	if (s)
		ctx.http({ method: 'DELETE', url: BASE + '/v1/session', headers: auth(s) });
	ctx.secrets.delete(SESSION_KEY);
	return { ok: true };
}

// Nothing to refresh: the session lives until it expires. Still exported so
// the suite exercises the hook's error handling.
function maintain(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let s = live_session(ctx);
	if (!s)
		return { ok: true };
	let res = ctx.http({ method: 'GET', url: BASE + '/v1/account', headers: auth(s) });
	return (res.status == 200) ? { ok: true } : api_failure(ctx, res, 'session check');
}

function account_info(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	let res = ctx.http({ method: 'GET', url: BASE + '/v1/account', headers: auth(s) });
	if (res.status != 200 || !res.json)
		return api_failure(ctx, res, 'account');
	return { ok: true, account: { name: res.json.name, plan: res.json.plan } };
}

// ── servers ──────────────────────────────────────────────────────────────

function slug(v) {
	return replace(lc(v || 'unknown'), /[^a-z0-9]/g, '');
}

function normalize(r) {
	let cc = lc(r.cc);
	let s = {
		id: r.host,
		name: r.name,
		country: cc,
		city: r.city,
		city_code: cc + '-' + slug(r.city),
		load: r.load,
		hop_modes: r.modes,
		ipv6: r.ipv6 ? true : false,
		features: r.p2p ? [ 'p2p' ] : [],
		endpoints: [ { host: r.ip, port: 51820, public_key: r.key } ]
	};
	if (r.hop_port)
		s.endpoints[0].hop_port = r.hop_port;
	if (r.ip6)
		s.endpoints[0].host6 = r.ip6;
	if (r.entry_cc)
		s.entry_country = lc(r.entry_cc);
	return s;
}

// The list is asked for as a large response, which the core hands over raw:
// `json` is null and the provider parses `body` itself. This body is tiny, so
// one json() is fine; a provider whose list is megabytes walks it piece by
// piece instead (the Proton logicals parser), which is the whole point of
// the core not parsing it first.
function fetch_servers(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let res = ctx.http({ method: 'GET', url: BASE + '/v1/servers', large: true });
	if (res.status != 200)
		return api_failure(ctx, res, 'server list');
	let doc = null;
	try {
		doc = json(res.body);
	} catch (e) {
		doc = null;
	}
	if (type(doc) != 'object' || type(doc.servers) != 'array')
		return fail('provider', 'server list: the response is not a server list');
	let out = [];
	for (let r in doc.servers)
		push(out, normalize(r));
	ctx.progress({ loaded: length(out) });
	return { ok: true, servers: out };
}

// ── keys ─────────────────────────────────────────────────────────────────

function registration_of(d) {
	let addrs = [ d.ipv4 ];
	if (d.ipv6)
		push(addrs, d.ipv6);
	return { id: d.id, name: d.name, addresses: addrs };
}

function register_key(ctx, key, prev) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	if (type(key) != 'object' || type(key.public_key) != 'string')
		return fail('invalid_input', 'the core must hand over a public key');

	// A previous registration means "the same device, maybe a new key":
	// replacing the key keeps the slot instead of spending another one.
	let res;
	if (prev && prev.id)
		res = ctx.http({ method: 'PUT', url: BASE + '/v1/devices/' + prev.id,
			headers: auth(s), body: { pubkey: key.public_key } });
	if (!res || res.status == 404)
		res = ctx.http({ method: 'POST', url: BASE + '/v1/devices', headers: auth(s),
			body: { pubkey: key.public_key, name: 'burrow ' + (ctx.instance || 'main') } });
	if (res.status == 409)
		return fail('device_limit', 'the account has no free device slot; remove a device first');
	if ((res.status != 200 && res.status != 201) || !res.json)
		return api_failure(ctx, res, 'key registration');
	return { ok: true, registration: registration_of(res.json) };
}

// Instance-scoped when the core retires an instance's key, account-wide when
// remove_device() frees a slot by id: the work is the same.
function remove(ctx, reg) {
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	if (!reg || !reg.id)
		return { ok: true };
	let res = ctx.http({ method: 'DELETE', url: BASE + '/v1/devices/' + reg.id, headers: auth(s) });
	// Already gone is the outcome we wanted.
	if (res.status == 204 || res.status == 404)
		return { ok: true };
	return api_failure(ctx, res, 'key removal');
}

function unregister_key(ctx, reg) {
	let wrong = instance_call(ctx);
	return wrong ? wrong : remove(ctx, reg);
}

function list_devices(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let s = live_session(ctx);
	if (!s)
		return fail('not_logged_in', 'sign in first');
	let res = ctx.http({ method: 'GET', url: BASE + '/v1/devices', headers: auth(s) });
	if (res.status != 200 || !res.json || type(res.json.devices) != 'array')
		return api_failure(ctx, res, 'device list');
	let out = [];
	for (let d in res.json.devices)
		push(out, { id: d.id, name: d.name, created_at: d.created });
	return { ok: true, devices: out };
}

function remove_device(ctx, id) {
	let wrong = account_call(ctx);
	return wrong ? wrong : remove(ctx, { id: id });
}

// ── peer ─────────────────────────────────────────────────────────────────

const MODES = { standard: 'none', double: 'fixed', multi: 'select' };

// Offline: everything comes from the server records and the options. In
// 'multi' the tunnel enters at the entry server and is forwarded on the exit
// server's hop port to the exit, whose key the peer carries.
function peer(ctx, server, hop_mode, entry) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	if (!exists(MODES, hop_mode))
		return fail('invalid_input', 'unknown hop mode ' + hop_mode);
	if (type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return fail('invalid_input', 'this server does not serve hop mode ' + hop_mode);
	let ep = server.endpoints[0];
	let host = ep.host, port;
	if (MODES[hop_mode] == 'select') {
		if (type(entry) != 'object' || index(entry.hop_modes || [], hop_mode) < 0 || entry.id == server.id)
			return fail('invalid_input', 'hop mode ' + hop_mode + ' needs another server to enter through');
		if (!ep.hop_port)
			return fail('invalid_input', 'this server cannot be reached through another one');
		host = entry.endpoints[0].host;
		port = ep.hop_port;
	} else {
		if (entry != null)
			return fail('invalid_input', 'hop mode ' + hop_mode + ' takes no entry server');
		// The option overrides the port the server lists; at its default the
		// two agree.
		port = (ctx.options.port != null) ? int(ctx.options.port) : ep.port;
	}
	return { ok: true, peer: {
		endpoint_host: host,
		endpoint_port: port,
		public_key: ep.public_key,
		allowed_ips: [ '0.0.0.0/0', '::/0' ],
		persistent_keepalive: 25
	} };
}

// The one provider-only call: the plugin shows the account's plan with it.
function plan(ctx, args) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let a = account_info(ctx);
	return a.ok ? { ok: true, plan: a.account.plan } : a;
}

function validate_options(opts) {
	let out = [];
	if (opts.port != null && index([ '51820', '443' ], '' + opts.port) < 0)
		push(out, 'port must be 51820 or 443');
	return out;
}

return {
	contract_version: 1,
	id: 'fake',
	name: 'Fake VPN (contract test fixture)',
	capabilities: {
		login: 'token',
		hop_modes: [
			{ id: 'standard', entry: 'none', ipv6: true },
			{ id: 'double', entry: 'fixed', ipv6: false },
			{ id: 'multi', entry: 'select', ipv6: true }
		],
		ipv6: 'per_server',
		dns: [ { id: 'standard', v4: [ '10.99.0.1' ], v6: [ 'fd99::1' ] } ],
		device_limit: 3,
		key_source: 'core',
		servers_need_login: false,
		features: [ 'p2p' ],
		options: [
			{ name: 'port', scope: 'instance', type: 'enum', values: [ '51820', '443' ], default: '51820' }
		]
	},
	session_status, login, logout, maintain, account_info,
	fetch_servers,
	register_key, unregister_key, list_devices, remove_device,
	peer, validate_options,
	rpc: { plan: { access: 'read', call: plan } }
};
