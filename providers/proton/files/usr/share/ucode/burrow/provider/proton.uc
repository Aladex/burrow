// SPDX-License-Identifier: MIT
// The Proton VPN provider for burrow (unofficial; Proton VPN is a trademark
// of Proton AG). It translates between the provider contract
// (docs/provider-contract.md) and Proton's API; everything else — UCI, the
// interface, routing, selection, storage — is the core's.
//
// Sign-in is SRP-6a, and SRP needs 2048-bit modular exponentiation, which
// ucode cannot do. So the browser computes the proof (native BigInt in the
// LuCI plugin) and this module only relays the HTTP steps:
//   1. { step: 'info', username }   POST /auth/info  -> SRP parameters
//   2. the browser computes the client ephemeral and proof; the password
//      never leaves it
//   3. { step: 'proof', … }         POST /auth       -> session tokens
//   4. { step: 'totp', code }       POST /auth/2fa   (when 2FA is on)
//
// The key is a Proton certificate: an Ed25519 key registered with the API,
// from which the WireGuard key is derived (see proton/keys.uc). It is valid on
// every server, so a peer is pure arithmetic over the server record.
//
// Beside UDP, a server takes the same WireGuard over TLS and over TCP, at port
// 443 of the address it is entered at and with the same key. The core's relay
// speaks both; peer() only says where it connects to.

'use strict';

const C = require('burrow.contract');
const API = require('burrow.provider.proton.api');
const KEYS = require('burrow.provider.proton.keys');
const LOGICALS = require('burrow.provider.proton.logicals');
const VERSIONS = require('burrow.provider.proton.versions');
const RANDOM = require('burrow.provider.proton.random');

const fail = API.fail;

// The tunnel addresses and resolvers every Proton certificate gets: Proton
// assigns the same ones to every WireGuard client.
//
// The IPv6 address is deliberately NOT the one Proton publishes, and this
// looks wrong until it is measured. Their web client still writes
// 2a07:b944::2:2/128 into every generated config, and every third-party guide
// repeats it — but that address is one-way. Measured on a live tunnel with no
// NAT of any kind in the path: a request sourced from 2a07:b944::2:2 is
// forwarded and answered (Cloudflare replies in ~25 ms), but the reply comes
// back addressed to fd54:20a4:d33b:b10c:0:2:0:2, which the router does not
// hold, so nothing ever arrives. Sourcing from the fd54 address instead gives
// a complete round trip (0% loss, ~18 ms, TCP sessions reaching ESTABLISHED).
// The fd54 prefix is a Proton-side constant, not per session and not per
// account: identical across three gateways in two countries, and reported
// independently by an unrelated user on a different account. Do not "fix"
// this back to the documented address: that silently breaks IPv6 for every
// client behind the tunnel. The v6 resolver is the counterpart of the
// address, and answers: verified live, it resolves A and AAAA records through
// the tunnel.
const ADDRESS4 = '10.2.0.2/32';
const ADDRESS6 = 'fd54:20a4:d33b:b10c:0:2:0:2/128';
const DNS4 = '10.2.0.1';
const DNS6 = 'fd54:20a4:d33b:b10c:0:2:0:1';
const KEEPALIVE = 25;

// Without a RefreshTime from the API a certificate is renewed after 300 of
// its 365 days.
const CERT_RENEW_DAYS = 300;
const CERT_PAGE_SIZE = 50;
// The shortest life the API grants. A certificate cannot be revoked with a
// VPN session (403/Code 9100), but a renewal supersedes the previous
// registration of the same key, so renewing a doomed one to ten minutes turns
// "squats a device slot for a year" into "gone before anyone notices".
const CERT_MIN_DURATION = '10 minutes';

// The logicals body is ~13 MB; it is refused above this.
const LOGICALS_MAX = 24 * 1024 * 1024;

const HOP_MODES = [
	{ id: 'standard', entry: 'none', ipv6: true },
	{ id: 'secure_core', entry: 'fixed', ipv6: false },
	{ id: 'tor', entry: 'none', ipv6: false }
];

// The transports beside UDP, in every hop mode, and the port they connect to.
const TRANSPORTS = [
	{ id: 'tls', mode: 'proton-tls' },
	{ id: 'tcp', mode: 'proton-tcp' }
];
const RELAY_PORT = 443;

const capabilities = {
	login: 'browser_srp',
	hop_modes: HOP_MODES,
	transports: TRANSPORTS,
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ DNS4 ], v6: [ DNS6 ] } ],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: true,
	// One list for every Proton account, fetched with the session of the
	// highest plan signed in; each account is offered the servers its plan
	// includes (Server.tier against account_info's tier).
	tiered: true,
	features: [ 'p2p', 'streaming', 'free' ],
	options: [
		// Empty means the version built into this package.
		{ name: 'app_version', scope: 'account', type: 'string', default: '',
		  pattern: API.APP_VERSION_RE }
	]
};

// ── Session ──────────────────────────────────────────────────────────────

// Local only: the UI polls this every few seconds.
function session_status(ctx) {
	let s = API.session_load(ctx);
	if (!s)
		return { logged_in: false, action: 'login' };
	let exp = (type(s.session_expires_at) == 'int' && s.session_expires_at > 0) ? s.session_expires_at : null;
	if (s.twofa)
		return { logged_in: false, action: 'second_factor' };
	// Only the session horizon forces a new sign-in. The access token is
	// rotated silently, so its expiry never surfaces as "sign in again".
	if (exp != null && exp <= ctx.now())
		return { logged_in: false, action: 'login', expires_at: exp };
	let st = { logged_in: true };
	if (exp != null)
		st.expires_at = exp;
	return st;
}

const B64_RE = /^[A-Za-z0-9+\/=]+$/;

// Step 1: the SRP parameters for the browser. The PGP signature on Modulus
// is not verified here; the browser strips the armor and validates the group
// mathematically.
function login_info(ctx, payload) {
	let username = trim('' + (payload.username || ''));
	if (!length(username) || length(username) > 128 || !API.one_line(username))
		return fail('invalid_input', 'a username of 1 to 128 characters is required');
	let res = API.request(ctx, { method: 'POST', path: '/auth/info', body: { Username: username } });
	if (res.status != 200) {
		API.log_failure(ctx, '/auth/info', res);
		return { ok: false, error: API.error_of(res, 'login') };
	}
	let d = res.data;
	if (type(d) != 'object' || !d.Modulus || !d.ServerEphemeral || !d.SRPSession)
		return fail('provider', 'incomplete SRP parameters in the /auth/info response');
	return { ok: false, next: { step: 'proof', data: {
		modulus: d.Modulus,
		server_ephemeral: d.ServerEphemeral,
		salt: d.Salt || '',
		srp_session: d.SRPSession,
		version: (d.Version != null) ? d.Version : 4
	} } };
}

// Step 3: the proof, and with it the session.
function login_proof(ctx, payload) {
	let p = {};
	for (let k in [ 'username', 'srp_session', 'client_ephemeral', 'client_proof' ])
		p[k] = trim('' + (payload[k] || ''));
	if (!length(p.username) || !length(p.srp_session) ||
	    !length(p.client_ephemeral) || !length(p.client_proof))
		return fail('invalid_input', 'incomplete SRP proof');
	if (!API.one_line(p.client_ephemeral) || !match(p.client_ephemeral, B64_RE) ||
	    !API.one_line(p.client_proof) || !match(p.client_proof, B64_RE))
		return fail('invalid_input', 'malformed SRP proof encoding');

	let res = API.request(ctx, { method: 'POST', path: '/auth', body: {
		Username: p.username, SRPSession: p.srp_session,
		ClientEphemeral: p.client_ephemeral, ClientProof: p.client_proof } });
	if (res.status != 200) {
		API.log_failure(ctx, '/auth', res);
		return { ok: false, error: API.error_of(res, 'login') };
	}
	let d = res.data;
	if (type(d) != 'object' || !d.UID || !d.AccessToken || !d.RefreshToken)
		return fail('provider', 'incomplete session in the /auth response');

	// A 2FA field means the scope stays limited until the code is sent.
	let twofa = (type(d['2FA']) == 'object' && d['2FA'].Enabled) || d.TwoFactor ? true : false;
	let now = ctx.now();
	let session = {
		uid: d.UID,
		access_token: d.AccessToken,
		refresh_token: d.RefreshToken,
		access_expires_at: now + (d.ExpiresIn || API.ACCESS_TOKEN_TTL),
		session_expires_at: now + API.SESSION_MAX_AGE,
		scope: d.Scope || '',
		twofa: twofa,
		created_at: now
	};
	if (!API.session_store(ctx, session))
		return fail('provider', 'could not store the session');
	ctx.log('signed in' + (twofa ? ' (2FA code still required)' : ''));
	// ServerProof goes back to the browser, which checks it against what it
	// derived: that is how the server is authenticated, so it is never dropped.
	let data = { server_proof: d.ServerProof || '' };
	if (twofa)
		return { ok: false, next: { step: 'totp', data: data } };
	return { ok: true, data: data };
}

// Step 4: the second factor. A wrong code leaves the pending session alone,
// so the user can retype it without redoing SRP.
function login_totp(ctx, payload) {
	let s = API.session_load(ctx);
	if (!s)
		return fail('not_logged_in', 'no pending sign-in; start again');
	let code = trim('' + (payload.code || ''));
	if (!match(code, /^[0-9]{6,8}$/) || !API.one_line(code))
		return fail('second_factor', 'the code must be 6 to 8 digits');
	let res = API.request(ctx, { method: 'POST', path: '/auth/2fa',
		body: { TwoFactorCode: code } }, s);
	if (res.status != 200) {
		API.log_failure(ctx, '/auth/2fa', res);
		let err = API.error_of(res, 'totp');
		// The API no longer knows the pending session: it is gone, and the
		// sign-in starts over.
		if (err.code == 'session_expired')
			API.session_store(ctx, null);
		return { ok: false, error: err };
	}
	s.twofa = false;
	if (type(res.data) == 'object' && res.data.Scope)
		s.scope = res.data.Scope;
	if (!API.session_store(ctx, s))
		return fail('provider', 'could not store the session');
	return { ok: true };
}

function login(ctx, payload) {
	if (type(payload) != 'object')
		return fail('invalid_input', 'the login payload must be an object');
	let step = payload.step || 'info';
	if (step == 'info')
		return login_info(ctx, payload);
	if (step == 'proof')
		return login_proof(ctx, payload);
	if (step == 'totp')
		return login_totp(ctx, payload);
	return fail('invalid_input', 'unknown login step');
}

// Best-effort revocation, then the session is forgotten whatever the API said.
function logout(ctx) {
	let s = API.session_load(ctx);
	if (s)
		API.request(ctx, { method: 'DELETE', path: '/auth' }, s);
	API.session_store(ctx, null);
	return { ok: true };
}

// Cheap when nothing is due: no request at all. `{ force: true }` refreshes
// whatever the clock says (the "refresh now" a user can ask for); without a
// session that is not_logged_in rather than a silent ok, because something
// was asked for that cannot be done.
function maintain(ctx, opts) {
	let force = type(opts) == 'object' && opts.force === true;
	let s = API.session_load(ctx);
	if (!s)
		return force ? fail('not_logged_in', 'there is no session to refresh') : { ok: true };
	if (!force && !API.refresh_due(s, ctx.now()))
		return { ok: true };
	return API.refresh(ctx);
}

// ── Account ──────────────────────────────────────────────────────────────

// The certificates on the account, newest page first, walked with BeginID.
// For WireGuard this is the only honest measure of how much of the plan's
// device allowance is used: /vpn/v1/sessions counts the legacy OpenVPN/IKEv2
// sessions and stays empty however many tunnels are up.
function certificate_list(ctx) {
	let out = [];
	let begin = '';
	// Bounded: an API that never shrinks a page must not spin forever.
	for (let page = 0; page < 20; page++) {
		let path = '/vpn/v1/certificate/all?Mode=persistent&Limit=' + CERT_PAGE_SIZE;
		if (length(begin))
			path += '&BeginID=' + begin;
		let a = API.authed(ctx, { method: 'GET', path: path });
		if (a.error)
			return { error: a.error };
		if (a.res.status != 200)
			return { error: API.error_of(a.res, 'call') };
		let list = (type(a.res.data) == 'object' && type(a.res.data.Certificates) == 'array')
			? a.res.data.Certificates : [];
		for (let c in list)
			if (type(c) == 'object')
				push(out, {
					serial: '' + (c.SerialNumber || ''),
					device_name: c.DeviceName || '',
					expires_at: +c.ExpirationTime || 0,
					// Every entry carries its PEM public key, which is all a
					// tombstone needs: any certificate on the account can be
					// retired, including ones this router has no seed for.
					client_key: c.ClientKey || ''
				});
		if (length(list) < CERT_PAGE_SIZE || !length(out))
			break;
		begin = out[length(out) - 1].serial;
		if (!API.one_line(begin) || !match(begin, /^[A-Za-z0-9=_-]+$/))
			break;
	}
	return { ok: true, certificates: out };
}

// Plan limits and how much of them the account's certificates use. The
// legacy OpenVPN/IKEv2 credentials in VPN.Name / VPN.Password are never
// passed on.
function account_info(ctx) {
	let a = API.authed(ctx, { method: 'GET', path: '/vpn' });
	if (a.error)
		return { ok: false, error: a.error };
	if (a.res.status != 200)
		return { ok: false, error: API.error_of(a.res, 'call') };
	let v = (type(a.res.data) == 'object') ? a.res.data.VPN : null;
	if (type(v) != 'object')
		return fail('provider', 'unexpected /vpn response');

	// A failure here must not hide the plan limits already known; the count
	// then stays null. The listing returns certificates long past their
	// expiry, so only the ones still valid count.
	let used = null;
	let certs = certificate_list(ctx);
	if (certs.ok) {
		let now = ctx.now();
		used = 0;
		for (let c in certs.certificates)
			if (c.expires_at > now)
				used++;
	}
	let account = { plan: '' + (v.PlanTitle || v.PlanName || '') };
	if (type(v.MaxConnect) == 'int')
		account.devices_max = v.MaxConnect;
	if (used != null)
		account.devices_used = used;
	if (v.MaxTier != null)
		account.tier = v.MaxTier;
	return { ok: true, account: account };
}

// ── Servers ──────────────────────────────────────────────────────────────

// GET /vpn/logicals (authenticated; 401 without a session) in large mode:
// the ~13 MB body arrives raw and is walked one logical at a time.
function fetch_servers(ctx) {
	if (!API.session_load(ctx))
		return fail('not_logged_in', 'the Proton server list needs a signed-in account');
	ctx.progress({ stage: 'download' });
	let a = API.authed(ctx, { method: 'GET', path: '/vpn/logicals', large: true,
		max_size: LOGICALS_MAX, timeout: 180 });
	if (a.error)
		return { ok: false, error: a.error };
	let res = a.res;
	a = null;
	if (res.status != 200)
		return { ok: false, error: API.error_of(res, 'call') };
	ctx.progress({ stage: 'normalize' });
	let body = res.body;
	res = null;
	let acc = LOGICALS.normalize_body(body, ctx.log);
	body = null;
	if (!acc)
		return fail('provider', 'unexpected /vpn/logicals response');
	if (acc.dropped)
		ctx.log(sprintf('servers: %d logical(s) skipped as malformed', acc.dropped));
	return { ok: true, servers: acc.servers };
}

// ── Keys ─────────────────────────────────────────────────────────────────

// POST /vpn/v1/certificate. Returns { cert } or { error }.
function certificate_create(ctx, pem, renew, duration) {
	let body = KEYS.certificate_body(pem, 'persistent', KEYS.CERT_MAX_DAYS, renew, duration);
	let a = API.authed(ctx, { method: 'POST', path: '/vpn/v1/certificate', body: body });
	if (a.error)
		return { error: a.error };
	if (a.res.status != 200)
		return { error: API.error_of(a.res, 'call') };
	let d = a.res.data;
	if (type(d) != 'object' || !d.SerialNumber)
		return { error: { code: 'provider', message: 'unexpected certificate response' } };
	return { cert: {
		serial: '' + d.SerialNumber,
		expires_at: +d.ExpirationTime || 0,
		refresh_at: +d.RefreshTime || 0
	} };
}

// The registration the core stores. RefreshTime is Proton saying when it
// wants a renewal (about 75% into the lifetime); without one, the renewal
// falls 300 days into the year, as it always has.
function registration_of(ctx, cert, wg_private) {
	let r = {
		private_key: wg_private,
		addresses: [ ADDRESS4, ADDRESS6 ],
		id: cert.serial,
		name: KEYS.DEVICE_NAME
	};
	let pub = KEYS.wg_public(ctx, wg_private);
	if (pub)
		r.public_key = pub;
	if (cert.expires_at > 0) {
		r.expires_at = cert.expires_at;
		let at = (cert.refresh_at > 0) ? cert.refresh_at
			: cert.expires_at - (KEYS.CERT_MAX_DAYS - CERT_RENEW_DAYS) * 86400;
		if (at > cert.expires_at)
			at = cert.expires_at;
		if (at > 0)
			r.refresh_at = at;
	}
	return r;
}

// key is always null (key_source 'provider'). Without `prev` a new Ed25519
// key is made and registered, and its seed is stored only after the API
// accepted it; with `prev` the same key is registered again (Renew).
function register_key(ctx, key, prev) {
	if (ctx.instance == null || ctx.instance_secrets == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (key != null)
		return fail('invalid_input', 'Proton keys are made by the provider; no key is passed in');
	if (!API.session_load(ctx))
		return fail('not_logged_in', 'not signed in to Proton VPN');

	if (prev == null) {
		let kp = KEYS.generate(ctx);
		if (kp.error)
			return fail('provider', kp.error);
		let c = certificate_create(ctx, kp.pem_public, false, null);
		if (c.error)
			return { ok: false, error: c.error };
		if (!ctx.instance_secrets.set('key_seed', kp.key_seed))
			return fail('provider', 'could not store the key seed');
		ctx.log('registered a certificate for ' + ctx.instance);
		return { ok: true, registration: registration_of(ctx, c.cert, kp.wg_private) };
	}

	let seed = ctx.instance_secrets.get('key_seed');
	if (!KEYS.is_seed(seed))
		return fail('invalid_input', 'this instance has no stored key to renew; register it anew');
	let pem = KEYS.pem_from_seed(ctx, seed);
	if (pem.error)
		return fail('provider', pem.error);
	let wg = KEYS.wg_private(ctx, seed);
	if (wg.error)
		return fail('provider', wg.error);
	let c = certificate_create(ctx, pem.pem_public, true, null);
	if (c.error)
		return { ok: false, error: c.error };
	// A renewal with Renew supersedes the old registration server-side; the
	// delete is belt and braces and is expected to be refused (403/9100).
	if (type(prev) == 'object' && prev.id != null && '' + prev.id != c.cert.serial) {
		let s = API.session_load(ctx);
		if (s) {
			let res = API.request(ctx, { method: 'DELETE', path: '/vpn/v1/certificate',
				body: { SerialNumber: '' + prev.id } }, s);
			if (res.status != 200 && res.status != 403)
				ctx.log('could not drop the superseded certificate ' + prev.id + ': ' + API.message_of(res));
		}
	}
	ctx.log('renewed the certificate for ' + ctx.instance);
	return { ok: true, registration: registration_of(ctx, c.cert, wg.wg_private) };
}

// A certificate cannot be revoked with a VPN session (403/Code 9100: only a
// full web session on account.protonvpn.com can), so it is shortened to
// minutes instead and reported as retained.
function unregister_key(ctx, registration) {
	if (ctx.instance == null || ctx.instance_secrets == null)
		return fail('invalid_input', 'unregister_key() needs an instance context');
	let serial = (type(registration) == 'object' && registration.id != null) ? '' + registration.id : null;
	if (serial == null || !length(serial))
		return { ok: true };
	if (!API.session_load(ctx))
		return fail('not_logged_in', 'not signed in to Proton VPN; the certificate stays on the account until it expires');

	let shortened = { ok: true, retained: true,
		message: 'Proton certificates cannot be revoked with a VPN session; this one was set to expire within minutes' };
	let seed = ctx.instance_secrets.get('key_seed');
	if (KEYS.is_seed(seed)) {
		let pem = KEYS.pem_from_seed(ctx, seed);
		if (!pem.error) {
			let t = certificate_create(ctx, pem.pem_public, true, CERT_MIN_DURATION);
			if (!t.error)
				return shortened;
			ctx.log('could not shorten the certificate of ' + ctx.instance + ': ' + t.error.message);
		}
	}
	// No seed (an instance from before the seed was kept): the listing hands
	// back the public key of every certificate, so look this one up.
	let listed = certificate_list(ctx);
	if (listed.ok)
		for (let c in listed.certificates) {
			if (c.serial != serial || !length(c.client_key))
				continue;
			let t = certificate_create(ctx, c.client_key, true, CERT_MIN_DURATION);
			if (!t.error)
				return shortened;
			break;
		}
	// Everything above failed. The delete is kept because the scope may widen.
	let s = API.session_load(ctx);
	if (!s)
		return fail('session_expired', 'the session ended; the certificate stays on the account until it expires');
	let res = API.request(ctx, { method: 'DELETE', path: '/vpn/v1/certificate',
		body: { SerialNumber: serial } }, s);
	if (res.status == 200)
		return { ok: true };
	if (res.status == 403)
		return { ok: true, retained: true,
			message: 'the VPN scope cannot revoke certificates; certificate ' + serial +
				' stays on the account until it expires; remove it under Downloads -> ' +
				'WireGuard configuration at account.protonvpn.com' };
	return { ok: false, error: API.error_of(res, 'call') };
}

// ── Peer ─────────────────────────────────────────────────────────────────

// Offline: one endpoint of the server, its own port and key. Every Proton
// mode is a single hop to the server record (Secure Core's entry is part of
// the logical), so an entry server is never accepted. A logical with several
// physical servers spreads its users over them: the endpoint is picked at
// random, as the relays of one logical always were, and its host, port and
// key always come from that one endpoint. `transport` is passed only for one
// of TRANSPORTS: the relay then connects to the same endpoint's address.
function peer(ctx, server, hop_mode, entry, transport) {
	let mode = null;
	for (let m in HOP_MODES)
		if (m.id == hop_mode)
			mode = m;
	if (!mode)
		return fail('invalid_input', sprintf('hop mode %J is not a Proton hop mode', hop_mode));
	if (transport != null && !length(filter(TRANSPORTS, (t) => t.id == transport)))
		return fail('invalid_input', sprintf('transport %J is not a Proton transport', transport));
	if (entry != null)
		return fail('invalid_input', 'Proton hop modes take no entry server');
	if (type(server) != 'object' || type(server.hop_modes) != 'array' || index(server.hop_modes, hop_mode) < 0)
		return fail('invalid_input', sprintf('this server does not carry hop mode "%s"', hop_mode));
	let eps = (type(server.endpoints) == 'array') ? server.endpoints : [];
	let e = length(eps) ? eps[RANDOM.below(length(eps))] : null;
	if (type(e) != 'object' || e.host == null || e.public_key == null)
		return fail('invalid_input', 'the server record has no endpoint');
	let p = {
		endpoint_host: e.host,
		endpoint_port: e.port || LOGICALS.WG_PORT,
		public_key: e.public_key,
		allowed_ips: [ '0.0.0.0/0', '::/0' ],
		persistent_keepalive: KEEPALIVE
	};
	if (transport != null) {
		// The relay takes an address, never a name it would have to look up.
		if (!C.is_relay_host(e.host))
			return fail('invalid_input', 'this server has no IPv4 address to connect to over TCP or TLS');
		p.relay = { host: e.host, port: RELAY_PORT };
	}
	return { ok: true, peer: p };
}

// ── rpc ──────────────────────────────────────────────────────────────────

const rpc = {
	// The version picker: what the official client has released.
	client_versions: { access: 'read', call: function(ctx, args) {
		return VERSIONS.client_versions(ctx);
	} },
	// The value sent today and the built-in one, without a network round
	// trip: the settings page labels its "built into the package" choice
	// with it before anybody presses a button.
	app_version: { access: 'read', call: function(ctx, args) {
		return { ok: true, builtin: API.PM_APPVERSION, configured: API.app_version(ctx) };
	} }
};

return {
	contract_version: 2,
	id: 'proton',
	name: 'Proton VPN',
	capabilities: capabilities,
	session_status, login, logout, maintain, account_info,
	fetch_servers, register_key, unregister_key, peer,
	rpc: rpc
};
