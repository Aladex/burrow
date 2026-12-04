// SPDX-License-Identifier: MIT
// A scripted AdGuard VPN API for the provider's tests and the contract suite.
// Where each answer's shape comes from:
//
//   * the device authorization and the token endpoint
//     (auth.adguard.io/oauth/device_authorization and /oauth/token, the
//     client id adguard-vpn-cli, scope trust, a form body, the token
//     endpoint's Basic header with the client id and an empty secret, a code
//     that lives 1799 s with a 10 s interval, a token answer
//     { access_token, token_type: bearer, expires_in: 2628000, scope } with no
//     refresh token, invalid_client for an unknown client id): measured
//     against the service. The verification_uri is the standard field of
//     RFC 8628, given here as the page the complete URI points at; the error
//     answers (authorization_pending, slow_down, expired_token, access_denied,
//     invalid_grant) are RFC 8628's;
//   * the license (account/api/1.0/products/licenses/vpn.json with the
//     Bearer token: { token, tokens: [ { token, license_status,
//     time_expires_sec, time_expires_iso, license_key, max_devices_count,
//     vpn_subscription } ] }), the locations (api/v2/locations/extension
//     with app_id, token and language in the query: { locations: [ { id
//     (base64), country_name, country_code, city_name, premium_only,
//     latitude, longitude, ping_bonus, endpoints: [ { domain_name,
//     ipsec_domain_name, ipsec_remote_identifier, ipv4_address,
//     ipv6_address, public_key } ], virtual } ] }) and the proxy credentials
//     (api/v1/proxy_credentials, POST with the query app_id, token,
//     send_technical_interaction_data, send_crash_reports, version,
//     language, system_language: { license_status, time_expires_sec, result:
//     { credentials, expires_in_sec } }, and a 400 whose body is that same
//     object with license_status LIMIT_EXCEEDED): the shapes are the GPL
//     browser extension's (src/background/api/accountApi.ts, vpnApi.ts,
//     providers/vpnProvider.ts); credentials that last 604799 s and are the
//     same again for the same app id, different for another, were measured.
//     How the service refuses a token that is no longer valid was not
//     measured: this world answers 401.
//
// Every value below (codes, tokens, ids, addresses, names) is made up.
//
// Scenarios, as the contract suite sets them: 'ok', 'network_down' (no
// response), 'server_error' (503), 'rate_limited' (429 with Retry-After),
// 'session_expired' (every call that carries a token answers 401).
//
// The device flow: a code is confirmed after `confirm_after` polls (2 by
// default: the first answers authorization_pending), or at once by
// world.confirm(code). world.expire(code) and world.deny(code) end it. A code
// whose token was handed out answers invalid_grant. A poll sooner than the
// code's interval after the previous one answers slow_down and adds five
// seconds, as RFC 8628 §3.5 says.

'use strict';

const AUTH = 'https://auth.adguard.io';
const API = 'https://api.adguard.io';
const CLIENT_ID = 'adguard-vpn-cli';
const CLIENT_BASIC = 'Basic ' + b64enc(CLIENT_ID + ':');
const LICENSE_URL = API + '/account/api/1.0/products/licenses/vpn.json';
const LOCATIONS_PATH = API + '/api/v2/locations/extension';
const CREDENTIALS_PATH = API + '/api/v1/proxy_credentials';

// The query of a URL as an object, and the URL without it.
function split_url(url) {
	let i = index(url, '?');
	if (i < 0)
		return { path: url, query: {}, keys: [] };
	let q = {}, ks = [];
	for (let part in split(substr(url, i + 1), '&')) {
		let kv = split(part, '=', 2);
		let k = kv[0];
		let v = replace(kv[1] || '', /%([0-9A-Fa-f]{2})/g, (m, h) => chr(hex(h)));
		push(ks, k);
		q[k] = v;
	}
	return { path: substr(url, 0, i), query: q, keys: ks };
}

// The locations the service lists: Frankfurt and Amsterdam on every plan, a
// premium one, a virtual one, and one whose only endpoint has no IPv4
// address (the router cannot reach it, so it is left out).
const LOCATIONS = [
	{ id: 'REUtRlJBLTAx', country_name: 'Germany', country_code: 'DE', city_name: 'Frankfurt',
	  premium_only: false, latitude: 50.1109, longitude: 8.6821, ping_bonus: 0, virtual: false,
	  endpoints: [ { domain_name: 'de-fra-01.example-vpn.invalid', ipsec_domain_name: '', ipsec_remote_identifier: '',
	                 ipv4_address: '192.0.2.10', ipv6_address: '2001:db8::10', public_key: '' } ] },
	{ id: 'TkwtQU1TLTAx', country_name: 'Netherlands', country_code: 'NL', city_name: 'Amsterdam',
	  premium_only: false, latitude: 52.3676, longitude: 4.9041, ping_bonus: 0, virtual: false,
	  endpoints: [ { domain_name: 'nl-ams-01.example-vpn.invalid', ipsec_domain_name: '', ipsec_remote_identifier: '',
	                 ipv4_address: '192.0.2.20', ipv6_address: '', public_key: '' } ] },
	{ id: 'VVMtTllDKzAx/w==', country_name: 'United States', country_code: 'US', city_name: 'New York',
	  premium_only: true, latitude: 40.7128, longitude: -74.006, ping_bonus: 10, virtual: false,
	  endpoints: [ { domain_name: 'us-nyc-01.example-vpn.invalid', ipsec_domain_name: '', ipsec_remote_identifier: '',
	                 ipv4_address: '192.0.2.30', ipv6_address: '', public_key: '' } ] },
	{ id: 'QUQtVklSLTAx', country_name: 'Andorra', country_code: 'AD', city_name: 'Andorra la Vella',
	  premium_only: true, latitude: 42.5063, longitude: 1.5218, ping_bonus: 0, virtual: true,
	  endpoints: [ { domain_name: 'ad-ala-01.example-vpn.invalid', ipsec_domain_name: '', ipsec_remote_identifier: '',
	                 ipv4_address: '192.0.2.40', ipv6_address: '', public_key: '' } ] },
	{ id: 'U0UtU1RPLTAx', country_name: 'Sweden', country_code: 'SE', city_name: 'Stockholm',
	  premium_only: false, latitude: 59.3293, longitude: 18.0686, ping_bonus: 0, virtual: false,
	  endpoints: [ { domain_name: 'se-sto-01.example-vpn.invalid', ipsec_domain_name: '', ipsec_remote_identifier: '',
	                 ipv4_address: '', ipv6_address: '2001:db8::50', public_key: '' } ] }
];

function make(env, opts) {
	let now = (env && env.now) ? env.now : time;
	opts = opts || {};
	let seq = 0;
	let world = {
		scenario: 'ok',
		codes: {},              // device_code -> { user_code, polls, interval, last_poll, state }
		access: {},             // access token -> true while valid
		vpn_tokens: {},         // vpn token -> true while valid
		confirm_after: 2,
		// The license the service reports for this account.
		license: { status: 'VALID', premium: true, expires_in: 365 * 86400, max_devices: 10 },
		// A vpn token answered for the next license read; null: the account's current one.
		next_vpn_token: null,
		cred_status: 'VALID',
		cred_by_app: {},        // app_id -> credentials
		locations: LOCATIONS,
		log: [],                // { kind, url, form?, headers } of every request that reached the world
		calls: 0
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let kind_of = function(req, u) {
		if (u.path == AUTH + '/oauth/device_authorization')
			return 'device_authorization';
		if (u.path == AUTH + '/oauth/token')
			return 'token';
		if (u.path == LICENSE_URL)
			return 'license';
		if (u.path == LOCATIONS_PATH)
			return 'locations';
		if (u.path == CREDENTIALS_PATH)
			return 'credentials';
		return 'other';
	};

	world.confirm = function(code) {
		if (world.codes[code])
			world.codes[code].state = 'confirmed';
	};
	world.expire = function(code) {
		if (world.codes[code])
			world.codes[code].state = 'expired';
	};
	world.deny = function(code) {
		if (world.codes[code])
			world.codes[code].state = 'denied';
	};
	world.count = function(kind) {
		return length(filter(world.log, (r) => r.kind == kind));
	};
	// The token the service handed out last, and the vpn token of the account.
	world.vpn_token = 'vt-' + (opts.vpn_tag || 'Qh27Lc94Wm61Zs08Pd35');

	world.respond = function(req) {
		world.calls++;
		let u = split_url(req.url);
		let kind = kind_of(req, u);
		push(world.log, { kind: kind, url: req.url, method: req.method, form: req.form, headers: req.headers,
			query: u.query, keys: u.keys });
		let sc = world.scenario;
		if (sc == 'network_down')
			return null;
		if (sc == 'rate_limited')
			return reply(429, { error: 'Too many requests' }, { 'Retry-After': '30' });
		if (sc == 'server_error')
			return reply(503, '<html>Service Unavailable</html>');
		if (world.hook) {
			let h = world.hook(req, kind);
			if (h != null)
				return h;
		}

		if (kind == 'device_authorization') {
			let f = req.form || {};
			if (req.method != 'POST' || f.client_id != CLIENT_ID || f.response_type != 'device_code' || f.scope != 'trust')
				return reply(400, { error: 'invalid_client', error_description: 'Client authentication failed' });
			let code = sprintf('dc-%d-Ym40Xr17Ka82Nw53Tf', ++seq);
			let user = sprintf('ADG-%04d', seq);
			world.codes[code] = { user_code: user, polls: 0, interval: 10, last_poll: null, state: 'waiting' };
			world.last_code = code;
			return reply(200, { device_code: code, user_code: user,
				verification_uri: AUTH + '/device_code',
				verification_uri_complete: AUTH + '/device_code?user_code=' + user,
				expires_in: 1799, interval: 10 });
		}
		if (kind == 'token') {
			let a = req.headers ? (req.headers['Authorization'] || req.headers['authorization']) : null;
			if (a != CLIENT_BASIC)
				return reply(401, { error: 'invalid_client' });
			let f = req.form || {};
			let c = world.codes[f.device_code];
			if (f.grant_type != 'device_code' || !c)
				return reply(400, { error: 'invalid_grant', error_description: 'Invalid device code' });
			if (c.state == 'redeemed')
				return reply(400, { error: 'invalid_grant', error_description: 'The device code was already used' });
			if (c.state == 'expired')
				return reply(400, { error: 'expired_token', error_description: 'The device code has expired' });
			if (c.state == 'denied')
				return reply(400, { error: 'access_denied', error_description: 'The user denied the request' });
			let t = now();
			if (c.last_poll != null && t - c.last_poll < c.interval) {
				c.interval += 5;
				c.last_poll = t;
				return reply(400, { error: 'slow_down' });
			}
			c.last_poll = t;
			c.polls++;
			if (c.state != 'confirmed' && c.polls < world.confirm_after)
				return reply(400, { error: 'authorization_pending' });
			c.state = 'redeemed';
			let tok = sprintf('at-%d-Vb61Ws28Jq97Hn40Ce', ++seq);
			world.access[tok] = true;
			return reply(200, { access_token: tok, token_type: 'bearer', expires_in: 2628000, scope: 'trust' });
		}

		if (kind == 'license') {
			let a = req.headers ? (req.headers['Authorization'] || req.headers['authorization']) : null;
			let m = a ? match(a, /^Bearer (.+)$/) : null;
			if (sc == 'session_expired' || !m || !world.access[m[1]])
				return reply(401, { error: 'unauthorized' });
			if (world.next_vpn_token != null) {
				world.vpn_token = world.next_vpn_token;
				world.next_vpn_token = null;
			}
			world.vpn_tokens[world.vpn_token] = true;
			if (world.license_body != null)
				return reply(200, world.license_body);
			let l = world.license;
			let exp = now() + l.expires_in;
			return reply(200, { token: world.vpn_token, tokens: [ {
				token: world.vpn_token, license_status: l.status, time_expires_sec: exp,
				time_expires_iso: 'unused-by-the-router', license_key: l.premium ? 'LK-Zt73Qa18Bm42' : null,
				max_devices_count: l.max_devices, vpn_subscription: null } ] });
		}

		// Everything below authenticates with the vpn token in the query.
		let vt = u.query.token;
		if (sc == 'session_expired' || !vt || !world.vpn_tokens[vt])
			return reply(401, { error: 'unauthorized' });
		if (kind == 'locations') {
			if (req.method != 'GET' || !u.query.app_id)
				return reply(400, { error: 'bad request' });
			if (world.locations_body != null)
				return reply(200, world.locations_body);
			return reply(200, { locations: world.locations });
		}
		if (kind == 'credentials') {
			if (req.method != 'POST' || !u.query.app_id || !u.query.version)
				return reply(400, { error: 'bad request' });
			let app = u.query.app_id;
			if (!world.cred_by_app[app])
				world.cred_by_app[app] = sprintf('pc-%d-Rk38Fz05Gy64Ut71', ++seq);
			let body = { license_status: world.cred_status, time_expires_sec: now() + 365 * 86400,
				result: { credentials: world.cred_by_app[app], expires_in_sec: 604799 } };
			if (world.cred_status == 'VALID')
				return reply(200, body);
			if (world.cred_status == 'LIMIT_EXCEEDED')
				return reply(400, body);
			return reply(400, { license_status: world.cred_status, time_expires_sec: now() - 86400,
				result: { credentials: null, expires_in_sec: 0 } });
		}
		return reply(404, { error: 'not found' });
	};

	return world;
}

return { make, AUTH, API, CLIENT_ID, CLIENT_BASIC, LICENSE_URL, LOCATIONS_PATH, CREDENTIALS_PATH, LOCATIONS, split_url };
