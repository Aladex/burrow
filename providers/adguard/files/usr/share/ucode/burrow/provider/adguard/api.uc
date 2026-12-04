// SPDX-License-Identifier: MIT
// The AdGuard VPN service as the provider sees it: where each request goes,
// what it carries, and what each answer means. Every reader here takes an
// answer apart field by field and says what it found or why it found nothing:
// an answer that does not read is never taken for an empty one.
//
// The requests are the ones measured against the service: the device
// authorization and the token endpoint with the client id adguard-vpn-cli
// (scope trust, a form body, the token endpoint's Basic header with an empty
// secret), the license with the Bearer token, the locations and the proxy
// credentials with the account's vpn token and its application id in the
// query. The answers' shapes are those of AdGuard's own GPL browser
// extension.

'use strict';

const AUTH = 'https://auth.adguard.io';
const API = 'https://api.adguard.io';
const CLIENT_ID = 'adguard-vpn-cli';
const TIMEOUT = 30;

// The shortest-lived things the service hands out are minutes away; an
// answer that says less than this is read as this.
const MIN_INTERVAL = 1;
const DEFAULT_INTERVAL = 5;

// One line of at most `max` characters, for a text the service wrote.
function line(s, max) {
	if (type(s) != 'string')
		return null;
	s = trim(replace(s, /[[:cntrl:]]+/g, ' '));
	if (!length(s))
		return null;
	return (length(s) > (max || 200)) ? substr(s, 0, max || 200) + '…' : s;
}

function fail(code, message, extra) {
	let e = { code: code, message: line(message, 500) || code };
	for (let k, v in (extra || {}))
		e[k] = v;
	return { ok: false, error: e };
}

// RFC 3986 unreserved characters stay, every other byte becomes %XX.
function q(s) {
	let out = [];
	for (let i = 0; i < length(s); i++) {
		let b = ord(s, i);
		if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) ||
		    b == 0x2d || b == 0x2e || b == 0x5f || b == 0x7e)
			push(out, chr(b));
		else
			push(out, sprintf('%%%02X', b));
	}
	return join('', out);
}

// A URL with its query, the fields in the order given ([ [k, v], ... ]).
function with_query(base, fields) {
	return base + '?' + join('&', map(fields, (f) => q(f[0]) + '=' + q(f[1])));
}

// ── requests ─────────────────────────────────────────────────────────────

function device_authorization() {
	return { method: 'POST', url: AUTH + '/oauth/device_authorization', timeout: TIMEOUT,
		form: { client_id: CLIENT_ID, scope: 'trust', response_type: 'device_code' } };
}

function token(device_code) {
	return { method: 'POST', url: AUTH + '/oauth/token', timeout: TIMEOUT,
		headers: { Authorization: 'Basic ' + b64enc(CLIENT_ID + ':') },
		form: { grant_type: 'device_code', device_code: device_code } };
}

function license(access_token) {
	return { method: 'GET', url: API + '/account/api/1.0/products/licenses/vpn.json', timeout: TIMEOUT,
		headers: { Authorization: 'Bearer ' + access_token } };
}

function locations(app_id, vpn_token) {
	return { method: 'GET', timeout: TIMEOUT, url: with_query(API + '/api/v2/locations/extension',
		[ [ 'app_id', app_id ], [ 'token', vpn_token ], [ 'language', 'en' ] ]) };
}

function proxy_credentials(app_id, vpn_token, version) {
	return { method: 'POST', timeout: TIMEOUT, url: with_query(API + '/api/v1/proxy_credentials', [
		[ 'app_id', app_id ], [ 'token', vpn_token ], [ 'send_technical_interaction_data', 'false' ],
		[ 'send_crash_reports', 'false' ], [ 'version', version ], [ 'language', 'en' ],
		[ 'system_language', 'en' ] ]) };
}

// ── answers ──────────────────────────────────────────────────────────────

// What the service said, in its own words when it gave any.
function said(res) {
	let j = (type(res) == 'object') ? res.json : null;
	if (type(j) == 'object')
		for (let k in [ 'error_description', 'message', 'error' ])
			if (line(j[k]))
				return line(j[k]);
	return null;
}

function retry_after(res) {
	let v = (type(res) == 'object' && type(res.headers) == 'object') ? res.headers['retry-after'] : null;
	return (type(v) == 'string' && match(v, /^[0-9]{1,6}$/)) ? int(v) : null;
}

// A failure that is not the answer's meaning: no answer, a rate limit, the
// service's own trouble, or a refusal it put into words.
function failure(res, what) {
	let st = (type(res) == 'object') ? res.status : 0;
	if (!st)
		return fail('network', what + ': the service could not be reached');
	if (st == 429) {
		let ra = retry_after(res);
		return fail('rate_limited', what + ': the service asks to slow down', (ra != null && ra > 0) ? { retry_after: ra } : null);
	}
	if (st >= 500)
		return fail('network', sprintf('%s: the service answered HTTP %d', what, st));
	let w = said(res);
	return fail('provider', what + ': ' + (w || sprintf('HTTP %d', st)));
}

// Transient: tried again later, nothing changes for good.
function transient(res) {
	let st = (type(res) == 'object') ? res.status : 0;
	return !st || st == 429 || st >= 500;
}

function is_https(s) {
	return type(s) == 'string' && length(s) <= 512 && match(s, /^https:\/\/[A-Za-z0-9.-]+(:[0-9]+)?(\/[^ \t\r\n"\\]*)?$/) != null;
}
function pos_int(v) {
	return (type(v) == 'int' && v > 0) ? v : null;
}
function text(v, max) {
	return (type(v) == 'string' && length(v) > 0 && length(v) <= (max || 1024) &&
		match(v, /[[:cntrl:]]/) == null) ? v : null;
}

// The device authorization answer: { pending } for the account, or { error }.
function read_device_authorization(res, now) {
	let j = res.json;
	if (res.status != 200 || type(j) != 'object')
		return { error: failure(res, 'device authorization') };
	let p = {
		device_code: text(j.device_code),
		user_code: text(j.user_code, 64),
		verification_uri: is_https(j.verification_uri) ? j.verification_uri : null,
		verification_uri_complete: is_https(j.verification_uri_complete) ? j.verification_uri_complete : null,
		expires_at: pos_int(j.expires_in) ? now + j.expires_in : null,
		expires_in: pos_int(j.expires_in),
		interval: pos_int(j.interval) ? ((j.interval > 3600) ? 3600 : j.interval) : DEFAULT_INTERVAL
	};
	// The measured answer carried verification_uri_complete; without the
	// plain field, that is the page the user confirms on.
	if (p.verification_uri == null)
		p.verification_uri = p.verification_uri_complete;
	if (p.device_code == null || p.user_code == null || p.verification_uri == null || p.expires_at == null)
		return { error: fail('provider', 'device authorization: the service\'s answer is not a sign-in code') };
	if (p.verification_uri_complete == null)
		delete p.verification_uri_complete;
	if (p.interval < MIN_INTERVAL)
		p.interval = MIN_INTERVAL;
	p.next_poll_at = now + p.interval;
	return { pending: p };
}

// One answer of the token endpoint, by what it means for the sign-in:
//   { token: { access_token, access_expires_at } }   signed in
//   { wait: true, slow_down: bool }                  not yet
//   { refused: message }                             the code is over: start again
//   { transient: error }                             try again at the next poll
//   { error }                                        anything else: shown, the code kept
const REFUSALS = [ 'expired_token', 'access_denied', 'invalid_grant' ];
function read_token(res, now) {
	let j = res.json;
	if (res.status == 200) {
		let t = (type(j) == 'object') ? text(j.access_token, 4096) : null;
		if (t == null)
			return { error: fail('provider', 'sign-in: the service\'s answer carries no access token') };
		let life = (type(j) == 'object') ? pos_int(j.expires_in) : null;
		return { token: { access_token: t, access_expires_at: now + (life || 30 * 86400) } };
	}
	if (transient(res))
		return { transient: failure(res, 'sign-in') };
	let e = (type(j) == 'object' && type(j.error) == 'string') ? j.error : null;
	if (res.status == 400 && (e == 'authorization_pending' || e == 'slow_down'))
		return { wait: true, slow_down: (e == 'slow_down') };
	if (res.status == 400 && index(REFUSALS, e) >= 0)
		return { refused: 'sign-in refused by the service: ' + (said(res) || e) + '; start again' };
	return { error: failure(res, 'sign-in') };
}

// The statuses a license can carry, as the service names them.
const USABLE = [ 'VALID', 'LIMIT_EXCEEDED' ];

// The license answer: { license, vpn_token } or { error }. Of the tokens
// listed, the one the answer names, else the first that has one: what the
// extension takes. A license is usable when VALID, and also when
// LIMIT_EXCEEDED: the service counts the account's other devices there, not
// this router's engines, and keeps handing out credentials under it (the
// extension uses those too); refusing would lock the router out over a
// phone. Any other status, or a license past its expiry, signs nobody in.
function read_license(res, now) {
	let j = res.json;
	if (res.status != 200)
		return { error: failure(res, 'license') };
	let list = (type(j) == 'object') ? j.tokens : null;
	if (type(list) != 'array' || !length(list))
		return { error: fail('account_inactive', 'license: the account holds no AdGuard VPN license') };
	let want = (type(j.token) == 'string' && length(j.token)) ? j.token : null;
	let t = null;
	for (let x in list)
		if (type(x) == 'object' && text(x.token) != null && (want == null || x.token == want)) {
			t = x;
			break;
		}
	if (t == null)
		return { error: fail('account_inactive', 'license: the account holds no AdGuard VPN license') };
	let st = (type(t.license_status) == 'string' && match(t.license_status, /^[A-Z_]{1,32}$/)) ? t.license_status : null;
	let exp = pos_int(t.time_expires_sec);
	if (st == null)
		return { error: fail('provider', 'license: the service\'s answer carries no license status') };
	// The expiry is a count of seconds; one that is missing, zero or not a
	// positive whole number makes the license unreadable, as it makes the
	// extension's license check fail.
	if (exp == null)
		return { error: fail('provider', 'license: the service\'s answer carries no valid expiry') };
	let lic = { status: st, expires_at: exp, key_present: (type(t.license_key) == 'string' && length(t.license_key) > 0),
		max_devices: pos_int(t.max_devices_count) };
	return { license: lic, vpn_token: t.token };
}

// Whether a license read by read_license lets the router connect.
function usable(lic, now) {
	if (type(lic) != 'object' || index(USABLE, lic.status) < 0)
		return 'the AdGuard VPN license is ' + ((type(lic) == 'object') ? lic.status : 'missing');
	if (type(lic.expires_at) != 'int' || lic.expires_at <= now)
		return 'the AdGuard VPN license has expired';
	return null;
}

// The proxy credentials: { password, expires_at, status } or { error }. A
// 400 whose body is the usual answer with LIMIT_EXCEEDED is an answer too:
// the extension uses those credentials, and so does the router.
function read_credentials(res, now) {
	let j = res.json;
	let limit = (res.status == 400 && type(j) == 'object' && j.license_status == 'LIMIT_EXCEEDED');
	if (res.status != 200 && !limit) {
		if (res.status == 400 && type(j) == 'object' && type(j.license_status) == 'string' &&
		    match(j.license_status, /^[A-Z_]{1,32}$/))
			return { error: fail('account_inactive', 'credentials: the AdGuard VPN license is ' + j.license_status) };
		return { error: failure(res, 'credentials') };
	}
	let st = (type(j) == 'object' && type(j.license_status) == 'string') ? j.license_status : null;
	if (st != null && index(USABLE, st) < 0)
		return { error: fail('account_inactive', 'credentials: the AdGuard VPN license is ' + line(st, 32)) };
	let r = (type(j) == 'object') ? j.result : null;
	let pw = (type(r) == 'object') ? text(r.credentials) : null;
	let life = (type(r) == 'object') ? pos_int(r.expires_in_sec) : null;
	if (pw == null || life == null)
		return { error: fail('provider', 'credentials: the service\'s answer carries no credentials') };
	return { password: pw, expires_at: now + life, status: st || 'VALID' };
}

// ── locations ────────────────────────────────────────────────────────────

const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/;
const HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const MAX_ENDPOINTS = 16;

function ip4(s) {
	let m = (type(s) == 'string') ? match(s, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/) : null;
	if (!m)
		return false;
	for (let i = 1; i <= 4; i++)
		if (int(m[i]) > 255 || (length(m[i]) > 1 && substr(m[i], 0, 1) == '0'))
			return false;
	return true;
}

// The service's base64 location id as a server id: the URL-safe alphabet
// ('-' for '+', '_' for '/') without padding, so the id the core keeps and
// a user pins stays the same however the service pads it.
function server_id(b64) {
	if (type(b64) != 'string' || !match(b64, /^[A-Za-z0-9+\/]+={0,2}$/))
		return null;
	let id = replace(replace(replace(b64, /=+$/, ''), /\+/g, '-'), /\//g, '_');
	return match(id, SERVER_ID_RE) ? id : null;
}

function slug(s) {
	let out = trim(replace(lc(s), /[^a-z0-9]+/g, '-'));
	out = replace(replace(out, /^-+/, ''), /-+$/, '');
	return length(out) ? out : null;
}

function number_in(v, lo, hi) {
	return ((type(v) == 'int' || type(v) == 'double') && v >= lo && v <= hi) ? v : null;
}

// One location as a Server, or null when it cannot be one: no id, no
// country, no endpoint the router can reach (an IPv4 address and the name
// its certificate carries).
function location_server(l) {
	if (type(l) != 'object')
		return null;
	let id = server_id(l.id);
	let cc = (type(l.country_code) == 'string' && match(l.country_code, /^[A-Za-z]{2}$/)) ? lc(l.country_code) : null;
	let city = line(l.city_name, 64);
	if (id == null || cc == null || city == null)
		return null;
	let city_slug = slug(city) || slug(id);
	let eps = [], aliases = [];
	for (let e in (type(l.endpoints) == 'array' ? l.endpoints : [])) {
		if (type(e) != 'object' || !ip4(e.ipv4_address) || type(e.domain_name) != 'string' ||
		    !match(e.domain_name, HOST_RE) || length(eps) >= MAX_ENDPOINTS)
			continue;
		push(eps, { host: e.ipv4_address, port: 443, server_name: e.domain_name });
		if (match(e.domain_name, SERVER_ID_RE) && index(aliases, e.domain_name) < 0)
			push(aliases, e.domain_name);
	}
	if (!length(eps))
		return null;
	let tier = (l.premium_only === true) ? 1 : 0;
	let s = { id: id, name: city, country: cc, city: city, city_code: cc + '-' + city_slug,
		tier: tier, ipv6: false, hop_modes: [ 'standard' ], endpoints: eps };
	if (tier == 0)
		s.features = [ 'free' ];
	if (length(aliases))
		s.aliases = aliases;
	let lat = number_in(l.latitude, -90, 90), lon = number_in(l.longitude, -180, 180);
	if (lat != null && lon != null) {
		s.latitude = lat;
		s.longitude = lon;
	}
	if (l.virtual === true)
		s.raw = { virtual: true };
	return s;
}

// The locations answer: { servers, skipped } or { error }. Entries that do
// not read are left out and counted; an answer with none that reads is an
// error, never an empty list.
function read_locations(res) {
	let j = res.json;
	if (res.status != 200)
		return { error: failure(res, 'location list') };
	if (type(j) != 'object' || type(j.locations) != 'array')
		return { error: fail('provider', 'location list: the service\'s answer is not a list of locations') };
	let out = [], ids = {}, skipped = 0;
	for (let l in j.locations) {
		let s = location_server(l);
		if (s == null || ids[s.id]) {
			skipped++;
			continue;
		}
		ids[s.id] = true;
		push(out, s);
	}
	// A name that is another server's id is no alias.
	for (let s in out)
		if (s.aliases) {
			s.aliases = filter(s.aliases, (a) => !ids[a]);
			if (!length(s.aliases))
				delete s.aliases;
		}
	if (!length(out))
		return { error: fail('provider', sprintf('location list: none of the %d locations the service listed can be used',
			length(j.locations))) };
	return { servers: out, skipped: skipped };
}

return {
	AUTH, API, CLIENT_ID, TIMEOUT, USABLE,
	fail, failure, transient, line, retry_after,
	device_authorization, token, license, locations, proxy_credentials,
	read_device_authorization, read_token, read_license, usable, read_credentials, read_locations,
	server_id, location_server
};
