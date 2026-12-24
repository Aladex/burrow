// SPDX-License-Identifier: MIT
// Proton VPN API plumbing for the provider: the request headers (including
// the client-version gate), the session in the provider's secret store, the
// access-token refresh, and the mapping of Proton's answers to contract
// errors.
//
// The session (UID, AccessToken, RefreshToken) lives 30 days and the refresh
// token rotates on every use; a manual sign-in is only needed after a month
// offline. Two horizons are tracked separately and must not be conflated:
// access_expires_at (ExpiresIn of the last login or refresh, whatever the API
// reported) and session_expires_at (the refresh token, 30 days).

'use strict';

const API_BASE = 'https://api.protonvpn.ch';

// REQUIRED on every request: Proton rejects outdated app versions at sign-in
// with HTTP 422 / Code 5003. A missing header is Code 5002, a malformed value
// Code 2064; neither 2028 (an account lockout) nor 8002 (bad credentials, or a
// request without x-pm-timezone) is a version problem. The format is the
// official Linux client's, 'linux-vpn-<type>@<version>': the GTK client sends
// type 'gui' and the version of its API library, python-proton-vpn-api-core (versions.yml in
// ProtonVPN/python-proton-vpn-api-core), not the GTK app's own version, which
// Proton stopped accepting once the two diverged. The proton_app_version
// option overrides it without a package update.
const PM_APPVERSION = 'linux-vpn-gui@7.0.0';
const APP_VERSION_RE = /^linux-vpn-[a-z0-9-]+@[0-9]+\.[0-9]+\.[0-9]+$/;

const SESSION_KEY = 'session';
const SESSION_MAX_AGE = 30 * 86400;
const SESSION_REFRESH_AGE = 25 * 86400;
// Fallback when the API omits ExpiresIn: a deliberately short guess, not an
// observed lifetime.
const ACCESS_TOKEN_TTL = 1800;
// Refresh this long before the access token expires, so a slow tick or a
// brief WAN outage cannot leave a dead token.
const ACCESS_REFRESH_MARGIN = 300;
const REQUEST_TIMEOUT = 60;
const MAX_MESSAGE = 512;
const LOG_MSG_MAX = 240;

// ucode since upstream 8a8b4d1 (OpenWrt 25.12 on; not 24.10) compiles a regex
// without the `s` flag with REG_NEWLINE, so an anchored test alone only says
// "some line has the right shape": a value is checked to be one line first,
// and only then does the anchored test constrain all of it, on every ucode.
function one_line(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// A value curl's quoted config field reads back unchanged.
function safe_header_value(v) {
	return one_line(v) && index(v, '"') < 0 && index(v, '\\') < 0 && index(v, chr(0)) < 0;
}

// The x-pm-appversion value sent: the option when it is set and well-formed,
// else the built-in one. A malformed override falls back to the known-good
// constant rather than being stamped on every request.
function app_version(ctx) {
	let v = (ctx && type(ctx.options) == 'object') ? ctx.options.app_version : null;
	if (!one_line(v) || !match(v, APP_VERSION_RE))
		return PM_APPVERSION;
	return v;
}

// ── Session ──────────────────────────────────────────────────────────────

// The stored session, or null when there is none or it is unusable. The uid
// and the access token go into a header on every authenticated call; a value
// that would not survive that is read as "no session", which asks the user to
// sign in again — recoverable, where sending it would not be.
function session_load(ctx) {
	let s = ctx.secrets.get(SESSION_KEY);
	if (type(s) != 'object' || !s.uid || !s.access_token || !s.refresh_token)
		return null;
	if (!safe_header_value('' + s.uid) || !safe_header_value('' + s.access_token))
		return null;
	if (s.access_expires_at == null) {
		s.access_expires_at = s.expires_at || 0;
		s.session_expires_at = s.session_expires_at || s.expires_at || 0;
	}
	return s;
}

function session_store(ctx, s) {
	if (s == null)
		return ctx.secrets.delete(SESSION_KEY);
	return ctx.secrets.set(SESSION_KEY, s);
}

// Whether the session should be refreshed now: ahead of the access token's
// expiry, and well before the 30-day horizon, so an idle router never drifts
// into "sign in again".
function refresh_due(s, now) {
	if (!s)
		return false;
	if (s.access_expires_at && now >= s.access_expires_at - ACCESS_REFRESH_MARGIN)
		return true;
	if (s.session_expires_at &&
	    now >= s.session_expires_at - (SESSION_MAX_AGE - SESSION_REFRESH_AGE))
		return true;
	return false;
}

// ── Requests ─────────────────────────────────────────────────────────────

// One request to the Proton API. `session` adds the credentials. Returns the
// ctx.http response with `data` set to the parsed body: ctx.http's own `json`
// in normal mode, and in large mode only for a small error body, so the
// 13 MB success body is never parsed here.
function request(ctx, opts, session) {
	let headers = {
		'x-pm-appversion': app_version(ctx),
		// Required for sign-in: the official client sends it, and without it
		// /auth refuses even correct credentials with Code 8002. A
		// constant, so the router's own time zone is not disclosed.
		'x-pm-timezone': 'UTC',
		'Accept': 'application/vnd.protonmail.v1+json'
	};
	if (session) {
		headers['x-pm-uid'] = '' + session.uid;
		headers['Authorization'] = 'Bearer ' + session.access_token;
	}
	let req = { method: opts.method || 'GET', url: API_BASE + opts.path, headers: headers,
		timeout: opts.timeout || REQUEST_TIMEOUT };
	if (opts.body != null)
		req.body = opts.body;
	if (opts.large) {
		req.large = true;
		req.max_size = opts.max_size;
	}
	let res = ctx.http(req);
	if (type(res) != 'object')
		res = { status: 0, headers: {}, body: '', json: null, error: 'no response' };
	res.data = res.json;
	if (opts.large && res.status != 200 && type(res.body) == 'string' &&
	    length(res.body) && length(res.body) < 65536) {
		try {
			res.data = json(res.body);
		} catch (e) {
			res.data = null;
		}
	}
	return res;
}

// ── Errors ───────────────────────────────────────────────────────────────

// One line of at most `max` bytes; the ellipsis that marks a cut is three.
function clean(s, max) {
	s = replace('' + s, /[[:cntrl:]]/g, ' ');
	return (length(s) > max) ? substr(s, 0, max - 3) + '…' : s;
}

// One readable message for a failed call. Proton answers every failure with
// a ready, human-readable `Error`, and it is the only part of the response
// that knows what actually went wrong: the same code carries different texts
// (8002 is "incorrect login credentials" for one account and "this username
// does not exist" for another). So the `Error` is shown verbatim with the
// code and the HTTP status, and our own words come only AFTER it, only for
// codes whose meaning is settled. Guessing at codes once told a locked-out
// user to update the client version, and cost them three days of doing so.
function message_of(res) {
	if (res.status == 0)
		return clean(res.error || 'no response from the Proton API', MAX_MESSAGE);
	let d = (type(res.data) == 'object') ? res.data : null;
	if (!d || !d.Error)
		return clean(((d && d.Code != null) ? 'Code ' + d.Code + ', ' : '') + 'HTTP ' + res.status, MAX_MESSAGE);
	let msg = d.Error + ' (Code ' + (d.Code != null ? d.Code : '?') + ', HTTP ' + res.status + ')';
	// 5003 is the version gate: Proton says the app is too old, and the
	// package stamps that version, so the override is the actionable step.
	if (d.Code == 5003)
		msg += ' — the client version this package stamps is what Proton rejects here. ' +
			'Update the Proton provider package; if no update is available yet, set the ' +
			'current official client string in the provider settings ' +
			"(option proton_app_version 'linux-vpn-gui@<version>' in the Proton account's " +
			'section of /etc/config/burrow). It takes effect immediately.';
	// 9001 is the anti-abuse CAPTCHA, which cannot be solved from LuCI, and
	// retrying immediately prolongs it.
	if (d.Code == 9001)
		msg += ' — the CAPTCHA cannot be solved from LuCI. Wait a while before retrying; ' +
			'repeated attempts prolong it. An existing session keeps working.';
	return clean(msg, MAX_MESSAGE);
}

// Seconds from a Retry-After header, when it is a plain number.
function retry_after(res) {
	let v = (type(res.headers) == 'object') ? res.headers['retry-after'] : null;
	if (v == null || !one_line('' + v) || !match('' + v, /^[0-9]{1,6}$/))
		return null;
	return int(v);
}

// The contract error for a failed call. `where` is 'login' for the SRP
// steps, 'totp' for the second factor, anything else for a normal call.
function error_of(res, where) {
	let code_of = function() {
		if (res.status == 0 || res.status >= 500)
			return 'network';
		if (res.status == 429)
			return 'rate_limited';
		let pc = (type(res.data) == 'object') ? res.data.Code : null;
		// The version gate (5002 missing, 5003 too old, 2064 malformed) and
		// the CAPTCHA: the service refuses this client, not this user.
		if (pc == 5002 || pc == 5003 || pc == 2064 || pc == 9001)
			return 'client_rejected';
		if (where == 'totp' && (pc == 8002 || res.status == 422 || res.status == 400))
			return 'second_factor';
		if (where == 'login' && pc == 8002)
			return 'bad_credentials';
		if (res.status == 401)
			return 'session_expired';
		return 'provider';
	};
	let e = { code: code_of(), message: message_of(res) };
	if (e.code == 'rate_limited') {
		let ra = retry_after(res);
		if (ra != null)
			e.retry_after = ra;
	}
	return e;
}

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

// One syslog line per failed sign-in call: the endpoint, the HTTP status,
// Proton's code and Proton's message — nothing else. The username, the SRP
// material, the code the user typed and the tokens are never arguments here.
// Only the interactive steps log; a background refresh on a dead WAN would
// turn a line per failure into a flood.
function log_failure(ctx, path, res) {
	let d = (type(res.data) == 'object') ? res.data : null;
	let detail = 'HTTP ' + (res.status || 0);
	if (d && d.Code != null)
		detail += ', Code ' + d.Code;
	if (d && d.Error)
		detail += ': ' + clean(d.Error, LOG_MSG_MAX);
	else if (res.error)
		detail += ': ' + clean(res.error, LOG_MSG_MAX);
	ctx.log('sign-in failed: ' + path + ' — ' + detail);
}

// ── Refresh ──────────────────────────────────────────────────────────────

// The refresh itself, with the session lock held and `s` read under it.
function refresh_locked(ctx, s) {
	let res = request(ctx, { method: 'POST', path: '/auth/refresh', body: {
		UID: s.uid, RefreshToken: s.refresh_token, ResponseType: 'token',
		GrantType: 'refresh_token', RedirectURI: 'http://protonmail.ch' } }, s);
	// Only a definitive refusal ends the session. Network trouble or a 5xx
	// must not: a dead WAN is not a dead credential. Nor does a refusal of
	// this client rather than of this session: the version gate (5003 comes
	// as HTTP 422) or the CAPTCHA. Dropping the session there would sign
	// every router out the day Proton raises its minimum version, where
	// keeping it lets the next refresh succeed once the version is fixed.
	let e = error_of(res, 'refresh');
	if (e.code == 'client_rejected')
		return { ok: false, error: e };
	if (res.status == 400 || res.status == 401 || res.status == 422) {
		session_store(ctx, null);
		return fail('session_expired', message_of(res));
	}
	if (res.status != 200)
		return { ok: false, error: e };
	let d = res.data;
	if (type(d) != 'object' || !d.AccessToken || !d.RefreshToken)
		return fail('provider', 'incomplete refresh response');
	// The refresh token is single-use: the rotated pair must be stored, or the
	// next refresh fails for good.
	let now = ctx.now();
	s.access_token = d.AccessToken;
	s.refresh_token = d.RefreshToken;
	s.uid = d.UID || s.uid;
	s.access_expires_at = now + (d.ExpiresIn || ACCESS_TOKEN_TTL);
	s.session_expires_at = now + SESSION_MAX_AGE;
	if (d.Scope)
		s.scope = d.Scope;
	if (!session_store(ctx, s))
		return fail('provider', 'could not store the refreshed session');
	return { ok: true };
}

// POST /auth/refresh, serialized. Three callers race for the single-use
// refresh token — the daemon tick, the cache update retrying its 401, and
// rpcd — and the loser would spend a token the winner already burned and then
// overwrite the live pair with a dead one. Hence the lock, plus a re-read
// under it: whoever waited sees the pair already rotated and leaves it alone.
function refresh(ctx) {
	let before = session_load(ctx);
	if (!before)
		return fail('not_logged_in', 'not signed in to Proton VPN');
	let r = ctx.lock('session', 90, function() {
		let s = session_load(ctx);
		if (!s)
			return fail('session_expired', 'the session ended while waiting to refresh it');
		if (s.access_token != before.access_token)
			return { ok: true };
		return refresh_locked(ctx, s);
	});
	return (type(r) == 'object') ? r : fail('provider', 'the refresh returned nothing');
}

// An authenticated call. A 401 is routine (an access token may lapse
// between ticks): refresh once and retry before reporting anything. Returns
// { res } or { error }.
function authed(ctx, opts) {
	let s = session_load(ctx);
	if (!s)
		return { error: { code: 'not_logged_in', message: 'not signed in to Proton VPN' } };
	let res = request(ctx, opts, s);
	if (res.status == 401) {
		let rf = refresh(ctx);
		if (!rf.ok)
			return { error: rf.error };
		s = session_load(ctx);
		if (!s)
			return { error: { code: 'session_expired', message: 'the session ended' } };
		res = request(ctx, opts, s);
		if (res.status == 401) {
			// Refused right after a successful refresh: the session is not
			// one the API accepts any more.
			session_store(ctx, null);
			return { error: error_of(res, 'call') };
		}
	}
	return { res: res };
}

return {
	API_BASE, PM_APPVERSION, APP_VERSION_RE, SESSION_KEY, SESSION_MAX_AGE, SESSION_REFRESH_AGE,
	ACCESS_TOKEN_TTL, ACCESS_REFRESH_MARGIN,
	one_line, safe_header_value, app_version, session_load, session_store, refresh_due,
	request, message_of, error_of, fail, log_failure, refresh, authed
};
