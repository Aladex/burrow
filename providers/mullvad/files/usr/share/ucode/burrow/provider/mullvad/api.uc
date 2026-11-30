// SPDX-License-Identifier: MIT
// The Mullvad API calls the provider makes, through ctx.http.
//
//   POST /auth/v1/token { account_number } -> { access_token, expiry }
//   GET  /accounts/v1/accounts/me          -> { id, expiry }
//   GET  /accounts/v1/devices              -> [ { id, name, pubkey, hijack_dns, created } ]
//   GET  /accounts/v1/devices/{id}         -> the same, for one device
//   POST /accounts/v1/devices { pubkey, hijack_dns } -> 201, + ipv4_address, ipv6_address
//   PUT  /accounts/v1/devices/{id}/pubkey { pubkey } -> 200, the same with addresses
//   DELETE /accounts/v1/devices/{id}       -> 204
//
// The paths, bodies and expected statuses are the official app's
// (mullvad/mullvadvpn-app, mullvad-api/src/{access,device,lib}.rs). The
// account calls carry `Authorization: Bearer <access token>`; the token is
// the account number's, cached in the provider's secret store with its
// expiry and fetched again a minute before it runs out, as the app does. On
// INVALID_ACCESS_TOKEN the token is dropped and fetched once more (the app's
// own retry). The account number and the token travel only in the request
// body and in the Authorization header, which ctx.http writes to root-only
// files for curl; neither is ever logged.
//
// Errors arrive as { code, error } (seen live: INVALID_ACCOUNT) or
// { code, detail } (seen live: INVALID_ACCESS_TOKEN, NOT_AUTHENTICATED).

'use strict';

const BASE = 'https://api.mullvad.net';
const TOKEN_URL = BASE + '/auth/v1/token';
const ACCOUNT_URL = BASE + '/accounts/v1/accounts/me';
const DEVICES_URL = BASE + '/accounts/v1/devices';
// The app refreshes a token that expires within a minute.
const TOKEN_MARGIN = 60;
// A token whose response named no usable expiry is kept this long.
const TOKEN_FALLBACK_TTL = 600;
const ACCOUNT_RE = /^[0-9]{16}$/;

function fail(code, message, retry_after) {
	let e = { code: code, message: message };
	if (type(retry_after) == 'int' && retry_after > 0)
		e.retry_after = retry_after;
	return { ok: false, error: e };
}

// A string on one line with no NUL byte, the precondition of every shape
// check here. A NUL ends the text for a regex on every ucode, and lc()/uc()
// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so a
// value carrying one would pass a pattern or come out case-folded differently
// from one ucode to the next; it is refused before either.
function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

function retry_after(res) {
	let v = (type(res.headers) == 'object') ? res.headers['retry-after'] : null;
	return (plain(v) && match(v, /^[0-9]{1,6}$/)) ? int(v) : null;
}

// The API's error code of a failed answer, or null.
function code_of(res) {
	let j = (type(res.json) == 'object') ? res.json : null;
	return (j && type(j.code) == 'string') ? j.code : null;
}

function text_of(res) {
	let j = (type(res.json) == 'object') ? res.json : null;
	let t = j ? (j.error || j.detail) : null;
	return (type(t) == 'string') ? substr(replace(t, /[\r\n\t]+/g, ' '), 0, 200) : null;
}

// What an answer that is not the expected one means, in contract terms.
// Mullvad's own text is shown first, with its code and the HTTP status.
function failure(res, what) {
	if (res.status == 0)
		return fail('network', what + ': ' + (res.error || 'no response'));
	if (res.status == 429)
		return fail('rate_limited', what + ': Mullvad is rate limiting requests (HTTP 429); wait a while and try again',
			retry_after(res));
	if (res.status >= 500)
		return fail('network', what + ': Mullvad answered HTTP ' + res.status);
	let code = code_of(res), t = text_of(res);
	let said = (t ? t + ' (' : '(') + (code ? code + ', ' : '') + 'HTTP ' + res.status + ')';
	if (code == 'MAX_DEVICES_REACHED')
		return fail('device_limit', 'Mullvad: ' + said + '. The account holds five devices: remove one ' +
			'(on this page or in your Mullvad account) and try again.');
	return fail('provider', what + ': Mullvad: ' + said);
}

// The account number as the user typed it, reduced to its digits when that
// leaves the 16 Mullvad uses; null otherwise.
function account_number(v) {
	if (!plain(v))
		return null;
	let d = replace(v, /[ \t-]/g, '');
	return match(d, ACCOUNT_RE) ? d : null;
}

// ── time ─────────────────────────────────────────────────────────────────

// Days since 1970-01-01 of a proleptic Gregorian date (civil calendar).
function days_from_civil(y, m, d) {
	y -= (m <= 2) ? 1 : 0;
	let era = int((y >= 0 ? y : y - 399) / 400);
	let yoe = y - era * 400;
	let doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
	let doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy;
	return era * 146097 + doe - 719468;
}

// Epoch seconds of an RFC 3339 timestamp, as the API writes them
// ("2026-12-31T23:59:59+00:00", "…Z", with or without fractions); null for
// anything else.
function epoch(s) {
	if (!plain(s))
		return null;
	let m = match(s, /^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|z|[+-][0-9]{2}:[0-9]{2})$/);
	if (!m)
		return null;
	let off = 0;
	if (m[8] != 'Z' && m[8] != 'z') {
		off = (int(substr(m[8], 1, 2)) * 60 + int(substr(m[8], 4, 2))) * 60;
		if (substr(m[8], 0, 1) == '-')
			off = -off;
	}
	return days_from_civil(int(m[1]), int(m[2]), int(m[3])) * 86400 +
		int(m[4]) * 3600 + int(m[5]) * 60 + int(m[6]) - off;
}

// ── the session ──────────────────────────────────────────────────────────

// Everything the provider keeps, in the provider scope of ctx.secrets:
// account_number, access_token, token_expires_at, account_expires_at,
// account_checked_at.
//
// Who the session is and which token belongs to it change together: login
// replaces the account, logout clears it, a refresh writes a new token for
// the account it read, a read of the paid time stores it for the account
// that authorized it. All four run under one lock, `session`, so a refresh
// that is waiting for Mullvad cannot store the token of an account that a
// sign-in has just replaced, nor forget the new one, and a paid time that
// arrives after a sign-in cannot overwrite the new account's. None of them
// calls another while holding it (the lock is not reentrant).
const SESSION_KEYS = [ 'account_number', 'access_token', 'token_expires_at', 'account_expires_at', 'account_checked_at' ];
const LOCK_AGE = 90;
const STORE_FAILED = 'the secret store refused the change (see the system log)';

function session(ctx) {
	let n = ctx.secrets.get('account_number');
	return (plain(n) && match(n, ACCOUNT_RE)) ? n : null;
}

// Deletes every key of the session; true only when every delete held.
function forget(ctx) {
	let ok = true;
	for (let k in SESSION_KEYS)
		if (!ctx.secrets.delete(k))
			ok = false;
	return ok;
}

// Signs out: { ok } or a failure when the store kept any of it.
function clear_session(ctx) {
	return ctx.lock('session', LOCK_AGE, function() {
		if (!forget(ctx))
			return fail('provider', 'signing out did not complete: ' + STORE_FAILED);
		return { ok: true };
	});
}

// Makes `number` the session, with its token `t`. Nothing of the previous
// session survives, also when storing the new one fails.
function replace_session(ctx, number, t) {
	return ctx.lock('session', LOCK_AGE, function() {
		if (!forget(ctx))
			return fail('provider', 'the previous session could not be cleared: ' + STORE_FAILED);
		if (!ctx.secrets.set('account_number', number) || !ctx.secrets.set('access_token', t.token) ||
		    !ctx.secrets.set('token_expires_at', t.expires_at)) {
			let cleared = forget(ctx);
			return fail('provider', 'the account number was accepted but could not be stored' +
				(cleared ? '' : ', and what was stored could not be removed again') + ': ' + STORE_FAILED);
		}
		return { ok: true };
	});
}

// A new access token for `number`: { ok, token, expires_at } or a failure.
// `refused` is the code an account the API rejects maps to: bad_credentials
// for a number the user just typed, session_expired for the stored one.
function new_token(ctx, number, refused) {
	let res = ctx.http({ method: 'POST', url: TOKEN_URL, timeout: 30,
		headers: { Accept: 'application/json' }, body: { account_number: number } });
	if (res.status < 200 || res.status > 299) {
		if (res.status == 400 || res.status == 401 || res.status == 403 || res.status == 404) {
			let code = code_of(res);
			if (code == 'INVALID_ACCOUNT' || res.status == 401 || res.status == 403)
				return fail(refused, (refused == 'bad_credentials')
					? 'Mullvad does not know this account number' + (text_of(res) ? ' (' + text_of(res) + ')' : '')
					: 'Mullvad no longer accepts the stored account number; sign in again');
		}
		return failure(res, 'the sign-in request failed');
	}
	let j = (type(res.json) == 'object') ? res.json : null;
	let token = j ? j.access_token : null;
	if (!plain(token) || !length(token) || length(token) > 4096 || match(token, /[\r\n"\\ ]/))
		return fail('provider', 'Mullvad sent no usable access token');
	let exp = epoch(j.expiry);
	if (exp == null || exp <= ctx.now())
		exp = ctx.now() + TOKEN_FALLBACK_TTL;
	return { ok: true, token: token, expires_at: exp };
}

// The access token to call the account API with, fetched again when it is
// about to run out or `force` asks for a new one. A read-modify-write of the
// secret store across an HTTP call, so it runs under the session lock, and
// it commits only for the account it started with: should the lock have
// been taken over as stale meanwhile, a replaced session is left alone. An
// account the API no longer knows ends the session. Answers the token with
// the account it belongs to, so a caller can bind what it stores to that
// account.
function token(ctx, force) {
	return ctx.lock('session', LOCK_AGE, function() {
		let number = session(ctx);
		if (!number)
			return fail('not_logged_in', 'sign in to Mullvad first');
		let t = ctx.secrets.get('access_token');
		let exp = ctx.secrets.get('token_expires_at');
		if (!force && type(t) == 'string' && length(t) && type(exp) == 'int' && exp - TOKEN_MARGIN > ctx.now())
			return { ok: true, token: t, number: number };
		let r = new_token(ctx, number, 'session_expired');
		if (session(ctx) != number)
			return fail('busy', 'the Mullvad session changed while its token was being refreshed; try again');
		if (!r.ok) {
			if (r.error.code == 'session_expired' && !forget(ctx))
				return fail('provider', 'Mullvad no longer accepts the stored account number, and the stored ' +
					'session could not be removed: ' + STORE_FAILED);
			return r;
		}
		if (!ctx.secrets.set('access_token', r.token) || !ctx.secrets.set('token_expires_at', r.expires_at))
			return fail('provider', 'the access token could not be stored: ' + STORE_FAILED);
		return { ok: true, token: r.token, number: number };
	});
}

// Stores the paid time `exp` that was read for `number`: under the session
// lock, and only while `number` is still the session. The request itself is
// made outside the lock (token() takes it itself), so a sign-in can replace
// the session while Mullvad answers; such an answer is for an account that
// is gone, and is neither stored nor reported as the new account's. Without
// the lock a sign-in could land between the check and the write.
function store_paid_time(ctx, number, exp) {
	return ctx.lock('session', LOCK_AGE, function() {
		if (session(ctx) != number)
			return fail('busy', 'the Mullvad session changed while the account\'s paid time was being read; try again');
		// The expiry first: should the second write be refused, the status
		// is still right and the next maintain() reads the time again soon.
		if (!ctx.secrets.set('account_expires_at', exp) || !ctx.secrets.set('account_checked_at', ctx.now()))
			return fail('provider', 'the account\'s paid time could not be stored: ' + STORE_FAILED);
		return { ok: true, expires_at: exp };
	});
}

// One call of the account API with the session's token. A token the API
// refuses is fetched anew once and the call repeated, as the app does.
// Answers the raw response (the caller judges its status) with the account
// whose token carried it, or a failure.
function authed(ctx, req) {
	let t = token(ctx, false);
	if (!t.ok)
		return { failed: t };
	let send = function(tok) {
		let r = {};
		for (let k, v in req)
			r[k] = v;
		r.headers = { Accept: 'application/json', Authorization: 'Bearer ' + tok };
		if (r.timeout == null)
			r.timeout = 30;
		return ctx.http(r);
	};
	let res = send(t.token);
	if (res.status == 401 && code_of(res) == 'INVALID_ACCESS_TOKEN') {
		t = token(ctx, true);
		if (!t.ok)
			return { failed: t };
		res = send(t.token);
		if (res.status == 401)
			return { failed: fail('provider', 'Mullvad refused a fresh access token (' +
				(code_of(res) || 'HTTP 401') + ')') };
	}
	return { res: res, number: t.number };
}

return {
	BASE, TOKEN_URL, ACCOUNT_URL, DEVICES_URL, TOKEN_MARGIN, ACCOUNT_RE,
	plain, fail, failure, code_of, account_number, epoch, days_from_civil,
	session, forget, clear_session, replace_session, new_token, token, authed, store_paid_time, STORE_FAILED
};
