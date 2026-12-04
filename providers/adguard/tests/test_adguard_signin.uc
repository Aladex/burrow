#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The device-code sign-in of the AdGuard VPN provider, transition by
// transition: what each answer of the service does to the stored account,
// what the provider answers the page and the daemon, and the bytes of each
// request. The races between callers are in test_adguard_account.uc.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();
const C = require('burrow.contract');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
		return true;
	}
	fails++;
	printf('FAIL %s\n', label);
	if (detail != null)
		printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	return false;
}
function code_of(r) {
	return (type(r) == 'object' && type(r.error) == 'object') ? r.error.code : null;
}

// ── start ────────────────────────────────────────────────────────────────
{
	let h = H.make();
	let r = h.P.login(h.A(), { step: 'start' });
	ok('start answers the confirm step', r && r.ok === false && r.next && r.next.step == 'confirm', r);
	ok('with what the page shows, and nothing else', !length(C.validate_device_code_next(r.next)),
		C.validate_device_code_next(r.next));
	ok('the code lives as long as the service said (1799 s)', r.next.data.expires_at == h.now() + 1799, r.next.data);
	ok('and is polled at its interval (10 s)', r.next.data.interval == 10, r.next.data);
	let req = h.w.log[0];
	ok('start is one form request to the device authorization endpoint',
		length(h.w.log) == 1 && req.method == 'POST' && req.url == H.W.AUTH + '/oauth/device_authorization', h.w.log);
	ok('the form is the measured one: client_id adguard-vpn-cli, scope trust, response_type device_code',
		C.encode_form(req.form) == 'client_id=adguard-vpn-cli&scope=trust&response_type=device_code',
		C.encode_form(req.form));
	let a = h.acct();
	ok('the account is pending, attempt 1', a.auth.phase == 'pending' && a.auth.attempt == 1, a.auth);
	ok('the device code stays in the store, not in the answer', a.auth.pending.device_code == h.w.last_code &&
		index(sprintf('%J', r), h.w.last_code) < 0);
	ok('the first poll is due one interval later', a.auth.pending.next_poll_at == h.now() + 10, a.auth.pending);
	ok('no request is in flight afterwards', !length(keys(a.inflight || {})), a.inflight);
	let st = h.P.session_status(h.A());
	ok('session_status: not signed in, a sign-in pending, no login prompt over it',
		st.logged_in === false && st.pending_action == 'device_pending' && st.action == null, st);

	// A second start: a new attempt, a new code; the old one is dropped.
	let old = h.w.last_code;
	let r2 = h.P.login(h.A(), { step: 'start' });
	let a2 = h.acct();
	ok('start again: attempt 2 with a new code', a2.auth.attempt == 2 && a2.auth.pending.device_code != old &&
		r2.next.data.user_code != r.next.data.user_code, a2.auth);
}
{
	// The measured answer carried verification_uri_complete; whether the
	// service also sends verification_uri was not recorded. Without it the
	// complete one is the page the user confirms on.
	let h = H.make();
	let complete = H.W.AUTH + '/device_code?user_code=WXYZ-2345';
	h.w.hook = (req, kind) => (kind == 'device_authorization') ? { status: 200, headers: {}, body: {
		device_code: 'dc-no-uri-Lk52Tq80Vb', user_code: 'WXYZ-2345', verification_uri_complete: complete,
		expires_in: 1799, interval: 10 } } : null;
	let r = h.P.login(h.A(), { step: 'start' });
	ok('an answer without verification_uri uses the complete one', r && r.next && r.next.step == 'confirm' &&
		r.next.data.verification_uri == complete && !length(C.validate_device_code_next(r.next)), r);
	h.w.hook = (req, kind) => (kind == 'device_authorization') ? { status: 200, headers: {}, body: {
		device_code: 'dc-no-uri-Mp17Wd42Xc', user_code: 'WXYZ-6789', expires_in: 1799, interval: 10 } } : null;
	let r2 = h.P.login(h.A(), { step: 'start' });
	ok('an answer with neither is a provider error', r2 && r2.ok === false && r2.error && r2.error.code == 'provider', r2);
}

// ── poll ─────────────────────────────────────────────────────────────────
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	let n0 = length(h.w.log);
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a poll before next_poll_at answers the code again without a request',
		r && r.next && r.next.step == 'confirm' && length(h.w.log) == n0, r);

	h.advance(10);
	r = h.P.login(h.A(), { step: 'poll' });
	let req = h.w.log[length(h.w.log) - 1];
	ok('a poll at the interval asks the token endpoint', req.kind == 'token' && req.method == 'POST');
	ok('with the measured Basic header: adguard-vpn-cli and an empty secret',
		req.headers.Authorization == 'Basic ' + b64enc('adguard-vpn-cli:') &&
		req.headers.Authorization == 'Basic YWRndWFyZC12cG4tY2xpOg==', req.headers);
	ok('and the form grant_type=device_code&device_code=<code>',
		C.encode_form(req.form) == 'grant_type=device_code&device_code=' + h.w.last_code, C.encode_form(req.form));
	ok('authorization_pending: still pending, the code again', r.next && r.next.step == 'confirm' &&
		h.acct().auth.phase == 'pending', r);
	ok('the next poll is due an interval after this one', h.acct().auth.pending.next_poll_at == h.now() + 10,
		h.acct().auth.pending);

	// slow_down: five seconds more.
	h.advance(5);
	h.acct();
	let a = h.acct();
	a.auth.pending.next_poll_at = h.now();
	h.put(a);
	r = h.P.login(h.A(), { step: 'poll' });
	a = h.acct();
	ok('slow_down: still pending, the interval 15 s, the next poll 15 s away',
		r.next && a.auth.phase == 'pending' && a.auth.pending.interval == 15 &&
		a.auth.pending.next_poll_at == h.now() + 15, a.auth.pending);
	ok('and the page is told the new interval', r.next.data.interval == 15, r.next.data);

	h.advance(15);
	r = h.P.login(h.A(), { step: 'poll' });
	ok('the token, then the license: signed in', r && r.ok === true, r);
	let s = h.acct();
	ok('the session holds the token, its expiry, the vpn token and the license',
		s.session && type(s.session.access_token) == 'string' && s.session.access_expires_at == h.now() + 2628000 &&
		s.session.vpn_token == h.w.vpn_token && s.session.license.status == 'VALID' &&
		s.session.license.key_present === true && s.session.license.max_devices == 10, s.session);
	ok('the sign-in is over: attempt raised, phase none, nothing pending or in flight',
		s.auth.phase == 'none' && s.auth.attempt == 2 && s.auth.pending == null && s.auth.redeemed == null &&
		!length(keys(s.inflight)), s.auth);
	ok('no credentials yet: a new session starts without the old pair', s.cred == null);
	ok('the account has an app id now', type(s.app_id) == 'string' && match(s.app_id, /^[A-Za-z0-9_-]{21}$/) &&
		s.app_id_gen == 1, s.app_id);
	let lic = filter(h.w.log, (x) => x.kind == 'license')[0];
	ok('the license is read with the Bearer token', lic && lic.method == 'GET' &&
		lic.headers.Authorization == 'Bearer ' + s.session.access_token);
	let st = h.P.session_status(h.A());
	ok('session_status: signed in, its epoch, its expiry, nothing pending',
		st.logged_in === true && st.session_epoch == s.session.epoch && st.expires_at == s.session.access_expires_at &&
		st.pending_action == null && st.action == null, st);
}

// ── the clock steps back while a code is pending ─────────────────────────
{
	// The clock is set back by a day while a poll is in flight. The poll
	// pacing and the code's shown expiry, written by the old clock, must not
	// stall polling for a day nor stretch the code's life. (The user does
	// not confirm meanwhile.)
	let h = H.make();
	h.w.confirm_after = 1000;
	let r = h.P.login(h.A(), { step: 'start' });
	h.advance(r.next.data.interval);
	let fired = false;
	h.w.hook = function(req, kind) {
		if (kind == 'token' && !fired) {
			fired = true;
			h.advance(-86400);
		}
		return null;
	};
	h.P.login(h.A(), { step: 'poll' });
	let p = h.acct().auth.pending;
	ok('after a step back the next poll is due within an interval', p.next_poll_at - h.now() <= p.interval,
		[ p.next_poll_at - h.now(), p.interval ]);
	ok('and the code is shown as living no longer than the service said', p.expires_at - h.now() <= 1799,
		p.expires_at - h.now());
	let n0 = h.w.count('token');
	h.advance(60);
	h.P.login(h.A(), { step: 'poll' });
	ok('a minute later the sign-in is polled again', h.w.count('token') > n0, h.w.count('token') - n0);
	let st = h.P.session_status(h.A());
	ok('and session_status still shows it pending', st.pending_action == 'device_pending', st);
}

// ── refusals ─────────────────────────────────────────────────────────────
for (let how in [ 'expire', 'deny' ]) {
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.w[how](h.w.last_code);
	h.advance(10);
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = h.acct();
	ok(sprintf('%s: bad_credentials with the service\'s own words', how), code_of(r) == 'bad_credentials' &&
		index(r.error.message, (how == 'expire') ? 'The device code has expired' : 'The user denied the request') >= 0, r);
	ok(sprintf('%s: attempt raised, phase none', how), a.auth.phase == 'none' && a.auth.attempt == 2 &&
		a.auth.pending == null, a.auth);
	ok(sprintf('%s: session_status has nothing pending and asks for a login', how),
		h.P.session_status(h.A()).pending_action == null && h.P.session_status(h.A()).action == 'login');
}
{
	// The code ran out by the clock: no request at all.
	let h = H.make();
	let r0 = h.P.login(h.A(), { step: 'start' });
	h.b.set_now(r0.next.data.expires_at);
	let n0 = length(h.w.log);
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a code past its expiry: bad_credentials without a request', code_of(r) == 'bad_credentials' &&
		length(h.w.log) == n0, r);
	ok('and the phase is none, attempt raised', h.acct().auth.phase == 'none' && h.acct().auth.attempt == 2);
	let st = h.P.session_status(h.A());
	ok('session_status reports no pending sign-in for a code past its expiry even before anyone polls',
		(function() {
			let h2 = H.make();
			let s0 = h2.P.login(h2.A(), { step: 'start' });
			h2.b.set_now(s0.next.data.expires_at);
			return h2.P.session_status(h2.A()).pending_action == null;
		})());
}
{
	// No sign-in in progress.
	let h = H.make();
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a poll with nothing pending: bad_credentials, no request', code_of(r) == 'bad_credentials' && !length(h.w.log), r);
	let rr = h.P.login(h.A(), { step: 'resume' });
	ok('a resume with nothing pending: bad_credentials, no request', code_of(rr) == 'bad_credentials' &&
		!length(h.w.log), rr);
	ok('an unknown step is invalid_input', code_of(h.P.login(h.A(), { step: 'nope' })) == 'invalid_input');
	ok('a payload that is not an object is invalid_input', code_of(h.P.login(h.A(), 'poll')) == 'invalid_input');
	ok('login in an instance context is invalid_input', code_of(h.P.login(h.I(), { step: 'start' })) == 'invalid_input');
}

// ── transient failures while pending ─────────────────────────────────────
for (let sc in [ [ 'rate_limited', 'rate_limited', 30 ], [ 'server_error', 'network', 10 ], [ 'network_down', 'network', 10 ] ]) {
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.advance(10);
	h.w.scenario = sc[0];
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = h.acct();
	ok(sprintf('%s while pending: %s', sc[0], sc[1]), code_of(r) == sc[1], r);
	ok(sprintf('%s: still pending, the next poll max(interval, retry_after) = %d s away', sc[0], sc[2]),
		a.auth.phase == 'pending' && a.auth.pending.next_poll_at == h.now() + sc[2], a.auth.pending);
	ok(sprintf('%s: the slot is free again', sc[0]), a.inflight.auth == null, a.inflight);
	if (sc[0] == 'rate_limited')
		ok('rate_limited carries the service\'s retry_after', r.error.retry_after == 30, r.error);
}
{
	// Anything else the token endpoint says is shown; the code stays.
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.advance(10);
	h.w.hook = function(req, kind) {
		return (kind == 'token') ? { status: 400, body: { error: 'invalid_scope', error_description: 'Scope odd' }, headers: {} } : null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('an unexpected refusal of a poll is a provider error with the service\'s words, the code kept',
		code_of(r) == 'provider' && index(r.error.message, 'Scope odd') >= 0 && h.acct().auth.phase == 'pending', r);
	h.w.hook = function(req, kind) {
		return (kind == 'token') ? { status: 200, body: { token_type: 'bearer' }, headers: {} } : null;
	};
	h.advance(10);
	r = h.P.login(h.A(), { step: 'poll' });
	ok('a 200 without an access token is not a sign-in: provider, the code kept',
		code_of(r) == 'provider' && h.acct().auth.phase == 'pending' && h.acct().session == null, r);
}

// ── redeemed: the license read that completes the sign-in ────────────────
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.w.confirm(h.w.last_code);
	h.advance(10);
	h.w.hook = function(req, kind) {
		return (kind == 'license') ? { status: 503, body: 'down', headers: {} } : null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = h.acct();
	ok('the token arrives, the license read fails: network', code_of(r) == 'network', r);
	ok('the account stays redeemed with the token, not signed in', a.auth.phase == 'redeemed' &&
		type(a.auth.redeemed.access_token) == 'string' && a.session == null, a.auth);
	ok('the license is tried again no sooner than retry.license_at', a.retry.license_at > h.now(), a.retry);
	ok('session_status: a sign-in is still pending, not signed in', h.P.session_status(h.A()).pending_action == 'device_pending' &&
		h.P.session_status(h.A()).logged_in === false);
	let n0 = length(h.w.log);
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok('a poll before retry.license_at makes no request and says so', length(h.w.log) == n0 &&
		(code_of(r2) == 'network' && type(r2.error.retry_after) == 'int' || r2.next != null), r2);
	let rs = h.P.login(h.A(), { step: 'resume' });
	ok('resume while redeemed hands the code back, offline', rs && rs.next && rs.next.step == 'confirm' &&
		length(h.w.log) == n0, rs);
	h.w.hook = null;
	h.b.set_now(a.retry.license_at);
	let r3 = h.P.login(h.A(), { step: 'poll' });
	ok('at retry.license_at the poll reads the license and signs in, without another token request',
		r3 && r3.ok === true && h.w.count('token') == 1 && h.acct().session != null, r3);
}
{
	let h = H.make();
	h.P.login(h.A(), { step: 'start' });
	h.w.confirm(h.w.last_code);
	h.advance(10);
	h.w.hook = function(req, kind) {
		return (kind == 'license') ? { status: 401, body: { error: 'unauthorized' }, headers: {} } : null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = h.acct();
	ok('a license read refused with 401: bad_credentials, attempt raised, phase none',
		code_of(r) == 'bad_credentials' && a.auth.phase == 'none' && a.auth.attempt == 2 && a.session == null, [ r, a.auth ]);
}

// ── the license policy ───────────────────────────────────────────────────
for (let c in [ [ 'VALID', true, null ], [ 'LIMIT_EXCEEDED', true, null ], [ 'EXPIRED', false, 'account_inactive' ],
                [ 'BLOCKED', false, 'account_inactive' ], [ 'NOT_EXISTS', false, 'account_inactive' ] ]) {
	let h = H.make();
	h.w.license.status = c[0];
	let r = h.signin();
	let a = h.acct();
	if (c[1])
		ok(sprintf('license %s: the sign-in completes and records it', c[0]), r && r.ok === true &&
			a.session && a.session.license.status == c[0], [ r, a.session ]);
	else
		ok(sprintf('license %s: %s, nobody signed in, phase none', c[0], c[2]), code_of(r) == c[2] &&
			a.session == null && a.auth.phase == 'none' && index(r.error.message, c[0]) >= 0, [ r, a.auth ]);
}
{
	// A license past its own expiry is not usable, whatever its status says.
	let h = H.make();
	h.w.license.expires_in = -60;
	let r = h.signin();
	ok('a VALID license that already expired: account_inactive', code_of(r) == 'account_inactive' &&
		h.acct().session == null, r);
}
{
	// A free account: no license key.
	let h = H.make();
	h.w.license.premium = false;
	let r = h.signin();
	ok('a free account signs in, no license key', r && r.ok === true && h.acct().session.license.key_present === false, r);
}
{
	// The token the extension takes: the one named by `token`, else the first that has one.
	let h = H.make();
	h.w.license_body = { token: 'vt-second-Kp28Qx', tokens: [
		{ token: 'vt-first-Lw91Ze', license_status: 'EXPIRED', time_expires_sec: h.now() - 86400, license_key: null,
		  max_devices_count: 2 },
		{ token: 'vt-second-Kp28Qx', license_status: 'VALID', time_expires_sec: h.now() + 86400 * 30,
		  license_key: 'LK-Hd51', max_devices_count: 10 } ] };
	let r = h.signin();
	ok('the license whose token the answer names is the one taken', r && r.ok === true &&
		h.acct().session.vpn_token == 'vt-second-Kp28Qx' && h.acct().session.license.key_present === true, h.acct().session);
	let h2 = H.make();
	h2.w.license_body = { tokens: [ { token: '', license_status: 'VALID', time_expires_sec: h2.now() + 86400,
		license_key: null, max_devices_count: 2 }, { token: 'vt-only-Mf30Tc', license_status: 'VALID',
		time_expires_sec: h2.now() + 86400, license_key: null, max_devices_count: 2 } ] };
	let r2 = h2.signin();
	ok('without a named token, the first one that has a token', r2 && r2.ok === true &&
		h2.acct().session.vpn_token == 'vt-only-Mf30Tc', h2.acct().session);
	for (let body in [ {}, { tokens: [] }, { tokens: 'x' }, { tokens: [ { token: 'vt-x-Ab12', license_status: 5 } ] } ]) {
		let h3 = H.make();
		h3.w.license_body = body;
		let r3 = h3.signin();
		ok(sprintf('a license answer without a usable token (%J) signs nobody in', body),
			r3 && r3.ok === false && index([ 'account_inactive', 'provider' ], code_of(r3)) >= 0 &&
			h3.acct().session == null && h3.acct().auth.phase == 'none', r3);
	}
}

{
	// An expiry that is there but is no positive whole second count makes
	// the license unreadable; so does none at all: the extension takes a
	// license without one, or with 0, for no valid license.
	for (let exp in [ 'broken', -1, 0, 1.5, null ]) {
		let h = H.make();
		let t = { token: 'vt-odd-expiry-Hc40Rm', license_status: 'VALID', license_key: 'LK-Ws82', max_devices_count: 10 };
		if (exp != null)
			t.time_expires_sec = exp;
		h.w.license_body = { token: t.token, tokens: [ t ] };
		let r = h.signin();
		ok(sprintf('a license whose expiry is %J signs nobody in', exp), r && r.ok !== true && h.acct().session == null &&
			code_of(r) != null && code_of(r) != 'network', [ r, h.acct().session ]);
	}
}

{
	// The daily read takes no unreadable expiry either: the license read
	// before stays.
	let h = H.make();
	h.signin();
	let lic0 = sprintf('%J', h.acct().session.license);
	let vt = h.acct().session.vpn_token;
	h.w.license_body = { token: vt, tokens: [ { token: vt, license_status: 'VALID', time_expires_sec: 'broken',
		license_key: 'LK-Ws82', max_devices_count: 10 } ] };
	let r = h.P.maintain(h.A(), { force: true });
	ok('a license read whose expiry is unreadable is an error and keeps the license read before',
		r && r.ok !== true && sprintf('%J', h.acct().session.license) == lic0, [ r, h.acct().session.license ]);
}

// ── cancel, resume ───────────────────────────────────────────────────────
{
	let h = H.make();
	let r0 = h.P.login(h.A(), { step: 'start' });
	let n0 = length(h.w.log);
	let rs = h.P.login(h.A(), { step: 'resume' });
	ok('resume hands back the same code without a request', rs.next && sprintf('%J', rs.next.data) == sprintf('%J', r0.next.data) &&
		length(h.w.log) == n0);
	let rc = h.P.login(h.A(), { step: 'cancel' });
	let a = h.acct();
	ok('cancel: not_logged_in, attempt raised, phase none, slot cleared', code_of(rc) == 'not_logged_in' &&
		a.auth.attempt == 2 && a.auth.phase == 'none' && a.inflight.auth == null && a.auth.pending == null, a.auth);
}
{
	// Cancel and start leave a working session alone.
	let h = H.make();
	h.signin();
	let s = h.acct().session;
	h.P.login(h.A(), { step: 'start' });
	let st = h.P.session_status(h.A());
	ok('a new sign-in started over a working session: still signed in, and a sign-in pending',
		st.logged_in === true && st.pending_action == 'device_pending' && sprintf('%J', h.acct().session) == sprintf('%J', s), st);
	h.P.login(h.A(), { step: 'cancel' });
	ok('cancel keeps the session', sprintf('%J', h.acct().session) == sprintf('%J', s) &&
		h.P.session_status(h.A()).logged_in === true);
	// A second sign-in over the first: a new epoch, the credentials of the old one dropped.
	let r = h.signin();
	let a = h.acct();
	ok('a second sign-in commits another epoch', r && r.ok === true && a.session.epoch != s.epoch, [ s.epoch, a.session.epoch ]);
}

// ── session expiry by the clock ──────────────────────────────────────────
{
	let h = H.make();
	h.signin();
	let s = h.acct().session;
	h.b.set_now(s.access_expires_at);
	let st = h.P.session_status(h.A());
	ok('at the access token\'s expiry: not signed in, a login asked for, the epoch still reported',
		st.logged_in === false && st.action == 'login' && st.session_epoch == s.epoch, st);
}

// ── logout ───────────────────────────────────────────────────────────────
{
	let h = H.make();
	let t0 = h.now();
	h.signin();
	let t1 = h.now();
	let e1 = h.acct().session.epoch;
	let r = h.P.logout(h.A());
	ok('logout succeeds and leaves the account scope empty', r && r.ok === true && !length(keys(h.j.secrets)), h.j.secrets);
	ok('logout asks nothing of the service', h.w.count('other') == 0);
	ok('session_status after logout: signed out, a login asked for', h.P.session_status(h.A()).logged_in === false &&
		h.P.session_status(h.A()).action == 'login');
	// Signed in again, the clock set back so that the new sign-in completes
	// in the very second the first one did: the store forgot the first
	// session, and its epoch must still not come back.
	h.b.set_now(t0);
	let r2 = h.signin();
	ok('the second sign-in completes in the same second as the first', r2 && r2.ok === true && h.now() == t1,
		[ t1, h.now() ]);
	let e2 = (h.acct() && h.acct().session) ? h.acct().session.epoch : null;
	ok('a sign-in after a logout, in the same second, gets another session epoch (a non-negative int)',
		type(e2) == 'int' && e2 >= 0 && e2 != e1, [ e1, e2 ]);
	ok('logout in an instance context is invalid_input', code_of(h.P.logout(h.I())) == 'invalid_input');
	h.fail_deletes = 1;
	let r3 = h.P.logout(h.A());
	ok('a logout whose delete fails says so', r3 && r3.ok === false && code_of(r3) == 'provider', r3);
}

// ── a damaged store ──────────────────────────────────────────────────────
for (let bad in [ 'text', [], { auth: 'x' }, { auth: { attempt: 'one', phase: 'none' } },
                  { auth: { attempt: 1, phase: 'odd' } }, { auth: { attempt: 1, phase: 'pending' } },
                  { auth: { attempt: 1, phase: 'none' }, session: { epoch: 'x' } } ]) {
	let h = H.make();
	h.j.secrets.acct = bad;
	let st = h.P.session_status(h.A());
	let r = h.P.login(h.A(), { step: 'start' });
	ok(sprintf('a stored account that does not read (%J) is not signed in and asks for a login', bad),
		st.logged_in === false && st.action == 'login', st);
	ok(sprintf('and nothing is sent or overwritten for it (%J)', bad), code_of(r) == 'provider' && !length(h.w.log) &&
		sprintf('%J', h.j.secrets.acct) == sprintf('%J', bad), r);
	ok(sprintf('logout clears it (%J)', bad), h.P.logout(h.A()).ok === true && h.j.secrets.acct == null);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD SIGN-IN TESTS PASSED');
exit(fails ? 1 : 0);
