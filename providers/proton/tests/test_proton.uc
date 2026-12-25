#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What the Proton VPN provider does that the contract suite cannot see: the
// SRP relay carries the browser's data unchanged, the second factor keeps a
// pending session, the client-version gate and Proton's own messages, the
// session refresh and its lock, the certificate key chain and its renewal and
// retirement, the account card, the version picker and the peer. Where an
// earlier implementation of this package computed the same thing, the values
// it produced are the expectations.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/proton_world.uc')();
const run_tool = require('burrow.ctx').run_tool;
const P = require('burrow.provider.proton');
const API = require('burrow.provider.proton.api');
const KEYS = require('burrow.provider.proton.keys');
const VERSIONS = require('burrow.provider.proton.versions');
const run_tool_for_check = require('burrow.ctx').run_tool;

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

// A world, a backing and the helpers around them. `hook(req)` may answer a
// request before the world does (return a response, or null to pass).
function env(opts) {
	opts = opts || {};
	let e = { hook: null };
	e.b = CTXD.make({
		provider: 'proton',
		settings: function(inst) { return { name: inst, hop_mode: 'standard' }; },
		options: opts.options || { app_version: '' },
		respond: function(req) {
			if (e.hook) {
				let r = e.hook(req);
				if (r != null)
					return r;
			}
			return e.w.respond(req);
		},
		exec: run_tool
	});
	e.w = W.make({ now: function() { return e.b.journal.now; } }, opts.world);
	e.j = e.b.journal;
	e.A = function() { return e.b.account(); };
	e.I = function(n) { return e.b.instance(n || 'main'); };
	e.reqs = function() { return e.j.requests; };
	e.paths = function() {
		return map(e.j.requests, function(r) { return r.method + ' ' + replace(r.url, W.BASE, ''); });
	};
	return e;
}

function proof_payload(next, user, p) {
	return { step: 'proof', username: user, srp_session: next.data.srp_session,
		client_ephemeral: W.EPHEMERAL, client_proof: p || W.GOOD_PROOF };
}

// A full sign-in; `user` defaults to the account without 2FA.
function signin(e, user) {
	user = user || W.USER;
	let r = P.login(e.A(), { step: 'info', username: user });
	r = P.login(e.A(), proof_payload(r.next, user));
	if (r.next && r.next.step == 'totp')
		r = P.login(e.A(), { step: 'totp', code: W.GOOD_CODE });
	return r;
}

function last(e) {
	return e.j.requests[length(e.j.requests) - 1];
}

function proton_reply(status, code, error, headers) {
	return { status: status, body: { Code: code, Error: error }, headers: headers || {} };
}

// ── the SRP relay ────────────────────────────────────────────────────────
{
	let e = env();
	let r = P.login(e.A(), { step: 'info', username: '  ' + W.USER_2FA + ' ' });
	let req = last(e);
	check('step info posts the username to /auth/info', req.method == 'POST' &&
		req.url == W.BASE + '/auth/info' && sprintf('%J', req.body) == sprintf('%J', { Username: W.USER_2FA }),
		sprintf('%J', req));
	check('and asks for the proof step', r.ok === false && r.next && r.next.step == 'proof');
	let d = r.next.data;
	check('the SRP parameters reach the browser unchanged',
		d.modulus == W.MODULUS && d.server_ephemeral == 'c2VydmVyLWVwaGVtZXJhbA==' &&
		d.salt == 'c2FsdA==' && d.version == 4 && match(d.srp_session, /^srp-session-/), sprintf('%J', d));
	check('nothing is stored before the proof', length(keys(e.j.secrets)) == 0);

	let r2 = P.login(e.A(), proof_payload(r.next, W.USER_2FA));
	req = last(e);
	check('step proof posts exactly the four SRP fields to /auth', req.url == W.BASE + '/auth' &&
		sprintf('%J', sort(keys(req.body))) == sprintf('%J', [ 'ClientEphemeral', 'ClientProof', 'SRPSession', 'Username' ]) &&
		req.body.ClientProof == W.GOOD_PROOF && req.body.ClientEphemeral == W.EPHEMERAL &&
		req.body.SRPSession == d.srp_session && req.body.Username == W.USER_2FA, sprintf('%J', req.body));
	check('a 2FA account is asked for the code next', r2.ok === false && r2.next && r2.next.step == 'totp');
	check('with the server proof for the browser to check', r2.next.data.server_proof == W.SERVER_PROOF);
	check('the pending session is stored', type(e.j.secrets.session) == 'object' && e.j.secrets.session.twofa === true);
	check('and is not yet logged in', P.session_status(e.A()).logged_in === false &&
		P.session_status(e.A()).action == 'second_factor');

	let e2 = env();
	let r3 = signin(e2);
	check('an account without 2FA is signed in after the proof', r3.ok === true && r3.data.server_proof == W.SERVER_PROOF,
		sprintf('%J', r3));
	let st = P.session_status(e2.A());
	check('and session_status() says so, with the 30-day horizon', st.logged_in === true &&
		st.expires_at == e2.j.now + 30 * 86400, sprintf('%J', st));

	// Defaults the old relay applied: no salt is an empty salt, no version is 4.
	let e3 = env();
	e3.hook = function(req) {
		if (index(req.url, '/auth/info') > 0)
			return { status: 200, body: { Code: 1000, Modulus: 'M', ServerEphemeral: 'E', SRPSession: 'S' } };
	};
	r = P.login(e3.A(), { step: 'info', username: W.USER });
	check('a missing Salt and Version become "" and 4', r.next && r.next.data.salt === '' && r.next.data.version === 4);
	e3.hook = function(req) {
		if (index(req.url, '/auth/info') > 0)
			return { status: 200, body: { Code: 1000, Modulus: 'M', ServerEphemeral: 'E' } };
	};
	r = P.login(e3.A(), { step: 'info', username: W.USER });
	check('incomplete SRP parameters are a provider error', r.ok === false && r.error.code == 'provider' &&
		r.next == null);

	let n = length(e3.j.requests);
	r = P.login(e3.A(), { step: 'proof', username: W.USER, srp_session: 'S', client_ephemeral: 'not base64!',
		client_proof: W.GOOD_PROOF });
	check('a proof that is not base64 is refused without a request', r.error && r.error.code == 'invalid_input' &&
		length(e3.j.requests) == n);
	r = P.login(e3.A(), { step: 'proof', username: W.USER, srp_session: 'S' });
	check('an incomplete proof is refused without a request', r.error && r.error.code == 'invalid_input' &&
		length(e3.j.requests) == n);
	r = P.login(e3.A(), { step: 'info', username: '' });
	check('an empty username is refused without a request', r.error && r.error.code == 'invalid_input' &&
		length(e3.j.requests) == n);
	r = P.login(e3.A(), { step: 'unknown' });
	check('an unknown step is invalid_input', r.error && r.error.code == 'invalid_input');
}

// ── the second factor ────────────────────────────────────────────────────
{
	let e = env();
	let r = P.login(e.A(), { step: 'info', username: W.USER_2FA });
	r = P.login(e.A(), proof_payload(r.next, W.USER_2FA));
	let pending = e.j.secrets.session;
	r = P.login(e.A(), { step: 'totp', code: '000000' });
	let req = last(e);
	check('the code goes to /auth/2fa with the pending session', req.url == W.BASE + '/auth/2fa' &&
		req.body.TwoFactorCode == '000000' && req.headers['Authorization'] == 'Bearer ' + pending.access_token &&
		req.headers['x-pm-uid'] == pending.uid);
	check('a wrong code is second_factor', r.ok === false && r.error.code == 'second_factor', sprintf('%J', r));
	check('with Proton\'s own message', index(r.error.message, W.WRONGCODE) == 0, r.error.message);
	check('and the pending session stays as it was', sprintf('%J', e.j.secrets.session) == sprintf('%J', pending));
	let n = length(e.j.requests);
	r = P.login(e.A(), { step: 'totp', code: '12ab' });
	check('a malformed code is second_factor without a request', r.error.code == 'second_factor' &&
		length(e.j.requests) == n);
	r = P.login(e.A(), { step: 'totp', code: W.GOOD_CODE });
	check('the right code then completes the sign-in', r.ok === true);
	check('and the session is full-scope', (e.j.secrets.session || {}).twofa === false &&
		(e.j.secrets.session || {}).scope == 'full');
	check('session_status() now says logged in', P.session_status(e.A()).logged_in === true);

	let e2 = env();
	r = P.login(e2.A(), { step: 'totp', code: W.GOOD_CODE });
	check('a code without a pending sign-in is not_logged_in', r.error && r.error.code == 'not_logged_in');

	let e3 = env();
	r = P.login(e3.A(), { step: 'info', username: W.USER_2FA });
	P.login(e3.A(), proof_payload(r.next, W.USER_2FA));
	e3.w.scenario = 'session_expired';
	r = P.login(e3.A(), { step: 'totp', code: W.GOOD_CODE });
	check('a pending session the API no longer knows is session_expired', r.error && r.error.code == 'session_expired');
	check('and is dropped, as that code promises', e3.j.secrets.session == null);
}

// ── the version gate and Proton's messages ───────────────────────────────
{
	const OLDAPP = 'This version of the app is no longer supported.';
	const LOCKOUT = 'Our systems detected unusual activity targeting your account. ' +
		'To protect you from potential compromise, we have temporarily limited access to it.';
	const CAPTCHA = 'Human verification required.';
	let at_info = function(e, reply) {
		e.hook = function(req) { return (index(req.url, '/auth/info') > 0) ? reply : null; };
		return P.login(e.A(), { step: 'info', username: W.USER });
	};
	let e = env();
	let r = at_info(e, proton_reply(422, 5003, OLDAPP));
	check('5003 is client_rejected', r.error && r.error.code == 'client_rejected', sprintf('%J', r));
	check('Proton\'s text comes first, verbatim, with code and status', index(r.error.message, OLDAPP + ' (Code 5003, HTTP 422)') == 0,
		r.error.message);
	check('followed by the version advice naming the option', index(r.error.message, 'proton_app_version') > 0);
	check('the message is one line within the contract cap', index(r.error.message, '\n') < 0 &&
		length(r.error.message) <= 512);
	check('5002 (no version sent) is client_rejected', at_info(e, proton_reply(400, 5002, 'x')).error.code == 'client_rejected');
	check('2064 (malformed version) is client_rejected', at_info(e, proton_reply(400, 2064, 'x')).error.code == 'client_rejected');
	r = at_info(e, proton_reply(422, 9001, CAPTCHA));
	check('the CAPTCHA (9001) is client_rejected with its own advice', r.error.code == 'client_rejected' &&
		index(r.error.message, CAPTCHA) == 0 && index(r.error.message, 'CAPTCHA cannot be solved') > 0 &&
		index(r.error.message, 'proton_app_version') < 0);
	r = at_info(e, proton_reply(422, 8002, W.BADCREDS));
	check('8002 is bad_credentials with Proton\'s text', r.error.code == 'bad_credentials' &&
		index(r.error.message, W.BADCREDS) == 0);
	check('and no version advice', index(r.error.message, 'proton_app_version') < 0);
	r = at_info(e, proton_reply(422, 2028, LOCKOUT));
	check('a lockout (2028) is not read as a version or credential problem', r.error.code == 'provider',
		sprintf('%J', r.error));
	check('its text is shown verbatim, without advice', index(r.error.message, LOCKOUT) == 0 &&
		index(r.error.message, 'proton_app_version') < 0);
	r = at_info(e, { status: 429, body: { Error: 'Slow down' }, headers: { 'Retry-After': '45' } });
	check('429 is rate_limited with retry_after', r.error.code == 'rate_limited' && r.error.retry_after === 45);
	r = at_info(e, { status: 502, body: '<html>bad gateway</html>' });
	check('a 5xx is network', r.error.code == 'network' && index(r.error.message, 'HTTP 502') >= 0);
	let long = '';
	for (let i = 0; i < 100; i++)
		long += 'abcdefgh';
	r = at_info(e, proton_reply(422, 8002, 'bad\nburrow: forged ' + long));
	check('a remote message cannot break the line or the length cap', index(r.error.message, '\n') < 0 &&
		length(r.error.message) <= 512);

	// The failure log line: endpoint, status, code, message; never the
	// username, the SRP material or the code typed.
	let e2 = env();
	e2.hook = function(req) { return (index(req.url, '/auth') > 0) ? proton_reply(422, 2028, LOCKOUT) : null; };
	P.login(e2.A(), { step: 'info', username: W.USER });
	P.login(e2.A(), { step: 'proof', username: W.USER, srp_session: 'srp-session-secret-Kd83',
		client_ephemeral: W.EPHEMERAL, client_proof: W.GOOD_PROOF });
	let lines = join('\n', e2.j.logs);
	check('each failed sign-in step leaves one log line', length(e2.j.logs) == 2, sprintf('%J', e2.j.logs));
	check('naming the endpoint, the status, the code and the message',
		index(lines, 'sign-in failed: /auth/info — HTTP 422, Code 2028: Our systems') >= 0 &&
		index(lines, 'sign-in failed: /auth — HTTP 422') >= 0, lines);
	check('without the username or the SRP material', index(lines, W.USER) < 0 &&
		index(lines, 'srp-session-secret-Kd83') < 0 && index(lines, W.GOOD_PROOF) < 0 && index(lines, W.EPHEMERAL) < 0);
	let e3 = env();
	signin(e3);
	check('a successful sign-in logs no failure', !match(join('\n', e3.j.logs), /failed/));

	// x-pm-appversion: the built-in value, or a well-formed override.
	let av = function(opts) {
		let x = env({ options: opts });
		P.login(x.A(), { step: 'info', username: W.USER });
		return last(x).headers['x-pm-appversion'];
	};
	check('the built-in client version is sent by default', av({ app_version: '' }) == API.PM_APPVERSION);
	check('which is the version the package stamps', API.PM_APPVERSION == 'linux-vpn-gui@7.0.0');
	check('a well-formed override is sent instead', av({ app_version: 'linux-vpn-cli@4.20.1' }) == 'linux-vpn-cli@4.20.1');
	check('a multi-line override falls back to the built-in',
		av({ app_version: 'linux-vpn-gtk@4.18.9\nurl = "http://evil"' }) == API.PM_APPVERSION);
	check('a malformed override falls back to the built-in', av({ app_version: 'linux-vpn@4.18.2' }) == API.PM_APPVERSION);
	check('the Accept type is Proton\'s', (function() { let x = env(); P.login(x.A(), { step: 'info', username: W.USER });
		return last(x).headers['Accept'] == 'application/vnd.protonmail.v1+json'; })());

	// Proton answers /auth with 8002, whatever the credentials, when the
	// request names no time zone: both sign-in calls must carry it.
	let z = env();
	signin(z);
	let auth = filter(z.j.requests, function(q) { return match(q.url, /\/auth(\/info)?$/) != null; });
	check('both sign-in requests name a time zone', length(auth) == 2 &&
		length(filter(auth, function(q) { return q.headers['x-pm-timezone'] == 'UTC'; })) == 2,
		sprintf('%J', map(auth, function(q) { return [ q.url, q.headers['x-pm-timezone'] ]; })));
}

// ── refresh ──────────────────────────────────────────────────────────────
{
	let e = env();
	signin(e);
	let n = length(e.j.requests);
	check('maintain() with nothing due makes no request', P.maintain(e.A()).ok === true && length(e.j.requests) == n);
	check('maintain() without a session makes none either', P.maintain(env().A()).ok === true);

	let e2 = env({ world: { access_ttl: 600 } });
	signin(e2);
	let before = e2.j.secrets.session || {};
	e2.b.advance(200);
	n = length(e2.j.requests);
	P.maintain(e2.A());
	check('an access token outside the margin is not refreshed', length(e2.j.requests) == n);
	e2.b.advance(150);
	let r = P.maintain(e2.A());
	let req = last(e2);
	check('one inside the 300-second margin is refreshed', r.ok === true && req.url == W.BASE + '/auth/refresh',
		sprintf('%J', r));
	check('with the refresh token and uid in the body', req.body.RefreshToken == before.refresh_token &&
		req.body.UID == before.uid && req.body.GrantType == 'refresh_token');
	let after = e2.j.secrets.session || {};
	check('the rotated pair is stored', after.access_token != before.access_token &&
		after.refresh_token != before.refresh_token);
	check('and both horizons start over', after.access_expires_at == e2.j.now + 600 &&
		after.session_expires_at == e2.j.now + 30 * 86400);
	check('under the session lock', index(e2.j.locks, 'session') >= 0);
	check('which keeps the 300-second margin the daemon always used', API.ACCESS_REFRESH_MARGIN == 300);

	// A refresh on request, whatever the margin says.
	let ef = env();
	signin(ef);
	let fs0 = ef.j.secrets.session || {};
	n = length(ef.j.requests);
	check('maintain() with nothing due and no force stays quiet', P.maintain(ef.A(), { force: false }).ok === true &&
		length(ef.j.requests) == n);
	r = P.maintain(ef.A(), { force: true });
	check('maintain({ force: true }) refreshes although nothing is due', r.ok === true &&
		length(ef.j.requests) == n + 1 && last(ef).url == W.BASE + '/auth/refresh', sprintf('%J', ef.paths()));
	check('and stores the rotated pair', (ef.j.secrets.session || {}).access_token != fs0.access_token);
	r = P.maintain(env().A(), { force: true });
	check('a forced refresh without a session is not_logged_in', r.error && r.error.code == 'not_logged_in');

	let e3 = env();
	signin(e3);
	e3.b.advance(25 * 86400 + 60);
	n = length(e3.j.requests);
	P.maintain(e3.A());
	check('five days before the session horizon the session is refreshed',
		length(e3.j.requests) == n + 1 && last(e3).url == W.BASE + '/auth/refresh');

	// Another process rotated the pair while this one waited for the lock.
	let e4 = env({ world: { access_ttl: 100 } });
	signin(e4);
	let ctx = e4.A();
	ctx.lock = function(name, age, fn) {
		let s = ctx.secrets.get('session');
		s.access_token = 'rotated-elsewhere-Lp02Ks93';
		ctx.secrets.set('session', s);
		return fn();
	};
	n = length(e4.j.requests);
	r = P.maintain(ctx);
	check('a pair rotated while waiting for the lock is taken as is', r.ok === true && length(e4.j.requests) == n,
		sprintf('%J', e4.paths()));
	let busy = e4.A();
	busy.lock = function() { return { ok: false, error: { code: 'busy', message: 'held' } }; };
	r = P.maintain(busy);
	check('a held lock is busy, not a logout', r.error && r.error.code == 'busy' && e4.j.secrets.session != null);

	for (let sc in [ 'network_down', 'server_error' ]) {
		let x = env({ world: { access_ttl: 100 } });
		signin(x);
		let s0 = sprintf('%J', x.j.secrets.session);
		x.w.scenario = sc;
		r = P.maintain(x.A());
		check(sprintf('a refresh under %s is network', sc), r.error && r.error.code == 'network', sprintf('%J', r));
		check(sprintf('and leaves the session alone under %s', sc), sprintf('%J', x.j.secrets.session) == s0);
	}
	let x = env({ world: { access_ttl: 100 } });
	signin(x);
	x.w.scenario = 'session_expired';
	r = P.maintain(x.A());
	check('a refused refresh is session_expired', r.error && r.error.code == 'session_expired');
	check('and drops the session', x.j.secrets.session == null);
	let y = env({ world: { access_ttl: 100 } });
	signin(y);
	let s = y.j.secrets.session || {};
	s.refresh_token = 'refresh-token-the-api-never-issued';
	y.b.account().secrets.set('session', s);
	r = P.maintain(y.A());
	check('a refresh token the API refuses (422) ends the session', r.error && r.error.code == 'session_expired' &&
		y.j.secrets.session == null);

	// A refresh refused for the client, not for the session: the version gate
	// (5003 arrives as HTTP 422, like a dead refresh token), a missing or
	// malformed version, the CAPTCHA. The session stays, so a fixed version
	// signs nobody out.
	for (let gate in [ [ 422, 5003 ], [ 400, 5002 ], [ 400, 2064 ], [ 422, 9001 ] ]) {
		let g = env({ world: { access_ttl: 100 } });
		signin(g);
		let kept = sprintf('%J', g.j.secrets.session);
		g.hook = function(req) {
			if (req.url == W.BASE + '/auth/refresh')
				return proton_reply(gate[0], gate[1], 'refused for this client');
		};
		r = P.maintain(g.A());
		check(sprintf('a refresh refused with Code %d (HTTP %d) is client_rejected', gate[1], gate[0]),
			r.error && r.error.code == 'client_rejected', sprintf('%J', r));
		check(sprintf('and keeps the session (Code %d)', gate[1]), sprintf('%J', g.j.secrets.session) == kept);
		g.hook = null;
		r = P.maintain(g.A());
		check(sprintf('and the next refresh, once accepted, goes on with it (Code %d)', gate[1]),
			r.ok === true && g.j.secrets.session != null, sprintf('%J', r));
	}

	// A 401 on a normal call: refresh once, then retry.
	let z = env();
	signin(z);
	let first = true;
	z.hook = function(req) {
		if (index(req.url, W.BASE + '/vpn') == 0 && req.method == 'GET' && first) {
			first = false;
			return proton_reply(401, 401, 'Invalid access token');
		}
	};
	r = P.account_info(z.A());
	let paths = z.paths();
	let at = index(paths, 'GET /vpn');
	check('a 401 is answered by one refresh and one retry', r.ok === true && at >= 0 &&
		sprintf('%J', slice(paths, at, at + 3)) == sprintf('%J', [ 'GET /vpn', 'POST /auth/refresh', 'GET /vpn' ]),
		sprintf('%J', paths));
}

// ── certificates ─────────────────────────────────────────────────────────
{
	let e = env();
	let n0 = length(e.j.execs);
	let r = P.register_key(e.I(), null, null);
	check('register_key() without a session is not_logged_in', r.error && r.error.code == 'not_logged_in');
	check('and makes no key', length(e.j.execs) == n0);
	signin(e);
	r = P.register_key(e.A(), null, null);
	check('register_key() needs an instance context', r.error && r.error.code == 'invalid_input');

	r = P.register_key(e.I(), null, null);
	check('a first registration succeeds', r.ok === true, sprintf('%J', r));
	let reg = r.registration;
	let seed = e.j.instance_secrets.main ? e.j.instance_secrets.main.key_seed : null;
	check('the Ed25519 seed is kept in the instance store', KEYS.is_seed(seed));
	check('and nowhere in the provider store', index(sprintf('%J', e.j.secrets), seed || '-') < 0);
	check('the WireGuard key is SHA-512(seed)[0:32], as the old code derives it',
		reg.private_key == b64enc(substr(run_tool_for_check([ 'openssl', 'dgst', '-sha512', '-binary' ],
			b64dec(seed)).stdout, 0, 32)));
	let forms = map(e.j.execs, function(a) { return join(' ', a); });
	check('the key is made with the allowed openssl chain', sprintf('%J', slice(forms, n0, n0 + 4)) == sprintf('%J', [
		'openssl genpkey -algorithm ED25519', 'openssl pkey -pubout', 'openssl pkey -outform DER',
		'openssl dgst -sha512 -binary' ]), sprintf('%J', forms));
	check('no argv carries the seed or the private key', index(sprintf('%J', e.j.execs), seed) < 0 &&
		index(sprintf('%J', e.j.execs), reg.private_key) < 0);
	let post = filter(e.j.requests, function(q) { return q.method == 'POST' && q.url == W.BASE + '/vpn/v1/certificate'; });
	let body = post[length(post) - 1].body;
	check('the certificate request has the shape the API was measured to want',
		body.ClientPublicKeyMode == 'EC' && body.Mode == 'persistent' && body.DeviceName == 'OpenWrt' &&
		body.Duration == '365 days' && body.Renew == null && type(body.Features) == 'object' &&
		body.Features.RandomNAT === true && body.Features.NetShieldLevel === 0, sprintf('%J', body));
	check('the body is exactly the one earlier versions sent', sprintf('%J', body) ==
		sprintf('%J', { ClientPublicKey: body.ClientPublicKey, ClientPublicKeyMode: 'EC', Duration: '365 days',
			Features: { NetShieldLevel: 0, RandomNAT: true, PortForwarding: false, SplitTCP: true },
			Mode: 'persistent', DeviceName: 'OpenWrt' }));
	let pem = KEYS.pem_from_seed(e.I(), seed);
	check('the registered PEM is the one the seed rebuilds', pem.pem_public == body.ClientPublicKey);
	let spki = b64dec(join('', filter(split(body.ClientPublicKey, '\n'), function(l) { return index(l, '-----') != 0; })));
	check('the registered key is Ed25519 (SPKI OID 1.3.101.112)', spki != null && length(spki) == 44 &&
		index(spki, '\x06\x03\x2b\x65\x70') >= 0);
	check('and the one openssl rebuilds from the seed on its own',
		trim(run_tool_for_check([ 'openssl', 'pkey', '-inform', 'DER', '-pubout' ],
			KEYS.PKCS8_PREFIX + b64dec(seed)).stdout) == body.ClientPublicKey);
	check('the registration carries the fixed addresses', sprintf('%J', reg.addresses) ==
		sprintf('%J', [ '10.2.0.2/32', 'fd54:20a4:d33b:b10c:0:2:0:2/128' ]));
	let cert = e.w.certs[reg.id];
	check('its id is the certificate serial', cert != null && cert.key == body.ClientPublicKey);
	check('expires_at and refresh_at come from ExpirationTime and RefreshTime',
		reg.expires_at == cert.expires && reg.refresh_at == e.j.now + int(365 * 86400 * 3 / 4), sprintf('%J', reg));

	// Renewal: the same key again, with Renew.
	n0 = length(e.j.execs);
	let r2 = P.register_key(e.I(), null, reg);
	let posts = filter(e.j.requests, function(q) { return q.method == 'POST' && q.url == W.BASE + '/vpn/v1/certificate'; });
	let rb = posts[length(posts) - 1].body;
	check('a renewal succeeds', r2.ok === true, sprintf('%J', r2));
	check('it re-registers the same public key with Renew', rb.Renew === true && rb.ClientPublicKey == body.ClientPublicKey);
	check('and keeps the same WireGuard key', r2.registration.private_key == reg.private_key);
	check('it makes no new key', length(filter(slice(e.j.execs, n0), function(a) { return a[1] == 'genpkey'; })) == 0);
	check('the old serial is asked to be dropped, and its refusal tolerated',
		length(filter(e.j.requests, function(q) { return q.method == 'DELETE' &&
			q.body && q.body.SerialNumber == reg.id; })) == 1);
	check('the new registration has a new serial', r2.registration.id != reg.id);
	let e5 = env();
	signin(e5);
	r = P.register_key(e5.I(), null, reg);
	check('a renewal without a stored seed is refused, not a silent new key',
		r.error && r.error.code == 'invalid_input' && length(e5.j.execs) == 0);

	// Refresh margins.
	let margin = function(hook) {
		let x = env();
		signin(x);
		x.hook = hook;
		return P.register_key(x.I(), null, null);
	};
	let t0 = time();
	r = margin(function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return { status: 200, body: { Code: 1000, SerialNumber: '777', ExpirationTime: t0 + 365 * 86400 } };
	});
	check('without RefreshTime the renewal is due 65 days before expiry',
		r.ok && r.registration.refresh_at == t0 + 300 * 86400, sprintf('%J', r.registration));
	r = margin(function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return { status: 200, body: { Code: 1000, SerialNumber: '778', ExpirationTime: t0 + 1000,
				RefreshTime: t0 + 5000 } };
	});
	check('a RefreshTime after the expiry is held to the expiry', r.ok && r.registration.refresh_at == t0 + 1000);
	r = margin(function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return { status: 200, body: { Code: 1000 } };
	});
	check('a certificate response without a serial is a provider error', r.error && r.error.code == 'provider');
	let x = env();
	signin(x);
	x.hook = function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return proton_reply(422, 5003, 'This version of the app is no longer supported.');
	};
	r = P.register_key(x.I(), null, null);
	check('a refused registration stores no seed', r.error && x.j.instance_secrets.main == null ||
		(x.j.instance_secrets.main || {}).key_seed == null);

	// Retirement: shortened, not revoked.
	let nreq = length(e.j.requests);
	let u = P.unregister_key(e.I(), r2.registration);
	let deletes = function(list) { return length(filter(list, function(q) { return q.method == 'DELETE'; })); };
	let tb = last(e);
	check('unregister_key() renews the key to ten minutes', tb.method == 'POST' && tb.body.Renew === true &&
		tb.body.Duration == '10 minutes' && tb.body.ClientPublicKey == body.ClientPublicKey, sprintf('%J', tb.body));
	check('and reports the certificate as retained, with a message', u.ok === true && u.retained === true &&
		index(u.message, 'within minutes') > 0);
	check('the tombstone lasts ten minutes, as it always did', tb.body.Duration == '10 minutes');
	check('and does not bother with the DELETE that always fails', deletes(slice(e.j.requests, nreq)) == 0);

	let e6 = env();
	signin(e6);
	let r6 = P.register_key(e6.I(), null, null);
	e6.b.instance('main').instance_secrets.delete('key_seed');
	nreq = length(e6.j.requests);
	u = P.unregister_key(e6.I(), r6.registration);
	let p6 = e6.paths();
	check('without a seed the key is looked up in the certificate listing', index(p6, sprintf('GET /vpn/v1/certificate/all?Mode=persistent&Limit=50')) >= 0,
		sprintf('%J', p6));
	check('and shortened all the same', u.ok === true && u.retained === true && last(e6).body.Duration == '10 minutes');
	check('and the futile revoke is not attempted', deletes(slice(e6.j.requests, nreq)) == 0);

	// No seed and no listing: nothing is left to shorten with, so the
	// delete is tried and no tombstone is invented.
	let e8 = env();
	signin(e8);
	let r8 = P.register_key(e8.I(), null, null);
	e8.b.instance('main').instance_secrets.delete('key_seed');
	e8.hook = function(req) { return (index(req.url, '/certificate/all') > 0) ? { status: 500, body: 'oops' } : null; };
	nreq = length(e8.j.requests);
	u = P.unregister_key(e8.I(), r8.registration);
	let tried = slice(e8.j.requests, nreq);
	check('with no listing either it still tries to revoke', deletes(tried) == 1 && u.ok === true && u.retained === true);
	check('and invents no tombstone', length(filter(tried, function(q) { return q.method == 'POST'; })) == 0,
		sprintf('%J', map(tried, function(q) { return q.method + ' ' + q.url; })));

	let e7 = env();
	signin(e7);
	let r7 = P.register_key(e7.I(), null, null);
	e7.hook = function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return { status: 500, body: 'oops' };
		if (index(req.url, '/certificate/all') > 0)
			return { status: 500, body: 'oops' };
	};
	u = P.unregister_key(e7.I(), r7.registration);
	check('when nothing else works the certificate is deleted by serial', last(e7).method == 'DELETE' &&
		last(e7).body.SerialNumber == r7.registration.id);
	check('and 403/9100 is retained, with where to remove it', u.ok === true && u.retained === true &&
		index(u.message, 'account.protonvpn.com') > 0, sprintf('%J', u));
	e7.hook = function(req) {
		if (req.method == 'POST' && index(req.url, '/vpn/v1/certificate') > 0)
			return { status: 500, body: 'oops' };
		if (index(req.url, '/certificate/all') > 0)
			return { status: 500, body: 'oops' };
		if (req.method == 'DELETE')
			return { status: 200, body: { Code: 1000 } };
	};
	u = P.unregister_key(e7.I(), r7.registration);
	check('a delete the API accepts is a plain ok', u.ok === true && u.retained == null);
	let n7 = length(e7.j.requests);
	u = P.unregister_key(e7.I(), { addresses: [] });
	check('a registration without an id is a no-op', u.ok === true && length(e7.j.requests) == n7);

	// The body builder, as the old tests hold it.
	let sess = KEYS.certificate_body('-----BEGIN PUBLIC KEY-----x', 'session', 9999);
	check('a session certificate is capped and unnamed', sess.Duration == '7 days' && sess.DeviceName == null);
	check('a persistent one is capped at a year', KEYS.certificate_body('p', 'persistent', 9999).Duration == '365 days');
}

// ── the account card ─────────────────────────────────────────────────────
{
	let e = env();
	signin(e);
	P.register_key(e.I(), null, null);
	P.register_key(e.I('second'), null, null);
	e.w.certs['1'] = { serial: '1', key: 'old', expires: e.j.now - 60, device: 'old phone', superseded: false };
	let a = P.account_info(e.A());
	check('account_info() answers', a.ok === true, sprintf('%J', a));
	check('with the plan and the connection limit', a.account.plan == 'VPN Plus' && a.account.devices_max == 10);
	check('and the plan\'s tier, which servers it includes', a.account.tier === 2, sprintf('%J', a.account));
	check('and the devices in use, counting only valid certificates', a.account.devices_used == 2,
		sprintf('%J', a.account));
	check('never the legacy OpenVPN credentials', index(sprintf('%J', a), 'legacy-openvpn') < 0);
	check('without a session it is not_logged_in', P.account_info(env().A()).error.code == 'not_logged_in');
}

// ── the certificate listing, over more than one page ─────────────────────
{
	let e = env();
	signin(e);
	const KEYHEAD = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA';
	for (let i = 100; i < 170; i++)
		e.w.certs['' + i] = { serial: '' + i, key: sprintf('%sold-device-%03d\n-----END PUBLIC KEY-----', KEYHEAD, i),
			expires: (i < 105) ? e.j.now - 60 : e.j.now + 86400, device: 'phone', superseded: false };
	let a = P.account_info(e.A());
	check('the account card counts devices over two pages', a.ok === true && a.account.devices_used == 65,
		sprintf('%J', a.account));
	check('the second page starts after the first page\'s last serial', length(e.w.pages) == 2 &&
		e.w.pages[0].BeginID == null && e.w.pages[1].BeginID == '120', sprintf('%J', e.w.pages));
	check('both pages ask for 50 entries', length(e.w.pages) == 2 &&
		e.w.pages[0].Limit == '50' && e.w.pages[1].Limit == '50');

	// A registration with no seed whose certificate is on the second page.
	e.w.pages = [];
	let u = P.unregister_key(e.I('old'), { id: '107' });
	let tb = last(e);
	check('retirement finds a certificate beyond the first page', length(e.w.pages) == 2 && tb.method == 'POST' &&
		tb.body.ClientPublicKey == e.w.certs['107'].key && tb.body.Duration == '10 minutes', sprintf('%J', tb.body));
	check('and shortens it', u.ok === true && u.retained === true && index(u.message, 'within minutes') > 0);
}

// ── logout ───────────────────────────────────────────────────────────────
{
	let e = env();
	signin(e);
	let r = P.logout(e.A());
	check('logout() revokes the session at the API', last(e).method == 'DELETE' && last(e).url == W.BASE + '/auth');
	check('and forgets it', r.ok === true && length(keys(e.j.secrets)) == 0);
	let e2 = env();
	signin(e2);
	e2.w.scenario = 'network_down';
	r = P.logout(e2.A());
	check('a dead WAN does not keep the session', r.ok === true && length(keys(e2.j.secrets)) == 0);
	let e3 = env();
	e3.b.account().secrets.set('session', { uid: 'u\nx', access_token: 'a', refresh_token: 'r' });
	check('a stored session that could steer a header reads as none', P.session_status(e3.A()).logged_in === false &&
		P.session_status(e3.A()).action == 'login');
}

// ── the version picker ───────────────────────────────────────────────────
{
	let e = env();
	let r = P.rpc.client_versions.call(e.A(), {});
	check('client_versions answers', r.ok === true, sprintf('%J', r));
	check('newest first, by number, de-duplicated, release candidates dropped',
		sprintf('%J', r.versions) == sprintf('%J', [
			'linux-vpn-gui@4.19.0', 'linux-vpn-gui@4.18.2', 'linux-vpn-gui@4.9.0' ]), sprintf('%J', r.versions));
	check('the current release is the first versions.yml document', r.current == 'linux-vpn-gui@4.19.0');
	check('the reply says what is sent today and what is built in', r.configured == API.PM_APPVERSION &&
		r.builtin == API.PM_APPVERSION && r.message == null);
	check('the sources are fetched without Proton\'s headers',
		length(filter(e.j.requests, function(q) { return q.headers['x-pm-appversion'] != null; })) == 0);
	let calls = length(e.j.requests);
	let v = P.rpc.app_version.call(e.A(), {});
	check('app_version answers without a request', v.ok === true && v.builtin == API.PM_APPVERSION &&
		length(e.j.requests) == calls);
	check('both picker methods are read-only in the ACL', P.rpc.client_versions.access == 'read' &&
		P.rpc.app_version.access == 'read');

	e.hook = function(req) { return (index(req.url, 'api.github.com') >= 0) ? { status: 503, body: '' } : null; };
	r = P.rpc.client_versions.call(e.A(), {});
	check('a failed tag listing is reported, not hidden', r.ok === true && index(r.message, 'tags') >= 0);
	check('and the current release survives it', sprintf('%J', r.versions) == sprintf('%J', [ 'linux-vpn-gui@4.19.0' ]));
	e.hook = function(req) { return { status: 0, body: '' }; };
	r = P.rpc.client_versions.call(e.A(), {});
	check('both sources down is a network failure offering nothing', r.ok === false && r.error.code == 'network');
	e.hook = function(req) { return { status: 404, body: (index(req.url, 'github') >= 0) ? [ { name: 'v9.9.9' } ] : 'version: 9.9.9\n' }; };
	r = P.rpc.client_versions.call(e.A(), {});
	check('a parseable body behind an HTTP error is not read as a version list', r.ok === false &&
		r.error.code == 'provider');
	check('two version keys name no current release', VERSIONS.parse_versions_yml('version: 1.2.3\nversion: 1.2.4\n') == null);
	check('only the first document is read', VERSIONS.parse_versions_yml('stability: x\n---\nversion: 1.2.3\n') == null);
	check('a version that is not X.Y.Z is not accepted', VERSIONS.parse_versions_yml('version: 1.2\n') == null);
}

// ── peer ─────────────────────────────────────────────────────────────────
{
	let e = env();
	let server = { id: 'NL#85', hop_modes: [ 'standard' ], ipv6: true, endpoints: [
		{ host: '185.107.56.1', port: 51820, public_key: 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=' },
		{ host: '185.107.56.2', port: 51821, public_key: 'yt3ntUCNj3gJ/12RQ7HZZKh4YGZzTiTHp3IBqdpBlHk=' },
		{ host: '185.107.56.3', port: 51822, public_key: 'S3hDFMXJSpd9B7E67elrGoOGMJpW0ZUp8VTebZtayBQ=' } ] };
	let r = P.peer(e.I(), server, 'standard', null);
	let seen = {}, torn = [];
	for (let i = 0; i < 60; i++) {
		let x = P.peer(e.I(), server, 'standard', null);
		let match_ep = filter(server.endpoints, function(ep) { return x.ok && ep.host == x.peer.endpoint_host &&
			ep.port == x.peer.endpoint_port && ep.public_key == x.peer.public_key; });
		if (length(match_ep) != 1)
			push(torn, x);
		else
			seen[x.peer.endpoint_host] = true;
	}
	check('peer() is always one endpoint, host, port and key together', r.ok === true && length(torn) == 0,
		sprintf('%J', torn[0]));
	check('and the endpoint varies between calls', length(keys(seen)) >= 2, sprintf('%J', keys(seen)));

	// Every endpoint is reachable, not merely some: the random source is
	// swapped for one that answers each index in turn, and records what range
	// it was asked for.
	const RANDOM = require('burrow.provider.proton.random');
	let real_below = RANDOM.below;
	let asked = [], reached = [];
	for (let k = 0; k < length(server.endpoints); k++) {
		RANDOM.below = function(n) { push(asked, n); return k; };
		let x = P.peer(e.I(), server, 'standard', null);
		let ep = server.endpoints[k];
		if (x.ok && x.peer.endpoint_host == ep.host && x.peer.endpoint_port == ep.port &&
		    x.peer.public_key == ep.public_key)
			push(reached, k);
	}
	RANDOM.below = real_below;
	check('every endpoint index can be chosen, host, port and key together',
		sprintf('%J', reached) == '[ 0, 1, 2 ]', sprintf('%J', reached));
	check('the choice is drawn over all of the server\'s endpoints',
		length(asked) == 3 && length(filter(asked, function(n) { return n == 3; })) == 3, sprintf('%J', asked));
	check('production draws from math\'s generator again', RANDOM.below === real_below);
	check('both families are routed into the tunnel', sprintf('%J', r.peer.allowed_ips) == '[ "0.0.0.0/0", "::/0" ]');
	check('with the keepalive of the old peer', r.peer.persistent_keepalive == 25);
	check('and no request', length(e.j.requests) == 0);
	check('a mode the server does not carry is refused', P.peer(e.I(), server, 'tor', null).error.code == 'invalid_input');
	check('an entry server is refused', P.peer(e.I(), server, 'standard', server).error.code == 'invalid_input');
}

// ── peer over a transport ────────────────────────────────────────────────
// Proton takes WireGuard over TLS and over TCP on port 443 of the address a
// server is entered at, with the key that address goes with.
{
	let e = env();
	let C = require('burrow.contract');
	const RANDOM = require('burrow.provider.proton.random');
	let real_below = RANDOM.below;
	let hops = [ 'standard', 'secure_core', 'tor' ];
	let transports = [ 'tls', 'tcp' ];
	let server = { id: 'NL#85', hop_modes: hops, ipv6: true, endpoints: [
		{ host: '185.107.56.1', port: 51820, public_key: 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=' },
		{ host: '185.107.56.2', port: 51821, public_key: 'yt3ntUCNj3gJ/12RQ7HZZKh4YGZzTiTHp3IBqdpBlHk=' },
		{ host: '185.107.56.3', port: 51822, public_key: 'S3hDFMXJSpd9B7E67elrGoOGMJpW0ZUp8VTebZtayBQ=' } ] };

	check('the transports are TLS and TCP, neither held to some hop modes',
		sprintf('%J', P.capabilities.transports) ==
		sprintf('%J', [ { id: 'tls', mode: 'proton-tls' }, { id: 'tcp', mode: 'proton-tcp' } ]),
		sprintf('%J', P.capabilities.transports));

	// The random source gives another endpoint at every further draw, so an
	// address drawn apart from the key would not be that key's.
	let torn = [], drawn = [], unusable = [];
	for (let hop in hops)
		for (let transport in transports)
			for (let k = 0; k < length(server.endpoints); k++) {
				let draws = 0;
				RANDOM.below = function(n) { return (k + draws++) % n; };
				let r = P.peer(e.I(), server, hop, null, transport);
				push(drawn, draws);
				RANDOM.below = function(n) { return k; };
				let plain = P.peer(e.I(), server, hop, null);
				let want = { ...plain.peer, relay: { host: server.endpoints[k].host, port: 443 } };
				if (!r.ok || sprintf('%J', r.peer) != sprintf('%J', want))
					push(torn, [ hop, transport, k, r ]);
				else if (length(C.validate_peer(r.peer, transport)))
					push(unusable, C.validate_peer(r.peer, transport));
			}
	RANDOM.below = real_below;
	check('over either, in every hop mode: the peer of plain UDP, and the relay at port 443 of its own endpoint',
		length(torn) == 0, sprintf('%J', torn[0]));
	check('and the core takes it', length(unusable) == 0, sprintf('%J', unusable[0]));
	check('one draw a call', length(drawn) == 18 && length(filter(drawn, (n) => n != 1)) == 0, sprintf('%J', drawn));

	let plain = P.peer(e.I(), server, 'standard', null, null);
	check('no transport, said or left out, is plain UDP with no relay', plain.ok === true && !exists(plain.peer, 'relay'));

	let wrong = [];
	for (let transport in [ 'udp', 'proton-tls', 'quic', '' ]) {
		let r = P.peer(e.I(), server, 'standard', null, transport);
		if (r.ok !== false || r.error.code != 'invalid_input' || index(r.error.message, 'transport') < 0)
			push(wrong, [ transport, r ]);
	}
	check('a transport Proton does not offer is refused, never answered as another', length(wrong) == 0,
		sprintf('%J', wrong[0]));

	// The relay connects to an IPv4 address only: what is not one is refused,
	// a name included, and plain UDP answers as it did.
	let taken = [], udp = [];
	for (let host in [ '2001:db8::1', 'node.example.invalid', '127.0.0.1', '0.0.0.0' ]) {
		let odd = { ...server, endpoints: [ { ...server.endpoints[0], host: host } ] };
		for (let transport in transports) {
			let r = P.peer(e.I(), odd, 'standard', null, transport);
			if (r.ok !== false || r.error.code != 'invalid_input' || index(r.error.message, 'IPv4') < 0)
				push(taken, [ host, transport, r ]);
		}
		let p = P.peer(e.I(), odd, 'standard', null);
		if (!p.ok || p.peer.endpoint_host != host)
			push(udp, [ host, p ]);
	}
	check('an endpoint that is no IPv4 address of a server cannot be used over TLS or TCP', length(taken) == 0,
		sprintf('%J', taken[0]));
	check('and over plain UDP is answered as before', length(udp) == 0, sprintf('%J', udp[0]));
	check('none of this asks the API', length(e.j.requests) == 0);
}

// ── session horizons, at the exact thresholds ───────────────────────────
// The access margin is 300 s; the session margin is 5 days before the 30-day
// horizon. A record without horizons must not make the daemon refresh on
// every tick.
{
	let now = 100000;
	let live = { access_expires_at: now + 1800, session_expires_at: now + 30 * 86400 };
	check('session: exactly at the access margin refreshes',
		API.refresh_due({ ...live, access_expires_at: now + 300 }, now) === true);
	check('session: one second outside the access margin waits',
		API.refresh_due({ ...live, access_expires_at: now + 301 }, now) === false);
	check('session: exactly at the session margin refreshes',
		API.refresh_due({ ...live, session_expires_at: now + 5 * 86400 }, now) === true);
	check('session: one second outside the session margin waits',
		API.refresh_due({ ...live, session_expires_at: now + 5 * 86400 + 1 }, now) === false);
	check('session: missing horizons never force a refresh', API.refresh_due({ uid: 'u' }, now) === false);
	check('session: no session, nothing to refresh', API.refresh_due(null, now) === false);
	// And through maintain(): 300 s before the access token expires is due.
	let e = env({ world: { access_ttl: 1000 } });
	signin(e);
	e.b.advance(699);
	let n = length(e.j.requests);
	P.maintain(e.A());
	check('maintain() 301 s before the access token expires makes no request', length(e.j.requests) == n);
	e.b.advance(1);
	P.maintain(e.A());
	check('maintain() exactly 300 s before it expires refreshes', length(e.j.requests) == n + 1 &&
		last(e).url == W.BASE + '/auth/refresh');
}

// ── sign-in shapes, the account card and session timing ─────────────────
{
	let e = env();
	let n = length(e.j.requests);
	check('the info step rejects a whitespace-only username',
		P.login(e.A(), { step: 'info', username: '   ' }).error.code == 'invalid_input' && length(e.j.requests) == n);
	let long = '';
	for (let i = 0; i < 130; i++)
		long += 'u';
	check('the info step rejects an over-long username',
		P.login(e.A(), { step: 'info', username: long }).error.code == 'invalid_input' && length(e.j.requests) == n);
	let r = P.login(e.A(), { step: 'info', username: W.USER_2FA });
	P.login(e.A(), proof_payload(r.next, W.USER_2FA));
	n = length(e.j.requests);
	check('the second-factor step rejects an over-long code',
		P.login(e.A(), { step: 'totp', code: '123456789' }).error.code == 'second_factor' && length(e.j.requests) == n);
	check('the second-factor step rejects a short code',
		P.login(e.A(), { step: 'totp', code: '12345' }).error.code == 'second_factor' && length(e.j.requests) == n);
	check('the second-factor step rejects a missing code',
		P.login(e.A(), { step: 'totp' }).error.code == 'second_factor' && length(e.j.requests) == n);

	// The account card: the device count comes from the certificate listing
	// only; the legacy sessions endpoint is never asked, and a listing that
	// fails leaves the count unknown without losing the plan.
	let a = env();
	signin(a);
	let card = P.account_info(a.A());
	check('the account card carries no sessions field', card.ok && card.account.sessions == null);
	check('and /vpn/v1/sessions is not called at all',
		length(filter(a.j.requests, function(q) { return index(q.url, '/vpn/v1/sessions') >= 0; })) == 0);
	a.hook = function(req) { return (index(req.url, '/certificate/all') > 0) ? { status: 500, body: 'oops' } : null; };
	card = P.account_info(a.A());
	check('a listing failure still reports the plan', card.ok === true && card.account.plan == 'VPN Plus');
	check('and leaves the count unknown', card.account.devices_used == null);

	// Session timing: a lapsed access token is refreshed, and the session
	// itself stays signed in meanwhile.
	let t = env({ world: { access_ttl: 600 } });
	signin(t);
	t.b.advance(700);
	check('a stale access token still means an active session', P.session_status(t.A()).logged_in === true);
	n = length(t.j.requests);
	P.maintain(t.A());
	check('an already expired access token triggers a refresh', length(t.j.requests) == n + 1 &&
		last(t).url == W.BASE + '/auth/refresh');
	let u = env();
	signin(u);
	u.b.advance(25 * 86400 - 1);
	n = length(u.j.requests);
	P.maintain(u.A());
	check('one second outside the session margin waits', length(u.j.requests) == n);
	u.b.advance(1);
	P.maintain(u.A());
	check('and on the margin it refreshes', length(u.j.requests) == n + 1);

	let dns = P.capabilities.dns[0];
	check('the in-tunnel resolver is the counterpart of the tunnel address',
		dns.v4[0] == '10.2.0.1' && dns.v6[0] == 'fd54:20a4:d33b:b10c:0:2:0:1');
}

// ── the loader takes it ──────────────────────────────────────────────────
{
	let L = require('burrow.provider');
	let r = L.load('proton');
	check('the core loader accepts the provider as installed', r.ok === true, sprintf('%J', r.problems));
	check('and checks all of its files', length(r.files) == 6, sprintf('%J', r.files));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON TESTS PASSED');
exit(fails ? 1 : 0);
