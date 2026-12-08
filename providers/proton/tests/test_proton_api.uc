#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Proton API plumbing of the provider: the client-version gate (the
// stamped x-pm-appversion value and its option override), what a failed call
// tells the user, what it leaves in syslog, and that a stored session which
// could steer curl's line-oriented config is never sent.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, unlink } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const CTX = require('burrow.ctx');
const W = loadfile(HERE + '/fixtures/proton_world.uc')();
const P = require('burrow.provider.proton');
const API = require('burrow.provider.proton.api');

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

// ── the stamped version ──────────────────────────────────────────────────
// The official Linux client stamps 'linux-vpn-<type>@<version>'; the old
// type-less 'linux-vpn@…' is what Proton stopped accepting.
check('PM_APPVERSION uses the linux-vpn-<type>@<version> format',
	match(API.PM_APPVERSION, /^linux-vpn-[a-z0-9-]+@[0-9]+\.[0-9]+\.[0-9]+$/) != null);
// Pinned to the current official Linux client (versions.yml at the root of
// ProtonVPN/python-proton-vpn-api-core); stamp-appversion.sh moves it with upstream.
check('PM_APPVERSION is the current official client', API.PM_APPVERSION == 'linux-vpn-gui@6.3.0');

// ── Proton's own message, verbatim ───────────────────────────────────────
// Every error response from Proton carries a ready, human-readable `Error`.
// Replacing it with a guess cost a user three days of changing client
// versions while Proton was telling them their account had been locked. So:
// Proton's text as written, with the code and the HTTP status, and our own
// words only after it and only where they are certainly right.
function res(http, code, err) {
	let d = {};
	if (code != null)
		d.Code = code;
	if (err != null)
		d.Error = err;
	return { status: http, data: d };
}
// What the live API answered when the codes were measured; fixtures, not
// assertions about Proton's wording.
const LOCKOUT = 'Our systems detected unusual activity targeting your ' +
	'account. To protect you from potential compromise, we have temporarily ' +
	'limited access to it.';
const BADCREDS = 'Incorrect login credentials. Please try again.';
const NOSUCHUSER = 'This username does not exist. Please try again.';
const OLDAPP = 'This version of the app is no longer supported.';
const CAPTCHA = 'Human verification required.';
const WRONGCODE = 'Incorrect code. Please try again.';

let m2028 = API.message_of(res(422, 2028, LOCKOUT));
check('Code 2028 shows the lockout text Proton sent, verbatim', index(m2028, LOCKOUT) == 0);
check('Code 2028 carries the code and the HTTP status', index(m2028, 'Code 2028, HTTP 422') >= 0);
check('Code 2028 invents no client-version problem', index(m2028, 'version') < 0);
let m8002 = API.message_of(res(422, 8002, BADCREDS));
check('Code 8002 shows the credentials text Proton sent, verbatim', index(m8002, BADCREDS) == 0);
check('Code 8002 carries the code and the HTTP status', index(m8002, 'Code 8002, HTTP 422') >= 0);
check('Code 8002 invents no client-version problem', index(m8002, 'version') < 0);
check('Code 8002 invents no two-factor problem', index(lc(m8002), 'two-factor') < 0 && index(m8002, '2FA') < 0);
check('the same code with another Error says what Proton actually said',
	index(API.message_of(res(422, 8002, NOSUCHUSER)), NOSUCHUSER) == 0);
let m5003 = API.message_of(res(422, 5003, OLDAPP));
check('Code 5003 shows Proton\'s text verbatim', index(m5003, OLDAPP) == 0);
check('Code 5003 carries the code and the HTTP status', index(m5003, 'Code 5003, HTTP 422') >= 0);
check('Code 5003 appends the option override hint', index(m5003, "option proton_app_version 'linux-vpn-gui@<version>'") > 0);
// The option has account scope: ctx reads it from the account's section only,
// so a hint that sends the user to the globals section changes nothing.
check('the hint names the account section, where the option is read',
	index(m5003, "Proton account's section") > 0 && index(m5003, 'globals') < 0);
let m9001 = API.message_of(res(422, 9001, CAPTCHA));
check('Code 9001 shows Proton\'s text verbatim', index(m9001, CAPTCHA) == 0);
check('Code 9001 appends the wait-rather-than-retry hint', index(m9001, 'Wait a while before retrying') > 0);
check('an unrecognised code is shown exactly as Proton wrote it',
	API.message_of(res(422, 12345, 'Something new happened.')) == 'Something new happened. (Code 12345, HTTP 422)');
check('a response with no Error text still carries the code and the status',
	API.message_of(res(500, 1234, null)) == 'Code 1234, HTTP 500');
check('a response with no body at all still carries the status',
	API.message_of({ status: 503, data: null }) == 'HTTP 503');
check('a transport failure is passed through unchanged',
	API.message_of({ status: 0, data: null, error: 'could not connect' }) == 'could not connect');

// ── the option override ──────────────────────────────────────────────────
// The value is sent in a header on every request; a malformed override falls
// back to the stamped constant rather than being sent.
let av = function(v) { return API.app_version({ options: { app_version: v } }); };
check('app_version() defaults to the stamped constant', av('') == API.PM_APPVERSION &&
	API.app_version({ options: {} }) == API.PM_APPVERSION);
check('a valid option override wins', av('linux-vpn-gtk@4.99.1') == 'linux-vpn-gtk@4.99.1');
check('garbage falls back to the constant', av('banana') == API.PM_APPVERSION);
check('the old type-less format is rejected', av('linux-vpn@4.18.2') == API.PM_APPVERSION);
check('an incomplete version is rejected', av('linux-vpn-gtk@4.18') == API.PM_APPVERSION);
check('a trailing newline is rejected', av('linux-vpn-gtk@4.18.2\n') == API.PM_APPVERSION);
check('curl config injection via a second line is rejected',
	av('linux-vpn-gtk@4.18.2\nurl = "http://evil.invalid"') == API.PM_APPVERSION);
check('a valid line after an invalid one is rejected', av('nonsense\nlinux-vpn-gtk@4.18.2') == API.PM_APPVERSION);
check('a valid line before an invalid one is rejected', av('linux-vpn-gtk@4.18.2\nnonsense') == API.PM_APPVERSION);
check('a CR/LF line ending is rejected', av('linux-vpn-gtk@4.18.2\r\n') == API.PM_APPVERSION);
check('junk prefixed to a valid string is rejected', av('xlinux-vpn-gtk@4.18.2') == API.PM_APPVERSION);
check('junk suffixed to a valid string is rejected', av('linux-vpn-gtk@4.18.2x') == API.PM_APPVERSION);

// The option is read from the account's section as proton_app_version
// (contract §11, scope 'account'), and what the provider then sends is that
// value.
{
	push(REQUIRE_SEARCH_PATH, HERE + '/../files/usr/share/ucode/*.uc');
	global.MOCK_UCI = { burrow: {
		globals: { '.type': 'globals' },
		proton1: { '.type': 'account', provider: 'proton', label: 'Proton', n: '1',
			proton_app_version: 'linux-vpn-gtk@4.77.0' },
		main: { '.type': 'instance', account: 'proton1' } } };
	let o = CTX.resolve_options(P, CTX.read_options(cursor(), P, null, 'proton1'));
	check('the account\'s section carries the override', o.app_version == 'linux-vpn-gtk@4.77.0', sprintf('%J', o));
	let seen = [];
	let e = CTXD.make({ provider: 'proton', options: o, respond: function(req) {
		push(seen, req.headers['x-pm-appversion']);
		return null;
	} });
	P.login(e.account(), { step: 'info', username: W.USER });
	check('the request headers send the overridden version', seen[0] == 'linux-vpn-gtk@4.77.0', sprintf('%J', seen));
	global.MOCK_UCI = null;
}

// ── the sign-in steps relay Proton, they do not rewrite it ───────────────
function env(hook) {
	let e = { hook: hook };
	e.b = CTXD.make({ provider: 'proton', options: { app_version: '' },
		respond: function(req) {
			let r = e.hook ? e.hook(req) : null;
			return (r != null) ? r : e.w.respond(req);
		} });
	e.w = W.make({ now: function() { return e.b.journal.now; } });
	return e;
}
function reply(status, code, err) {
	return { status: status, body: { Code: code, Error: err } };
}
function pending_session(e) {
	let r = P.login(e.b.account(), { step: 'info', username: W.USER_2FA });
	P.login(e.b.account(), { step: 'proof', username: W.USER_2FA, srp_session: r.next.data.srp_session,
		client_ephemeral: W.EPHEMERAL, client_proof: W.GOOD_PROOF });
}
{
	let e = env(null);
	pending_session(e);
	e.hook = function(req) { return (index(req.url, '/auth/2fa') > 0) ? reply(422, 8002, WRONGCODE) : null; };
	let r = P.login(e.b.account(), { step: 'totp', code: '123456' });
	check('the second-factor step relays the two-factor message Proton sent', index(r.error.message, WRONGCODE) == 0);
	check('the second-factor step substitutes no wording of its own',
		r.error.message == WRONGCODE + ' (Code 8002, HTTP 422)', r.error.message);

	let e2 = env(function(req) { return (index(req.url, '/auth') > 0 && index(req.url, '/auth/info') < 0)
		? reply(422, 8002, BADCREDS) : null; });
	let i = P.login(e2.b.account(), { step: 'info', username: W.USER });
	let f = P.login(e2.b.account(), { step: 'proof', username: W.USER, srp_session: i.next.data.srp_session,
		client_ephemeral: W.EPHEMERAL, client_proof: W.GOOD_PROOF });
	check('the proof step relays the credentials message Proton sent', index(f.error.message, BADCREDS) == 0);
	check('the proof step does not blame the client version on 8002', index(f.error.message, 'version') < 0 &&
		f.error.code == 'bad_credentials');

	let e3 = env(function(req) { return (index(req.url, '/auth/info') > 0) ? reply(422, 2028, LOCKOUT) : null; });
	let l = P.login(e3.b.account(), { step: 'info', username: W.USER });
	check('the info step relays the lockout instead of a version guess', index(l.error.message, LOCKOUT) == 0 &&
		index(l.error.message, 'version') < 0 && l.error.code != 'client_rejected');
}

// ── failed sign-ins reach syslog ─────────────────────────────────────────
// Each failed sign-in call leaves one line — endpoint, HTTP status, Proton's
// code, Proton's message — and nothing else: no username, no proof, no SRP
// material, no tokens.
{
	let e = env(function(req) { return (index(req.url, '/auth/info') > 0) ? reply(422, 8002, BADCREDS) : null; });
	P.login(e.b.account(), { step: 'info', username: 'user@example.invalid' });
	let line = join('\n', e.b.journal.logs);
	check('a failed /auth/info leaves a line in the log', length(e.b.journal.logs) > 0);
	check('the /auth/info log line names the endpoint', index(line, '/auth/info') >= 0);
	check('the /auth/info log line carries the HTTP status', index(line, '422') >= 0);
	check('the /auth/info log line carries Proton\'s code', index(line, '8002') >= 0);
	check('the /auth/info log line carries Proton\'s message', index(line, BADCREDS) >= 0);
	check('the /auth/info log line never carries the username', index(line, 'user@example.invalid') < 0);

	let e2 = env(function(req) { return (index(req.url, '/auth') > 0) ? reply(422, 2028, LOCKOUT) : null; });
	P.login(e2.b.account(), { step: 'proof', username: 'user@example.invalid', srp_session: 'SRP-SESSION-SECRET',
		client_ephemeral: 'RVBIRU1FUkFMLVNFQ1JFVA==', client_proof: 'UFJPT0YtU0VDUkVU' });
	line = join('\n', e2.b.journal.logs);
	check('a failed /auth leaves a line in the log', length(e2.b.journal.logs) > 0);
	check('the /auth log line names the endpoint and the code', index(line, '/auth') >= 0 && index(line, '2028') >= 0);
	check('the /auth log line carries Proton\'s message', index(line, LOCKOUT) >= 0);
	check('the /auth log line never carries the username or the SRP material',
		index(line, 'user@example.invalid') < 0 && index(line, 'SRP-SESSION-SECRET') < 0 &&
		index(line, 'RVBIRU1FUkFMLVNFQ1JFVA==') < 0 && index(line, 'UFJPT0YtU0VDUkVU') < 0);

	let e3 = env(null);
	pending_session(e3);
	let sess = e3.b.journal.secrets.session;
	e3.hook = function(req) { return (index(req.url, '/auth/2fa') > 0) ? reply(422, 8002, WRONGCODE) : null; };
	let before = length(e3.b.journal.logs);
	P.login(e3.b.account(), { step: 'totp', code: '123456' });
	line = join('\n', slice(e3.b.journal.logs, before));
	check('a failed two-factor step leaves a line in the log', length(e3.b.journal.logs) > before);
	check('the two-factor log line names the endpoint and the code', index(line, '/auth/2fa') >= 0 && index(line, '8002') >= 0);
	check('the two-factor log line carries Proton\'s message', index(line, WRONGCODE) >= 0);
	check('the two-factor log line never carries the code the user typed', index(line, '123456') < 0);
	check('the two-factor log line never carries the session tokens',
		index(line, sess.access_token) < 0 && index(line, sess.refresh_token) < 0);

	let tail = '';
	for (let i = 0; i < 400; i++)
		tail += 'x';
	let e4 = env(function(req) { return (index(req.url, '/auth/info') > 0)
		? reply(422, 8002, 'bad\nburrow: rotated main to XX#1\nand ' + tail) : null; });
	P.login(e4.b.account(), { step: 'info', username: W.USER });
	line = join('\n', e4.b.journal.logs);
	check('a failure leaves exactly one log line', length(e4.b.journal.logs) == 1);
	check('a newline in Proton\'s message cannot forge a second line', index(line, '\nburrow: rotated') < 0);
	check('an overlong message is cut rather than flooding the log', length(line) < 400);
	check('the beginning of the message still survives the cut', index(line, 'bad') >= 0 && index(line, '8002') >= 0);

	let e5 = env(null);
	pending_session(e5);
	before = length(e5.b.journal.logs);
	P.login(e5.b.account(), { step: 'totp', code: W.GOOD_CODE });
	check('a successful call logs no failure', match(join('\n', slice(e5.b.journal.logs, before)), /failed/i) == null);
}

// ── a stored session that could steer curl's config is never sent ────────
// The uid and the access token are interpolated into a quoted field of
// curl's line-oriented config by the core (burrow.ctx). A value carrying a
// newline, a quote, a backslash escape or a NUL would be another curl option
// rather than part of a header, so such a session reads as none: no request
// is made with it, and nothing of it reaches curl.
{
	const RUN = getenv('BURROW_RUN_DIR');
	const UID = 'uid-clean-Kq81Ws47';
	const TOKEN = 'token-clean-Lp29Xe63';
	let attempt = function(field, value) {
		let ctx = CTX.make({ provider: 'proton', options: { app_version: '' }, sink: function() {} });
		let sess = { uid: UID, access_token: TOKEN, refresh_token: 'refresh-Mn52', access_expires_at: time() + 3600,
			session_expires_at: time() + 86400 };
		sess[field] = value;
		ctx.secrets.set('session', sess);
		unlink(RUN + '/curl-config');
		let loaded = API.session_load(ctx);
		let r = P.account_info(ctx);
		let conf = readfile(RUN + '/curl-config') || '';
		ctx.secrets.delete('session');
		return { loaded: loaded, result: r, conf: conf, sent: (conf != '') };
	};
	let cases = [
		[ 'a newline', 'uid', UID + '\nX-Injected: 1' ], [ 'a newline', 'access_token', TOKEN + '\nX-Injected: 1' ],
		[ 'a quote', 'uid', UID + '"' ], [ 'a quote', 'access_token', TOKEN + '"' ],
		[ 'an escaped newline', 'uid', UID + '\\nX-Injected: 1' ], [ 'an escaped newline', 'access_token', TOKEN + '\\nX-Injected: 1' ],
		[ 'a trailing backslash', 'uid', UID + '\\' ],
		[ 'a NUL', 'access_token', TOKEN + chr(0) + 'rest' ]
	];
	for (let c in cases) {
		let who = (c[1] == 'uid') ? 'uid' : 'access token';
		let a = attempt(c[1], c[2]);
		check(sprintf('%s in the %s makes the session unusable', c[0], who), a.loaded == null);
		check(sprintf('%s in the %s produces no authenticated request', c[0], who),
			a.result.ok === false && a.result.error.code == 'not_logged_in' && !a.sent, sprintf('%J', a.result));
		check(sprintf('%s in the %s never reaches the curl config', c[0], who),
			index(a.conf, 'X-Injected') < 0 && index(a.conf, c[2]) < 0);
	}
	let ok_ = attempt('uid', UID);
	check('a clean uid is sent', index(ok_.conf, 'header = "x-pm-uid: ' + UID + '"') >= 0, ok_.conf);
	check('and so is a clean token', index(ok_.conf, 'header = "Authorization: Bearer ' + TOKEN + '"') >= 0);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON API TESTS PASSED');
exit(fails ? 1 : 0);
