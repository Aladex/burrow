#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The account's proxy credentials: one fetch per account at a time, an
// account-wide wait after a failure that every caller honours without asking
// the service, a revision that is a hash of the pair, the fetch that follows a
// replaced vpn token at once, and an application id that is made anew only
// with the core's evidence of an authorization failure and at most once a day.
// Other callers are run in the middle of a request (the world's hook), as
// another process would run while this one waits for the network.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();
const C = require('burrow.contract');
const E = require('burrow.engine');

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
function got(h) {
	return h.acct() || { missing: true, auth: {}, inflight: {}, retry: {}, backoff: {}, session: null, cred: null };
}
function retry_of(h) {
	return got(h).retry || {};
}
function fails_of(h) {
	return (got(h).backoff || {}).credentials_fails;
}
// The other caller of a block runs once, inside the first request of `kind`;
// its own requests reach the world unhooked.
function once(h, kind, fn) {
	let fired = false;
	h.w.hook = function(req, k) {
		if (k != kind || fired)
			return null;
		fired = true;
		return fn(req);
	};
}
// Every request of `kind` is answered by fn(req) (null: the world's answer).
function answer(h, kind, fn) {
	h.w.hook = (req, k) => (k == kind) ? fn(req) : null;
}
const NO_ANSWER = { status: 0, body: '', headers: {} };
function status(code, headers) {
	return { status: code, body: { error: 'unavailable' }, headers: headers || {} };
}
// The pair of credentials the service answers whatever is asked.
function fixed_pair(pw) {
	return { status: 200, body: { license_status: 'VALID', result: { credentials: pw, expires_in_sec: 604799 } },
		headers: {} };
}
// A signed-in account whose instance `main` has its credentials.
function ready(opts) {
	let h = H.make(opts);
	h.signin();
	let r = h.P.register_key(h.I('main'), null, null);
	if (!(r && r.ok === true))
		ok('setup: the first credentials are fetched', false, r);
	return h;
}
// Seconds until stored credentials are due again (two days before expiry).
const DUE = 604799 - 2 * 86400 + 1;
function cred_reqs(h) {
	return h.requests('credentials');
}
function app_of(req) {
	return H.W.split_url(req.url).query.app_id;
}

// ── one fetch per account, however many callers ──────────────────────────
{
	let h = ready();
	h.advance(DUE);
	let n0 = cred_reqs(h);
	let inner = [];
	once(h, 'credentials', function() {
		let pid = 5300;
		for (let name in [ 'second', 'third', 'fourth' ]) {
			h.as(pid++);
			push(inner, h.P.register_key(h.I(name), null, null));
			push(inner, h.P.register_key(h.I(name), null, null, { force: true }));
		}
		h.as(4100);
		return null;
	});
	let r = h.P.register_key(h.I('main'), null, null);
	ok('four instances due at once: one request to the service', cred_reqs(h) == n0 + 1 && r.ok === true, h.w.log);
	ok('every other caller is told busy (wait and look again), forced or not',
		length(inner) == 6 && length(filter(inner, (x) => code_of(x) == 'busy')) == 6, inner);
	let after = [];
	for (let name in [ 'second', 'third', 'fourth' ])
		push(after, h.P.register_key(h.I(name), null, null));
	ok('looking again once the fetch is done: the new pair\'s dates, nothing asked',
		cred_reqs(h) == n0 + 1 && length(filter(after, (x) => x.ok === true && x.changed === false &&
			x.registration.expires_at == r.registration.expires_at)) == 3, after);
}

// ── an account-wide wait after a failure ─────────────────────────────────
{
	// No answer at all: 60 s, doubling, at most an hour.
	let h = ready();
	h.advance(DUE);
	answer(h, 'credentials', (req) => NO_ANSWER);
	let waits = [], codes = [];
	for (let i = 0; i < 8; i++) {
		let r = h.P.register_key(h.I('main'), null, null);
		push(codes, code_of(r));
		push(waits, (retry_of(h).credentials_at || 0) - h.now());
		h.advance((retry_of(h).credentials_at || h.now()) - h.now());
	}
	ok('a fetch without an answer: network, and the account waits 60 s, doubling to an hour',
		sprintf('%J', codes) == sprintf('%J', [ 'network', 'network', 'network', 'network', 'network', 'network',
			'network', 'network' ]) && sprintf('%J', waits) == sprintf('%J', [ 60, 120, 240, 480, 960, 1920, 3600, 3600 ]),
		[ codes, waits ]);
	ok('the failures are counted for the account', fails_of(h) == 8, got(h).backoff);
	h.w.hook = null;
	let r = h.P.register_key(h.I('main'), null, null);
	ok('a fetch that succeeds ends the wait and the count', r.ok === true && retry_of(h).credentials_at == null &&
		!fails_of(h), [ r, got(h).retry, got(h).backoff ]);
}
{
	// While the account waits nobody asks the service: no instance, no
	// forced fetch, no new application id, no upkeep.
	let h = ready();
	h.advance(DUE);
	answer(h, 'credentials', (req) => NO_ANSWER);
	let ra = h.P.register_key(h.I('main'), null, null);
	ok('A: a network failure', code_of(ra) == 'network' && ra.error.retry_after == 60, ra);
	h.w.hook = null;
	h.advance(10);
	let n0 = cred_reqs(h), app0 = got(h).app_id;
	let rb = h.P.register_key(h.I('second'), null, null);
	let rf = h.P.register_key(h.I('second'), null, null, { force: true });
	let rn = h.P.register_key(h.I('second'), null, null, { force: true, new_app_id: true });
	ok('then B, forced or with a new application id asked for: network with the wait left, nothing asked',
		cred_reqs(h) == n0 && code_of(rb) == 'network' && rb.error.retry_after == 50 && code_of(rf) == 'network' &&
		code_of(rn) == 'network' && got(h).app_id == app0, [ rb, rf, rn ]);
	h.w.next_vpn_token = 'vt-wait-Lq52Xe80Nd';
	let m = h.P.maintain(h.A(), { force: true });
	ok('nor does the upkeep that sees a new vpn token while the account waits', cred_reqs(h) == n0 &&
		got(h).session.vpn_token == 'vt-wait-Lq52Xe80Nd', [ m, h.w.log ]);
}
{
	// A 429 for A: B makes no request.
	let h = ready();
	h.advance(DUE);
	answer(h, 'credentials', (req) => status(429, { 'Retry-After': '30' }));
	let ra = h.P.register_key(h.I('main'), null, null);
	ok('a 429 for A: rate_limited, the service\'s Retry-After is the wait', code_of(ra) == 'rate_limited' &&
		ra.error.retry_after == 30 && retry_of(h).credentials_at == h.now() + 30, [ ra, got(h).retry ]);
	h.w.hook = null;
	let n0 = cred_reqs(h);
	h.advance(5);
	let rb = h.P.register_key(h.I('second'), null, null);
	ok('then B makes no request: rate_limited with the wait left', cred_reqs(h) == n0 && code_of(rb) == 'rate_limited' &&
		rb.error.retry_after == 25, rb);
	h.advance(25);
	let rc = h.P.register_key(h.I('second'), null, null);
	ok('when it is over B fetches', rc.ok === true && cred_reqs(h) == n0 + 1, rc);
}
{
	let h = ready();
	h.advance(DUE);
	answer(h, 'credentials', (req) => status(503));
	let r = h.P.register_key(h.I('main'), null, null);
	ok('a 503: network, the account waits 60 s', code_of(r) == 'network' && retry_of(h).credentials_at == h.now() + 60, r);
	let h2 = ready();
	h2.advance(DUE);
	answer(h2, 'credentials', (req) => status(429, { 'Retry-After': '86400' }));
	let r2 = h2.P.register_key(h2.I('main'), null, null);
	ok('a Retry-After beyond an hour is held to an hour', code_of(r2) == 'rate_limited' &&
		retry_of(h2).credentials_at == h2.now() + 3600, [ r2, got(h2).retry ]);
	let h3 = ready();
	h3.advance(DUE);
	h3.w.cred_status = 'EXPIRED';
	let r3 = h3.P.register_key(h3.I('main'), null, null);
	ok('a refusal that is an answer (the license expired): its own code, and the account waits 60 s as after any failure',
		code_of(r3) == 'account_inactive' && r3.error.retry_after == 60 && retry_of(h3).credentials_at == h3.now() + 60 &&
		fails_of(h3) == 1, [ r3, got(h3).retry ]);
	h3.advance(20);
	let n3 = cred_reqs(h3);
	let r3b = h3.P.register_key(h3.I('second'), null, null, { force: true });
	ok('while it waits every caller is told so, with that code and the wait left, and nothing is asked',
		code_of(r3b) == 'account_inactive' && r3b.error.retry_after == 40 && cred_reqs(h3) == n3, r3b);
	// A Retry-After of 0 is no wait of 0: the backoff's own.
	let h5 = ready();
	h5.advance(DUE);
	answer(h5, 'credentials', (req) => status(429, { 'Retry-After': '0' }));
	let r5 = h5.P.register_key(h5.I('main'), null, null, { force: true });
	h5.advance(60);
	let r5b = h5.P.register_key(h5.I('main'), null, null, { force: true });
	ok('a Retry-After of 0: the account waits 60 s, then 120 s, as with none',
		code_of(r5) == 'rate_limited' && r5.error.retry_after == 60 && code_of(r5b) == 'rate_limited' &&
		r5b.error.retry_after == 120, [ r5, r5b ]);
	// A pair with days left is handed out while the account waits.
	let h4 = ready();
	answer(h4, 'credentials', (req) => NO_ANSWER);
	h4.P.register_key(h4.I('main'), null, null, { force: true });
	h4.w.hook = null;
	let n0 = cred_reqs(h4);
	let r4 = h4.P.register_key(h4.I('second'), null, null);
	ok('while the account waits, a pair with days left is still handed out (nothing asked)', r4.ok === true &&
		r4.changed === false && cred_reqs(h4) == n0, r4);
}

// ── the revision is a hash of the pair ───────────────────────────────────
{
	let h = ready();
	answer(h, 'credentials', (req) => fixed_pair('pc-fixed-Wn40Hs82Bv'));
	h.P.register_key(h.I('main'), null, null, { force: true });
	let c = h.P.credentials(h.I('main'));
	let want = substr(E.sha256(sprintf('%J', [ c.credentials.username, c.credentials.password ])), 0, 16);
	ok('the revision is the first 16 hex digits of the SHA-256 of [ username, password ] as JSON',
		c.ok === true && c.credentials.revision === want, [ c.credentials.revision, want ]);
	ok('and it is a valid revision that gives neither away', !length(C.validate_credentials(c.credentials)),
		C.validate_credentials(c.credentials));
	// The same pair in another session (a logout, a new sign-in): the same revision.
	h.P.logout(h.A());
	h.signin();
	let r = h.P.register_key(h.I('main'), null, null);
	let c2 = h.P.credentials(h.I('main'));
	ok('the same pair after a new sign-in keeps its revision', r.ok === true && c2.ok === true &&
		c2.credentials.revision === c.credentials.revision, [ r, c, c2 ]);
	answer(h, 'credentials', (req) => fixed_pair('pc-other-Tk17Ma63Qy'));
	let r3 = h.P.register_key(h.I('main'), null, null, { force: true });
	let c3 = h.P.credentials(h.I('main'));
	ok('another password: another revision, a change', r3.changed === true &&
		c3.credentials.revision !== c.credentials.revision, [ r3, c3 ]);
}

// ── a replaced vpn token: the fetch follows at once ──────────────────────
{
	let h = ready();
	let old = h.P.credentials(h.I('main'));
	h.advance(86400);
	h.w.next_vpn_token = 'vt-next-Pz64Ld27Ka';
	let seen = null;
	let n0 = cred_reqs(h);
	h.w.hook = function(req, kind) {
		if (kind == 'credentials' && seen == null)
			seen = h.P.credentials(h.I('main'));
		return null;
	};
	let m = h.P.maintain(h.A());
	let now_c = h.P.credentials(h.I('main'));
	ok('the upkeep that reads a new vpn token fetches the pair for it in the same call',
		m.ok === true && cred_reqs(h) == n0 + 1 && got(h).session.vpn_token == 'vt-next-Pz64Ld27Ka' &&
		now_c.credentials.username == 'vt-next-Pz64Ld27Ka', [ m, now_c ]);
	ok('while it is fetched the instances are handed the old pair, as it was',
		sprintf('%J', seen) == sprintf('%J', old), [ seen, old ]);
	ok('the revision changes only with the new pair stored', now_c.credentials.revision !== old.credentials.revision);
	let m2 = h.P.maintain(h.A());
	ok('the next upkeep asks nothing', m2.ok === true && cred_reqs(h) == n0 + 1);
}
{
	// The registration is fresh, so no renewal would come for days: the
	// replaced token alone brings the fetch.
	let h = ready();
	let n0 = cred_reqs(h);
	h.w.next_vpn_token = 'vt-next-Fd38Ue71Cw';
	let m = h.P.maintain(h.A(), { force: true });
	ok('a token change while the registration is fresh: an immediate fetch', m.ok === true && cred_reqs(h) == n0 + 1 &&
		got(h).cred.username == 'vt-next-Fd38Ue71Cw', [ m, got(h).cred.username ]);
}
{
	// The fetch fails: the old pair stays; the next tick, not a renewal date,
	// tries again once the account's wait is over.
	let h = ready();
	let old = h.P.credentials(h.I('main'));
	h.w.next_vpn_token = 'vt-next-Ry05Gm49Ht';
	answer(h, 'credentials', (req) => NO_ANSWER);
	let m = h.P.maintain(h.A(), { force: true });
	ok('a replacement fetch that fails: network, the old pair stays', code_of(m) == 'network' &&
		sprintf('%J', h.P.credentials(h.I('main'))) == sprintf('%J', old), m);
	h.w.hook = null;
	let n0 = cred_reqs(h);
	h.advance(30);
	h.P.maintain(h.A());
	ok('the next tick within the wait asks nothing', cred_reqs(h) == n0);
	h.advance(30);
	let m2 = h.P.maintain(h.A());
	ok('the first tick after the wait fetches the pair for the new token', m2.ok === true && cred_reqs(h) == n0 + 1 &&
		got(h).cred.username == 'vt-next-Ry05Gm49Ht', [ m2, got(h).cred ]);
}
{
	// The upkeep finds a fetch in flight: it does not send a second one and
	// is not an error.
	let h = ready();
	h.advance(DUE);
	h.w.next_vpn_token = 'vt-next-Nb83Kc16Xp';
	let m = null;
	once(h, 'credentials', function() {
		h.as(5300);
		m = h.P.maintain(h.A(), { force: true });
		h.as(4100);
		return fixed_pair('pc-stale-Vh71Ds04Jm');
	});
	let n0 = cred_reqs(h);
	let outer = h.P.register_key(h.I('main'), null, null);
	ok('an upkeep during a fetch sends no second one and is not an error', cred_reqs(h) == n0 + 1 && m && m.ok === true,
		[ m, h.w.log ]);
	// The fetch in flight was sent with the old token: its pair is not stored
	// (its caller is told to look again); the next upkeep fetches the pair
	// for the new one.
	ok('the pair fetched with the token that was replaced meanwhile is not stored; its caller looks again',
		got(h).cred.password != 'pc-stale-Vh71Ds04Jm' && code_of(outer) == 'busy', [ outer, got(h).cred.username ]);
	let m2 = h.P.maintain(h.A());
	ok('the next upkeep fetches the pair for the new token', m2.ok === true &&
		got(h).cred.username == 'vt-next-Nb83Kc16Xp', [ m2, got(h).cred ]);
}
{
	// A fetch paused across a logout and a new sign-in: its late answer never
	// overwrites the pair of the new session.
	let h = ready();
	h.advance(DUE);
	let fresh_pair = null;
	once(h, 'credentials', function() {
		h.as(6300);
		h.P.logout(h.A());
		h.signin();
		h.P.register_key(h.I('main'), null, null);
		fresh_pair = h.P.credentials(h.I('main'));
		h.as(4100);
		return fixed_pair('pc-late-Gx26Yt90Wb');
	});
	let late = h.P.register_key(h.I('main'), null, null);
	let now_c = h.P.credentials(h.I('main'));
	ok('the late success from before the new sign-in is not stored, nor reported as one', late.ok !== true &&
		now_c.ok === true && now_c.credentials.password != 'pc-late-Gx26Yt90Wb' &&
		sprintf('%J', now_c) == sprintf('%J', fresh_pair), [ late, now_c, fresh_pair ]);
}

// ── a replaced vpn token whose pair the service refuses ──────────────────
// The license read takes the vpn token the service names whatever the
// license's state, and the credentials endpoint may then refuse its pair:
// the upkeep (one call a 30 s tick) asks no more often than the account's
// backoff allows, says so only when it asked, and the session and the pair
// in use stay.
const UPKEEP_TOKEN = 'vt-next-Ow27Jd58Rk';
function upkeep_two_hours(h) {
	let n0 = cred_reqs(h), told = [];
	for (let i = 0; i < 240; i++) {
		let m = h.P.maintain(h.A());
		// What the daemon writes to the system log: an answer that is not
		// ok, network or busy.
		let c = code_of(m);
		if (c != null && c != 'network' && c != 'busy')
			push(told, c);
		h.advance(30);
	}
	return { requests: cred_reqs(h) - n0, told: told };
}
const REFUSED = [
	[ 'a license that is not active (400)', 'account_inactive', (h) => { h.w.cred_status = 'EXPIRED'; } ],
	[ 'HTTP 404', 'provider', (h) => answer(h, 'credentials', (req) => status(404)) ],
	[ 'HTTP 403', 'provider', (h) => answer(h, 'credentials',
		(req) => ({ status: 403, body: '<html>forbidden</html>', headers: {} })) ],
	[ 'a 200 without credentials', 'provider', (h) => answer(h, 'credentials',
		(req) => ({ status: 200, body: { result: {} }, headers: {} })) ]
];
for (let v in REFUSED) {
	let h = ready();
	let old = h.P.credentials(h.I('main')), epoch = got(h).session.epoch;
	h.advance(86400 + 30);
	h.w.next_vpn_token = UPKEEP_TOKEN;
	v[2](h);
	let first = h.P.maintain(h.A());
	ok(v[0] + ': the upkeep\'s replacement fetch answers it (' + v[1] + ') with the account\'s wait',
		code_of(first) == v[1] && first.error.retry_after == 60 && retry_of(h).credentials_at == h.now() + 60, first);
	let run = upkeep_two_hours(h);
	// 60 s doubling to an hour: asked at 0, 60, 180, 420, 900, 1860 and
	// 3780 s.
	ok(v[0] + ': two hours of upkeep ask 7 times, not at every tick, and say so only then',
		run.requests == 6 && length(run.told) == 6 && length(filter(run.told, (c) => c != v[1])) == 0, run);
	ok(v[0] + ': the session and the pair in use stay', got(h).session != null && got(h).session.epoch === epoch &&
		got(h).session.vpn_token == UPKEEP_TOKEN &&
		sprintf('%J', h.P.credentials(h.I('main'))) == sprintf('%J', old), [ got(h).session, h.P.credentials(h.I('main')) ]);
}
{
	// A day of it: once an hour at most after the first two hours; it ends
	// with the first fetch the service accepts.
	let h = ready();
	h.advance(86400 + 30);
	h.w.next_vpn_token = UPKEEP_TOKEN;
	h.w.cred_status = 'EXPIRED';
	let n0 = cred_reqs(h);
	for (let i = 0; i < 2880; i++) {
		h.P.maintain(h.A());
		h.advance(30);
	}
	ok('a day of upkeep with the replacement refused: 7 requests in the first two hours, one an hour after (29)',
		cred_reqs(h) - n0 == 29, cred_reqs(h) - n0);
	h.w.cred_status = 'VALID';
	h.advance((retry_of(h).credentials_at || h.now()) - h.now());
	let b = cred_reqs(h);
	let m = h.P.maintain(h.A()), m2 = h.P.maintain(h.A());
	ok('it ends with the first fetch the service accepts: the pair of the new token, the wait gone',
		m.ok === true && m2.ok === true && cred_reqs(h) == b + 1 && got(h).cred.username == UPKEEP_TOKEN &&
		retry_of(h).credentials_at == null && !fails_of(h), [ m, m2, got(h).retry ]);
}
{
	// The same failures the backoff already spaced: as before.
	let spaced = [
		[ 'no answer', (h) => answer(h, 'credentials', (req) => NO_ANSWER), 7 ],
		[ 'HTTP 503', (h) => answer(h, 'credentials', (req) => status(503)), 7 ],
		[ 'a 429 with Retry-After: 120', (h) => answer(h, 'credentials', (req) => status(429, { 'Retry-After': '120' })), 60 ]
	];
	for (let v in spaced) {
		let h = ready();
		h.advance(86400 + 30);
		h.w.next_vpn_token = UPKEEP_TOKEN;
		v[1](h);
		h.P.maintain(h.A());
		let run = upkeep_two_hours(h);
		ok(v[0] + ' for the replacement: ' + v[2] + ' requests in two hours, as the backoff spaces them',
			run.requests + 1 == v[2], run.requests + 1);
	}
	// Refused, but with the token the pair was fetched with: nothing to
	// replace, nothing asked.
	let h = ready();
	h.w.cred_status = 'EXPIRED';
	let run = upkeep_two_hours(h);
	ok('with the vpn token unchanged the upkeep asks the credentials endpoint nothing', run.requests == 0 &&
		!length(run.told), run);
}
{
	// No answer of a caller carries a token or the password, a wait's
	// included.
	let h = ready();
	let secrets = function() {
		let a = got(h), out = [];
		if (a.session)
			push(out, a.session.vpn_token, a.session.access_token);
		if (a.cred)
			push(out, a.cred.username, a.cred.password);
		return out;
	};
	let seen = [ ...secrets() ], answers = [];
	h.advance(DUE);
	let calls = [
		(req) => status(429, { 'Retry-After': '60' }), (req) => status(503), (req) => NO_ANSWER,
		(req) => ({ status: 403, body: { message: 'refused' }, headers: {} })
	];
	for (let f in calls) {
		answer(h, 'credentials', f);
		push(answers, h.P.register_key(h.I('main'), null, null, { force: true }));
		h.w.hook = null;
		push(answers, h.P.register_key(h.I('second'), null, null, { force: true }));
		push(answers, h.P.maintain(h.A(), { force: true }));
		h.advance((retry_of(h).credentials_at || h.now()) - h.now());
	}
	h.w.next_vpn_token = UPKEEP_TOKEN;
	h.w.cred_status = 'EXPIRED';
	push(answers, h.P.maintain(h.A(), { force: true }), h.P.maintain(h.A()),
		h.P.register_key(h.I('main'), null, null, { force: true }));
	seen = [ ...seen, ...secrets() ];
	let text = sprintf('%J', answers);
	let leaked = filter(seen, (t) => type(t) == 'string' && length(t) >= 8 && index(text, t) >= 0);
	ok('no answer of register_key or maintain, a wait\'s included, carries a vpn token, an access token or the password',
		length(seen) >= 6 && !length(leaked) && length(answers) == 15, [ leaked, answers ]);
}

// ── a new application id: only on the core's evidence, once a day ────────
{
	// One instance's location is broken (its engine cannot reach the
	// endpoint), its neighbour is healthy. The core has no evidence of an
	// authorization failure, so its ladder asks for a forced fetch only.
	let h = ready();
	h.P.register_key(h.I('healthy'), null, null);
	let a0 = got(h), healthy = h.P.credentials(h.I('healthy'));
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('a forced fetch for the broken one asks the service', r.ok === true && cred_reqs(h) == n0 + 1, r);
	ok('and leaves the application id alone', got(h).app_id == a0.app_id && got(h).app_id_gen == a0.app_id_gen,
		[ a0.app_id, got(h).app_id ]);
	ok('the healthy neighbour keeps its pair and revision',
		sprintf('%J', h.P.credentials(h.I('healthy'))) == sprintf('%J', healthy));
}
{
	let h = ready();
	let a0 = got(h);
	let old = h.P.credentials(h.I('main'));
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	let a1 = got(h);
	let last = h.w.log[length(h.w.log) - 1];
	ok('with the evidence: a new application id, its generation raised, the time kept', r.ok === true &&
		a1.app_id != a0.app_id && type(a1.app_id) == 'string' && length(a1.app_id) == 21 &&
		a1.app_id_gen == a0.app_id_gen + 1 && a1.app_id_regen_at == h.now(), [ r, a0.app_id, a1.app_id ]);
	ok('and the pair fetched for it', cred_reqs(h) == n0 + 1 && last.kind == 'credentials' && app_of(last) == a1.app_id &&
		r.changed === true && h.P.credentials(h.I('main')).credentials.revision != old.credentials.revision, last);
	// A second authorization failure within 24 h: a forced fetch, the same id.
	h.advance(3600);
	let r2 = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	ok('a second one within 24 h: the same application id, a plain forced fetch', r2.ok === true &&
		got(h).app_id == a1.app_id && got(h).app_id_gen == a1.app_id_gen && cred_reqs(h) == n0 + 2, r2);
	h.b.set_now(a1.app_id_regen_at + 86400);
	h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	ok('nor at exactly 24 h', got(h).app_id == a1.app_id);
	h.advance(1);
	h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	ok('after 24 h the next one is honoured', got(h).app_id != a1.app_id && got(h).app_id_gen == a1.app_id_gen + 1);
}
{
	// The new id is recorded before it leaves: a fetch that fails keeps it,
	// and does not make another the same day.
	let h = ready();
	let a0 = got(h), old = h.P.credentials(h.I('main'));
	answer(h, 'credentials', (req) => NO_ANSWER);
	let r = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	let a1 = got(h);
	ok('a new application id whose fetch fails: kept, recorded with its time', code_of(r) == 'network' &&
		a1.app_id != a0.app_id && a1.app_id_regen_at == h.now(), [ r, a1.app_id ]);
	ok('the instances keep the old pair meanwhile', sprintf('%J', h.P.credentials(h.I('main'))) == sprintf('%J', old));
	h.w.hook = null;
	h.advance(60);
	let r2 = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	let last = h.w.log[length(h.w.log) - 1];
	ok('the next fetch uses it and makes no other', r2.ok === true && got(h).app_id == a1.app_id &&
		app_of(last) == a1.app_id, [ r2, last ]);
	// And a plain renewal also sees that the pair is of the old id.
	let h2 = ready();
	answer(h2, 'credentials', (req) => NO_ANSWER);
	h2.P.register_key(h2.I('main'), null, null, { force: true, new_app_id: true });
	h2.w.hook = null;
	h2.advance(60);
	let n0 = cred_reqs(h2);
	let r3 = h2.P.register_key(h2.I('second'), null, null);
	ok('a plain call after it fetches the pair of the new id', r3.ok === true && cred_reqs(h2) == n0 + 1 &&
		got(h2).cred.app_id_gen == got(h2).app_id_gen, r3);
}
{
	// No randomness: no new id and nothing sent.
	let h = ready();
	let a0 = got(h), n0 = cred_reqs(h);
	h.j.no_random = true;
	let r = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	ok('without randomness no new application id is made and nothing is sent', code_of(r) == 'provider' &&
		got(h).app_id == a0.app_id && cred_reqs(h) == n0, r);
	h.j.no_random = false;
	// A fetch in flight: busy, and no new id.
	let inner = null;
	once(h, 'credentials', function() {
		h.as(5300);
		inner = h.P.register_key(h.I('second'), null, null, { force: true, new_app_id: true });
		h.as(4100);
		return null;
	});
	h.P.register_key(h.I('main'), null, null, { force: true });
	ok('with a fetch in flight: busy, and the application id stays', code_of(inner) == 'busy' &&
		got(h).app_id == a0.app_id, inner);
}

// ── the account's bookkeeping is read as carefully as the rest ───────────
function damaged(field, value) {
	let h = ready();
	let a = h.acct();
	if (field == 'app_id_regen_at')
		a.app_id_regen_at = value;
	else if (field == 'credentials_fails')
		a.backoff.credentials_fails = value;
	else
		a.retry[field] = value;
	h.put(a);
	let n0 = length(h.w.log);
	let r = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	ok(sprintf('a stored %s of %J does not read: provider, nothing sent, nothing overwritten', field, value),
		code_of(r) == 'provider' && length(h.w.log) == n0 && sprintf('%J', h.acct()) == sprintf('%J', a), r);
}
damaged('app_id_regen_at', 'yesterday');
damaged('credentials_at', '60');
damaged('credentials_code', 'later');
damaged('credentials_fails', 0);
damaged('credentials_fails', 'three');

// ── an answer for a vpn token that was replaced meanwhile ────────────────
// The upkeep of another process reads a new vpn token while a request sent
// with the old one waits for its answer: whatever that answer is, it
// changes nothing of the account now (the session, the pair, the wait);
// only its own request is let go, and its caller looks again.
function replaced_during(kind, h, token, answer_with) {
	let inner = null;
	once(h, kind, function() {
		h.as(5300);
		h.w.next_vpn_token = token;
		inner = h.P.maintain(h.A(), { force: true });
		h.as(4100);
		return answer_with;
	});
	return () => inner;
}
{
	let h = ready();
	let before = got(h), pair = sprintf('%J', h.P.credentials(h.I('main')));
	let inner = replaced_during('credentials', h, 'vt-next-Qr27Hn58Bv', status(401));
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	let a = got(h);
	ok('a 401 for a vpn token replaced meanwhile: the session and the pair in use stay; the caller looks again',
		inner().ok === true && code_of(r) == 'busy' && a.session != null && a.session.epoch === before.session.epoch &&
		a.session.vpn_token == 'vt-next-Qr27Hn58Bv' && sprintf('%J', h.P.credentials(h.I('main'))) == pair &&
		a.inflight.cred == null, [ r, inner(), a.session, a.inflight ]);
	let n0 = cred_reqs(h);
	let m = h.P.maintain(h.A());
	ok('and the next upkeep fetches the pair of the new token', m.ok === true && cred_reqs(h) == n0 + 1 &&
		got(h).cred.username == 'vt-next-Qr27Hn58Bv', [ m, got(h).cred ]);
}
{
	let h = ready();
	let before = got(h), pair = sprintf('%J', h.P.credentials(h.I('main')));
	let inner = replaced_during('credentials', h, 'vt-next-Wm81Cx40Ts', status(401));
	let r = h.P.register_key(h.I('main'), null, null, { force: true, new_app_id: true });
	let a = got(h);
	ok('the same while a new application id is fetched for: the session and the pair in use stay',
		inner().ok === true && code_of(r) == 'busy' && a.session != null && a.session.epoch === before.session.epoch &&
		sprintf('%J', h.P.credentials(h.I('main'))) == pair, [ r, inner(), a.session ]);
	ok('and the new application id stays recorded (a day before the next)', a.app_id_gen == before.app_id_gen + 1 &&
		a.app_id != before.app_id && a.app_id_regen_at == h.now(), [ before.app_id_gen, a.app_id_gen ]);
}
{
	let h = ready();
	let inner = replaced_during('credentials', h, 'vt-next-Ka63Pd19Ze', status(503));
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('a 503 for a vpn token replaced meanwhile: no wait recorded for the account',
		inner().ok === true && code_of(r) == 'busy' && retry_of(h).credentials_at == null && fails_of(h) == null,
		[ r, retry_of(h), fails_of(h) ]);
}
{
	let h = ready();
	let inner = replaced_during('locations', h, 'vt-next-Ld92Fq35Rw', status(401));
	let r = h.P.fetch_servers(h.A());
	let a = got(h);
	ok('a locations 401 for a vpn token replaced meanwhile: the session and the pair of the new token stay',
		inner().ok === true && code_of(r) == 'busy' && a.session != null && a.cred != null &&
		a.cred.username == 'vt-next-Ld92Fq35Rw', [ r, inner(), a.session, a.cred ]);
}
{
	// A locations request sent with the application id of before; another
	// instance makes a new one (the core's evidence) and its pair is stored,
	// with the same session and vpn token; then the old request is refused.
	let h = ready();
	let before = got(h), inner = null;
	once(h, 'locations', function() {
		h.as(5300);
		inner = h.P.register_key(h.I('second'), null, null, { force: true, new_app_id: true });
		h.as(4100);
		return status(401);
	});
	let r = h.P.fetch_servers(h.A());
	let a = got(h);
	ok('a locations 401 for an application id replaced meanwhile: the session and the new id\'s pair stay',
		inner != null && inner.ok === true && code_of(r) == 'busy' && a.session != null &&
		a.session.vpn_token == before.session.vpn_token && a.app_id_gen == before.app_id_gen + 1 && a.cred != null &&
		a.cred.app_id_gen == a.app_id_gen, [ r, inner, a.session, a.cred ]);
}
{
	let h = ready();
	answer(h, 'credentials', () => status(401));
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('a 401 for the session\'s own vpn token still ends the session and its pair',
		code_of(r) == 'session_expired' && got(h).session == null && got(h).cred == null, [ r, got(h).session ]);
	ok('a 401 makes the account wait for nothing and counts no failure', retry_of(h).credentials_at == null &&
		retry_of(h).credentials_code == null && fails_of(h) == null, [ got(h).retry, got(h).backoff ]);
	let h2 = ready();
	answer(h2, 'locations', () => status(401));
	let r2 = h2.P.fetch_servers(h2.A());
	ok('and so does a locations 401 for it', code_of(r2) == 'session_expired' && got(h2).session == null &&
		got(h2).cred == null, [ r2, got(h2).session ]);
}

// ── the wait is never more than an hour from when it is seen ─────────────
{
	let h = ready();
	h.advance(8 * 86400);
	answer(h, 'credentials', () => status(503));
	let first = h.P.register_key(h.I('main'), null, null, { force: true });
	h.w.hook = null;
	h.advance(-86400);
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('second'), null, null, { force: true, new_app_id: true });
	ok('after the clock is set back a day, the wait answered is an hour at most',
		code_of(first) == 'network' && code_of(r) == 'network' && r.error.retry_after == 3600 && cred_reqs(h) == n0,
		[ first, r ]);
	ok('and that hour is what is stored', retry_of(h).credentials_at == h.now() + 3600, [ retry_of(h), h.now() ]);
	h.advance(3600);
	let later = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('an hour on, the account fetches again', later.ok === true && cred_reqs(h) == n0 + 1, [ later ]);
}
{
	let h = ready();
	let a = got(h);
	a.retry.credentials_at = h.now() + 30 * 86400;
	a.retry.credentials_code = 'network';
	a.backoff.credentials_fails = 1;
	h.put(a);
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('a stored wait of 30 days is an hour from when it is seen', code_of(r) == 'network' &&
		r.error.retry_after == 3600 && retry_of(h).credentials_at == h.now() + 3600 && cred_reqs(h) == n0, [ r, retry_of(h) ]);
}
{
	let h = ready();
	h.advance(8 * 86400);
	answer(h, 'credentials', () => status(503));
	h.P.register_key(h.I('main'), null, null, { force: true });
	h.w.hook = null;
	let at = retry_of(h).credentials_at;
	h.advance(20);
	let r = h.P.register_key(h.I('second'), null, null, { force: true });
	ok('a wait within the hour is left as it is', code_of(r) == 'network' && r.error.retry_after == 40 &&
		retry_of(h).credentials_at == at, [ r, retry_of(h) ]);
}

{
	// The upkeep can be the account's only caller for days (a replaced
	// vpn token, an engine that runs well): the hour it brings a far wait
	// back to is stored, and the replacement is fetched when it ends.
	let h = ready();
	h.advance(86400 + 30);
	let a = got(h);
	a.retry.credentials_at = h.now() + 30 * 86400;
	a.retry.credentials_code = 'network';
	a.backoff.credentials_fails = 1;
	h.put(a);
	h.w.next_vpn_token = UPKEEP_TOKEN;
	let n0 = cred_reqs(h);
	let m = h.P.maintain(h.A());
	ok('a stored wait of 30 days seen by the upkeep: an hour from then is what is stored, nothing asked',
		m.ok === true && retry_of(h).credentials_at == h.now() + 3600 && cred_reqs(h) == n0, [ m, retry_of(h) ]);
	for (let i = 0; i < 120; i++) {
		h.advance(30);
		h.P.maintain(h.A());
	}
	ok('an hour of upkeep on, the pair of the new vpn token is fetched, once', cred_reqs(h) == n0 + 1 &&
		got(h).cred.username == UPKEEP_TOKEN && retry_of(h).credentials_at == null, [ cred_reqs(h) - n0, got(h).retry ]);
}

// ── once the service accepts the account again ───────────────────────────
// The wait after a refusal ends with time, with the first fetch the service
// accepts, with a new session (a sign-in starts with no wait and no failures
// of the session before it), and, when the license was not active, with a
// license read that finds it usable. A refresh the user asks for is told
// the wait; the daemon's tick is told nothing until it asks.
const REFUSALS = {
	inactive: [ 'account_inactive', function(h, on) {
		h.w.cred_status = on ? 'EXPIRED' : 'VALID';
		h.w.license.status = on ? 'EXPIRED' : 'VALID';
	} ],
	http403: [ 'provider', function(h, on) {
		h.w.hook = on ? ((req, k) => (k == 'credentials') ? status(403) : null) : null;
	} ]
};
// A signed-in account whose replaced vpn token is refused for `hours` of
// upkeep, the last refusal 30 s ago (so the wait is long), then the service
// accepts the account again.
function refused_for(how, hours) {
	let h = ready();
	h.advance(86400 + 30);
	h.w.next_vpn_token = UPKEEP_TOKEN;
	REFUSALS[how][1](h, true);
	for (let i = 0; i < hours * 120; i++) {
		h.P.maintain(h.A());
		h.advance(30);
	}
	h.advance(retry_of(h).credentials_at - h.now());
	h.P.maintain(h.A());
	h.advance(30);
	REFUSALS[how][1](h, false);
	return h;
}
for (let how in [ 'inactive', 'http403' ]) {
	let h = refused_for(how, 4);
	let left = retry_of(h).credentials_at - h.now();
	let s = h.signin();
	let clean = retry_of(h).credentials_at == null && retry_of(h).credentials_code == null && fails_of(h) == null;
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('main'), null, null);
	let c = h.P.credentials(h.I('main'));
	ok(how + ': a sign-in after hours of refusals starts with no wait and no failures of the session before',
		left > 3000 && s.ok === true && clean, [ left, s, got(h).retry, got(h).backoff ]);
	ok(how + ': its first fetch asks at once, and the account has a pair',
		r.ok === true && cred_reqs(h) == n0 + 1 && c.ok === true, [ r, c ]);
}
{
	// The session ended by a locations 401 while the account waited.
	let h = refused_for('http403', 1);
	answer(h, 'locations', () => status(401));
	let e = h.P.fetch_servers(h.A());
	h.w.hook = null;
	let s = h.signin();
	let n0 = cred_reqs(h);
	let r = h.P.register_key(h.I('main'), null, null);
	ok('a locations 401 during the wait, then a sign-in: the first fetch asks at once',
		code_of(e) == 'session_expired' && s.ok === true && r.ok === true && cred_reqs(h) == n0 + 1, [ e, s, r ]);
}
{
	// The session ended by a credentials 401 after many refusals.
	let h = refused_for('http403', 4);
	let n = fails_of(h);
	h.advance(retry_of(h).credentials_at - h.now());
	answer(h, 'credentials', () => status(401));
	let e = h.P.register_key(h.I('main'), null, null, { force: true });
	h.w.hook = null;
	h.signin();
	answer(h, 'credentials', () => status(403));
	let r = h.P.register_key(h.I('main'), null, null);
	ok('the failures in a row of the session before do not count for a new one: its first refusal waits 60 s',
		n >= 8 && code_of(e) == 'session_expired' && code_of(r) == 'provider' && r.error.retry_after == 60 &&
		fails_of(h) == 1, [ n, e, r, got(h).backoff ]);
}
{
	// A license that was not active: the read that finds it usable ends
	// the wait.
	let h = refused_for('inactive', 4);
	let n0 = cred_reqs(h);
	let held = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('accepted again, before the license is read: a renew is still told the wait, nothing asked',
		code_of(held) == 'account_inactive' && held.error.retry_after > 3000 && cred_reqs(h) == n0, held);
	let m = h.P.maintain(h.A(), { force: true });
	ok('a refresh that reads a usable license ends the wait: the pair of the new vpn token is fetched at once',
		m.ok === true && cred_reqs(h) == n0 + 1 && got(h).cred.username == UPKEEP_TOKEN &&
		retry_of(h).credentials_at == null && retry_of(h).credentials_code == null && fails_of(h) == null,
		[ m, got(h).retry, got(h).backoff ]);
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('and a renew after it asks at once', r.ok === true && cred_reqs(h) == n0 + 2, r);
}
{
	// Any other refusal: the license says nothing of it, the wait stays.
	let h = refused_for('http403', 4);
	let at = retry_of(h).credentials_at, n0 = cred_reqs(h);
	let m = h.P.maintain(h.A(), { force: true });
	let r = h.P.register_key(h.I('main'), null, null, { force: true });
	ok('a 403 refusal: a refresh that reads a usable license leaves the wait, and is told it; a renew too; nothing asked',
		code_of(m) == 'provider' && m.error.retry_after == at - h.now() && code_of(r) == 'provider' &&
		retry_of(h).credentials_at == at && cred_reqs(h) == n0, [ m, r, retry_of(h) ]);
}
{
	// While the account waits: the tick is told nothing, a refresh the user
	// asks for is told the wait.
	let waits = [
		[ 'a license that is not active', 'account_inactive', 60, (h) => REFUSALS.inactive[1](h, true) ],
		[ 'HTTP 403', 'provider', 60, (h) => REFUSALS.http403[1](h, true) ],
		[ 'a 429 with Retry-After: 900', 'rate_limited', 900,
			(h) => answer(h, 'credentials', (req) => status(429, { 'Retry-After': '900' })) ],
		[ 'HTTP 503', 'network', 60, (h) => answer(h, 'credentials', (req) => status(503)) ]
	];
	for (let v in waits) {
		let h = ready();
		h.advance(86400 + 30);
		h.w.next_vpn_token = UPKEEP_TOKEN;
		v[3](h);
		let first = h.P.maintain(h.A());
		h.advance(30);
		let n0 = cred_reqs(h);
		let tick = h.P.maintain(h.A());
		let forced = h.P.maintain(h.A(), { force: true });
		ok(v[0] + ' for the replacement: 30 s into the wait the tick is told ok, a refresh is told the wait (' +
			v[1] + ', ' + (v[2] - 30) + ' s left); neither asks',
			code_of(first) == v[1] && tick.ok === true && code_of(forced) == v[1] &&
			forced.error.retry_after == v[2] - 30 && cred_reqs(h) == n0, [ first, tick, forced ]);
	}
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD CREDENTIAL TESTS PASSED');
exit(fails ? 1 : 0);
