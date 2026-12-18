#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The renewal of the account's proxy credentials as the daemon drives it:
// the core's recovery step (burrow.recover, its registration step) every
// 30 s and the provider's upkeep (maintain) on the same tick, over a
// scripted service that answers the same pair with the same expiry for
// every fetch until it issues a new one, as the real service was seen to
// do. A fetch that brings no later expiry must not make the next one due at
// once: the credential requests over the last two days of a pair are
// counted, and a new pair the service issues is taken before the old one
// expires, also when it is issued in the last hour and when the router's
// clock is set back meanwhile (the service keeps its own time).

'use strict';

import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();
const C = require('burrow.contract');
const RC = require('burrow.recover');
const REG = require('burrow.registration');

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

const LIFE = 604799;
const DAY = 86400;
const TICK = 30;

global.MOCK_UCI = { burrow: { guest: { '.type': 'instance', interface: 'pv_guest', enabled: '1', tunnel: 'process',
	provider: 'adguard' } }, network: { pv_guest: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' } } };

// The daemon's world around the recovery: the instance's stored record, the
// clocks, the log; no engine is published, so a tick that renews nothing
// acts on nothing else.
let h, mono, rec, logs, stored;
// The service's clock is the router's minus `skew`: zero until a test sets
// the router's clock back.
let skew;
function setup() {
	h = H.make();
	mono = 90000000;
	skew = 0;
	logs = [];
	stored = 0;
	RC.reset('guest');
	RC.io.mono_ms = () => mono;
	RC.io.now = () => h.now();
	RC.io.pubstate = () => ({ instances: {} });
	RC.io.intent = (iface) => ({});
	RC.io.log = (msg) => push(logs, msg);
	RC.io.registration = (name) => rec;
	RC.io.register = (uci, name, opts, prev) =>
		h.P.register_key(h.I(name), null, (prev != null) ? prev.registration : null, opts);
	RC.io.record = function(uci, name, registration, prev) {
		let bad = C.validate_registration(registration, h.P.capabilities);
		if (length(bad))
			return 'the registration answered is not usable (' + bad[0] + ')';
		stored++;
		rec = { provider: 'adguard', registration: registration, registered_at: h.now() };
		return true;
	};
	RC.io.reconcile = (name) => ({ ok: true });
	RC.io.lift_backoff = (name) => true;
}

// The service: the pair of `svc.pw` until `svc.until`, with what is left of
// it as its lifetime, whoever asks; a pair is issued anew (a new password,
// a full lifetime) when `svc.issue_at` is reached, or when the old one has
// expired.
let svc;
function service(issue_at) {
	svc = { n: 0, pw: null, until: 0, issue_at: issue_at };
	h.w.hook = function(req, kind) {
		if (kind != 'credentials')
			return null;
		let now = h.now() - skew;
		if (svc.pw == null || now >= svc.until || (svc.issue_at != null && now >= svc.issue_at)) {
			svc.pw = sprintf('pc-fixed-%d-Wq52Hd09Lx', ++svc.n);
			svc.until = now + LIFE;
			svc.issue_at = null;
		}
		return { status: 200, headers: {}, body: { license_status: 'VALID', time_expires_sec: now + 365 * DAY,
			result: { credentials: svc.pw, expires_in_sec: svc.until - now } } };
	};
}

// A signed-in account whose instance `guest` has its first pair stored.
function ready(issue_at) {
	setup();
	h.signin();
	service(issue_at);
	let r = h.P.register_key(h.I('guest'), null, null);
	if (!ok('setup: the first pair is fetched', r && r.ok === true, r))
		return false;
	rec = { provider: 'adguard', registration: r.registration, registered_at: h.now() };
	return true;
}

// One daemon tick, `s` seconds after the last: the account's upkeep, then
// the instance's recovery.
function tick(s) {
	mono += s * 1000;
	h.advance(s);
	h.P.maintain(h.A());
	return RC.tick('guest', cursor());
}

// Ticks until wall time `t`; the times of the credential requests made.
function run_until(t) {
	let at = [];
	while (h.now() < t) {
		let n = h.requests('credentials');
		tick(TICK);
		if (h.requests('credentials') > n)
			push(at, h.now());
	}
	return at;
}

function cred() {
	return h.acct().cred;
}

// ── the same pair with the same expiry, until it expires ─────────────────
if (ready()) {
	let E = svc.until;
	ok('the first pair lasts its full life, refreshed two days before it ends',
		rec.registration.expires_at == E && rec.registration.refresh_at == E - 2 * DAY, rec);
	// Up to the refresh time nothing is asked.
	let before = run_until(E - 2 * DAY - TICK);
	ok('before the last two days: no credential request', length(before) == 0, before);
	let last = run_until(E - TICK);
	let left = map(last, (t) => E - t);
	printf('       credential requests over the last two days: %d (seconds before expiry, the first ones: %J)\n',
		length(last), slice(left, 0, 12));
	ok('over the last two days of a pair the service keeps: at most 15 credential requests',
		length(last) >= 2 && length(last) <= 15, left);
	let early = filter(last, (t) => t < E - 3600), final = filter(last, (t) => t >= E - 3600);
	let gaps = [];
	for (let i = 1; i < length(early); i++)
		push(gaps, early[i] - early[i - 1]);
	ok('before the last hour: at most one request every 5 h', length(early) <= 9 &&
		length(filter(gaps, (g) => g < 5 * 3600)) == 0, map(early, (t) => E - t));
	let fgaps = [];
	for (let i = 1; i < length(final); i++)
		push(fgaps, final[i] - final[i - 1]);
	ok('in the last hour: at most 6 requests, 10 min apart', length(final) >= 1 && length(final) <= 6 &&
		length(filter(fgaps, (g) => g < 600)) == 0, map(final, (t) => E - t));
	ok('the last of them within 10 min of the expiry, more than a tick before it',
		length(last) && E - last[length(last) - 1] <= 600 && E - last[length(last) - 1] > TICK, slice(left, -3));
	ok('the same pair all along: the service issued no other', svc.n == 1 && cred().password == 'pc-fixed-1-Wq52Hd09Lx',
		[ svc, cred() ]);
	ok('the account\'s record and the instance\'s agree on the next refresh',
		rec.registration.refresh_at == cred().refresh_at && rec.registration.expires_at == cred().expires_at,
		[ rec, cred() ]);
	// Another instance of the account asks between two scheduled fetches:
	// it is answered what is stored, with the same dates, nothing sent.
	let n = h.requests('credentials');
	let other = h.P.register_key(h.I('lan'), null, null);
	ok('another instance between two fetches: the stored pair and its dates, nothing asked',
		h.requests('credentials') == n && other.ok === true && other.changed === false &&
		other.registration.refresh_at == rec.registration.refresh_at, [ other, rec ]);
	// The pair expires: the service issues a new one, and the next tick
	// takes it.
	let after = run_until(E + 5 * TICK);
	ok('once the pair has expired, the new one is fetched at the first tick',
		length(after) == 1 && after[0] - E < TICK && svc.n == 2 && rec.registration.expires_at == after[0] + LIFE &&
		cred().password == 'pc-fixed-2-Wq52Hd09Lx', [ after, svc, rec ]);
	ok('and refreshed two days before it ends, as a pair brought new',
		rec.registration.refresh_at == rec.registration.expires_at - 2 * DAY, rec);
	ok('the daemon logged a renewal per request, not one every tick',
		length(filter(logs, (l) => index(l, 'renewed') >= 0)) <= length(last) + length(after), length(logs));
}

// ── a new pair issued before the old one expires is taken in time ────────
if (ready()) {
	let E = svc.until;
	// The service issues the next pair 20 h before the old one ends.
	svc.issue_at = E - 20 * 3600;
	let taken = null;
	while (h.now() < E && taken == null) {
		tick(TICK);
		if (rec.registration.expires_at > E)
			taken = h.now();
	}
	ok('the new pair is taken before the old one expires',
		taken != null && taken < E && taken >= E - 20 * 3600 && svc.n == 2 &&
		cred().password == 'pc-fixed-2-Wq52Hd09Lx', [ taken, E, svc ]);
	ok('within the recheck after it was issued (at most 6 h)', taken != null && taken - (E - 20 * 3600) <= 6 * 3600,
		[ taken, E ]);
	let n = h.requests('credentials');
	run_until(rec.registration.refresh_at - TICK);
	ok('the new pair is not asked for again until its own refresh time', h.requests('credentials') == n,
		h.requests('credentials') - n);
}

// ── a new pair issued in the last hour is taken before the old one ends ──
if (ready()) {
	let E = svc.until;
	let issued = E - 30 * 60;
	svc.issue_at = issued;
	let taken = null;
	while (h.now() < E && taken == null) {
		tick(TICK);
		if (rec.registration.expires_at > E)
			taken = h.now();
	}
	ok('a new pair issued 30 min before the old one ends: taken before it ends, within 10 min',
		taken != null && taken < E && taken >= issued && taken - issued <= 600 + TICK && svc.n == 2,
		[ taken, E, svc ]);
}

// ── the router's clock set back: no renewal postponed past the expiry ────
// The ordinary tail up to 5 h before the expiry; then the router's clock is
// set back 2 h (or, the control, left alone), and the service issues the
// next pair 2 h before the expiry by its own clock. `step`: the seconds the
// clock goes back. { taken: service time the new pair was stored (or null),
// requests: after the step }.
function clock_case(step) {
	if (!ready())
		return null;
	let E = svc.until;
	run_until(E - 5 * 3600);
	let n = h.requests('credentials');
	if (step) {
		h.advance(-step);
		skew = -step;
	}
	svc.issue_at = E - 2 * 3600;
	let taken = null, first_hour = null;
	while (h.now() - skew < E + TICK && taken == null) {
		tick(TICK);
		if (first_hour == null && h.now() - skew >= E - 4 * 3600)
			first_hour = h.requests('credentials') - n;
		if (cred().password == 'pc-fixed-2-Wq52Hd09Lx')
			taken = h.now() - skew;
	}
	return { E: E, taken: taken, requests: h.requests('credentials') - n, first_hour: first_hour };
}
{
	let c = clock_case(0);
	ok('control, the clock left alone: the new pair taken before the expiry, one request after 5 h before it',
		c != null && c.taken != null && c.taken < c.E && c.requests == 1, c);
	let b = clock_case(2 * 3600);
	ok('the router\'s clock set back 2 h, 5 h before the expiry: the new pair still taken before the real expiry',
		b != null && b.taken != null && b.taken < b.E, b);
	ok('the step costs one request more than the control, then the schedule holds (one in the hour after it)',
		b != null && c != null && b.requests == c.requests + 1 && b.first_hour == 1, [ b, c ]);
}

// ── the router's clock set back again and again: no loop ─────────────────
// After the first fetch of the last two days, the router's clock goes back
// 60 s before every 30 s tick (it loses 30 s a tick while the service's
// clock gains 30 s), through the whole tail. Every tick finds the pair
// stored after the present time; the renewals it makes bring the same pair
// and must stay on the core's ladder (5, 10, 20, 40 min, then hourly), not
// one per tick.
if (ready()) {
	let E = svc.until;
	run_until(E - 2 * DAY + TICK);
	let n = h.requests('credentials');
	let real = () => h.now() - skew;
	while (real() < E - TICK) {
		h.advance(-60);
		skew -= 60;
		tick(TICK);
	}
	let tail = h.requests('credentials') - n;
	printf('       credential requests over the tail with the clock going back every tick: %d\n', tail);
	ok('the clock going back every tick through the last two days: at most 55 credential requests, not one a tick',
		tail <= 55 && tail >= 2, tail);
	let st = RC.state('guest') || {};
	ok('the core keeps the clock\'s wait meanwhile', type(st.clock_at) == 'int' && st.clock_fails >= 5, st);
	// The pair expires by the service's clock and it issues the next one:
	// taken on the ladder, within the hour.
	let taken = null;
	while (real() < E + 3600 + 2 * TICK && taken == null) {
		h.advance(-60);
		skew -= 60;
		tick(TICK);
		if (cred().password == 'pc-fixed-2-Wq52Hd09Lx')
			taken = real();
	}
	ok('and once the pair has expired, the new one is taken within the hour', taken != null && taken - E <= 3600 + 2 * TICK,
		[ taken, E, svc ]);
}

// ── the clock going back, then settling in the last hour ─────────────────
// As above until the first fetch of the last hour the clock-back renewals
// make; then the clock settles. The service has the next pair from 30 min
// before the expiry: the provider's own ten-minute rechecks take it before
// the old one ends, whatever the core's wait for the clock says.
if (ready()) {
	let E = svc.until;
	let issued = E - 30 * 60;
	svc.issue_at = issued;
	run_until(E - 2 * DAY + TICK);
	let real = () => h.now() - skew;
	let settled = null;
	while (real() < E - TICK && settled == null) {
		let n = h.requests('credentials');
		h.advance(-60);
		skew -= 60;
		tick(TICK);
		if (real() >= E - 3600 && h.requests('credentials') > n)
			settled = real();
	}
	let taken = (cred().password == 'pc-fixed-2-Wq52Hd09Lx') ? settled : null;
	while (real() < E + 3600 && taken == null) {
		tick(TICK);
		if (cred().password == 'pc-fixed-2-Wq52Hd09Lx')
			taken = real();
	}
	let st = RC.state('guest') || {};
	printf('       the clock settled %J s before the expiry; the new pair taken %J s before it\n',
		(settled != null) ? E - settled : null, (taken != null) ? E - taken : null);
	ok('the clock settles after the last hour\'s first clock-back fetch: the pair issued 30 min before the expiry ' +
		'is taken before it, within the ten-minute recheck',
		settled != null && taken != null && taken < E && taken - (settled > issued ? settled : issued) <= 600 + TICK,
		[ E - settled, E - taken, st ]);
}

// ── failed writes, then the clock set back: the repair ends the old wait ─
// From the renewal 6 h before the expiry, nine writes of the instance's
// record fail in a row (the failure ladder up to its hour); the writer
// recovers and the router's clock goes back a day. The clock-back renewal
// stores a rebased record that is not due; the clock then runs normally and
// the service has the next pair from 30 min before the expiry. The repair
// retires the failures' wait, and the record's own rechecks take the pair
// before the old one expires.
if (ready()) {
	let E = svc.until;
	svc.issue_at = E - 30 * 60;
	run_until(E - 6 * 3600 - TICK);
	let real = () => h.now() - skew;
	let record0 = RC.io.record, left = 9;
	RC.io.record = function(uci, name, registration, prev) {
		if (left > 0) {
			left--;
			return 'the registration could not be written';
		}
		return record0(uci, name, registration, prev);
	};
	while (left > 0 && real() < E)
		tick(TICK);
	let failed_at = real(), failed = RC.state('guest') || {};
	h.advance(-DAY);
	skew -= DAY;
	tick(TICK);
	let st = RC.state('guest') || {};
	let taken = null;
	while (real() < E + 3600 && taken == null) {
		tick(TICK);
		if (cred().password == 'pc-fixed-2-Wq52Hd09Lx' && rec.registration.expires_at > h.now() + DAY)
			taken = real();
	}
	RC.io.record = record0;
	printf('       nine failed writes, the last %J s before the expiry; the new pair taken %J s before it\n',
		E - failed_at, (taken != null) ? E - taken : null);
	ok('failed writes, then the clock set back a day: the repair retires the failures\' wait',
		failed.renew_fails == 9 && st.renew_at == null && st.renew_fails == null && st.clock_fails == 1,
		[ failed, st ]);
	ok('and the pair issued 30 min before the expiry is taken before it', taken != null && taken < E,
		[ E - failed_at, (taken != null) ? E - taken : null ]);
}

// ── a forced fetch long before the refresh time moves nothing earlier ────
if (ready()) {
	let E = svc.until;
	h.advance(DAY);
	mono += DAY * 1000;
	let r = h.P.register_key(h.I('guest'), null, rec.registration, { force: true });
	ok('a forced fetch of the same pair five days before it ends: still refreshed two days before',
		r.ok === true && r.registration.expires_at == E && r.registration.refresh_at == E - 2 * DAY, r);
}

// ── a stored pair of an earlier version (no refresh time of its own) ─────
if (ready()) {
	let a = h.acct();
	delete a.cred.refresh_at;
	h.put(a);
	let r = h.P.register_key(h.I('guest'), null, null);
	ok('a stored pair without a refresh time: two days before its expiry, nothing asked',
		r.ok === true && r.changed === false && r.registration.refresh_at == svc.until - 2 * DAY, r);
}

// ── a stored refresh time after the pair's expiry is not believed ────────
if (ready()) {
	let a = h.acct();
	a.cred.refresh_at = a.cred.expires_at + DAY;
	h.put(a);
	let r = h.P.register_key(h.I('guest'), null, null);
	ok('a stored refresh time after the expiry: two days before the expiry instead',
		r.ok === true && r.registration.refresh_at == svc.until - 2 * DAY, r);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD RENEWAL TESTS PASSED');
exit(fails ? 1 : 0);
