#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The account object of the AdGuard VPN provider under concurrent callers:
// every request is reserved in its slot before it is sent, and its answer
// counts only while the slot is still its own (and, for a sign-in, while its
// attempt is still the account's). The other callers are run in the middle
// of a request (the world's hook), as another process would run while this
// one waits for the network.

'use strict';

import { srand } from 'math';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();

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
// A started sign-in whose first poll is due. A start that hands out no code
// is a failure of its own, and the rest of the block goes on regardless.
function pending(h) {
	let r = h.P.login(h.A(), { step: 'start' });
	let has = type(r) == 'object' && type(r.next) == 'object' && type(r.next.data) == 'object';
	if (!has)
		ok('setup: a start hands out a code', false, r);
	h.advance(has ? r.next.data.interval : 10);
	return r;
}
// The stored account, or an empty stand-in when there is none (a row then
// fails on what it reads instead of the whole file stopping).
function got(h) {
	return h.acct() || { missing: true, auth: {}, inflight: {}, retry: {}, session: null, cred: null };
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

// ── a reservation is written before the request leaves ───────────────────
{
	let h = H.make();
	pending(h);
	let seen = null;
	h.w.hook = function(req, kind) {
		if (kind == 'token' && seen == null)
			seen = got(h);
		return null;
	};
	let me = h.j.owner;
	h.P.login(h.A(), { step: 'poll' });
	let q = seen ? seen.inflight.auth : null;
	ok('while the poll is in flight its slot holds it: a request id, the attempt, the owner, a deadline',
		q && type(q.req_id) == 'string' && length(q.req_id) >= 12 && q.attempt == seen.auth.attempt &&
		q.kind == 'poll' && sprintf('%J', q.owner) == sprintf('%J', me) &&
		q.deadline > h.now() && q.deadline <= h.now() + 90, q);
	ok('and the next poll was put an interval ahead before the request left',
		seen && seen.auth.pending.next_poll_at == h.now() + 10, seen ? seen.auth.pending : null);
	ok('after the answer the slot is free', got(h).inflight.auth == null, got(h).inflight);
}
{
	// A store that refuses the reservation: nothing is sent.
	let h = H.make();
	pending(h);
	let n0 = length(h.w.log);
	h.fail_sets = 1;
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a reservation that cannot be written sends nothing', length(h.w.log) == n0 && code_of(r) == 'provider', r);
}

// ── one request per slot and account ─────────────────────────────────────
{
	// The page and the daemon poll the same code at the same moment.
	let h = H.make();
	pending(h);
	let inner = null, inner_m = null;
	once(h, 'token', function() {
		h.as(5200);
		inner = h.P.login(h.A(), { step: 'poll' });
		inner_m = h.P.maintain(h.A());
		h.as(4100);
		return null;
	});
	h.P.login(h.A(), { step: 'poll' });
	ok('two polls of one code at once: one token request', h.requests('token') == 1, h.w.log);
	ok('the second poll answers the code again', inner && inner.next && inner.next.step == 'confirm', inner);
	ok('the daemon\'s poll at the same moment makes no request either and is not an error',
		inner_m && inner_m.ok === true, inner_m);
}
{
	// Two instances renew the account's credentials at once.
	let h = H.make();
	h.signin();
	let inner = null;
	once(h, 'credentials', function() {
		h.as(5300);
		inner = h.P.register_key(h.I('second'), null, null);
		h.as(4100);
		return null;
	});
	let r = h.P.register_key(h.I('main'), null, null);
	ok('two credential fetches at once: one request', h.requests('credentials') == 1 && r.ok === true, h.w.log);
	ok('the second is told busy, to wait and look again', code_of(inner) == 'busy', inner);
}
{
	// Two license reads at once.
	let h = H.make();
	h.signin();
	let inner = null;
	once(h, 'license', function() {
		h.as(5400);
		inner = h.P.maintain(h.A(), { force: true });
		h.as(4100);
		return null;
	});
	let n0 = h.requests('license');
	h.P.maintain(h.A(), { force: true });
	ok('two license reads at once: one request', h.requests('license') == n0 + 1, h.requests('license'));
	ok('the second is told busy', code_of(inner) == 'busy', inner);
}

// ── when a holder no longer holds ────────────────────────────────────────
function held_by(h, owner, deadline) {
	let a = got(h);
	a.inflight.auth = { req_id: 'held-Xc84Lm27Pq', attempt: a.auth.attempt, kind: 'poll', owner: owner,
		deadline: deadline };
	h.put(a);
}
{
	let cases = [
		[ 'a live holder within its deadline keeps the slot', (h) => { h.as(5500); let o = h.j.owner; h.as(4100);
			held_by(h, o, h.now() + 30); }, false ],
		[ 'a holder that has exited releases it at once', (h) => { h.as(5501); let o = h.j.owner; h.as(4100);
			h.die(5501); held_by(h, o, h.now() + 30); }, true ],
		[ 'a holder of another boot releases it at once', (h) => { h.as(5502); let o = h.j.owner; h.as(4100);
			o.boot_id = 'b0a1f9c2-0000-4000-8000-0000000000ee'; held_by(h, o, h.now() + 30); }, true ],
		[ 'a live holder past its deadline releases it', (h) => { h.as(5503); let o = h.j.owner; h.as(4100);
			held_by(h, o, h.now() - 1); }, true ],
		[ 'a dead holder whose deadline is further away than any request can take releases it at once',
			(h) => { h.as(5504); let o = h.j.owner; h.as(4100); h.die(5504); held_by(h, o, h.now() + 86400); }, true ],
		[ 'a holder with no owner releases it', (h) => { held_by(h, null, h.now() + 30); }, true ]
	];
	for (let c in cases) {
		let h = H.make();
		pending(h);
		c[1](h);
		let n0 = h.requests('token');
		let r = h.P.login(h.A(), { step: 'poll' });
		let sent = h.requests('token') > n0;
		ok(c[0], sent == c[2], [ r, got(h).inflight ]);
		if (!c[2])
			ok(c[0] + ': and the poll answers the code again', r && r.next && r.next.step == 'confirm', r);
	}
	// Without a boot id, the deadline still ends a dead holder's slot.
	let h = H.make();
	pending(h);
	h.as(5505);
	let o = h.j.owner;
	h.as(4100);
	h.die(5505);
	held_by(h, o, h.now() + 30);
	h.j.boot_id = null;
	let n0 = h.requests('token');
	h.P.login(h.A(), { step: 'poll' });
	ok('without a boot id a holder that exited still keeps the slot until its deadline', h.requests('token') == n0);
	h.advance(31);
	let a = got(h);
	if (!a.missing && a.auth.pending) {
		a.auth.pending.next_poll_at = h.now();
		h.put(a);
	}
	h.P.login(h.A(), { step: 'poll' });
	ok('and at its deadline the slot is free', h.requests('token') == n0 + 1);
}

// ── the clock steps back while a request is in flight ────────────────────
{
	// A live holder whose deadline is further away than a request can take
	// (the clock was set back since) keeps its slot; the deadline is brought
	// back to at most a hold from now, so the wait stays bounded.
	let h = H.make();
	pending(h);
	h.as(5510);
	let o = h.j.owner;
	h.as(4100);
	held_by(h, o, h.now() + 86400);
	let n0 = h.requests('token');
	let r = h.P.login(h.A(), { step: 'poll' });
	let q = got(h).inflight.auth;
	ok('a live holder with a deadline from before a clock step back keeps the slot', h.requests('token') == n0 &&
		r && r.next && r.next.step == 'confirm', [ r, q ]);
	ok('and its deadline is brought back to at most a hold from now', q && q.req_id == 'held-Xc84Lm27Pq' &&
		q.deadline > h.now() && q.deadline <= h.now() + 60, q);
	h.advance(61);
	let a = got(h);
	if (!a.missing && a.auth.pending) {
		a.auth.pending.next_poll_at = h.now();
		h.put(a);
	}
	h.P.login(h.A(), { step: 'poll' });
	ok('a hold after that the slot is free', h.requests('token') == n0 + 1, h.requests('token') - n0);
}
// Another caller comes while a `kind` request is still in ctx.http, and the
// clock has just been set back by a second.
function clock_flight(kind) {
	let h = H.make();
	if (kind == 'token') {
		pending(h);
		h.w.confirm(h.w.last_code);
	}
	else
		h.signin();
	let n0 = h.requests(kind), inner = null;
	once(h, kind, function() {
		h.as(5520);
		h.advance(-1);
		if (kind == 'license')
			inner = h.P.maintain(h.A(), { force: true });
		else if (kind == 'credentials')
			inner = h.P.register_key(h.I('second'), null, null, { force: true });
		else {
			// The poll pacing is put out of the way: the slot alone must hold.
			let a = got(h);
			if (!a.missing && a.auth.pending) {
				a.auth.pending.next_poll_at = h.now();
				h.put(a);
			}
			inner = h.P.login(h.A(), { step: 'poll' });
		}
		h.as(4100);
		return null;
	});
	let outer = (kind == 'license') ? h.P.maintain(h.A(), { force: true }) :
		(kind == 'credentials') ? h.P.register_key(h.I(), null, null, { force: true }) :
		h.P.login(h.A(), { step: 'poll' });
	ok(sprintf('a clock set back by a second during a %s request does not let a second one out', kind),
		h.requests(kind) == n0 + 1, [ h.requests(kind) - n0, inner, outer ]);
	if (kind == 'token')
		ok('and the one poll that went out completes the sign-in', outer && outer.ok === true && got(h).session != null,
			[ outer, inner ]);
}
clock_flight('license');
clock_flight('credentials');
clock_flight('token');

// ── session identity across a logout and a clock step back ───────────────
{
	// A location list is in flight with the old session's vpn token; the
	// user signs out, the clock is set back, and a new sign-in completes in
	// the same second as the old one. The old request's 401 must not end the
	// new session.
	let h = H.make();
	let t0 = h.now();
	h.signin();
	let t1 = h.now();
	let before = got(h).session, fresh = null, inner = null;
	once(h, 'locations', function() {
		h.as(5530);
		h.P.logout(h.A());
		h.b.set_now(t0);
		inner = h.signin();
		fresh = got(h).session;
		h.as(4100);
		return { status: 401, headers: {}, body: { error: 'unauthorized' } };
	});
	let outer = h.P.fetch_servers(h.A());
	ok('setup: the new sign-in completes in the old one\'s second with another access token', inner && inner.ok === true &&
		h.now() == t1 && fresh && before && fresh.access_token != before.access_token, [ inner, fresh ]);
	ok('an old request\'s 401 does not end a session signed in after it', got(h).session != null &&
		fresh && (got(h).session || {}).access_token == fresh.access_token, [ outer, got(h).session ]);
	ok('and it reports the old session expired', code_of(outer) == 'session_expired', outer);
}

// ── the answer of a one-time request that cannot be applied ──────────────
{
	// The code is confirmed and the token answer arrives, but the account's
	// lock cannot be had to apply it: the token is gone (the service hands
	// it out once), and the caller is told so.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	let c = h.A(), real = c.lock, n = 0;
	c.lock = function(name, age, fn) {
		if (++n == 2)
			return { ok: false, error: { code: 'busy', message: 'the account is being changed' } };
		return real(name, age, fn);
	};
	let r = h.P.login(c, { step: 'poll' });
	ok('a confirmed token whose answer cannot be applied: provider, "confirmed but could not be saved; start again"',
		code_of(r) == 'provider' && index(r.error.message, 'confirmed but could not be saved') >= 0 &&
		index(r.error.message, 'start again') >= 0, r);
	ok('no license request was made', h.requests('license') == 0);
	let q = got(h).inflight.auth;
	ok('the slot it left behind ends at its deadline, no later than a hold from now', q == null ||
		(q.deadline <= h.now() + 60), q);
	h.advance(61);
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok('after that the next poll is answered and the sign-in ends: bad_credentials, phase none, no slot held',
		code_of(r2) == 'bad_credentials' && got(h).auth.phase == 'none' && got(h).inflight.auth == null, [ r2, got(h).auth ]);
	// A lock refused after an answer that is not one-time: busy, nothing lost.
	let h2 = H.make();
	h2.signin();
	let c2 = h2.A(), real2 = c2.lock, n2 = 0;
	c2.lock = function(name, age, fn) {
		if (++n2 == 2)
			return { ok: false, error: { code: 'busy', message: 'the account is being changed' } };
		return real2(name, age, fn);
	};
	let r3 = h2.P.maintain(c2, { force: true });
	ok('a license read whose answer cannot be applied is busy and changes nothing', code_of(r3) == 'busy' &&
		got(h2).session != null, r3);
}

// ── an answer counts only while its slot and attempt are its own ─────────
{
	// The poll's owner looked dead (its deadline passed), another poll of
	// the same attempt took the slot; the first one's late answer must not
	// end the sign-in the second one is carrying.
	let h = H.make();
	pending(h);
	let a0 = got(h);
	h.w.hook = function(req, kind) {
		if (kind == 'token') {
			let a = got(h);
			a.inflight.auth = { req_id: 'other-Wd61Nk39Fr', attempt: a.auth.attempt, kind: 'poll',
				owner: { boot_id: h.j.boot_id, pid: 5600, starttime: 7 }, deadline: h.now() + 30 };
			h.j.live['5600'] = 7;
			h.put(a);
			return { status: 400, body: { error: 'expired_token', error_description: 'expired' }, headers: {} };
		}
		return null;
	};
	h.P.login(h.A(), { step: 'poll' });
	let a = got(h);
	ok('a late answer whose slot another request of the same attempt holds is dropped: the sign-in goes on',
		a.auth.phase == 'pending' && a.auth.attempt == a0.auth.attempt, a.auth);
	ok('and the other request\'s slot is left to it', a.inflight.auth && a.inflight.auth.req_id == 'other-Wd61Nk39Fr',
		a.inflight);
}
{
	// The license read that completes a sign-in is in flight when the user
	// cancels: its answer must not sign anyone in.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	h.w.hook = function(req, kind) {
		if (kind == 'license') {
			h.as(5700);
			h.P.login(h.A(), { step: 'cancel' });
			h.as(4100);
		}
		return null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = got(h);
	ok('a license answer for a cancelled sign-in signs nobody in', a.session == null && r.ok !== true, [ r, a.session ]);
	ok('and its slot, still its own, is cleared', a.inflight.license == null, a.inflight);
	ok('the account stays signed out with nothing pending', a.auth.phase == 'none' &&
		h.P.session_status(h.A()).logged_in === false && h.P.session_status(h.A()).pending_action == null);
}
{
	// The license read of a confirmed sign-in is in flight when the user
	// cancels and signs in again (another account, say), and that sign-in is
	// confirmed too: the old read's answer, with the old account's vpn token,
	// must not complete the new sign-in.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	once(h, 'license', function() {
		h.as(5750);
		h.P.login(h.A(), { step: 'cancel' });
		h.P.login(h.A(), { step: 'start' });
		h.advance(10);
		h.w.confirm(h.w.last_code);
		h.P.login(h.A(), { step: 'poll' });
		h.as(4100);
		let t = h.now() + 86400;
		return { status: 200, headers: {}, body: { token: 'vt-old-account-Rb38Ke', tokens: [ { token: 'vt-old-account-Rb38Ke',
			license_status: 'VALID', time_expires_sec: t, license_key: 'old-key', max_devices_count: 10 } ] } };
	});
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a license answer of an earlier attempt does not complete the later one', got(h).session == null &&
		got(h).auth.phase == 'redeemed', [ r, got(h).auth.phase ]);
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok('the later sign-in completes with its own license read', r2 && r2.ok === true && got(h).session &&
		(got(h).session || {}).vpn_token == h.w.vpn_token && (got(h).session || {}).vpn_token != 'vt-old-account-Rb38Ke',
		[ r2, got(h).session ]);
}
{
	// Cancel, then start, while a poll of the old code is in flight; the
	// old code was confirmed meanwhile.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	let fresh = null;
	once(h, 'token', function() {
		h.as(5800);
		h.P.login(h.A(), { step: 'cancel' });
		fresh = h.P.login(h.A(), { step: 'start' });
		h.as(4100);
		return null;
	});
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = got(h);
	ok('an old poll\'s token after cancel and start signs nobody in', a.session == null && r.ok !== true, r);
	ok('the new sign-in is pending with its own code', a.auth.phase == 'pending' && fresh && fresh.next &&
		a.auth.pending.user_code == fresh.next.data.user_code, a.auth);
}
{
	// A plain cancel during a poll whose code was confirmed.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	h.w.hook = function(req, kind) {
		if (kind == 'token') {
			h.as(5900);
			h.P.login(h.A(), { step: 'cancel' });
			h.as(4100);
		}
		return null;
	};
	h.P.login(h.A(), { step: 'poll' });
	ok('a late token for a cancelled attempt never signs anyone in', got(h).session == null &&
		got(h).auth.phase == 'none' && h.requests('license') == 0, got(h).auth);
}
{
	// A late "pending" after another caller redeemed the code.
	let h = H.make();
	pending(h);
	h.w.hook = function(req, kind) {
		if (kind == 'token') {
			let a = got(h);
			a.auth.phase = 'redeemed';
			a.auth.redeemed = { access_token: 'at-other-Gq55Tz', access_expires_at: h.now() + 1000 };
			delete a.inflight.auth;
			h.put(a);
			return { status: 400, body: { error: 'authorization_pending' }, headers: {} };
		}
		if (kind == 'license')
			return { status: 503, body: 'down', headers: {} };
		return null;
	};
	h.P.login(h.A(), { step: 'poll' });
	ok('a late pending never overwrites redeemed', got(h).auth.phase == 'redeemed' &&
		(got(h).auth.redeemed || {}).access_token == 'at-other-Gq55Tz', got(h).auth);
}
{
	// Two starts whose answers come back in reverse order.
	let h = H.make();
	let second = null;
	once(h, 'device_authorization', function() {
		h.as(6000);
		second = h.P.login(h.A(), { step: 'start' });
		h.as(4100);
		return null;
	});
	let first = h.P.login(h.A(), { step: 'start' });
	let a = got(h);
	ok('of two starts answered in reverse order only the latest attempt applies',
		a.auth.phase == 'pending' && second && second.next && a.auth.pending.user_code == second.next.data.user_code,
		a.auth);
	ok('and the earlier start does not hand out a code that no longer counts', first && first.next == null &&
		first.ok === false, first);
}
{
	// A license refresh commits a session change while a new sign-in's
	// poll is in flight: the poll's token still counts.
	let h = H.make();
	h.signin();
	h.w.next_vpn_token = 'vt-replaced-Nd73Hb05Kc';
	pending(h);
	h.w.confirm(h.w.last_code);
	h.w.hook = function(req, kind) {
		if (kind == 'token') {
			h.w.hook = null;
			h.as(6100);
			h.P.maintain(h.A(), { force: true });
			h.as(4100);
		}
		return null;
	};
	let before = (got(h).session || { epoch: 0 }).epoch;
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a token success while a license refresh changed the session is kept', r && r.ok === true &&
		got(h).session != null && (got(h).session || {}).epoch != before, [ r, got(h).session ]);
}

// ── cancellation bumps the attempt; so do start, commit and logout ───────
{
	let h = H.make();
	let att = () => got(h).auth.attempt;
	h.P.login(h.A(), { step: 'start' });
	let a1 = att();
	h.P.login(h.A(), { step: 'cancel' });
	let a2 = att();
	h.P.login(h.A(), { step: 'start' });
	let a3 = att();
	h.advance(10);
	h.w.confirm(h.w.last_code);
	h.P.login(h.A(), { step: 'poll' });
	let a4 = att();
	ok('start, cancel, start and the commit each raise the attempt', a1 == 1 && a2 == 2 && a3 == 3 && a4 == 4,
		[ a1, a2, a3, a4 ]);
	// Logout drops the account object whole: one delete, and a late answer
	// afterwards finds no slot of its own.
	pending(h);
	h.w.confirm(h.w.last_code);
	let d0 = h.deletes, s0 = h.sets;
	h.w.hook = function(req, kind) {
		if (kind == 'token') {
			d0 = h.deletes;
			s0 = h.sets;
			h.as(6200);
			h.P.logout(h.A());
			h.as(4100);
			ok('logout is one write: a single delete of the account object', h.deletes == d0 + 1 && h.sets == s0 &&
				h.j.secrets.acct == null, [ h.deletes - d0, h.sets - s0 ]);
		}
		return null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a token answered after a logout signs nobody in and writes nothing back', r.ok !== true &&
		h.j.secrets.acct == null, [ r, h.j.secrets ]);
}

// ── a lost write after the token ─────────────────────────────────────────
{
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	let att = got(h).auth.attempt;
	// The reservation is written, the token's write is not.
	h.w.hook = function(req, kind) {
		if (kind == 'token')
			h.fail_sets = 1;
		return null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	let a = got(h);
	ok('a token that cannot be saved: provider, "confirmed but could not be saved; start again"',
		code_of(r) == 'provider' && index(r.error.message, 'confirmed but could not be saved') >= 0 &&
		index(r.error.message, 'start again') >= 0, r);
	ok('and the sign-in is reset: attempt raised, phase none', a.auth.phase == 'none' && a.auth.attempt == att + 1 &&
		a.session == null, a.auth);
	ok('no license request was made with a token that was not kept', h.requests('license') == 0);

	// Both writes fail: the store still says pending, with the slot of a
	// request that is over; the next poll after its deadline is told by the
	// service that the code was used, and starts again.
	let h2 = H.make();
	pending(h2);
	h2.w.confirm(h2.w.last_code);
	h2.w.hook = function(req, kind) {
		if (kind == 'token')
			h2.fail_sets = 2;
		return null;
	};
	let r2 = h2.P.login(h2.A(), { step: 'poll' });
	ok('with the reset lost too, the answer is the same', code_of(r2) == 'provider' &&
		index(r2.error.message, 'start again') >= 0, r2);
	h2.w.hook = null;
	h2.advance(120);
	let r3 = h2.P.login(h2.A(), { step: 'poll' });
	ok('and the next poll is refused by the service: bad_credentials, phase none', code_of(r3) == 'bad_credentials' &&
		got(h2).auth.phase == 'none', r3);
}
{
	// The commit that cannot be written is tried again: the token was kept.
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	h.w.hook = function(req, kind) {
		if (kind == 'license')
			h.fail_sets = 1;
		return null;
	};
	let r = h.P.login(h.A(), { step: 'poll' });
	ok('a commit that cannot be written: provider, still redeemed', code_of(r) == 'provider' &&
		got(h).auth.phase == 'redeemed' && got(h).session == null, [ r, got(h).auth ]);
	h.w.hook = null;
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok('the next poll commits it', r2 && r2.ok === true && got(h).session != null, r2);
}

// ── the commit is one write ──────────────────────────────────────────────
{
	let h = H.make();
	h.signin();
	h.P.register_key(h.I('main'), null, null);
	let old = got(h);
	ok('setup: a session with credentials', old.session && old.cred, old);
	pending(h);
	h.w.confirm(h.w.last_code);
	let s0 = null;
	h.w.hook = function(req, kind) {
		if (kind == 'license')
			s0 = h.sets;
		return null;
	};
	h.P.login(h.A(), { step: 'poll' });
	let a = got(h);
	ok('the license commit is one write', s0 != null && h.sets == s0 + 1, h.sets - s0);
	ok('it changes the epoch, drops the old pair, raises the attempt and ends the sign-in',
		a.session != null && old.session != null && a.session.epoch != old.session.epoch && a.cred == null && a.auth.attempt == old.auth.attempt + 2 &&
		a.auth.phase == 'none' && a.inflight.license == null, a);
}

// ── pending_action is the sign-in's, logged_in the session's ─────────────
{
	let h = H.make();
	let rows = [];
	let look = (what) => { let s = h.P.session_status(h.A()); push(rows, [ what, s.logged_in, s.pending_action ]); };
	look('fresh');
	h.P.login(h.A(), { step: 'start' });
	look('pending');
	h.advance(10);
	h.w.confirm(h.w.last_code);
	h.w.hook = function(req, kind) { return (kind == 'license') ? { status: 503, body: '', headers: {} } : null; };
	h.P.login(h.A(), { step: 'poll' });
	look('redeemed');
	h.w.hook = null;
	h.b.set_now(got(h).retry.license_at || h.now());
	h.P.login(h.A(), { step: 'poll' });
	look('signed in');
	h.P.login(h.A(), { step: 'start' });
	look('signed in, a new sign-in pending');
	let want = [ [ 'fresh', false, null ], [ 'pending', false, 'device_pending' ], [ 'redeemed', false, 'device_pending' ],
		[ 'signed in', true, null ], [ 'signed in, a new sign-in pending', true, 'device_pending' ] ];
	ok('pending_action is set while pending or redeemed, whether or not a session works',
		sprintf('%J', rows) == sprintf('%J', want), rows);
}

// ── maintain ─────────────────────────────────────────────────────────────
{
	let h = H.make();
	let m0 = h.P.maintain(h.A());
	ok('maintain with nothing to do is ok and asks nothing', m0 && m0.ok === true && !length(h.w.log), m0);
	ok('a forced maintain without a session is not_logged_in', code_of(h.P.maintain(h.A(), { force: true })) == 'not_logged_in');
	// The daemon completes a sign-in whose page was closed.
	h.P.login(h.A(), { step: 'start' });
	for (let i = 0; i < 3; i++) {
		h.advance(10);
		h.P.maintain(h.A());
	}
	ok('maintain polls a pending code to the end', h.P.session_status(h.A()).logged_in === true);
	let n0 = length(h.w.log);
	h.advance(3600);
	h.P.maintain(h.A());
	ok('within a day of the last license read maintain asks nothing', length(h.w.log) == n0);
	h.advance(86400);
	h.P.maintain(h.A());
	ok('a day after it, one license read', h.requests('license') == 2 && length(h.w.log) == n0 + 1, h.w.log);
	// M20: a forced refresh asks the service, however fresh the license is.
	let n1 = h.requests('license');
	let mf = h.P.maintain(h.A(), { force: true });
	ok('a forced refresh reads the license from the service even right after a read', mf && mf.ok === true &&
		h.requests('license') == n1 + 1, mf);
	// A replaced vpn token is taken over; the pair in use is kept until a new one is fetched.
	h.P.register_key(h.I('main'), null, null);
	let pair = h.P.credentials(h.I('main'));
	h.w.next_vpn_token = 'vt-next-Hy46Ws13Qa';
	h.P.maintain(h.A(), { force: true });
	ok('a license read that brings a new vpn token records it in the session', (got(h).session || {}).vpn_token == 'vt-next-Hy46Ws13Qa');
	ok('and the pair is replaced at once by the one of the new token', (h.P.credentials(h.I('main')).credentials || {}).username ==
		'vt-next-Hy46Ws13Qa' && h.P.credentials(h.I('main')).credentials.revision != pair.credentials.revision);
	// A rate limit is honoured.
	h.w.scenario = 'rate_limited';
	let mr = h.P.maintain(h.A(), { force: true });
	ok('a rate-limited license read: rate_limited, retry.license_at set', code_of(mr) == 'rate_limited' &&
		(got(h).retry.license_at || 0) >= h.now() + 30, [ mr, got(h).retry ]);
	h.w.scenario = 'ok';
	let n2 = length(h.w.log);
	let mr2 = h.P.maintain(h.A(), { force: true });
	ok('until then even a forced refresh asks nothing and says when', length(h.w.log) == n2 &&
		code_of(mr2) == 'rate_limited' && mr2.error.retry_after > 0, mr2);
	ok('and the session survives it', h.P.session_status(h.A()).logged_in === true);
	// The access token refused: signed out for the page, the data plane kept.
	h.b.set_now(got(h).retry.license_at || h.now());
	h.w.access = {};
	let mx = h.P.maintain(h.A(), { force: true });
	let st = h.P.session_status(h.A());
	ok('a license read refused with 401: session_expired, not signed in, a login asked for',
		code_of(mx) == 'session_expired' && st.logged_in === false && st.action == 'login', [ mx, st ]);
	ok('the instances keep their credentials (the data plane needs only the vpn token)',
		h.P.credentials(h.I('main')).ok === true);
	ok('maintain in an instance context is invalid_input', code_of(h.P.maintain(h.I())) == 'invalid_input');
}

// ── secrets stay in the secret store ─────────────────────────────────────
{
	let h = H.make();
	h.signin();
	h.P.register_key(h.I('main'), null, null);
	let a = got(h);
	let secrets = [ (a.session || {}).access_token || '', (a.session || {}).vpn_token || '', (a.cred || {}).password || '',
		h.w.last_code || '' ];
	let leaked = [];
	for (let line in h.j.logs)
		for (let s in secrets)
			if (length(s) && index(line, s) >= 0)
				push(leaked, line);
	ok('no token, code or password is logged', length(leaked) == 0, leaked);
	ok('the account lives in one key of the account scope', sprintf('%J', keys(h.j.secrets)) == '[ "acct" ]',
		keys(h.j.secrets));
	ok('nothing goes into an instance\'s own scope', !length(keys(h.j.instance_secrets.main || {})),
		h.j.instance_secrets);
}

// ── identities come from the kernel, not from a seeded generator ─────────
// The request id of the next poll of a fresh code, math seeded with `seed`.
function poll_req_id(h, seed) {
	pending(h);
	let seen = null;
	srand(seed);
	once(h, 'token', function() {
		seen = got(h).inflight.auth;
		return null;
	});
	h.P.login(h.A(), { step: 'poll' });
	return seen ? seen.req_id : null;
}
{
	// Two callers whose math generator starts from the same seed (two fresh
	// processes started in the same millisecond seed it alike): the session
	// identity must not follow it. The old session's late 401 then cannot
	// end the new one.
	let seed = (time() % 1000000) * 1000 + 7;
	let h = H.make();
	srand(seed);
	h.signin();
	let before = got(h).session, fresh = null;
	once(h, 'locations', function() {
		h.as(5540);
		h.P.logout(h.A());
		h.advance(-20);
		srand(seed);
		let r = h.signin();
		fresh = (r && r.ok === true) ? got(h).session : null;
		h.as(4100);
		return { status: 401, headers: {}, body: { error: 'unauthorized' } };
	});
	let outer = h.P.fetch_servers(h.A());
	ok('two sign-ins whose callers seeded math alike get different session epochs', fresh != null && before != null &&
		fresh.epoch != before.epoch, [ before ? before.epoch : null, fresh ? fresh.epoch : null ]);
	ok('and the old session\'s late 401 leaves the new session alone', got(h).session != null && fresh != null &&
		(got(h).session || {}).access_token == fresh.access_token, [ outer, got(h).session ]);
	// Request ids and application ids do not follow the seed either.
	let h2 = H.make(), h3 = H.make();
	srand(seed);
	h2.signin();
	srand(seed);
	h3.signin();
	ok('two accounts whose callers seeded math alike get different application ids',
		got(h2).app_id != null && got(h2).app_id != got(h3).app_id, [ got(h2).app_id, got(h3).app_id ]);
	let ids = {};
	for (let id in [ poll_req_id(h2, seed), poll_req_id(h3, seed) ])
		if (id != null)
			ids[id] = true;
	ok('and different request ids', length(keys(ids)) == 2, ids);
}
{
	// No randomness to be had: nothing that needs an identity goes out.
	let h = H.make();
	h.j.no_random = true;
	let r = h.P.login(h.A(), { step: 'start' });
	ok('without randomness a start sends nothing and says why', code_of(r) == 'provider' && !length(h.w.log), r);
	h.j.no_random = false;
	pending(h);
	h.w.confirm(h.w.last_code);
	h.j.no_random = true;
	let n0 = length(h.w.log);
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok('without randomness a poll sends nothing', code_of(r2) == 'provider' && length(h.w.log) == n0, r2);
	// Redeemed, with no randomness for the commit: no license read, no commit.
	h.j.no_random = false;
	once(h, 'license', function() { return { status: 503, body: '', headers: {} }; });
	h.P.login(h.A(), { step: 'poll' });
	ok('setup: a confirmed sign-in waits for its license read', got(h).auth.phase == 'redeemed', got(h).auth);
	h.b.set_now(got(h).retry.license_at || h.now());
	h.j.no_random = true;
	let n1 = h.requests('license');
	let r3 = h.P.login(h.A(), { step: 'poll' });
	ok('without randomness the sign-in is not committed and no license read goes out', code_of(r3) == 'provider' &&
		h.requests('license') == n1 && got(h).session == null && got(h).auth.phase == 'redeemed', [ r3, got(h).auth ]);
	// Randomness for the request's id, none for the session's identity:
	// still no license read, still not committed.
	h.j.no_random = false;
	let c6 = h.A(), real6 = c6.random;
	c6.random = function(n) { return (n == 6) ? null : real6(n); };
	let n6 = h.requests('license');
	let r6 = h.P.login(c6, { step: 'poll' });
	ok('without randomness for the session\'s identity no license read goes out either', code_of(r6) == 'provider' &&
		h.requests('license') == n6 && got(h).session == null && got(h).auth.phase == 'redeemed', [ r6, got(h).auth ]);
	let r4 = h.P.login(h.A(), { step: 'poll' });
	ok('with randomness back the same sign-in completes', r4 && r4.ok === true && got(h).session != null, r4);
	h.j.no_random = true;
	let n2 = h.requests('credentials');
	let r5 = h.P.register_key(h.I(), null, null);
	ok('without randomness no credentials are fetched', code_of(r5) == 'provider' && h.requests('credentials') == n2, r5);
	h.j.no_random = false;
}

// ── a confirmed token whose apply cannot read the account ────────────────
// The token answer arrives; the read of the account under the apply lock
// gives nothing, or something that does not read (the store is fine again
// afterwards). The token is gone: the caller is told so.
function apply_read_fails(how) {
	let h = H.make();
	pending(h);
	h.w.confirm(h.w.last_code);
	let c = h.A(), get = c.secrets.get, n = 0;
	c.secrets.get = function(key) {
		n++;
		if (how == 'null' && n == 2)
			return null;
		if ((how == 'damaged' && n == 2) || (how == 'damaged after a failed write' && n == 3))
			return { auth: 'damaged' };
		return get(key);
	};
	if (how == 'damaged after a failed write')
		once(h, 'token', function() { h.fail_sets = 1; return null; });
	let r = h.P.login(c, { step: 'poll' });
	ok(sprintf('a confirmed token whose apply read is %s: provider, "confirmed but could not be saved; start again"', how),
		code_of(r) == 'provider' && index(r.error.message, 'confirmed but could not be saved') >= 0 &&
		index(r.error.message, 'start again') >= 0, r);
	h.advance(60);
	let r2 = h.P.login(h.A(), { step: 'poll' });
	ok(sprintf('after its deadline the next poll ends the sign-in (%s)', how), code_of(r2) == 'bad_credentials' &&
		got(h).auth.phase == 'none' && got(h).inflight.auth == null, [ r2, got(h).auth ]);
}
apply_read_fails('null');
apply_read_fails('damaged');
apply_read_fails('damaged after a failed write');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD ACCOUNT TESTS PASSED');
exit(fails ? 1 : 0);
