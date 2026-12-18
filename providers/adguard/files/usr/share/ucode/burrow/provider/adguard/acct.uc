// SPDX-License-Identifier: MIT
// The account object: everything the provider keeps for one AdGuard VPN
// account, in one key of the account's secret store (`acct`), written whole
// by one ctx.secrets.set and read or changed only under one lock,
// ctx.lock('acct'):
//
//   { app_id, app_id_gen, app_id_regen_at,
//     auth: { attempt, phase: 'none' | 'pending' | 'redeemed',
//             pending?: { device_code, user_code, verification_uri,
//                         verification_uri_complete?, expires_at, expires_in,
//                         interval, next_poll_at, wait? },
//             redeemed?: { access_token, access_expires_at } },
//     session: null | { epoch, access_token, access_expires_at, vpn_token,
//                       license: { status, expires_at, key_present,
//                                  max_devices },
//                       checked_at },
//     cred: null | { username, password, revision, session_epoch,
//                    app_id_gen, expires_at, refresh_at?, fetched_at? },
//     inflight: { auth?, license?, cred? },
//     retry: { license_at?, license_code?, credentials_at?,
//              credentials_code? },
//     backoff: { credentials_fails? } }
//
// Every request to the service goes through a slot of `inflight`:
//
//   1. reserve, under the lock: a slot held by a live owner within its
//      deadline sends nothing; otherwise the slot gets this request (a new
//      id, its owner, a deadline, and what its answer is bound to: the
//      sign-in attempt, the session epoch, the application id generation),
//      and the account is written before anything leaves;
//   2. send, holding no lock;
//   3. apply, under the lock, on the account as it is then: the answer
//      counts only while the slot still holds this request and what it was
//      bound to is unchanged. Otherwise it is dropped, and the slot cleared
//      only if it is still its own.
//
// So one request per slot and account is in flight at a time, a cancelled
// sign-in's late answer never signs anyone in, and a request whose owner
// died (a crash, a reboot) holds its slot no longer than its deadline: at
// once when ctx.owner_alive() says the owner is gone.

'use strict';

const API = require('burrow.provider.adguard.api');
const RND = require('burrow.provider.adguard.random');

const KEY = 'acct';
const PHASES = [ 'none', 'pending', 'redeemed' ];
// How long a reservation stands: the request's own timeout (ctx.http ends a
// request, retries included, within its `timeout` on the monotonic clock),
// and the 30 s ctx.lock may wait before the answer is applied. A deadline
// further away than this was written before the clock was set back; while
// its owner runs, the slot stays held and the deadline is brought back to a
// hold from now (settle), so a step back never lets a second request out
// and never keeps a slot longer than a hold after it.
const HOLD = API.TIMEOUT + 30;

function fresh() {
	return { app_id: null, app_id_gen: 0, app_id_regen_at: null, auth: { attempt: 0, phase: 'none' },
		session: null, cred: null, inflight: {}, retry: {}, backoff: {} };
}

function is_int(v, min) {
	return type(v) == 'int' && v >= (min || 0);
}
function is_str(v) {
	return type(v) == 'string' && length(v) > 0;
}

// Why a stored account object cannot be used, or null.
function problem(a) {
	if (type(a) != 'object')
		return 'not an object';
	let au = a.auth;
	if (type(au) != 'object' || !is_int(au.attempt) || index(PHASES, au.phase) < 0)
		return 'the sign-in state';
	if (au.phase != 'none') {
		let p = au.pending;
		if (type(p) != 'object' || !is_str(p.device_code) || !is_str(p.user_code) || !is_str(p.verification_uri) ||
		    !is_int(p.expires_at) || !is_int(p.interval, 1) || !is_int(p.next_poll_at) ||
		    (p.expires_in != null && !is_int(p.expires_in, 1)) || (p.wait != null && !is_int(p.wait, 1)))
			return 'the pending sign-in';
	}
	if (au.phase == 'redeemed' &&
	    (type(au.redeemed) != 'object' || !is_str(au.redeemed.access_token) || !is_int(au.redeemed.access_expires_at)))
		return 'the confirmed sign-in';
	let s = a.session;
	if (s != null && (type(s) != 'object' || !is_int(s.epoch) || !is_str(s.access_token) ||
	    !is_int(s.access_expires_at) || !is_str(s.vpn_token) || type(s.license) != 'object' ||
	    !is_str(s.license.status) || !is_int(s.checked_at)))
		return 'the session';
	let c = a.cred;
	if (c != null && (type(c) != 'object' || !is_str(c.username) || !is_str(c.password) || !is_str(c.revision) ||
	    !is_int(c.session_epoch) || !is_int(c.app_id_gen) || !is_int(c.expires_at)))
		return 'the credentials';
	if ((a.app_id != null && !is_str(a.app_id)) || (a.app_id_gen != null && !is_int(a.app_id_gen)) ||
	    (a.app_id_regen_at != null && !is_int(a.app_id_regen_at)))
		return 'the application id';
	for (let k in [ 'inflight', 'retry', 'backoff' ])
		if (a[k] != null && type(a[k]) != 'object')
			return k;
	let rt = a.retry || {}, bo = a.backoff || {};
	if ((rt.credentials_at != null && !is_int(rt.credentials_at)) ||
	    (rt.credentials_code != null &&
	     index([ 'rate_limited', 'network', 'account_inactive', 'provider' ], rt.credentials_code) < 0) ||
	    (bo.credentials_fails != null && !is_int(bo.credentials_fails, 1)))
		return 'the wait after a failed credentials fetch';
	for (let slot, r in (a.inflight || {}))
		if (type(r) != 'object' || !is_str(r.req_id) || !is_int(r.deadline))
			return 'the request in flight for ' + slot;
	return null;
}

// { a, missing? } or { error }: an account that is not there is a fresh one
// (`missing`); one that is there and does not read is never taken for a
// fresh one (nor written over: only a logout removes it).
function load(ctx) {
	let raw = ctx.secrets.get(KEY);
	if (raw == null)
		return { a: fresh(), missing: true };
	let p = problem(raw);
	if (p != null)
		return { error: API.fail('provider', 'the stored AdGuard VPN account cannot be read (' + p +
			'); sign out and sign in again') };
	for (let k in [ 'inflight', 'retry', 'backoff' ])
		if (raw[k] == null)
			raw[k] = {};
	if (raw.app_id_gen == null)
		raw.app_id_gen = 0;
	return { a: raw };
}

function save(ctx, a) {
	return ctx.secrets.set(KEY, a) === true;
}

// fn() under the account's lock; a lock that cannot be had is `busy`.
function locked(ctx, fn) {
	let r = ctx.lock('acct', 60, fn);
	if (type(r) == 'object' && r.ok === false && type(r.error) == 'object')
		return { answer: r, refused: true };
	return r;
}

// Whether `req` still holds its slot at `now`: its owner runs and its
// deadline has not come.
function holds(ctx, req, now) {
	return type(req) == 'object' && is_int(req.deadline) && now < req.deadline &&
		ctx.owner_alive(req.owner) === true;
}

// Brings every live holder's deadline that lies further than a hold away
// back to a hold from `now`. True when `a` changed.
function settle(ctx, a, now) {
	let changed = false;
	for (let slot, r in a.inflight)
		if (type(r) == 'object' && is_int(r.deadline) && r.deadline - now > HOLD &&
		    ctx.owner_alive(r.owner) === true) {
			r.deadline = now + HOLD;
			changed = true;
		}
	return changed;
}

// A request's id, from the kernel's randomness; null when there is none.
function new_id(ctx) {
	return RND.string(ctx, 20);
}

// A mark of a vpn token: what a request sent with the token keeps of it
// (the first 16 hex digits of its SHA-256), so that the token itself is
// stored once, in the session.
function token_mark(t) {
	return is_str(t) ? substr(require('burrow.engine').sha256(t), 0, 16) : null;
}

// Whether `req`'s answer still counts in `a`: its slot holds it, and what it
// was bound to is what the account has now: the sign-in attempt, the
// session, the application id, the session's vpn token.
function own(a, slot, req) {
	let cur = a.inflight[slot];
	return type(cur) == 'object' && cur.req_id === req.req_id;
}
function bound(a, req) {
	if (req.attempt != null && a.auth.attempt !== req.attempt)
		return false;
	if (req.epoch != null && !(type(a.session) == 'object' && a.session.epoch === req.epoch))
		return false;
	if (req.app_id_gen != null && a.app_id_gen !== req.app_id_gen)
		return false;
	if (req.token != null && !(type(a.session) == 'object' && token_mark(a.session.vpn_token) === req.token))
		return false;
	return true;
}

// One request through `slot`. `plan`:
//   reserve(a, now) -> { answer, write? }   nothing is sent (`write`: `a`
//                                            changed and is saved)
//                    | { request, kind, bind } the request to send, and what
//                                            its answer is bound to
//   apply(a, res, now, req) -> answer        `a` is changed in place and saved
//   stale(a, res, now, req) -> answer        for an answer that no longer counts
//   lost(ctx, a, res, now, req) -> answer    optional: the answer arrived
//                                            and could not be applied (the
//                                            lock refused, the account could
//                                            not be read, or the write
//                                            failed); `a` is the account as
//                                            stored, its slot already given
//                                            up and saved by lost, or null
//                                            when it cannot be had (the slot
//                                            then ends at its deadline)
function exchange(ctx, slot, plan) {
	let step = locked(ctx, function() {
		let now = ctx.now();
		let l = load(ctx);
		if (l.error)
			return { answer: l.error };
		let a = l.a;
		let settled = settle(ctx, a, now);
		let d = plan.reserve(a, now);
		if (d.answer != null) {
			if ((d.write || settled) && !save(ctx, a))
				return { answer: API.fail('provider', 'the account could not be saved') };
			return { answer: d.answer };
		}
		let id = new_id(ctx);
		if (id == null)
			return { answer: API.fail('provider', 'no randomness could be had for the request\'s id, so it was not sent') };
		let req = { req_id: id, kind: d.kind, owner: ctx.owner(), deadline: now + HOLD };
		for (let k, v in (d.bind || {}))
			req[k] = v;
		a.inflight[slot] = req;
		if (!save(ctx, a))
			return { answer: API.fail('provider', 'the request could not be recorded, so it was not sent') };
		return { req: req, request: d.request };
	});
	if (step.answer != null)
		return step.answer;
	let req = step.req;
	let res = ctx.http(step.request);
	let unapplied = function(now) {
		return plan.lost ? plan.lost(ctx, null, res, now, req) : null;
	};
	let done = locked(ctx, function() {
		let now = ctx.now();
		let l = load(ctx);
		// The account cannot be read now, or is not there (a logout, or a
		// store that answered nothing): the answer cannot be applied.
		if (l.error)
			return { answer: unapplied(now) || l.error };
		if (l.missing)
			return { answer: unapplied(now) || plan.stale(l.a, res, now, req) };
		let a = l.a;
		if (!own(a, slot, req) || !bound(a, req)) {
			if (own(a, slot, req)) {
				delete a.inflight[slot];
				save(ctx, a);
			}
			return { answer: plan.stale(a, res, now, req) };
		}
		delete a.inflight[slot];
		let answer = plan.apply(a, res, now, req);
		if (save(ctx, a))
			return { answer: answer };
		// Nothing of the answer was kept: give the slot up on the account as
		// it is stored, so the next caller need not wait for the deadline.
		let s = load(ctx);
		if (s.error)
			return { answer: unapplied(now) || API.fail('provider', 'the account could not be saved') };
		if (own(s.a, slot, req)) {
			delete s.a.inflight[slot];
			if (!plan.lost)
				save(ctx, s.a);
		}
		return { answer: plan.lost ? plan.lost(ctx, s.a, res, now, req) :
			API.fail('provider', 'the answer could not be saved; try again') };
	});
	// The lock was refused: nothing of the answer was applied.
	if (done.refused)
		return unapplied(ctx.now()) || done.answer;
	return done.answer;
}

// A change of the account under the lock, without a request: fn(a, now)
// changes `a` and answers; the account is saved when fn says so.
function update(ctx, fn) {
	let r = locked(ctx, function() {
		let l = load(ctx);
		if (l.error)
			return { answer: l.error };
		let out = fn(l.a, ctx.now());
		if (out.write && !save(ctx, l.a))
			return { answer: API.fail('provider', 'the account could not be saved') };
		return { answer: out.answer };
	});
	return r.answer;
}

// Forget the account whole: one delete, under the lock.
function drop(ctx) {
	let r = locked(ctx, function() {
		if (ctx.secrets.delete(KEY) !== true)
			return { answer: API.fail('provider', 'the account could not be removed from the secret store') };
		let done = { ok: true };
		return { answer: done };
	});
	return r.answer;
}

return { KEY, HOLD, fresh, problem, load, save, holds, settle, exchange, update, drop, new_id, token_mark };
