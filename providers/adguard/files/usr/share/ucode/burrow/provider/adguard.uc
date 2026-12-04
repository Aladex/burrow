// SPDX-License-Identifier: MIT
// The AdGuard VPN provider (unofficial; not affiliated with AdGuard Software
// Ltd.): a process tunnel, the open TrustTunnel client on a TUN the core
// owns, reaching a location's endpoint with the account's vpn token and
// short-lived proxy credentials.
//
//   * Sign-in: OAuth device authorization with AdGuard's CLI client id. The
//     user confirms a code in a browser; the page polls while its dialog is
//     open, the daemon (maintain) polls a sign-in whose page was closed. A
//     confirmed code gives an access token (no refresh token is issued);
//     reading the account's license with it completes the sign-in.
//   * Servers: the service's locations, one endpoint each, premium ones as
//     plan tier 1.
//   * Credentials: the vpn token and the proxy password, fetched per account
//     and shared by its instances.
//
// What is kept, and how concurrent callers (the page, the daemon, several
// instances) stay out of each other's way, is in adguard/acct.uc.

'use strict';

const API = require('burrow.provider.adguard.api');
const ACCT = require('burrow.provider.adguard.acct');
const RND = require('burrow.provider.adguard.random');

// The version the measured credential requests carried.
const APP_VERSION = '2.12.0.3';
// Credentials are fetched again when they have less than this left.
const RENEW_MARGIN = 2 * 86400;
// The license is read once a day; a failed read is tried again after this.
const LICENSE_EVERY = 86400;
const LICENSE_RETRY = 900;
// A failed license read that would complete a sign-in is tried again sooner.
const SIGNIN_RETRY = 30;

const fail = API.fail;
function no_random() {
	return API.fail('provider', 'no randomness could be had for the new session\'s identity; ' +
		'the confirmed sign-in is kept and completed at the next poll');
}

function account_call(ctx) {
	return (ctx.instance == null) ? null
		: fail('invalid_input', 'an account-wide call was given the context of instance ' + ctx.instance);
}
function instance_call(ctx) {
	return (type(ctx.instance) == 'string' && length(ctx.instance)) ? null
		: fail('invalid_input', 'this call is about an instance and got an account-wide context');
}

function confirm(p) {
	let d = { user_code: p.user_code, verification_uri: p.verification_uri, expires_at: p.expires_at,
		interval: p.interval };
	if (p.verification_uri_complete != null)
		d.verification_uri_complete = p.verification_uri_complete;
	return { ok: false, next: { step: 'confirm', data: d } };
}

// The sign-in is over for this attempt: the next one starts from scratch.
function end_signin(a) {
	a.auth = { attempt: a.auth.attempt + 1, phase: 'none' };
}

// What a caller whose request no longer counts is told: where the sign-in
// stands now. Signed in by another caller since the request was made (a
// session other than the one there was then): ok.
function signin_state(a, req) {
	if (a.auth.phase != 'none')
		return confirm(a.auth.pending);
	if (type(a.session) == 'object' && req != null && a.session.epoch !== req.since)
		return { ok: true };
	return fail('bad_credentials', 'the sign-in was cancelled or started again; start again');
}

// ── session ──────────────────────────────────────────────────────────────

// A pending code's times were written by the clock as it was then; after
// the clock was set back they can lie further ahead than the service ever
// gave. Brings them back: the next poll at most one wait away (the interval,
// or the longer wait the service asked for), the code's expiry at most its
// lifetime away. True when `p` changed.
function pace(p, now) {
	let changed = false;
	let wait = (type(p.wait) == 'int' && p.wait > p.interval) ? p.wait : p.interval;
	if (p.next_poll_at - now > wait) {
		p.next_poll_at = now + wait;
		changed = true;
	}
	if (type(p.expires_in) == 'int' && p.expires_at - now > p.expires_in) {
		p.expires_at = now + p.expires_in;
		changed = true;
	}
	return changed;
}

function live_pending(a, now) {
	return a.auth.phase == 'redeemed' || (a.auth.phase == 'pending' && now < a.auth.pending.expires_at);
}

function session_status(ctx) {
	if (ctx.instance != null)
		die('session_status is account-wide');
	let l = ACCT.load(ctx);
	if (l.error)
		return { logged_in: false, action: 'login' };
	let a = l.a, now = ctx.now();
	let st = { logged_in: false };
	if (a.auth.phase == 'pending')
		pace(a.auth.pending, now);
	if (live_pending(a, now))
		st.pending_action = 'device_pending';
	if (a.session) {
		st.session_epoch = a.session.epoch;
		st.expires_at = a.session.access_expires_at;
		st.logged_in = now < a.session.access_expires_at;
	}
	if (!st.logged_in && st.pending_action == null)
		st.action = 'login';
	return st;
}

// ── sign-in ──────────────────────────────────────────────────────────────

function start(ctx) {
	return ACCT.exchange(ctx, 'auth', {
		// A new attempt: whatever sign-in was under way is dropped, and a
		// request of it still in flight finds its slot gone. The session is
		// left alone.
		reserve: function(a, now) {
			end_signin(a);
			delete a.inflight.auth;
			return { request: API.device_authorization(), kind: 'start', bind: { attempt: a.auth.attempt } };
		},
		apply: function(a, res, now) {
			let r = API.read_device_authorization(res, now);
			if (r.error)
				return r.error;
			a.auth.phase = 'pending';
			a.auth.pending = r.pending;
			return confirm(r.pending);
		},
		stale: function(a) {
			return fail('provider', 'another sign-in was started or cancelled meanwhile; use the code it shows');
		}
	});
}

// The license read that completes a confirmed sign-in, and the commit.
function commit(ctx) {
	// The new session's identity and, for a first sign-in, the application
	// id: drawn before the license read goes out, so that without randomness
	// nothing is sent and the confirmed sign-in waits for the next poll.
	let ids = null;
	return ACCT.exchange(ctx, 'license', {
		reserve: function(a, now) {
			if (a.auth.phase != 'redeemed')
				return { answer: signin_state(a, null) };
			if (ACCT.holds(ctx, a.inflight.license, now))
				return { answer: confirm(a.auth.pending) };
			let at = a.retry.license_at;
			if (type(at) == 'int' && now < at)
				return { answer: fail((a.retry.license_code == 'rate_limited') ? 'rate_limited' : 'network',
					'the sign-in was confirmed; the account\'s license could not be read yet and is read again shortly',
					{ retry_after: at - now }) };
			ids = { epochs: [ RND.int48(ctx), RND.int48(ctx) ], app_id: (a.app_id == null) ? RND.string(ctx, 21) : null };
			if (ids.epochs[0] == null || ids.epochs[1] == null || (a.app_id == null && ids.app_id == null))
				return { answer: no_random() };
			return { request: API.license(a.auth.redeemed.access_token), kind: 'commit',
				bind: { attempt: a.auth.attempt, since: a.session ? a.session.epoch : -1 } };
		},
		apply: function(a, res, now, req) {
			// The attempt binds the answer to this sign-in; the phase is
			// checked too, so that no answer ever completes a sign-in that
			// holds no confirmed token.
			if (a.auth.phase != 'redeemed')
				return signin_state(a, req);
			if (res.status == 401) {
				end_signin(a);
				return fail('bad_credentials', 'the service did not accept the confirmed sign-in; start again');
			}
			if (API.transient(res)) {
				let e = API.failure(res, 'license');
				let ra = API.retry_after(res) || 0;
				a.retry.license_at = now + ((ra > SIGNIN_RETRY) ? ra : SIGNIN_RETRY);
				a.retry.license_code = e.error.code;
				return e;
			}
			let r = API.read_license(res, now);
			if (r.error) {
				end_signin(a);
				return r.error;
			}
			let why = API.usable(r.license, now);
			if (why != null) {
				end_signin(a);
				return fail('account_inactive', why);
			}
			// One write: the new session, no credentials of the old one, the
			// sign-in over.
			// The session's identity: the kernel's randomness, so that it
			// does not come back after a logout forgot the one before,
			// whatever the clock did meanwhile, nor in another process
			// started in the same millisecond; never the one it replaces.
			let old = a.session;
			let epoch = (old && ids.epochs[0] === old.epoch) ? ids.epochs[1] : ids.epochs[0];
			if ((old && epoch === old.epoch) || (a.app_id == null && ids.app_id == null))
				return no_random();
			a.session = { epoch: epoch, access_token: a.auth.redeemed.access_token,
				access_expires_at: a.auth.redeemed.access_expires_at, vpn_token: r.vpn_token,
				license: r.license, checked_at: now };
			a.cred = null;
			if (a.app_id == null) {
				a.app_id = ids.app_id;
				a.app_id_gen = a.app_id_gen + 1;
			}
			delete a.retry.license_at;
			delete a.retry.license_code;
			end_signin(a);
			return { ok: true };
		},
		stale: function(a, res, now, req) {
			return signin_state(a, req);
		}
	});
}

function poll(ctx) {
	let r = ACCT.exchange(ctx, 'auth', {
		reserve: function(a, now) {
			let au = a.auth;
			if (au.phase == 'none')
				return { answer: fail('bad_credentials', 'no sign-in is in progress; start again') };
			if (au.phase == 'redeemed')
				return { answer: { redeemed: true } };
			let paced = pace(au.pending, now);
			if (now >= au.pending.expires_at) {
				end_signin(a);
				return { write: true, answer: fail('bad_credentials', 'the sign-in code expired; start again') };
			}
			if (ACCT.holds(ctx, a.inflight.auth, now) || now < au.pending.next_poll_at)
				return { write: paced, answer: confirm(au.pending) };
			// One poll per interval, counted from now, whatever the answer.
			au.pending.next_poll_at = now + au.pending.interval;
			delete au.pending.wait;
			return { request: API.token(au.pending.device_code), kind: 'poll',
				bind: { attempt: au.attempt, since: a.session ? a.session.epoch : -1 } };
		},
		apply: function(a, res, now) {
			let au = a.auth;
			if (au.phase != 'pending')
				return signin_state(a, null);
			pace(au.pending, now);
			let t = API.read_token(res, now);
			if (t.token) {
				au.phase = 'redeemed';
				au.redeemed = t.token;
				return { redeemed: true };
			}
			if (t.wait) {
				if (t.slow_down) {
					au.pending.interval += 5;
					au.pending.next_poll_at = now + au.pending.interval;
					delete au.pending.wait;
				}
				return confirm(au.pending);
			}
			if (t.refused) {
				end_signin(a);
				return fail('bad_credentials', t.refused);
			}
			if (t.transient) {
				let ra = API.retry_after(res) || 0;
				au.pending.wait = (ra > au.pending.interval) ? ra : au.pending.interval;
				au.pending.next_poll_at = now + au.pending.wait;
				return t.transient;
			}
			return t.error;
		},
		stale: function(a, res, now, req) {
			return signin_state(a, req);
		},
		// The token was confirmed and could not be kept: it is lost (the
		// service hands a code's token out once), so the sign-in starts over.
		lost: function(ctx, a, res, now, req) {
			let t = API.read_token(res, now);
			if (!t.token)
				return (a == null) ? null : fail('provider', 'the sign-in could not be saved; try again');
			if (a != null && a.auth.attempt === req.attempt) {
				end_signin(a);
				ACCT.save(ctx, a);
			}
			return fail('provider', 'the sign-in was confirmed but could not be saved; start again');
		}
	});
	if (type(r) == 'object' && r.redeemed === true)
		return commit(ctx);
	return r;
}

function cancel(ctx) {
	let r = ACCT.update(ctx, function(a) {
		end_signin(a);
		delete a.inflight.auth;
		return { write: true, answer: fail('not_logged_in', 'the sign-in was cancelled') };
	});
	return r;
}

function resume(ctx) {
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let a = l.a;
	if (a.auth.phase == 'pending')
		pace(a.auth.pending, ctx.now());
	if (!live_pending(a, ctx.now()))
		return fail('bad_credentials', 'no sign-in is in progress; start again');
	return confirm(a.auth.pending);
}

// payload: { step: 'start' | 'poll' | 'resume' | 'cancel' }
function login(ctx, payload) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	if (type(payload) != 'object')
		return fail('invalid_input', 'the login payload must be an object');
	switch (payload.step) {
	case 'start':
		return start(ctx);
	case 'poll':
		return poll(ctx);
	case 'resume':
		return resume(ctx);
	case 'cancel':
		return cancel(ctx);
	}
	return fail('invalid_input', 'unknown sign-in step');
}

// The account is forgotten whole, in one write: the session, the
// credentials, the sign-in and every request's slot. A request still in
// flight finds no slot of its own and changes nothing.
function logout(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	return ACCT.drop(ctx);
}

// ── upkeep ───────────────────────────────────────────────────────────────

// The daily license read: the plan, its expiry, and the vpn token, which the
// service may replace. A replaced token goes into the session; the pair in
// use stays in `cred` until a new one is fetched with it.
function read_license(ctx) {
	return ACCT.exchange(ctx, 'license', {
		reserve: function(a, now) {
			let s = a.session;
			if (s == null)
				return { answer: fail('not_logged_in', 'sign in first') };
			if (now >= s.access_expires_at)
				return { answer: fail('session_expired', 'the sign-in has expired; sign in again (the tunnels keep running)') };
			if (ACCT.holds(ctx, a.inflight.license, now))
				return { answer: fail('busy', 'the account\'s license is being read; try again shortly') };
			let at = a.retry.license_at;
			if (type(at) == 'int' && now < at)
				return { answer: fail((a.retry.license_code == 'rate_limited') ? 'rate_limited' : 'network',
					'the account\'s license could not be read; it is read again shortly', { retry_after: at - now }) };
			return { request: API.license(s.access_token), kind: 'license', bind: { epoch: s.epoch } };
		},
		apply: function(a, res, now) {
			let s = a.session;
			if (res.status == 401) {
				// The access token is refused: the page asks for a sign-in;
				// the data plane needs only the vpn token and keeps it.
				if (s.access_expires_at > now)
					s.access_expires_at = now;
				return fail('session_expired', 'the service no longer accepts the sign-in; sign in again (the tunnels keep running)');
			}
			let r = API.transient(res) ? { error: API.failure(res, 'license') } : API.read_license(res, now);
			if (r.error) {
				let ra = API.retry_after(res) || 0;
				a.retry.license_at = now + ((ra > LICENSE_RETRY) ? ra : LICENSE_RETRY);
				a.retry.license_code = r.error.error.code;
				return r.error;
			}
			s.license = r.license;
			s.vpn_token = r.vpn_token;
			s.checked_at = now;
			delete a.retry.license_at;
			delete a.retry.license_code;
			return { ok: true };
		},
		// The session changed meanwhile (a new sign-in, a logout): its own
		// license is the one that counts.
		stale: function() {
			return { ok: true };
		}
	});
}

// The daemon's tick: a sign-in under way is driven on (pending or
// confirmed, whoever started it), and the license is read once a day. With
// { force: true } the license is read now, whatever the last read was.
function maintain(ctx, opts) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let force = (type(opts) == 'object' && opts.force === true);
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let signin = null;
	if (l.a.auth.phase != 'none') {
		let r = poll(ctx);
		if (type(r) == 'object' && r.ok === false && r.next == null)
			signin = r;
		l = ACCT.load(ctx);
		if (l.error)
			return l.error;
	}
	let a = l.a, now = ctx.now();
	let s = a.session;
	let due = s != null && (force || now - s.checked_at >= LICENSE_EVERY) &&
		(force || !(type(a.retry.license_at) == 'int' && now < a.retry.license_at)) &&
		(force || now < s.access_expires_at);
	if (!due) {
		if (force && s == null)
			return fail('not_logged_in', 'sign in first');
		return signin || { ok: true };
	}
	let r = read_license(ctx);
	if (!force && type(r) == 'object' && r.ok === false && r.error.code == 'busy')
		r = { ok: true };
	return (r.ok === true && signin) ? signin : r;
}

// ── account ──────────────────────────────────────────────────────────────

// The plan, from the license read with the sign-in and once a day since:
// premium when the license has a key (as the extension decides it), tier 1.
// No device count: the service does not count the router's engines.
function account_info(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let s = l.a.session;
	if (s == null)
		return fail('not_logged_in', 'sign in first');
	let premium = s.license.key_present === true;
	let acc = { plan: premium ? 'premium' : 'free', tier: premium ? 1 : 0 };
	if (type(s.license.expires_at) == 'int' && s.license.expires_at > 0)
		acc.expires_at = s.license.expires_at;
	return { ok: true, account: acc };
}

// A vpn token the service refuses ends the session it belongs to, and only
// that one.
function drop_session(ctx, epoch) {
	ACCT.update(ctx, function(a) {
		if (type(a.session) != 'object' || a.session.epoch !== epoch)
			return { write: false };
		a.session = null;
		a.cred = null;
		return { write: true };
	});
	return fail('session_expired', 'the service no longer accepts this account\'s sign-in; sign in again');
}

// ── servers ──────────────────────────────────────────────────────────────

function fetch_servers(ctx) {
	let wrong = account_call(ctx);
	if (wrong)
		return wrong;
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let s = l.a.session;
	if (s == null)
		return fail('not_logged_in', 'sign in to fetch the location list');
	if (l.a.app_id == null)
		return fail('provider', 'the account has no application id; sign in again');
	let res = ctx.http(API.locations(l.a.app_id, s.vpn_token));
	if (res.status == 401)
		return drop_session(ctx, s.epoch);
	let r = API.read_locations(res);
	if (r.error)
		return r.error;
	return { ok: true, servers: r.servers };
}

// ── credentials ──────────────────────────────────────────────────────────

function cred_meta(c) {
	return { expires_at: c.expires_at, refresh_at: c.expires_at - RENEW_MARGIN };
}

function app_version(ctx) {
	let v = (type(ctx.options) == 'object') ? ctx.options.app_version : null;
	return (type(v) == 'string' && match(v, /^[0-9][0-9.]{0,31}$/)) ? v : APP_VERSION;
}

// The account's proxy credentials: fetched when there are none for this
// session and application id, when they have less than two days left, or
// when the core forces it; otherwise what is stored. One fetch per account
// at a time: a caller that finds one in flight is told `busy` (wait and look
// again). The pair is stored whole with the vpn token it was fetched with,
// and its revision is "<session epoch>.<n>": n counts the pairs of the
// session and moves exactly when the pair changes, the epoch is drawn
// anew by every sign-in.
function register_key(ctx, key, prev, opts) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	if (key != null)
		return fail('invalid_input', 'a process tunnel takes no key');
	let force = (type(opts) == 'object' && opts.force === true);
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let a = l.a, now = ctx.now();
	if (a.session == null)
		return fail('not_logged_in', 'sign in first');
	let c = a.cred;
	if (!force && c && c.session_epoch === a.session.epoch && c.app_id_gen === a.app_id_gen &&
	    c.expires_at - now > RENEW_MARGIN)
		return { ok: true, registration: cred_meta(c), changed: false };
	let sent = null;
	return ACCT.exchange(ctx, 'cred', {
		reserve: function(a, now) {
			if (a.session == null)
				return { answer: fail('not_logged_in', 'sign in first') };
			if (a.app_id == null)
				return { answer: fail('provider', 'the account has no application id; sign in again') };
			if (ACCT.holds(ctx, a.inflight.cred, now))
				return { answer: fail('busy', 'the account\'s credentials are being fetched; try again shortly') };
			sent = a.session.vpn_token;
			return { request: API.proxy_credentials(a.app_id, sent, app_version(ctx)), kind: 'cred',
				bind: { epoch: a.session.epoch, app_id_gen: a.app_id_gen } };
		},
		apply: function(a, res, now) {
			if (res.status == 401) {
				a.session = null;
				a.cred = null;
				return fail('session_expired', 'the service no longer accepts this account\'s sign-in; sign in again');
			}
			let r = API.read_credentials(res, now);
			if (r.error)
				return r.error;
			let s = a.session, old = a.cred;
			let changed = !(old && old.session_epoch === s.epoch && old.username === sent && old.password === r.password);
			if (changed)
				s.cred_seq = (s.cred_seq || 0) + 1;
			a.cred = { username: sent, password: r.password,
				revision: changed ? sprintf('%d.%d', s.epoch, s.cred_seq) : old.revision,
				session_epoch: s.epoch, app_id_gen: a.app_id_gen, expires_at: r.expires_at };
			return { ok: true, registration: cred_meta(a.cred), changed: changed };
		},
		// The session or the application id changed meanwhile: these
		// credentials belong to neither; the caller looks again.
		stale: function() {
			return fail('busy', 'the account changed while its credentials were fetched; try again');
		}
	});
}

// Nothing is held at the service per instance: the credentials are the
// account's.
function unregister_key(ctx, registration) {
	return instance_call(ctx) || { ok: true };
}

function credentials(ctx) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	let l = ACCT.load(ctx);
	if (l.error)
		return l.error;
	let s = l.a.session, c = l.a.cred;
	if (s == null)
		return fail('not_logged_in', 'sign in first');
	if (c == null || c.session_epoch !== s.epoch)
		return fail('provider', 'no credentials for this sign-in yet');
	return { ok: true, credentials: { username: c.username, password: c.password, revision: c.revision } };
}

// ── tunnel ───────────────────────────────────────────────────────────────

function tunnel(ctx, server, hop_mode, entry) {
	let wrong = instance_call(ctx);
	if (wrong)
		return wrong;
	if (hop_mode != 'standard')
		return fail('invalid_input', 'unknown hop mode ' + hop_mode);
	if (type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return fail('invalid_input', 'the server does not carry hop mode ' + hop_mode);
	if (entry != null)
		return fail('invalid_input', 'hop mode standard takes no entry server');
	let e = (type(server.endpoints) == 'array') ? server.endpoints[0] : null;
	if (type(e) != 'object')
		return fail('invalid_input', 'the server lists no endpoint');
	let o = (type(ctx.options) == 'object') ? ctx.options : {};
	return { ok: true, tunnel: { endpoint_host: e.host, endpoint_port: e.port, server_name: e.server_name,
		options: { upstream_protocol: (o.protocol == 'http3') ? 'http3' : 'http2',
			post_quantum: (o.post_quantum === false) ? false : true } } };
}

return {
	contract_version: 2,
	id: 'adguard',
	name: 'AdGuard VPN',
	capabilities: {
		login: 'device_code',
		tunnel: { kind: 'process', engine: 'trusttunnel' },
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
		ipv6: 'none',
		dns: [ { id: 'adguard', v4: [ '94.140.14.14', '94.140.15.15' ] },
		       { id: 'adguard_unfiltered', v4: [ '94.140.14.140', '94.140.14.141' ] } ],
		device_limit: null,
		servers_need_login: true,
		servers_scope: 'provider',
		tiered: true,
		features: [ 'free' ],
		options: [
			{ name: 'protocol', scope: 'instance', type: 'enum', values: [ 'http2', 'http3' ], default: 'http2' },
			{ name: 'post_quantum', scope: 'instance', type: 'bool', default: true },
			{ name: 'app_version', scope: 'account', type: 'string', default: APP_VERSION,
			  pattern: /^[0-9][0-9.]{0,31}$/ }
		]
	},
	session_status, login, logout, maintain, account_info,
	fetch_servers, register_key, unregister_key, credentials, tunnel
};
