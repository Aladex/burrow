#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider transport, persisted rate limiting, token session and account
// card, against the scripted service and the production secret store.

'use strict';

import { readfile, writefile, unlink, popen } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const A = require('burrow.provider.airvpn');
const CTX = require('burrow.ctx');
const COMMON = require('burrow.common');
let API = null, ACCOUNT = null;
try { API = require('burrow.provider.airvpn.api'); } catch (e) {}
try { ACCOUNT = require('burrow.provider.airvpn.account'); } catch (e) {}

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function invoke(fn) {
	try { return fn(); } catch (e) { return { threw: '' + e }; }
}
function env(opts) {
	let holder = {}, t0 = time();
	let world = W.make({ now: function() { return holder.b ? holder.b.journal.now : t0; } }, opts);
	holder.b = CTXD.make({ provider: 'airvpn', capabilities: A.capabilities,
		settings: function(i) { return { name: i, hop_mode: 'standard' }; },
		options: { device: 'D1', device_made: '', entry: '1', port: '1637' }, now: t0,
		respond: function(req) { return world.respond(req); } });
	return { b: holder.b, world: world, j: holder.b.journal, t0: t0 };
}
function session(e, extra) {
	e.j.secrets.token = W.KEY;
	e.j.secrets.login = 'fixture-user';
	e.j.secrets.expires_at = e.t0 + 30 * 86400;
	e.j.secrets.checked_at = e.t0;
	for (let k, v in (extra || {}))
		e.j.secrets[k] = v;
}
function signed(opts) {
	let e = env(opts);
	let r = A.login(e.b.account(), { token: W.KEY });
	ok('(setup) sign-in succeeds', r.ok === true, r);
	return e;
}
function get(ctx, service, params, key, opts) {
	return invoke(() => API.get(ctx, service, params, key, opts));
}
function post(ctx, service, params, key) {
	return invoke(() => API.post(ctx, service, params, key));
}
function no_key_outside_header(e) {
	for (let r in e.j.requests)
		if (index(r.url, W.KEY) >= 0 || index(r.form_body || '', W.KEY) >= 0 || index(r.body || '', W.KEY) >= 0)
			return false;
	return index(join('\n', e.j.logs), W.KEY) < 0;
}

// ── transport ────────────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let r = get(e.b.account(), 'userinfo', {}, W.KEY);
	let q = e.j.requests[0];
	ok('GET userinfo succeeds through the transport', r.ok === true && type(r.json) == 'object', r);
	ok('its URL carries only the format, and the key only the API-KEY header', q != null &&
		q.method == 'GET' && q.url == W.BASE + '/userinfo/?format=json' && q.headers['API-KEY'] == W.KEY &&
		q.form == null && q.body == null && index(q.url, W.KEY) < 0, q);
	ok('userinfo has a ten-second timeout', q != null && q.timeout == 10, q);

	e = env();
	r = get(e.b.account(), 'status', {}, null);
	q = e.j.requests[0];
	ok('the public status is a keyless GET with a fifteen-second timeout', r.ok === true && q != null &&
		q.method == 'GET' && q.timeout == 15 && q.headers['API-KEY'] == null && no_key_outside_header(e), q);
	e = env();
	session(e);
	get(e.b.account(), 'generator', { device: 'Default' }, W.KEY);
	q = e.j.requests[0];
	ok('the generator timeout is fifteen seconds', q != null && q.timeout == 15, q);
	e = env();
	session(e);
	get(e.b.account(), 'devices', {}, W.KEY);
	q = e.j.requests[0];
	ok('the device list timeout is ten seconds', q != null && q.timeout == 10, q);

	for (let action in [ 'add', 'modify', 'delete' ]) {
		e = env();
		session(e);
		let params = { action: action, id: 'D2' };
		if (action == 'modify')
			params.name = 'renamed';
		r = post(e.b.account(), 'devices', params, W.KEY);
		q = e.j.requests[0];
		ok(action + ' is POST form with format=json and the key only in its header', r.ok === true && q != null &&
			q.method == 'POST' && q.url == W.BASE + '/devices/' && q.timeout == 15 &&
			q.form.format == 'json' && q.form.action == action && q.form.id == 'D2' &&
			(action != 'modify' || q.form.name == 'renamed') && q.headers['API-KEY'] == W.KEY &&
			no_key_outside_header(e), q);
	}
}
{
	let e = env();
	session(e);
	e.j.secrets.cooldown_until = e.t0 + 600;
	let r = get(e.b.account(), 'status', {}, null);
	ok('a keyless public-status request still honors the account cooldown', r.ok === false &&
		r.error.code == 'rate_limited' && r.error.retry_after == 600 && length(e.j.requests) == 0, r);
}

// ── response classification ──────────────────────────────────────────────
{
	let rows = [
		[ 'network_down', null, 'network', null ],
		[ 'server_error', null, 'network', null ],
		[ 'rate_limited', null, 'rate_limited', 120 ]
	];
	for (let row in rows) {
		let e = env();
		session(e);
		e.world.scenario = row[0];
		let r = get(e.b.account(), 'userinfo', {}, W.KEY);
		ok(row[0] + ' maps to ' + row[2], r.ok === false && r.error.code == row[2] &&
			(row[3] == null || r.error.retry_after == row[3]), r);
	}
	let e = env();
	session(e);
	e.world.error = 'NoT AuThOrIzEd';
	let r = get(e.b.account(), 'userinfo', {}, W.KEY, { login: true });
	ok('authoriz in any case is bad credentials during sign-in', r.ok === false && r.error.code == 'bad_credentials', r);
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('and an expired session anywhere else', r.ok === false && r.error.code == 'session_expired', r);
	session(e);
	e.world.error = null;
	e.world.result = 'No user';
	r = get(e.b.account(), 'generator', {}, W.KEY);
	ok('a non-ok result is an error, with No user meaning an expired session', r.ok === false &&
		r.error.code == 'session_expired', r);
	e.world.result = 'something unexpected';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('any other non-ok result is a provider error', r.ok === false && r.error.code == 'provider', r);
	session(e);
	e.world.result = null;
	e.world.error = 'Too many requests';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('a rate-limit body is rate_limited for ten minutes', r.ok === false && r.error.code == 'rate_limited' &&
		r.error.retry_after == 600 && e.j.secrets.cooldown_until == e.t0 + 600, r);
	delete e.j.secrets.cooldown_until;
	e.world.error = 'Device not found';
	r = get(e.b.account(), 'devices', {}, W.KEY);
	ok('not found is a distinct internal answer', r.not_found === true, r);
	e.world.error = 'bad ' + W.KEY + '\nvalue';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('provider text is single-line, bounded and redacted', r.ok === false && r.error.code == 'provider' &&
		index(r.error.message, W.KEY) < 0 && index(r.error.message, '\n') < 0 && length(r.error.message) <= 200 &&
		no_key_outside_header(e), r);
	// A WireGuard key is 43 base64 characters and a padding '='.
	let key_shaped = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=', long = sprintf('%0201d', 0);
	e.world.error = 'refused ' + key_shaped + ' and ' + key_shaped;
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('a WireGuard key quoted in a service error is redacted like the API key', r.ok === false &&
		r.error.code == 'provider' && r.error.message == 'refused [redacted] and [redacted]', r);
	e.world.error = long + ' kept';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('text which is no key is left alone by that redaction', r.ok === false && r.error.code == 'provider' &&
		length(r.error.message) == 200 && index(r.error.message, '[redacted]') < 0, r);
	e.world.respond = function(req) { return { status: 400, body: { error: 'bad request' } }; };
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('an ordinary HTTP error is a provider error', r.ok === false && r.error.code == 'provider', r);
}
{
	let prefix = sprintf('%0201d', 0), e = env();
	session(e);
	e.world.error = prefix + ' Too many requests';
	let r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('classification sees a rate-limit phrase after a 201-character prefix', r.ok === false &&
		r.error.code == 'rate_limited' && e.j.secrets.cooldown_until == e.t0 + 600 &&
		length(r.error.message) <= 200, r);
	e = env();
	session(e);
	e.world.error = prefix + ' Not authorized';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('classification sees authorization refusal after a long prefix and expires the stored key', r.ok === false &&
		r.error.code == 'session_expired' && e.j.secrets.token == null && length(r.error.message) <= 200, r);
	e = env();
	e.world.error = prefix + ' Not authorized';
	r = A.login(e.b.account(), { token: W.KEY });
	ok('the same long refusal during fresh sign-in stays bad_credentials and stores nothing', r.ok === false &&
		r.error.code == 'bad_credentials' && e.j.secrets.token == null, r);
	e = env();
	session(e);
	e.world.error = prefix + ' Device not found';
	r = get(e.b.account(), 'devices', {}, W.KEY);
	ok('classification sees not found after a long prefix', r.not_found === true, r);
}

// ── cooldown, including normalization and failed writes ──────────────────
{
	let e = env();
	session(e);
	e.world.scenario = 'rate_limited';
	let r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('429 persists Retry-After and answers rate_limited', r.ok === false && r.error.code == 'rate_limited' &&
		r.error.retry_after == 120 && e.j.secrets.cooldown_until == e.t0 + 120, r);
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('a fresh context is refused without another request', r.ok === false && r.error.code == 'rate_limited' &&
		length(e.j.requests) == 1, r);
	e.b.advance(60);
	r = invoke(() => A.maintain(e.b.account(), { force: true }));
	ok('force cannot bypass the cooldown', r.ok === false && r.error.code == 'rate_limited' &&
		r.error.retry_after == 60 && length(e.j.requests) == 1, r);
	r = invoke(() => API.remember_limit(e.b.account(), 30));
	ok('a later shorter answer does not shorten the stored cooldown', e.j.secrets.cooldown_until == e.t0 + 120,
		{ result: r, until: e.j.secrets.cooldown_until });
	e.b.advance(60);
	e.world.scenario = 'ok';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('the request goes through when the cooldown ends', r.ok === true && length(e.j.requests) == 2, r);
}
for (let bad in [ 'future', 'garbage' ]) {
	let e = env();
	session(e);
	e.j.secrets.cooldown_until = (bad == 'future') ? e.t0 + 2 * 86400 : 'not an epoch';
	let writes = 0, ctx = e.b.account(), inner = ctx.secrets;
	ctx.secrets = { get: (k) => inner.get(k), delete: (k) => inner.delete(k),
		set: function(k, v) { if (k == 'cooldown_until') writes++; return inner.set(k, v); } };
	let r = get(ctx, 'userinfo', {}, W.KEY);
	ok(bad + ' cooldown is normalized once to ten minutes', r.ok === false && r.error.code == 'rate_limited' &&
		r.error.retry_after == 600 && e.j.secrets.cooldown_until == e.t0 + 600 && writes == 1 &&
		length(e.j.requests) == 0, { result: r, writes: writes, until: e.j.secrets.cooldown_until });
	e.b.advance(599);
	get(ctx, 'userinfo', {}, W.KEY);
	ok('and stays normalized on later refusals', writes == 1 && length(e.j.requests) == 0, writes);
	e.b.advance(1);
	r = get(ctx, 'userinfo', {}, W.KEY);
	ok('requests really resume after those ten minutes', r.ok === true && length(e.j.requests) == 1, r);
}
{
	let e = env();
	session(e);
	e.world.scenario = 'rate_limited';
	let ctx = e.b.account(), inner = ctx.secrets;
	ctx.secrets = { get: (k) => inner.get(k), delete: (k) => inner.delete(k),
		set: function(k, v) { return (k == 'cooldown_until') ? false : inner.set(k, v); } };
	let r = get(ctx, 'userinfo', {}, W.KEY);
	ok('a failed cooldown write still answers rate_limited for this call', r.ok === false &&
		r.error.code == 'rate_limited' && r.error.retry_after == 120 && length(e.j.requests) == 1, r);
}
{
	function held_case(kind) {
		let state = getenv('BURROW_STATE_DIR'), run = getenv('BURROW_RUN_DIR');
		unlink(state + '/accounts/airvpn1.json');
		let ctx = CTX.make({ provider: 'airvpn', scope: { kind: 'account', id: 'airvpn1' },
			options: {}, api_tunnel: false });
		ctx.secrets.set('token', W.KEY);
		if (kind == 'normalization')
			ctx.secrets.set('cooldown_until', 'garbage');
		let calls = 0;
		ctx.http = function(req) {
			calls++;
			return (kind == '429') ? { status: 429, headers: { 'retry-after': '120' }, body: '', json: null } :
				{ status: 200, headers: {}, body: { result: 'ok' }, json: { result: 'ok' } };
		};
		let held = COMMON.acquire_lock(run + '/burrow_acct_airvpn1.cooldown.lock', 5);
		let start = time(), r = API.get(ctx, 'userinfo', {}, W.KEY), elapsed = time() - start;
		COMMON.release_lock(held);
		let stored = ctx.secrets.get('cooldown_until');
		unlink(state + '/accounts/airvpn1.json');
		return { held: held != null, result: r, elapsed: elapsed, calls: calls, stored: stored };
	}
	let r = held_case('429');
	ok('a held cooldown lock delays a 429 answer by only a few seconds', r.held && r.elapsed <= 8 &&
		r.result.ok === false && r.result.error.code == 'rate_limited' && r.result.error.retry_after == 120 &&
		r.calls == 1 && r.stored == null, r);
	r = held_case('normalization');
	ok('a held lock during normalization is fail-closed within the same bound', r.held && r.elapsed <= 8 &&
		r.result.ok === false && r.result.error.code == 'rate_limited' && r.calls == 0 && r.stored == 'garbage', r);
}
{
	let e = env();
	e.j.secrets.cooldown_until = e.t0 + 2 * 86400;
	let r = A.login(e.b.account(), { token: W.KEY });
	ok('a fresh sign-in makes one attempt without consulting an old cooldown', r.ok === true && length(e.j.requests) == 1, r);
}
{
	let e = env();
	e.world.scenario = 'rate_limited';
	let r = A.login(e.b.account(), { token: W.KEY });
	ok('a fresh sign-in answered 429 makes one attempt and stores no cooldown', r.ok === false &&
		r.error.code == 'rate_limited' && length(e.j.requests) == 1 && e.j.secrets.cooldown_until == null &&
		e.j.secrets.token == null, r);
	r = A.login(e.b.account(), { token: W.KEY });
	ok('a later fresh attempt is not suppressed by process-local state', r.ok === false &&
		r.error.code == 'rate_limited' && length(e.j.requests) == 2 && e.j.secrets.cooldown_until == null, r);
}

// ── sign-in, local status and maintenance ────────────────────────────────
for (let token in [ 'short', 'has spaces 0000000', 'a\nb0000000000000', sprintf('%0129d', 1) ]) {
	let e = env();
	let r = A.login(e.b.account(), { token: token });
	ok('a malformed token is refused without a request', r.ok === false && r.error.code == 'bad_credentials' &&
		length(e.j.requests) == 0 && e.j.secrets.token == null, r);
}
{
	let e = env();
	let r = A.login(e.b.account(), { token: W.OTHER_KEY });
	ok('a well-formed but refused key is bad_credentials', r.ok === false && r.error.code == 'bad_credentials' &&
		e.j.secrets.token == null && length(e.j.requests) == 1, r);
	r = A.login(e.b.account(), { token: W.KEY });
	ok('a good key is verified and stored with the account facts', r.ok === true && e.j.secrets.token == W.KEY &&
		e.j.secrets.login == 'fixture-user' && e.j.secrets.expires_at == e.world.user_expiry &&
		e.j.secrets.checked_at == e.t0, { result: r, secrets: e.j.secrets });
	ok('sign-in runs under the session lock', index(e.j.locks, 'session') >= 0, e.j.locks);
	let before = length(e.j.requests), st = A.session_status(e.b.account());
	ok('session_status is local and reports the account', st.logged_in === true && st.account == 'fixture-user' &&
		st.expires_at == e.world.user_expiry && length(e.j.requests) == before, st);
	e.b.advance(31 * 86400);
	st = A.session_status(e.b.account());
	ok('paid time in the past is account_expired, not a transport failure', st.logged_in === false &&
		st.action == 'account_expired' && length(e.j.requests) == before, st);
}
{
	let e = env();
	let r = invoke(() => A.maintain(e.b.account(), {}));
	ok('maintenance without a session is a cheap no-op', r.ok === true && length(e.j.requests) == 0, r);
	r = invoke(() => A.maintain(e.b.account(), { force: true }));
	ok('forced maintenance without a session is not_logged_in', r.ok === false && r.error.code == 'not_logged_in' &&
		length(e.j.requests) == 0, r);
}
{
	let e = signed();
	let before = length(e.j.requests);
	let r = invoke(() => A.maintain(e.b.account(), {}));
	ok('maintenance is cheap before six hours', r.ok === true && length(e.j.requests) == before, r);
	e.b.advance(6 * 3600 - 1);
	r = invoke(() => A.maintain(e.b.account(), {}));
	ok('and still cheap one second before it is due', r.ok === true && length(e.j.requests) == before, r);
	e.b.advance(1);
	r = invoke(() => A.maintain(e.b.account(), {}));
	ok('the six-hour check reads userinfo and stamps the clock', r.ok === true && length(e.j.requests) == before + 1 &&
		e.j.secrets.checked_at == e.t0 + 6 * 3600, r);
	before = length(e.j.requests);
	r = invoke(() => A.maintain(e.b.account(), { force: true }));
	ok('force reads userinfo immediately', r.ok === true && length(e.j.requests) == before + 1, r);
	e.world.scenario = 'network_down';
	r = invoke(() => A.maintain(e.b.account(), { force: true }));
	ok('transport trouble leaves the session alone', r.ok === false && r.error.code == 'network' &&
		e.j.secrets.token == W.KEY, r);
	e.world.scenario = 'session_expired';
	r = invoke(() => A.maintain(e.b.account(), { force: true }));
	ok('a refused stored key ends the session', r.ok === false && r.error.code == 'session_expired' &&
		e.j.secrets.token == null && A.session_status(e.b.account()).logged_in === false, r);
}

// ── account card and logout ──────────────────────────────────────────────
{
	let e = signed();
	e.world.scenario = 'session_expired';
	let r = invoke(() => A.account_info(e.b.account()));
	ok('account_info drops a refused current key before answering session_expired', r.ok === false &&
		r.error.code == 'session_expired' && e.j.secrets.token == null &&
		A.session_status(e.b.account()).logged_in === false && index(e.j.locks, 'session') >= 0, r);
	e = signed();
	e.world.scenario = 'network_down';
	r = invoke(() => A.account_info(e.b.account()));
	ok('account_info network trouble preserves the session', r.ok === false && r.error.code == 'network' &&
		e.j.secrets.token == W.KEY, r);
	e = env();
	session(e);
	e.world.scenario = 'session_expired';
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('the transport helper drops a refused current key under the session lock', r.ok === false &&
		r.error.code == 'session_expired' && e.j.secrets.token == null && index(e.j.locks, 'session') >= 0, r);
	e = env();
	session(e);
	e.world.scenario = 'session_expired';
	let respond = e.world.respond;
	e.world.respond = function(req) {
		let answer = respond(req);
		e.j.secrets.token = W.OTHER_KEY;
		return answer;
	};
	r = get(e.b.account(), 'userinfo', {}, W.KEY);
	ok('a concurrently replaced session survives an old key refusal', r.ok === false && r.error.code == 'busy' &&
		e.j.secrets.token == W.OTHER_KEY, r);
}
{
	let e = signed();
	push(e.world.devices, { id: 'old', name: 'deleted phone', status: 'deleted' });
	let r = invoke(() => A.account_info(e.b.account()));
	ok('account_info reports plan, paid time and live sessions', r.ok === true &&
		r.account.name == 'fixture-user' && r.account.plan == 'Premium' && r.account.expires_at == e.world.user_expiry &&
		r.account.session_count == '2 of 5', r);
	ok('foreign devices count, deleted ones do not', r.ok === true && r.account.devices_used == 4 &&
		r.account.devices_max == 10, r.account);
	e.world.devices_error = { status: 503, body: 'unavailable' };
	r = invoke(() => A.account_info(e.b.account()));
	ok('a device-list failure leaves the account without device counts', r.ok === true &&
		r.account.name == 'fixture-user' && r.account.devices_used == null && r.account.devices_max == null, r);
	e.world.premium = false;
	e.world.devices_error = null;
	r = invoke(() => A.account_info(e.b.account()));
	ok('a non-premium account is Free', r.ok === true && r.account.plan == 'Free', r.account);
}
{
	let e = signed();
	e.j.registrations.main = { provider: 'airvpn', account: 'airvpn1', registration: { id: 'D1' } };
	let devices = sprintf('%J', e.world.devices), before = length(e.j.requests);
	e.j.secrets.cooldown_until = e.t0 + 600;
	let r = A.logout(e.b.account());
	ok('logout clears the account secrets, including the cooldown', r.ok === true && length(keys(e.j.secrets)) == 0 &&
		e.j.secrets.cooldown_until == null,
		{ result: r, secrets: e.j.secrets });
	ok('logout is local and leaves devices and core registrations untouched', length(e.j.requests) == before &&
		sprintf('%J', e.world.devices) == devices && e.b.account().account_registrations()[0].id == 'D1', e.j.registrations);
	e.j.secrets.cooldown_until = e.t0 + 2 * 86400;
	r = A.login(e.b.account(), { token: W.KEY });
	ok('after logout a fresh sign-in starts without the old cooldown', r.ok === true && length(e.j.requests) == before + 1, r);
}

// ── bounded request volume after a limit ─────────────────────────────────
{
	let total = 0;
	for (let account in [ 'one', 'two' ]) {
		let e = env();
		session(e);
		e.world.scenario = 'rate_limited';
		invoke(() => A.maintain(e.b.account(), { force: true }));
		for (let i = 0; i < 11; i++)
			get(e.b.instance('due' + i), 'userinfo', {}, W.KEY);
		for (let tab = 0; tab < 2; tab++)
			for (let step = 0; step < 60; step++) {
				e.b.advance(10);
				invoke(() => A.account_info(e.b.account()));
			}
		total += length(e.j.requests);
	}
	ok('sequential callers: two accounts, eleven due calls and two tab loops of ten simulated minutes each stay below 150 requests',
		total > 0 && total < 150, total);
}

// ── real processes and the production store ──────────────────────────────
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const HELPER = HERE + '/helpers/cooldown-process.uc';
function process(mode, now, status, retry) {
	let out = RUN + '/airvpn-cooldown-' + mode + '-' + now + '.json';
	unlink(out);
	let defs = sprintf('-D mode=%s -D now=%d -D status=%d -D retry=%d -D out=%s', mode, now, status, retry, out);
	let cmd = (getenv('UCODE') || 'ucode') + " -L '" + ROOT + "/providers/airvpn/files/usr/share/ucode/*.uc' " +
		(getenv('PVT_UCODE_L') || '') + ' ' + defs + ' -S ' + HELPER;
	let p = popen(cmd + ' 2>&1', 'r'), text = p ? p.read('all') : '';
	if (p)
		p.close();
	let raw = readfile(out), answer = null;
	try { answer = json(raw); } catch (e) {}
	// The answer names the stored key, as the check needs it to: it does not
	// stay in the run directory.
	unlink(out);
	return { answer: answer, raw: raw, output: text };
}
if (API != null && type(A.maintain) == 'function') {
	unlink(STATE + '/accounts/airvpn1.json');
	let t0 = time();
	let r = process('seed', t0, 429, 120);
	ok('the first production process persists a 429 cooldown without the key in argv', r.answer != null &&
		r.answer.result.error.code == 'rate_limited' && r.answer.calls == 1 && r.answer.cooldown_until == t0 + 120 &&
		index(r.answer.argv, W.KEY) < 0, r);
	r = process('call', t0 + 60, 0, 120);
	ok('a second production process is refused without a request', r.answer != null &&
		r.answer.result.error.code == 'rate_limited' && r.answer.result.error.retry_after == 60 && r.answer.calls == 0, r);
	r = process('call', t0 + 60, 0, 120);
	ok('a restarted process still reads the same persisted cooldown', r.answer != null &&
		r.answer.result.error.code == 'rate_limited' && r.answer.calls == 0, r);
	r = process('force', t0 + 60, 0, 120);
	ok('force in another process cannot bypass it either', r.answer != null &&
		r.answer.result.error.code == 'rate_limited' && r.answer.calls == 0, r);
	r = process('call', t0 + 120, 200, 120);
	ok('a production process sends again when it expires', r.answer != null && r.answer.result.ok === true &&
		r.answer.calls == 1, r);
	unlink(STATE + '/accounts/airvpn1.json');
} else {
	ok('production cooldown processes are available', false);
}
for (let f in [ 'curl-response', 'curl-response.headers', 'curl-calls', 'curl-argv', 'curl-config', 'curl-body' ])
	unlink(RUN + '/' + f);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN API TESTS PASSED');
exit(fails ? 1 : 0);
