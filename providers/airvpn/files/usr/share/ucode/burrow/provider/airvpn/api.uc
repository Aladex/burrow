// SPDX-License-Identifier: MIT
// Transport through ctx.http. The API key travels only in the API-KEY header;
// persisted rate limiting applies to every authenticated service call.

'use strict';

const C = require('burrow.contract');
const CTX = require('burrow.ctx');
const SHAPES = require('burrow.provider.airvpn.shapes');

const HOST = 'airvpn.org';
const BASE = 'https://' + HOST + '/api';
const KEY_RE = /^[A-Za-z0-9]{16,128}$/;
const TIMEOUTS = { devices: 10, status: 15, generator: 15, userinfo: 10 };
const WRITE_TIMEOUT = 15;
const DEFAULT_COOLDOWN = 600;
const MAX_COOLDOWN = 3600;
const LOCK_AGE = 5;
const LOCK_WAIT_MS = 2000;
const SESSION_LOCK_AGE = 90;
const ACCOUNT_KEYS = [ 'token', 'login', 'expires_at', 'checked_at' ];

function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

function fail(code, message, retry_after) {
	let e = { code: code, message: message };
	if (type(retry_after) == 'int' && retry_after > 0)
		e.retry_after = retry_after;
	return { ok: false, error: e };
}

function session(ctx) {
	let key = ctx.secrets.get('token');
	return (plain(key) && match(key, KEY_RE)) ? key : null;
}

function retry_after(res) {
	let v = (type(res.headers) == 'object') ? res.headers['retry-after'] : null;
	return (plain(v) && match(v, /^[0-9]{1,6}$/) && int(v) > 0) ? int(v) : null;
}

// A WireGuard key is 43 base64 characters and a padding '='. A service's
// error text may quote one back which no store knows, so it goes the way of
// the API key.
function redact_keys(text) {
	return replace(text, /[A-Za-z0-9+\/]{43}=/g, '[redacted]');
}

function clean_text(v, key) {
	let text = (type(v) == 'string') ? v : sprintf('%J', v);
	if (plain(key) && length(key) >= 4)
		text = join('[redacted]', split(text, key));
	text = redact_keys(text);
	text = join(' ', split(text, chr(0)));
	text = replace(text, /[\r\n\t]+/g, ' ');
	return text;
}

function shown(text) {
	return substr(text, 0, 200);
}

function limit_text(text) {
	return match(lc(text), /rate[ -]?limit|too many requests|request limit|limit exceeded/) != null;
}

// The wait belongs to the context, not to lock()'s legacy-age argument. Make
// a short-wait context over the same scope; the callback still uses the
// caller's secrets, including an in-memory test store.
function short_lock(ctx, fn) {
	let scope = (ctx.account != null) ? { kind: 'account', id: ctx.account } : ctx.provider;
	let locked = CTX.make({ provider: ctx.provider, scope: scope, options: {}, api_tunnel: false,
		now: ctx.now, lock_wait_ms: LOCK_WAIT_MS });
	return locked.lock('cooldown', LOCK_AGE, fn);
}

// Invalidate only the key the service refused. A session replaced while the
// answer was in flight is not the same session and must survive.
function drop_refused(ctx, key) {
	if (!plain(key) || !length(key))
		return 'changed';
	let outcome = 'failed';
	ctx.lock('session', SESSION_LOCK_AGE, function() {
		if (session(ctx) != key) {
			outcome = 'changed';
			return;
		}
		let ok = true;
		for (let k in ACCOUNT_KEYS)
			if (!ctx.secrets.delete(k))
				ok = false;
		outcome = ok ? 'ok' : 'failed';
	});
	return outcome;
}

// Merge a newly observed limit without ever shortening an existing one. An
// unreadable value or one implausibly far ahead is normalized to ten minutes.
function remember_limit(ctx, after) {
	after = (type(after) == 'int' && after > 0 && after <= MAX_COOLDOWN) ? after : DEFAULT_COOLDOWN;
	return short_lock(ctx, function() {
		let now = ctx.now(), stored = ctx.secrets.get('cooldown_until'), until;
		if (stored == null)
			until = now + after;
		else if (type(stored) == 'int' && stored > now + MAX_COOLDOWN)
			until = now + DEFAULT_COOLDOWN;
		else if (type(stored) != 'int')
			until = now + DEFAULT_COOLDOWN;
		else
			until = (stored > now + after) ? stored : now + after;
		return ctx.secrets.set('cooldown_until', until);
	});
}

// Refuse before any request when the persisted store says to wait. Fresh
// sign-in has no stored key yet, so it gets exactly one attempt instead.
function before(ctx) {
	if (!session(ctx))
		return null;
	let raw = ctx.secrets.get('cooldown_until'), now = ctx.now();
	if (raw != null && (type(raw) != 'int' || raw > now + MAX_COOLDOWN)) {
		if (remember_limit(ctx, DEFAULT_COOLDOWN) !== true)
			return fail('rate_limited', 'the request cooldown could not be read safely; try again in 600 seconds',
				DEFAULT_COOLDOWN);
		raw = ctx.secrets.get('cooldown_until');
	}
	if (type(raw) == 'int' && now < raw)
		return fail('rate_limited', 'the service is rate limiting requests; wait before trying again', raw - now);
	return null;
}

function classify_error(ctx, value, key, opts) {
	opts = opts || {};
	// Classification needs the complete sanitized text. Only the message shown
	// to the user is bounded, so a long diagnostic prefix cannot hide its class.
	let text = clean_text(value, key), lower = lc(text);
	if (index(lower, 'authoriz') >= 0 || lower == 'no user') {
		if (opts.login)
			return fail('bad_credentials', shown(text));
		let dropped = drop_refused(ctx, key);
		if (dropped == 'changed')
			return fail('busy', 'the session changed while it was being checked; try again');
		if (dropped != 'ok')
			return fail('provider', 'the API key was refused and the stored session could not be removed');
		return fail('session_expired', shown(text));
	}
	if (limit_text(lower)) {
		if (session(ctx))
			remember_limit(ctx, DEFAULT_COOLDOWN);
		return fail('rate_limited', shown(text), DEFAULT_COOLDOWN);
	}
	if (index(lower, 'not found') >= 0)
		return { not_found: true };
	return fail('provider', length(text) ? shown(text) : 'the service returned an error');
}

function form_of(params, opts) {
	let out = {};
	if (type(opts) != 'object' || opts.format_last !== true)
		out.format = 'json';
	if (type(params) == 'object')
		for (let k, v in params)
			if (k != 'key')
				out[k] = '' + v;
	if (type(opts) == 'object' && opts.format_last === true)
		out.format = 'json';
	return out;
}

function request(ctx, method, service, params, key, opts) {
	let refused = before(ctx);
	if (refused)
		return refused;
	if (!match(service, /^[a-z][a-z0-9_]{0,31}$/))
		return fail('invalid_input', 'not a service name');
	let form = form_of(params, opts), req = { method: method, headers: { Accept: 'application/json' },
		timeout: (method == 'POST') ? WRITE_TIMEOUT : (TIMEOUTS[service] || 15) };
	req.url = BASE + '/' + service + '/';
	if (method == 'POST')
		req.form = form;
	else
		req.url += '?' + C.encode_form(form);
	if (plain(key) && length(key))
		req.headers['API-KEY'] = key;
	let res = ctx.http(req);
	if (type(res) != 'object')
		res = { status: 0, headers: {}, body: '', json: null, error: 'no response' };
	if (res.status == 0)
		return fail('network', 'the service request failed: ' + (res.error || 'no response'));
	if (res.status == 429) {
		let after = retry_after(res) || DEFAULT_COOLDOWN;
		if (session(ctx))
			remember_limit(ctx, after);
		return fail('rate_limited', 'the service is rate limiting requests (HTTP 429); wait before trying again', after);
	}
	if (res.status >= 500)
		return fail('network', 'the service answered HTTP ' + res.status);
	let j = (type(res.json) == 'object') ? res.json : null;
	if (res.status == 200 && j != null) {
		if (j.error != null)
			return classify_error(ctx, j.error, key, opts);
		if (j.result != null && j.result != 'ok')
			return classify_error(ctx, j.result, key, opts);
	}
	if (res.status != 200) {
		let text = (j != null && j.error != null) ? j.error : ((res.body != null) ? res.body : res.status);
		return fail('provider', shown(clean_text(text, key)));
	}
	return { ok: true, json: j, response: res };
}

function get(ctx, service, params, key, opts) {
	return request(ctx, 'GET', service, params, key, opts);
}

// A device action: one request of the shape the device service takes, as a
// write, never anything else.
function send(ctx, form, key) {
	return request(ctx, SHAPES.METHOD, 'devices', form, key);
}

// The device list in an answer to a read of it: an object whose `devices` is
// an array of objects each naming an id. Null for an answer of any other
// shape, which is never taken for an account without devices.
function device_list(r) {
	let j = (type(r) == 'object' && type(r.json) == 'object') ? r.json : null;
	if (j == null || type(j.devices) != 'array')
		return null;
	for (let d in j.devices)
		if (type(d) != 'object' || type(d.id) != 'string' || !length(d.id))
			return null;
	return j.devices;
}

function post(ctx, service, params, key, opts) {
	return request(ctx, 'POST', service, params, key, opts);
}

return {
	HOST, BASE, KEY_RE, TIMEOUTS, WRITE_TIMEOUT, DEFAULT_COOLDOWN, MAX_COOLDOWN,
	plain, fail, session, remember_limit, classify_error, get, post, send, device_list
};
