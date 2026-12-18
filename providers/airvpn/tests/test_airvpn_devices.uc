#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The account panel's device actions: the list as a pure observer, adding,
// renaming, removing (in the two steps the service needs) and restoring a
// device, against the scripted service. The service's own behaviour — what
// it does with an action — is checked first and apart, since every other
// check relies on it.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const C = require('burrow.contract');
const A = require('burrow.provider.airvpn');

const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
const PRIVATE_D1 = 'mDF+E/muqQMSivT5uWxDCwSc1p1BvRNA6CFk9MV6Qn4=';
const PSK_D1 = 'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=';
const PRIVATE_D2 = 'aJ/Pv5BObVjbDbAX/1X1Fc+N37YHro7IIe5ya6bo70w=';
const PSK_D2 = 'AfsrsQLrC1W7T+m4ruy/jtcHD8L3lCtF3lnr4+XEPww=';
const SECRETS = [ W.KEY, W.OTHER_KEY, PRIVATE_D1, PSK_D1, PRIVATE_D2, PSK_D2 ];
const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const BASE_DEVICES = [ 'Default', 'F1', 'D1', 'D2' ];

let fails = 0, ENVS = [], messages = [];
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
function field(r, name) {
	return (type(r) == 'object' && type(r.error) == 'object') ? r.error[name] : null;
}
function msg(r) {
	let m = field(r, 'message');
	return (type(m) == 'string') ? m : '';
}
function refused(r, code, text) {
	push(messages, msg(r));
	return r != null && r.ok === false && field(r, 'code') == code && (text == null || index(msg(r), text) >= 0);
}
function keep(r) {
	push(messages, msg(r));
	return r;
}
// Whether two JSON-shaped values are the same.
function same(a, b) {
	return sprintf('%J', a) == sprintf('%J', b);
}
function quoted(text, secrets) {
	for (let s in secrets)
		if (index(text, s) >= 0)
			return true;
	return false;
}
function session(e) {
	e.j.secrets.token = W.KEY;
}
// One backing with its scripted service. `h.random` replaces the context's
// randomness, `h.secrets` a store which refuses some writes.
function env() {
	let h = { random: null, set: null, devices: {}, t0: time() };
	let world = W.make({ now: function() { return h.b ? h.b.journal.now : h.t0; } });
	world.status_doc = SAMPLE;
	h.world = world;
	h.b = CTXD.make({ provider: 'airvpn', capabilities: A.capabilities, now: h.t0,
		settings: function(inst) { return { name: inst, hop_mode: 'standard' }; },
		options: function(inst) {
			return { device: (inst != null && h.devices[inst] != null) ? h.devices[inst] :
				((inst == 'second') ? 'D2' : 'D1'), device_made: '', entry: '1', port: '1637' };
		},
		respond: function(req) { return world.respond(req); },
		exec: W.pubkey_exec });
	let e = { b: h.b, world: world, j: h.b.journal, h: h, t0: h.t0 };
	push(ENVS, e);
	return e;
}
// A context of the backing with the test's randomness or store.
function ctx_of(e, inst, random) {
	let ctx = (inst != null) ? e.b.instance(inst) : e.b.account();
	if (random != null)
		ctx.random = random;
	if (e.h.set != null || e.h.get != null) {
		let inner = ctx.secrets;
		ctx.secrets = { delete: (k) => inner.delete(k),
			get: function(k) { return (e.h.get != null) ? e.h.get(k, inner) : inner.get(k); },
			set: function(k, v) { return (e.h.set != null) ? e.h.set(k, v, inner) : inner.set(k, v); } };
	}
	return ctx;
}
function detail(e) {
	return keep(invoke(() => A.rpc.devices_detail.call(ctx_of(e), {})));
}
function create(e, random) {
	return keep(invoke(() => A.rpc.create_device.call(ctx_of(e, null, random), {})));
}
function rename(e, args) {
	return keep(invoke(() => A.rpc.rename_device.call(ctx_of(e), args)));
}
function restore(e, args) {
	return keep(invoke(() => A.rpc.restore_device.call(ctx_of(e), args)));
}
function remove(e, id) {
	return keep(invoke(() => A.remove_device(ctx_of(e), id)));
}
// The registration of an answer as the core hands it back on a renewal.
function stored(r) {
	let p = CTXD.clone((type(r) == 'object') ? r.registration : null) || {};
	delete p.private_key;
	return p;
}
// As the core records it: a valid answer counts as the instance's device.
function register(e, inst, prev) {
	let r = keep(invoke(() => A.register_key(e.b.instance(inst), null, prev)));
	if (r != null && r.ok === true)
		e.b.registered(inst, r);
	return r;
}
// The device actions the service received.
function actions(e) {
	return map(e.world.actions, function(a) { return a.action; });
}
function device_of(e, id) {
	for (let d in e.world.devices)
		if (d.id == id)
			return d;
	return null;
}
// What lies from the nth element of a list on.
function from(list, n) {
	let out = [];
	for (let i = n; i < length(list); i++)
		push(out, list[i]);
	return out;
}
function live_count(e) {
	return length(filter(e.world.devices, function(d) { return d.status != 'deleted'; }));
}
function entry_of(r, id) {
	for (let d in ((type(r) == 'object' && type(r.devices) == 'array') ? r.devices : []))
		if (d.id == id)
			return d;
	return {};
}
function reply(status, body, headers) {
	return { status: status, body: body, headers: headers || {} };
}
// A device added without the provider, as the Client Area would.
function post_add(e) {
	e.world.respond({ method: 'POST', url: W.BASE + '/devices/', headers: { 'API-KEY': W.KEY },
		form: { action: W.ACTIONS.add } });
}
function full(e) {
	while (live_count(e) < W.CAP) {
		e.world.made++;
		let n = e.world.made;
		push(e.world.devices, { id: 'X' + n, name: 'extra-' + n, status: 'ready', created_at: null });
	}
}
// A store which refuses the nth write of one field.
function refusing(e, field, nth) {
	let h = e.h, count = 0;
	h.set = function(k, v, inner) {
		if (k == field && ++count == nth)
			return false;
		return inner.set(k, v);
	};
}

// ── the scripted service ──────────────────────────────────────────────────
{
	let e = env();
	let post = function(action, id, name) {
		return e.world.respond({ method: 'POST', url: W.BASE + '/devices/', headers: { 'API-KEY': W.KEY },
			form: { format: 'json', action: action, id: id, name: name } });
	};
	eq('the service: an add is answered with the new id', post(W.ACTIONS.add).body, { id: 'N1' });
	ok('the device starts as "New device", still being created, without keys', device_of(e, 'N1').name == W.NEW_NAME &&
		device_of(e, 'N1').status == 'create' && device_of(e, 'N1').wireguard_public_key == null);
	e.b.set_now(e.t0 + W.READY_AFTER);
	e.world.respond({ method: 'GET', url: W.BASE + '/devices/', headers: { 'API-KEY': W.KEY } });
	ok('and is ready with its keys twenty seconds later', device_of(e, 'N1').status == 'ready' &&
		C.is_wg_key(device_of(e, 'N1').wireguard_public_key));
	eq('a modify renames it and is answered ok', post(W.ACTIONS.modify, 'N1', 'renamed').body, { result: 'ok' });
	ok('really', device_of(e, 'N1').name == 'renamed');
	eq('a modify of an unknown device is an error', post(W.ACTIONS.modify, 'nope', 'x').body,
		{ error: 'Device not found' });
	post(W.ACTIONS.add);
	eq('a deletion asked while the device is created is accepted', post(W.ACTIONS.delete, 'N2').body, { result: 'ok' });
	ok('and undone: the device is still being created', device_of(e, 'N2').status == 'create');
	eq('a deletion of a ready device is accepted', post(W.ACTIONS.delete, 'D2').body, { result: 'ok' });
	ok('and takes twenty seconds, the device still listed meanwhile', device_of(e, 'D2').status == 'ready');
	e.b.set_now(e.t0 + 2 * W.READY_AFTER);
	e.world.respond({ method: 'GET', url: W.BASE + '/devices/', headers: { 'API-KEY': W.KEY } });
	ok('after which the device is gone', device_of(e, 'D2').status == 'deleted');
	full(e);
	eq('the cap refuses the eleventh device', post(W.ACTIONS.add).body, { error: 'Maximum number of devices reached' });
}
// ── the list as a pure observer ───────────────────────────────────────────
{
	let e = env();
	session(e);
	let n = length(e.j.ever_secrets);
	let r = detail(e);
	ok('the panel lists the account\'s devices, none used, every name unique', r.ok === true &&
		!length(C.validate_result(r)) &&
		sprintf('%J', map(r.devices, function(d) { return d.id; })) == sprintf('%J', BASE_DEVICES) &&
		!length(filter(r.devices, function(d) { return d.used_by != null || d.name_unique !== true; })), r);
	eq('with one GET of the device list, the key in its header only', length(e.j.requests), 1);
	let q = e.j.requests[0];
	ok('a plain read: no POST, nothing written to the store', q.method == 'GET' && index(q.url, '/devices/') >= 0 &&
		q.headers['API-KEY'] == W.KEY && !length(e.world.actions) && length(e.j.ever_secrets) == n, q);
	ok('a device an instance holds is shown as used by that instance', register(e, 'main', null).ok === true &&
		entry_of(detail(e), 'D1').used_by == 'main' && entry_of(r, 'D1').used_by == null);
	device_of(e, 'F1').name = 'burrow-a1b2c3';
	device_of(e, 'F1').status = 'paused';
	r = detail(e);
	ok('a name another device has too is reported as not unique, a status burrow does not know as other',
		entry_of(r, 'D1').name_unique === false && entry_of(r, 'F1').name_unique === false &&
		entry_of(r, 'F1').status == 'other');
}
{
	let e = env();
	ok('without a session the panel asks for a sign-in', refused(detail(e), 'not_logged_in') && !length(e.j.requests));
	session(e);
	e.j.store_error = true;
	ok('a registration store which cannot be read fails the panel before any request, instead of ' +
		'showing every device unused',
		refused(detail(e), 'provider', 'registration store cannot be read') && !length(e.j.requests));
}

// ── adding a device ───────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let r = create(e);
	let name = (r.ok === true) ? r.name : null;
	ok('adding a device answers the new id under a name of burrow\'s own, renamed', r.ok === true &&
		r.id == 'N1' && match('' + name, /^burrow-[0-9a-f]{6}$/) != null && r.renamed === true &&
		index(r.message, 'AirVPN is creating the device') == 0, r);
	eq('the service was asked for the list, then one add and one modify', actions(e), [ 'add', 'modify' ]);
	let posts = filter(e.j.requests, function(q) { return q.method == 'POST'; });
	ok('each write is one POST form with the key in its header only', length(posts) == 2 &&
		sprintf('%J', posts[0].form) == sprintf('%J', { format: 'json', action: 'add' }) &&
		posts[1].form.action == 'modify' && posts[1].form.id == 'N1' && posts[1].form.name == name &&
		posts[0].headers['API-KEY'] == W.KEY && posts[0].url == W.BASE + '/devices/' && posts[0].timeout == 15, posts);
	let listed = detail(e);
	ok('the new device is listed as still being created', entry_of(listed, 'N1').status == 'create' &&
		entry_of(listed, 'N1').name == name);
	e.b.set_now(e.t0 + W.READY_AFTER);
	ok('and as ready twenty seconds later', entry_of(detail(e), 'N1').status == 'ready');
	ok('the devices which were there are unchanged', sprintf('%J', map(filter(e.world.devices, function(d) {
		return index(BASE_DEVICES, d.id) >= 0; }), function(d) { return [ d.id, d.name ]; })) ==
		sprintf('%J', [ [ 'Default', 'Default' ], [ 'F1', 'phone' ], [ 'D1', 'burrow-a1b2c3' ], [ 'D2', 'burrow-d4e5f6' ] ]));
	e.h.devices.third = 'N1';
	ok('a device created here binds once it is ready', register(e, 'third', null).ok === true);
}
{
	let e = env();
	session(e);
	let r = create(e, function() { return '\x00\x00\x00'; });
	ok('the name is burrow- and six hex digits of the context\'s randomness', r.ok === true &&
		r.name == 'burrow-000000', r);
	e = env();
	session(e);
	r = create(e, function() { return null; });
	ok('no randomness refuses the add before any request', refused(r, 'provider', 'no randomness') &&
		!length(e.j.requests));
}
// A device asked for under a name (an instance form names it after its
// instance): that name, made unique with -2, -3 ..., no randomness needed.
function create_named(e, name, random) {
	return keep(invoke(() => A.rpc.create_device.call(ctx_of(e, null, random), { name: name })));
}
{
	let e = env();
	session(e);
	let r = create_named(e, 'burrow-main', function() { return null; });
	ok('a device asked for under a name gets that name, without the router\'s randomness', r.ok === true &&
		r.name == 'burrow-main' && r.renamed === true, r);
	let posts = filter(e.j.requests, function(q) { return q.method == 'POST'; });
	ok('one add and one modify naming it, as for a name of burrow\'s own', length(posts) == 2 &&
		posts[0].form.action == 'add' && posts[1].form.action == 'modify' && posts[1].form.name == 'burrow-main', posts);
	e = env();
	session(e);
	device_of(e, 'F1').name = 'burrow-main';
	r = create_named(e, 'burrow-main');
	ok('a name another device has gets -2', r.ok === true && r.name == 'burrow-main-2', r);
	device_of(e, 'D1').name = 'burrow-main-2';
	r = create_named(e, 'burrow-main');
	ok('and -3 when -2 is taken too', r.ok === true && r.name == 'burrow-main-3', r);
	// An instance named "removing": its name taken, the suffix must not make
	// a name which marks a device as being removed.
	e = env();
	session(e);
	device_of(e, 'F1').name = 'burrow-removing';
	r = create_named(e, 'burrow-removing');
	ok('a taken "burrow-removing" never gets a name which marks a device as being removed',
		r.ok === true && r.name == 'burrow-removing_2' && index(r.name, 'burrow-removing-') != 0, r);
	let shown = entry_of(detail(e), r.id);
	ok('and the new device is listed as an ordinary one, not as being removed', shown.removing === false &&
		shown.name == 'burrow-removing_2', shown);
	device_of(e, 'D1').name = 'burrow-removing_2';
	r = create_named(e, 'burrow-removing');
	ok('with that one taken too, the next number, again without the marking prefix', r.ok === true &&
		r.name == 'burrow-removing_3', r);
	e = env();
	session(e);
	let long = 'burrow-' + join('', map(split(sprintf('%57s', ''), ''), () => 'x'));
	device_of(e, 'F1').name = long;
	r = create_named(e, long);
	ok('a taken name of 64 characters is cut to make room for its suffix', r.ok === true &&
		length(r.name) == 64 && substr(r.name, -2) == '-2' && index(long, substr(r.name, 0, 62)) == 0, r);
	ok('a name of 64 characters is the most', length(long) == 64, length(long));
}
{
	for (let bad in [ 'burrow-removing-main', 'two\nlines', 'caf\xc3\xa9', ' burrow-main', 'burrow-main ',
	    'x' + sprintf('%64s', '') , 42 ]) {
		let e = env();
		session(e);
		let r = create_named(e, bad);
		ok('a name the device rules refuse is refused before any request: ' + sprintf('%J', bad),
			refused(r, 'invalid_input', 'a device name is 1 to') && !length(e.j.requests) && !length(e.world.actions), r);
	}
	let e = env();
	session(e);
	let r = create_named(e, '', function() { return '\x00\x00\x00'; });
	ok('an empty name asks for a name of burrow\'s own', r.ok === true && r.name == 'burrow-000000', r);
	e = env();
	session(e);
	full(e);
	r = create_named(e, 'burrow-main');
	ok('the cap refuses a named add too, before any POST', refused(r, 'provider', 'the account has 10 devices') &&
		!length(e.world.actions), r);
}
{
	// The first draw names a device which exists; the second is taken.
	let e = env();
	session(e);
	device_of(e, 'F1').name = 'burrow-000000';
	let draws = 0;
	let r = create(e, function(n) { draws++; return (draws == 1) ? '\x00\x00\x00' : '\x01\x02\x03'; });
	ok('a name which exists is not reused: the next draw is taken', r.ok === true &&
		r.name == 'burrow-010203' && draws == 2, r);
	e = env();
	session(e);
	device_of(e, 'F1').name = 'burrow-000000';
	draws = 0;
	let before = length(e.j.requests);
	r = create(e, function() { draws++; return '\x00\x00\x00'; });
	ok('three name collisions refuse the add before any POST', refused(r, 'provider', 'no free name') && draws == 3 &&
		!length(filter(e.j.requests, function(q) { return q.method == 'POST'; })) && !length(e.world.actions), r);
}
{
	let e = env();
	session(e);
	full(e);
	let r = create(e);
	ok('the cap: ten devices refuse the add before any POST',
		refused(r, 'provider', 'the account has 10 devices, AirVPN\'s maximum') &&
		length(e.j.requests) == 1 && !length(e.world.actions), r);
	e.world.action_reply.add = reply(200, { error: 'Try again ' + PRIVATE_D1 });
	r = create(e);
	ok('a refusal which the list shows to be the cap is the cap message',
		refused(r, 'provider', 'the account has 10 devices') && !quoted(msg(r), [ PRIVATE_D1 ]));
}
{
	let e = env();
	session(e);
	e.world.lose = W.ACTIONS.add;
	let r = create(e);
	ok('a lost answer to the add is "not confirmed", and the add is not repeated',
		refused(r, 'provider', 'AirVPN did not confirm the new device. Reload the list in a minute; if a device appeared, ' +
			'it is yours to use or remove.') && sprintf('%J', actions(e)) == sprintf('%J', [ 'add' ]), r);
	ok('while the device was created all the same', device_of(e, 'N1') != null);
}
for (let how in [ 'a 5xx', 'an answer without an id', 'an answer whose id is not an id' ]) {
	let e = env();
	session(e);
	if (how == 'a 5xx')
		e.world.action_reply.add = reply(503, 'unavailable');
	else if (how == 'an answer without an id')
		e.world.add_answer = { result: 'ok' };
	else
		e.world.add_answer = { id: 'not an id!' };
	let r = create(e);
	ok(how + ' after a real add gives the same "not confirmed" message, once', refused(r, 'provider',
		'AirVPN did not confirm the new device') && sprintf('%J', actions(e)) == sprintf('%J', [ 'add' ]), r);
}
{
	let e = env();
	session(e);
	e.world.add_answer = { result: 'ok', id: 'N1' };
	ok('an add answer of the other known shape (result ok and the id) is taken', create(e).renamed === true);
}
{
	let e = env();
	session(e);
	e.world.action_reply.add = reply(200, { error: 'Nope ' + PRIVATE_D1 });
	let r = create(e);
	ok('a refused add is burrow\'s own message, and the list is read once more to tell the cap',
		refused(r, 'provider', 'the service refused to add the device') && !quoted(msg(r), [ PRIVATE_D1 ]) &&
		length(e.j.requests) == 3, r);
	e = env();
	session(e);
	e.world.action_reply.add = reply(429, { error: 'Too many requests' }, { 'retry-after': '120' });
	r = create(e);
	ok('a rate-limited add keeps its class and retry hint, and writes the cooldown', refused(r, 'rate_limited') &&
		field(r, 'retry_after') == 120 && e.j.secrets.cooldown_until == e.t0 + 120, r);
	e.j.secrets.cooldown_until = e.t0 + 600;
	let n = length(e.j.requests);
	r = create(e);
	ok('the cooldown refuses the next add before any request', refused(r, 'rate_limited') && length(e.j.requests) == n);
	e = env();
	session(e);
	e.world.action_reply.add = reply(200, { error: 'Not authorized' });
	r = create(e);
	ok('a refused session on the add is session_expired, and the key is dropped', refused(r, 'session_expired') &&
		e.j.secrets.token == null, r);
}
{
	let e = env();
	session(e);
	e.world.action_reply.modify = reply(200, { error: 'No' });
	let r = create(e);
	ok('a failed rename leaves the device created and says it was not named', r.ok === true && r.id == 'N1' &&
		r.renamed === false && r.reason == 'provider' && index(r.message, 'rename it in the Client Area') >= 0, r);
	e = env();
	session(e);
	e.world.lose = W.ACTIONS.modify;
	r = create(e);
	ok('a lost rename answer too', r.ok === true && r.renamed === false && r.reason == 'network', r);
}

// ── renaming a device ────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let n = length(e.world.actions);
	let r = rename(e, { id: 'F1', name: 'living-room' });
	ok('renaming sends one modify with the id and the name, and renames', r.ok === true &&
		r.message == 'the device was renamed' && sprintf('%J', from(actions(e), n)) == sprintf('%J', [ 'modify' ]) &&
		device_of(e, 'F1').name == 'living-room', r);
	let posts = filter(e.j.requests, function(q) { return q.method == 'POST'; });
	ok('the modify is one POST form: action, id, name', length(posts) == 1 && posts[0].form.id == 'F1' &&
		posts[0].form.name == 'living-room' && posts[0].form.action == 'modify');
}
for (let name in [ '', '   ', 'a\nb', sprintf('%065d', 0), 'café', 'tab\there' ]) {
	let e = env();
	session(e);
	let r = rename(e, { id: 'F1', name: name });
	ok('a name of ' + sprintf('%J', name) + ' is refused before any request',
		refused(r, 'invalid_input', '1 to 64 printable') && !length(e.j.requests));
}
{
	let e = env();
	session(e);
	let r = rename(e, { id: 'bad id!', name: 'x' });
	ok('an id of another shape is refused before any request',
		refused(r, 'invalid_input', 'not a device id') && !length(e.j.requests));
	post_add(e);
	e.b.advance(W.READY_AFTER + 1);
	post_add(e);
	for (let why in [ 'absent', 'creating', 'duplicate', 'reserved' ]) {
		let id = (why == 'absent') ? 'nope' : (why == 'creating') ? 'N2' : 'F1';
		let name = (why == 'duplicate') ? 'burrow-a1b2c3' : (why == 'reserved') ? 'burrow-removing-x' : 'x';
		let before = length(e.world.actions), posts = length(e.j.requests);
		let r = rename(e, { id: id, name: name });
		ok('renaming is refused before any POST for a device which is ' + why, refused(r, 'invalid_input') &&
			length(e.world.actions) == before && length(e.j.requests) == posts + 1 &&
			e.j.requests[posts].method == 'GET', r);
	}
}
{
	// The marking name is burrow's: it goes on and off with a removal only,
	// so a device which carries it is not renamed.
	let e = env();
	session(e);
	e.world.silent.delete = true;
	ok('(setup) the device is marked for its removal', remove(e, 'F1').ok === true);
	let before = length(e.world.actions), posts = length(e.j.requests);
	let r = rename(e, { id: 'F1', name: 'living-room' });
	ok('a device being removed is refused before any POST', refused(r, 'invalid_input', 'being removed') &&
		length(e.world.actions) == before && length(e.j.requests) == posts + 1 &&
		device_of(e, 'F1').name == 'burrow-removing-F1', r);
}
{
	let e = env();
	session(e);
	ok('(setup) an instance holds the first device', register(e, 'main', null).ok === true);
	let first = register(e, 'main', null);
	ok('a device in use may be renamed', rename(e, { id: 'D1', name: 'living-room' }).ok === true);
	let r = register(e, 'main', stored(first));
	ok('and its next registration asks the service by the new name', r.ok === true &&
		r.registration.name == 'living-room' &&
		index(e.j.requests[length(e.j.requests) - 1].url, 'device=living-room') >= 0, r);
}
{
	let e = env();
	session(e);
	e.world.action_reply.modify = reply(200, { error: 'Denied ' + PRIVATE_D2 });
	let r = rename(e, { id: 'F1', name: 'x1' });
	ok('a refused rename is burrow\'s own message', refused(r, 'provider', 'the service did not rename the device') &&
		!quoted(msg(r), [ PRIVATE_D2 ]), r);
	e.world.action_reply.modify = reply(503, 'x');
	r = rename(e, { id: 'F1', name: 'x1' });
	ok('a lost rename answer keeps the network class and says the list tells', refused(r, 'network', 'reload the list') &&
		!quoted(msg(r), [ PRIVATE_D2 ]), r);
}

// ── removing a device ─────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	ok('(setup) an instance holds the first device', register(e, 'main', null).ok === true);
	let n = length(e.j.requests);
	let r = remove(e, 'D1');
	ok('a device an instance holds is refused before any request, naming the instance', refused(r, 'invalid_input',
		'device D1 is used by instance main') && length(e.j.requests) == n, r);
	e.j.store_error = true;
	ok('a registration store which cannot be read refuses the removal',
		refused(remove(e, 'D2'), 'provider', 'registration store') && length(e.j.requests) == n);
	e.j.store_error = null;
	post_add(e);
	n = length(e.j.requests);
	r = remove(e, 'N1');
	ok('a device still being created is refused with no POST',
		refused(r, 'invalid_input', 'AirVPN is still creating this device') &&
		length(e.j.requests) == n + 1 && e.j.requests[n].method == 'GET', r);
	n = length(e.j.requests);
	r = remove(e, 'nope');
	ok('a device which is not on the account is nothing to do: ok, no POST', r.ok === true && r.removed === false &&
		length(e.j.requests) == n + 1 && e.j.requests[n].method == 'GET', r);
}
{
	let e = env();
	session(e);
	let n = length(e.j.requests);
	let r = remove(e, 'D2');
	ok('a device nobody holds is removed: the marking name, confirmed by the list, then the deletion',
		r.ok === true && r.removed === true && index(r.message, 'AirVPN removes the device shortly') == 0, r);
	eq('the service saw the list, the modify, the list again, the delete', map(from(e.j.requests, n), function(q) {
		return (q.method == 'POST') ? q.form.action : 'list'; }), [ 'list', 'modify', 'list', 'delete' ]);
	let posts = filter(from(e.j.requests, n), function(q) { return q.method == 'POST'; });
	ok('the marking name is burrow-removing- and the id; the delete names the device',
		posts[0].form.name == 'burrow-removing-D2' && posts[0].form.id == 'D2' &&
		sprintf('%J', posts[1].form) == sprintf('%J', { format: 'json', action: 'delete', id: 'D2' }), posts);
	ok('its previous name is kept, and gone is the hint which offered Restore',
		same(e.j.secrets.restore_names, { D2: 'burrow-d4e5f6' }) && same(e.j.secrets.delete_not_sent, {}) &&
		e.j.secrets.delete_sent == null, e.j.secrets);
	let listed = detail(e);
	ok('the panel shows it as being removed, not restorable', entry_of(listed, 'D2').removing === true &&
		entry_of(listed, 'D2').restorable === false);
}
{
	let e = env();
	session(e);
	e.world.action_reply.modify = reply(200, { error: 'No' });
	let r = remove(e, 'D2');
	ok('a refused marking name sends no deletion and keeps the device its name',
		refused(r, 'provider', 'refused the name which marks') &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify' ]) && device_of(e, 'D2').name == 'burrow-d4e5f6', r);
	ok('the device kept its name, so there is nothing to restore', entry_of(detail(e), 'D2').removing === false &&
		entry_of(detail(e), 'D2').restorable === false && e.j.secrets.delete_not_sent.D2 === true);
}
{
	let e = env();
	session(e);
	e.world.silent.modify = true;
	let r = remove(e, 'D2');
	ok('a marking name the list does not show sends no deletion',
		refused(r, 'provider', 'did not confirm the name which marks') &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify' ]), r);
}
{
	let e = env();
	session(e);
	e.world.lose = W.ACTIONS.modify;
	let r = remove(e, 'D2');
	ok('a lost marking-name answer sends no deletion and says the list tells',
		refused(r, 'network', 'did not confirm the name which marks') &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify' ]), r);
	ok('the device carries the marking name, and Restore stays possible', entry_of(detail(e), 'D2').removing === true &&
		entry_of(detail(e), 'D2').restorable === true);
	e.world.lose = null;
	r = restore(e, { id: 'D2' });
	ok('Restore gives it the previous name back with one modify', r.ok === true && r.name == 'burrow-d4e5f6' &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify', 'modify' ]), r);
	let listed = detail(e);
	ok('after which it is a device like the others', entry_of(listed, 'D2').removing === false &&
		entry_of(listed, 'D2').restorable === false && same(e.j.secrets.restore_names, {}) &&
		same(e.j.secrets.delete_not_sent, {}));
	ok('and one an instance can bind', register(e, 'second', null).ok === true);
}
{
	let e = env();
	session(e);
	e.world.lose = W.ACTIONS.delete;
	let r = remove(e, 'D2');
	ok('a deletion whose answer is lost is "not confirmed", and may have gone out', refused(r, 'provider',
		'AirVPN did not confirm the removal') && sprintf('%J', actions(e)) == sprintf('%J', [ 'modify', 'delete' ]), r);
	ok('so the device is not restorable', entry_of(detail(e), 'D2').restorable === false &&
		same(e.j.secrets.delete_not_sent, {}) && e.j.secrets.delete_sent == null, e.j.secrets);
	e.world.lose = null;
	e.world.silent.delete = true;
	let n = length(e.world.actions);
	r = remove(e, 'D2');
	ok('a repeated Remove of a device still listed asks for its deletion again, without the marking name',
		r.ok === true && sprintf('%J', from(actions(e), n)) == sprintf('%J', [ 'delete' ]), r);
	ok('and never offers Restore', entry_of(detail(e), 'D2').restorable === false &&
		same(e.j.secrets.delete_not_sent, {}));
	// A deletion refused after one which may have gone out: the earlier one
	// may have been accepted, so still no Restore.
	e.world.silent.delete = null;
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	r = remove(e, 'D2');
	ok('a deletion refused after one which may have gone out offers no Restore either',
		refused(r, 'provider') && entry_of(detail(e), 'D2').restorable === false &&
		same(e.j.secrets.delete_not_sent, {}), r);
}
{
	let e = env();
	session(e);
	e.world.action_reply.delete = reply(200, { error: 'Device cannot be deleted ' + PSK_D2 });
	let r = remove(e, 'D2');
	ok('a refused deletion is burrow\'s own message, and the device is offered for Restore again',
		refused(r, 'provider', 'AirVPN did not confirm the removal') && !quoted(msg(r), [ PSK_D2 ]) &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify', 'delete' ]) &&
		entry_of(detail(e), 'D2').restorable === true, r);
	e.world.action_reply.delete = reply(429, { error: 'Too many requests' }, { 'retry-after': '60' });
	r = remove(e, 'D2');
	ok('a rate-limited deletion was refused too: Restore is offered', refused(r, 'rate_limited') &&
		e.j.secrets.cooldown_until != null);
	e.b.set_now(e.t0 + 61);
	ok('once the cooldown has passed the panel shows it', entry_of(detail(e), 'D2').restorable === true);
}
{
	let e = env();
	session(e);
	e.j.secrets.restore_names = {};
	e.j.secrets.delete_not_sent = { D2: true };
	device_of(e, 'D2').name = 'burrow-removing-D2';
	let r = restore(e, { id: 'D2' });
	ok('Restore without a kept name gives it one of burrow\'s own', r.ok === true &&
		match(r.name, /^burrow-[0-9a-f]{6}$/) != null, r);
	r = restore(e, { id: 'F1' });
	ok('Restore of a device which is not being removed is refused', refused(r, 'invalid_input', 'not being removed'));
	e.j.secrets.delete_not_sent = {};
	device_of(e, 'F1').name = 'burrow-removing-F1';
	let n = length(e.world.actions);
	r = restore(e, { id: 'F1' });
	ok('Restore without the hint is refused: the removal may have been accepted', refused(r, 'invalid_input',
		'may already have been accepted') && length(e.world.actions) == n, r);
}
{
	let e = env();
	session(e);
	e.world.action_reply.delete = reply(200, { error: 'No' });
	remove(e, 'D2');
	e.world.action_reply.modify = reply(200, { error: 'No' });
	let r = restore(e, { id: 'D2' });
	ok('a refused Restore is burrow\'s own message', refused(r, 'provider', 'did not give the device its name back'), r);
	ok('and leaves the hint, so Restore can be tried again', entry_of(detail(e), 'D2').restorable === true);
	e.world.action_reply.modify = reply(503, 'x');
	r = restore(e, { id: 'D2' });
	ok('a lost Restore answer keeps the network class', refused(r, 'network', 'reload the list'), r);
}
{
	// The hints are kept before anything is asked, and taken away just before
	// the deletion; a store which refuses either sends nothing.
	let e = env();
	session(e);
	refusing(e, 'restore_names', 1);
	let r = remove(e, 'D2');
	ok('a previous name the store will not keep changes nothing on the account', refused(r, 'provider',
		'previous name could not be kept') && !length(e.world.actions) && device_of(e, 'D2').name == 'burrow-d4e5f6', r);
	e = env();
	session(e);
	refusing(e, 'delete_not_sent', 2);
	r = remove(e, 'D2');
	ok('a hint which cannot be taken away sends no deletion', refused(r, 'provider', 'removal could not be recorded') &&
		sprintf('%J', actions(e)) == sprintf('%J', [ 'modify' ]), r);
	ok('the device keeps its marking name and stays restorable', entry_of(detail(e), 'D2').restorable === true);
}
{
	// The store cannot be read from the moment the device carries the
	// marking name until the deletion is asked for: it answers null then, as
	// the production store does for a file it cannot read. The proof is taken
	// away with a checked write all the same, so an accepted deletion leaves
	// none behind.
	let blind = function(e, id) {
		e.h.get = function(k, inner) {
			let d = device_of(e, id);
			if (k == 'delete_not_sent' && d != null && match(d.name, /^burrow-removing-/) != null &&
			    index(actions(e), 'delete') < 0)
				return null;
			return inner.get(k);
		};
	};
	let e = env();
	session(e);
	blind(e, 'D2');
	let r = remove(e, 'D2');
	e.h.get = null;
	ok('a proof which cannot be read before the deletion is taken away all the same', r.ok === true &&
		r.removed === true && same(actions(e), [ 'modify', 'delete' ]) && e.j.secrets.delete_not_sent.D2 == null,
		[ r, e.j.secrets.delete_not_sent ]);
	ok('so an accepted deletion offers no Restore', entry_of(detail(e), 'D2').restorable === false);
	let n = length(e.world.actions);
	ok('and Restore is refused, asking nothing', refused(restore(e, { id: 'D2' }), 'invalid_input',
		'may already have been accepted') && length(e.world.actions) == n);
	ok('nor can an instance bind the device', refused(register(e, 'second', null), 'invalid_input', 'being removed'));

	// A device left marked and restorable by a refused deletion, removed again
	// while its proof cannot be read.
	e = env();
	session(e);
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	remove(e, 'D2');
	e.world.action_reply.delete = null;
	ok('(setup) the device is marked and restorable', entry_of(detail(e), 'D2').restorable === true);
	e.h.get = function(k, inner) {
		return (k == 'delete_not_sent' && length(filter(actions(e), (a) => a == 'delete')) < 2) ? null : inner.get(k);
	};
	r = remove(e, 'D2');
	e.h.get = null;
	ok('a marked device whose proof cannot be read loses the proof before its deletion is asked for',
		r.ok === true && same(from(actions(e), 2), [ 'delete' ]) && e.j.secrets.delete_not_sent.D2 == null,
		[ r, actions(e), e.j.secrets.delete_not_sent ]);
	ok('and offers no Restore after it', entry_of(detail(e), 'D2').restorable === false);

	// The proof can neither be read nor taken away: nothing is asked.
	e = env();
	session(e);
	blind(e, 'D2');
	refusing(e, 'delete_not_sent', 2);
	r = remove(e, 'D2');
	e.h.get = null;
	e.h.set = null;
	ok('a proof which can be neither read nor taken away sends no deletion', refused(r, 'provider',
		'removal could not be recorded') && same(actions(e), [ 'modify' ]), r);
	ok('the device stays marked and restorable then: no deletion was asked for',
		entry_of(detail(e), 'D2').restorable === true);
}
{
	// A device action answered "not found": the device is gone from the
	// account, for instance because the service executed an earlier deletion
	// between the list and the action.
	let e = env();
	session(e);
	e.world.action_reply.delete = reply(200, { error: 'Device not found' });
	let r = remove(e, 'D2');
	ok('a deletion answered "not found" is a device no longer on the account', r.ok === true && r.removed === false &&
		index(r.message, 'no longer on the account') >= 0, r);
	e.world.action_reply.delete = null;
	ok('and offers no Restore', entry_of(detail(e), 'D2').restorable === false &&
		e.j.secrets.delete_not_sent.D2 == null, e.j.secrets);
	e.world.action_reply.add = reply(200, { error: 'Not found' });
	r = create(e, function() { return '\x0a\x0b\x0c'; });
	ok('an add answered "not found" is a refusal, not an error of burrow\'s', refused(r, 'provider',
		'refused to add the device'), r);
	e.world.action_reply.add = null;
	e.world.action_reply.modify = reply(200, { error: 'Device not found' });
	r = create(e, function() { return '\x0d\x0e\x0f'; });
	ok('a rename after the add answered "not found" leaves the device created and unnamed', r.ok === true &&
		r.renamed === false && type(r.reason) == 'string', r);
	e.world.action_reply.modify = null;
}
{
	let e = env();
	session(e);
	ok('the default device is removable when nobody holds it', remove(e, 'Default').removed === true);
}
{
	let e = env();
	session(e);
	ok('(setup) a device is removed', remove(e, 'D2').removed === true);
	e.b.advance(W.READY_AFTER + 1);
	detail(e);
	ok('(setup) and the service has executed the deletion', device_of(e, 'D2').status == 'deleted');
	let r = keep(invoke(() => A.list_devices(ctx_of(e))));
	ok('list_devices names the devices which are not deleted, by id and name', r.ok === true &&
		sprintf('%J', r.devices) == sprintf('%J', [ { id: 'Default', name: 'Default' }, { id: 'F1', name: 'phone' },
			{ id: 'D1', name: 'burrow-a1b2c3' } ]), r);
}

// The account's devices as the service lists them: id, name and status.
function account_names(e) {
	return map(e.world.devices, function(d) { return [ d.id, d.name, d.status ]; });
}
// A device of the account, ready, as the Client Area would have added it.
function ready_device(e, id, name, n) {
	push(e.world.devices, { id: id, name: name, description: '', status: 'ready', version: 'sha512',
		renew_counter: 0, renew_first_unix: 0, renew_last_unix: 0, vpn_attempt_unix: 0, vpn_attempt_message: '',
		vpn_last_from_unix: 0, vpn_last_to_unix: 0, created_at: null,
		wireguard_ipv4: W.KEYPAIRS[n].ipv4, wireguard_ipv6: W.KEYPAIRS[n].ipv6,
		wireguard_public_key: W.KEYPAIRS[n].public_key, keypair: n });
}

// ── a list answer of another shape ──────────────────────────────────────
{
	let e = env();
	session(e);
	// An answer which is not a device list: the account is not thereby empty.
	e.world.list_shape = { result: 'ok' };
	let r = detail(e);
	ok('a list answer of another shape is a provider error, not an account without devices',
		refused(r, 'provider', 'no device list') && length(e.j.requests) == 1, r);
	let n = length(e.world.actions), posts = length(filter(e.j.requests, function(q) { return q.method == 'POST'; }));
	ok('so the removal of a device it does not name is refused, not "no longer on the account"',
		refused(remove(e, 'D2'), 'provider', 'no device list') && length(from(e.world.actions, n)) == 0 &&
		device_of(e, 'D2').delete_at == null, actions(e));
	ok('and Restore is refused', refused(restore(e, { id: 'D2' }), 'provider', 'no device list'));
	ok('and so is adding: the count of the devices is unknown',
		refused(create(e, function() { return '\x0a\x0b\x0c'; }), 'provider', 'no device list') &&
		length(from(e.world.actions, n)) == 0 &&
		length(filter(e.j.requests, function(q) { return q.method == 'POST'; })) == posts,
		actions(e));
	// A list in which an entry names no device is of another shape as well.
	e.world.list_shape = { devices: [ { name: 'no id' }, { id: 'D2', name: 'phone', status: 'ready' } ] };
	ok('a list whose entry names no id is refused too', refused(detail(e), 'provider', 'no device list'));
	e.world.list_shape = null;
	ok('(cleanup) the list is read again once the answer has its shape', detail(e).ok === true);
}

// ── a deletion accepted, then a later one refused ─────────────────────────
{
	// Nothing is written after an accepted deletion, so a process which
	// stopped just after it leaves the same state as a completed one; either
	// way a later refusal is no proof that the earlier one was not accepted.
	let e = env();
	session(e);
	ok('(setup) the deletion is accepted', remove(e, 'D2').ok === true);
	// A store which refuses every write at that point changes nothing: no
	// write after an accepted deletion is needed for the device to stay
	// unusable.
	e.h.set = function() { return false; };
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	let r = remove(e, 'D2');
	e.h.set = null;
	ok('a Remove refused after an accepted one offers no Restore', refused(r, 'provider') &&
		entry_of(detail(e), 'D2').restorable === false && same(e.j.secrets.delete_not_sent, {}), r);
	r = restore(e, { id: 'D2' });
	ok('and Restore is refused', refused(r, 'invalid_input', 'may already have been accepted'), r);
}

// ── the hints and a sign-out ─────────────────────────────────────────────
{
	let e = env();
	session(e);
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	remove(e, 'D2');
	ok('(setup) a hint is kept for a device which may be restored', entry_of(detail(e), 'D2').restorable === true &&
		e.j.secrets.restore_names != null && e.j.secrets.delete_not_sent != null);
	let lo = keep(invoke(() => A.logout(ctx_of(e))));
	ok('a sign-out leaves the account scope empty, the hints included', lo != null && lo.ok === true &&
		length(keys(e.j.secrets)) == 0, e.j.secrets);
	session(e);
	ok('so a sign-in does not offer the device for Restore again', entry_of(detail(e), 'D2').restorable === false);
	ok('and Restore is refused for it',
		refused(restore(e, { id: 'D2' }), 'invalid_input', 'may already have been accepted'));
}

// ── the hints stay bounded ───────────────────────────────────────────────
{
	// Thirty devices, each added, removed once it is ready and its deletion
	// executed before the next: no hint may name a device which is gone.
	let e = env();
	session(e);
	let random = function() { return '\x0a\x0b\x0c'; };
	let cycles = 0, last = null;
	for (let i = 0; i < 30; i++) {
		let c = create(e, random);
		last = c;
		e.b.advance(W.READY_AFTER + 1);
		let again = remove(e, c.id);
		e.b.advance(W.READY_AFTER + 1);
		if (c.ok !== true || again.ok !== true)
			break;
		cycles++;
	}
	ok('(setup) thirty devices were added, removed and deleted', cycles == 30, { cycles: cycles });
	// The hints of the last one stay until a write reads the list: a read of
	// the panel alone changes nothing in the store.
	let writes = 0;
	e.h.set = function(k, v, inner) { writes++; return inner.set(k, v); };
	detail(e);
	ok('a read of the panel drops no hint itself, writing nothing', writes == 0 &&
		same(keys(e.j.secrets.restore_names), [ last.id ]), keys(e.j.secrets.restore_names));
	create(e, random);
	ok('and a write which read the list drops the hints of the devices which are gone', writes > 0);
	e.h.set = null;
	let hinted = keys(e.j.secrets.restore_names || {});
	for (let id in keys(e.j.secrets.delete_not_sent || {}))
		push(hinted, id);
	let stale = filter(hinted, function(id) {
		let d = device_of(e, id);
		return d == null || d.status == 'deleted';
	});
	ok('no hint names a device which is gone', !length(stale), { names: keys(e.j.secrets.restore_names || {}),
		not_sent: keys(e.j.secrets.delete_not_sent || {}) });
	ok('and there is no more than one hint for each device the account has',
		length(keys(e.j.secrets.restore_names || {})) <= live_count(e) &&
		length(keys(e.j.secrets.delete_not_sent || {})) <= live_count(e));
}

// ── the marking name of a long id ─────────────────────────────────────────
{
	// An id may be 64 characters and a name as many: the marking name is the
	// prefix and as much of the id as a name has room for. Two devices whose
	// ids begin alike share it, and each is told by its id alone.
	let e = env();
	session(e);
	let first = sprintf('%064d', 1), second = substr(first, 0, 63) + '2';
	ready_device(e, first, 'long-one', 0);
	ready_device(e, second, 'long-two', 1);
	ok('(setup) two devices whose ids begin alike', substr(first, 0, 48) == substr(second, 0, 48));
	ok('the marking name is the prefix and the first 48 characters of the id, 64 in all',
		W.removing(first) == 'burrow-removing-' + substr(first, 0, 48) && length(W.removing(first)) == 64);
	ok('the marking name fits a name whatever the id\'s length', length(W.removing(first)) <= W.NAME_MAX &&
		W.removing(first) == W.removing(second));
	ok('a name which only contains the prefix further on is an ordinary name',
		rename(e, { id: first, name: 'xburrow-removing-x' }).ok === true &&
		entry_of(detail(e), first).removing === false);
	ok('the first is removed under it', remove(e, first).ok === true &&
		device_of(e, first).name == W.removing(first));
	// The second is marked too, and left for Restore: the two carry one name.
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	ok('and the second, which is left for Restore', remove(e, second).ok === false &&
		device_of(e, second).name == W.removing(second));
	let r = detail(e);
	ok('the panel shows both as being removed, and only the second as restorable',
		entry_of(r, first).removing === true && entry_of(r, second).removing === true &&
		entry_of(r, first).restorable === false && entry_of(r, second).restorable === true, r);
	ok('neither is renamed', refused(rename(e, { id: first, name: 'x' }), 'invalid_input', 'being removed') &&
		refused(rename(e, { id: second, name: 'x' }), 'invalid_input', 'being removed'));
	e.h.devices.main = first;
	ok('and neither can be bound', refused(register(e, 'main', null), 'invalid_input', 'being removed'));
	ok('the one whose deletion was accepted is refused Restore, the other being restorable',
		refused(restore(e, { id: first }), 'invalid_input', 'may already have been accepted') &&
		device_of(e, first).name == W.removing(first));
	r = restore(e, { id: second });
	ok('Restore names the one it was asked for back, by its id, and leaves the other marked', r.ok === true &&
		r.name == 'long-two' && device_of(e, second).name == 'long-two' &&
		device_of(e, first).name == W.removing(first), [ r, account_names(e), e.j.secrets ]);
}
{
	// The name kept for Restore may have been given to another device since.
	let e = env();
	session(e);
	ok('(setup) the device had a name of its own', rename(e, { id: 'D2', name: 'living-room' }).ok === true);
	e.world.action_reply.delete = reply(200, { error: 'Not now' });
	remove(e, 'D2');
	ok('(setup) another device has the name which was kept', rename(e, { id: 'F1', name: 'living-room' }).ok === true);
	let r = restore(e, { id: 'D2' });
	ok('Restore gives it one of burrow\'s own names then, not a name which is taken', r.ok === true &&
		match(r.name, /^burrow-[0-9a-f]{6}$/) != null && device_of(e, 'D2').name == r.name &&
		device_of(e, 'F1').name == 'living-room', r);
}
// ── secrets ──────────────────────────────────────────────────────────────
{
	let lines = [], argv = [];
	for (let e in ENVS) {
		for (let l in e.j.logs)
			push(lines, l);
		for (let x in e.j.execs)
			push(argv, sprintf('%J', x));
	}
	let text = join('\n', [ join('\n', lines), join('\n', messages), join('\n', argv) ]);
	ok('no API key, private key or preshared key reaches a log line or an error message', !quoted(text, SECRETS),
		{ lines: length(lines), messages: length(messages) });
	ok('the panel logs nothing: the core writes its own lines', length(lines) == 0, lines);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN DEVICE TESTS PASSED');
exit(fails ? 1 : 0);
