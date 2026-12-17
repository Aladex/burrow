#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Binding an instance to one device of the account: register_key takes the
// device the user chose, proves the configuration is that device's and keeps
// the device's preshared key under its own id; unregister_key retains the
// device; peer() is offline and built from the committed registration.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const C = require('burrow.contract');
const A = require('burrow.provider.airvpn');
const SERVERS = require('burrow.provider.airvpn.servers');

const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const LIST = SERVERS.normalize(SAMPLE).servers;
const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
const PRIVATE_D1 = 'mDF+E/muqQMSivT5uWxDCwSc1p1BvRNA6CFk9MV6Qn4=';
const PSK_D1 = 'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=';
const PUBLIC_D1 = 'Mvr+g0hprKFG5j5qgAyuRWIrAhCMel3OuLNVxDjYsCg=';
const PUBLIC_D2 = 'VpKnhMYX8GfYzOZZWZiLPZqbG8Wt5Zwrg2o6e79m3AY=';
const PRIVATE_D2 = 'aJ/Pv5BObVjbDbAX/1X1Fc+N37YHro7IIe5ya6bo70w=';
const PSK_D2 = 'AfsrsQLrC1W7T+m4ruy/jtcHD8L3lCtF3lnr4+XEPww=';
const PRIVATE_DEFAULT = 'IAV+vdUEREpBa/sViBB1cfXkVwdZZtDiPKGo5rUloFk=';
const PSK_DEFAULT = 'gK9FS93XF9j3xrQQkONPHmt9xk1qDwhVhbpjfVXzSnM=';
const SECRETS = [ W.KEY, W.OTHER_KEY, PRIVATE_D1, PSK_D1, PRIVATE_D2, PSK_D2, PRIVATE_DEFAULT, PSK_DEFAULT ];
const DNS = { v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] };
const WEEK = 7 * 86400;
// The devices as the list shows them, and the server asked for first.
const D1 = { id: 'D1', name: 'burrow-a1b2c3', addresses: [ '10.128.1.2/32', 'fd7d:76ee:e68f:a993::1:2/128' ] };
const FIRST = LIST[0];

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
// Objects compared by their keys in order, so the order a builder chose does not matter.
function canon(v) {
	let t = type(v);
	if (t == 'object') {
		let o = {};
		for (let k in sort(keys(v)))
			o[k] = canon(v[k]);
		return o;
	}
	return (t == 'array') ? map(v, canon) : v;
}
function eq(label, got, want) {
	ok(label, sprintf('%J', canon(got)) == sprintf('%J', canon(want)), sprintf('got %J, want %J', got, want));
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
// Whether `r` is a refusal of code `code` whose text says `text`.
function refused(r, code, text) {
	push(messages, msg(r));
	return r != null && r.ok === false && field(r, 'code') == code && (text == null || index(msg(r), text) >= 0);
}
function keep(r) {
	push(messages, msg(r));
	return r;
}
function quoted(text, secrets) {
	for (let s in secrets)
		if (index(text, s) >= 0)
			return true;
	return false;
}
function sum(list) {
	let n = 0;
	for (let x in list)
		n += x;
	return n;
}
function session(e) {
	e.j.secrets.token = W.KEY;
}
// One backing with its scripted service: which device each instance chose
// (the option, which a saved change may move), the entry and port options,
// a pinned server, and an optional replacement for wg pubkey.
function env() {
	let h = { devices: { main: 'D1', second: 'D2', third: 'D1' }, entry: '1', port: '1637', pin: '', t0: time() };
	let world = W.make({ now: function() { return h.b ? h.b.journal.now : h.t0; } });
	world.status_doc = SAMPLE;
	h.world = world;
	h.b = CTXD.make({ provider: 'airvpn', capabilities: A.capabilities, now: h.t0,
		settings: function(inst) { return { name: inst, hop_mode: 'standard', fixed_server: h.pin }; },
		options: function(inst) {
			return { device: (inst != null && h.devices[inst] != null) ? h.devices[inst] : '', device_made: '',
				entry: h.entry, port: h.port };
		},
		respond: function(req) { return world.respond(req); },
		exec: function(argv, stdin) { return h.exec ? h.exec(argv, stdin) : W.pubkey_exec(argv, stdin); } });
	let e = { b: h.b, world: world, j: h.b.journal, h: h, t0: h.t0 };
	push(ENVS, e);
	return e;
}
// The services asked, in order: 'devices', 'status', 'generator'.
function asked(e) {
	return map(e.j.requests, function(q) { return (match(q.url, /api\/([a-z]+)\//) || [ '', '?' ])[1]; });
}
function asked_is(e, want) {
	return sprintf('%J', asked(e)) == sprintf('%J', want);
}
function scope(e, inst) {
	return e.j.instance_secrets[inst] || {};
}
function keys_are(o, want) {
	return sprintf('%J', sort(keys(o))) == sprintf('%J', want);
}
// The preshared keys an instance's store holds, by device id.
function psks(e, inst) {
	let keys = (scope(e, inst) || {}).psks;
	return (type(keys) == 'object') ? keys : {};
}
function psk_of(e, inst, id) {
	let key = psks(e, inst)[id];
	return (type(key) == 'string') ? key : null;
}
// The renewal backoff as the provider keeps it: { wait, after, handed }.
function backoff(e, inst) {
	let state = (scope(e, inst) || {}).renewal;
	return (type(state) == 'object') ? state : {};
}
// As the core records it: a valid answer counts as the instance's device.
function register(e, inst, prev, opts) {
	let r = keep(invoke(() => A.register_key(e.b.instance(inst), null, prev, opts)));
	if (r != null && r.ok === true)
		e.b.registered(inst, r);
	return r;
}
function unregister(e, inst, prev) {
	let r = keep(invoke(() => A.unregister_key(e.b.instance(inst), prev)));
	e.b.forgotten(inst);
	return r;
}
function peer(e, inst, server, mode, entry) {
	return keep(invoke(() => A.peer(e.b.instance(inst), server, mode, entry)));
}
// The registration of an answer as the core hands it back on a renewal.
function stored(r) {
	let p = CTXD.clone((type(r) == 'object') ? r.registration : null) || {};
	delete p.private_key;
	return p;
}
function peer_of(r) {
	return (type(r) == 'object' && type(r.peer) == 'object') ? r.peer : {};
}
function device_of(e, id) {
	for (let d in e.world.devices)
		if (d.id == id)
			return d;
	return null;
}

// ── register_key: refusals before any request ────────────────────────────
{
	let e = env();
	session(e);
	ok('register_key() needs an instance context',
		refused(keep(A.register_key(e.b.account(), null, null)), 'invalid_input', 'instance context') &&
		!length(e.j.requests));
	ok('a key made by the core cannot be registered: the service provides the key',
		refused(keep(A.register_key(e.b.instance('main'), { public_key: PUBLIC_D1 }, null)), 'invalid_input') &&
		!length(e.j.requests));
}
{
	let e = env();
	ok('without a session register_key() is refused with not_logged_in',
		refused(register(e, 'main', null), 'not_logged_in') && !length(e.j.requests));
	session(e);
	e.h.devices.main = '';
	ok('an instance without a device is refused with invalid_input',
		refused(register(e, 'main', null), 'invalid_input', 'choose an AirVPN device for this instance') &&
		!length(e.j.requests) && !length(keys(scope(e, 'main'))));
	e.h.devices.main = 'not a device id';
	ok('a device id of another shape is refused the same way',
		refused(register(e, 'main', null), 'invalid_input', 'choose an AirVPN device') && !length(e.j.requests));
}
{
	let e = env();
	session(e);
	e.j.store_error = true;
	ok('a registration store that cannot be read is a provider error, not an empty list',
		refused(register(e, 'main', null), 'provider', 'registration store cannot be read') && !length(e.j.requests));
}
{
	let e = env();
	session(e);
	e.j.secrets.cooldown_until = e.t0 + 600;
	ok('the account cooldown refuses the registration before any request',
		refused(register(e, 'main', null), 'rate_limited') && !length(e.j.requests));
}
{
	// Two instances choosing one device, one after the other.
	let e = env();
	session(e);
	let first = register(e, 'main', null);
	ok('the first instance binds the device', first.ok === true, first);
	e.h.devices.second = 'D1';
	let second = register(e, 'second', null);
	ok('the second instance is refused: the device is used by the first',
		refused(second, 'invalid_input', 'device D1 is used by instance main; choose another') && length(e.j.requests) == 3,
		second);
	ok('that refusal costs no request and stores nothing', !length(keys(scope(e, 'second'))));
	e.j.registrations.second = { provider: 'airvpn', account: 'airvpn1', registration: { id: 'D3' },
		pending: { previous: { provider: 'airvpn', account: 'airvpn1', registration: { id: 'D4' } } } };
	e.h.devices.third = 'D4';
	ok('a device another instance may still get back through a repair counts as used too',
		refused(register(e, 'third', null), 'invalid_input', 'device D4 is used by instance second; choose another') &&
		length(e.j.requests) == 3);
	delete e.j.registrations.second;
}

// ── register_key: the device list ────────────────────────────────────────
{
	let e = env();
	session(e);
	let r = register(e, 'main', null);
	let q = e.j.requests[0] || {};
	ok('the device list is a GET with the API key in its header only', r.ok === true && q.method == 'GET' &&
		q.url == W.BASE + '/devices/?format=json' && q.timeout == 10 && q.headers['API-KEY'] == W.KEY, q);
	eq('it is asked first, then the server list, then the generator', asked(e), [ 'devices', 'status', 'generator' ]);
}
for (let gone in [ 'absent', 'deleted' ]) {
	let e = env();
	session(e);
	if (gone == 'absent')
		e.world.devices = filter(e.world.devices, function(d) { return d.id != 'D1'; });
	else
		device_of(e, 'D1').status = 'deleted';
	let r = register(e, 'main', null);
	ok('a device which is ' + gone + ' is refused: it no longer exists',
		refused(r, 'invalid_input', 'the chosen AirVPN device no longer exists; choose another') &&
		asked_is(e, [ 'devices' ]) && !length(keys(scope(e, 'main'))), r);
}
{
	let e = env();
	session(e);
	device_of(e, 'D1').status = 'create';
	let r = register(e, 'main', null);
	ok('a device still being created is busy',
		refused(r, 'busy', 'AirVPN is still creating this device; apply again shortly') && asked_is(e, [ 'devices' ]), r);
}
for (let status in [ 'ready', 'create' ]) {
	let e = env();
	session(e);
	device_of(e, 'D1').name = 'burrow-removing-abc123';
	device_of(e, 'D1').status = status;
	let r = register(e, 'main', null);
	ok('a device being removed from the account is refused, whatever its status (' + status + ')',
		refused(r, 'invalid_input', 'this device is being removed from your AirVPN account; choose another or Restore it') &&
		asked_is(e, [ 'devices' ]), r);
}
for (let why in [ 'a duplicate name', 'an empty name', 'a multi-line name', 'an overlong name' ]) {
	let e = env();
	session(e);
	if (why == 'a duplicate name')
		device_of(e, 'F1').name = D1.name;
	else if (why == 'an empty name')
		device_of(e, 'D1').name = '  ';
	else if (why == 'a multi-line name')
		device_of(e, 'D1').name = 'burrow\nx';
	else
		device_of(e, 'D1').name = sprintf('%0129d', 0);
	let r = register(e, 'main', null);
	ok('a device with ' + why + ' is refused before the generator is asked',
		refused(r, 'invalid_input', 'rename it in the Client Area first') && asked_is(e, [ 'devices' ]), r);
}
{
	// What the service says about a device never reaches the caller.
	let e = env();
	session(e);
	e.world.error = 'Device ' + PRIVATE_D1 + ' is not allowed';
	let r = register(e, 'main', null);
	ok('a refused device list is a provider error without the service\'s text',
		refused(r, 'provider', 'the device list could not be read') && !quoted(sprintf('%J', r), [ 'not allowed' ]) &&
		asked_is(e, [ 'devices' ]), r);
	e.world.error = 'Not authorized';
	r = register(e, 'main', null);
	ok('a refused session on the device list is session_expired, and the key is dropped',
		refused(r, 'session_expired', 'sign in again') && e.j.secrets.token == null, r);
	e.world.error = 'Too many requests';
	session(e);
	r = register(e, 'main', null);
	ok('a rate limit on the device list keeps its retry hint and writes the cooldown',
		refused(r, 'rate_limited', 'rate limiting') && field(r, 'retry_after') == 600 &&
		e.j.secrets.cooldown_until == e.t0 + 600, r);
	e.world.error = null;
	e.world.scenario = 'network_down';
	delete e.j.secrets.cooldown_until;
	r = register(e, 'main', null);
	ok('a dead link on the device list is a network error, and the session survives',
		refused(r, 'network', 'the device list could not be reached') && e.j.secrets.token == W.KEY, r);
	e.world.scenario = 'ok';
	e.world.devices_error = { status: 200, body: { result: 'ok' } };
	r = register(e, 'main', null);
	ok('an answer without a device list is a provider error',
		refused(r, 'provider', 'no device list') && asked(e)[length(asked(e)) - 1] == 'devices', r);
}

// ── register_key: server, generator and proof ────────────────────────────
{
	let e = env();
	session(e);
	let r = register(e, 'main', null);
	let status = e.j.requests[1] || {}, gen = e.j.requests[2] || {};
	ok('without a pinned server the public server list is asked without a key',
		status.url == W.BASE + '/status/?format=json' && status.timeout == 15 && status.headers['API-KEY'] == null, status);
	ok('and the generator is asked for the first server of that list and the device\'s name',
		r.ok === true && FIRST.id == 'Achernar' && index(gen.url, 'servers=Achernar&device=burrow-a1b2c3&') >= 0 &&
		gen.timeout == 15 && gen.headers['API-KEY'] == W.KEY, gen);
}
{
	let e = env();
	session(e);
	e.h.pin = 'Adhara';
	let r = register(e, 'main', null);
	ok('with a pinned server the generator is asked for it, and the server list is not read',
		r.ok === true && asked_is(e, [ 'devices', 'generator' ]) &&
		index((e.j.requests[1] || {}).url || '', 'servers=Adhara&') >= 0, r);
}
{
	let e = env();
	session(e);
	e.world.status_doc = { result: 'ok', servers: [] };
	let r = register(e, 'main', null);
	ok('with no server to name, the registration is refused',
		refused(r, 'provider', 'no server is available') && asked_is(e, [ 'devices', 'status' ]), r);
	e.world.status_doc = SAMPLE;
	let respond = e.world.respond;
	e.world.respond = function(req) {
		return (index(req.url, '/status/') >= 0) ? { status: 503, body: 'unavailable' } : respond(req);
	};
	r = register(e, 'main', null);
	ok('a server list that cannot be read keeps its class, as a network error',
		refused(r, 'network', 'the server list could not be reached') &&
		asked_is(e, [ 'devices', 'status', 'devices', 'status' ]), r);
}
{
	// The generator answers Default's configuration for a name it does not know.
	let e = env();
	session(e);
	let conf = e.world.conf;
	e.world.conf = function(name) { return conf('Default'); };
	let r = register(e, 'main', null);
	ok('another device\'s configuration is refused as busy, and nothing is stored',
		refused(r, 'busy', 'AirVPN sent another device\'s configuration; try again shortly') &&
		asked_is(e, [ 'devices', 'status', 'generator' ]) && !length(keys(scope(e, 'main'))), r);
	e.world.conf = conf;
	device_of(e, 'D1').wireguard_public_key = PUBLIC_D2;
	r = register(e, 'main', null);
	ok('a configuration whose key is not the one listed now is refused the same way',
		refused(r, 'busy', 'another device') && !length(keys(scope(e, 'main'))), r);
}
{
	let e = env();
	session(e);
	let conf = e.world.conf;
	e.world.generator_doc = { error: 'Too many requests ' + PSK_D1 };
	let r = register(e, 'main', null);
	ok('a rate-limited generator keeps its class and retry hint, without its text',
		refused(r, 'rate_limited') && field(r, 'retry_after') == 600 && !quoted(sprintf('%J', r), [ PSK_D1 ]) &&
		!length(keys(scope(e, 'main'))), r);
	delete e.j.secrets.cooldown_until;
	e.world.generator_doc = { error: 'Not authorized' };
	r = register(e, 'main', null);
	ok('a refused session on the generator is session_expired',
		refused(r, 'session_expired') && e.j.secrets.token == null, r);
	session(e);
	e.world.generator_doc = null;
	e.world.conf = function(name) { return replace(conf(name), PRIVATE_D1, 'not-a-key'); };
	r = register(e, 'main', null);
	ok('a configuration this router cannot use is a provider error naming the parser\'s reason',
		refused(r, 'provider', 'PrivateKey') && !length(keys(scope(e, 'main'))), r);
	e.world.conf = function(name) { return 'garbage\n'; };
	r = register(e, 'main', null);
	ok('text which is no configuration is refused too',
		refused(r, 'provider') && !length(keys(scope(e, 'main'))), r);
	e.world.conf = conf;
	e.h.exec = function(argv, stdin) { return { code: 1, stdout: '' }; };
	r = register(e, 'main', null);
	ok('a failing wg pubkey is a provider error, and nothing is stored',
		refused(r, 'provider', 'wg pubkey') && !length(keys(scope(e, 'main'))), r);
}

// ── register_key: the registration ───────────────────────────────────────
{
	let e = env();
	session(e);
	let r = register(e, 'main', null);
	ok('a registration succeeds and is a valid result with a valid registration', r.ok === true &&
		!length(C.validate_result(r)) && !length(C.validate_registration(r.registration, A.capabilities)), r);
	eq('it carries the device\'s private key, the listed public key, its addresses and resolvers, and the device',
		r.registration, { private_key: PRIVATE_D1, public_key: PUBLIC_D1, addresses: D1.addresses, dns: DNS, id: D1.id,
			name: D1.name, refresh_at: e.t0 + WEEK });
	eq('the preshared key is kept by the device\'s full id, in one field, and nothing else is stored',
		scope(e, 'main'), { psks: { D1: PSK_D1 } });
	ok('the preshared key is not part of the answer', index(sprintf('%J', r), PSK_D1) < 0);
	ok('wg pubkey was asked with the private key on stdin and nothing in its argv', length(e.j.execs) == 1 &&
		e.j.execs[0][0] == 'wg' && e.j.execs[0][1] == 'pubkey' && !quoted(sprintf('%J', e.j.execs), SECRETS), e.j.execs);
	eq('the context lists the instance as holding the device', e.b.account().account_registrations(),
		[ { instance: 'main', id: 'D1' } ]);
	e.h.devices.main = 'D2';
	e.b.forgotten('main');
	let again = register(e, 'main', null);
	ok('a later registration of another device stores its key too and leaves the first one alone',
		again.ok === true && keys_are(psks(e, 'main'), [ 'D1', 'D2' ]) && psk_of(e, 'main', 'D1') == PSK_D1,
		psks(e, 'main'));
}
{
	// A store field name may be 64 characters, as a device id may: the keys
	// are kept by the full id, so two devices whose ids share their first
	// sixty characters keep a key each.
	let e = env();
	session(e);
	let shared = sprintf('%060d', 7);
	device_of(e, 'D1').id = shared + 'x';
	device_of(e, 'D2').id = shared + 'xyzw';
	e.h.devices.main = shared + 'x';
	ok('(setup) the instance binds a device whose id is 61 characters', register(e, 'main', null).ok === true);
	e.b.forgotten('main');
	e.h.devices.main = shared + 'xyzw';
	ok('(setup) then one whose id shares those sixty characters and is 64 long', register(e, 'main', null).ok === true);
	ok('each keeps its own preshared key under its full id', psk_of(e, 'main', shared + 'x') == PSK_D1 &&
		psk_of(e, 'main', shared + 'xyzw') == PSK_D2, psks(e, 'main'));
}
{
	let e = env();
	session(e);
	let ctx = e.b.instance('main'), inner = ctx.instance_secrets;
	ctx.instance_secrets = { get: (k) => inner.get(k), delete: (k) => inner.delete(k), set: function() { return false; } };
	let r = keep(invoke(() => A.register_key(ctx, null, null)));
	ok('a preshared key the store will not have is a provider error, and no registration is returned',
		refused(r, 'provider', 'could not be stored') && psk_of(e, 'main', 'D1') == null, r);
}

// ── register_key: renewal ────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let first = register(e, 'main', null);
	let before = length(e.j.requests);
	device_of(e, 'D1').name = 'living-room';
	e.h.devices.main = 'D2';
	let r = register(e, 'main', stored(first));
	let gen = e.j.requests[before + 2] || {};
	ok('a renewal keeps the device the instance holds, whatever the option says now, and asks by the listed name',
		r.ok === true && r.registration.id == 'D1' && r.registration.name == 'living-room' &&
		index(gen.url, 'device=living-room&') >= 0 &&
		asked_is(e, [ 'devices', 'status', 'generator', 'devices', 'status', 'generator' ]), r);
	eq('and the stored key is the same one, under the same id', psks(e, 'main'), { D1: PSK_D1 });
	device_of(e, 'D1').name = D1.name;
}
{
	let e = env();
	session(e);
	let first = register(e, 'main', null);
	let conf = e.world.conf;
	e.world.conf = function(name) { return replace(conf(name), PSK_D1, PSK_D2); };
	let r = register(e, 'main', stored(first));
	ok('a renewal whose configuration carries another preshared key is refused',
		refused(r, 'provider', 'AirVPN changed this device\'s preshared key; use Change device to set it up again'), r);
	ok('and the stored key is not overwritten, while the next renewal is postponed',
		psk_of(e, 'main', 'D1') == PSK_D1 && type(backoff(e, 'main').after) == 'int', backoff(e, 'main'));
	e.world.conf = conf;
	e.j.instance_secrets.main = {};
	r = register(e, 'main', stored(first));
	ok('a renewal without a stored key to compare is refused as well, and stores no key',
		refused(r, 'provider', 'use Change device to set it up again') && !length(keys(psks(e, 'main'))), r);
}
{
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let held = sprintf('%J', psks(e, 'main')), d = device_of(e, 'D1');
	// Each is a forced renewal: one failure would otherwise postpone the next.
	let forced = { force: true };
	e.world.devices = filter(e.world.devices, function(x) { return x.id != 'D1'; });
	ok('a renewal of a device that is gone is refused: it no longer exists',
		refused(register(e, 'main', prev, forced), 'invalid_input',
			'the chosen AirVPN device no longer exists; choose another'));
	push(e.world.devices, d);
	d.name = 'burrow-removing-abc123';
	ok('a renewal of a device being removed is refused too',
		refused(register(e, 'main', prev, forced), 'invalid_input', 'is being removed from your AirVPN account'));
	d.name = D1.name;
	d.status = 'create';
	ok('and one still being created is busy',
		refused(register(e, 'main', prev, forced), 'busy', 'is still creating this device'));
	d.status = 'ready';
	device_of(e, 'F1').name = D1.name;
	ok('and one whose name is no longer unique',
		refused(register(e, 'main', prev, forced), 'invalid_input', 'rename it in the Client Area first'));
	ok('through all of which the stored key is untouched',
		sprintf('%J', psks(e, 'main')) == held, psks(e, 'main'));
}

// ── the renewal backoff ──────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let conf = e.world.conf;
	e.world.conf = function(name) { return conf('Default'); };
	let waits = [], after = null;
	for (let i = 0; i < 9; i++) {
		let now = (after == null) ? e.t0 : after;
		let quiet = true;
		if (after != null) {
			e.b.set_now(after - 1);
			let before = length(e.j.requests);
			quiet = refused(register(e, 'main', prev), 'busy', 'the last renewal') && length(e.j.requests) == before;
		}
		e.b.set_now(now);
		let n = length(e.j.requests);
		let r = register(e, 'main', prev);
		ok(sprintf('try %d: one second before the deadline nothing is asked; at it the renewal goes out (3 requests)', i + 1),
			quiet && refused(r, 'busy', 'another device') && length(e.j.requests) == n + 3, { r: r, asked: asked(e) });
		push(waits, backoff(e, 'main').wait);
		after = backoff(e, 'main').after;
	}
	eq('the wait doubles from five minutes and stops at six hours', waits,
		[ 300, 600, 1200, 2400, 4800, 9600, 19200, 21600, 21600 ]);
	ok('the deadline is stored with it', backoff(e, 'main').after == e.t0 + sum(waits));
	let forced = register(e, 'main', prev, { force: true });
	ok('a renewal the core forces goes to the service before the deadline',
		refused(forced, 'busy', 'another device') && length(e.j.requests) == 33 && backoff(e, 'main').wait == 21600,
		length(e.j.requests));
	e.world.conf = conf;
	e.b.set_now(backoff(e, 'main').after);
	let handed = register(e, 'main', prev);
	ok('a renewal that is answered postpones the next one until the core confirms it',
		handed.ok === true && backoff(e, 'main').wait == 21600 && backoff(e, 'main').after == e.t0 + sum(waits) + 21600,
		backoff(e, 'main'));
}
// A renewal is not over when this module answers it: the core still has to
// record it and give the interface its key. So an answer arms the backoff
// like a refusal and remembers what it handed out, and the next renewal
// ends the backoff only when the core hands that very registration back.
{
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	e.b.set_now(e.t0 + 30);
	let first = register(e, 'main', prev);
	ok('(setup) a renewal is answered', first.ok === true, first);
	ok('and arms the base wait, remembering what it handed out', backoff(e, 'main').wait == 300 &&
		backoff(e, 'main').after == e.t0 + 330 && type(backoff(e, 'main').handed) == 'object', backoff(e, 'main'));
	e.b.set_now(e.t0 + 60);
	let n = length(e.j.requests);
	let again = register(e, 'main', prev);
	ok('asked again before it is confirmed, it is busy without a request',
		refused(again, 'busy', 'is not confirmed yet') && length(e.j.requests) == n, again);
	e.b.set_now(e.t0 + 330);
	n = length(e.j.requests);
	again = register(e, 'main', prev);
	ok('the core still hands back the old registration, so the answer was not recorded: the renewal goes out again',
		again.ok === true && length(e.j.requests) == n + 3, again);
	ok('and the lost one counts as a failure: the next window is twice as long', backoff(e, 'main').wait == 600 &&
		backoff(e, 'main').after == e.t0 + 930, backoff(e, 'main'));
	// The core recorded that one. A week later the record is due again.
	let committed = stored(again);
	e.b.set_now(e.t0 + 330 + WEEK + 1);
	n = length(e.j.requests);
	let later = register(e, 'main', committed);
	ok('a renewal the core hands back is confirmed: the next one goes out at once, from the base wait again',
		later.ok === true && length(e.j.requests) == n + 3 && backoff(e, 'main').wait == 300, backoff(e, 'main'));
}
{
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let conf = e.world.conf;
	e.b.set_now(e.t0 + 30);
	ok('(setup) a renewal is answered', register(e, 'main', prev).ok === true);
	e.world.conf = function(name) { return conf('Default'); };
	e.b.set_now(e.t0 + 330);
	let r = register(e, 'main', prev);
	ok('a renewal lost at the core and then refused by the service counts as two failures',
		refused(r, 'busy', 'another device') && backoff(e, 'main').wait == 1200 &&
		backoff(e, 'main').after == e.t0 + 330 + 1200, backoff(e, 'main'));
}
{
	// Two answers in one second: a renewal's own renewal time lies a second
	// after the record's, so the core's record always tells the answer apart.
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let r = register(e, 'main', prev);
	ok('(setup) a renewal in the same second as the registration is answered, its renewal time a second later',
		r.ok === true && r.registration.refresh_at == prev.refresh_at + 1, r);
	e.b.set_now(e.t0 + 1);
	r = register(e, 'main', stored(r));
	ok('and the recorded answer confirms it right away: no doubling, the base wait', r.ok === true &&
		backoff(e, 'main').wait == 300, backoff(e, 'main'));
}
{
	// The guard which admits a renewal must be kept before anything is asked
	// of the service: a store which refuses it admits nothing.
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let ctx = e.b.instance('main'), inner = ctx.instance_secrets;
	ctx.instance_secrets = { get: (k) => inner.get(k), set: function() { return false; },
		delete: function() { return false; } };
	let n = length(e.j.requests);
	let r = keep(invoke(() => A.register_key(ctx, null, prev)));
	ok('a renewal whose guard the store will not keep is refused, in burrow\'s own words, before any request',
		refused(r, 'provider', 'guard could not be kept') && !quoted(msg(r), [ PSK_D1 ]) && length(e.j.requests) == n, r);
	r = keep(invoke(() => A.register_key(ctx, null, prev, { force: true })));
	ok('a forced one too', refused(r, 'provider', 'guard could not be kept') && length(e.j.requests) == n, r);
}
{
	// Timing kept in the store is bounded before it is used, whatever it says.
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let conf = e.world.conf;
	e.world.conf = function(name) { return conf('Default'); };
	e.j.instance_secrets.main = { renewal: { wait: 9223372036854775808, after: e.t0 - 1, handed: null } };
	let r = register(e, 'main', prev);
	ok('a stored wait too large to be a wait counts as the cap at most',
		refused(r, 'busy', 'another device') && type(backoff(e, 'main').wait) == 'int' &&
		backoff(e, 'main').wait >= 300 && backoff(e, 'main').wait <= 21600, backoff(e, 'main'));
	e.j.instance_secrets.main = { renewal: { wait: 300, after: e.t0 + 4000 * 365 * 86400, handed: null } };
	let n = length(e.j.requests);
	r = register(e, 'main', prev);
	ok('a stored deadline years ahead waits for the cap at most, and asks nothing meanwhile',
		refused(r, 'busy', 'in about 6 hours') && length(e.j.requests) == n &&
		backoff(e, 'main').after == e.t0 + 21600, r);
	for (let bad in [ -5, 0, 'soon', null ]) {
		e.j.instance_secrets.main = { renewal: { wait: bad, after: e.t0 - 1, handed: null } };
		r = register(e, 'main', prev);
		ok('a stored wait of ' + sprintf('%J', bad) + ' counts as none: the base', refused(r, 'busy', 'another device') &&
			backoff(e, 'main').wait == 300 && backoff(e, 'main').after == e.t0 + 300, backoff(e, 'main'));
	}
}
{
	let e = env();
	session(e);
	e.j.instance_secrets.main = { renewal: { wait: 21600, after: e.t0 + 21600, handed: { before: 'x', after: 'y' } } };
	let r = register(e, 'main', null);
	ok('a first registration is never delayed by a renewal\'s backoff, and clears it', r.ok === true &&
		asked_is(e, [ 'devices', 'status', 'generator' ]) && scope(e, 'main').renewal == null, scope(e, 'main'));
}
{
	// Ten minutes of the daemon's ticks, thirty seconds apart, against a
	// renewal that keeps failing.
	let e = env();
	session(e);
	let prev = stored(register(e, 'main', null));
	let conf = e.world.conf;
	e.world.conf = function(name) { return conf('Default'); };
	let tries = 0, quiet = 0;
	for (let t = 0; t <= 600; t += 30) {
		e.b.set_now(e.t0 + t);
		let n = length(e.j.requests);
		let r = register(e, 'main', prev);
		if (length(e.j.requests) > n)
			tries++;
		else if (refused(r, 'busy', 'the last renewal'))
			quiet++;
	}
	// The registration itself asked three; the ten minutes add six.
	ok('ten minutes of ticks cost two attempts and six requests; the other nineteen are refused without any',
		tries == 2 && length(e.j.requests) == 9 && quiet == 19,
		{ tries: tries, requests: length(e.j.requests), quiet: quiet });
}

// ── unregister_key ───────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	let first = register(e, 'main', null);
	let devices = sprintf('%J', e.world.devices), n = length(e.j.requests);
	let r = unregister(e, 'main', stored(first));
	ok('unregistering retains the device and says so, without any request', r.ok === true && r.retained === true &&
		r.message == 'The device burrow-a1b2c3 stays on your AirVPN account; remove it in the Client Area or with Remove ' +
		'below if you no longer need it.' && length(e.j.requests) == n, r);
	ok('the device is still on the account', sprintf('%J', e.world.devices) == devices);
	r = unregister(e, 'main', stored(first));
	ok('unregistering again is not an error', r.ok === true && r.retained === true && length(e.j.requests) == n, r);
	r = unregister(e, 'main', { id: 'D9' });
	ok('a registration without a name names its device by id', r.ok === true &&
		index(r.message, 'The device D9 stays on your AirVPN account') == 0, r);
	eq('and without a registration there is nothing to say', unregister(e, 'main', null), { ok: true });
}

// ── peer ─────────────────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	ok('peer() before any registration is refused with invalid_input, without a request',
		refused(peer(e, 'main', LIST[0], 'standard', null), 'invalid_input', 'no registered device') &&
		!length(e.j.requests));
	ok('peer() needs an instance context',
		refused(keep(A.peer(e.b.account(), LIST[0], 'standard', null)), 'invalid_input'));
}
{
	let e = env();
	session(e);
	ok('(setup) the instance is registered', register(e, 'main', null).ok === true);
	let execs = length(e.j.execs), requests = length(e.j.requests);
	let p = peer(e, 'main', LIST[0], 'standard', null);
	ok('a registered instance gets a valid peer, offline', p.ok === true && !length(C.validate_peer(p.peer)) &&
		length(e.j.requests) == requests && length(e.j.execs) == execs, p);
	eq('entry 1 on port 1637: the server\'s first entry address, the shared key, the device\'s preshared key', p.peer, {
		endpoint_host: LIST[0].endpoints[0].host, endpoint_port: 1637, public_key: SERVER_KEY,
		allowed_ips: [ '0.0.0.0/0', '::/0' ], preshared_key: PSK_D1, persistent_keepalive: 15 });
	e.h.entry = '3';
	e.h.port = '47107';
	p = peer(e, 'main', LIST[0], 'standard', null);
	eq('entry 3 on port 47107: the server\'s third entry address',
		[ p.ok, peer_of(p).endpoint_host, peer_of(p).endpoint_port ], [ true, LIST[0].endpoints[1].host, 47107 ]);
	e.h.entry = '1';
	e.h.port = '51820';
	p = peer(e, 'main', LIST[0], 'standard', null);
	ok('port 51820 is not offered on entry 1',
		refused(p, 'invalid_input', '51820') && length(e.j.requests) == requests, p);
	e.h.port = '1637';
	e.h.devices.main = 'D2';
	e.j.instance_secrets.main.psks = { ...psks(e, 'main'), D2: PSK_D2 };
	p = peer(e, 'main', LIST[0], 'standard', null);
	ok('the preshared key is the committed registration\'s, not the one the option names now', p.ok === true &&
		peer_of(p).preshared_key == PSK_D1, p);
}
{
	// A server whose two entries carry different keys.
	let e = env();
	session(e);
	register(e, 'main', null);
	let server = { id: 'Synthetic', hop_modes: [ 'standard' ], endpoints: [
		{ host: '192.0.2.1', host6: '2001:db8::1', port: 1637, public_key: PUBLIC_D1 },
		{ host: '192.0.2.2', host6: '2001:db8::2', port: 1637, public_key: PUBLIC_D2 } ] };
	let one = peer(e, 'main', server, 'standard', null);
	e.h.entry = '3';
	let three = peer(e, 'main', server, 'standard', null);
	e.h.entry = '1';
	eq('the peer carries the key of the entry it goes to', [ one.ok, peer_of(one).public_key, peer_of(one).endpoint_host,
		three.ok, peer_of(three).public_key, peer_of(three).endpoint_host ],
		[ true, PUBLIC_D1, '192.0.2.1', true, PUBLIC_D2, '192.0.2.2' ]);
	let bare = peer(e, 'main', { id: 'Bare', hop_modes: [ 'standard' ], endpoints: [ { host: '192.0.2.5', port: 1637 } ] },
		'standard', null);
	ok('a server whose entry carries no key is refused', refused(bare, 'invalid_input'));
}
{
	let e = env();
	session(e);
	register(e, 'main', null);
	let n = length(e.j.requests);
	let r = peer(e, 'main', LIST[0], 'multihop', null);
	ok('a hop mode the provider does not offer is refused', refused(r, 'invalid_input') && length(e.j.requests) == n, r);
	r = peer(e, 'main', { ...LIST[0], hop_modes: [] }, 'standard', null);
	ok('a server which does not carry the mode is refused', refused(r, 'invalid_input') && length(e.j.requests) == n, r);
	r = peer(e, 'main', LIST[0], 'standard', LIST[1]);
	ok('the standard mode takes no entry server', refused(r, 'invalid_input', 'no entry') && length(e.j.requests) == n, r);
}
{
	let e = env();
	session(e);
	let bound = register(e, 'main', null);
	register(e, 'second', null);
	eq('each instance gets its own device\'s preshared key',
		[ peer_of(peer(e, 'main', LIST[0], 'standard', null)).preshared_key,
			peer_of(peer(e, 'second', LIST[0], 'standard', null)).preshared_key ],
		[ PSK_D1, PSK_D2 ]);
	e.b.forgotten('main');
	ok('an instance whose registration was forgotten is refused again',
		refused(peer(e, 'main', LIST[0], 'standard', null), 'invalid_input', 'no registered device'));
	e.b.registered('main', bound);
	e.j.instance_secrets.main = {};
	ok('a committed registration without its stored key is refused',
		refused(peer(e, 'main', LIST[0], 'standard', null), 'invalid_input', 'preshared key'));
	e.j.instance_secrets.main.psks = { D1: PSK_D1 };
	e.j.store_error = true;
	ok('a registration store that cannot be read is a provider error, never "no device"',
		refused(peer(e, 'main', LIST[0], 'standard', null), 'provider', 'registration store cannot be read'));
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
	let text = join('\n, ', [ join('\n', lines), join('\n', messages), join('\n', argv) ]);
	ok('no API key, private key or preshared key reaches a log line, an error message or a command line',
		!quoted(text, SECRETS), { lines: length(lines), messages: length(messages) });
	ok('the binding itself logs nothing: the core writes its own lines', length(lines) == 0, lines);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN BIND TESTS PASSED');
exit(fails ? 1 : 0);
