#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The context double (tests/contract/ctx.uc) where the contract suite
// depends on it answering as the core's context does (burrow.ctx): which
// registrations the instances of an account hold (account_registrations),
// as the suite records them from the provider's answers, and the options
// each context gets. The core's answer is the reference throughout: the
// same store is given to both, and they must agree. Run via tests/run.sh.

'use strict';

import { writefile, unlink } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const CTXD = loadfile(HERE + '/contract/ctx.uc')();
const CTX = require('burrow.ctx');
const R = require('burrow.registration');
const C = require('burrow.contract');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
		return;
	}
	fails++;
	printf('FAIL %s\n', label);
	if (detail != null)
		printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
}
const js = (v) => sprintf('%J', v);
// The value of an expression, or what it threw: a check on it must not
// take the file down.
let tried = function(f) {
	try {
		return f();
	} catch (e) {
		return 'threw: ' + ((type(e) == 'object') ? e.message : e);
	}
};

// ── account_registrations: the double and the core over one store ────────

// A registration and a store record, as the core writes them.
function reg(id, extra) {
	let r = { addresses: [ '10.64.1.2/32' ], name: 'router', expires_at: time() + 86400 };
	if (id != null)
		r.id = id;
	for (let k, v in (extra || {}))
		r[k] = v;
	return r;
}
function rec(provider, account, registration, extra) {
	let r = { provider: provider, registration: registration, registered_at: time() - 60 };
	if (account != null)
		r.account = account;
	for (let k, v in (extra || {}))
		r[k] = v;
	return r;
}
// The account's registrations and its neighbours': another account's, another
// provider's, one from before accounts, an address reservation only, and
// repair marks whose earlier registration may still come back.
const STORE = {
	a1: rec('testprov', 'testprov1', reg('D1', { secret_hint: 'S3CRET-A1' }), { public_key: 'PUB-A1' }),
	a2: rec('testprov', 'testprov1', reg('D2'), { pending: { tag: '0011223344556677', stage: 'register',
		previous: rec('testprov', 'testprov1', reg('D9')) } }),
	// A mark whose earlier registration is of the same device: one entry.
	a3: rec('testprov', 'testprov1', reg('D3'), { pending: { tag: '1122334455667788', stage: 'renew',
		previous: rec('testprov', 'testprov1', reg('D3')) } }),
	// Its earlier registration made under another account: that account's.
	a4: rec('testprov', 'testprov1', reg('D6'), { pending: { tag: '2233445566778899', stage: 'register',
		previous: rec('testprov', 'testprov2', reg('D7')) } }),
	b1: rec('testprov', 'testprov2', reg('D1')),
	o1: rec('otherprov', 'testprov1', reg('D3')),
	q1: rec('otherprov', null, reg('D4')),
	r1: { registration: null, alloc: { v4: '10.1.1.1', state: 'active' } },
	n1: rec('testprov', 'testprov1', reg(null)),
	// Registrations naming a device as something else than a non-empty
	// string: none, as far as the core is concerned.
	i1: rec('testprov', 'testprov1', reg(42)),
	i2: rec('testprov', 'testprov1', reg(''))
};

const PROVIDER = { id: 'testprov', capabilities: {} };
// The core's context, reading the store file.
function core(account, instance) {
	let o = { provider: PROVIDER, instance: instance, settings: {}, options: {}, sink: function() {} };
	if (account != null)
		o.scope = { kind: 'account', id: account };
	return CTX.make(o);
}
// The double's backing over the same store as the suite records it. A store
// that is not an object is one the core cannot read: the double is told so
// (journal.store_error), which is its way of saying the same.
function double(account, doc) {
	let b = CTXD.make({ provider: 'testprov', account: account });
	b.journal.registrations = (type(doc) == 'object') ? CTXD.clone(doc) : {};
	b.journal.store_error = (type(doc) == 'object') ? null : 'the store cannot be read';
	return b;
}
let put = function(doc) { writefile(R.STORE, (type(doc) == 'string') ? doc : sprintf('%J', doc)); };
// One context of each over one store, the core's (reading the file) and the
// double's (over what the suite recorded): what each answered.
let both = function(doc, account, instance) {
	put(doc);
	let a = tried(function() { return core(account, instance).account_registrations(); });
	let ctx = double(account, doc);
	let b = tried(function() {
		return ((instance == null) ? ctx.account() : ctx.instance(instance)).account_registrations();
	});
	return { a: a, b: b };
};
// ... and a check that they agree, and that the answer is `want` (a JSON
// text; 'null' for what cannot be read or told).
let agree = function(label, doc, account, instance, want) {
	let r = both(doc, account, instance);
	check(label, js(r.a) == js(r.b) && js(r.a) == want, sprintf('core %J, double %J, want %s', r.a, r.b, want));
	return r;
};

unlink(R.STORE);
agree('over an empty store both answer an empty list', {}, 'testprov1', null, js([]));
// What the account holds: its instances' registrations of its provider, and
// a device a repair mark may still put back, listed after the instance's
// current one; never another account's, another provider's or a bare
// address reservation.
const want_a = [ { instance: 'a1', id: 'D1' }, { instance: 'a2', id: 'D2' }, { instance: 'a2', id: 'D9' },
	{ instance: 'a3', id: 'D3' }, { instance: 'a4', id: 'D6' }, { instance: 'i1', id: null },
	{ instance: 'i2', id: null }, { instance: 'n1', id: null } ];
const want_b = [ { instance: 'a4', id: 'D7' }, { instance: 'b1', id: 'D1' } ];
agree('an account context answers as the core does', STORE, 'testprov1', null, js(want_a));
agree('and an instance context of the account the same', STORE, 'testprov1', 'a1', js(want_a));
agree('another account sees only its own, an earlier registration made under it included', STORE, 'testprov2', null, js(want_b));
agree('an account with no registrations: an empty list', STORE, 'testprov3', null, js([]));
agree('the provider\'s own scope holds the records made without an account: here none of its provider', STORE, null, null, js([]));
agree('a record of the provider from before accounts is the provider\'s own to see',
	{ ...STORE, p1: rec('testprov', null, reg('D4')) }, null, null, js([ { instance: 'p1', id: 'D4' } ]));
agree('and no account can tell whether such a record was its own: null, as the core answers',
	{ ...STORE, p1: rec('testprov', null, reg('D4')) }, 'testprov1', null, 'null');
agree('an address reservation only is no registration: the list is as before', { ...STORE,
	x1: { registration: null, alloc: { v4: '10.1.1.2', state: 'reserved', token: 'x' } } }, 'testprov1', null, js(want_a));

// An entry whose owner cannot be told, in either scope: never "none".
let unknowns = [
	[ 'an entry that is a string', 'a string' ],
	[ 'an entry that is an array', [ 1 ] ],
	[ 'a registration that is not an object', { provider: 'testprov', account: 'testprov1', registration: 'D1' } ],
	[ 'a registration without a provider', { account: 'testprov1', registration: reg('D5') } ],
	[ 'a registration without a provider or an account', { registration: reg('D5') } ],
	[ 'a provider that is no provider id', { provider: 'Test Prov', account: 'testprov1', registration: reg('D5') } ],
	[ 'an account that is no account id', { provider: 'testprov', account: '../x1', registration: reg('D5') } ],
	[ 'a repair mark whose earlier registration has no provider', { provider: 'testprov', account: 'testprov1',
		registration: reg('D5'), pending: { tag: '3344556677889900', stage: 'renew',
		previous: { account: 'testprov1', registration: reg('D8') } } } ]
];
for (let u in unknowns) {
	agree(sprintf('%s answers null in an account, as the core does', u[0]), { ...STORE, x1: u[1] }, 'testprov1', null, 'null');
	agree(sprintf('  and in the provider\'s own scope (%s)', u[0]), { ...STORE, x1: u[1] }, null, null, 'null');
}

// A store that cannot be read is never an empty one.
for (let bad in [ '{"a1": ', '[]', '"text"' ])
	agree(sprintf('a store holding %J answers null, as the core does', bad), bad, 'testprov1', null, 'null');
check('the double says so in an instance context too',
	js(tried(function() { return double('testprov1', '{"a1": ').instance('a1').account_registrations(); })) == 'null');

let b0 = double('testprov1', STORE);
let held = tried(function() { return b0.account().account_registrations(); });
check('only the instance and the device id are given',
	length(filter(held, (e) => js(sort(keys(e))) != js([ 'id', 'instance' ]))) == 0, held);
let text = js(held);
check('and nothing else of a registration', index(text, 'S3CRET') < 0 && index(text, 'PUB-A1') < 0 &&
	index(text, '10.64.1.2') < 0 && index(text, 'tag') < 0, text);
check('a mark of the same device lists it once', length(filter(held, (e) => e.instance == 'a3')) == 1);
if (type(held) == 'array' && length(held)) {
	held[0].id = 'changed';
	push(held, { instance: 'x', id: 'D7' });
}
check('the answer is a copy: changing it changes nothing',
	js(tried(function() { return b0.account().account_registrations(); })) == js(want_a));
check('and reading writes nothing to what the suite recorded', js(b0.journal.registrations) == js(STORE));
unlink(R.STORE);

// ── what the suite records from the provider's answers ───────────────────

const KEY = 'ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGk=';
const CAPS = { login: 'token', hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ], ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.0.0.1' ] } ], device_limit: null, key_source: 'core', servers_need_login: false,
	features: [], options: [] };
// The same provider with devices of its own: one device, one instance.
const EXCLUSIVE = { ...CAPS, exclusive_devices: true };
function answer(id, extra) {
	let registration = { public_key: KEY, addresses: [ '10.64.1.2/32', 'fd64::1:2/128' ], id: id,
		name: 'router', expires_at: time() + 86400 };
	for (let k, v in (extra || {}))
		registration[k] = v;
	return { ok: true, registration: registration };
}
let held_a = [ { instance: 'main', id: 'D1' } ], held_ab = [ { instance: 'main', id: 'D1' }, { instance: 'second', id: 'D2' } ];
let b = CTXD.make({ provider: 'testprov', account: 'testprov1', capabilities: CAPS });
let held_of = function() { return js(tried(function() { return b.account().account_registrations(); })); };
// The backing's entry points, as the suite calls them.
let registered = function(inst, res) { return tried(function() { return b.registered(inst, res); }); };
let forgotten = function(inst) { return tried(function() { return b.forgotten(inst); }); };
check('nothing is held before any registration', held_of() == js([]));
check('a refused register_key() answer records nothing',
	registered('main', { ok: false, error: { code: 'device_limit', message: 'the account is full' } }) === false &&
	held_of() == js([]));
check('an answer whose registration is not a valid one records nothing',
	registered('main', { ok: true, registration: { id: 'D1' } }) === false && held_of() == js([]));
// The core reads no answer that is not a result (burrow.instance call
// validates the envelope before burrow.registration sees one): a valid
// registration inside such an answer is not recorded either.
check('a valid registration inside an answer that is not a valid result records nothing',
	registered('main', { ...answer('D1'), error: { code: 'provider', message: 'a contradictory success' } }) === false &&
	held_of() == js([]));
check('nor one inside an answer that is no object',
	registered('main', 'ok') === false && registered('main', null) === false && held_of() == js([]));
check('a valid registration is held for its instance',
	registered('main', answer('D1')) === true && held_of() == js(held_a));
registered('second', answer('D2'));
check('and another instance its own, listed by instance', held_of() == js(held_ab));
check('a later registration of an instance replaces the one it held: these devices are not exclusive',
	registered('main', answer('D5')) === true &&
	held_of() == js([ { instance: 'main', id: 'D5' }, { instance: 'second', id: 'D2' } ]));
check('an instance name that is none records nothing', registered('../x', answer('D9')) === false && index(held_of(), 'D9') < 0);
let kept = js(tried(function() { return b.journal.registrations; }));
check('nothing of a registration but its device id is kept: no address, no key', index(kept, '10.64.1.2') < 0 &&
	index(kept, KEY) < 0 && index(kept, 'expires_at') < 0, kept);

// A store that cannot be written records nothing, and keeps what it holds.
b.journal.write_refused = true;
check('a store that cannot be written records nothing', registered('third', answer('D7')) === false &&
	index(held_of(), 'D7') < 0);
check('and forgets nothing', forgotten('main') === false && index(held_of(), 'D5') >= 0);
b.journal.write_refused = false;
check('once it can be written again, it records', registered('third', answer('D7')) === true && index(held_of(), 'D7') >= 0);

// The core's unregister is best effort (burrow.registration unregister): an
// unregister_key() that fails is logged and the record is forgotten all the
// same, a retained device too. The local cleanup is its own step, which the
// remote answer does not decide; only the store refusing to write keeps it.
check('the record is forgotten whatever unregister_key() answered', forgotten('main') === true &&
	held_of() == js([ { instance: 'second', id: 'D2' }, { instance: 'third', id: 'D7' } ]));
check('and the instance is no longer in what the suite recorded',
	js(tried(function() { return exists(b.journal.registrations, 'main'); })) == 'false');
check('forgetting an instance without a record is no error', forgotten('fourth') === true);
check('an instance name that is none is not forgotten', forgotten('../x') === false);

// A provider of exclusive devices: a renewal is of the device the instance
// holds (burrow.registration renew refuses another one), so another device
// is never recorded over it.
let x = CTXD.make({ provider: 'testprov', account: 'testprov1', capabilities: EXCLUSIVE });
let xreg = function(inst, res) { return tried(function() { return x.registered(inst, res); }); };
let xh = function() { return js(tried(function() { return x.account().account_registrations(); })); };
xreg('main', answer('D1'));
xreg('second', answer('D2'));
check('of a provider of exclusive devices a first registration is recorded like any', xh() == js(held_ab));
check('and a renewal of the device the instance holds', xreg('main', answer('D1', { name: 'router again' })) === true && xh() == js(held_ab));
check('but a renewal answering another device is not: the instance keeps the device it held',
	xreg('main', answer('D3')) === false && xh() == js(held_ab));
check('nor for the other instance', xreg('second', answer('D3')) === false && xh() == js(held_ab));
check('and a registration is still refused inside an answer that is not a valid result',
	xreg('second', { ...answer('D2'), error: { code: 'provider', message: 'a contradictory success' } }) === false);

// ── the options of each context ──────────────────────────────────────────

let one = { device: 'd1' };
let bo = CTXD.make({ provider: 'testprov', options: one });
let options_of = function(ctx) { return js(tried(function() { return ctx.options; })); };
check('one options object reaches every context as its own copy',
	options_of(bo.instance('main')) == js(one) && options_of(bo.account()) == js(one));
tried(function() { bo.instance('main').options.device = 'changed'; });
check('and a context changing its options changes neither the fixture nor another context',
	one.device == 'd1' && options_of(bo.instance('second')) == js(one));
let bf = CTXD.make({ provider: 'testprov', options: function(instance) {
	return (instance == null) ? { device: 'the account\'s' } : { device: 'of ' + instance };
} });
check('a function of the instance gives each instance its own options',
	options_of(bf.instance('main')) == js({ device: 'of main' }) &&
	options_of(bf.instance('second')) == js({ device: 'of second' }),
	sprintf('%s / %s', options_of(bf.instance('main')), options_of(bf.instance('second'))));
check('and the account\'s own context the options it names for no instance',
	options_of(bf.account()) == js({ device: 'the account\'s' }), options_of(bf.account()));
let bn = CTXD.make({ provider: 'testprov', options: function() { return null; } });
check('a function answering null gives no options', options_of(bn.instance('main')) == js({}));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CONTEXT DOUBLE TESTS PASSED');
exit(fails ? 1 : 0);
