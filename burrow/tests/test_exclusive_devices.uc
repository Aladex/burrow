#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Devices only one instance may use at a time (capabilities.exclusive_devices):
// the core never lets two instances of one account record the same device id.
//
// - The record-time check: a registration naming a device another instance
//   of the account holds is refused under the store's lock, nothing is
//   written to the interface and the registration is given up again; the
//   instance's own renewal passes; another account is not concerned; two
//   processes registering one device at once end in one record.
// - A renewal that answers another device is refused; the record and the
//   interface stay.
// - Clear and delete take the tunnel down and its key off the interface,
//   each step checked, before the registration is forgotten: any failure
//   keeps the record and is returned. A delete removes the instance's
//   section last, so a delete that died half way is finished by the next.
// - An instance whose registration is still recorded without its key on the
//   interface (a clear that died before it forgot it) registers only the
//   device it holds again; another device is refused until it is cleared.
// - Removing a device of the account waits for no apply: while one runs it
//   is refused, and while it runs no apply starts.
// - Every way to a first registration goes through an apply, and every
//   apply holds the apply lock or the rpc write lock.
// - A provider without the capability is treated exactly as before.
//
// Driven through the real apply, clear, delete, renewal and rpcd methods
// with the offline test providers 'exclusive' and 'shared' (fixtures/loader),
// second processes through helpers/exclusive-devices.uc. Run via
// tests/run.sh.

'use strict';

global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, rmdir, stat, lsdir } from 'fs';
import { cursor } from 'uci';

const HERE = getenv('PVT_TESTS');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const _common = require('burrow.common');
const A = require('burrow.apply');
const R = require('burrow.registration');
const I = require('burrow.instance');
const RT = require('burrow.routing');
const T = require('burrow.tunnel');
const CTX = require('burrow.ctx');
const SV = loadfile(HERE + '/fixtures/servers.uc')();
const RPC = loadfile(global.RPCD)().burrow;
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const W = RUN + '/exclusive-devices';

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function js(v) {
	return sprintf('%J', v);
}

// Wait (really) until `cond()` holds, at most `ms`.
function until(cond, ms) {
	for (let t = 0; t < ms; t += 50) {
		if (cond())
			return true;
		sleep(50);
	}
	return cond();
}

// netifd: one plain uplink with a default route; it brings interfaces up and
// accepts the reload.
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp',
		l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0,
			nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
RT.stack_refusal = function(dev) { return null; };
system([ 'rm', '-rf', W ]);
mkdir(W);
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');

// Both providers' server lists, as the core's cache keeps them.
const CACHE = W + '/cache';
mkdir(CACHE);
for (let p in [ 'exclusive', 'shared' ])
	SV.write(SV.doc([ SV.server('NL#1', { country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam' }),
		SV.server('NL#2', { country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam' }) ], p),
		CACHE + '/burrow_servers_' + p + '.json');

// The router: instances of provider `prov` (their account `<prov>1`), each
// { name: device }, and optionally more sections. Every instance has its own
// interface pv_<name>.
function config(prov, devices, more) {
	let b = { globals: { '.type': 'globals', cache_dir: CACHE } };
	for (let n, d in devices)
		b[n] = { '.type': 'instance', provider: prov, interface: 'pv_' + n, enabled: '1', locations: [ 'nl' ],
			[prov + '_device']: d };
	for (let n, v in (more || {}))
		b[n] = v;
	global.MOCK_UCI = { burrow: b, network: {}, firewall: {}, dhcp: {} };
	return cursor();
}
function choose(uci, prov, name, device) {
	uci.set('burrow', name, prov + '_device', device);
	uci.commit('burrow');
}

// The provider's steering and its call log, in its account's store
// (fixtures/loader exclusive).
function store_of(prov) {
	return CTX.make({ provider: I.provider(prov).provider, scope: { kind: 'account', id: prov + '1' },
		options: {} }).secrets;
}
function store_ctx(prov) {
	return CTX.make({ provider: I.provider(prov).provider, scope: { kind: 'account', id: prov + '1' }, options: {} });
}
function fresh(prov) {
	let st = store_of(prov);
	for (let k in [ 'calls', 'pause', 'go', 'renew_id', 'in_register', 'in_remove' ])
		st.delete(k);
}
function calls(prov) {
	return store_of(prov).get('calls') || [];
}
let removed = (prov) => filter(calls(prov), (l) => substr(l, 0, 7) == 'remove ');
function steer(prov, what, value) {
	let st = store_of(prov);
	if (value == null)
		st.delete(what);
	else
		st.set(what, value);
}
function seen(prov, what) {
	return store_of(prov).get(what) != null;
}

// The registration store: instance → device id of its record.
function held() {
	let out = {};
	for (let n, r in R.all())
		if (type(r) == 'object' && type(r.registration) == 'object')
			out[n] = r.registration.id;
	return out;
}
// held() as JSON with its instances in order.
function held_js() {
	let h = held(), o = {};
	for (let n in sort(keys(h)))
		o[n] = h[n];
	return js(o);
}
// No device id is held by two records.
function one_each() {
	let seen = {};
	for (let n, id in held()) {
		if (id != null && seen[id])
			return false;
		seen[id] = true;
	}
	return true;
}
function key_of(uci, iface) {
	return uci.get('network', iface, 'private_key');
}
function psk_of(uci, iface) {
	let p = T.section(uci, iface);
	return p ? uci.get('network', p, 'preshared_key') : null;
}
const PSK = require('burrow.provider.exclusive').psk;
const write_store = R.io.write_store;

// A crash: the `k`th write of the registration store from now dies, as the
// process would. Returns the function that ends it.
function crash_at_write(k) {
	let real = R.io.write_store, seen = 0;
	R.io.write_store = function(all) {
		if (++seen == k)
			die('simulated crash');
		return real(all);
	};
	return function() { R.io.write_store = real; };
}
// What `fn()` answers, or { died } with the exception's message.
function guarded(fn) {
	try {
		return fn();
	} catch (e) {
		return { died: (type(e) == 'object') ? e.message : '' + e };
	}
}
function crashes(fn) {
	try {
		fn();
	} catch (e) {
		return true;
	}
	return false;
}

function reset(prov) {
	unlink(R.STORE);
	// What an earlier apply left of an instance's servers and rotation.
	for (let n in lsdir(RUN) || [])
		if (match(n, /^burrow_rotate_state_.*\.json$/))
			unlink(RUN + '/' + n);
	fresh(prov);
	unlink(STATE + '/ifdown-fails');
	global.MOCK_UCI_REFUSE = [];
	writefile(STATE + '/ubus-reload-ok', '');
}

// ── the record-time check ─────────────────────────────────────────────────
{
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	let ap = A.apply(uci, 'a');
	check('an instance registers the device it chose', ap.state == 'success' && held().a == 'D1', ap);
	ap = A.apply(uci, 'b');
	check('a second instance choosing the same device is refused', ap.state == 'failure' &&
		ap.code == 'invalid_input' && index(ap.error || '', 'is already used by instance a') >= 0, ap);
	check('and the refusal names the device', index(ap.error || '', 'D1') >= 0, ap.error);
	check('nothing of it is recorded', held_js() == js({ a: 'D1' }), held());
	check('its interface is not written', uci.get('network', 'pv_b') == null && key_of(uci, 'pv_b') == null);
	check('its registration is given up again, once', length(filter(calls('exclusive'), (l) => l == 'unregister b D1')) == 1,
		calls('exclusive'));
	let a_key = key_of(uci, 'pv_a');
	ap = A.apply(uci, 'a');
	check('the instance holding the device applies again', ap.state == 'success' && key_of(uci, 'pv_a') == a_key, ap);
	let rn = A.renew_registration(uci, 'a');
	check('and its renewal of the same device passes: it is not refused by its own record', rn.ok === true &&
		held().a == 'D1', rn);
	choose(uci, 'exclusive', 'b', 'D2');
	ap = A.apply(uci, 'b');
	check('another device is registered', ap.state == 'success' && held_js() == js({ a: 'D1', b: 'D2' }), ap);

	// Another account of the same provider is not concerned: its devices
	// are its own.
	reset('exclusive');
	uci = config('exclusive', { a: 'D1' }, {
		exclusive2: { '.type': 'account', provider: 'exclusive', label: 'second', n: '2' },
		c: { '.type': 'instance', account: 'exclusive2', interface: 'pv_c', enabled: '1', locations: [ 'nl' ],
			exclusive_device: 'D1' } });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	ap = A.apply(uci, 'c');
	check('an instance of another account registers its own D1', ap.state == 'success' &&
		held_js() == js({ a: 'D1', c: 'D1' }), ap);

	// A store entry whose owner cannot be told: no device is recorded beside it.
	reset('exclusive');
	uci = config('exclusive', { a: 'D1' });
	writefile(R.STORE, sprintf('%J', { x1: 'not a record' }));
	ap = A.apply(uci, 'a');
	check('beside a store entry of another shape no device is recorded', ap.state == 'failure' &&
		index(ap.error || '', 'cannot be told') >= 0 && key_of(uci, 'pv_a') == null, ap);
	unlink(R.STORE);

	// Records from before the provider declared its devices exclusive may
	// hold one device twice: a renewal of either is refused, not recorded.
	reset('exclusive');
	uci = config('exclusive', { a: 'D1', b: 'D2' });
	check('setup: a and b hold D1 and D2', A.apply(uci, 'a').state == 'success' && A.apply(uci, 'b').state == 'success');
	let st = R.all();
	st.b.registration = { ...st.b.registration, id: 'D1' };
	writefile(R.STORE, sprintf('%J', st));
	let rn2 = A.renew_registration(uci, 'b');
	check('a renewal of a device another record also holds is refused', rn2.ok === false &&
		rn2.error.code == 'invalid_input' && index(rn2.error.message, 'is already used by instance a') >= 0, rn2);
}

// ── a provider without the capability: as before ──────────────────────────
{
	reset('shared');
	let uci = config('shared', { a: 'D1', b: 'D1' });
	let ap = A.apply(uci, 'a'), bp = A.apply(uci, 'b');
	check('without the capability two instances may hold one device', ap.state == 'success' &&
		bp.state == 'success' && held_js() == js({ a: 'D1', b: 'D1' }), [ ap, bp ]);
	check('and nothing is given up', length(filter(calls('shared'), (l) => substr(l, 0, 10) == 'unregister')) == 0,
		calls('shared'));
	ap = A.apply(uci, 'a');
	check('a registration kept by another apply carries no mark, as before', ap.state == 'success' &&
		!exists(R.read('a'), 'exclusive') && !exists(R.read('b'), 'exclusive'), R.read('a'));
	steer('shared', 'renew_id', 'D3');
	let rn = A.renew_registration(uci, 'a');
	check('a renewal answering another device is recorded, as it always was', rn.ok === true && held().a == 'D3', rn);
	steer('shared', 'renew_id', null);
	writefile(STATE + '/ifdown-fails', '1');
	let cl = A.clear_credentials(uci, 'a');
	check('a clear whose ifdown fails still forgets the registration, as before', cl.ok === true &&
		held().a == null, cl);
	let dl = A.delete_instance(uci, 'b');
	check('and so does a delete', dl.ok === true && held().b == null && uci.get('burrow', 'b') == null, dl);
	unlink(STATE + '/ifdown-fails');
	uci = config('shared', { a: 'D1' });
	unlink(R.STORE);
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	R.io.write_store = (all) => false;
	cl = guarded(() => A.clear_credentials(uci, 'a'));
	R.io.write_store = write_store;
	check('a clear whose forget cannot be written answers as before', cl.ok === true && key_of(uci, 'pv_a') == null,
		cl);
	// An instance with a record and no key (a clear that died) registers
	// whatever its provider answers.
	uci = config('shared', { a: 'D1' });
	unlink(R.STORE);
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	uci.delete('network', 'pv_a', 'private_key');
	uci.commit('network');
	check('setup: its record stays, its key is gone', held().a == 'D1' && key_of(uci, 'pv_a') == null);
	choose(uci, 'shared', 'a', 'D2');
	ap = A.apply(uci, 'a');
	check('and the next apply registers the other device, as before', ap.state == 'success' && held().a == 'D2', ap);
}

// ── a renewal that answers another device ────────────────────────────────
{
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1' });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	let before = R.read('a'), key = key_of(uci, 'pv_a'), addrs = uci.get('network', 'pv_a', 'addresses');
	steer('exclusive', 'renew_id', 'D2');
	let rn = A.renew_registration(uci, 'a');
	check('a renewal answering another device is refused', rn.ok === false && rn.error.code == 'provider' &&
		index(rn.error.message, 'D2') >= 0, rn);
	check('the record stays as it was', js(R.read('a')) == js(before), R.read('a'));
	check('and so does the interface', key_of(uci, 'pv_a') == key &&
		js(uci.get('network', 'pv_a', 'addresses')) == js(addrs));
	steer('exclusive', 'renew_id', null);
	rn = A.renew_registration(uci, 'a');
	check('a renewal of the same device passes again', rn.ok === true && held().a == 'D1', rn);
}

// ── changing an instance's device: clear, then a full apply ───────────────
{
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	check('its peer has D1\'s preshared key', psk_of(uci, 'pv_a') == PSK('D1'), psk_of(uci, 'pv_a'));
	let old_key = key_of(uci, 'pv_a');
	choose(uci, 'exclusive', 'a', 'D2');
	let cl = A.clear_credentials(uci, 'a');
	check('a clear goes through', cl.ok === true && held().a == null, cl);
	let ap = A.apply(uci, 'a');
	check('the next apply registers D2', ap.state == 'success' && held().a == 'D2', ap);
	check('the interface holds a new key and D2\'s address', key_of(uci, 'pv_a') != null &&
		key_of(uci, 'pv_a') != old_key && js(uci.get('network', 'pv_a', 'addresses')) == js([ '10.70.2.2/32' ]),
		uci.get('network', 'pv_a', 'addresses'));
	check('and the peer D2\'s preshared key', psk_of(uci, 'pv_a') == PSK('D2'), psk_of(uci, 'pv_a'));
	ap = A.apply(uci, 'b');
	check('D1 is free: another instance registers it', ap.state == 'success' && held_js() == js({ a: 'D2', b: 'D1' }),
		ap);
	check('with D1\'s preshared key', psk_of(uci, 'pv_b') == PSK('D1'));
}

// ── clear: the tunnel stopped and checked before the record is forgotten ──
{
	// A clear that dies after the stop, before it forgot the record.
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	let restore = crash_at_write(1);
	let died = crashes(() => A.clear_credentials(uci, 'a'));
	restore();
	check('setup: the clear dies before it forgets the record', died);
	check('the key is already off the interface, committed', key_of(uci, 'pv_a') == null &&
		global.MOCK_UCI.network.pv_a.private_key == null && uci.get('network', 'pv_a', 'auto') == '0');
	check('and the record still holds D1', held().a == 'D1');

	choose(uci, 'exclusive', 'a', 'D2');
	fresh('exclusive');
	let before = R.read('a');
	let ap = A.apply(uci, 'a');
	check('an apply of it on another device is refused: finish clearing first', ap.state == 'failure' &&
		ap.code == 'busy' && index(ap.error || '', 'finish clearing this instance first') >= 0, ap);
	check('nothing is recorded', js(R.read('a')) == js(before), R.read('a'));
	check('nor written to its interface', key_of(uci, 'pv_a') == null);
	check('and the other device is given up again', js(calls('exclusive')) == js([ 'register a D2', 'unregister a D2' ]),
		calls('exclusive'));
	ap = A.apply(uci, 'b');
	check('meanwhile another instance cannot take D1: the record still holds it', ap.state == 'failure' &&
		ap.code == 'invalid_input' && key_of(uci, 'pv_b') == null && one_each(), ap);

	// The same state, with a's network commit refused and with a crash
	// repair, the instance choosing D1 again: never two records of D1.
	choose(uci, 'exclusive', 'a', 'D1');
	global.MOCK_UCI_REFUSE = [ 'network' ];
	ap = A.apply(uci, 'a');
	global.MOCK_UCI_REFUSE = [];
	check('a refused network commit puts the record back as it was', ap.state == 'failure' &&
		js(R.read('a')) == js(before) && one_each(), [ ap, R.read('a') ]);
	let commit = R.io.commit_network;
	R.io.commit_network = function(u) { die('simulated crash'); };
	died = crashes(() => A.apply(uci, 'a'));
	R.io.commit_network = commit;
	check('setup: an apply dies between its record and the interface', died && R.read('a').pending != null);
	ap = A.apply(uci, 'b');
	check('the marked record still holds D1 against another instance', ap.state == 'failure' &&
		ap.code == 'invalid_input' && one_each(), ap);
	ap = A.apply(uci, 'a');
	check('the repair and the apply give a D1 again: one record', ap.state == 'success' && held().a == 'D1' &&
		R.read('a').pending == null && one_each(), [ ap, held() ]);

	// From the crash state again: the same device chosen re-registers it.
	unlink(R.STORE);
	uci = config('exclusive', { a: 'D1', b: 'D1' });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	restore = crash_at_write(1);
	died = crashes(() => A.clear_credentials(uci, 'a'));
	restore();
	ap = A.apply(uci, 'a');
	check('after a clear that died, the same device is registered again', died && ap.state == 'success' &&
		held().a == 'D1' && key_of(uci, 'pv_a') != null && one_each(), ap);
	// Cleared again, the forget completes, and the devices are free.
	restore = crash_at_write(1);
	died = crashes(() => A.clear_credentials(uci, 'a'));
	restore();
	let cl = A.clear_credentials(uci, 'a');
	check('a second clear finishes the first: the record is forgotten', died && cl.ok === true && held().a == null, cl);
	ap = A.apply(uci, 'b');
	check('then another instance takes D1', ap.state == 'success' && held().b == 'D1', ap);
	choose(uci, 'exclusive', 'a', 'D2');
	ap = A.apply(uci, 'a');
	check('and the instance its new device', ap.state == 'success' && held_js() == js({ a: 'D2', b: 'D1' }),
		[ ap, held() ]);

	// Each step of the stop is checked: ifdown, the commit, netifd's reload;
	// and so is the forget after it.
	let faults = [
		[ 'ifdown fails', () => writefile(STATE + '/ifdown-fails', '1'), () => unlink(STATE + '/ifdown-fails') ],
		[ 'the network commit is refused', () => { global.MOCK_UCI_REFUSE = [ 'network' ]; },
			() => { global.MOCK_UCI_REFUSE = []; } ],
		[ 'netifd refuses the reload', () => unlink(STATE + '/ubus-reload-ok'),
			() => writefile(STATE + '/ubus-reload-ok', '') ],
		[ 'the registration store cannot be written', () => { R.io.write_store = (all) => false; },
			() => { R.io.write_store = write_store; } ]
	];
	for (let f in faults) {
		for (let op in [ 'clear', 'delete' ]) {
			reset('exclusive');
			uci = config('exclusive', { a: 'D1', b: 'D1' });
			check(sprintf('setup (%s, %s): a holds D1', f[0], op), A.apply(uci, 'a').state == 'success');
			f[1]();
			let r = guarded(() => (op == 'clear') ? A.clear_credentials(uci, 'a') : A.delete_instance(uci, 'a'));
			f[2]();
			check(sprintf('%s: when %s, the error is returned', op, f[0]), r.ok !== true && type(r.error) == 'string' &&
				length(r.error) && r.died == null, r);
			check(sprintf('%s: when %s, the record stays', op, f[0]), held().a == 'D1');
			check(sprintf('%s: when %s, the instance stays', op, f[0]), uci.get('burrow', 'a') != null);
			let bp = A.apply(uci, 'b');
			check(sprintf('%s: when %s, another instance cannot take D1', op, f[0]), bp.state == 'failure' &&
				bp.code == 'invalid_input' && one_each(), bp);
		}
	}
}

// ── delete: the stop first, the instance's section last ───────────────────
{
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	check('setup: a holds D1', A.apply(uci, 'a').state == 'success');
	let restore = crash_at_write(1);
	let died = crashes(() => A.delete_instance(uci, 'a'));
	restore();
	check('setup: a delete dies after the stop, before it forgets', died && held().a == 'D1' &&
		key_of(uci, 'pv_a') == null);
	check('the instance is still there', uci.get('burrow', 'a') != null);
	let dl = A.delete_instance(uci, 'a');
	check('the next delete finishes it', dl.ok === true && uci.get('burrow', 'a') == null && held().a == null, dl);
	check('no record is left behind', R.read('a') == null && !exists(R.all(), 'a'));
	let ap = A.apply(uci, 'b');
	check('and D1 is free', ap.state == 'success' && held().b == 'D1', ap);

	// A delete that dies after it forgot the record, before the section.
	choose(uci, 'exclusive', 'b', 'D1');
	let guard = RT.reconcile_endpoint_guard, once = true;
	RT.reconcile_endpoint_guard = function(u, s) {
		if (once) {
			once = false;
			die('simulated crash');
		}
		return guard(u, s);
	};
	died = crashes(() => A.delete_instance(uci, 'b'));
	RT.reconcile_endpoint_guard = guard;
	check('setup: a delete dies after it forgot the record', died && held().b == null && uci.get('burrow', 'b') != null);
	dl = A.delete_instance(uci, 'b');
	check('the next delete finishes it as always', dl.ok === true && uci.get('burrow', 'b') == null &&
		uci.get('network', 'pv_b') == null, dl);
}

// ── providers that come and go ───────────────────────────────────────────
// Test providers written into the run directory, so a test can take one
// away (the package removed) or break it (a module that no longer loads or
// validates), as a router may have it between two applies.
const LOADER = W + '/loader';
mkdir(LOADER);
mkdir(LOADER + '/burrow');
mkdir(LOADER + '/burrow/provider');
push(REQUIRE_SEARCH_PATH, LOADER + '/*.uc');
const P = require('burrow.provider');
// 'vanish': the exclusive-device provider; 'vanishs': the shared one;
// 'adopt': the shared one that declares its devices exclusive once
// global.ADOPT_EXCLUSIVE is set and the module is loaded again (an upgrade
// that adopts the capability). Its remove_device refuses a device that
// ctx.account_registrations() lists as held, or any when that answers null,
// as a provider deciding on the account's registrations does.
const MODULES = {
	vanish: "'use strict';\nconst b = require('burrow.provider.exclusive');\n" +
		"return { ...b, id: 'vanish', name: 'Vanishing exclusive-device provider' };\n",
	vanishs: "'use strict';\nconst b = require('burrow.provider.shared');\n" +
		"return { ...b, id: 'vanishs', name: 'Vanishing shared-device provider' };\n",
	adopt: "'use strict';\nconst b = require('burrow.provider.shared');\nlet caps = { ...b.capabilities };\n" +
		"if (global.ADOPT_EXCLUSIVE)\n\tcaps.exclusive_devices = true;\n" +
		"function remove_device(ctx, id) {\n" +
		"\tlet held = ctx.account_registrations();\n" +
		"\tif (held == null)\n" +
		"\t\treturn { ok: false, error: { code: 'provider', message: 'the account\\'s registrations cannot be read' } };\n" +
		"\tif (length(filter(held, (e) => e.id == id)))\n" +
		"\t\treturn { ok: false, error: { code: 'invalid_input', message: 'device ' + id + ' is in use' } };\n" +
		"\treturn b.remove_device(ctx, id);\n}\n" +
		"return { ...b, id: 'adopt', name: 'Adopting test provider', capabilities: caps, remove_device };\n",
	// 'locked': rpc methods of its own, one of which asks for the apply lock.
	locked: "'use strict';\nconst b = require('burrow.provider.shared');\n" +
		"function note(ctx, what) {\n" +
		"\tlet c = ctx.secrets.get('calls') || [];\n" +
		"\tpush(c, what);\n" +
		"\tctx.secrets.set('calls', c);\n" +
		"\treturn { ok: true, what: what };\n}\n" +
		"return { ...b, id: 'locked', name: 'Lock-taking rpc provider', rpc: {\n" +
		"\tguard: { access: 'write', apply_lock: true, call: function(ctx, args) { return note(ctx, 'rpc guard'); } },\n" +
		"\tplain: { access: 'write', call: function(ctx, args) { return note(ctx, 'rpc plain'); } },\n" +
		"\tpeek: { access: 'read', call: function(ctx, args) { return note(ctx, 'rpc peek'); } } } };\n"
};
function module_path(id) {
	return LOADER + '/burrow/provider/' + id + '.uc';
}
function install(id) {
	writefile(module_path(id), MODULES[id]);
	P.reset();
}
function uninstall(id) {
	unlink(module_path(id));
	P.reset();
}
function break_module(id) {
	// Loads, but is no provider: the loader refuses it.
	writefile(module_path(id), "'use strict';\nreturn { id: '" + id + "' };\n");
	P.reset();
}
for (let id in keys(MODULES))
	SV.write(SV.doc([ SV.server('NL#1', { country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam' }),
		SV.server('NL#2', { country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam' }) ], id),
		CACHE + '/burrow_servers_' + id + '.json');

// A record of an exclusive provider says so, and keeps saying it when the
// provider is gone: clear and delete then still take the tunnel down,
// checked, before they forget it.
{
	for (let gone in [ 'missing', 'broken' ]) {
		for (let op in [ 'clear', 'delete' ]) {
			for (let fault in [ 'ifdown fails', 'the network commit is refused', 'the store cannot be written',
			                    'nothing fails' ]) {
				let at = sprintf('(%s provider, %s, %s)', gone, op, fault);
				install('vanish');
				reset('vanish');
				let uci = config('vanish', { a: 'D1', b: 'D1' });
				check('setup ' + at + ': a holds D1', A.apply(uci, 'a').state == 'success' && held().a == 'D1');
				check('the record says its device is exclusive ' + at, R.read('a').exclusive === true, R.read('a'));
				(gone == 'missing') ? uninstall('vanish') : break_module('vanish');
				check('setup ' + at + ': the provider does not resolve', I.resolve(uci, 'a').ok !== true);
				if (fault == 'ifdown fails')
					writefile(STATE + '/ifdown-fails', '1');
				if (fault == 'the network commit is refused')
					global.MOCK_UCI_REFUSE = [ 'network' ];
				if (fault == 'the store cannot be written')
					R.io.write_store = (all) => false;
				unlink(STATE + '/ifdown.log');
				let r = guarded(() => (op == 'clear') ? A.clear_credentials(uci, 'a') : A.delete_instance(uci, 'a'));
				unlink(STATE + '/ifdown-fails');
				global.MOCK_UCI_REFUSE = [];
				R.io.write_store = write_store;
				install('vanish');
				if (fault != 'nothing fails') {
					check(op + ' is refused ' + at, r.ok !== true && type(r.error) == 'string' && r.died == null, r);
					check('the record stays ' + at, held().a == 'D1');
					check('the instance stays ' + at, uci.get('burrow', 'a') != null);
					let bp = A.apply(uci, 'b');
					check('with the provider back, another instance cannot take D1 ' + at, bp.state == 'failure' &&
						bp.code == 'invalid_input' && key_of(uci, 'pv_b') == null && one_each(), bp);
				} else {
					check(op + ' goes through ' + at, r.ok === true && held().a == null, r);
					check('the tunnel was stopped and its key removed first ' + at, key_of(uci, 'pv_a') == null &&
						index(readfile(STATE + '/ifdown.log') || '', 'pv_a') >= 0);
					if (op == 'clear')
						check('and the interface stays down ' + at, uci.get('network', 'pv_a', 'auto') == '0');
					let bp = A.apply(uci, 'b');
					check('then D1 is free for another instance ' + at, bp.state == 'success' && held().b == 'D1', bp);
				}
			}
		}
	}

	// A record without the mark (a provider without the capability) takes
	// today's path when its provider is gone, as before.
	install('vanishs');
	reset('vanishs');
	let uci = config('vanishs', { a: 'D1' });
	check('setup: a holds D1 (without the capability)', A.apply(uci, 'a').state == 'success');
	check('its record carries no mark', !exists(R.read('a'), 'exclusive'), R.read('a'));
	uninstall('vanishs');
	writefile(STATE + '/ifdown-fails', '1');
	let cl = A.clear_credentials(uci, 'a');
	unlink(STATE + '/ifdown-fails');
	check('without the mark, a clear of a provider that is gone forgets as it always did', cl.ok === true &&
		held().a == null, cl);
	install('vanishs');
}

// ── owners the store cannot tell ─────────────────────────────────────────
// A registration whose provider or account is missing or not what the core
// writes belongs to an unknown owner: no device is recorded beside it.
{
	let damage = [
		[ 'no provider', (r) => { delete r.provider; } ],
		[ 'a provider that is a number', (r) => { r.provider = 42; } ],
		[ 'an account that is a number', (r) => { r.account = 7; } ],
		[ 'an account that is no account id', (r) => { r.account = '../x1'; } ],
		[ 'no account (a record of this provider from before accounts)', (r) => { delete r.account; } ]
	];
	for (let d in damage) {
		reset('exclusive');
		let uci = config('exclusive', { a: 'D1', b: 'D1' });
		check('setup (' + d[0] + '): a holds D1', A.apply(uci, 'a').state == 'success');
		let st = R.all();
		d[1](st.a);
		writefile(R.STORE, sprintf('%J', st));
		let bp = A.apply(uci, 'b');
		check('beside a registration with ' + d[0] + ', no device is recorded', bp.state == 'failure' &&
			index(bp.error || '', 'cannot be told') >= 0 && R.read('b') == null && key_of(uci, 'pv_b') == null, bp);
	}
	// What is not this provider's, or no registration, changes nothing.
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	writefile(R.STORE, sprintf('%J', {
		x1: { provider: 'local', registration: { id: 'D1', addresses: [ '10.64.1.2/32' ] }, registered_at: time() },
		x2: { registration: null, alloc: { v4: '10.1.1.2', state: 'reserved', token: 'x' } } }));
	let ap = A.apply(uci, 'a');
	check('a record of another provider from before accounts and an address reservation leave D1 free',
		ap.state == 'success' && held().a == 'D1', ap);
}

// ── a repair mark from before the capability ─────────────────────────────
// A renewal made before the provider declared its devices exclusive answered
// another device and died before the interface: its repair would put the
// earlier device back. That device has been taken by another instance
// meanwhile, so the repair refuses until the instance is cleared.
{
	for (let taken in [ true, false ]) {
		let at = taken ? '' : ' (its earlier device still free)';
		global.ADOPT_EXCLUSIVE = false;
		install('adopt');
		reset('adopt');
		let uci = config('adopt', { a: 'D1', b: (taken ? 'D1' : 'D3'), c: 'D1' });
		check('setup' + at + ': a holds D1 before the capability', A.apply(uci, 'a').state == 'success');
		global.MOCK_UCI_STAGED = true;
		global.MOCK_UCI_DURABLE = json(sprintf('%J', global.MOCK_UCI));
		steer('adopt', 'renew_id', 'D2');
		let commit = R.io.commit_network;
		R.io.commit_network = function(u) { die('simulated crash'); };
		let died = crashes(() => A.renew_registration(uci, 'a'));
		R.io.commit_network = commit;
		uci.revert('network');
		steer('adopt', 'renew_id', null);
		let rec = R.read('a');
		check('setup' + at + ': the renewal to D2 died before the interface, D1 marked to come back', died &&
			rec.registration.id == 'D2' && rec.pending.previous.registration.id == 'D1', rec);
		check('setup' + at + ': b registers its device', A.apply(uci, 'b').state == 'success' && one_each(), held());
		global.ADOPT_EXCLUSIVE = true;
		install('adopt');
		if (taken) {
			let rn = A.renew_registration(uci, 'a');
			check('after the capability, the repair does not give a back the device b holds', rn.ok === false &&
				rn.error.code == 'busy' && index(rn.error.message, 'instance b') >= 0 && one_each() &&
				held_js() == js({ a: 'D2', b: 'D1' }), [ rn, held() ]);
			check('the mark stays for a clear to resolve', R.read('a').pending != null);
			let ap = A.apply(uci, 'a');
			check('an apply meets the same refusal', ap.state == 'failure' && ap.code == 'busy' && one_each(), ap);
			let cl = A.clear_credentials(uci, 'a');
			check('a clear resolves it', cl.ok === true && held_js() == js({ b: 'D1' }), [ cl, held() ]);
			choose(uci, 'adopt', 'a', 'D3');
			ap = A.apply(uci, 'a');
			check('and the instance then registers a free device', ap.state == 'success' &&
				held_js() == js({ a: 'D3', b: 'D1' }), ap);
		} else {
			// While the mark may put D1 back, D1 is held: no other instance
			// takes it, and the provider's Remove sees it in use.
			check('the earlier device of a pending mark is listed as held', length(filter(
				store_ctx('adopt').account_registrations(), (e) => e.instance == 'a' && e.id == 'D1')) == 1);
			let cp = A.apply(uci, 'c');
			check('another instance cannot take the earlier device of a pending mark', cp.state == 'failure' &&
				cp.code == 'invalid_input' && index(cp.error || '', 'instance a') >= 0 && R.read('c') == null, cp);
			let rm = RPC.remove_device.call({ args: { account: 'adopt1', id: 'D1' } });
			check('and the provider\'s Remove refuses it as in use', rm.ok !== true && index(rm.error || '', 'in use') >= 0 &&
				length(removed('adopt')) == 0, rm);
			// An apply: the record put back is kept as it is, its key being
			// still on the interface.
			let ap = A.apply(uci, 'a');
			check('after the capability, a repair to a free earlier device goes through', ap.state == 'success' &&
				held().a == 'D1' && R.read('a').pending == null && one_each(), [ ap, held() ]);
			check('and the record put back says its device is exclusive', R.read('a').exclusive === true, R.read('a'));
			let rn = A.renew_registration(uci, 'a');
			check('and it renews on that device', rn.ok === true && held().a == 'D1', rn);
		}
		global.MOCK_UCI_STAGED = false;
		global.MOCK_UCI_DURABLE = null;
		global.ADOPT_EXCLUSIVE = false;
	}
}

// ── a provider that adopts the capability ────────────────────────────────
// A registration made before the provider declared its devices exclusive is
// marked as soon as the core keeps it under the capability: on an apply that
// reuses it, on a renewal (one that fails included) and on a catch-up. From
// then on a clear or delete keeps to the policy when the provider is gone.
{
	for (let path in [ 'an apply', 'a renewal', 'a failed renewal', 'a catch-up' ]) {
		global.ADOPT_EXCLUSIVE = false;
		install('adopt');
		reset('adopt');
		let uci = config('adopt', { a: 'D1', b: 'D1' });
		check('setup (' + path + '): a holds D1 before the capability', A.apply(uci, 'a').state == 'success' &&
			!exists(R.read('a'), 'exclusive'));
		global.ADOPT_EXCLUSIVE = true;
		install('adopt');
		let r = null;
		if (path == 'an apply') {
			r = A.apply(uci, 'a');
			check('setup: the apply reuses the registration', r.state == 'success' && held().a == 'D1', r);
		} else if (path == 'a renewal') {
			r = A.renew_registration(uci, 'a');
			check('setup: the renewal goes through', r.ok === true && held().a == 'D1', r);
		} else if (path == 'a failed renewal') {
			steer('adopt', 'renew_id', 'none');
			r = A.renew_registration(uci, 'a');
			steer('adopt', 'renew_id', null);
			check('setup: the renewal fails at the provider', r.ok === false && held().a == 'D1', r);
		} else {
			let st = R.all();
			st.a.active_gen = 0;
			writefile(R.STORE, sprintf('%J', st));
			r = A.catch_up(uci, 'a', null, false);
			check('setup: the catch-up brings it up', r.ok === true && r.caught_up === true, r);
		}
		check('after ' + path + ' under the capability the record says its device is exclusive',
			R.read('a').exclusive === true, R.read('a'));
		uninstall('adopt');
		writefile(STATE + '/ifdown-fails', '1');
		global.MOCK_UCI_REFUSE = [ 'network' ];
		let cl = guarded(() => A.clear_credentials(uci, 'a'));
		global.MOCK_UCI_REFUSE = [];
		unlink(STATE + '/ifdown-fails');
		install('adopt');
		check('with the provider gone, a failing clear keeps the record (' + path + ')', cl.ok !== true &&
			cl.died == null && held().a == 'D1', cl);
		let bp = A.apply(uci, 'b');
		check('and another instance cannot take D1 (' + path + ')', bp.state == 'failure' && bp.code == 'invalid_input' &&
			key_of(uci, 'pv_b') == null && one_each(), bp);
	}
	// A mark that cannot be written: the apply does not report success.
	global.ADOPT_EXCLUSIVE = false;
	install('adopt');
	reset('adopt');
	let uci = config('adopt', { a: 'D1' });
	check('setup: a holds D1 before the capability', A.apply(uci, 'a').state == 'success');
	global.ADOPT_EXCLUSIVE = true;
	install('adopt');
	R.io.write_store = (all) => false;
	let ap = guarded(() => A.apply(uci, 'a'));
	R.io.write_store = write_store;
	check('an apply whose mark cannot be written fails', ap.state == 'failure' && ap.died == null &&
		!exists(R.read('a'), 'exclusive'), ap);
	global.ADOPT_EXCLUSIVE = false;
}

// ── second processes ─────────────────────────────────────────────────────

// Starts the helper in the background, answering into `out`.
function child(args, out) {
	let cmd = sprintf('BURROW_MOCK_UCI=%s %s %s -D out=%s %s -S %s/exclusive-devices.uc', W + '/uci.json',
		getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', out, args, getenv('PVT_HELPERS'));
	system([ '/bin/sh', '-c', cmd + ' >>' + W + '/child.log 2>&1 &' ]);
}
function answer_of(out, ms) {
	until(() => length(readfile(out)) > 0, ms || 20000);
	let raw = readfile(out);
	try {
		return json(raw);
	} catch (e) {
		return raw;
	}
}
// The router the second process sees: what this one has now.
function share() {
	writefile(W + '/uci.json', sprintf('%J', global.MOCK_UCI));
}
function rpc_args(args) {
	let f = W + '/args-' + time() + '-' + clock()[1] + '.json';
	writefile(f, sprintf('%J', args));
	return f;
}

// Two processes registering one device at once: one record.
{
	reset('exclusive');
	let uci = config('exclusive', { a: 'D1', b: 'D1' });
	share();
	for (let f in [ 'a', 'b', 'writing' ])
		unlink(W + '/' + f);
	child('-D mode=ensure -D name=a -D slow=' + W + '/writing', W + '/a');
	check('setup: the first process is writing its record', until(() => readfile(W + '/writing') != null, 10000));
	child('-D mode=ensure -D name=b', W + '/b');
	let ra = answer_of(W + '/a'), rb = answer_of(W + '/b');
	check('the first process records the device', type(ra) == 'object' && ra.ok === true, ra);
	check('the second is refused', type(rb) == 'object' && rb.ok === false && rb.error.code == 'invalid_input' &&
		index(rb.error.message, 'is already used by instance a') >= 0, rb);
	check('one record of the device', held_js() == js({ a: 'D1' }), held());
	check('and the second\'s registration is given up', index(calls('exclusive'), 'unregister b D1') >= 0,
		calls('exclusive'));
}

// Remove against an apply, both orders, both locks.
for (let prov in [ 'exclusive', 'shared' ]) {
	let excl = (prov == 'exclusive');
	let tag = excl ? '' : ' (without the capability)';
	reset(prov);
	let uci = config(prov, { a: 'D1' });
	share();
	unlink(_common.APPLY_LOCK_FILE);
	unlink(_common.APPLY_STATUS_FILE);
	let remove = { account: prov + '1', id: 'D1' };

	// A detached apply, paused inside register_key.
	steer(prov, 'pause', 'register');
	unlink(W + '/apply');
	child('-D mode=apply -D name=a', W + '/apply');
	check('setup' + tag + ': the detached apply is registering',
		until(() => seen(prov, 'in_register'), 10000));
	let r = RPC.remove_device.call({ args: remove });
	if (excl) {
		check('removing a device while an apply runs is refused', r.code == 'busy' &&
			index(r.error || '', 'an apply is running') >= 0, r);
		check('and nothing is asked of the provider', length(removed(prov)) == 0, calls(prov));
	} else {
		check('without the capability a removal goes on beside an apply, as before', r.ok === true &&
			length(removed(prov)) == 1, r);
	}
	steer(prov, 'go', '');
	let ap = answer_of(W + '/apply');
	check('the apply finishes' + tag, type(ap) == 'object' && ap.state == 'success' && held().a == 'D1', ap);
	steer(prov, 'pause', null);
	steer(prov, 'go', null);
	steer(prov, 'in_register', null);
	r = RPC.remove_device.call({ args: remove });
	check('once it is over, the removal is the provider\'s again' + tag, r.ok === true &&
		length(removed(prov)) == (excl ? 1 : 2), r);

	// A removal paused inside the provider: no apply starts meanwhile.
	steer(prov, 'pause', 'remove');
	unlink(W + '/remove');
	child(sprintf('-D mode=rpc -D rpcd=%s -D method=remove_device -D args=%s', global.RPCD, rpc_args(remove)),
		W + '/remove');
	check('setup' + tag + ': the removal is with the provider',
		until(() => seen(prov, 'in_remove'), 10000));
	let wk = A.run_apply('a');
	if (excl)
		check('a detached apply meanwhile is skipped', wk.skipped === true && wk.reason == 'apply already running', wk);
	else
		check('without the capability a detached apply meanwhile runs, as before', wk.skipped == null, wk);
	let sy = RPC.apply.call({ args: { instance: 'a' } });
	check('a synchronous apply meanwhile is refused by the write lock' + tag, sy.code == 'busy' &&
		index(sy.error || '', 'another change is still being made') >= 0, sy);
	steer(prov, 'go', '');
	let rr = answer_of(W + '/remove');
	check('the removal finishes' + tag, type(rr) == 'object' && rr.ok === true, rr);
	steer(prov, 'pause', null);
	steer(prov, 'go', null);
	steer(prov, 'in_remove', null);
	check('and the apply lock is free again' + tag, _common.lock_busy(_common.APPLY_LOCK_FILE) === false);

	// A synchronous apply, paused inside register_key: the removal is
	// refused by the write lock, before any lock of its own.
	unlink(R.STORE);
	fresh(prov);
	steer(prov, 'pause', 'register');
	unlink(W + '/sync');
	child(sprintf('-D mode=rpc -D rpcd=%s -D method=apply -D args=%s', global.RPCD, rpc_args({ instance: 'a' })),
		W + '/sync');
	check('setup' + tag + ': the synchronous apply is registering',
		until(() => seen(prov, 'in_register'), 10000));
	r = RPC.remove_device.call({ args: remove });
	check('a removal beside a synchronous apply is refused' + tag, r.code == 'busy' &&
		index(r.error || '', 'another change is still being made') >= 0 && length(removed(prov)) == 0, r);
	steer(prov, 'go', '');
	ap = answer_of(W + '/sync');
	check('and the apply finishes' + tag, type(ap) == 'object' && ap.state == 'success', ap);
	steer(prov, 'pause', null);
	steer(prov, 'go', null);
	steer(prov, 'in_register', null);
	unlink(_common.APPLY_STATUS_FILE);
}

// A Remove against a repair that may put a device back: a renewal made
// before the capability answered D2 and died before the interface, so the
// interface still holds D1 and the mark would give D1 back. The account's
// registrations list D1 as held all along: a Remove of it in another
// process is refused by the provider before it reaches the account, and the
// repair the daemon runs meanwhile gives D1 back to its instance.
{
	global.ADOPT_EXCLUSIVE = false;
	install('adopt');
	reset('adopt');
	let uci = config('adopt', { a: 'D1', b: 'D3' });
	check('setup: a holds D1, b D3, before the capability', A.apply(uci, 'a').state == 'success' &&
		A.apply(uci, 'b').state == 'success');
	global.MOCK_UCI_STAGED = true;
	global.MOCK_UCI_DURABLE = json(sprintf('%J', global.MOCK_UCI));
	steer('adopt', 'renew_id', 'D2');
	let commit = R.io.commit_network;
	R.io.commit_network = function(u) { die('simulated crash'); };
	let died = crashes(() => A.renew_registration(uci, 'a'));
	R.io.commit_network = commit;
	uci.revert('network');
	steer('adopt', 'renew_id', null);
	check('setup: D2 recorded with D1 to come back, the interface still on D1', died &&
		R.read('a').pending.previous.registration.id == 'D1' &&
		js(uci.get('network', 'pv_a', 'addresses')) == js([ '10.70.1.2/32' ]));
	global.ADOPT_EXCLUSIVE = true;
	install('adopt');
	share();
	unlink(_common.APPLY_LOCK_FILE);
	steer('adopt', 'pause', 'remove');
	unlink(W + '/remove-held');
	child(sprintf('-D ADOPT_EXCLUSIVE=1 -D loader=%s -D mode=rpc -D rpcd=%s -D method=remove_device -D args=%s', LOADER,
		global.RPCD, rpc_args({ account: 'adopt1', id: 'D1' })), W + '/remove-held');
	let rm = answer_of(W + '/remove-held', 15000);
	check('a Remove of the device a pending mark holds is refused as in use', type(rm) == 'object' &&
		rm.ok !== true && index(rm.error || '', 'in use') >= 0, rm);
	check('it never reached the account', !seen('adopt', 'in_remove') && length(removed('adopt')) == 0, calls('adopt'));
	let rn = A.renew_registration(uci, 'a');
	check('the repair the daemon runs gives D1 back to a', rn.ok === true && held().a == 'D1' &&
		R.read('a').pending == null && one_each(), [ rn, held() ]);
	// Had the Remove got through to the account, it would wait there: let it
	// finish before anything else is asked.
	steer('adopt', 'go', '');
	until(() => readfile(W + '/remove-held') != null, 35000);
	steer('adopt', 'pause', null);
	steer('adopt', 'go', null);
	let free = RPC.remove_device.call({ args: { account: 'adopt1', id: 'D4' } });
	check('a device nobody holds is still removed', free.ok === true && js(removed('adopt')) == js([ 'remove D4' ]), free);
	global.MOCK_UCI_STAGED = false;
	global.MOCK_UCI_DURABLE = null;
	global.ADOPT_EXCLUSIVE = false;
}

// A write rpc method may ask for the apply lock, as a Remove does for a
// provider of exclusive devices: the relay takes it without waiting, so
// while an apply runs the method is refused before the provider is called.
// A method which does not ask for it, and every read method, is as before.
{
	install('locked');
	reset('locked');
	config('locked', { a: 'D1' });
	share();
	unlink(_common.APPLY_LOCK_FILE);
	let write = function(method) {
		return RPC.provider_rpc_write.call({ args: { account: 'locked1', method: method, args: {} } });
	};
	let r = write('guard');
	check('a write method which asks for the apply lock runs when none holds it', r.ok === true &&
		r.what == 'rpc guard', r);
	let token = _common.acquire_lock(_common.APPLY_LOCK_FILE, _common.APPLY_MAX_RUNTIME);
	r = write('guard');
	check('and is refused, busy, while an apply holds the lock', r.ok !== true && r.code == 'busy' &&
		index(r.error || '', 'an apply is running') >= 0, r);
	check('and nothing reached the provider', js(calls('locked')) == js([ 'rpc guard' ]), calls('locked'));
	r = write('plain');
	check('a write method which does not ask for the lock runs beside an apply, as before', r.ok === true &&
		r.what == 'rpc plain', r);
	r = RPC.provider_rpc.call({ args: { account: 'locked1', method: 'peek', args: {} } });
	check('and a read method too', r.ok === true && r.what == 'rpc peek', r);
	_common.release_lock(token);
	r = write('guard');
	check('once the lock is free the method runs again', r.ok === true &&
		js(calls('locked')) == js([ 'rpc guard', 'rpc plain', 'rpc peek', 'rpc guard' ]), calls('locked'));
	check('and the apply lock is free again', _common.lock_busy(_common.APPLY_LOCK_FILE) === false);
	uninstall('locked');
}

// ── every first registration under one of the two locks ──────────────────
// A device becomes an instance's through a first registration only
// (registration register_new). Its callers, and theirs, up to the two
// entry points: rpcd's apply (the write lock) and run_apply (the apply
// lock). A new caller anywhere on the way fails here, so that it is
// looked at.
{
	const SRC = HERE + '/../files';
	let files = [];
	let walk = null;
	walk = function(d) {
		for (let n in sort(lsdir(d) || [])) {
			let st = stat(d + '/' + n);
			if (st.type == 'directory')
				walk(d + '/' + n);
			else if (match(n, /\.uc$/) || match(d, /\/usr\/bin$/))
				push(files, d + '/' + n);
		}
	};
	walk(SRC);
	let sites = function(re) {
		let out = [];
		for (let f in files) {
			let text = readfile(f) || '';
			let lines = split(text, '\n');
			for (let i = 0; i < length(lines); i++) {
				let l = lines[i];
				if (match(l, /^\s*\/\//) || match(l, /^function /))
					continue;
				if (match(l, re))
					push(out, replace(f, SRC + '/', '') + ': ' + trim(l));
			}
		}
		return out;
	};
	let rel = 'usr/share/ucode/burrow/';
	check('register_new is called from ensure and the process ensure only', js(sites(/\bregister_new\(/)) == js([
		rel + 'registration.uc: return register_new(uci, res, iface);',
		rel + 'registration.uc: return register_new(uci, res, iface);' ]), sites(/\bregister_new\(/));
	check('the ensure of a WireGuard instance is reached through the apply\'s ensure_registration only and a process tunnel\'s connect',
		js(sites(/(_registration|\bR)\.ensure\(/)) == js([
			rel + 'apply.uc: return _registration.ensure(uci, res, held);',
			rel + 'process.uc: let kr = R.ensure(uci, res, true);' ]), sites(/(_registration|\bR)\.ensure\(/));
	check('ensure_registration is called by apply_inner only', js(sites(/\bensure_registration\(uci/)) == js([
		rel + 'apply.uc: let kr = ensure_registration(uci, res, true);' ]), sites(/\bensure_registration\(uci/));
	check('apply_inner by apply only', js(sites(/\bapply_inner\(uci/)) == js([
		rel + 'apply.uc: let res = apply_inner(uci, name);' ]), sites(/\bapply_inner\(uci/));
	check('apply by rpcd\'s apply and run_apply only', js(sites(/(\b_apply\.apply|return apply)\(/)) == js([
		'usr/share/rpcd/ucode/burrow.uc: return _apply.apply(uci, name, RPC_WAIT_MS);',
		rel + 'apply.uc: return apply(cursor(), name);' ]),
		sites(/(\b_apply\.apply|return apply)\(/));
	check('run_apply by burrow-apply only, the detached worker', js(sites(/\brun_apply\(/)) == js([
		'usr/bin/burrow-apply: let res = _apply.run_apply(instance);' ]), sites(/\brun_apply\(/));
	let rpcd = readfile(SRC + '/usr/share/rpcd/ucode/burrow.uc');
	let wm = substr(rpcd, index(rpcd, 'const WRITE_METHODS = ['));
	wm = substr(wm, 0, index(wm, '];'));
	check('rpcd\'s apply holds the write lock', length(wm) > 0 && index(wm, "'apply'") >= 0, wm);
	check('run_apply holds the apply lock', index(readfile(SRC + '/' + rel + 'apply.uc'),
		"let lock = _common.acquire_lock(APPLY_LOCK_FILE, APPLY_MAX_RUNTIME);") >= 0);
	check('a process tunnel is never one of exclusive devices', index(readfile(SRC + '/' + rel + 'contract.uc'),
		'capabilities.exclusive_devices belongs to WireGuard providers') >= 0);
}

unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(STATE + '/ifdown-fails');
unlink(R.STORE);
unlink(_common.APPLY_LOCK_FILE);
unlink(_common.APPLY_STATUS_FILE);
for (let p in [ 'exclusive', 'shared', 'vanish', 'vanishs', 'adopt', 'locked' ])
	if (I.provider(p).ok)
		fresh(p);
system([ 'rm', '-rf', W ]);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL EXCLUSIVE DEVICE TESTS PASSED');
exit(fails ? 1 : 0);
