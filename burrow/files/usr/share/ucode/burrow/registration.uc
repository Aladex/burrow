// SPDX-License-Identifier: MIT
// Keys and their registrations (docs/provider-contract.md, "Keys"): who makes
// the WireGuard key, registering it with the instance's provider, writing it
// to the interface, renewing it and giving it up again.
//
// The order is core policy for every provider: register first, persist
// second. A failed registration never leaves a private key on the interface
// that a later apply would take for a working setup.
//
// What the core keeps of a registration is the non-secret part: addresses,
// DNS, id, name, expiry, the provider it belongs to and the public key the
// core made. It lives in a root-only state file of the core's own,
// /etc/burrow/registrations.json. The private key lives on the interface in
// /etc/config/network, as it always has, and nowhere else; whatever a
// provider keeps for an instance (a key seed) is in its own secret store.

'use strict';

import { readfile, mkdir, stat, chmod } from 'fs';
const _common = require('burrow.common');
const C = require('burrow.contract');
const CTX = require('burrow.ctx');
const _instance = require('burrow.instance');

const STATE_DIR = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const STORE = STATE_DIR + '/registrations.json';
const STORE_LOCK = _common.RUN_DIR + '/burrow_registrations.lock';

// A registration that says when it expires but not when to renew it is
// renewed this long before it expires — or halfway through its life, when
// that comes later (a short registration must not be renewed the moment it
// is made).
const RENEW_MARGIN = 7 * 86400;

// ── The store ────────────────────────────────────────────────────────────

function lock() {
	let l = null;
	for (let i = 0; i < 1500 && !l; i++) {
		l = _common.acquire_lock(STORE_LOCK, 30);
		if (!l)
			sleep(20);
	}
	return l;
}

function read_all() {
	let raw = readfile(STORE);
	if (!raw)
		return {};
	let all = null;
	try {
		all = json(raw);
	} catch (e) {
		all = null;
	}
	return (type(all) == 'object') ? all : {};
}

function write_all(all) {
	if (!stat(STATE_DIR))
		mkdir(STATE_DIR, 0o700);
	if (!_common.atomic_write(STORE, sprintf('%J', all)))
		return false;
	chmod(STORE, 0o600);
	return true;
}

// The record of one instance: { provider, registration, public_key?,
// registered_at } or null.
function read(instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return null;
	let r = read_all()[n];
	return (type(r) == 'object' && type(r.registration) == 'object') ? r : null;
}

// Store one instance's registration. The private key is stripped: the core
// keeps it on the interface only.
function record(instance, provider_id, registration, public_key) {
	let n = _common.validate_instance(instance);
	if (!n || type(registration) != 'object')
		return false;
	let reg = {};
	for (let k, v in registration)
		if (k != 'private_key')
			reg[k] = v;
	let l = lock();
	if (!l)
		return false;
	let all = read_all();
	all[n] = { provider: provider_id, registration: reg, registered_at: time() };
	if (public_key)
		all[n].public_key = public_key;
	let ok = write_all(all);
	_common.release_lock(l);
	return ok;
}

function forget(instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return false;
	let l = lock();
	if (!l)
		return false;
	let all = read_all();
	let ok = true;
	if (all[n] != null) {
		delete all[n];
		ok = write_all(all);
	}
	_common.release_lock(l);
	return ok;
}

// ── Keys the core makes ──────────────────────────────────────────────────

// The fixed DER headers around a raw X25519 key: PKCS#8 for the private
// half, SubjectPublicKeyInfo for the public one.
const X25519_PRIVATE_PREFIX = '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20';
const X25519_PUBLIC_PREFIX = '\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00';

// A WireGuard keypair for a provider whose key_source is 'core': the core
// makes it and passes only the public half on. X25519 is WireGuard's own
// curve, so openssl's key is the WireGuard key byte for byte. Returns
// { private_key, public_key } or { error }.
function core_keypair() {
	let pem = CTX.run_tool([ 'openssl', 'genpkey', '-algorithm', 'X25519' ], null);
	if (pem.code !== 0 || index(pem.stdout, '-----BEGIN PRIVATE KEY-----') < 0)
		return { error: 'openssl could not make a WireGuard key (is openssl-util installed?)' };
	let der = CTX.run_tool([ 'openssl', 'pkey', '-outform', 'DER' ], pem.stdout);
	let pub = CTX.run_tool([ 'openssl', 'pkey', '-pubout', '-outform', 'DER' ], pem.stdout);
	pem = null;
	if (der.code !== 0 || length(der.stdout) != 48 || substr(der.stdout, 0, 16) != X25519_PRIVATE_PREFIX ||
	    pub.code !== 0 || length(pub.stdout) != 44 || substr(pub.stdout, 0, 12) != X25519_PUBLIC_PREFIX)
		return { error: 'unexpected key layout from openssl' };
	return { private_key: b64enc(substr(der.stdout, 16, 32)), public_key: b64enc(substr(pub.stdout, 12, 32)) };
}

// ── Registering ──────────────────────────────────────────────────────────

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function ctx_opts(uci, res) {
	return { instance: res.s.name, settings: res.s, uci: uci };
}

// Register a new key for the instance and only then write it to the
// interface. Returns { ok, registration } or { ok: false, error }.
function register_new(uci, res, iface) {
	let caps = res.caps;
	let key = null, made = null;
	if (caps.key_source == 'core') {
		made = core_keypair();
		if (made.error)
			return fail('provider', made.error);
		key = { public_key: made.public_key };
	}
	let r = _instance.call(res.provider, 'register_key', ctx_opts(uci, res), [ key, null ]);
	if (!r.ok)
		return r;
	let problems = C.validate_registration(r.registration, caps);
	if (length(problems))
		return fail('provider', 'the registration is not usable: ' + problems[0]);
	let private_key = made ? made.private_key : r.registration.private_key;
	if (!_common.validate_wg_key(private_key))
		return fail('provider', 'the registration carries no usable private key');

	if (!uci.get('network', iface))
		uci.set('network', iface, 'interface');
	uci.set('network', iface, 'proto', 'wireguard');
	uci.set('network', iface, 'vpn_type', 'burrow');
	uci.set('network', iface, 'private_key', private_key);
	uci.set('network', iface, 'addresses', r.registration.addresses);
	uci.commit('network');
	record(res.s.name, res.provider.id, r.registration, made ? made.public_key : r.registration.public_key);
	_common.log(sprintf('registered a key for %s with %s', res.s.name, res.provider.name));
	return { ok: true, registration: read(res.s.name).registration };
}

// The instance's registration: the stored one when the interface still has
// its key and the registration belongs to the instance's provider, else a
// new one. Returns { ok, registration } or { ok: false, error }.
function ensure(uci, res) {
	let iface = _common.validate_interface(res.s.interface);
	if (!iface)
		return fail('invalid_input', 'invalid interface name');
	let rec = read(res.s.name);
	if (rec && rec.provider == res.provider.id &&
	    _common.validate_wg_key(uci.get('network', iface, 'private_key')))
		return { ok: true, registration: rec.registration };
	return register_new(uci, res, iface);
}

// Renew the instance's registration in place: the same key again (a
// certificate renewal), a rotated key uploaded to the same device, or the assigned key
// fetched again. Never another slot. A provider that hands out the private
// key may hand out a new one; it is written to the interface then.
function renew(uci, res) {
	let iface = _common.validate_interface(res.s.interface);
	if (!iface)
		return fail('invalid_input', 'invalid interface name');
	let rec = read(res.s.name);
	if (!rec || rec.provider != res.provider.id)
		return fail('invalid_input', 'this instance has no registration to renew yet; apply first');
	let key = (res.caps.key_source == 'core') ? { public_key: rec.public_key } : null;
	if (key && !_common.validate_wg_key(key.public_key))
		return fail('invalid_input', 'the stored public key is missing; clear the credentials and apply again');
	let r = _instance.call(res.provider, 'register_key', ctx_opts(uci, res), [ key, rec.registration ]);
	if (!r.ok)
		return r;
	let problems = C.validate_registration(r.registration, res.caps);
	if (length(problems))
		return fail('provider', 'the renewed registration is not usable: ' + problems[0]);
	let changed = false;
	let pk = r.registration.private_key;
	if (res.caps.key_source == 'provider' && _common.validate_wg_key(pk) &&
	    uci.get('network', iface, 'private_key') != pk) {
		uci.set('network', iface, 'private_key', pk);
		changed = true;
	}
	let addrs = uci.get('network', iface, 'addresses');
	if (sprintf('%J', addrs) != sprintf('%J', r.registration.addresses)) {
		uci.set('network', iface, 'addresses', r.registration.addresses);
		changed = true;
	}
	if (changed)
		uci.commit('network');
	record(res.s.name, res.provider.id, r.registration, rec.public_key);
	_common.log(sprintf('renewed the key registration of %s', res.s.name));
	let reg = read(res.s.name).registration;
	return { ok: true, registration: reg, key_changed: changed };
}

// Give the instance's registration up: unregister_key with the provider,
// then forget the record and the provider's instance-scope secrets. Best
// effort — a failure is logged and never blocks the caller (a deletion must
// go through on a dead WAN). A provider that cannot remove it says
// `retained`, and that message is logged for the user.
function unregister(uci, res, instance) {
	let rec = read(instance);
	let out = { ok: true };
	if (rec && res && res.provider && rec.provider == res.provider.id) {
		let r = _instance.call(res.provider, 'unregister_key',
			{ instance: instance, settings: res.s, uci: uci }, [ rec.registration ]);
		if (!r.ok) {
			_common.log(sprintf('could not unregister the key of %s: %s', instance, r.error.message));
			out = { ok: false, error: r.error };
		} else if (r.retained) {
			_common.log(sprintf('%s: %s', instance, r.message || 'the registration stays on the account'));
			out = { ok: true, retained: true, message: r.message };
		}
	}
	forget(instance);
	if (rec && _common.validate_provider_id(rec.provider))
		CTX.drop_instance_secrets(rec.provider, instance);
	return out;
}

// When a registration should be renewed: refresh_at when the provider said,
// else RENEW_MARGIN before expires_at (or halfway, whichever is later); never
// for one that does not expire.
function renew_at(rec) {
	let reg = (type(rec) == 'object') ? rec.registration : null;
	if (type(reg) != 'object')
		return null;
	if (type(reg.refresh_at) == 'int' && reg.refresh_at > 0)
		return reg.refresh_at;
	if (type(reg.expires_at) != 'int' || reg.expires_at <= 0)
		return null;
	let at = reg.expires_at - RENEW_MARGIN;
	let half = (type(rec.registered_at) == 'int')
		? rec.registered_at + int((reg.expires_at - rec.registered_at) / 2) : at;
	return (half > at) ? half : at;
}

function due(rec, now) {
	let at = renew_at(rec);
	return at != null && now >= at;
}

function expired(rec, now) {
	let reg = (type(rec) == 'object') ? rec.registration : null;
	return type(reg) == 'object' && type(reg.expires_at) == 'int' && reg.expires_at > 0 &&
		reg.expires_at <= now;
}

// Every instance's record (for the routing skips and the daemon).
function all() {
	return read_all();
}

return {
	STORE, RENEW_MARGIN, read, record, forget, all, core_keypair,
	ensure, renew, unregister, renew_at, due, expired
};
