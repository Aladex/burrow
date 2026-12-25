// SPDX-License-Identifier: MIT
// Keys and their registrations (docs/provider-contract.md, "Keys"): who makes
// the WireGuard key, registering it with the instance's provider, writing it
// to the interface, renewing it and giving it up again.
//
// What the core keeps of a registration is the non-secret part: addresses,
// DNS, id, name, expiry, the provider it belongs to and the public key the
// core made. It lives in a root-only state file of the core's own,
// /etc/burrow/registrations.json. The private key lives on the interface in
// /etc/config/network, as it always has, and nowhere else; whatever a
// provider keeps for an instance (a key seed) is in its own secret store.
//
// Order and recovery, for every provider:
//   1. the provider registers (or renews) — nothing local has changed yet;
//   2. the store records it — on failure the new registration is given up
//      again with the provider (best effort) and nothing local changes.
//      When the interface is about to change, the record is marked
//      `pending`: a random tag, the record it replaces, and whether it is a
//      first registration or a renewal;
//   3. the interface gets the key and addresses, and the same tag in
//      burrow_registration, in one commit — on failure the store is put
//      back as it was and a first registration is given up again;
//   4. the mark is cleared.
// A renewal that cannot be stored leaves the previous registration in place;
// it stays due, and the next tick tries again.
//
// When step 3 fails and the store cannot be put back either, or step 4
// fails, or the process dies between two steps, the record keeps its mark.
// The caller is told so. A marked record is due at once, and the next
// renewal or ensure (the daemon's tick, an apply) repairs it before anything
// else, under the instance lock: the interface's tag says which side it
// reached. Its tag → the interface holds the new registration, and only the
// mark is cleared. Anything else → it never got there: the record it replaced
// is put back, and a first registration is given up with the provider. A
// repair that cannot write the store keeps the mark for the next tick.
// A renewal put back that way is marked `renew_owed`, so it stays due until
// a renewal goes through, however far away its own renewal time is.
//
// Whether the running interface has caught up is a separate question, and a
// mark cannot answer it: the mark is cleared before the interface is brought
// up again. Every record carries a generation, `gen`, bumped whenever the
// key, the addresses or the resolvers change, and `active_gen`, the
// generation the interface was last brought up and its DNS reconciled with
// (mark_active, written only after that succeeded). While they differ, the
// activation is owed (owed()); the renewal, an apply and the reconcile on
// every tick catch up on it, whether or not the registration is due and
// whether or not the interface is up on its previous configuration.
//
// The interface's key, addresses and tag are written here and nowhere else,
// under the instance lock, so a renewal and an apply writing its peer cannot
// interleave into a key of one registration and addresses of another.
//
// Resolvers are owed apart from the activation: `routing_owed` holds the
// generation whose routing enforcement (the DNS override among it) could not
// be committed, set by whoever failed to (owe_routing) and cleared once one
// goes through (routing_done). Kept apart so that a generation already
// running on its key is not restarted only to get its resolvers in force,
// and tied to the generation so that it never invalidates a newer one.
//
// Everything that writes or removes this state holds the instance lock while
// it does and reads the record under it — and every operation of an
// instance holds that lock from its first step to its last (see
// with_instance): the operations here, and in burrow.apply and
// burrow.rotate the apply, the catch-up, the renewal, rotation, the
// reconcile's per-instance writes, disconnect, clearing the credentials
// (the local half through unregister's `after`), deletion and creation. A
// new registration can never land between forgetting the old one and
// removing its key, nor in the middle of a teardown.
//
// A debt the store cannot record is still found where it matters most: for
// resolvers bound to the registration, burrow.apply compares the interface's
// own DNS stamp with the record (owes) instead of trusting the flag alone.
//
// One instance's register / renew / unregister run under a lock of that
// instance, with the stored state re-read under it: the daemon's renewal and
// an rpc renewal (or an apply) must not both register and then each persist
// half of what they got.
//
// A store that exists but cannot be read or parsed is never overwritten: it
// would replace every other instance's registration. Every operation that
// needs it refuses, says why, and leaves it for the owner to repair.

'use strict';

import { readfile, mkdir, stat } from 'fs';
const _common = require('burrow.common');
const C = require('burrow.contract');
const CTX = require('burrow.ctx');
const _instance = require('burrow.instance');

const STATE_DIR = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const STORE = STATE_DIR + '/registrations.json';
const STORE_LOCK = _common.RUN_DIR + '/burrow_registrations.lock';
const INSTANCE_LOCK_WAIT_MS = 90000;

// A registration that says when it expires but not when to renew it is
// renewed this long before it expires — or halfway through its life, when
// that comes later (a short registration must not be renewed the moment it
// is made).
const RENEW_MARGIN = 7 * 86400;

// The interface option that carries the tag of the registration written to
// it (see the order above). Not a secret: a random token.
const IFACE_TAG = 'burrow_registration';

// The two writes that can fail, in one object so a test can make each of
// them fail on purpose (and shorten the lock wait).
const io = {
	write_store: function(all) {
		if (!stat(STATE_DIR))
			mkdir(STATE_DIR, 0o700);
		return _common.atomic_write(STORE, sprintf('%J', all), 0o600);
	},
	commit_network: function(uci) {
		return uci.commit('network') ? true : false;
	},
	// How long a second operation on the same instance waits for the first.
	lock_wait_ms: INSTANCE_LOCK_WAIT_MS,
	// How long an activation catch-up waits for it (burrow.apply catch_up):
	// less than the reconcile's own lock lives, since the reconcile is one
	// of its callers; a catch-up that gives up is tried again on the next
	// tick.
	catch_up_wait_ms: 20000,
	// How long the reconcile waits for it per instance before leaving the
	// instance to the next tick: it walks every instance under one lock.
	tick_wait_ms: 2000
};

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

// Whether the resolved instance `res` (burrow.instance resolve) is a process
// tunnel's: its provider's tunnel is of kind process.
function is_process_res(res) {
	return type(res) == 'object' && C.tunnel_kind(res.caps) == 'process';
}

// Whether the resolved instance's provider declares its devices exclusive
// (contract exclusive_devices).
function is_exclusive_res(res) {
	return type(res) == 'object' && C.exclusive_devices(res.caps);
}

// A registration's device as a message names it.
function device_label(reg) {
	return (type(reg.name) == 'string' && length(reg.name) && reg.name != reg.id)
		? sprintf('%s (%s)', reg.id, reg.name) : reg.id;
}

// The answer to a record refused by its claim (record).
function claim_refused(claim, reg) {
	if (claim.holder != null)
		return fail('invalid_input', sprintf('device %s is already used by instance %s', device_label(reg),
			claim.holder));
	return fail('provider', sprintf('the registration store holds an entry of %s whose owner cannot be told ' +
		'(of another shape, or without a valid provider or account); device %s is not recorded', claim.unknown,
		device_label(reg)));
}

// ── The store ────────────────────────────────────────────────────────────

// { all } or { error }. A missing file is an empty store.
function load_all() {
	let st = stat(STORE);
	if (!st)
		return { all: {} };
	if (st.type != 'file')
		return { error: STORE + ' is not a regular file' };
	let raw = readfile(STORE);
	if (raw == null)
		return { error: STORE + ' cannot be read' };
	let all = null;
	try {
		all = json(raw);
	} catch (e) {
		return { error: STORE + ' is not valid JSON' };
	}
	if (type(all) != 'object')
		return { error: STORE + ' does not hold registrations' };
	return { all: all };
}

function store_lock() {
	let l = null;
	for (let i = 0; i < 1500 && !l; i++) {
		l = _common.acquire_lock(STORE_LOCK, 30);
		if (!l && _common.stop_requested())
			break;
		if (!l)
			sleep(20);
	}
	return l;
}

// Read-modify-write of the store under its lock. `fn(all)` changes `all`,
// or answers false to leave the store as it is (a write it refuses).
// Returns true, or false when the store could not be read or written, or fn
// refused (it is then left exactly as it was).
function update(fn) {
	let l = store_lock();
	if (!l)
		return false;
	return _common.holding(l, function() {
		let ld = load_all();
		if (ld.error) {
			_common.log('registration store refused: ' + ld.error + '; it was left as it is');
			return false;
		}
		if (fn(ld.all) === false)
			return false;
		let ok = io.write_store(ld.all);
		if (!ok)
			_common.log('the registration store could not be written; the previous one is unchanged');
		return ok;
	});
}

// The record of one instance: { provider, account, registration,
// public_key?, registered_at } or null (also when the store cannot be read).
// `account` is the account the registration was made under. A record that
// holds only a process tunnel's address (`registration: null`, burrow.alloc)
// is no registration: null.
function read(instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return null;
	let ld = load_all();
	let r = ld.all ? ld.all[n] : null;
	return (type(r) == 'object' && type(r.registration) == 'object') ? r : null;
}

// Whether instance `instance`'s record was made under the exclusive-devices
// policy (record): what clear and delete go by when its provider cannot be
// loaded now. False for a store that cannot be read: its record cannot be
// forgotten then either.
function marked_exclusive(instance) {
	let rec = read(instance);
	return type(rec) == 'object' && rec.exclusive === true;
}

// Instance `instance`'s registration, read and checked: { state: 'absent'
// } (no store, no entry, or an entry with no registration: an address
// reserved only), { state: 'valid', rec }, or { state: 'unknown', why } (the
// store cannot be read, or its entry is of another shape: never read as
// none).
function read_record(instance) {
	let n = _common.validate_instance(instance);
	if (!n)
		return { state: 'absent' };
	let ld = load_all();
	if (ld.error != null)
		return { state: 'unknown', why: ld.error };
	let r = ld.all[n];
	if (r == null)
		return { state: 'absent' };
	if (type(r) != 'object' || (r.registration != null && type(r.registration) != 'object'))
		return { state: 'unknown', why: STORE + ' holds an entry of ' + n + ' of another shape' };
	return (r.registration != null) ? { state: 'valid', rec: r } : { state: 'absent' };
}

function strip(registration) {
	let reg = {};
	for (let k, v in registration)
		if (k != 'private_key')
			reg[k] = v;
	return reg;
}

// Whose store entry `o` is, as far as the store can tell: { none: true }
// for one that holds no registration (an address reservation only), {
// provider, account } for a registration, account null for one made before
// accounts (no account field: the provider's own scope), or { unknown: true }
// when that cannot be told: an entry of another shape, or a registration
// whose provider or account field is missing or not what the core writes.
function owner_of(o) {
	if (type(o) != 'object' || (o.registration != null && type(o.registration) != 'object'))
		return { unknown: true };
	if (o.registration == null)
		return { none: true };
	if (type(o.provider) != 'string' || !_common.validate_provider_id(o.provider))
		return { unknown: true };
	if (exists(o, 'account') && !(type(o.account) == 'string' && _common.validate_account_id(o.account)))
		return { unknown: true };
	return { provider: o.provider, account: exists(o, 'account') ? o.account : null };
}

// The device identities store entry `o` holds: its registration's, and,
// while a repair mark may still put an earlier registration of another
// device back (pending.previous), that one's too, since the interface may
// still carry it. [ { provider, account, id } ], or { unknown: true } when
// an owner cannot be told (owner_of, for either).
function identities_of(o) {
	let ow = owner_of(o);
	if (ow.unknown || ow.none)
		return ow.unknown ? ow : [];
	let out = [ { provider: ow.provider, account: ow.account, id: o.registration.id } ];
	let prev = (type(o.pending) == 'object') ? o.pending.previous : null;
	if (prev != null) {
		let pw = owner_of(prev);
		if (pw.unknown)
			return pw;
		if (!pw.none && prev.registration.id !== o.registration.id)
			push(out, { provider: pw.provider, account: pw.account, id: prev.registration.id });
	}
	return out;
}

// The instance other than `n` whose record in `all` holds the device of
// record `rec` (its provider, account and registration id), as its current
// registration or one its repair mark may put back (identities_of): {
// instance }, { instance, unknown: true } for an entry whose owner cannot be
// told (owner_of), or null. A record of the same provider made before
// accounts counts as unknown for an account's record: which account it was
// made for cannot be told.
function holder(all, n, rec) {
	let id = rec.registration.id;
	for (let other in sort(keys(all))) {
		if (other == n)
			continue;
		let ids = identities_of(all[other]);
		if (type(ids) == 'object')
			return { instance: other, unknown: true };
		for (let h in ids) {
			if (h.provider != rec.provider)
				continue;
			if (h.account == null && rec.account != null)
				return { instance: other, unknown: true };
			if (h.account == (rec.account || null) && h.id === id)
				return { instance: other };
		}
	}
	return null;
}

// Store one instance's registration. The private key is stripped: the core
// keeps it on the interface only. `pending` marks a record whose interface
// write has not been confirmed yet (see the order above); `gen` is its
// generation. The generation the interface last caught up with is kept.
// `alloc_token`, for a process tunnel: its reservation (burrow.alloc
// reserve) becomes active in the same write, when the record still holds
// it. `claim`, for a provider whose devices are exclusive (contract
// exclusive_devices): an object; the registration is refused when another
// instance of the same provider and account holds a record of its device,
// and `claim.holder` then names that instance (or `claim.unknown` an entry
// whose owner cannot be told). Checked in the same locked write, so two
// processes can never both record one device. Such a record is marked
// `exclusive`, so the policy is known from the record when its provider can
// no longer be loaded (burrow.apply clear_credentials, delete_instance).
// Bool.
function record(instance, provider_id, registration, public_key, pending, gen, account, alloc_token, claim) {
	let n = _common.validate_instance(instance);
	if (!n || type(registration) != 'object')
		return false;
	let rec = { provider: provider_id, registration: strip(registration), registered_at: time() };
	if (_common.validate_account_id(account))
		rec.account = account;
	if (public_key)
		rec.public_key = public_key;
	if (pending)
		rec.pending = pending;
	if (type(gen) == 'int')
		rec.gen = gen;
	if (type(claim) == 'object')
		rec.exclusive = true;
	return update(function(all) {
		if (type(claim) == 'object') {
			let held = holder(all, n, rec);
			if (held != null) {
				claim[held.unknown ? 'unknown' : 'holder'] = held.instance;
				return false;
			}
		}
		let old = all[n];
		if (type(old) == 'object' && type(old.active_gen) == 'int')
			rec.active_gen = old.active_gen;
		// A process tunnel's address (burrow.alloc) is the core's, not the
		// registration's: it stays with the instance across registrations.
		if (type(old) == 'object' && type(old.alloc) == 'object')
			rec.alloc = old.alloc;
		if (type(alloc_token) == 'string' && type(rec.alloc) == 'object' && rec.alloc.token === alloc_token) {
			rec.alloc = { ...rec.alloc, state: 'active' };
			delete rec.alloc.owner;
		}
		// Owed resolvers of a generation that this record keeps stay owed.
		if (type(old) == 'object' && type(old.routing_owed) == 'int' && old.routing_owed === rec.gen)
			rec.routing_owed = old.routing_owed;
		all[n] = rec;
	});
}

// Generation `gen`'s routing enforcement could not be committed: owed until
// one is. Only while `gen` is still the record's. Bool.
function owe_routing(instance, gen) {
	let n = _common.validate_instance(instance);
	if (!n || type(gen) != 'int')
		return false;
	return update(function(all) {
		if (type(all[n]) == 'object' && all[n].gen === gen)
			all[n].routing_owed = gen;
	});
}

// Generation `gen`'s routing enforcement is in force. Bool.
function routing_done(instance, gen) {
	let n = _common.validate_instance(instance);
	if (!n || type(gen) != 'int')
		return false;
	let rec = read(n);
	if (!rec || rec.routing_owed == null)
		return true;
	return update(function(all) {
		if (type(all[n]) == 'object' && all[n].gen === gen)
			delete all[n].routing_owed;
	});
}

// The interface has been brought up, and its DNS reconciled, on generation
// `gen`. Recorded only while that is still the record's generation: a newer
// one stays owed. Bool.
function mark_active(instance, gen) {
	let n = _common.validate_instance(instance);
	if (!n || type(gen) != 'int')
		return false;
	return update(function(all) {
		if (type(all[n]) == 'object' && all[n].gen === gen)
			all[n].active_gen = gen;
	});
}

// Whether the running interface still has to catch up with the record: its
// generation was never brought up, or its resolvers are not in force. Not
// while a mark is unresolved — the repair decides first which registration
// the interface holds.
function owed(rec) {
	return type(rec) == 'object' && rec.pending == null && type(rec.gen) == 'int' &&
		(rec.active_gen !== rec.gen || rec.routing_owed === rec.gen);
}

// The next generation after `rec`'s.
function next_gen(rec) {
	return ((type(rec) == 'object' && type(rec.gen) == 'int') ? rec.gen : 0) + 1;
}

// Drop the mark from one instance's record: its interface write is confirmed.
// Only the record carrying `tag` is touched — a newer one stays as it is.
function settle(instance, tag) {
	let n = _common.validate_instance(instance);
	if (!n)
		return false;
	return update(function(all) {
		if (type(all[n]) == 'object' && type(all[n].pending) == 'object' && all[n].pending.tag == tag)
			delete all[n].pending;
	});
}

// Put one instance's record back as it was (null = no record). With
// `claim` (record), a record holding a registration is put back only while
// no other instance holds its device, checked in the same locked write.
function restore(instance, rec, claim) {
	let n = _common.validate_instance(instance);
	if (!n)
		return false;
	return update(function(all) {
		if (type(claim) == 'object' && type(rec) == 'object' && type(rec.registration) == 'object') {
			let held = holder(all, n, rec);
			if (held != null) {
				claim[held.unknown ? 'unknown' : 'holder'] = held.instance;
				return false;
			}
		}
		if (rec == null)
			delete all[n];
		else
			all[n] = rec;
	});
}

function forget(instance) {
	return restore(instance, null);
}

// The registration of one instance forgotten, or `rec` put back in its
// place, its process tunnel's address (burrow.alloc) kept: it is the
// core's and stays with the instance (a record of the address alone, then,
// when nothing is put back). Bool.
function restore_keeping_alloc(instance, rec) {
	let n = _common.validate_instance(instance);
	if (!n)
		return false;
	return update(function(all) {
		let a = (type(all[n]) == 'object' && type(all[n].alloc) == 'object') ? all[n].alloc : null;
		if (rec == null && a == null)
			delete all[n];
		else if (rec == null)
			all[n] = { registration: null, alloc: a };
		else
			all[n] = (a != null) ? { ...rec, alloc: a } : rec;
	});
}

function forget_registration(instance) {
	return restore_keeping_alloc(instance, null);
}

// Every instance's record (for the routing skips and the daemon); empty
// when the store cannot be read.
function all() {
	return load_all().all || {};
}

// ── The instance lock ────────────────────────────────────────────────────

// Run `fn` under the instance's lock, waiting `wait_ms` (default
// io.lock_wait_ms) for it. Not reentrant: a caller that already holds it
// says so with `held`, and `fn` then just runs.
//
// Every operation of an instance holds it from its first step to its last
// (apply, rotation, renewal with its catch-up, the reconcile's bring-up,
// disconnect, clearing the credentials, deletion, creation), and re-reads
// the settings once it has it: nothing of one operation can land in the
// middle of another, and none acts on an instance deleted or reset while it
// waited. Lock order: a caller holding the rotation lock may take this one
// (rotation, the reconcile); nothing that holds this one takes the rotation
// lock.
// The file of one instance's lock; the package's removal takes it too
// (burrow.rotate quiesce_for_uninstall).
function instance_lock_path(instance) {
	return _common.RUN_DIR + '/burrow_registration_' + instance + '.lock';
}

function with_instance(instance, fn, wait_ms, held) {
	if (held)
		return fn();
	let path = instance_lock_path(instance);
	let limit = (type(wait_ms) == 'int') ? wait_ms : io.lock_wait_ms;
	let l = null;
	for (let waited = 0; !l; waited += 200) {
		// Held for whole operations, so it knows its owner: stale only once
		// that process is gone (burrow.common acquire_owned_lock).
		l = _common.acquire_owned_lock(path);
		// Never past the deadline in force (a job of the daemon's tick).
		if (l || waited >= limit || _common.stop_requested() || _common.expired())
			break;
		// No lock can be had at all: nobody to wait for.
		if (_common.lock_refused() != null)
			break;
		sleep(200);
	}
	let refused = l ? null : _common.lock_refused();
	if (refused != null)
		return fail('unavailable', 'the private directory cannot be used: ' + refused);
	if (!l)
		return fail('busy', 'another operation of ' + instance + ' is still running; try again shortly');
	// The package is being removed. Checked with the lock held, so it is a
	// barrier: what already had the lock finishes before the removal (which
	// waits for this lock) takes anything back, and nothing starts after.
	if (_common.uninstall_held()) {
		_common.release_owned_lock(l);
		return fail('busy', 'burrow is being removed; nothing more is done for ' + instance);
	}
	let res = null;
	try {
		res = fn();
	} catch (e) {
		_common.release_owned_lock(l);
		die((type(e) == 'object') ? e.message : e);
	}
	_common.release_owned_lock(l);
	return res;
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

function ctx_opts(uci, res) {
	return { instance: res.s.name, settings: res.s, uci: uci };
}

// Whether record `rec` was made for the instance as `res` resolves it: the
// same provider and the same account. A registration of another account is
// never renewed, repaired or given up through this one.
function same_owner(rec, res) {
	return rec != null && res != null && res.provider != null && rec.provider == res.provider.id &&
		(rec.account || null) == (res.s.account || null);
}

// A registration of the instance's own provider and account kept under a
// provider that declares its devices exclusive now (one that adopted the
// capability after it was made): the record is marked as record() marks it,
// under the store's lock, before it is used, so the policy holds when the
// provider can no longer be loaded. null, or a failure when the mark cannot
// be written. Under the instance lock.
function keep_marked(res, rec) {
	if (!is_exclusive_res(res) || type(rec) != 'object' || rec.exclusive === true || !same_owner(rec, res))
		return null;
	let n = res.s.name, id = rec.registration.id;
	let ok = update(function(all) {
		let o = all[n];
		if (type(o) != 'object' || type(o.registration) != 'object' || o.registration.id !== id)
			return false;
		o.exclusive = true;
	});
	if (!ok)
		return fail('provider', 'the registration of ' + n + ' could not be marked as one of a device only it may ' +
			'use; nothing else was done, and the next apply tries again');
	rec.exclusive = true;
	return null;
}

// The scope a record's instance secrets are in: its account's, or, for a
// record without one, its provider's.
function record_scope(rec) {
	return _common.validate_account_id(rec.account) ? { kind: 'account', id: rec.account } : rec.provider;
}

// Give a registration that could not be kept back to the provider, so it
// does not occupy a device slot nobody knows about. Best effort.
function give_up(uci, res, registration, why) {
	let r = _instance.call(res.provider, 'unregister_key', ctx_opts(uci, res), [ strip(registration) ]);
	_common.log(sprintf('%s: %s; the new registration was %s', res.s.name, why,
		r.ok ? 'given up again' : 'left on the account (' + r.error.message + ')'));
}

// The interface options a registration writes, as they were, so a failed
// commit can put them back. Real uci would discard the staged changes on
// revert alone; restoring them explicitly also covers a cursor that applied
// them already.
const IFACE_OPTS = [ 'proto', 'vpn_type', 'private_key', 'addresses', IFACE_TAG ];

function new_tag() {
	let raw = readfile('/dev/urandom', 8);
	return (raw != null && length(raw) == 8) ? hexenc(raw) : sprintf('%x-%x', time(), clock()[1]);
}

// The mark a record carries until its interface write is confirmed.
function pending_mark(stage, previous) {
	return { tag: new_tag(), stage: stage, previous: previous, since: time() };
}

// A failure that left the instance marked for repair: said as it is, and
// flagged so a caller can tell it from one that changed nothing.
function needs_repair(message) {
	let r = fail('provider', message + '; the instance is marked for repair, which the next tick or apply ' +
		'completes');
	r.needs_repair = true;
	return r;
}

// ── A process tunnel's interface ─────────────────────────────────────────

// The interface options a process tunnel's registration writes.
const PROCESS_IFACE_OPTS = [ 'proto', 'device', 'burrow_tunnel', 'ipv6', 'vpn_type', 'private_key', 'addresses',
	'auto', IFACE_TAG ];

function snapshot_process_iface(uci, iface) {
	let snap = { exists: uci.get('network', iface) != null, values: {} };
	for (let o in PROCESS_IFACE_OPTS)
		snap.values[o] = uci.get('network', iface, o);
	return snap;
}

function restore_process_iface(uci, iface, snap) {
	if (!snap.exists) {
		uci.delete('network', iface);
	} else {
		for (let o in PROCESS_IFACE_OPTS)
			if (snap.values[o] == null) {
				if (uci.get('network', iface, o) != null)
					uci.delete('network', iface, o);
			} else {
				uci.set('network', iface, o, snap.values[o]);
			}
	}
	uci.revert('network');
}

// The address of the allocation `a` as the interface carries it.
function process_addresses(a) {
	return [ a.v4 + '/32' ];
}

// Whether interface `iface` is written for the active allocation `a`, in
// the shape this version writes (an interface an older build wrote, `proto
// burrowtun`, is not: it is written again).
function process_iface_written(uci, iface, a) {
	const T = require('burrow.tunnel');
	return uci.get('network', iface, 'proto') == T.proto_of('process') &&
		uci.get('network', iface, T.PROCESS_MARK) == T.PROCESS_MARK_VALUE &&
		uci.get('network', iface, 'device') == iface && uci.get('network', iface, 'ipv6') == '0' &&
		sprintf('%J', uci.get('network', iface, 'addresses')) == sprintf('%J', process_addresses(a)) &&
		uci.get('network', iface, 'private_key') == null;
}

// Writes interface `iface` for allocation `a`, tagged `tag`, and commits
// it: `proto none` on the TUN of its name, which the core makes
// (burrow.tun), marked as a process tunnel's, its address for the core to
// put on that TUN, and `ipv6 '0'`, a device option netifd applies to the
// TUN each time it brings the interface up (it turns IPv6 back on when it
// takes a device over). An interface that was not a process tunnel's (new, or a
// WireGuard one) is written with auto 0: it comes up only when the apply
// brings it up, after its guards are confirmed (burrow.process). Bool; on
// failure the interface is put back as it was.
function write_process_iface(uci, iface, a, tag) {
	const T = require('burrow.tunnel');
	let snap = snapshot_process_iface(uci, iface);
	if (!snap.exists)
		uci.set('network', iface, 'interface');
	if (!T.is_process_iface(uci, iface))
		uci.set('network', iface, 'auto', '0');
	uci.set('network', iface, 'proto', T.proto_of('process'));
	uci.set('network', iface, 'device', iface);
	uci.set('network', iface, T.PROCESS_MARK, T.PROCESS_MARK_VALUE);
	uci.set('network', iface, 'ipv6', '0');
	uci.set('network', iface, 'vpn_type', 'burrow');
	uci.set('network', iface, 'addresses', process_addresses(a));
	if (uci.get('network', iface, 'private_key') != null)
		uci.delete('network', iface, 'private_key');
	if (tag != null)
		uci.set('network', iface, IFACE_TAG, tag);
	if (!io.commit_network(uci)) {
		restore_process_iface(uci, iface, snap);
		return false;
	}
	return true;
}

// The allocation of instance `name` in the store, or null.
function alloc_of_store(name) {
	let rec = all()[name];
	return (type(rec) == 'object' && type(rec.alloc) == 'object') ? rec.alloc : null;
}

// Resolve a record that still carries its mark (see the order at the top).
// Runs under the instance lock. Returns { ok, outcome: 'kept'|'reverted' }
// or a failure that leaves the mark for the next tick.
function repair(uci, res, iface, rec) {
	let p = rec.pending;
	let name = res.s.name;
	if (type(p) != 'object' || type(p.tag) != 'string')
		return fail('provider', 'the repair mark of ' + name + ' is unreadable; clear the credentials and apply again');
	if (uci.get('network', iface, IFACE_TAG) == p.tag) {
		if (!settle(name, p.tag))
			return fail('provider', 'the registration of ' + name + ' is on the interface, but the store ' +
				'cannot be written to say so; tried again on the next tick');
		_common.log(sprintf('%s: the interface holds the registration an earlier call stored; repaired', name));
		return { ok: true, outcome: 'kept' };
	}
	// A process tunnel's registration recorded with its address active is
	// complete on the provider's side: only the interface write is left.
	if (is_process_res(res) && p.stage == 'register' && same_owner(rec, res)) {
		let a = alloc_of_store(name);
		if (type(a) == 'object' && a.state == 'active' && type(a.v4) == 'string') {
			if (!write_process_iface(uci, iface, a, p.tag))
				return fail('provider', 'the registration of ' + name + ' is recorded, but its tunnel address ' +
					'could not be written to the interface; tried again on the next tick');
			if (!settle(name, p.tag))
				return fail('provider', 'the registration of ' + name + ' is on the interface, but the store ' +
					'cannot be written to say so; tried again on the next tick');
			_common.log(sprintf('%s: the interface write of a recorded registration was finished; repaired', name));
			return { ok: true, outcome: 'kept' };
		}
	}
	let previous = (type(p.previous) == 'object') ? { ...p.previous } : null;
	// The renewal it replaced has not happened: due again at once, and until
	// one goes through.
	if (previous && p.stage == 'renew')
		previous.renew_owed = true;
	// Exclusive devices: the record put back takes its device again. One
	// that names another device than the mark's (a mark made before the
	// provider declared the capability) is put back only while no other
	// instance holds that device, in the same locked write; otherwise the
	// mark stays, and clearing the instance resolves it.
	let claim = null;
	if ((is_exclusive_res(res) || rec.exclusive === true) && previous) {
		previous.exclusive = true;
		if (type(previous.registration) == 'object' && type(rec.registration) == 'object' &&
		    previous.registration.id !== rec.registration.id)
			claim = {};
	}
	if (!(is_process_res(res) ? restore_keeping_alloc(name, previous) : restore(name, previous, claim))) {
		if (claim && (claim.holder != null || claim.unknown != null))
			return fail('busy', sprintf('the registration of %s never reached the interface, and the device it ' +
				'replaced, %s, cannot be given back: %s; clear the instance (Clear) to finish', name,
				device_label(previous.registration), (claim.holder != null)
					? 'instance ' + claim.holder + ' uses it now'
					: 'the store holds an entry of ' + claim.unknown + ' whose owner cannot be told'));
		return fail('provider', 'the registration of ' + name + ' never reached the interface, and the store ' +
			'cannot be put back yet; tried again on the next tick');
	}
	if (p.stage == 'register' && same_owner(rec, res))
		give_up(uci, res, rec.registration, 'the registration never reached the interface');
	_common.log(sprintf('%s: a registration that never reached the interface was taken back; repaired', name));
	return { ok: true, outcome: 'reverted' };
}

// The record of an instance, with an unfinished mark repaired first.
// { ok, rec, repaired? } or a failure.
function read_repaired(uci, res, iface) {
	let rec = read(res.s.name);
	if (!rec || rec.pending == null)
		return { ok: true, rec: rec };
	let rp = repair(uci, res, iface, rec);
	if (!rp.ok)
		return rp;
	return { ok: true, rec: read(res.s.name), repaired: rp.outcome };
}

function snapshot_iface(uci, iface) {
	let snap = { exists: uci.get('network', iface) != null, values: {} };
	for (let o in IFACE_OPTS)
		snap.values[o] = uci.get('network', iface, o);
	return snap;
}

function restore_iface(uci, iface, snap) {
	if (!snap.exists) {
		uci.delete('network', iface);
	} else {
		for (let o in IFACE_OPTS)
			if (snap.values[o] == null)
				uci.delete('network', iface, o);
			else
				uci.set('network', iface, o, snap.values[o]);
	}
	uci.revert('network');
}

function store_readable() {
	let ld = load_all();
	return ld.error ? fail('provider', 'the registration store cannot be used: ' + ld.error +
		'; repair or remove it') : null;
}

// ── Process tunnels ──────────────────────────────────────────────────────
//
// A process tunnel registers no key: register_key makes sure the instance
// can connect (the account's credentials). Its address is the core's
// (burrow.alloc), in the order with a durable point at each step:
//   1. reserve the address (under the store's lock, nothing else held);
//   2. register with the provider (inside the instance lock only);
//   3. record the registration with the reservation active, in one write;
//   4. write the interface: proto none on its TUN, the address as a /32, the
//      record's tag, no private key; and commit it.
// A failure at 2 or 3 releases the reservation (by its token); one that
// cannot be released stays reserved, taken up again by the same instance's
// next attempt (burrow.alloc reserve). A failure at 4 puts the record back
// as it was, its address kept. A crash between 3 and 4 leaves the record,
// complete on the provider's side, with its mark: the repair finishes the
// interface write from it (the mark's tag, the same address and
// generation), nothing registered again and nothing given up; a write
// that cannot be done keeps the mark, tried again next time.


function register_process(uci, res, iface) {
	const A = require('burrow.alloc');
	let name = res.s.name;
	let before = read(name);
	let rv = A.reserve(uci, name);
	if (rv.error != null)
		return fail('provider', 'no tunnel address: ' + rv.error);
	let release = function() {
		if (rv.state == 'reserved' && !A.release(name, rv.token))
			_common.log(sprintf('%s: the tunnel address %s could not be released; it stays reserved for it', name,
				rv.v4));
	};
	let r = _instance.call(res.provider, 'register_key', ctx_opts(uci, res),
		[ null, before ? before.registration : null ]);
	let problems = r.ok ? C.validate_registration(r.registration, res.caps) : [];
	if (r.ok && length(problems))
		r = fail('provider', 'the registration is not usable: ' + problems[0]);
	if (!r.ok) {
		release();
		return r;
	}
	let mark = pending_mark('register', before);
	let gen = next_gen(before);
	if (!record(name, res.provider.id, r.registration, null, mark, gen, res.s.account, rv.token)) {
		release();
		return fail('provider', 'the registration could not be stored; nothing was changed');
	}
	let a = alloc_of_store(name);
	if (type(a) != 'object' || a.state != 'active' || a.v4 != rv.v4) {
		if (!restore_keeping_alloc(name, before))
			return needs_repair('the tunnel address was not recorded as active, and the registration store could ' +
				'not be put back');
		return fail('provider', 'the tunnel address was not recorded as active; nothing was changed');
	}
	if (!write_process_iface(uci, iface, a, mark.tag)) {
		if (!restore_keeping_alloc(name, before))
			return needs_repair('the tunnel could not be written to the interface, and the registration store ' +
				'could not be put back');
		return fail('provider', 'the tunnel could not be written to the interface; nothing was changed');
	}
	_common.log(sprintf('registered %s with %s (tunnel address %s)', name, res.provider.name, a.v4));
	let out = { ok: true, registration: strip(r.registration), gen: gen };
	if (!settle(name, mark.tag))
		out.repair_pending = true;
	return out;
}

// Register a new key for the instance and only then write it to the
// interface. Returns { ok, registration } or { ok: false, error }.
function register_new(uci, res, iface) {
	if (is_process_res(res))
		return register_process(uci, res, iface);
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

	let before = read(res.s.name);
	let excl = is_exclusive_res(res);
	// Exclusive devices: a record of the instance's own that the interface no
	// longer has the key of is a clear that did not finish. Only its own
	// device is registered again; another one would leave a record (and a
	// repair mark) naming a device the instance gave up, so the clear is
	// finished first.
	if (excl && before && same_owner(before, res) && before.registration.id !== r.registration.id) {
		give_up(uci, res, r.registration, sprintf('it still holds the registration of device %s',
			device_label(before.registration)));
		return fail('busy', sprintf('finish clearing this instance first (Clear again): its registration of ' +
			'device %s is still recorded', device_label(before.registration)));
	}
	let mark = pending_mark('register', before);
	let gen = next_gen(before);
	let claim = excl ? {} : null;
	if (!record(res.s.name, res.provider.id, r.registration, made ? made.public_key : r.registration.public_key,
	    mark, gen, res.s.account, null, claim)) {
		let refused = (claim && (claim.holder != null || claim.unknown != null)) ? claim_refused(claim, r.registration)
			: null;
		give_up(uci, res, r.registration, refused ? refused.error.message : 'the registration could not be stored');
		return refused || fail('provider', 'the registration could not be stored; nothing was changed');
	}
	let snap = snapshot_iface(uci, iface);
	if (!uci.get('network', iface))
		uci.set('network', iface, 'interface');
	uci.set('network', iface, 'proto', 'wireguard');
	uci.set('network', iface, 'vpn_type', 'burrow');
	uci.set('network', iface, 'private_key', private_key);
	uci.set('network', iface, 'addresses', r.registration.addresses);
	uci.set('network', iface, IFACE_TAG, mark.tag);
	// An interface made here has no peer yet: over a relay transport it is not
	// netifd's to start, from this commit on.
	require('burrow.transport').inhibit(uci, res.s);
	if (!io.commit_network(uci)) {
		restore_iface(uci, iface, snap);
		if (!restore(res.s.name, before))
			return needs_repair('the key could not be written to the interface, and the registration store ' +
				'could not be put back');
		give_up(uci, res, r.registration, 'the key could not be written to the interface');
		return fail('provider', 'the key could not be written to the interface; nothing was changed');
	}
	_common.log(sprintf('registered a key for %s with %s', res.s.name, res.provider.name));
	let out = { ok: true, registration: strip(r.registration), gen: gen };
	if (!settle(res.s.name, mark.tag))
		out.repair_pending = true;
	return out;
}


// Renew the instance's registration in place: the same key again (a
// certificate renewal), a rotated key uploaded to the same device, or the
// assigned key fetched again. Never another slot. A provider that hands out
// the private key may hand out a new one; it is written to the interface
// then. Returns { ok, registration, key_changed, addresses_changed,
// dns_changed } or { ok: false, error }.
function renew(uci, res, held) {
	let iface = _common.validate_interface(res.s.interface);
	if (!iface)
		return fail('invalid_input', 'invalid interface name');
	let bad = store_readable();
	if (bad)
		return bad;
	return with_instance(res.s.name, function() {
		let rd = read_repaired(uci, res, iface);
		if (!rd.ok)
			return rd;
		let rec = rd.rec;
		// A record of another account (the instance's account changed by
		// hand) is no renewal of this one's, whatever the repair found: the
		// device is on the other account.
		if (rec && !same_owner(rec, res))
			return fail('invalid_input', 'the registration of ' + res.s.name + ' was made on another account; ' +
				'apply to register one on ' + (res.s.account || 'this account'));
		let marked = keep_marked(res, rec);
		if (marked)
			return marked;
		// The repair found the renewal it was marked for on the interface: it
		// is done, and the next one is not due yet.
		if (rd.repaired == 'kept' && rec)
			return { ok: true, registration: rec.registration, repaired: 'kept', key_changed: false,
				addresses_changed: false, dns_changed: false, gen: rec.gen };
		if (!rec) {
			let r = fail('invalid_input', (rd.repaired == 'reverted')
				? 'a registration that never reached the interface was given up; apply again to register one'
				: 'this instance has no registration to renew yet; apply first');
			if (rd.repaired)
				r.repaired = rd.repaired;
			return r;
		}
		let key = (res.caps.key_source == 'core') ? { public_key: rec.public_key } : null;
		if (key && !_common.validate_wg_key(key.public_key))
			return fail('invalid_input', 'the stored public key is missing; clear the credentials and apply again');
		let r = _instance.call(res.provider, 'register_key', ctx_opts(uci, res), [ key, rec.registration ]);
		let problems = r.ok ? C.validate_registration(r.registration, res.caps) : [];
		if (length(problems))
			r = fail('provider', 'the renewed registration is not usable: ' + problems[0]);
		// Exclusive devices: a renewal is of the device the instance holds.
		// One that answers another device is refused, so the record, the
		// interface and any repair mark only ever name the device it held.
		let excl = is_exclusive_res(res);
		if (r.ok && excl && r.registration.id !== rec.registration.id)
			r = fail('provider', sprintf('the renewal answered device %s, not the instance\'s device %s; the ' +
				'previous registration stays', device_label(r.registration), device_label(rec.registration)));
		if (!r.ok) {
			// Said even when the renewal failed: the repair before it did happen.
			if (rd.repaired)
				r.repaired = rd.repaired;
			return r;
		}

		let pk = r.registration.private_key;
		// A process tunnel's interface carries the core's address, never the
		// registration's: nothing of it changes with a renewal.
		let process = is_process_res(res);
		let new_key = (res.caps.key_source == 'provider' && _common.validate_wg_key(pk) &&
			uci.get('network', iface, 'private_key') != pk);
		let new_addrs = !process &&
			sprintf('%J', uci.get('network', iface, 'addresses')) != sprintf('%J', r.registration.addresses);
		let new_dns = sprintf('%J', rec.registration.dns) != sprintf('%J', r.registration.dns);

		let mark = (new_key || new_addrs) ? pending_mark('renew', rec) : null;
		let gen = (new_key || new_addrs || new_dns) ? next_gen(rec) : rec.gen;
		let claim = excl ? {} : null;
		// The record's public key: for a key the core made, the one it keeps
		// and re-registers; for one the provider made, the public key of the
		// key the renewal hands out now, so the record never keeps showing
		// the public key of a key the interface no longer holds.
		let top_key = (res.caps.key_source == 'core' || r.registration.public_key == null)
			? rec.public_key : r.registration.public_key;
		if (!record(res.s.name, res.provider.id, r.registration, top_key, mark, gen, res.s.account, null, claim)) {
			if (claim && (claim.holder != null || claim.unknown != null))
				return claim_refused(claim, r.registration);
			return fail('provider', 'the renewal could not be stored; the previous registration stays and ' +
				'the renewal is tried again');
		}
		let out = { ok: true, registration: strip(r.registration), key_changed: new_key || new_addrs,
			addresses_changed: new_addrs, dns_changed: new_dns, gen: gen };
		if (mark) {
			let snap = snapshot_iface(uci, iface);
			if (new_key)
				uci.set('network', iface, 'private_key', pk);
			if (new_addrs)
				uci.set('network', iface, 'addresses', r.registration.addresses);
			uci.set('network', iface, IFACE_TAG, mark.tag);
			if (!io.commit_network(uci)) {
				restore_iface(uci, iface, snap);
				if (!restore(res.s.name, rec))
					return needs_repair('the renewed key could not be written to the interface, and the ' +
						'registration store could not be put back');
				return fail('provider', 'the renewed key could not be written to the interface; ' +
					'the previous registration stays and the renewal is tried again');
			}
			if (!settle(res.s.name, mark.tag))
				out.repair_pending = true;
		}
		if (rd.repaired)
			out.repaired = rd.repaired;
		_common.log(sprintf('renewed the key registration of %s', res.s.name));
		return out;
	}, null, held);
}

// Give the instance's registration up: unregister_key with the provider,
// then forget the record and the provider's instance-scope secrets. Best
// effort — a failure is logged and never blocks the caller (a deletion must
// go through on a dead WAN). A provider that cannot remove it says
// `retained`, and that message is logged for the user.
//
// `after()`, when given, removes the local half of the identity (the key on
// the interface, the interface itself) inside the same lock; its result is
// `local` in the answer. A `busy` answer has no `local`: nothing was done.
// For a provider whose devices are exclusive (or a record marked so) the
// caller has taken the key off the interface first (burrow.apply); a record
// that cannot be forgotten then keeps its device and is said so (`kept`),
// with nothing more done.
function unregister(uci, res, instance, after, held) {
	return with_instance(instance, function() {
		let rec = read(instance);
		let out = { ok: true };
		if (rec && res && res.provider && same_owner(rec, res)) {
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
		if (!forget(instance) && rec && (is_exclusive_res(res) || rec.exclusive === true))
			return { ok: false, kept: true, error: { code: 'provider', message: 'the registration of ' + instance +
				' could not be forgotten; it keeps its device until a clear or delete goes through' } };
		if (rec && _common.validate_provider_id(rec.provider))
			CTX.drop_instance_secrets(record_scope(rec), instance);
		if (type(after) == 'function')
			out.local = after();
		return out;
	}, null, held);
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

// Due at its renewal time — and at once while the record carries a repair
// mark, or a renewal a repair put back, so the daemon's next tick resolves
// it.
function due(rec, now) {
	if (type(rec) == 'object' && (rec.pending != null || rec.renew_owed === true))
		return true;
	let at = renew_at(rec);
	return at != null && now >= at;
}

function expired(rec, now) {
	let reg = (type(rec) == 'object') ? rec.registration : null;
	return type(reg) == 'object' && type(reg.expires_at) == 'int' && reg.expires_at > 0 &&
		reg.expires_at <= now;
}

// A process tunnel's ensure, under the instance lock, its record `rec`
// repaired: a registration of the instance's own provider and account with
// its address active is kept, its interface written when it is missing (a
// crash after the record, before the interface) and renewed first when it
// has expired; anything else registers anew.
function ensure_process(uci, res, iface, rec) {
	let a = alloc_of_store(res.s.name);
	if (!(rec && same_owner(rec, res) && type(a) == 'object' && a.state == 'active' && type(a.v4) == 'string'))
		return register_new(uci, res, iface);
	if (!process_iface_written(uci, iface, a) && !write_process_iface(uci, iface, a, null))
		return fail('provider', 'the tunnel address could not be written to the interface');
	if (expired(rec, time())) {
		let rn = renew(uci, res, true);
		if (!rn.ok)
			return rn;
		return { ok: true, registration: rn.registration, gen: rn.gen, renewed: true };
	}
	return { ok: true, registration: rec.registration, gen: rec.gen };
}

// The instance's registration: the stored one when the interface still has
// its key and the registration belongs to the instance's provider, else a
// new one. Returns { ok, registration } or { ok: false, error }.
// An expired one is renewed first, in place (renew).
function ensure(uci, res, held) {
	let iface = _common.validate_interface(res.s.interface);
	if (!iface)
		return fail('invalid_input', 'invalid interface name');
	let bad = store_readable();
	if (bad)
		return bad;
	return with_instance(res.s.name, function() {
		let rd = read_repaired(uci, res, iface);
		if (!rd.ok)
			return rd;
		let rec = rd.rec;
		let marked = keep_marked(res, rec);
		if (marked)
			return marked;
		if (is_process_res(res))
			return ensure_process(uci, res, iface, rec);
		if (rec && same_owner(rec, res) &&
		    _common.validate_wg_key(uci.get('network', iface, 'private_key'))) {
			// The addresses are the registration's; one edited by hand is put
			// back here, where the key is written, and not by the peer write.
			let want = rec.registration.addresses;
			if (type(want) == 'array' && sprintf('%J', uci.get('network', iface, 'addresses')) != sprintf('%J', want)) {
				let snap = snapshot_iface(uci, iface);
				uci.set('network', iface, 'addresses', want);
				if (!io.commit_network(uci)) {
					restore_iface(uci, iface, snap);
					return fail('provider', 'the registered addresses could not be written to the interface');
				}
			}
			// A registration that has stopped working (expires_at passed;
			// docs/provider-contract.md §8) is renewed here, in this lock and
			// on the record just read, before anything uses it — an apply
			// must not reconnect on it. One that is only due is the
			// daemon's, on its own schedule: it still works.
			if (expired(rec, time())) {
				let rn = renew(uci, res, true);
				if (!rn.ok)
					return rn;
				return { ok: true, registration: rn.registration, gen: rn.gen, renewed: true };
			}
			return { ok: true, registration: rec.registration, gen: rec.gen };
		}
		return register_new(uci, res, iface);
	}, null, held);
}

return {
	STORE, RENEW_MARGIN, IFACE_TAG, io, load_all, update, read, read_record, record, settle, mark_active, owe_routing, routing_done,
	owed, restore, forget, restore_keeping_alloc, forget_registration, all, is_process_res, process_iface_written,
	core_keypair,
	with_instance, instance_lock_path, ensure, renew, unregister, renew_at, due, expired, same_owner, is_exclusive_res,
	marked_exclusive, owner_of, identities_of, keep_marked
};
