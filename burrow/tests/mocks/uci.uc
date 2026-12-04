// SPDX-License-Identifier: MIT
// Minimal in-memory 'uci' module mock for offline ucode tests. Mirrors the real
// ucode uci cursor API used by the backend. Seed and inspect via global.MOCK_UCI:
//   global.MOCK_UCI = { network: { burrow: { '.type':'interface', proto:'wireguard' } } };
//
// ── Fidelity ─────────────────────────────────────────────────────────────
// This mock stands in for libuci, so where it is more permissive than libuci
// it does not simplify the system under test, it DIVERGES from it — and a
// divergence invents failures the product cannot have. A permissive `set`
// that creates a section that does not exist, for one: a routing stamp
// written for a deleted interface then brings a bare section into being, the
// next reconcile reads that back as proof of an interface, and the suite
// fails on a defect that cannot occur on hardware. Measured on the device
// (ImmortalWrt 24.10.3, ucode's own uci module against a scratch config
// dir):
//
//   set('demo', 'ghost', 'opt', '1')  -> null, error() "Entry not found",
//                                        and NOTHING is created
//   set('demo', 'fresh', 'interface') -> true  (3-arg DOES create a section)
//   delete('demo', 'ghost')           -> null, error() "Entry not found"
//   delete('demo','alpha','missing')  -> null, error() "Entry not found"
//   add('demo', 'rule')               -> "cfg0692bd": an ANONYMOUS section,
//                                        '.anonymous': true, not "rule_0"
//   foreach('nosuch', t, cb)          -> null   (not false)
//   foreach section keys              -> '.anonymous', '.type', '.name',
//                                        '.index', then the options
//   error()                           -> the LAST operation's error; a later
//                                        successful call clears it
//   get of an option set to ''        -> null: libuci has no empty option
//
// So: tests must not rely on `set` conjuring sections, and must declare every
// section they then write to. Please do not make this mock convenient again —
// measure against the device first (the probe is a scratch config dir plus
// `cursor('/tmp/dir')`, no router state involved).
//
// Known remaining divergences, deliberately not modelled, with the reasoning
// and the measured blast radius of each:
//   * a MISSING CONFIG FILE. libuci answers "Entry not found" for every
//     operation on one; here the config container is created on demand. Every
//     config this package touches (network, firewall, dhcp, burrow) is
//     shipped by a package and cannot be absent on a working install, so
//     requiring each test to seed all four would model an impossible state.
//     Section existence, which is reachable, IS enforced.
//   * `changes()` returns an empty array. libuci returns an object keyed by
//     config, holding [op, section, option, value] tuples, and — a real quirk
//     — does not clear them on `commit`. Nothing in the product or the suite
//     reads it.
//   * `@type[n]` addressing of anonymous sections works in libuci's get/set/
//     delete and is not implemented here. The product never uses it, but
//     `uci show` prints that syntax, so a test copied from a router would not
//     work.
//   * iteration order is this object's insertion order; libuci's is the order
//     the file lists sections in. The two coincide closely enough that
//     test_ipv6's net_first() uses insertion order to exercise both orderings
//     of a shared device on purpose.

'use strict';

import { readfile } from 'fs';

// A spawned interpreter has no global to seed, so BURROW_MOCK_UCI may name
// a JSON file holding the same shape. This is transport, not semantics: it is
// how a test hands a CHILD process the very config it is asserting about,
// which is what lets the migration's `ucode -e` helper be driven against the
// real modules. Consulted only when nothing has seeded the global already, so
// an in-process suite behaves exactly as before.
function store() {
	if (!global.MOCK_UCI) {
		let f = getenv('BURROW_MOCK_UCI');
		let raw = f ? readfile(f) : null;
		global.MOCK_UCI = raw ? json(raw) : {};
	}
	return global.MOCK_UCI;
}

// The configs whose commit fails, as libuci's does on a full or read-only
// flash. An in-process test wraps its cursor's commit; a spawned interpreter
// cannot be handed one, so BURROW_MOCK_UCI_REFUSE_COMMIT (comma-separated)
// names them instead: the same transport as BURROW_MOCK_UCI, handing a child
// the fault the test wants.
function refused_commits() {
	if (global.MOCK_UCI_REFUSE == null) {
		let r = getenv('BURROW_MOCK_UCI_REFUSE_COMMIT');
		global.MOCK_UCI_REFUSE = r ? filter(split(r, ','), (c) => c != '') : [];
	}
	return global.MOCK_UCI_REFUSE;
}

// Opt-in staging, for a test that looks at what is committed and what is
// not: with global.MOCK_UCI_STAGED set, each commit keeps a copy of the
// config it committed (global.MOCK_UCI_DURABLE, seeded by the test), and
// revert(conf) puts that copy back, as libuci drops a cursor's changes that
// were never committed. Off by default: every other suite sees changes as
// they are made.
function staged_copy(v) {
	return json(sprintf('%J', v));
}

// Names for sections created by add(). libuci derives them from a hash of the
// file, so they are opaque and stable; a counter is opaque and stable too, and
// keeps a failing test reproducible.
let anon_seq = 0;

// A suite written before accounts may still describe an instance by its
// provider alone (`option provider`). By setting global.MOCK_UCI_ADOPT it
// says such fixtures stand for an account of that provider: each new cursor
// then gives every such instance the account `<provider>1`, creating that
// account when it is missing, and the instance names the account instead.
// Not on by default: a suite about an instance that names a provider and no
// account (left from before accounts) sees the configuration as written.
function adopt(s) {
	let b = s.burrow;
	if (type(b) != 'object')
		return;
	for (let name in keys(b)) {
		let sec = b[name];
		if (type(sec) != 'object' || sec['.type'] != 'instance' || sec.account != null)
			continue;
		let p = sec.provider;
		if (type(p) != 'string' || !match(p, /^[a-z][a-z0-9]{1,15}$/))
			continue;
		let id = p + '1';
		if (b[id] == null)
			b[id] = { '.type': 'account', '.name': id, provider: p, label: p, n: '1' };
		sec.account = id;
		delete sec.provider;
	}
}

function cursor() {
	let s = store();
	if (global.MOCK_UCI_ADOPT)
		adopt(s);
	let err = null;
	// Every operation ends in one of these two, so error() reports the last
	// one rather than the last failure ever seen — which is what libuci does.
	let fail = function() {
		err = 'Entry not found';
		return null;
	};
	let done = function(v) {
		err = null;
		return v;
	};
	// The view of a section libuci hands out: its own keys first, then the
	// options. `.index` is the position within the whole config and only
	// foreach supplies it.
	let view = function(sec, name, index) {
		let out = { '.anonymous': (sec['.anonymous'] == true), '.type': sec['.type'],
			'.name': name };
		if (index != null)
			out['.index'] = index;
		for (let k in sec)
			if (k != '.type' && k != '.name' && k != '.anonymous')
				out[k] = sec[k];
		return out;
	};
	return {
		get: function(c, sec, opt) {
			let section = s[c] ? s[c][sec] : null;
			if (!section)
				return done(null);
			if (opt == null)
				return done(section['.type']);
			// libuci has no empty option: `option x ''` reads back as null,
			// so a caller cannot tell "set to nothing" from "not set".
			let v = section[opt];
			return done((v === '') ? null : v);
		},
		get_all: function(c, sec) {
			if (!s[c])
				return done(null);
			if (sec == null)
				return done(s[c]);
			return done(s[c][sec] ? view(s[c][sec], sec) : null);
		},
		get_first: function(c, t, opt) {
			if (!s[c])
				return done(null);
			for (let name in s[c])
				if (s[c][name]['.type'] == t)
					return done((opt != null) ? s[c][name][opt] : name);
			return done(null);
		},
		foreach: function(c, t, cb) {
			if (!s[c])
				return fail();
			let i = 0;
			for (let name in s[c]) {
				let section = s[c][name];
				if (t == null || section['.type'] == t) {
					if (cb(view(section, name, i)) === false)
						break;
				}
				i++;
			}
			return done(true);
		},
		add: function(c, t) {
			if (!s[c])
				s[c] = {};
			// Unique in the config, as libuci's are: the counter is per
			// loaded copy of this module, and a script that loads another
			// one (rpcd's file through loadfile) starts its own from zero.
			let name = sprintf('cfg%04x92bd', ++anon_seq);
			while (s[c][name] != null)
				name = sprintf('cfg%04x92bd', ++anon_seq);
			s[c][name] = { '.type': t, '.name': name, '.anonymous': true };
			return done(name);
		},
		// 4-arg: set an option on an EXISTING section. 3-arg (val == null):
		// create the section, or change the type of one already there.
		set: function(c, sec, a, b) {
			if (!s[c])
				s[c] = {};
			if (b == null) {
				if (!s[c][sec])
					s[c][sec] = { '.type': a, '.name': sec };
				else
					s[c][sec]['.type'] = a;
				return done(true);
			}
			// The divergence this mock was fixed for: libuci creates nothing
			// here, so neither does this.
			if (!s[c][sec])
				return fail();
			s[c][sec][a] = b;
			return done(true);
		},
		delete: function(c, sec, opt) {
			if (!s[c] || !s[c][sec])
				return fail();
			if (opt != null) {
				if (s[c][sec][opt] == null)
					return fail();
				delete s[c][sec][opt];
			} else {
				delete s[c][sec];
			}
			return done(true);
		},
		list_append: function(c, sec, opt, val) {
			if (!s[c] || !s[c][sec])
				return fail();
			let cur = s[c][sec][opt];
			if (type(cur) != 'array')
				cur = (cur != null) ? [cur] : [];
			push(cur, val);
			s[c][sec][opt] = cur;
			return done(true);
		},
		save: function() { return done(true); },
		commit: function(conf) {
			if (index(refused_commits(), conf) >= 0) {
				err = 'I/O error';
				return null;
			}
			if (global.MOCK_UCI_STAGED && type(global.MOCK_UCI_DURABLE) == 'object')
				global.MOCK_UCI_DURABLE[conf] = staged_copy(s[conf] || {});
			return done(true);
		},
		changes: function() { return done([]); },
		revert: function(conf) {
			if (global.MOCK_UCI_STAGED && type(global.MOCK_UCI_DURABLE) == 'object' && conf != null &&
			    global.MOCK_UCI_DURABLE[conf] != null)
				s[conf] = staged_copy(global.MOCK_UCI_DURABLE[conf]);
			return done(true);
		},
		error: function() { return err; }
	};
}

// Exported by list, not with `export function`: the ucode OpenWrt 24.10
// ships needs a semicolon after an exported function declaration.
export { cursor };
