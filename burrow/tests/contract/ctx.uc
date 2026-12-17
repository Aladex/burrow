// SPDX-License-Identifier: MIT
// A test double for the context object the core hands to a provider (see
// docs/provider-contract.md, "The context object"). The real one is built by
// the core's provider loader; this one keeps everything in memory and records
// what the provider did, so the contract suite can assert on it.
//
// It is built the way production builds contexts: one BACKING per provider
// holds what outlives a call — the secret stores, the clock, the scripted
// API — and every call gets a FRESH context over it, either an account's
// (instance null) or for one instance. A provider that keeps state on the ctx
// object instead of in ctx.secrets loses it between calls, exactly as it
// would on a router where rpcd, the daemon and the apply worker each build
// their own.
//
// What it models faithfully, because the suite depends on it:
//   * http: every request goes through the scripted responder, and the
//     response is normalized the way the contract promises (status 0 =
//     transport failure, lower-case header names). A normal response is
//     capped at 1 MiB and parsed into `json`; a `large` one is raw only:
//     `body` carries the text and `json` is always null, because the core
//     never parses a large body — a provider that relies on `json` there
//     fails here as it would on the router.
//   * secrets: the root-only stores, account scope and per instance, plus a
//     record of every value that ever entered them, so the suite can look for
//     secrets that were deleted again before it looked.
//   * clock: now() reads the backing's clock, which the suite moves.
//   * log: one log for every context of the backing, error paths included.
//
//   * exec: the contract's allow-list (burrow.contract validate_exec) is
//     enforced here as the core enforces it: a refused command never runs
//     and is recorded, and every argv is recorded, so the suite can fail on
//     a refusal and on a secret in a command line.
//
//   * random: the core's reader of the kernel's randomness (burrow.common
//     random_bytes); journal.no_random makes it answer null, as on a router
//     where none can be had.
//
//   * owner: the calling process is journal.owner, and owner_alive() keeps
//     the core's rule (burrow.common owner_alive) over the journal's view
//     of the kernel: journal.boot_id and journal.live (pid -> start time).
//     A test makes another process the caller by changing journal.owner,
//     ends one by deleting its pid from journal.live, and reboots by
//     changing journal.boot_id.
//   * account_registrations: the devices the instances of the account hold,
//     answered the way the core answers from its store (burrow.ctx), a
//     repair mark's earlier device included. What is held comes from what
//     the suite reports of register_key() (registered()), by the core's
//     rules: only a result that is valid, with a registration that is, and
//     for a provider of exclusive devices only the device the instance
//     already holds; the local cleanup after unregister_key() (forgotten())
//     is its own step, best effort as the core's is.
//   * options: one object for every context, or a function of the
//     instance's name, called for no instance (null) in the account's own
//     context: a provider whose instances must differ gets its own per
//     instance.
//
// What it does not model: locking is a plain call (the suite is single
// process), and an allowed exec answers whatever the fixture scripts
// (code 127 when it scripts nothing).

'use strict';

const C = require('burrow.contract');
const R = require('burrow.registration');
const _common = require('burrow.common');

const MAX_RESPONSE = 1024 * 1024;
const MAX_LARGE = 32 * 1024 * 1024;

// Values crossing the ctx boundary are JSON-shaped by contract; copying them
// stops a provider from keeping a live reference into the store.
function clone(v) {
	return (v == null) ? v : json(sprintf('%J', v));
}

function lc_keys(o) {
	let out = {};
	if (type(o) == 'object')
		for (let k, v in o)
			out[lc(k)] = v;
	return out;
}

// Every string inside a JSON-shaped value.
function strings_of(v, out) {
	let t = type(v);
	if (t == 'string')
		push(out, v);
	else if (t == 'array')
		for (let x in v)
			strings_of(x, out);
	else if (t == 'object')
		for (let k, x in v)
			strings_of(x, out);
	return out;
}

// A key/value store with the contract's interface over `data`. Everything
// ever stored is also appended to `ever`.
function store(data, ever) {
	return {
		get: function(key) {
			return clone(data[key]);
		},
		set: function(key, value) {
			if (type(key) != 'string' || key == '')
				die('secrets.set: the key must be a non-empty string');
			data[key] = clone(value);
			strings_of(value, ever);
			return true;
		},
		delete: function(key) {
			delete data[key];
			return true;
		}
	};
}

// Which device ids the instances of account `account` of provider `id` hold
// registrations for, over a store of the core's shape: [ { instance, id } ] by
// instance, as the core answers it (burrow.ctx account_registrations), whose
// rules these are. A record counts only for this provider and this account;
// an instance whose repair mark may still put an earlier registration of
// another device back holds that one too (burrow.registration identities_of,
// the core's reader of a record, used here as there); the id is null where a
// registration names none. Null when the store cannot be read (`error`), or
// when an entry's owner cannot be told: "none" must not be the answer. An
// account of null is the provider's own scope, holding the records made
// before accounts.
function registrations_of(store, id, account, error) {
	if (error != null)
		return null;
	let out = [];
	for (let name in sort(keys(store))) {
		let ids = R.identities_of(store[name]);
		if (type(ids) == 'object')
			return null;
		for (let h in ids) {
			if (h.provider != id)
				continue;
			// A record of this provider made before accounts: which account
			// it was made for cannot be told.
			if (h.account == null && account != null)
				return null;
			if (h.account != (account || null))
				continue;
			push(out, { instance: name, id: (type(h.id) == 'string' && length(h.id)) ? h.id : null });
		}
	}
	return out;
}

// opts: {
//   provider: id,
//   account: the account the backing stands for (default: the provider's
//            id and '1'); null for the provider's own scope
//   capabilities: the provider's, as the suite loaded them: a registration
//            is recorded only when it is a valid one for them, and for
//            exclusive devices only the device the instance already holds
//   settings: function(instance) -> the core settings of that instance,
//   options: the validated provider options, or a function of the
//            instance's name returning them (null for the account's own
//            context, which may answer no options),
//   respond: function(req) -> response (the scripted API),
//   exec: optional function(argv, stdin) -> { code, stdout },
//   now: initial clock (epoch seconds); defaults to time()
// }
// Returns the backing: { account(), instance(name), journal }.
function make(opts) {
	opts = opts || {};
	let journal = {
		requests: [],
		logs: [],
		// The registrations the instances of the account hold, by instance,
		// in the shape of the core's store: { provider, account,
		// registration: { id } }. Nothing else of a registration is kept.
		registrations: {},
		// Set while the store "cannot be read": account_registrations()
		// answers null, as the core does then.
		store_error: null,
		// Set while the store "cannot be written": nothing is recorded and
		// nothing forgotten, as when the core's write of the store fails.
		write_refused: false,
		secrets: {},            // account scope
		instance_secrets: {},   // instance name -> store data
		ever_secrets: [],       // every string that was ever stored
		locks: [],
		progress: [],
		execs: [],              // every argv, allowed or not
		exec_refused: [],       // { argv, problems } for each refused one
		contexts: 0,
		now: (opts.now != null) ? opts.now : time(),
		boot_id: 'b0a1f9c2-0000-4000-8000-000000000001',
		owner: null,
		live: { '4100': 1 }
	};
	journal.owner = { boot_id: journal.boot_id, pid: 4100, starttime: 1 };
	let kernel = {
		boot_id: function() { return journal.boot_id; },
		starttime: function(pid) { return journal.live['' + pid]; }
	};

	let http = function(req) {
		if (type(req) != 'object' || type(req.url) != 'string')
			die('http: a request needs a url');
		let large = req.large ? true : false;
		// A form travels in place of a JSON body, as in production: the two
		// together, or a form that is not one, never leave the router.
		if (req.form != null) {
			let problem = (req.body != null) ? 'http: a request carries a JSON body or a form, not both'
				: C.validate_form(req.form)[0];
			if (problem != null)
				return { status: 0, headers: {}, body: '', json: null, error: problem };
		}
		let r = {
			method: uc(req.method || 'GET'),
			url: req.url,
			headers: clone(req.headers || {}),
			body: clone(req.body),
			form: clone(req.form),
			// The bytes production sends for that form.
			form_body: (req.form != null) ? C.encode_form(req.form) : null,
			timeout: req.timeout,
			large: large
		};
		push(journal.requests, r);
		let res = opts.respond ? opts.respond(clone(r)) : null;
		if (type(res) != 'object')
			return { status: 0, headers: {}, body: '', json: null, error: 'no route to host' };
		let body = (res.body == null) ? ''
			: (type(res.body) == 'string') ? res.body : sprintf('%J', res.body);
		let cap = large ? ((type(req.max_size) == 'int' && req.max_size > 0 && req.max_size < MAX_LARGE)
			? req.max_size : MAX_LARGE) : MAX_RESPONSE;
		if (length(body) > cap)
			return { status: 0, headers: {}, body: '', json: null,
				error: large ? 'the response exceeds max_size'
					: 'the response exceeds 1 MiB; ask for it with large: true' };
		let parsed = null;
		if (!large) {
			try {
				parsed = length(body) ? json(body) : null;
			} catch (e) {
				parsed = null;
			}
		}
		return {
			status: +res.status || 0,
			headers: lc_keys(res.headers),
			body: body,
			json: parsed,
			error: res.error || null
		};
	};

	let provider = opts.provider || 'test';
	// The account the backing stands for: one backing is one account. An
	// explicit null is the provider's own scope, as in the core.
	let account = exists(opts, 'account') ? opts.account : provider + '1';
	let caps = (type(opts.capabilities) == 'object') ? opts.capabilities : null;

	// The options of one context: the fixture's for every context, or the
	// ones its function names for the instance (the account's own context
	// asks for null).
	let options_of = function(instance) {
		let o = (type(opts.options) == 'function') ? opts.options(instance) : opts.options;
		return clone(o || {});
	};

	// What the core lets near a record (burrow.instance call, then
	// burrow.registration): only an answer that is a valid result and carries
	// a registration validate_registration() accepts, and, for a provider of
	// exclusive devices, only while it names the device the instance already
	// holds (renew refuses a renewal of another one). The suite reports every
	// register_key() answer here; one that fails any of it records nothing.
	let registered = function(instance, res) {
		let n = _common.validate_instance(instance);
		if (!n || journal.write_refused === true || type(res) != 'object' || res.ok !== true ||
		    length(C.validate_result(res)) || length(C.validate_registration(res.registration, caps)))
			return false;
		let id = (res.registration.id != null) ? res.registration.id : null;
		let held = journal.registrations[n];
		if (caps && caps.exclusive_devices === true && type(held) == 'object' && id !== held.registration.id)
			return false;
		let rec = { provider: provider, registration: { id: id } };
		if (account != null)
			rec.account = account;
		journal.registrations[n] = rec;
		return true;
	};
	// The local cleanup after unregister_key(), its own step: the record is
	// forgotten whatever the provider answered, the core's unregister being
	// best effort (burrow.registration unregister), and only a store that
	// cannot be written keeps it.
	let forgotten = function(instance) {
		let n = _common.validate_instance(instance);
		if (!n || journal.write_refused === true)
			return false;
		delete journal.registrations[n];
		return true;
	};

	// One fresh context. `instance` null = the account's own context.
	let context = function(instance) {
		journal.contexts++;
		let ctx = {
			contract_version: opts.contract_version || C.CONTRACT_VERSION,
			provider: provider,
			account: account,
			instance: instance,
			settings: instance ? clone(opts.settings ? opts.settings(instance) : {}) : null,
			options: options_of(instance),
			http: http,
			secrets: store(journal.secrets, journal.ever_secrets),
			instance_secrets: null,
			lock: function(name, max_age, fn) {
				push(journal.locks, name);
				return fn();
			},
			log: function(msg) {
				push(journal.logs, '' + msg);
			},
			progress: function(info) {
				push(journal.progress, clone(info));
			},
			now: function() {
				return journal.now;
			},
			owner: function() {
				return clone(journal.owner);
			},
			owner_alive: function(owner) {
				return _common.owner_alive(owner, kernel);
			},
			// Which device ids the instances of this account and provider hold
			// registrations for, from what the backing recorded, read only:
			// [ { instance, id } ], null when the store cannot be read.
			account_registrations: function() {
				return registrations_of(journal.registrations, provider, account, journal.store_error);
			},
			random: function(nbytes) {
				return journal.no_random ? null : _common.random_bytes(nbytes);
			},
			exec: function(argv, stdin) {
				push(journal.execs, clone(argv));
				let problems = C.validate_exec(argv);
				if (length(problems)) {
					push(journal.exec_refused, { argv: clone(argv), problems: problems });
					return { code: 126, stdout: '', error: problems[0] };
				}
				return opts.exec ? opts.exec(clone(argv), stdin) : { code: 127, stdout: '' };
			}
		};
		if (instance) {
			if (!journal.instance_secrets[instance])
				journal.instance_secrets[instance] = {};
			ctx.instance_secrets = store(journal.instance_secrets[instance], journal.ever_secrets);
		}
		return ctx;
	};

	return {
		journal: journal,
		account: function() { return context(null); },
		instance: function(name) { return context(name); },
		registered: registered,
		forgotten: forgotten,
		set_now: function(t) { journal.now = t; },
		advance: function(sec) { journal.now += sec; }
	};
}

return { make, clone, strings_of, MAX_RESPONSE, MAX_LARGE };
