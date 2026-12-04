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
//
// What it does not model: locking is a plain call (the suite is single
// process), and an allowed exec answers whatever the fixture scripts
// (code 127 when it scripts nothing).

'use strict';

const C = require('burrow.contract');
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

// opts: {
//   provider: id,
//   settings: function(instance) -> the core settings of that instance,
//   options: the validated provider options,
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

	// One fresh context. `instance` null = the account's own context.
	let context = function(instance) {
		journal.contexts++;
		let ctx = {
			contract_version: opts.contract_version || C.CONTRACT_VERSION,
			provider: opts.provider || 'test',
			// The account the backing stands for: one backing is one account.
			account: opts.account || ((opts.provider || 'test') + '1'),
			instance: instance,
			settings: instance ? clone(opts.settings ? opts.settings(instance) : {}) : null,
			options: clone(opts.options || {}),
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
		set_now: function(t) { journal.now = t; },
		advance: function(sec) { journal.now += sec; }
	};
}

return { make, clone, strings_of, MAX_RESPONSE, MAX_LARGE };
