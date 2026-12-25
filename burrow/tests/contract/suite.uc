// SPDX-License-Identifier: MIT
// The contract suite: every check a provider module must pass, written once
// and run against every provider with that provider's own fixtures. The fake
// provider runs it here; every real provider runs the very same function
// from its own package. Nothing here may know any one provider:
// whatever a check needs about a provider comes from its capabilities or from
// its fixture, never from an id or a literal.
//
// Usage:
//   let suite = loadfile(<dir>/suite.uc)();
//   let res = suite.run('<path to the provider module>', fixture);  // prints ok/FAIL lines
//   exit(res.fails ? 1 : 0);
// The module is given by PATH, never as a loaded object: the suite reads the
// source for the static check and loads it under its own tripwires, so a
// cursor or connection taken at load time is seen. An object that was loaded
// elsewhere could have taken one unwatched, so it is refused.
//
// The fixture is an object:
//   settings   function(instance) -> the core settings of that instance, as the
//              core would hand them over (an object is accepted for all)
//   options    validated provider options (names without the provider
//              prefix): one object for every context, or a function of the
//              instance's name returning them for that instance (it is
//              asked for null in the account's own context). A provider
//              whose instances must differ, say in the device each one
//              uses, needs the function.
//   peer_needs_registration
//              optional, true when peer() is bound to the instance's
//              registration (a service whose devices carry a preshared key
//              of their own). The peer section then signs in and registers
//              its instance before it asks for the peer, checks that
//              peer() before any registration is refused with
//              invalid_input and makes no request, and that peer() makes no
//              request once registered either.
//   registration_options
//              optional function(defaults) -> the options the peer
//              section's registration runs with, for a provider that
//              needs one chosen for it (a device): the declared defaults
//              and the fixture's choice. The declared defaults themselves
//              are not changed for it; the peer is still asked for with
//              nothing but that choice overridden.
//   world(env) returns a fresh scripted API: { scenario, respond(req) }.
//              env.now() is the test's clock, for any timestamp the API
//              issues. The suite sets `scenario` to one of
//                'ok', 'network_down' (no response), 'server_error' (5xx),
//                'rate_limited' (429, with Retry-After), 'session_expired'
//                (authenticated calls refused), 'device_limit' (only when
//                capabilities.device_limit is set)
//              and the world must answer the way the real API does in that
//              situation. When capabilities.device_limit is set, the world
//              must also enforce that limit by itself in 'ok', so the suite
//              can fill the account. A fresh world per section keeps
//              sections independent.
//   login      { start, answer(next), invalid, wrong? }:
//              `start` is the first login payload; answer() produces the
//              correct payload for a `next` step the provider asked for;
//              `invalid` is a first payload the API refuses (bad_credentials);
//              `wrong` lists wrong answers to named steps:
//                [ { step, payload(next), code } ]
//              — the suite walks the login to the `next` whose step is
//              `step`, sends payload(next) and expects error `code`
//              (e.g. a wrong TOTP is second_factor, a wrong SRP proof is
//              bad_credentials). Unused when login is 'none'.
//   keys       keypairs as the core would generate them ({ private_key,
//              public_key }), at least capabilities.device_limit + 1 of them
//              (without a limit: 2, or 3 when capabilities.exclusive_devices is
//              set: a third instance registers after the first unregisters);
//              used when key_source is 'core'
//   shared_key true when the service hands every instance the same assigned
//              key (key_source 'provider'); otherwise two instances must get
//              different keys
//   exec       optional function(argv, stdin) -> { code, stdout } for ctx.exec
//   secrets    strings that must never reach UCI or the log (passwords,
//              tokens, account numbers); everything the provider ever puts in
//              its secret stores is treated as secret as well
//   before_logout
//               optional function(api), run in the session section between
//               the sign-in and the sign-out: what a page does in that time,
//               through { provider, world, A, call }; it answers { kept:
//               true } when something of the provider's stayed in the
//               account scope, which logout() must take with the session
//   prepare    optional function(api), run at the start of every fresh
//              environment, before any section's own calls: the provider
//              state a section starts from, put in place through the
//              provider's own rpc methods (a configuration the user would
//              have imported). api.rpc(name, args) calls a read method,
//              api.rpcWrite(name, args) a write method, each with that
//              environment's account context, and answers the
//              provider's result; a method of the other access level is
//              refused, as the core's relay refuses it.
//   local_servers
//              optional, true when the provider's server list comes from its
//              own stored state rather than from its service: then
//              fetch_servers() must make no network request, and the error
//              model requires it to keep working when the network does not
//              (no response, 5xx, 429) instead of reporting those failures
//
// Calling contexts follow the document: session_status, login, logout,
// maintain, account_info, fetch_servers, list_devices, remove_device and rpc
// methods get an account context (instance null); register_key,
// unregister_key, peer, tunnel and credentials get the context of one
// instance. What ctx.account_registrations() answers comes from what the
// suite records of register_key(), by the core's rules: an answer counts
// only when it is a valid result carrying a valid registration, and for a
// provider of exclusive devices (§4) only when it names the device the
// instance already holds. A renewal of another device fails the provider
// there, on every renewal and whatever the device limit, as the core
// refuses it (burrow.registration renew). After unregister_key() the record
// is forgotten whatever the provider answered: the core's unregister is
// best effort, and only a store that cannot be written keeps it. For such
// a provider the keys section then registers a third instance, which must
// get a device of its own: the one released, or a new one.
//
// What a provider's tunnel is decides what is checked (burrow.contract
// tunnel_kind). A WireGuard provider answers peer(); a process-tunnel
// provider (a userspace engine on a TUN) answers tunnel(), which must lead to
// one endpoint of the server and carry nothing secret, and credentials(),
// whose revision must follow the secrets it stands for; its register_key()
// keeps the account's credentials fresh and goes to the service when the core
// forces it. A provider that signs in with a device code is walked through
// its own steps as well: start, a pending code, resume without a request,
// cancel, an expired code, and maintain() finishing a sign-in on its own. For
// such a provider the fixture's login.start is { step: 'start' } and
// login.answer(next) is the poll. Every call gets a
// fresh context over shared storage, as in production.
//
// UCI is watched, not just inspected afterwards: before each provider call
// the uci mock's backing store is unset, and any cursor the provider opens
// brings it back into being — so a write followed by a delete is seen as
// clearly as one that stays. The contract says a provider does not touch UCI
// at all, so opening a cursor is the violation. The other routes to UCI are
// watched the same way: a ubus connection (the mock's open counter is set to
// a marker that no connect/disconnect pair restores), and ctx.exec, whose
// refusals and argv the ctx double records. On top of that the module source
// and every helper under its directory are checked statically for forbidden
// modules and builtins (burrow.contract validate_sources), which covers the
// routes no mock can observe, such as the fs module or system(). That check
// guards against mistakes in reviewed first-party code; it is not a sandbox
// against code written to evade it.

'use strict';

import { readfile, lsdir, stat } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const C = require('burrow.contract');
const CTX = loadfile(HERE + '/ctx.uc')();

// `opts.quiet`: print nothing, and return the labels of the failed checks
// as `failed` (a run that is meant to fail, checking that the suite bites).
function run(module_or_path, fixture, opts) {
	let fails = 0, checks = 0, failed = [];
	let pid = '?';
	let quiet = (type(opts) == 'object' && opts.quiet === true);

	let ok = function(label, cond, problems) {
		checks++;
		if (cond) {
			if (!quiet)
				printf('ok   [%s] %s\n', pid, label);
			return true;
		}
		fails++;
		push(failed, label);
		if (quiet)
			return false;
		printf('FAIL [%s] %s\n', pid, label);
		for (let p in (problems || []))
			printf('       - %s\n', p);
		return false;
	};
	let valid = function(label, problems) {
		return ok(label, length(problems) == 0, problems);
	};
	let section = function(name) {
		if (!quiet)
			printf('-- %s\n', name);
	};

	// What the provider did to UCI and ubus, and every message it returned,
	// across all calls; judged in the last section.
	let uci_touches = [];
	let ubus_touches = [];
	let messages = [];

	// The tripwires. The uci mock creates its store on the first cursor();
	// the ubus mock adds to its open counter on connect() — and a string
	// marker plus one is no longer the marker, whatever disconnect does next.
	const UBUS_IDLE = 'no-connection';
	let arm = function() {
		global.MOCK_UCI = null;
		global.MOCK_UBUS = null;
		global.MOCK_UBUS_OPEN = UBUS_IDLE;
	};
	let uci_watch = function(label) {
		if (global.MOCK_UCI != null)
			push(uci_touches, { label: label, data: sprintf('%J', global.MOCK_UCI) });
		if (global.MOCK_UBUS_OPEN !== UBUS_IDLE)
			push(ubus_touches, label);
		arm();
	};

	// Calls into the provider never take the suite down with them: a throw is
	// a contract failure of that check, reported like any other.
	let call = function(label, f) {
		arm();
		let res = null;
		try {
			res = f();
		} catch (e) {
			ok(label + ' (did not throw)', false, [ '' + e ]);
			res = null;
		}
		uci_watch(label);
		if (type(res) == 'object' && type(res.error) == 'object' && type(res.error.message) == 'string')
			push(messages, res.error.message);
		return res;
	};

	section('module');
	if (!ok('the suite is given the provider module by path', type(module_or_path) == 'string',
			[ 'a module loaded elsewhere could hold a cursor or connection taken unwatched' ])) {
		printf('[%s] stopping: give suite.run() the path of the module\n', pid);
		return { fails, checks, failed };
	}
	// Every file the provider owns: the entry module and everything under the
	// directory of the same name (burrow/provider/<id>.uc and
	// burrow/provider/<id>/, i.e. the burrow.provider.<id>.* modules).
	let files = [ { name: module_or_path, text: readfile(module_or_path) } ];
	// Declared first: the walk calls itself for subdirectories.
	let walk = null;
	walk = function(dir) {
		for (let n in (lsdir(dir) || [])) {
			let p = dir + '/' + n;
			let st = stat(p);
			if (st && st.type == 'directory')
				walk(p);
			else if (match(n, /\.uc$/))
				push(files, { name: p, text: readfile(p) });
		}
	};
	walk(replace(module_or_path, /\.uc$/, ''));
	valid(sprintf('no provider-owned file (%d) loads a forbidden module or calls a forbidden builtin',
		length(files)), C.validate_sources(files));
	arm();
	let provider = null;
	try {
		provider = loadfile(module_or_path)();
	} catch (e) {
		provider = null;
		ok('the provider module loads', false, [ '' + e ]);
	}
	uci_watch('loading the module');
	if (type(provider) == 'object' && type(provider.id) == 'string')
		pid = provider.id;
	let problems = C.validate_provider(provider);
	if (!valid('the module satisfies validate_provider()', problems)) {
		// Nothing below can be driven safely without the required functions.
		printf('[%s] stopping: the module is not a provider\n', pid);
		return { fails, checks, failed };
	}
	let caps = provider.capabilities;
	let needs_login = (caps.login != 'none');
	// One device, one instance: the core keeps every renewal to the device
	// the instance holds, refuses one of another, and releases the device
	// when the instance unregisters, whatever the provider answered.
	let exclusive = C.exclusive_devices(caps);
	// A process tunnel (a userspace engine on a TUN) answers tunnel() and
	// credentials() where a WireGuard provider answers peer().
	let process = (C.tunnel_kind(caps) == 'process');
	let tunnels = [];
	let keypairs = fixture.keys || [];
	let secrets = [];
	for (let s in (fixture.secrets || []))
		push(secrets, s);
	if (caps.key_source == 'core')
		for (let k in keypairs)
			push(secrets, k.private_key);
	ok('the fixture brings enough keypairs', caps.key_source != 'core' ||
		length(keypairs) >= (caps.device_limit ? caps.device_limit + 1 : (exclusive ? 3 : 2)));

	// The options a router runs with when nobody changed them.
	let defaults = {};
	for (let o in caps.options)
		defaults[o.name] = o.default;
	// The options of one instance: the fixture's for every instance, or the
	// ones its function names for that instance.
	let options_of = function(inst) {
		return (type(fixture.options) == 'function') ? (fixture.options(inst) || {}) : (fixture.options || {});
	};
	// The options the peer section's registration runs with, for a provider
	// whose peer is bound to a registration: the declared defaults and what
	// the fixture picks on top of them (a device to register).
	let registration_options = function() {
		return (type(fixture.registration_options) == 'function')
			? (fixture.registration_options(defaults) || defaults) : defaults;
	};

	// A fresh scripted API and provider backing for one section. Every call
	// below gets its own context from it.
	let envs = [];
	let fresh = function(options) {
		let e = { world: null, b: null };
		e.b = CTX.make({
			provider: provider.id,
			capabilities: caps,
			settings: function(inst) {
				return (type(fixture.settings) == 'function') ? fixture.settings(inst)
					: (fixture.settings || {});
			},
			options: (options != null) ? options : fixture.options,
			respond: function(req) { return e.world.respond(req); },
			exec: fixture.exec
		});
		e.world = fixture.world({ now: function() { return e.b.journal.now; } });
		e.j = e.b.journal;
		e.A = function() { return e.b.account(); };
		e.I = function(name) { return e.b.instance(name || 'main'); };
		push(envs, e);
		if (type(fixture.prepare) == 'function') {
			let relay = function(access) {
				return function(name, args) {
					let m = (type(provider.rpc) == 'object') ? provider.rpc[name] : null;
					if (type(m) != 'object' || m.access != access)
						return { ok: false, error: { code: 'invalid_input',
							message: sprintf('no %s rpc method "%s"', access, name) } };
					return call('prepare: rpc ' + name, function() { return m.call(e.A(), args); });
				};
			};
			fixture.prepare({ rpc: relay('read'), rpcWrite: relay('write') });
		}
		return e;
	};

	// A device-code sign-in polls no more often than the interval the service
	// gave: before the next answer, the test's clock moves on by it, as the
	// page and the daemon wait in real time. Other sign-ins answer at once.
	let pace = function(e, next) {
		if (caps.login == 'device_code' && type(next) == 'object' && type(next.data) == 'object' &&
		    type(next.data.interval) == 'int' && next.data.interval > 0)
			e.b.advance(next.data.interval);
	};

	// Drive a full login through every step the provider asks for, each step
	// with a fresh account context.
	let login_ok = function(e) {
		if (!needs_login)
			return { ok: true };
		let res = call('login', function() { return provider.login(e.A(), fixture.login.start); });
		for (let i = 0; i < 8 && res && !res.ok && res.next; i++) {
			let next = res.next;
			pace(e, next);
			res = call('login step', function() { return provider.login(e.A(), fixture.login.answer(next)); });
		}
		return res;
	};
	let status_of = function(e) {
		let before = length(e.j.requests);
		let st = call('session_status', function() { return provider.session_status(e.A()); });
		valid('session_status() returns a valid status', C.validate_status(st, caps));
		// The UI polls this every few seconds: it has to be local.
		ok('session_status() makes no network request', length(e.j.requests) == before,
			[ sprintf('%d request(s)', length(e.j.requests) - before) ]);
		return st || {};
	};
	// The core keeps the private half of a key it made: the provider only
	// ever sees the public key it has to register.
	let key_arg = function(i) {
		return (caps.key_source == 'core') ? { public_key: (keypairs[i || 0] || {}).public_key } : null;
	};
	// What the core does with an answer before it lets it near a record
	// (burrow.instance call, then burrow.registration): one that is not a
	// result becomes a failure, and for a provider of exclusive devices a
	// renewal of another device than the instance holds is refused. Both are
	// said here when they happen, and change what the sections see; the
	// backing then gets the answer as the core judged it.
	let register = function(e, inst, i, prev, opts) {
		let r = call('register_key', function() { return provider.register_key(e.I(inst), key_arg(i), prev, opts); });
		if (r != null) {
			let problems = C.validate_result(r);
			if (length(problems)) {
				ok(sprintf('register_key() of "%s" returns a valid result', inst), false, problems);
				r = { ok: false, error: { code: 'provider',
					message: 'register_key() answered something that is not a result: ' + problems[0] } };
			}
		}
		let held = e.b.journal.registrations[inst];
		if (exclusive && r && r.ok && type(held) == 'object' && type(r.registration) == 'object') {
			let keeps = ((r.registration.id || null) === (held.registration.id || null));
			ok(sprintf('register_key() of "%s" keeps the device the instance holds (exclusive devices)', inst),
				keeps, [ sprintf('answered %J, held %J', r.registration.id, held.registration.id) ]);
			if (!keeps)
				r = { ok: false, error: { code: 'provider', message: sprintf(
					'the renewal answered device %J, not the instance\'s device %J; the previous registration stays',
					r.registration.id, held.registration.id) } };
		}
		e.b.registered(inst, r);
		return r;
	};
	let unregister = function(e, inst, prev) {
		let r = call('unregister_key', function() { return provider.unregister_key(e.I(inst), prev); });
		// A throw is a failure to the core (burrow.provider invoke), read like
		// any other: logged, and the record forgotten all the same.
		if (r == null)
			r = { ok: false, error: { code: 'provider', message: 'unregister_key() did not answer' } };
		let problems = C.validate_result(r);
		if (length(problems)) {
			ok(sprintf('unregister_key() of "%s" returns a valid result', inst), false, problems);
			r = { ok: false, error: { code: 'provider',
				message: 'unregister_key() answered something that is not a result: ' + problems[0] } };
		}
		e.b.forgotten(inst);
		return r;
	};
	let device_ids = function(e) {
		let l = call('list_devices', function() { return provider.list_devices(e.A()); });
		if (!l || !l.ok || type(l.devices) != 'array')
			return null;
		return sort(map(l.devices, function(d) { return '' + d.id; }));
	};
	let reg_secret = function(r) {
		if (r && r.ok && r.registration && r.registration.private_key)
			push(secrets, r.registration.private_key);
	};

	// ── options ──────────────────────────────────────────────────────────
	if (provider.validate_options) {
		section('options');
		if (type(fixture.options) == 'function') {
			// One set per instance: each of the two the keys section
			// registers is checked on its own.
			for (let inst in [ 'main', 'second' ]) {
				let p = call('validate_options', function() { return provider.validate_options(options_of(inst)); });
				ok(sprintf('validate_options() accepts the options of instance "%s"', inst),
					type(p) == 'array' && length(p) == 0, p);
			}
		} else {
			let p = call('validate_options', function() { return provider.validate_options(fixture.options || {}); });
			ok('validate_options() accepts the fixture options', type(p) == 'array' && length(p) == 0, p);
		}
		let p2 = call('validate_options', function() { return provider.validate_options(defaults); });
		ok('validate_options() accepts the declared defaults', type(p2) == 'array' && length(p2) == 0, p2);
	}

	// ── session before any login ─────────────────────────────────────────
	section('session');
	{
		let e = fresh();
		let st = status_of(e);
		if (needs_login)
			ok('a fresh install is not logged in', st.logged_in === false);
		else
			ok('a provider without login always reports logged in', st.logged_in === true);
	}

	// ── login ────────────────────────────────────────────────────────────
	if (needs_login) {
		section('login');
		let e = fresh();
		let bad = call('login', function() { return provider.login(e.A(), fixture.login.invalid); });
		valid('a refused login returns a valid result', C.validate_result(bad, true));
		ok('a refused login is not ok', bad && bad.ok === false && bad.next == null);
		ok('and says bad_credentials', bad && bad.error && bad.error.code == 'bad_credentials',
			[ sprintf('got %J', bad ? bad.error : null) ]);
		ok('and leaves the router logged out', status_of(e).logged_in === false);

		let e2 = fresh();
		let res = call('login', function() { return provider.login(e2.A(), fixture.login.start); });
		let steps = 0;
		while (res && !res.ok && res.next && steps < 8) {
			valid('a next step is a valid result', C.validate_result(res, true));
			ok('a pending step is not logged in yet', status_of(e2).logged_in === false);
			let next = res.next;
			pace(e2, next);
			res = call('login step', function() { return provider.login(e2.A(), fixture.login.answer(next)); });
			steps++;
		}
		valid('the final login result is valid', C.validate_result(res, true));
		ok('a good login succeeds', res && res.ok === true, [ sprintf('got %J', res) ]);
		let st = status_of(e2);
		ok('and session_status() says logged in', st.logged_in === true);

		// Expiry by the clock: a session that says when it ends must stop
		// saying it is alive once that moment has passed.
		if (st.expires_at != null) {
			let was = e2.j.now;
			e2.b.set_now(st.expires_at + 1);
			ok('a session past its expires_at is not reported as logged in',
				status_of(e2).logged_in === false);
			e2.b.set_now(was);
		}

		// What a page does between a sign-in and a sign-out may keep state
		// of its own in the account scope (the fixture's before_logout says
		// what, and answers `kept` when it did). The logout must take that
		// with the session all the same.
		if (type(fixture.before_logout) == 'function') {
			let between = fixture.before_logout({ provider: provider, world: e2.world, A: e2.A,
				call: function(fn) { return call('before logout', fn); } });
			ok('the provider kept state in the account scope before the logout',
				between != null && between.kept === true, [ sprintf('got %J', between) ]);
		}
		let lo = call('logout', function() { return provider.logout(e2.A()); });
		valid('logout() returns a valid result', C.validate_result(lo));
		ok('logout() succeeds', lo && lo.ok === true);
		ok('and the router is logged out', status_of(e2).logged_in === false);
		ok('logout() forgets every account-scope secret',
			length(keys(e2.j.secrets)) == 0, [ sprintf('left %J', keys(e2.j.secrets)) ]);

		// Wrong answers to named steps, from the fixture: the suite does not
		// guess which step is the second factor.
		for (let w in (fixture.login.wrong || [])) {
			let e3 = fresh();
			let r = call('login', function() { return provider.login(e3.A(), fixture.login.start); });
			for (let i = 0; i < 8 && r && !r.ok && r.next && r.next.step != w.step; i++) {
				let next = r.next;
				pace(e3, next);
				r = call('login step', function() { return provider.login(e3.A(), fixture.login.answer(next)); });
			}
			if (!ok(sprintf('the login reaches step "%s"', w.step), r && r.next && r.next.step == w.step,
					[ sprintf('got %J', r) ]))
				continue;
			let next = r.next;
			pace(e3, next);
			let bad2 = call('login step', function() { return provider.login(e3.A(), w.payload(next)); });
			valid(sprintf('a wrong "%s" returns a valid result', w.step), C.validate_result(bad2, true));
			ok(sprintf('a wrong "%s" is refused with %s', w.step, w.code),
				bad2 && bad2.ok === false && bad2.error && bad2.error.code == w.code,
				[ sprintf('got %J', bad2) ]);
			if (w.code == 'second_factor') {
				// The pending login survives a mistyped code.
				ok(sprintf('after a wrong "%s" the router is still not logged in', w.step),
					status_of(e3).logged_in === false);
				pace(e3, next);
				let again = call('login step', function() { return provider.login(e3.A(), fixture.login.answer(next)); });
				for (let i = 0; i < 8 && again && !again.ok && again.next; i++) {
					let n2 = again.next;
					pace(e3, n2);
					again = call('login step', function() { return provider.login(e3.A(), fixture.login.answer(n2)); });
				}
				ok(sprintf('and the right "%s" still completes the login', w.step), again && again.ok === true,
					[ sprintf('got %J', again) ]);
			} else {
				ok(sprintf('after a refused "%s" the router is logged out', w.step),
					status_of(e3).logged_in === false);
			}
		}
	}

	// ── servers ──────────────────────────────────────────────────────────
	section('servers');
	let servers = [];
	{
		let e = fresh();
		if (caps.servers_need_login) {
			let r0 = call('fetch_servers', function() { return provider.fetch_servers(e.A()); });
			ok('fetch_servers() without a session is refused with not_logged_in',
				r0 && r0.ok === false && r0.error && r0.error.code == 'not_logged_in',
				[ sprintf('got %J', r0 ? r0.error : null) ]);
			login_ok(e);
		}
		let r = call('fetch_servers', function() { return provider.fetch_servers(e.A()); });
		valid('fetch_servers() returns a valid result', C.validate_result(r));
		ok('fetch_servers() succeeds', r && r.ok === true, [ sprintf('got %J', r ? r.error : null) ]);
		servers = (r && type(r.servers) == 'array') ? r.servers : [];
		ok('and returns servers', length(servers) > 0);
		valid('every server is normalized', C.validate_servers(servers, caps));
		// A position is the city's (the core keeps one per city_code): the
		// servers of one city that give one give the same.
		let at = {}, apart = [];
		for (let s in servers)
			if (type(s) == 'object' && s.latitude != null) {
				let p = sprintf('%J', [ s.latitude, s.longitude ]);
				if (at[s.city_code] == null)
					at[s.city_code] = p;
				else if (at[s.city_code] != p && length(apart) < 5)
					push(apart, sprintf('%s: %s and %s', s.city_code, at[s.city_code], p));
			}
		ok('the servers of one city give one position', length(apart) == 0, apart);
		if (fixture.local_servers)
			ok('fetch_servers() of a local server list makes no network request', length(e.j.requests) == 0,
				[ sprintf('%d request(s)', length(e.j.requests)) ]);
		else
			ok('fetch_servers() goes through ctx.http', length(e.j.requests) > 0);
	}

	// ── capability consistency ───────────────────────────────────────────
	section('capabilities vs servers and peer()');
	let by_mode = {};
	for (let s in servers)
		for (let m in (type(s.hop_modes) == 'array' ? s.hop_modes : [])) {
			if (!by_mode[m])
				by_mode[m] = [];
			push(by_mode[m], s);
		}
	if (caps.ipv6 == 'per_server') {
		let v6 = filter(servers, function(s) { return s.ipv6 === true; });
		ok('ipv6 "per_server": the fixture holds servers with and without IPv6',
			length(v6) > 0 && length(v6) < length(servers));
	}
	if (process) {
		// Declared defaults: the tunnel leads to one endpoint the server record
		// lists, address, port and TLS name together, and carries nothing
		// secret: the core writes it to UCI.
		let e = fresh(defaults);
		for (let m in caps.hop_modes) {
			let carriers = by_mode[m.id] || [];
			if (!ok(sprintf('hop mode "%s" is carried by at least one server', m.id), length(carriers) > 0))
				continue;
			let exit = carriers[0];
			if (length(servers) > 1) {
				let other = filter(servers, function(s) { return s.id != exit.id; })[0];
				let r0 = call('tunnel', function() { return provider.tunnel(e.I(), exit, m.id, other); });
				ok(sprintf('tunnel() refuses an entry server for hop mode "%s"', m.id),
					r0 && r0.ok === false && r0.error && r0.error.code == 'invalid_input', [ sprintf('got %J', r0) ]);
			}
			let before = length(e.j.requests);
			let r = call('tunnel', function() { return provider.tunnel(e.I(), exit, m.id, null); });
			valid(sprintf('tunnel() for "%s" returns a valid result', m.id), C.validate_result(r));
			ok(sprintf('tunnel() accepts hop mode "%s" on a server that carries it', m.id),
				r && r.ok === true, [ sprintf('got %J', r ? r.error : null) ]);
			if (!r || !r.ok)
				continue;
			let t = r.tunnel;
			push(tunnels, sprintf('%J', t));
			valid(sprintf('tunnel() for "%s" is a valid tunnel', m.id), C.validate_tunnel(t, caps));
			// Rotation asks for a tunnel per candidate: it has to be offline.
			ok(sprintf('tunnel() for "%s" makes no network request', m.id), length(e.j.requests) == before);
			ok(sprintf('tunnel() for "%s" is address, port and TLS name of one endpoint the server lists', m.id),
				length(filter(exit.endpoints, function(x) {
					return x.host == t.endpoint_host && x.port == t.endpoint_port &&
						x.server_name == t.server_name; })) > 0,
				[ sprintf('%s:%d %s not in %J', t.endpoint_host, t.endpoint_port, t.server_name, exit.endpoints) ]);
		}
		let declared = map(caps.hop_modes, function(m) { return m.id; });
		let tried = false;
		for (let s in servers) {
			for (let mid in declared) {
				if (index(s.hop_modes, mid) >= 0)
					continue;
				let r = call('tunnel', function() { return provider.tunnel(e.I(), s, mid, null); });
				ok(sprintf('tunnel() refuses hop mode "%s" on server "%s", which does not carry it', mid, s.id),
					r && r.ok === false && r.error && r.error.code == 'invalid_input', [ sprintf('got %J', r) ]);
				tried = true;
				break;
			}
			if (tried)
				break;
		}
		let r = call('tunnel', function() { return provider.tunnel(e.I(), servers[0], 'no_such_mode', null); });
		ok('tunnel() refuses an undeclared hop mode with invalid_input',
			r && r.ok === false && r.error && r.error.code == 'invalid_input', [ sprintf('got %J', r) ]);
	} else {
		// Declared defaults: with nothing overridden, the peer must be one of
		// the endpoints the server record lists, host, port and key together.
		// A provider whose peer is bound to the instance's registration gets
		// that registration first, on the declared defaults and the device
		// the fixture picks for it (fixture.registration_options): which
		// device an instance uses is the user's choice, not a default.
		//
		let bound = (fixture.peer_needs_registration === true);
		let e = fresh(bound ? registration_options() : defaults);
		if (bound) {
			login_ok(e);
			let m0 = caps.hop_modes[0];
			let exit0 = (by_mode[m0.id] || [])[0];
			if (exit0) {
				// Before any registration the peer is refused, and offline:
				// there is nothing to build it from.
				let entry0 = (m0.entry == 'select' && length(by_mode[m0.id]) > 1) ? by_mode[m0.id][1] : null;
				let before = length(e.j.requests);
				let r0 = call('peer', function() { return provider.peer(e.I(), exit0, m0.id, entry0); });
				ok('peer() before any registration is refused with invalid_input',
					r0 && r0.ok === false && r0.error && r0.error.code == 'invalid_input', [ sprintf('got %J', r0) ]);
				ok('peer() before any registration makes no network request', length(e.j.requests) == before,
					[ sprintf('%d request(s)', length(e.j.requests) - before) ]);
			}
			let r1 = register(e, 'main', 0, null);
			ok('register_key() succeeds before the peer is asked for', r1 && r1.ok === true,
				[ sprintf('got %J', r1 ? r1.error : null) ]);
			reg_secret(r1);
			if (r1 && r1.ok)
				valid('and returns a valid registration', C.validate_registration(r1.registration, caps));
		}
		// Every peer() call of this section is offline, the refusals
		// included. The peer that is built has its row; a refusal that
		// reached the network is said here, and only then.
		let offline = function(what, f) {
			let before = length(e.j.requests);
			let r = call('peer', f);
			if (length(e.j.requests) != before)
				ok(sprintf('peer() %s makes no network request', what), false,
					[ sprintf('%d request(s)', length(e.j.requests) - before) ]);
			return r;
		};
		let hosts_of = function(x) { return (x.host6 != null) ? [ x.host, x.host6 ] : [ x.host ]; };
		// The correspondence rule (docs/provider-contract.md §9) for peer `p`,
		// whatever carries its packets.
		let corresponds = function(what, m, exit, entry, p) {
			let got = sprintf('%s:%d key %s', p.endpoint_host, p.endpoint_port, p.public_key);
			if (m.entry == 'select') {
				// Entered at the entry server, forwarded on the exit's hop port
				// to the exit, whose key the peer carries.
				ok(what + ' enters at an address the entry server lists',
					length(filter(entry.endpoints, function(x) {
						return index(hosts_of(x), p.endpoint_host) >= 0; })) > 0, [ '' + p.endpoint_host ]);
				ok(what + ' uses the key and hop port of one exit endpoint',
					length(filter(exit.endpoints, function(x) {
						return x.public_key == p.public_key && x.hop_port == p.endpoint_port; })) > 0, [ got ]);
			} else {
				ok(what + ' is host, port and key of one endpoint the server lists',
					length(filter(exit.endpoints, function(x) {
						return index(hosts_of(x), p.endpoint_host) >= 0 &&
							x.port == p.endpoint_port && x.public_key == p.public_key; })) > 0,
					[ sprintf('%s not in %J', got, exit.endpoints) ]);
			}
		};
		for (let m in caps.hop_modes) {
			let carriers = by_mode[m.id] || [];
			if (!ok(sprintf('hop mode "%s" is carried by at least one server', m.id), length(carriers) > 0))
				continue;
			let exit = carriers[0];
			let entry = null;
			if (m.entry == 'select') {
				entry = (length(carriers) > 1) ? carriers[1] : null;
				if (!ok(sprintf('hop mode "%s" (entry select) has a second server to enter through', m.id),
						entry != null))
					continue;
				let r0 = offline(sprintf('refusing hop mode "%s" without an entry server', m.id),
					function() { return provider.peer(e.I(), exit, m.id, null); });
				ok(sprintf('peer() refuses hop mode "%s" without an entry server', m.id),
					r0 && r0.ok === false && r0.error && r0.error.code == 'invalid_input', [ sprintf('got %J', r0) ]);
			} else if (length(servers) > 1) {
				let other = filter(servers, function(s) { return s.id != exit.id; })[0];
				let r0 = offline(sprintf('refusing an entry server for hop mode "%s"', m.id),
					function() { return provider.peer(e.I(), exit, m.id, other); });
				ok(sprintf('peer() refuses an entry server for hop mode "%s" (entry %s)', m.id, m.entry),
					r0 && r0.ok === false && r0.error && r0.error.code == 'invalid_input', [ sprintf('got %J', r0) ]);
			}
			let before = length(e.j.requests);
			let r = call('peer', function() { return provider.peer(e.I(), exit, m.id, entry); });
			valid(sprintf('peer() for "%s" returns a valid result', m.id), C.validate_result(r));
			ok(sprintf('peer() accepts hop mode "%s" on a server that carries it', m.id),
				r && r.ok === true, [ sprintf('got %J', r ? r.error : null) ]);
			if (!r || !r.ok)
				continue;
			let p = r.peer;
			valid(sprintf('peer() for "%s" is a valid peer', m.id), C.validate_peer(p));
			// Rotation calls peer() for every candidate: it has to be offline.
			ok(sprintf('peer() for "%s" makes no network request', m.id),
				length(e.j.requests) == before);
			corresponds(sprintf('peer() for "%s"', m.id), m, exit, entry, p);
			// Over each transport the provider declares: a peer by the same
			// rule, and where the relay connects to. Which endpoint of a server
			// it is, is the provider's to pick in each call. A hop mode the
			// transport does not carry is refused, never answered as another.
			for (let tr in (caps.transports || [])) {
				let rt = offline(sprintf('for "%s" over "%s"', m.id, tr.id),
					function() { return provider.peer(e.I(), exit, m.id, entry, tr.id); });
				if (!C.carries(tr, m.id)) {
					ok(sprintf('peer() refuses "%s" over "%s", which does not carry it', m.id, tr.id),
						rt && rt.ok === false && rt.error && rt.error.code == 'invalid_input', [ sprintf('got %J', rt) ]);
					continue;
				}
				valid(sprintf('peer() for "%s" over "%s" returns a valid result', m.id, tr.id), C.validate_result(rt));
				if (!ok(sprintf('peer() accepts "%s" over "%s"', m.id, tr.id), rt && rt.ok === true,
						[ sprintf('got %J', rt ? rt.error : null) ]))
					continue;
				valid(sprintf('peer() for "%s" over "%s" is a valid peer with its relay', m.id, tr.id),
					C.validate_peer(rt.peer, tr.id));
				corresponds(sprintf('peer() for "%s" over "%s"', m.id, tr.id), m, exit, entry, rt.peer);
			}
		}

		// A mode the server does not carry: refused, never silently mapped to
		// another fleet (a Tor exit or a Secure Core server must never be
		// picked by accident, nor a standard one passed off as either).
		let declared = map(caps.hop_modes, function(m) { return m.id; });
		let tried = false;
		for (let s in servers) {
			for (let mid in declared) {
				if (index(s.hop_modes, mid) >= 0)
					continue;
				let mode = filter(caps.hop_modes, function(m) { return m.id == mid; })[0];
				let others = filter(servers, function(o) { return o.id != s.id; });
				let entry = (mode.entry == 'select' && length(others)) ? others[0] : null;
				let r = offline('refusing a hop mode the server does not carry',
					function() { return provider.peer(e.I(), s, mid, entry); });
				ok(sprintf('peer() refuses hop mode "%s" on server "%s", which does not carry it', mid, s.id),
					r && r.ok === false && r.error && r.error.code == 'invalid_input',
					[ sprintf('got %J', r) ]);
				tried = true;
				break;
			}
			if (tried)
				break;
		}
		if (length(caps.transports || [])) {
			let m0 = caps.hop_modes[0], c0 = by_mode[m0.id] || [];
			let r0 = offline('refusing an undeclared transport', function() {
				return provider.peer(e.I(), c0[0], m0.id, (m0.entry == 'select') ? c0[1] : null, 'no-such-transport'); });
			ok('peer() refuses an undeclared transport with invalid_input',
				r0 && r0.ok === false && r0.error && r0.error.code == 'invalid_input', [ sprintf('got %J', r0) ]);
		}
		let r = offline('refusing an undeclared hop mode', function() { return provider.peer(e.I(), servers[0], 'no_such_mode', null); });
		ok('peer() refuses an undeclared hop mode with invalid_input',
			r && r.ok === false && r.error && r.error.code == 'invalid_input', [ sprintf('got %J', r) ]);
	}

	// ── keys ─────────────────────────────────────────────────────────────
	section('keys');
	{
		let e = fresh();
		if (needs_login) {
			let r0 = register(e, 'main', 0, null);
			ok('register_key() without a session is refused with not_logged_in',
				r0 && r0.ok === false && r0.error && r0.error.code == 'not_logged_in',
				[ sprintf('got %J', r0 ? r0.error : null) ]);
		}
		login_ok(e);
		let r = register(e, 'main', 0, null);
		valid('register_key() returns a valid result', C.validate_result(r));
		ok('register_key() succeeds', r && r.ok === true, [ sprintf('got %J', r ? r.error : null) ]);
		reg_secret(r);
		let registration = (r && r.ok) ? r.registration : null;
		valid('and returns a valid registration', C.validate_registration(registration, caps));

		// The same key again, with the previous registration: renewal of a
		// certificate, re-upload of a rotated device key. Must not cost a slot.
		let before = caps.device_limit ? device_ids(e) : null;
		let r2 = register(e, 'main', 0, registration);
		ok('register_key() with the previous registration succeeds (renewal)',
			r2 && r2.ok === true, [ sprintf('got %J', r2 ? r2.error : null) ]);
		reg_secret(r2);
		if (r2 && r2.ok)
			valid('and returns a valid registration', C.validate_registration(r2.registration, caps));
		if (caps.device_limit) {
			let after = device_ids(e);
			ok('list_devices() answers before and after a renewal', before != null && after != null);
			ok('a renewal leaves the account\'s devices exactly as they were',
				sprintf('%J', before) == sprintf('%J', after), [ sprintf('before %J, after %J', before, after) ]);
			if (r2 && r2.ok)
				ok('a renewal keeps the same device', registration && r2.registration.id == registration.id);
			let l = call('list_devices', function() { return provider.list_devices(e.A()); });
			valid('list_devices() returns a valid result', C.validate_result(l));
			let devs = (l && l.ok && type(l.devices) == 'array') ? l.devices : [];
			let dp = [];
			for (let d in devs)
				for (let p in C.validate_device(d))
					push(dp, p);
			valid('every listed device is valid', dp);
			ok('the registered device is listed',
				registration && length(filter(devs, function(d) { return d.id == registration.id; })) == 1,
				[ sprintf('%J', devs) ]);
			ok('the list stays within capabilities.device_limit', length(devs) <= caps.device_limit);
		}
		if (r2 && r2.ok)
			registration = r2.registration;
		// A renewal the core forces (a credential it suspects) goes to the
		// service: an answer from a cache would hand back what failed.
		if (process) {
			let before_forced = length(e.j.requests);
			let rf = register(e, 'main', null, registration, { force: true });
			ok('a forced renewal succeeds', rf && rf.ok === true, [ sprintf('got %J', rf ? rf.error : null) ]);
			ok('a forced renewal asks the service', length(e.j.requests) > before_forced);
			if (rf && rf.ok) {
				valid('and returns a valid registration', C.validate_registration(rf.registration, caps));
				// Optional; when a provider says it, it is a boolean.
				if (rf.changed != null)
					ok('and changed, when given, is a boolean', type(rf.changed) == 'bool', [ sprintf('%J', rf.changed) ]);
				registration = rf.registration;
			}
		}

		// A second instance on the same account has a registration of its own
		// — unless the account holds a single device, and then the second one
		// has to be refused for exactly that reason.
		let s1 = register(e, 'second', 1, null);
		reg_secret(s1);
		let second = null;
		if (caps.device_limit === 1)
			ok('with a device limit of 1 a second instance is refused with device_limit',
				s1 && s1.ok === false && s1.error && s1.error.code == 'device_limit', [ sprintf('got %J', s1) ]);
		else {
			ok('a second instance registers its own key', s1 && s1.ok === true, [ sprintf('got %J', s1) ]);
			second = (s1 && s1.ok) ? s1.registration : null;
		}
		// A process provider's registration stands for the account's
		// credentials, which every instance of the account shares.
		if (registration && second && !process) {
			if (registration.id != null || second.id != null)
				ok('the two instances hold different registrations', registration.id != second.id,
					[ sprintf('%J / %J', registration.id, second.id) ]);
			if (caps.key_source == 'provider' && !fixture.shared_key)
				ok('the two instances got different keys', registration.private_key != second.private_key);
			if (registration.public_key != null && second.public_key != null && !fixture.shared_key)
				ok('the two registrations carry different public keys', registration.public_key != second.public_key);
		}

		let u = unregister(e, 'main', registration);
		valid('unregister_key() returns a valid result', C.validate_result(u));
		ok('unregister_key() succeeds', u && u.ok === true, [ sprintf('got %J', u ? u.error : null) ]);
		if (caps.device_limit && u && u.ok && !u.retained && registration && second) {
			let ids = device_ids(e) || [];
			ok('the unregistered device is gone from the account', index(ids, '' + registration.id) < 0, ids);
			ok('and the other instance\'s device is still there', index(ids, '' + second.id) >= 0, ids);
		}
		let s2 = null;
		if (second) {
			s2 = register(e, 'second', 1, second);
			ok('the other instance\'s registration still renews', s2 && s2.ok === true, [ sprintf('got %J', s2) ]);
		}
		let u2 = unregister(e, 'main', registration);
		ok('unregistering a key that is already gone is not an error', u2 && u2.ok === true,
			[ sprintf('got %J', u2) ]);
		// A provider of exclusive devices: after unregister_key() the
		// instance holds no device any more, whatever the provider answered,
		// since the core forgets the record best effort; and another instance
		// can register after it, on a device of its own. Which device that
		// is, is the provider's to say: the one released (a service whose
		// devices are the user's) or a new one (a service that makes a device
		// per registration and deleted the old one).
		if (exclusive) {
			let before_third = e.A().account_registrations() || [];
			ok('after unregister_key() the instance holds no device in the registrations the context answers',
				length(filter(before_third, function(h) { return h.instance == 'main'; })) == 0,
				[ sprintf('%J', before_third) ]);
			let t = register(e, 'third', 2, null);
			let tid = (t && t.ok === true && type(t.registration) == 'object') ? t.registration.id : null;
			let after_third = (tid != null) ? (e.A().account_registrations() || []) : [];
			let takers = filter(after_third, function(h) { return h.id == tid; });
			ok('and another instance registers after it, on a device of its own',
				t && t.ok === true && tid != null && length(takers) == 1 && takers[0].instance == 'third',
				[ sprintf('got %J, held %J', t, after_third) ]);
		}
		// What the suite recorded of this section is what the core would
		// have: an instance whose key it unregistered holds no device any
		// more, whatever unregister_key() answered, and one that registered
		// holds the device of the latest registration the core accepted.
		// Said only when it is wrong: a right record says nothing about the
		// provider.
		let held = e.b.journal.registrations;
		if (exists(held, 'main'))
			ok('an instance whose key it unregistered holds no device in the registrations the context answers', false,
				[ sprintf('%J', held.main) ]);
		let latest = (s2 && s2.ok) ? s2.registration : second;
		if (latest && (!exists(held, 'second') || (held.second.registration.id || null) != (latest.id || null)))
			ok('an instance that registered holds its own device in the registrations the context answers', false,
				[ sprintf('%J', held.second) ]);
		for (let d in caps.dns)
			if (d.from_registration)
				ok(sprintf('dns "%s" takes its resolvers from the registration, which carries them', d.id),
					registration && registration.dns != null);
	}

	// ── device limit ─────────────────────────────────────────────────────
	if (caps.device_limit) {
		section('device limit');
		let e = fresh();
		login_ok(e);
		e.world.scenario = 'device_limit';
		let r = register(e, 'main', 0, null);
		valid('a full account returns a valid result', C.validate_result(r));
		ok('a full account is reported as device_limit',
			r && r.ok === false && r.error && r.error.code == 'device_limit',
			[ sprintf('got %J', r ? r.error : null) ]);
		e.world.scenario = 'ok';

		// Fill the account for real, one instance per slot.
		let regs = [];
		for (let i = 0; i < caps.device_limit; i++) {
			let ri = register(e, 'fill' + i, i, null);
			reg_secret(ri);
			if (!ok(sprintf('slot %d of %d registers', i + 1, caps.device_limit), ri && ri.ok === true,
					[ sprintf('got %J', ri) ]))
				break;
			push(regs, ri.registration);
		}
		if (length(regs) == caps.device_limit) {
			let over = register(e, 'over', caps.device_limit, null);
			ok('one more registration than the limit is refused with device_limit',
				over && over.ok === false && over.error && over.error.code == 'device_limit',
				[ sprintf('got %J', over) ]);
			// Renewal on a full account: the slot it holds is its own.
			let before = device_ids(e);
			let rn = register(e, 'fill0', 0, regs[0]);
			ok('a renewal still succeeds on a full account', rn && rn.ok === true, [ sprintf('got %J', rn) ]);
			reg_secret(rn);
			let after = device_ids(e);
			ok('and leaves the full account\'s devices exactly as they were',
				before != null && sprintf('%J', before) == sprintf('%J', after),
				[ sprintf('before %J, after %J', before, after) ]);

			// The last slot filled; with a limit of 1 that is the only one.
			let victim = regs[length(regs) - 1];
			let rm = call('remove_device', function() { return provider.remove_device(e.A(), victim.id); });
			valid('remove_device() returns a valid result', C.validate_result(rm));
			ok('remove_device() succeeds', rm && rm.ok === true, [ sprintf('got %J', rm) ]);
			let ids = device_ids(e) || [];
			ok('and the device is gone from the account', index(ids, '' + victim.id) < 0, ids);
			let again = register(e, 'over', caps.device_limit, null);
			ok('and its slot can be registered again', again && again.ok === true, [ sprintf('got %J', again) ]);
			reg_secret(again);
		}
	}

	// ── credentials (process tunnels) ────────────────────────────────────
	if (process) {
		section('credentials');
		let e = fresh();
		// Every call below is offline: the core asks for the credentials
		// whenever it renders the engine's configuration, in any state.
		let offline = function(label, inst) {
			let before = length(e.j.requests);
			let r = call('credentials', function() { return provider.credentials(e.I(inst)); });
			valid(label + ': credentials() returns a valid result', C.validate_result(r));
			ok(label + ': credentials() makes no network request', length(e.j.requests) == before,
				[ sprintf('%d request(s)', length(e.j.requests) - before) ]);
			if (r && r.ok)
				valid(label + ': the credentials are valid', C.validate_credentials(r.credentials));
			return r;
		};
		let pair_rule = function(a, b) {
			// The revision changes exactly when the pair does.
			return a && b && ((a.username == b.username && a.password == b.password) == (a.revision == b.revision));
		};
		let c0 = offline('without a session');
		ok('credentials() without a session is refused with not_logged_in',
			c0 && c0.ok === false && c0.error && c0.error.code == 'not_logged_in', [ sprintf('got %J', c0) ]);
		login_ok(e);
		let reg = register(e, 'main', 0, null);
		ok('register_key() succeeds before credentials are asked for', reg && reg.ok === true,
			[ sprintf('got %J', reg ? reg.error : null) ]);
		let c1 = offline('after a registration');
		ok('credentials() succeeds after a registration', c1 && c1.ok === true, [ sprintf('got %J', c1) ]);
		let p1 = (c1 && c1.ok) ? c1.credentials : null;
		let c2 = offline('for a second instance', 'second');
		ok('credentials() succeeds for a second instance of the account', c2 && c2.ok === true,
			[ sprintf('got %J', c2) ]);
		let p2 = (c2 && c2.ok) ? c2.credentials : null;
		ok('the revision is stable while the credentials are', pair_rule(p1, p2),
			[ sprintf('%J / %J', p1 ? p1.revision : null, p2 ? p2.revision : null) ]);
		let rf = (reg && reg.ok) ? call('register_key', function() {
			return provider.register_key(e.I('main'), null, reg.registration, { force: true }); }) : null;
		ok('a forced renewal succeeds', rf && rf.ok === true, [ sprintf('got %J', rf ? rf.error : null) ]);
		let c3 = offline('after a forced renewal');
		ok('credentials() succeeds after a forced renewal', c3 && c3.ok === true, [ sprintf('got %J', c3) ]);
		let p3 = (c3 && c3.ok) ? c3.credentials : null;
		ok('after a forced renewal the revision changes exactly when the credentials did', pair_rule(p1, p3),
			[ sprintf('%J -> %J', p1 ? p1.revision : null, p3 ? p3.revision : null) ]);
		if (rf && rf.ok && rf.changed != null && p1 && p3)
			ok('and register_key() said so', rf.changed == (p1.password != p3.password || p1.username != p3.username));
		call('logout', function() { return provider.logout(e.A()); });
		let c4 = offline('after a logout');
		ok('after a logout credentials() is refused', c4 && c4.ok === false, [ sprintf('got %J', c4) ]);
	}

	// ── device-code sign-in ──────────────────────────────────────────────
	if (caps.login == 'device_code') {
		section('device-code sign-in');
		let e = fresh();
		let r = call('login', function() { return provider.login(e.A(), { step: 'start' }); });
		valid('start returns a valid result', C.validate_result(r, true));
		ok('start asks the user to confirm a code', r && r.ok === false && r.next && r.next.step == 'confirm',
			[ sprintf('got %J', r) ]);
		let data = (r && r.next) ? r.next.data : null;
		valid('and the confirm step carries what the page shows', C.validate_device_code_next(r ? r.next : null));
		let st = status_of(e);
		ok('while the code waits, the account is not signed in', st.logged_in === false);
		ok('and session_status() says a sign-in is pending', st.pending_action == 'device_pending',
			[ sprintf('%J', st) ]);
		let before = length(e.j.requests);
		let rs = call('login', function() { return provider.login(e.A(), { step: 'resume' }); });
		ok('resume hands back the same code', rs && rs.next && rs.next.step == 'confirm' &&
			sprintf('%J', rs.next.data) == sprintf('%J', data), [ sprintf('got %J', rs) ]);
		ok('without a network request', length(e.j.requests) == before);
		let rc = call('login', function() { return provider.login(e.A(), { step: 'cancel' }); });
		valid('cancel returns a valid result', C.validate_result(rc, true));
		ok('cancel does not sign in', rc && rc.ok === false && rc.next == null, [ sprintf('got %J', rc) ]);
		st = status_of(e);
		ok('after cancel no sign-in is pending', st.pending_action == null && st.logged_in === false,
			[ sprintf('%J', st) ]);
		let rp = call('login', function() { return provider.login(e.A(), { step: 'poll' }); });
		ok('a poll after cancel is refused with bad_credentials',
			rp && rp.ok === false && rp.error && rp.error.code == 'bad_credentials', [ sprintf('got %J', rp) ]);

		// Polling keeps to the interval: a poll that comes too early is answered
		// with the pending code again and makes no request.
		let ep = fresh();
		let rs0 = call('login', function() { return provider.login(ep.A(), { step: 'start' }); });
		if (rs0 && rs0.next) {
			pace(ep, rs0.next);
			let p1 = call('login', function() { return provider.login(ep.A(), { step: 'poll' }); });
			ok('a poll after the interval asks the service', p1 && (p1.ok === true || p1.next != null),
				[ sprintf('got %J', p1) ]);
			if (p1 && p1.next) {
				let before_early = length(ep.j.requests);
				let p2 = call('login', function() { return provider.login(ep.A(), { step: 'poll' }); });
				ok('a poll before the interval has passed is answered without a request',
					p2 && p2.ok === false && p2.next && p2.next.step == 'confirm' &&
					length(ep.j.requests) == before_early, [ sprintf('got %J, %d request(s)', p2,
						length(ep.j.requests) - before_early) ]);
			}
		}

		// A code that runs out is refused, and the pending sign-in goes.
		let e2 = fresh();
		let r2 = call('login', function() { return provider.login(e2.A(), { step: 'start' }); });
		if (r2 && r2.next && r2.next.data && type(r2.next.data.expires_at) == 'int') {
			e2.b.set_now(r2.next.data.expires_at + 1);
			let rx = call('login', function() { return provider.login(e2.A(), { step: 'poll' }); });
			ok('a poll after the code expired is refused with bad_credentials',
				rx && rx.ok === false && rx.error && rx.error.code == 'bad_credentials', [ sprintf('got %J', rx) ]);
			ok('and no sign-in is pending any more', status_of(e2).pending_action == null);
		}

		// The router finishes a sign-in whose page was closed: maintain()
		// polls the pending code.
		if (provider.maintain) {
			let e3 = fresh();
			let r3 = call('login', function() { return provider.login(e3.A(), { step: 'start' }); });
			let cur = r3 ? r3.next : null;
			// Four ticks: enough for a service that asks to slow down once
			// (three at the right pace), too few for a pace that ignores it.
			for (let i = 0; i < 4 && status_of(e3).logged_in !== true; i++) {
				// Time passes by the interval in force: the provider's current
				// one, read back offline with resume, which a slow_down raises.
				pace(e3, cur);
				call('maintain', function() { return provider.maintain(e3.A()); });
				let rr = call('login', function() { return provider.login(e3.A(), { step: 'resume' }); });
				if (rr && rr.next)
					cur = rr.next;
			}
			let st3 = status_of(e3);
			ok('maintain() completes a pending sign-in on its own', st3.logged_in === true, [ sprintf('%J', st3) ]);
			ok('and then no sign-in is pending', st3.pending_action == null);
			ok('and session_status() reports the session epoch', type(st3.session_epoch) == 'int',
				[ sprintf('%J', st3) ]);
		}
	}

	// ── error model ──────────────────────────────────────────────────────
	section('error model');
	let fallible = needs_login ? function(e) { return register(e, 'main', 0, null); }
		: function(e) { return provider.fetch_servers(e.A()); };
	// A 5xx is the provider's trouble, not the user's: transient like a dead
	// link, so it must never read as a refused session or a bad credential.
	for (let pair in [ [ 'network_down', 'network' ], [ 'server_error', 'network' ],
	                   [ 'rate_limited', 'rate_limited' ] ]) {
		let e = fresh();
		login_ok(e);
		e.world.scenario = pair[0];
		let before = length(e.j.requests);
		let r = call(pair[0], function() { return provider.fetch_servers(e.A()); });
		valid(sprintf('fetch_servers() under %s returns a valid result', pair[0]), C.validate_result(r));
		if (fixture.local_servers) {
			// The list is the provider's own: a dead WAN cannot take it away.
			ok(sprintf('fetch_servers() of a local server list still succeeds under %s, without a request',
				pair[0]), r && r.ok === true && length(e.j.requests) == before, [ sprintf('got %J', r ? r.error : null) ]);
		} else {
			ok(sprintf('fetch_servers() under %s reports %s', pair[0], pair[1]),
				r && r.ok === false && r.error && r.error.code == pair[1], [ sprintf('got %J', r ? r.error : null) ]);
			if (pair[1] == 'rate_limited')
				ok('rate_limited carries retry_after when the API said how long',
					r && r.error && type(r.error.retry_after) == 'int' && r.error.retry_after > 0);
		}
		// A provider without login has nothing else that reaches the network
		// when its list is local.
		if (needs_login || !fixture.local_servers) {
			let r2 = call(pair[0], function() { return fallible(e); });
			ok(sprintf('%s under %s reports %s', needs_login ? 'register_key()' : 'fetch_servers()', pair[0], pair[1]),
				r2 && r2.ok === false && r2.error && r2.error.code == pair[1], [ sprintf('got %J', r2 ? r2.error : null) ]);
		}
		if (needs_login) {
			e.world.scenario = 'ok';
			// A dead WAN is not a dead credential.
			ok(sprintf('the session survives %s', pair[0]), status_of(e).logged_in === true);
		}
		if (provider.maintain) {
			e.world.scenario = pair[0];
			let mres = call('maintain', function() { return provider.maintain(e.A()); });
			valid(sprintf('maintain() under %s returns a valid result', pair[0]), C.validate_result(mres));
			e.world.scenario = 'ok';
			if (needs_login)
				ok(sprintf('and maintain() under %s does not log out', pair[0]), status_of(e).logged_in === true);
		}
	}

	// ── expired session ──────────────────────────────────────────────────
	if (needs_login) {
		section('expired session');
		let e = fresh();
		login_ok(e);
		e.world.scenario = 'session_expired';
		let r = register(e, 'main', 0, null);
		valid('a refused session returns a valid result', C.validate_result(r));
		ok('a session the provider refuses is reported as session_expired',
			r && r.ok === false && r.error && r.error.code == 'session_expired',
			[ sprintf('got %J', r ? r.error : null) ]);
		e.world.scenario = 'ok';
		ok('and is no longer reported as logged in', status_of(e).logged_in === false);
		if (provider.maintain) {
			let e2 = fresh();
			login_ok(e2);
			e2.world.scenario = 'session_expired';
			let m = call('maintain', function() { return provider.maintain(e2.A()); });
			valid('maintain() on a refused session returns a valid result', C.validate_result(m));
		}
	}

	// ── account info ─────────────────────────────────────────────────────
	// A tiered provider says each account's plan through account_info.
	if (caps.tiered === true)
		ok('a tiered provider has account_info()', type(provider.account_info) == 'function');
	if (provider.account_info) {
		section('account info');
		let e = fresh();
		login_ok(e);
		let a = call('account_info', function() { return provider.account_info(e.A()); });
		valid('account_info() returns a valid result', C.validate_result(a));
		ok('account_info() succeeds when logged in', a && a.ok === true && type(a.account) == 'object');
		// A provider whose plans differ says which servers this one includes.
		if (caps.tiered === true)
			ok('a tiered provider reports the account\'s tier, an integer 0..99', a && type(a.account) == 'object' &&
				type(a.account.tier) == 'int' && a.account.tier >= 0 && a.account.tier <= 99,
				[ sprintf('tier %J', a ? (a.account || {}).tier : null) ]);
	}

	// ── provider rpc ─────────────────────────────────────────────────────
	// The contract cannot know what these return; it only checks they answer
	// in the common envelope and stay off UCI (checked below with the rest).
	if (provider.rpc) {
		section('provider rpc');
		for (let name, r in provider.rpc) {
			let e = fresh();
			login_ok(e);
			let res = call('rpc ' + name, function() { return r.call(e.A(), {}); });
			valid(sprintf('rpc.%s returns a valid result', name), C.validate_result(res));
		}
	}

	// ── secrets ──────────────────────────────────────────────────────────
	section('no secrets in UCI or the log');
	{
		// Everything any section's provider ever kept in its secret stores is
		// a secret too, even if it was deleted again (a logout, a refused
		// session).
		for (let e in envs)
			for (let s in e.j.ever_secrets)
				if (length(s) >= 12)
					push(secrets, s);

		let touched = [];
		let in_uci = [];
		for (let t in uci_touches) {
			push(touched, t.label);
			for (let s in secrets)
				if (index(t.data, s) >= 0)
					push(in_uci, sprintf('%s… during %s', substr(s, 0, 6), t.label));
		}
		ok('no token, password or private key reaches UCI', length(in_uci) == 0, in_uci);
		// Stronger than any scan, and what the contract actually says: the
		// provider does not touch UCI at all, not even to read it.
		ok('no provider call and not the module load opened a UCI cursor', length(touched) == 0, touched);
		ok('no provider call and not the module load opened a ubus connection',
			length(ubus_touches) == 0, ubus_touches);

		// ctx.exec: only the allow-list runs, and no secret rides in argv
		// (argv is visible to every user of the router in `ps`).
		let refused = [], in_argv = [];
		for (let e in envs) {
			for (let r in e.j.exec_refused)
				push(refused, sprintf('%J: %s', r.argv, r.problems[0]));
			for (let argv in e.j.execs)
				for (let s in secrets)
					if (index(sprintf('%J', argv), s) >= 0)
						push(in_argv, sprintf('%s… in the argv of %s', substr(s, 0, 6), argv[0]));
		}
		ok('ctx.exec was asked to run nothing outside the allow-list', length(refused) == 0, refused);
		ok('no secret appears in a ctx.exec command line', length(in_argv) == 0, in_argv);

		// Every context of every section logs into its backing's log, error
		// paths included.
		let leaked = [];
		let lines = 0;
		for (let e in envs)
			for (let line in e.j.logs) {
				lines++;
				for (let s in secrets)
					if (index(line, s) >= 0)
						// Name the secret by its first characters only: the
						// whole line would print it into the test output.
						push(leaked, sprintf('%s… (in a %d-character log line)', substr(s, 0, 6), length(line)));
			}
		ok(sprintf('no secret reaches the log (%d lines from %d sections)', lines, length(envs)),
			length(leaked) == 0, leaked);
		let in_msg = [];
		for (let m in messages)
			for (let s in secrets)
				if (index(m, s) >= 0)
					push(in_msg, sprintf('%s… (in an error message)', substr(s, 0, 6)));
		ok('no secret reaches an error message', length(in_msg) == 0, in_msg);
		let in_tunnel = [];
		for (let t in tunnels)
			for (let sec in secrets)
				if (index(t, sec) >= 0)
					push(in_tunnel, sprintf('%s… in a tunnel', substr(sec, 0, 6)));
		if (process)
			ok('no secret reaches a tunnel (it is written to UCI)', length(in_tunnel) == 0, in_tunnel);
	}

	printf('[%s] %d checks, %d failed\n', pid, checks, fails);
	return { fails, checks, failed };
}

return { run };
