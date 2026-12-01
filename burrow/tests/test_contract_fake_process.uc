#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The contract suite against the fake process-tunnel provider
// (tests/fixtures/fake_process_provider.uc): a tunnel that is a userspace
// engine rather than a WireGuard peer, signed in with a device code. It
// proves the suite's process and device-code branches bite, as
// test_contract_fake.uc does for the WireGuard ones.

'use strict';

import { readfile, writefile, unlink } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const C = require('burrow.contract');
const suite = loadfile(HERE + '/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/fake_process_fixture.uc')();

let fails = 0;
function ok(label, cond, extra) {
	if (cond)
		printf('ok   %s\n', label);
	else {
		fails++;
		printf('FAIL %s%s\n', label, (extra != null) ? sprintf(' %J', extra) : '');
	}
}

// The fake names an engine only tests register: the engine registry is the
// core's, and a test engine is how a provider is tested without a real one.
let reg = C.register_engine('fake', { options: { mode: { type: 'enum', values: [ 'fast', 'slow' ] } } });
ok('the test engine registers', length(reg) == 0, reg);

let res = suite.run(HERE + '/fixtures/fake_process_provider.uc', fixture);
fails += res.fails;

// A core that knows no process tunnels and no device-code sign-in refuses
// this provider by its own rules: there is no peer() to call and the login
// type is unknown to it. Those were its rules, so the refusal is certain.
{
	let p = loadfile(HERE + '/fixtures/fake_process_provider.uc')();
	let old_required = [ 'session_status', 'login', 'logout', 'fetch_servers', 'register_key',
		'unregister_key', 'peer' ];
	let old_logins = [ 'browser_srp', 'token', 'account_number', 'none' ];
	ok('a core without process tunnels finds no peer() and refuses the provider',
		length(filter(old_required, function(f) { return type(p[f]) != 'function'; })) > 0);
	ok('and does not know its login type', index(old_logins, p.capabilities.login) < 0);
}

// The suite bites: the same provider with one rule broken fails the checks
// for that rule, and only those. Each variant is the fixture's source with one
// line changed, written to the run directory and handed to the suite by path.
const SRC = readfile(HERE + '/fixtures/fake_process_provider.uc');
function variant(label, from, to, expect) {
	if (index(SRC, from) < 0) {
		ok(label + ' (the variant applies)', false, from);
		return;
	}
	let path = getenv('BURROW_RUN_DIR') + '/fake_process_variant.uc';
	writefile(path, replace(SRC, from, to));
	let r = suite.run(path, loadfile(HERE + '/fixtures/fake_process_fixture.uc')(), { quiet: true });
	unlink(path);
	ok(label, sprintf('%J', r.failed) == sprintf('%J', expect), r.failed);
}
variant('a tunnel leading to an endpoint the server does not list fails the correspondence check',
	'endpoint_host: e.host,', "endpoint_host: '192.0.2.99',",
	[ 'tunnel() for "standard" is address, port and TLS name of one endpoint the server lists' ]);
variant('a tunnel carrying an option the engine does not declare fails as an invalid tunnel',
	'options: { mode: ctx.options.speed } } };', 'options: { mode: ctx.options.speed, verbose: true } } };',
	[ 'tunnel() for "standard" is a valid tunnel' ]);
variant('a forced renewal answered from a cache fails the check that it asks the service',
	"let force = (type(opts) == 'object' && opts.force === true);", 'let force = false;',
	[ 'a forced renewal asks the service' ]);

// `changed` is optional: a provider that leaves it out is held to the same
// credential and revision rules, and passes when it keeps them.
{
	let src = replace(SRC, 'return { ok: true, registration: cred_meta(c), changed: false };',
		'return { ok: true, registration: cred_meta(c) };');
	src = replace(src, 'return { ok: true, registration: cred_meta(n), changed: changed };',
		'return { ok: true, registration: cred_meta(n) };');
	ok('the variant without changed applies', src != SRC && index(src, 'changed: changed }') < 0);
	let path = getenv('BURROW_RUN_DIR') + '/fake_process_variant.uc';
	writefile(path, src);
	let r = suite.run(path, loadfile(HERE + '/fixtures/fake_process_fixture.uc')(), { quiet: true });
	unlink(path);
	ok('a provider that does not report changed passes the suite', length(r.failed) == 0, r.failed);
}
// credentials() is offline in every state, after a renewal too: the core
// calls it whenever it renders the engine's configuration.
variant('credentials() that asks the service once the credentials were renewed fails the offline check',
	"	return { ok: true, credentials: { username: s.token,",
	"	if (c.rev > 1)\n\t\tctx.http({ url: BASE + '/v1/locations', headers: { Authorization: 'Bearer ' + s.token } });\n" +
	"	return { ok: true, credentials: { username: s.token,",
	[ 'after a forced renewal: credentials() makes no network request' ]);

// A service that asks the client to slow down once: the provider takes the
// longer interval, and the suite, pacing by the interval the provider reports,
// still sees every sign-in complete, in the foreground and in the background.
{
	const SLOW_API = loadfile(HERE + '/fixtures/fake_process_api.uc')();
	let fx = loadfile(HERE + '/fixtures/fake_process_fixture.uc')();
	fx.world = function(env) { return SLOW_API.make(env, { slow_down_first: true }); };
	let r = suite.run(HERE + '/fixtures/fake_process_provider.uc', fx, { quiet: true });
	ok('a provider that honours slow_down passes the suite against a service that sends it', length(r.failed) == 0,
		r.failed);
	// The same provider ignoring the longer interval never gets through: the
	// service keeps answering slow_down, and the suite says so.
	let path = getenv('BURROW_RUN_DIR') + '/fake_process_variant.uc';
	let src = replace(SRC, '			a.interval += 5;\n', '');
	ok('the variant ignoring slow_down applies', src != SRC);
	writefile(path, src);
	let fx2 = loadfile(HERE + '/fixtures/fake_process_fixture.uc')();
	fx2.world = function(env) { return SLOW_API.make(env, { slow_down_first: true }); };
	let r2 = suite.run(path, fx2, { quiet: true });
	unlink(path);
	ok('a provider that ignores slow_down fails the sign-in checks', index(r2.failed, 'a good login succeeds') >= 0 &&
		index(r2.failed, 'maintain() completes a pending sign-in on its own') >= 0, r2.failed);
}

// The ctx double refuses what production refuses: a request carrying a JSON
// body and a form, and a form value that is not a string, never reach the
// scripted API.
{
	const CTXD = loadfile(HERE + '/contract/ctx.uc')();
	let seen = 0;
	let b = CTXD.make({ provider: 'fakeproc', respond: function(req) { seen++; return { status: 200, body: {} }; } });
	let x = b.account().http({ method: 'POST', url: 'https://api.fakeproc.invalid/x', body: { a: 1 }, form: { b: '2' } });
	ok('the ctx double refuses a body and a form together', x.status == 0 && type(x.error) == 'string' && seen == 0,
		x);
	x = b.account().http({ method: 'POST', url: 'https://api.fakeproc.invalid/x', form: { n: 10 } });
	ok('the ctx double refuses a form value that is not a string', x.status == 0 && seen == 0, x);
	x = b.account().http({ method: 'POST', url: 'https://api.fakeproc.invalid/x', form: { q: 'a b+c' } });
	ok('and hands the world the bytes production sends', x.status == 200 && seen == 1 &&
		b.journal.requests[length(b.journal.requests) - 1].form_body == 'q=a%20b%2Bc',
		b.journal.requests[length(b.journal.requests) - 1]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROCESS CONTRACT SUITE TESTS PASSED');
exit(fails ? 1 : 0);
