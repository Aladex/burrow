#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Every external command this provider runs, against what the router has.
// burrow/tests/test_target_commands.uc says why such a list exists: a command
// present on the development machine and absent on the router is a false
// pass.
//
// A provider never runs a command itself: it can only hand an argv to
// ctx.exec, which admits exactly the forms in burrow.contract EXEC_ALLOW.
// This provider hands it none. Its only outside world is ctx.http, and
// everything it computes (the request ids, the application id, the server
// ids, the credentials revision) is done in ucode. So the list is empty, and
// this test holds it empty: a call of ctx.exec, or a program named by path,
// appearing in the sources fails here, and with it the claim that the
// package needs nothing on the router beyond the core.
//
// Run: part of burrow/tests/run.sh, with the core's modules on the path.

'use strict';

import { readfile, lsdir, stat } from 'fs';

const C = require('burrow.contract');

let fails = 0;
function ok(l, c, d) {
	if (c)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s\n', l);
		if (d != null)
			printf('       - %s\n', (type(d) == 'string') ? d : sprintf('%J', d));
	}
}

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const PKG = HERE + '/..';
const TREE = PKG + '/files/usr/share/ucode/burrow/provider';

// The shipped sources: the provider module and every helper under its
// directory, at any depth.
let srcs = [ TREE + '/adguard.uc' ];
let walk = null;
walk = function(dir) {
	for (let f in sort(lsdir(dir) || [])) {
		let p = dir + '/' + f;
		let st = stat(p);
		if (st && st.type == 'directory')
			walk(p);
		else if (match(f, /\.uc$/))
			push(srcs, p);
	}
};
walk(TREE + '/adguard');

let texts = [], unread = [];
for (let p in srcs) {
	let t = readfile(p);
	if (t == null)
		push(unread, p);
	else
		push(texts, { name: p, text: t });
}
ok('scan: the module and its helpers are there and readable', length(unread) == 0 && length(texts) >= 2,
	unread);

// Comments name things freely; code is what runs. The sources use line
// comments only; a URL's "://" is not one.
function code_of(text) {
	return join('\n', map(split(text, '\n'), (l) => replace(l, /(^|[^:'"])\/\/.*$/, '$1')));
}

let exec_calls = [], programs = [];
for (let f in texts) {
	let code = code_of(f.text);
	for (let m in (match(code, /[A-Za-z_.]*exec[A-Za-z_]*\s*\(/g) || []))
		push(exec_calls, f.name + ': ' + m[0]);
	for (let m in (match(code, /'(\/[A-Za-z0-9._\/-]+)'/g) || []))
		for (let dir in [ '/usr/bin/', '/usr/sbin/', '/sbin/', '/bin/', '/etc/init.d/', '/opt/' ])
			if (index(m[1], dir) == 0)
				push(programs, f.name + ': ' + m[1]);
}
ok('commands: the provider hands nothing to ctx.exec', length(exec_calls) == 0, exec_calls);
ok('commands: no program is named by path', length(programs) == 0, programs);
ok('sources: nothing forbidden is loaded or called (burrow.contract validate_sources)',
	!length(C.validate_sources(texts)), C.validate_sources(texts));

// Identities that must not repeat (session epochs, request ids, the
// application id) come from the kernel through ctx.random: math's generator
// is seeded from the clock alone, so two callers started in the same
// millisecond would draw alike.
let math_uses = [];
for (let f in texts) {
	let code = code_of(f.text);
	if (match(code, /from[ \t]*'math'|require\('math'\)|(^|[^A-Za-z_.])s?rand[ \t]*\(/))
		push(math_uses, f.name);
}
ok('identities: no source draws from math (rand, srand, the math module)', length(math_uses) == 0, math_uses);

// The scan itself bites: an exec call and a path are seen when present.
let probe = code_of("let r = ctx.exec([ 'openssl', 'genpkey' ]); // ctx.exec in a comment\nlet p = '/usr/bin/curl';\n");
ok('the scan finds an exec call and a program path in code, not in a comment',
	length(match(probe, /[A-Za-z_.]*exec[A-Za-z_]*\s*\(/g) || []) == 1 &&
	length(match(probe, /'(\/usr\/bin\/[a-z]+)'/g) || []) == 1);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROVIDER TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
