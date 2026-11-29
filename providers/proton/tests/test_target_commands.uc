#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Every external command this provider runs, against what the packages it
// depends on declare. burrow/tests/test_target_commands.uc says why such a
// list exists: a command present on the development machine and absent on the
// router is a false pass. This is the same check for this package.
//
// A provider never runs a command itself. It hands an argv to ctx.exec, which
// admits exactly the forms in burrow.contract EXEC_ALLOW, so the tools a
// provider can reach are fixed by the core. What this package has to stand
// behind is narrower, and checked here: every argv it hands over is an
// allowed form, and every tool in it is shipped by a package its dependency
// chain declares. The chain is one link, +burrow, through which the core's
// openssl-util and wireguard-tools declarations reach the router — so the
// link itself is part of the check, not assumed.
//
// Run: part of burrow/tests/run.sh, with the core's modules on the path.

'use strict';

import { readfile, lsdir } from 'fs';

const C = require('burrow.contract');

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const PKG = HERE + '/..';
const CORE = HERE + '/../../../burrow';

// The shipped sources: the provider module and every helper beside it.
const HELPERS = PKG + '/files/usr/share/ucode/burrow/provider/proton';
let srcs = [ PKG + '/files/usr/share/ucode/burrow/provider/proton.uc' ];
for (let f in sort(lsdir(HELPERS) || []))
	if (match(f, /\.uc$/) != null)
		push(srcs, HELPERS + '/' + f);

// The tools this provider may run, with the package the core declares for
// each. The tool names are the keys of burrow.contract EXEC_ALLOW; nothing
// else can be reached through ctx.exec anyway.
const ALLOWED = {
	openssl: { pkg: 'openssl-util', why: 'openssl-util, declared by burrow' },
	wg: { pkg: 'wireguard-tools', why: 'wireguard-tools, declared by burrow' }
};
const FORBIDDEN = {
	timeout: 'not on stock OpenWrt: no binary, no busybox applet, and no ' +
		'package on the chain declares coreutils-timeout'
};

// ── What the sources hand to ctx.exec ───────────────────────────────────
//
// The argv of every exec(...) or run(ctx, ...) call: the string elements of
// the array literal that follows. Like the core's scanner this reads
// literals, so an argv assembled at runtime would be invisible to it; the
// package has none, and the shape ctx.exec([ 'tool', ... ]) is the only one
// it uses (through one helper, run(ctx, argv, stdin), which is matched too).
function argvs_in(src) {
	let out = [];
	for (let m in match(src, /(exec\(|run\(\s*ctx\s*,\s*)\s*(\[[^]]*\])/g)) {
		let argv = [];
		for (let s in match(m[2], /'(([^'\\]|\\.)*)'/g))
			push(argv, s[1]);
		push(out, argv);
	}
	return out;
}

let argvs = [], programs = [];
for (let rel in srcs) {
	let txt = readfile(rel);
	if (txt == null) {
		ok('scan: ' + rel + ' is readable', false);
		continue;
	}
	for (let a in argvs_in(txt))
		push(argvs, { src: rel, argv: a });
	// A program reached by absolute path, which no list above names.
	for (let m in match(txt, /'(\/[A-Za-z0-9._\/-]+)'/g))
		for (let dir in [ '/usr/bin/', '/usr/sbin/', '/sbin/', '/bin/', '/etc/init.d/' ])
			if (index(m[1], dir) == 0)
				push(programs, rel + ': ' + m[1]);
}

// ── The checks ───────────────────────────────────────────────────────────

ok('scan: the sources were readable and do hand commands to ctx.exec',
	length(argvs) > 0);

let refused = [];
for (let a in argvs)
	for (let p in C.validate_exec(a.argv))
		push(refused, a.src + ': ' + p);
sort(refused);
ok('contract: every argv handed to ctx.exec is an allowed form' +
	(length(refused) ? ' — refused: ' + join('; ', refused) : ''),
	length(refused) == 0);

let used = {};
for (let a in argvs)
	used[a.argv[0]] = true;

let unlisted = [];
for (let c in used)
	if (!exists(ALLOWED, c))
		push(unlisted, c);
sort(unlisted);
ok('commands: everything the provider runs is on its list' +
	(length(unlisted) ? ' — unlisted: ' + join(', ', unlisted) : ''),
	length(unlisted) == 0);

for (let c in FORBIDDEN)
	ok('commands: ' + c + ' is not used — ' + FORBIDDEN[c], !exists(used, c));

ok('commands: no program is reached by absolute path' +
	(length(programs) ? ' — ' + join(', ', programs) : ''),
	length(programs) == 0);

// The DEPENDS value of a package Makefile, line continuations joined.
function depends_block(mk) {
	let out = [];
	let lines = split(mk || '', '\n');
	for (let i = 0; i < length(lines); i++) {
		let m = match(lines[i], /^[ \t]*DEPENDS:=(.*)$/);
		if (m == null)
			continue;
		push(out, m[1]);
		while (match(out[length(out) - 1], /\\\s*$/) != null && i + 1 < length(lines)) {
			i++;
			push(out, lines[i]);
		}
	}
	return join(' ', out);
}

function declared(block, pkg) {
	for (let t in split(replace(block, '\\', ' '), /[ \t]+/))
		if (t == '+' + pkg)
			return true;
	return false;
}

let own = depends_block(readfile(PKG + '/Makefile'));
let core = depends_block(readfile(CORE + '/Makefile'));
ok('depends: this package declares +burrow, the link to the core\'s declarations',
	declared(own, 'burrow'));

let undeclared = [];
for (let c in ALLOWED)
	if (!declared(core, ALLOWED[c].pkg))
		push(undeclared, c + ' (burrow must declare +' + ALLOWED[c].pkg + ')');
sort(undeclared);
ok('depends: every tool\'s package is declared by burrow' +
	(length(undeclared) ? ' — undeclared: ' + join(', ', undeclared) : ''),
	length(undeclared) == 0);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROVIDER TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
