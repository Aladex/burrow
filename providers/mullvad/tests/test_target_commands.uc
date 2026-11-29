#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What this package needs on the router, against what it declares.
// burrow/tests/test_target_commands.uc says why such a check exists: a
// command present on the development machine and absent on the router is a
// false pass.
//
// This provider runs no command at all — no argv reaches ctx.exec — so the
// one link of its dependency chain, +burrow, is all it declares and all it
// needs: the network goes through the core's ctx.http, and the WireGuard key
// is the core's (key_source 'core', made with the openssl the core already
// declares). Checked here, with the
// contract's source rules for every shipped file, and that the package
// installs every one of them.
//
// Run: part of burrow/tests/run.sh, with the core's modules on the path.

'use strict';

import { readfile, lsdir } from 'fs';

const C = require('burrow.contract');

let fails = 0;
function ok(l, c, d) {
	if (c) {
		printf('ok   %s\n', l);
	} else {
		fails++;
		printf('FAIL %s\n', l);
		if (d != null)
			printf('       - %s\n', '' + d);
	}
}

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const PKG = HERE + '/..';
const HELPERS = PKG + '/files/usr/share/ucode/burrow/provider/mullvad';
let srcs = [ PKG + '/files/usr/share/ucode/burrow/provider/mullvad.uc' ];
for (let f in sort(lsdir(HELPERS) || []))
	if (match(f, /\.uc$/) != null)
		push(srcs, HELPERS + '/' + f);

ok('the provider has its module and helpers', length(srcs) >= 3, sprintf('%J', srcs));
for (let f in srcs) {
	let src = readfile(f) || '';
	let name = replace(f, /^.*\/provider\//, '');
	let problems = C.validate_sources([ { name: name, text: src } ]);
	ok(name + ' follows the contract\'s source rules', length(problems) == 0,
		sprintf('%J', problems));
	ok(name + ' hands no command to ctx.exec', index(src, 'ctx.exec') < 0 && index(src, '.exec(') < 0);
}

let mk = readfile(PKG + '/Makefile') || '';
let deps = match(mk, /\n  DEPENDS:=([^\n]*)\n/);
ok('the package depends on the core and nothing else', deps != null && trim(deps[1]) == '+burrow',
	deps ? deps[1] : null);
ok('it installs the module', index(mk, './files/usr/share/ucode/burrow/provider/mullvad.uc') >= 0);
ok('and every helper', index(mk, './files/usr/share/ucode/burrow/provider/mullvad/*.uc') >= 0);
ok('it calls itself unofficial', index(mk, 'Unofficial; not affiliated with Mullvad VPN AB.') >= 0);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL MULLVAD TARGET COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
