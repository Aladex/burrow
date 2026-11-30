#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What a firewall reload prints. Run via tests/run.sh.
//
// fw4 prints a warning for every option it does not know on each reload:
// burrow's own markers on the sections it owns (burrow_role, burrow_iface,
// which is how burrow finds them again, so they stay) and whatever else the
// owner's configuration carries. None of that is burrow's to say on every
// apply: a reload that succeeds prints nothing, and one that fails says why,
// with fw4's own words, in burrow's log.

'use strict';

import { writefile, unlink, popen, readfile } from 'fs';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

const STATE = getenv('BURROW_STATE_DIR');
const SAYS = STATE + '/firewall-reload-says';
const FAILS = STATE + '/firewall-reload-fails';
const FW_LOG = STATE + '/firewall.log';
const WARN = "Section @forwarding[4] specifies unknown option 'burrow_role'\n" +
	"Section @forwarding[4] specifies unknown option 'burrow_iface'\n";

function reload() {
	let p = popen(sprintf('%s %s -S %s 2>&1', getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '',
		getenv('PVT_HELPERS') + '/firewall-reload.uc'), 'r');
	let out = p ? p.read('all') : '';
	if (p)
		p.close();
	return out;
}

writefile(SAYS, WARN);
unlink(FAILS);
unlink(FW_LOG);
let out = reload();
ok('a reload that succeeds is asked for', trim(readfile(FW_LOG) || '') == 'reload');
ok('and prints nothing of what fw4 said', out == 'reload_code 0\n', out);

writefile(FAILS, '1');
unlink(FW_LOG);
out = reload();
ok('a reload that fails is reported', index(out, 'reload_code 1') >= 0, out);
ok('with fw4\'s own words in burrow\'s log',
	index(out, 'burrow: the firewall did not accept the reload (exit 1)') >= 0 &&
	index(out, "unknown option 'burrow_role'") >= 0 && index(out, "unknown option 'burrow_iface'") >= 0, out);

// Every reload goes through it: none of the sources reloads the firewall
// on its own, where fw4's words would reach the terminal again.
{
	let lib = getenv('PVT_TESTS') + '/../files/usr/share/ucode/burrow/';
	let elsewhere = [];
	for (let f in [ 'apply.uc', 'routing.uc', 'rotate.uc', 'account.uc', 'underlay.uc' ]) {
		let src = readfile(lib + f) || '';
		let n = length(split(src, "FIREWALL_INIT, 'reload' ]")) - 1;
		if (n != ((f == 'routing.uc') ? 1 : 0))
			push(elsewhere, sprintf('%s: %d', f, n));
	}
	ok('every firewall reload goes through reload_firewall', !length(elsewhere), sprintf('%J', elsewhere));
}

unlink(SAYS);
unlink(FAILS);
if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL FIREWALL RELOAD TESTS PASSED\n');
