#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The postinst of the core package and of every provider package, run here
// through the Makefile's real script text. Run via tests/run.sh.
//
// rpcd loads the burrow object (/usr/share/rpcd/ucode/burrow.uc), the core
// modules and every provider module it uses once, and keeps them: after an
// install or an upgrade it goes on answering the page with the code it loaded
// before until it is reloaded. So each of these packages reloads rpcd once it
// is installed, on opkg (postinst, install and upgrade alike) and on apk
// (post-install and post-upgrade run the same script, PKG_UPGRADE telling
// them apart), and never into a staging root (IPKG_INSTROOT), where there is
// no rpcd to reload.
//
// The same holds the other way: a provider package removed would go on being
// served by rpcd from memory. Its postrm, which runs once the files are gone,
// reloads rpcd on a removal (opkg remove, apk del: post-deinstall), never on
// an upgrade (opkg passes "upgrade", apk runs no post-deinstall then and
// exports PKG_UPGRADE anyway) and never into a staging root.

'use strict';

import { readfile, writefile, unlink, popen, chmod } from 'fs';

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

const RUN = getenv('BURROW_RUN_DIR');
const ROOT = getenv('PVT_TESTS') + '/../..';
const REC = RUN + '/postinst-rpcd.log';
// Stands in for /etc/init.d/rpcd: records what it was asked.
const STUB = RUN + '/postinst-rpcd';
writefile(STUB, '#!/bin/sh\necho "$*" >> ' + REC + '\n');
chmod(STUB, 0o755);

function script_of(makefile, pkg, kind) {
	let mk = readfile(makefile) || '';
	let head = sprintf('define Package/%s/%s\n', pkg, kind || 'postinst');
	let at = index(mk, head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}

// Run the script as the package manager does, with `args` after it.
function run(script, env, args) {
	unlink(REC);
	let p = popen(sprintf('%s sh %s %s 2>&1; echo "rc=$?"', env, script, args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	return { out: out, calls: trim(readfile(REC) || '') };
}

for (let pkg in [ [ 'burrow', 'burrow' ], [ 'burrow-proton', 'providers/proton' ], [ 'burrow-nord', 'providers/nord' ],
                  [ 'burrow-mullvad', 'providers/mullvad' ], [ 'burrow-wireguard', 'providers/wireguard' ] ]) {
	let name = pkg[0];
	let body = script_of(ROOT + '/' + pkg[1] + '/Makefile', name);
	ok(sprintf('%s has a postinst', name), body != null);
	if (body == null)
		continue;
	ok(sprintf('%s reloads rpcd through its init script', name), index(body, '/etc/init.d/rpcd reload') >= 0);
	let script = RUN + '/postinst-' + name + '.sh';
	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, STUB));

	let r = run(script, 'IPKG_INSTROOT=', '');
	ok(sprintf('%s: an install reloads rpcd once, quietly', name), r.calls == 'reload' && r.out == 'rc=0',
		sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT=', 'upgrade 0.1.0-r1');
	ok(sprintf('%s: so does an opkg upgrade', name), r.calls == 'reload' && r.out == 'rc=0', sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT= PKG_UPGRADE=1', '');
	ok(sprintf('%s: and an apk upgrade', name), r.calls == 'reload' && r.out == 'rc=0', sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT=' + RUN + '/staging', '');
	ok(sprintf('%s: a staging root reloads nothing', name), r.calls == '' && r.out == 'rc=0', sprintf('%J', r));

	// An rpcd that is not there, or refuses: the install still succeeds.
	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, RUN + '/no-such-rpcd'));
	r = run(script, 'IPKG_INSTROOT=', '');
	ok(sprintf('%s: without rpcd the install still succeeds', name), r.out == 'rc=0', sprintf('%J', r));
	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, '/bin/false'));
	r = run(script, 'IPKG_INSTROOT=', '');
	ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
	unlink(script);
}

// The postrm of every provider package.
for (let pkg in [ [ 'burrow-proton', 'providers/proton' ], [ 'burrow-nord', 'providers/nord' ],
                  [ 'burrow-mullvad', 'providers/mullvad' ], [ 'burrow-wireguard', 'providers/wireguard' ] ]) {
	let name = pkg[0];
	let body = script_of(ROOT + '/' + pkg[1] + '/Makefile', name, 'postrm');
	ok(sprintf('%s has a postrm', name), body != null);
	if (body == null)
		continue;
	let script = RUN + '/postrm-' + name + '.sh';
	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, STUB));

	let r = run(script, 'IPKG_INSTROOT=', 'remove');
	ok(sprintf('%s: opkg remove reloads rpcd once, quietly', name), r.calls == 'reload' && r.out == 'rc=0',
		sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT= PKG_UPGRADE=0', '');
	ok(sprintf('%s: so does apk del', name), r.calls == 'reload' && r.out == 'rc=0', sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT=', 'upgrade 0.1.0-r1');
	ok(sprintf('%s: an opkg upgrade reloads nothing here (the new postinst does)', name),
		r.calls == '' && r.out == 'rc=0', sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT= PKG_UPGRADE=1', '');
	ok(sprintf('%s: nor an apk upgrade', name), r.calls == '' && r.out == 'rc=0', sprintf('%J', r));
	r = run(script, 'IPKG_INSTROOT=' + RUN + '/staging', 'remove');
	ok(sprintf('%s: a staging root reloads nothing', name), r.calls == '' && r.out == 'rc=0', sprintf('%J', r));

	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, RUN + '/no-such-rpcd'));
	r = run(script, 'IPKG_INSTROOT=', 'remove');
	ok(sprintf('%s: without rpcd the removal still succeeds', name), r.out == 'rc=0', sprintf('%J', r));
	writefile(script, replace(body, /\/etc\/init\.d\/rpcd/g, '/bin/false'));
	r = run(script, 'IPKG_INSTROOT=', 'remove');
	ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
	unlink(script);
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL POSTINST TESTS PASSED\n');
