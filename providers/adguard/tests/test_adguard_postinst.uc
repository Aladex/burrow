#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// burrow-adguard's postinst, run here from the Makefile's script text with
// every system path relocated: it warns when the feed's own trusttunnel
// package is already installed, in the shape either package manager leaves
// (opkg's info/trusttunnel.control, OpenWrt's apk packages/trusttunnel.list)
// or with its init script there, and says nothing otherwise; the warning
// changes nothing else the script does (rpcd is asked to be refreshed, the
// install does not fail), and nothing runs into a staging root.
//
// Run: part of burrow/tests/run.sh.

'use strict';

import { readfile, writefile, mkdir, chmod, popen, unlink } from 'fs';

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
const MK = readfile(HERE + '/../Makefile') || '';
const W = (getenv('BURROW_RUN_DIR') || '/tmp') + '/adguard-postinst';
system('rm -rf ' + W);
for (let d in [ W, W + '/bin', W + '/opkg', W + '/apk', W + '/init.d', W + '/state' ])
	mkdir(d, 0o755);
const REC = W + '/rec.log';

// The postinst as the package carries it ($$ is a $ in the Makefile).
function script_of(kind) {
	let head = sprintf('define Package/burrow-adguard/%s\n', kind);
	let at = index(MK, head);
	if (at < 0)
		return null;
	let body = substr(MK, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}
// Stand-ins: rpcd and the service record what they were asked, logger what
// it was given.
writefile(W + '/init.d/rpcd', '#!/bin/sh\necho "rpcd $*" >> ' + REC + '\nexit 0\n');
writefile(W + '/init.d/burrow', '#!/bin/sh\necho "burrow $*" >> ' + REC + '\nexit 1\n');
writefile(W + '/bin/logger', '#!/bin/sh\necho "logger $*" >> ' + REC + '\nexit 0\n');
// The core's rpcd-refresh: records that it was asked.
writefile(W + '/bin/rpcd-refresh', '#!/bin/sh\necho "rpcd-refresh" >> ' + REC + '\nexit 0\n');
for (let f in [ '/init.d/rpcd', '/init.d/burrow', '/bin/logger', '/bin/rpcd-refresh' ])
	chmod(W + f, 0o755);

let raw = script_of('postinst');
let s = raw;
if (s != null) {
	s = replace(s, /\/usr\/lib\/opkg\/info\//g, W + '/opkg/');
	s = replace(s, /\/lib\/apk\/packages\//g, W + '/apk/');
	s = replace(s, /\/etc\/init\.d\//g, W + '/init.d/');
	s = replace(s, /\/etc\/burrow/g, W + '/state');
	s = replace(s, /\/usr\/libexec\/burrow-rpcd-refresh/g, W + '/bin/rpcd-refresh');
	s = replace(s, /\/var\/run\/burrow-rpcd/g, W + '/pending');
}
let rest = (s != null) ? join('', split(s, W + '/')) : '';
ok('the postinst is there, and every system path in it is relocated', s != null && index(rest, '/etc/') < 0 &&
	index(rest, '/lib/') < 0 && index(rest, '/var/') < 0 && index(rest, '/usr/libexec/') < 0, rest);
writefile(W + '/postinst', s || 'exit 9\n');

// Run it: { rc, err (stderr), rec (what the stand-ins were asked) }.
function run(env) {
	unlink(REC);
	let p = popen(sprintf('cd %s && env PATH=%s/bin:%s %s sh %s/postinst 2>%s/err; echo "rc=$?"', W, W, getenv('PATH'),
		env || '', W, W), 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)/);
	return { rc: m ? int(m[1]) : -1, err: readfile(W + '/err') || '', rec: readfile(REC) || '' };
}
const WARN = 'the trusttunnel package is installed and conflicts with it';

let r = run();
ok('trusttunnel not installed: no warning, rpcd asked to be refreshed, success', r.rc == 0 && r.err == '' &&
	index(r.rec, 'logger') < 0 && r.rec == 'rpcd-refresh\nburrow running\n', r);
for (let c in [
	[ 'opkg', W + '/opkg/trusttunnel.control' ],
	[ 'apk', W + '/apk/trusttunnel.list' ],
	[ 'its init script', W + '/init.d/trusttunnel' ]
]) {
	writefile(c[1], '');
	r = run();
	ok(sprintf('trusttunnel installed (%s): warned on stderr and in the log, naming how to remove it', c[0]),
		r.rc == 0 && index(r.err, WARN) >= 0 && index(r.err, 'opkg remove trusttunnel') >= 0 &&
		index(r.err, 'apk del trusttunnel') >= 0 && index(r.rec, 'logger -t burrow-adguard') >= 0 &&
		index(r.rec, WARN) >= 0, r);
	ok(sprintf('trusttunnel installed (%s): the rest of the postinst runs, and the install does not fail', c[0]),
		r.rc == 0 && index(r.rec, 'rpcd-refresh\n') >= 0 && index(r.rec, 'rpcd reload') < 0, r);
	r = run('IPKG_INSTROOT=' + W + '/stage');
	ok(sprintf('trusttunnel installed (%s), into a staging root: nothing runs, nothing said', c[0]),
		r.rc == 0 && r.err == '' && r.rec == '', r);
	unlink(c[1]);
}
// A mark that is a dangling symlink is still there: warned.
for (let c in [
	[ 'opkg', W + '/opkg/trusttunnel.control' ],
	[ 'apk', W + '/apk/trusttunnel.list' ],
	[ 'its init script', W + '/init.d/trusttunnel' ]
]) {
	system(sprintf('ln -sf %s/nonexistent %s', W, c[1]));
	r = run();
	ok(sprintf('trusttunnel\'s mark a dangling symlink (%s): warned', c[0]), r.rc == 0 && index(r.err, WARN) >= 0 &&
		index(r.rec, WARN) >= 0, r);
	unlink(c[1]);
}
// All three marks at once: one warning, not one per mark.
{
	for (let f in [ W + '/opkg/trusttunnel.control', W + '/apk/trusttunnel.list', W + '/init.d/trusttunnel' ])
		writefile(f, '');
	r = run();
	ok('all three marks there: warned once on stderr and once in the log', r.rc == 0 &&
		length(split(r.err, WARN)) == 2 && length(split(r.rec, WARN)) == 2, r);
	for (let f in [ W + '/opkg/trusttunnel.control', W + '/apk/trusttunnel.list', W + '/init.d/trusttunnel' ])
		unlink(f);
}
// The marks are the ones the core's check reads (burrow.engine).
{
	let eng = readfile(HERE + '/../../../burrow/files/usr/share/ucode/burrow/engine.uc') || '';
	let m = match(eng, /const PACKAGE_MARKS = \[([^\]]*)\]/);
	let marks = m ? map(match(m[1], /'[^']*'/g) || [], (x) => replace(substr(x[0], 1, length(x[0]) - 2), '%s', 'trusttunnel')) : [];
	let shell = match(raw || '', /for f in ([^;]*); do/);
	ok('the postinst looks where the core looks', length(marks) == 3 && shell != null &&
		join(' ', marks) == trim(shell[1]), [ marks, shell ]);
}

system('rm -rf ' + W);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD POSTINST TESTS PASSED');
exit(fails ? 1 : 0);
