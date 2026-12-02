#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The interface hotplug hook (/etc/hotplug.d/iface/95-burrow) runs the
// guard publication of process tunnels on ifup, ifupdate and ifdown, and
// nothing on other events; on a router without process tunnels that
// publication runs no nft command and asks nothing of procd. The hook runs
// in a shell with its paths moved into a scratch directory; the publication
// is the real burrow-publish, with nft and ubus recorded.

'use strict';

import { writefile, readfile, mkdir, popen, chmod, unlink, stat } from 'fs';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}

const T = getenv('BURROW_RUN_DIR') + '/hotplug-publish';
const FILES = sourcepath(0, true) + '/../files';
sh('rm -rf ' + T);
mkdir(T);
mkdir(T + '/bin');
for (let c in [ 'nft', 'ubus' ]) {
	writefile(T + '/bin/' + c, '#!/bin/sh\necho "' + c + ' $*" >> "' + T + '/calls"\nexit 1\n');
	chmod(T + '/bin/' + c, 0o755);
}
// The publication: the real burrow-publish, under the suite's ucode, its
// run directory relocated; it says when it is done.
writefile(T + '/publish', '#!/bin/sh\nBURROW_TUNNEL_DIR="' + T + '/tunnel" ' + getenv('UCODE') + ' ' +
	getenv('PVT_UCODE_L') + ' -S "' + FILES + '/usr/libexec/burrow-publish" "$@" >> "' + T + '/publish.out" 2>&1\n' +
	'echo "publish $* rc=$?" >> "' + T + '/done"\n');
chmod(T + '/publish', 0o755);
writefile(T + '/uplink', '#!/bin/sh\necho uplink >> "' + T + '/uplinks"\n');
chmod(T + '/uplink', 0o755);
let hook = readfile(FILES + '/etc/hotplug.d/iface/95-burrow');
hook = replace(hook, '/usr/libexec/burrow-publish', T + '/publish');
hook = replace(hook, '/usr/bin/burrow-uplink', T + '/uplink');
writefile(T + '/95-burrow', hook);
ok('the hook names the publication and the reconcile', index(hook, T + '/publish update') >= 0 &&
	index(hook, T + '/uplink') >= 0);

function fire(action) {
	for (let f in [ 'done', 'calls', 'uplinks', 'publish.out' ])
		unlink(T + '/' + f);
	sh('PATH=' + T + '/bin:$PATH ACTION=' + action + ' INTERFACE=lan sh ' + T + '/95-burrow');
	// Both run detached: wait for them (bounded).
	for (let i = 0; i < 100 && (readfile(T + '/done') == null || readfile(T + '/uplinks') == null); i++)
		system('/bin/sleep 0.05');
}

for (let a in [ 'ifup', 'ifupdate', 'ifdown' ]) {
	fire(a);
	let done = readfile(T + '/done') || '';
	ok(a + ': the guard publication runs, and succeeds', index(done, 'publish update rc=0') >= 0,
		[ done, readfile(T + '/publish.out') ]);
	ok(a + ': on a router without process tunnels it runs no nft command and asks nothing of procd',
		readfile(T + '/calls') == null, readfile(T + '/calls'));
	ok(a + ': and the endpoint reconcile runs as before', readfile(T + '/uplinks') != null);
}
ok('and nothing of it is written', stat(T + '/tunnel') == null, sh('ls -la ' + T + '/tunnel'));
for (let a in [ 'iflink', 'ifupdate-addr', '' ]) {
	fire(a);
	system('/bin/sleep 0.2');
	ok('event "' + a + '": no publication', readfile(T + '/done') == null, readfile(T + '/done'));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL HOTPLUG PUBLISH TESTS PASSED');
exit(fails ? 1 : 0);
