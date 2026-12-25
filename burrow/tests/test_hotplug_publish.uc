#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The interface hotplug hook (/etc/hotplug.d/iface/95-burrow) runs the
// guard publication of process tunnels on ifup, ifupdate and ifdown, and
// nothing on other events; on a router without process tunnels that
// publication runs no nft command and asks nothing of procd. On ifup and
// ifupdate of an interface the configuration marks as a process tunnel's
// it has the core put the TUN's address, rule and route back (burrow-tun
// ensure), which netifd clears when it takes the device over. On both of a
// WireGuard tunnel of burrow's it has the source address rules looked after
// (burrow-source update). The hook runs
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
writefile(T + '/tun', '#!/bin/sh\necho "tun $*" >> "' + T + '/tuns"\n');
chmod(T + '/tun', 0o755);
// `uci get` answered from T/marks: the interfaces marked as process tunnels'.
writefile(T + '/bin/uci', '#!/bin/sh\n[ "$1" = -q ] && shift\n[ "$1" = get ] || exit 1\n' +
	'case "$2" in network.*.burrow_tunnel) i=${2#network.}; i=${i%.burrow_tunnel}; ' +
	'grep -qx "$i" "' + T + '/marks" 2>/dev/null && { echo process; exit 0; } ;;\n' +
	'network.pv_wg.vpn_type) echo burrow; exit 0 ;; network.wg0.vpn_type) echo other; exit 0 ;; esac\nexit 1\n');
chmod(T + '/bin/uci', 0o755);
writefile(T + '/marks', 'pv_main\n');
writefile(T + '/source', '#!/bin/sh\necho "source $*" >> "' + T + '/sources"\n');
chmod(T + '/source', 0o755);
let hook = readfile(FILES + '/etc/hotplug.d/iface/95-burrow');
hook = replace(hook, '/usr/libexec/burrow-publish', T + '/publish');
hook = replace(hook, '/usr/bin/burrow-uplink', T + '/uplink');
hook = replace(hook, '/usr/libexec/burrow-tun', T + '/tun');
hook = replace(hook, /\/usr\/libexec\/burrow-source/g, T + '/source');
writefile(T + '/95-burrow', hook);
ok('the hook names the publication and the reconcile', index(hook, T + '/publish update') >= 0 &&
	index(hook, T + '/uplink') >= 0);

function fire(action, iface) {
	for (let f in [ 'done', 'calls', 'uplinks', 'publish.out', 'tuns', 'sources' ])
		unlink(T + '/' + f);
	sh('PATH=' + T + '/bin:$PATH ACTION=' + action + ' INTERFACE=' + (iface || 'lan') + ' sh ' + T + '/95-burrow');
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
	system('/bin/sleep 0.2');
	ok(a + ': an interface that is no process tunnel\'s: the core\'s TUN is not asked for', readfile(T + '/tuns') == null,
		readfile(T + '/tuns'));
}
for (let a in [ 'ifup', 'ifupdate' ]) {
	fire(a, 'pv_main');
	for (let i = 0; i < 100 && readfile(T + '/tuns') == null; i++)
		system('/bin/sleep 0.05');
	ok(a + ' of a process tunnel\'s interface: the core puts its TUN\'s address, rule and route back',
		trim(readfile(T + '/tuns') || '') == 'tun ensure pv_main', readfile(T + '/tuns'));
}
for (let a in [ 'ifup', 'ifupdate' ]) {
	fire(a, 'pv_wg');
	for (let i = 0; i < 100 && readfile(T + '/sources') == null; i++)
		system('/bin/sleep 0.05');
	ok(a + ' of a WireGuard tunnel: the source address rules are looked after',
		trim(readfile(T + '/sources') || '') == 'source update', readfile(T + '/sources'));
}
for (let i in [ 'pv_main', 'wg0', 'lan' ]) {
	fire('ifup', i);
	system('/bin/sleep 0.2');
	ok('ifup of ' + i + ': not', readfile(T + '/sources') == null, readfile(T + '/sources'));
}
fire('ifdown', 'pv_main');
system('/bin/sleep 0.2');
ok('ifdown of it: nothing put back', readfile(T + '/tuns') == null, readfile(T + '/tuns'));
ok('and nothing of it is written', stat(T + '/tunnel') == null, sh('ls -la ' + T + '/tunnel'));
for (let a in [ 'iflink', 'ifupdate-addr', '' ]) {
	fire(a);
	system('/bin/sleep 0.2');
	ok('event "' + a + '": no publication', readfile(T + '/done') == null, readfile(T + '/done'));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL HOTPLUG PUBLISH TESTS PASSED');
exit(fails ? 1 : 0);
