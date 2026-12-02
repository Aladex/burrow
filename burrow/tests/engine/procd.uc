// SPDX-License-Identifier: MIT
// A stand-in for procd's `service` object, as `ubus call service ...` uses
// it, for tests/engine/run.sh: the publisher sets the engines service and
// this starts and ends real processes, as procd would, under the user the
// payload names (setpriv), with the environment it gives. Its state is a
// file. EMU_AS_UID, when set, starts every process under that uid instead
// (a procd that cannot resolve the user starts it as root).
//
//   ucode -S procd.uc call service list '{"name":"burrow-engines"}'
//   ucode -S procd.uc call service set '<payload>'
//   ucode -S procd.uc call service delete '{"name":"burrow-engines"}'

'use strict';

import { readfile, writefile, popen } from 'fs';

const STATE = getenv('EMU_STATE') || '/tmp/procd-emu.json';

function load() {
	let raw = readfile(STATE);
	return raw ? json(raw) : {};
}
function save(st) {
	writefile(STATE, sprintf('%J', st));
}
function alive(pid) {
	let s = readfile('/proc/' + pid + '/stat');
	if (s == null)
		return false;
	let f = split(trim(substr(s, rindex(s, ')') + 1)), ' ');
	return f[0] != 'Z';
}
function sh(cmd) {
	let p = popen(cmd, 'r');
	let o = p.read('all');
	p.close();
	return trim(o);
}
function quote(s) {
	return "'" + replace(s, "'", "'\\''") + "'";
}
function uid_of(user) {
	for (let line in split(readfile('/etc/passwd') || '', '\n')) {
		let f = split(line, ':');
		if (f[0] == user)
			return [ f[2], f[3] ];
	}
	return null;
}
function end(pid) {
	system('kill -TERM ' + pid + ' 2>/dev/null');
	for (let i = 0; i < 20 && alive(pid); i++)
		system('/bin/sleep 0.05');
	if (alive(pid))
		system('kill -KILL ' + pid + ' 2>/dev/null');
}

let a = ARGV;
if (a[0] != 'call' || a[1] != 'service')
	exit(1);
let st = load();
if (a[2] == 'list') {
	let inst = {};
	for (let k, v in st)
		inst[k] = { running: alive(v.pid), pid: v.pid, command: v.command, respawn: {} };
	printf('%J\n', length(keys(inst)) ? { 'burrow-engines': { instances: inst } } : {});
	exit(0);
}
if (a[2] == 'delete') {
	for (let k, v in st)
		end(v.pid);
	save({});
	printf('{}\n');
	exit(0);
}
if (a[2] != 'set')
	exit(1);
let p = json(a[3]);
let want = p.instances || {};
for (let k, v in st)
	if (want[k] == null || sprintf('%J', want[k].command) != sprintf('%J', v.command)) {
		end(v.pid);
		delete st[k];
	}
for (let k, i in want) {
	if (st[k] != null && alive(st[k].pid))
		continue;
	let ids = (getenv('EMU_AS_UID') != null) ? [ getenv('EMU_AS_UID'), getenv('EMU_AS_UID') ] : uid_of(i.user);
	if (ids == null)
		exit(1);
	let env = join(' ', map(keys(i.env || {}), (n) => n + '=' + quote(i.env[n])));
	let cmd = join(' ', map(i.command, quote));
	let pid = sh(sprintf('setpriv --reuid %s --regid %s --clear-groups env %s %s </dev/null >/dev/null 2>&1 & echo $!',
		ids[0], ids[1], env, cmd));
	st[k] = { pid: int(pid), command: i.command };
}
save(st);
printf('{}\n');
exit(0);
