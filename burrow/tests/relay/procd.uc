// SPDX-License-Identifier: MIT
// A stand-in for procd's `service` object, as burrow.relay uses it through
// `ubus call service add|list|delete`, for tests/relay/run.sh. It starts real
// processes under the user the payload names, with that user's groups and no
// capability, and ends them with TERM and, after term_timeout, KILL; the
// caller does not wait for that, and an instance is listed until its process
// has gone. It starts nothing again by itself: the test says when
// (`respawn`). EMU_AS_ROOT starts everything as root.
//
//   ucode -S procd.uc [-t N] call service METHOD JSON
//   ucode -S procd.uc respawn NAME

'use strict';

import { readfile, writefile, popen, unlink } from 'fs';

const SERVICE = 'burrow-relays', STATE = '/tmp/procd.json';

function load() {
	return json(readfile(STATE) || '{}');
}
function save(st) {
	writefile(STATE, sprintf('%J', st));
}
function alive(pid) {
	let s = readfile('/proc/' + pid + '/stat');
	return s != null && split(trim(substr(s, rindex(s, ')') + 1)), ' ')[0] != 'Z';
}
function quote(s) {
	return "'" + replace(s, "'", "'\\''") + "'";
}
function start(name, i) {
	let code = '/tmp/procd.' + name + '.code', who = '';
	unlink(code);
	if (getenv('EMU_AS_ROOT') == null)
		who = sprintf('setpriv --reuid %s --regid %s --init-groups %s ', i.user, i.user, i.no_new_privs ? '--no-new-privs' : '');
	let p = popen(sprintf('( %s%s </dev/null >>/tmp/relay.log 2>&1 & echo $!; exec >&-; wait $!; echo $? > %s ) &',
		who, join(' ', map(i.command, quote)), code), 'r');
	i.pid = int(trim(p.read('line')));
	p.close();
}

let a = ARGV;
if (a[0] == '-t')
	a = slice(a, 2);
let st = load();
if (a[0] == 'respawn') {
	start(a[1], st[a[1]]);
	save(st);
	exit(0);
}
if (a[0] != 'call' || a[1] != 'service')
	exit(1);
let arg = json(a[3]);
if (arg.name != SERVICE)
	exit(1);
for (let n, i in st)
	if (i.halt && !alive(i.pid))
		delete st[n];
if (a[2] == 'list') {
	let out = {};
	for (let n, i in st) {
		let up = alive(i.pid);
		out[n] = { running: up, command: i.command, user: i.user, term_timeout: i.term_timeout,
			respawn: { threshold: 60, timeout: 5, retry: 3 }, ...(up ? { pid: i.pid } : {}) };
		let code = readfile('/tmp/procd.' + n + '.code');
		if (!up && code != null)
			out[n].exit_code = int(code);
	}
	printf('%J\n', length(keys(out)) ? { [SERVICE]: { instances: out } } : {});
} else if (a[2] == 'add') {
	for (let n, i in arg.instances) {
		start(n, i);
		st[n] = i;
	}
	printf('{}\n');
} else if (a[2] == 'delete') {
	if (arg.instance != null && st[arg.instance] == null)
		exit(4);
	for (let n in (arg.instance != null) ? [ arg.instance ] : keys(st)) {
		let i = st[n];
		if (alive(i.pid)) {
			i.halt = true;
			system(sprintf('kill -TERM %d; ( /bin/sleep %d; kill -KILL %d ) >/dev/null 2>&1 &', i.pid, i.term_timeout, i.pid));
		} else {
			delete st[n];
		}
	}
	printf('{}\n');
} else {
	exit(1);
}
save(st);
exit(0);
