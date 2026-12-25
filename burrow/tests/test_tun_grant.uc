#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// /etc/init.d/burrow-tunnel at boot: the engine user's group gets the TUN
// device (it is 0600 root:root on devtmpfs after every boot, and the engine
// runs unprivileged), the publisher runs, then the core makes the TUNs of
// the process tunnels (burrow-tun boot). Only when the device is there
// and the group exists; nothing else changes. The script runs in a shell
// with its paths moved into a scratch directory and chgrp, chmod, logger,
// the publisher, the TUN helper and OpenWrt's add_group_and_user recorded (what the script
// does when the user is missing: test_lifecycle.uc, with the real helper).
// The passwd file has the engine user whenever the group file has its
// group.

'use strict';

import { writefile, readfile, mkdir, popen, symlink, unlink, chmod } from 'fs';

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

const T = getenv('BURROW_RUN_DIR') + '/tun-grant';
const INIT = sourcepath(0, true) + '/../files/etc/init.d/burrow-tunnel';
sh('rm -rf ' + T);
mkdir(T);
mkdir(T + '/bin');
for (let c in [ 'chgrp', 'chmod', 'logger' ]) {
	writefile(T + '/bin/' + c, '#!/bin/sh\necho "' + c + ' $*" >> "' + T + '/log"\n');
	chmod(T + '/bin/' + c, 0o755);
}
writefile(T + '/publish', '#!/bin/sh\necho "publish $*" >> "' + T + '/log"\n');
chmod(T + '/publish', 0o755);
writefile(T + '/source', '#!/bin/sh\necho "source $*" >> "' + T + '/log"\n[ ! -e "' + T + '/source-fails" ]\n');
chmod(T + '/source', 0o755);
writefile(T + '/tun-helper', '#!/bin/sh\necho "tun $*" >> "' + T + '/log"\n');
chmod(T + '/tun-helper', 0o755);
let script = readfile(INIT);
script = replace(script, '/dev/net/tun', T + '/tun');
script = replace(script, '/etc/group', T + '/group');
script = replace(script, '/etc/passwd', T + '/passwd');
script = replace(script, '/usr/lib/opkg/info/', T + '/opkg/');
script = replace(script, '/lib/apk/packages/', T + '/apk/');
script = replace(script, '/usr/libexec/burrow-publish', T + '/publish');
script = replace(script, '/usr/libexec/burrow-source', T + '/source');
script = replace(script, '/usr/libexec/burrow-tun', T + '/tun-helper');
writefile(T + '/burrow-tunnel', script);
ok('the init script names the device, the group file and the publisher', index(script, T + '/tun') >= 0 &&
	index(script, T + '/group') >= 0 && index(script, T + '/publish') >= 0);
ok('and no other system file', !length(filter(split(script, '\n'), (l) => !match(l, /^[ \t]*#/) && index(l, '/etc/') >= 0)));

function run() {
	unlink(T + '/log');
	sh('PATH=' + T + '/bin:$PATH sh -c \'add_group_and_user() { echo "add_group_and_user" >> "' + T + '/log"; }; . ' +
		T + '/burrow-tunnel; start_service\'');
	return readfile(T + '/log') || '';
}

for (let c in [
	[ 'the device and the group are there', 'char', 'root:x:0:\nburrowtun:x:427:\n', true ],
	[ 'no engine user\'s group', 'char', 'root:x:0:\n', false ],
	[ 'a group whose name only starts like it', 'char', 'root:x:0:\nburrowtun2:x:428:\n', false ],
	[ 'no TUN device', null, 'root:x:0:\nburrowtun:x:427:\n', false ],
	[ 'a regular file where the device should be', 'file', 'root:x:0:\nburrowtun:x:427:\n', false ]
]) {
	unlink(T + '/tun');
	if (c[1] == 'char')
		symlink('/dev/null', T + '/tun');
	else if (c[1] == 'file')
		writefile(T + '/tun', '');
	writefile(T + '/group', c[2]);
	writefile(T + '/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		(match(c[2], /\nburrowtun:/) ? 'burrowtun:x:427:427:burrowtun:/var/run/burrowtun:/bin/false\n' : ''));
	let log = run();
	if (c[3])
		ok(c[0] + ': the user and the group are there: nothing is added, nothing logged',
			index(log, 'add_group_and_user') < 0 && index(log, 'logger') < 0, log);
	if (c[3])
		ok(c[0] + ': the group gets the device, 0660', index(log, 'chgrp burrowtun ' + T + '/tun\n') >= 0 &&
			index(log, 'chmod 0660 ' + T + '/tun\n') >= 0, log);
	else
		ok(c[0] + ': the device is left alone', index(log, 'chgrp') < 0 && index(log, 'chmod') < 0, log);
	ok(c[0] + ': the source address rules are loaded at boot', index(log, 'source boot\n') >= 0, log);
	ok(c[0] + ': the publisher runs at boot', index(log, 'publish boot\n') >= 0, log);
	ok(c[0] + ': then the core makes the TUNs', index(log, 'tun boot\n') > index(log, 'publish boot\n'), log);
}

writefile(T + '/source-fails', '');
{
	let log = run();
	ok('source address rules that do not load are said, and keep nothing else', match(log, /logger -t burrow the source address/) != null &&
		index(log, 'publish boot\n') >= 0, log);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL TUN GRANT TESTS PASSED');
exit(fails ? 1 : 0);
