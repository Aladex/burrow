#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The readers of a published Proton list must not hold the list decoded
// whole. A whole decode of the ~7 MB list peaked at about 156 MiB, and every
// process that selected a server, planned a rotation or answered the picker
// did one: with several instances rotating, the router ran out of memory.
// The list is now walked a country at a time (burrow.cachefile), so a reader
// holds the largest country plus what it keeps.
//
// The bound: a reader's peak above its own starting point stays under twice
// the list's size on disk. A whole decode costs about ten times that, so the
// bound catches a reader that decodes the list whole again, with room for
// allocator differences. Each reader runs in a CHILD process, so the number
// is its own VmHWM, not this suite's.

'use strict';

import { popen, unlink, stat } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';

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

let ucode = getenv('UCODE') || 'ucode';
let lflags = (getenv('PVT_UCODE_L') || '') + " -L '" + HERE + "/../files/usr/share/ucode/*.uc'";
let fleet = RUN + '/reader_fleet.json';
let list = RUN + '/reader_list.json';
function run(args, script) {
	let p = popen(sprintf('%s %s %s -S %s 2>&1', ucode, lflags, args, script), 'r');
	let out = p ? p.read('all') : '';
	let code = p ? p.close() : -1;
	return { out: out, code: code };
}

let g = run(sprintf('-D mode=generate -D fleet=%s', fleet), HERE + '/helpers/measure_peak.uc');
ok('fleet generation runs', g.code == 0 && index(g.out, 'generated 18000') >= 0, g.out);
let b = run(sprintf('-D mode=measure -D fleet=%s -D keep=%s', fleet, list), HERE + '/helpers/measure_peak.uc');
unlink(fleet);
let size = (stat(list) || {}).size || 0;
ok('the list is published', b.code == 0 && size > 5000000, b.out);

let want = { select: 4, plan: 32, country: 4, pin: 1, locations: 30, servers: 450, head: 1 };
for (let mode in [ 'select', 'plan', 'country', 'pin', 'locations', 'servers', 'head' ]) {
	let r = run(sprintf('-D mode=%s -D list=%s', mode, list), HERE + '/helpers/measure_reader.uc');
	let m = match(r.out, /hwm_kB (\d+) base_kB (\d+) result (-?\d+)/);
	ok(mode + ': the reader runs and finds what it looks for', r.code == 0 && m && int(m[3]) == want[mode], r.out);
	if (m) {
		let grew = (int(m[1]) - int(m[2])) * 1024;
		ok(sprintf('%s: its peak grows by %.1f MB, under twice the %.1f MB list', mode, grew / 1e6, size / 1e6),
			grew < 2 * size, r.out);
	}
}
// For the record: the whole document, decoded, which no production reader
// does any more.
let w = run(sprintf('-D mode=whole -D list=%s', list), HERE + '/helpers/measure_reader.uc');
let wm = match(w.out, /hwm_kB (\d+) base_kB (\d+)/);
if (wm)
	printf('info whole decode grows by %.1f MB\n', (int(wm[1]) - int(wm[2])) * 1024 / 1e6);
unlink(list);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON READER TESTS PASSED');
exit(fails ? 1 : 0);
