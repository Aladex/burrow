#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The readers of a published Proton list must not hold the list decoded
// whole. A whole decode of the ~7 MB list peaked at about 156 MiB, and every
// process that selected a server, planned a rotation or answered the picker
// did one: with several instances rotating, the router ran out of memory.
// The list is now walked a line at a time, and a line carries at most
// burrow.cachefile LINE_SERVERS servers, whatever the fleet's shape.
//
// The fleet is shaped like the live one: 90 countries, the US with about
// 3,000 logicals and one city of 900, a long tail of small countries. Each
// reader works on the largest country, the US, and has a budget: how much
// its process may grow above where it started. A reader that parses a whole
// country again (25 MB here) or the whole list (70 MB) breaks it. Each reader
// runs in a CHILD process, so the number is its own VmHWM, not this suite's.
// The numbers are from a synthetic fleet on the build host, not a router.

'use strict';

import { popen, unlink, stat, readfile } from 'fs';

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

function eq(label, got, want) {
	ok(label, got == want, sprintf('got %J, want %J', got, want));
}

let ucode = getenv('UCODE') || 'ucode';
let lflags = (getenv('PVT_UCODE_L') || '') + " -L '" + HERE + "/../files/usr/share/ucode/*.uc'";
let fleet = RUN + '/reader_fleet.json';
function run(args, script) {
	let p = popen(sprintf('%s %s %s -S %s 2>&1', ucode, lflags, args, script), 'r');
	let out = p ? p.read('all') : '';
	let code = p ? p.close() : -1;
	return { out: out, code: code };
}

let g = run(sprintf('-D mode=generate -D shape=skewed -D fleet=%s', fleet), HERE + '/helpers/measure_peak.uc');
ok('fleet generation runs', g.code == 0 && index(g.out, 'generated 18000') >= 0, g.out);
// rpcd reads the list where an instance of the provider finds it.
let dir = RUN + '/reader_lists';
system([ 'mkdir', '-p', dir ]);
let list = dir + '/burrow_servers_proton.json';
let b = run(sprintf('-D mode=measure -D fleet=%s -D keep=%s', fleet, list), HERE + '/helpers/measure_peak.uc');
unlink(fleet);
let size = (stat(list) || {}).size || 0;
ok('the list is published', b.code == 0 && size > 5000000, b.out);

// mode: [ budget in MB, what it must find ]
let budget = {
	select: [ 3, 4 ], plan: [ 3, 32 ], country: [ 3, 4 ], pin: [ 3, 1 ], entry: [ 3, 1 ], head: [ 1, 1 ],
	locations: [ 6, 90 ],
	rpc_page: [ 8, null ],
	rpc_whole: [ 12, 1 ]
};
for (let mode in [ 'select', 'plan', 'country', 'pin', 'entry', 'head', 'locations', 'rpc_page', 'rpc_whole' ]) {
	let r = run(sprintf('-D mode=%s -D list=%s -D cc=us -D pin=US#909 -D rpcd=%s', mode, list, RPCD),
		HERE + '/helpers/measure_reader.uc');
	let m = match(r.out, /hwm_kB (\d+) base_kB (\d+) result (-?\d+)/);
	let want = budget[mode][1];
	ok(mode + ': the reader runs and finds what it looks for', r.code == 0 && m &&
		(want == null ? int(m[3]) > 0 : int(m[3]) == want), r.out);
	if (m) {
		let grew = (int(m[1]) - int(m[2])) * 1024;
		ok(sprintf('%s: its peak grows by %.1f MB, within %d MB', mode, grew / 1e6, budget[mode][0]),
			grew <= budget[mode][0] * 1e6, r.out);
	}
	if (mode == 'rpc_page')
		ok('rpc_page: it counts every server of the 90 countries, keeping one page',
			match(r.out, /total (\d+)/) && int(match(r.out, /total (\d+)/)[1]) > 10000, r.out);
}

// Eight consumers at once, each keeping its plan of 32 US servers as a
// rotation does while it connects: each process stays within its budget
// after its walk, and none is refused (the reader slots let them through in
// turn).
let logs = [];
for (let i = 0; i < 8; i++) {
	push(logs, RUN + '/reader_c' + i + '.log');
	system([ 'sh', '-c', sprintf('(%s %s -D mode=plan -D list=%s -D cc=us -D hold=3000 -S %s > %s 2>&1 &)', ucode,
		lflags, list, HERE + '/helpers/measure_reader.uc', logs[-1]) ]);
}
let rss = [];
for (let t = 0; t < 600 && length(rss) < 8; t++) {
	sleep(100);
	rss = [];
	for (let l in logs) {
		let m = match(readfile(l) || '', /rss_kB (\d+) kept 32/);
		let b0 = match(readfile(l) || '', /base_kB (\d+)/);
		if (m && b0)
			push(rss, (int(m[1]) - int(b0[1])) * 1024);
	}
}
eq('all eight consumers finished with their plan', length(rss), 8);
let worst = 0;
for (let n in rss)
	if (n > worst)
		worst = n;
ok(sprintf('each keeps at most %.1f MB above its start after the walk, within 3 MB', worst / 1e6), worst <= 3e6);
for (let l in logs)
	unlink(l);

// For the record: the whole document, decoded, which no production reader
// does any more.
let w = run(sprintf('-D mode=whole -D list=%s', list), HERE + '/helpers/measure_reader.uc');
let wm = match(w.out, /hwm_kB (\d+) base_kB (\d+)/);
if (wm)
	printf('info whole decode grows by %.1f MB\n', (int(wm[1]) - int(wm[2])) * 1024 / 1e6);
system([ 'rm', '-rf', dir ]);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON READER TESTS PASSED');
exit(fails ? 1 : 0);
