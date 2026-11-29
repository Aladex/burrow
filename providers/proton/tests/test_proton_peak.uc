#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Proton server-list refresh must stay far below the peak of a whole
// parse of its ~13 MB body, end to end: read, the provider's incremental
// walk, the core's validation and document build, and the cache write.
// Measured before the walk existed: ~14x the body size (200-213 MB peak for a
// 14.5 MB body, dev build and router alike). 6x catches a regression to the
// whole parse with room for allocator differences. Runs in a CHILD process so
// the number is the child's own VmHWM, not this suite's. The fleet carries the
// real response shape (\uXXXX city escapes, root fields after the array), and
// the walk mode is pinned too: a walk that gives up on live-shaped data and
// silently parses the whole body again is the regression this exists for.

'use strict';

import { popen, unlink } from 'fs';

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
let measure = HERE + '/helpers/measure_peak.uc';
let lflags = (getenv('PVT_UCODE_L') || '') + " -L '" + HERE + "/../files/usr/share/ucode/*.uc'";
let fleetfile = RUN + '/peak_fleet.json';
let gen = popen(sprintf('%s %s -D mode=generate -D fleet=%s -S %s 2>&1', ucode, lflags, fleetfile, measure), 'r');
let gout = gen ? gen.read('all') : '';
let gcode = gen ? gen.close() : -1;
ok('fleet generation runs', gcode == 0 && index(gout, 'generated 18000') >= 0, gout);

let mp = popen(sprintf('%s %s -D mode=measure -D fleet=%s -S %s 2>&1', ucode, lflags, fleetfile, measure), 'r');
let mout = mp ? mp.read('all') : '';
let mcode = mp ? mp.close() : -1;
ok('peak measurement runs', mcode == 0 && index(mout, 'gateways 19800') >= 0, mout);
ok('the walk handled the live-shaped fleet (no whole-body fallback)', index(mout, 'mode walk\n') >= 0);
ok('every generated server passes the contract', index(mout, 'servers 18000 dropped 0 ') >= 0);
let bytes = match(mout, /input_bytes (\d+)/);
let hwm = match(mout, /stage after_serialize rss_kB \d+ hwm_kB (\d+)/);
ok('measurement reports input size and peak', bytes != null && hwm != null);
if (bytes && hwm)
	ok(sprintf('peak stays under 6x the body (got %.2fx)', int(hwm[1]) * 1024.0 / int(bytes[1])),
		int(hwm[1]) * 1024 <= 6 * int(bytes[1]), mout);
unlink(fleetfile);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON PEAK TESTS PASSED');
exit(fails ? 1 : 0);
