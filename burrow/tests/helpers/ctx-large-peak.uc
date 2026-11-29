// SPDX-License-Identifier: MIT
// Peak memory of burrow.ctx http() in large mode, measured in a child process
// so the number is this process's own VmHWM (test_ctx.uc runs it).
//
// The property: large mode hands the body over raw and never parses it. The
// provider then walks it one record at a time; a ctx that parsed the body
// first would bring back the peak of a whole parse (about 14 times the body
// for a large server list) before the provider could avoid it.
//
//   -D mode=generate   write a large JSON response for tests/stubs/curl:
//                      many small objects, the shape that makes a whole parse
//                      expensive
//   -D mode=large      fetch it through ctx.http({ large: true })
//   -D mode=parse      the same, then json() the body: the control, which
//                      shows the measurement can tell the two apart
//
// Output: "body_bytes N" and "hwm_kB N".

'use strict';

import { readfile, writefile } from 'fs';

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const mode = global.mode || 'large';

function hwm() {
	let m = match(readfile('/proc/self/status') || '', /VmHWM:\s*(\d+) kB/);
	return m ? int(m[1]) : -1;
}

if (mode == 'generate') {
	let n = int(global.n || 120000);
	let parts = [];
	for (let i = 0; i < n; i++)
		push(parts, sprintf('{"Name":"XX#%d","Load":%d,"Tags":["a","b"],"Score":%d.5}', i, i % 100, i % 7));
	let body = '{"Records":[' + join(',', parts) + '],"Code":1000}';
	parts = null;
	writefile(RUN + '/curl-response', '200\n' + body);
	printf('generated %d bytes\n', length(body));
	exit(0);
}

const CTX = require('burrow.ctx');
let ctx = CTX.make({ provider: 'peak', instance: null, options: {}, sink: function() {} });
let res = ctx.http({ url: 'https://peak.invalid/records', large: true });
if (res.status != 200)
	die(sprintf('fetch failed: %J\n', res.error));
let parsed = (mode == 'parse') ? json(res.body) : null;
printf('json_null %s\n', (res.json == null) ? 'yes' : 'no');
printf('parsed %s\n', (parsed != null) ? 'yes' : 'no');
printf('body_bytes %d\n', length(res.body));
printf('hwm_kB %d\n', hwm());
