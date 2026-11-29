// SPDX-License-Identifier: MIT
// Inputs larger than any pipe buffer through burrow.ctx, in a child process
// that test_ctx.uc runs under `timeout`: if the input were written into a
// pipe before its reader started, this process would block for good, and the
// timeout turns that into a failure instead of a hung suite.
//
//   -D mode=exec   `openssl dgst -sha512 -binary` over -D bytes=N of stdin;
//                  prints "exec_code N" and "exec_digest <base64>"
//   -D mode=http   a POST whose JSON body is about N bytes, through
//                  tests/stubs/curl; prints "http_status N" and "body_bytes N"

'use strict';

import { readfile } from 'fs';

const CTX = require('burrow.ctx');
const n = int(global.bytes || 131072);
let ctx = CTX.make({ provider: 'bigin', instance: null, options: {}, sink: function() {} });

let data = '';
for (let i = 0; length(data) < n; i++)
	data += sprintf('%08d', i);
data = substr(data, 0, n);

if (global.mode == 'exec') {
	let r = ctx.exec([ 'openssl', 'dgst', '-sha512', '-binary' ], data);
	printf('exec_code %d\n', r.code);
	printf('exec_digest %s\n', b64enc(r.stdout || ''));
} else {
	let r = ctx.http({ method: 'POST', url: 'https://api.example.invalid/big', body: { blob: data } });
	printf('http_status %d\n', r.status);
	printf('body_bytes %d\n', length(readfile((getenv('BURROW_RUN_DIR') || '/tmp') + '/curl-body') || ''));
}
