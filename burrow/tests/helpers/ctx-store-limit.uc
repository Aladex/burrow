// SPDX-License-Identifier: MIT
// A secret-store write that cannot complete, in a child process that
// test_ctx.uc starts with a file-size limit (and SIGXFSZ ignored, so the
// write fails instead of killing the process). The store must report the
// failure and leave the previous file exactly as it was.
//
//   -D dir=<state dir>   prints "set_result true|false"

'use strict';

const CTX = require('burrow.ctx');
let ctx = CTX.make({ provider: 'limited', instance: null, options: {}, state_dir: global.dir,
	sink: function() {} });
// Over the 1 KiB limit the test sets, but under stdio's 4 KiB buffer: the
// buffered write reports every byte taken, and only the flush finds out
// that they cannot land. A check of the write count alone would miss it.
let big = '';
for (let i = 0; i < 2500; i++)
	big += 'x';
printf('set_result %J\n', ctx.secrets.set('blob', big));
