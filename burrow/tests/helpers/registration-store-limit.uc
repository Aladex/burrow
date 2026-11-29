// SPDX-License-Identifier: MIT
// A registration-store write that cannot complete, in a child process that
// test_instance.uc starts with a file-size limit (and SIGXFSZ ignored, so the
// write fails instead of killing the process). The store must report the
// failure and keep the previous file exactly as it was.
//
// The record is a little over the 1 KiB limit but under stdio's 4 KiB
// buffer: the buffered write reports every byte taken, and only the flush
// finds out that they cannot land.
//
// Prints "record_result true|false".

'use strict';

const R = require('burrow.registration');
let addrs = [];
for (let i = 0; i < 60; i++)
	push(addrs, sprintf('10.70.%d.2/32', i));
printf('record_result %J\n', R.record('big', 'local', { addresses: addrs, id: 'big-1' }, null));
