// SPDX-License-Identifier: MIT
// A job's first steps as a uloop.task child takes them (burrow-service
// run_task), in a child process test_service.uc starts with standard error
// closed, the way the ucode of OpenWrt 24.10 and 25.12 starts a task child, or
// on /dev/null, the way later ones do. The log is sent to `log`, then a file
// is written while the job and a provider's context log, the job warns and
// runs a command that complains.
//
//   -D log=<file> -D file=<file>   prints "log_to <bool>"

'use strict';

import { open } from 'fs';
const _common = require('burrow.common');
const CTX = require('burrow.ctx');

printf('log_to %J\n', _common.log_to(global.log));
let fh = open(global.file, 'w');
_common.log('a line of the job');
CTX.make({ provider: 'taskprov', instance: null, options: {}, state_dir: global.file + '.state' })
	.log('a line of a provider');
warn('a stray line on standard error\n');
system([ 'sh', '-c', 'echo a command complains >&2' ]);
fh.write('{"state":"ok"}\n');
fh.close();
