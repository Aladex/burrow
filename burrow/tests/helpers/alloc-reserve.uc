// SPDX-License-Identifier: MIT
// A second (and third) process for test_alloc.uc: reserves a tunnel address
// for one instance once the test lifts a barrier, so that several processes
// allocate at the same moment. The kernel's view is empty, so only the store
// decides.
//
//   -D inst=<instance> -D barrier=<path>
//       writes <path>.<instance> once it is ready, waits for <path>, then
//       reserves, writes the answer as JSON to <path>.<instance>.out and
//       stays alive until <path>.done exists

'use strict';

import { writefile, stat } from 'fs';
import { cursor } from 'uci';
const AL = require('burrow.alloc');

global.MOCK_UCI = { burrow: {
	a: { '.type': 'instance', interface: 'pv_a' },
	b: { '.type': 'instance', interface: 'pv_b' },
	c: { '.type': 'instance', interface: 'pv_c' }
}, network: {} };
AL.io.read_kernel = function() { return { addrs: [], routes: [] }; };

writefile(global.barrier + '.' + global.inst, 'ready');
for (let i = 0; i < 3000 && !stat(global.barrier); i++)
	system('sleep 0.005');
writefile(global.barrier + '.' + global.inst + '.out', sprintf('%J', AL.reserve(cursor(), global.inst)));
// Alive, and so the owner of the reservation, until the test has them all.
for (let i = 0; i < 3000 && !stat(global.barrier + '.done'); i++)
	system('sleep 0.005');
