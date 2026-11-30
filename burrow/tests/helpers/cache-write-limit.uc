// SPDX-License-Identifier: MIT
// A server-list write that cannot complete, in a child process that
// test_writes.uc starts with a file-size limit (and SIGXFSZ ignored, so the
// write fails instead of killing the process). The cache must report the
// failure and keep the previous list exactly as it was.
//
// The list is a little over the 1 KiB limit but under stdio's 4 KiB buffer:
// every buffered write reports all its bytes taken, and only the close finds
// out that they cannot land.
//
//   -D path=<cache file>   prints "write_result true|false"

'use strict';

const CACHE = require('burrow.cache');
let cities = [];
for (let i = 0; i < 12; i++)
	push(cities, { code: sprintf('c%02d', i), name: sprintf('City number %d', i),
		relays: [ { id: sprintf('relay-%02d', i), host: sprintf('relay-%02d.example.net', i) } ] });
let doc = { countries: [ { code: 'nl', name: 'Netherlands', cities: cities } ],
	stats: { countries: 1, cities: 12, gateways: 12 } };
printf('write_result %J\n', CACHE.write_cache(doc, global.path));
