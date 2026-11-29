// SPDX-License-Identifier: MIT
// What publishing a server list costs in memory, measured in a child process
// so the numbers are this process's own VmHWM (test_cache.uc runs it).
//
// The fleet is generated here, brand-free, at the size of a large provider's
// list: 18000 servers, one or two endpoints and an alias each. It is built
// into a cache document (burrow.cache build_document), then published:
//   -D mode=stream   through write_cache() itself
//   -D mode=whole    the control: one sprintf() of the whole document, then
//                    the same atomic write — what write_cache() must never
//                    go back to, since that second full copy of the list is
//                    what pushed a refresh past what small routers have
// Output: "cache_bytes N", "hwm_build_kB N", "hwm_write_kB N".

'use strict';

import { readfile, stat, unlink } from 'fs';
const _cache = require('burrow.cache');
const _common = require('burrow.common');

const N = int(global.n || 18000);
const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
const CC = [ 'aa', 'bb', 'cc', 'dd', 'ee', 'ff', 'gg', 'hh', 'ii', 'jj', 'kk', 'll', 'mm', 'nn', 'oo',
	'pp', 'qq', 'rr', 'ss', 'tt', 'uu', 'vv', 'ww', 'xx', 'yy', 'zz', 'ab', 'ac', 'ad', 'ae' ];

function hwm() {
	let m = match(readfile('/proc/self/status') || '', /VmHWM:\s*(\d+) kB/);
	return m ? int(m[1]) : -1;
}

let servers = [];
for (let i = 0; i < N; i++) {
	let cc = CC[i % length(CC)];
	let eps = [ { host: sprintf('10.%d.%d.2', (i >> 8) & 255, i & 255), port: 51820, public_key: KEY } ];
	if (i % 10 == 0)
		push(eps, { host: sprintf('10.%d.%d.3', (i >> 8) & 255, i & 255), port: 51820, public_key: KEY });
	push(servers, {
		id: sprintf('%s#%d', uc(cc), i), name: sprintf('%s#%d', uc(cc), i),
		country: cc, city: sprintf('City %d', i % 35), city_code: sprintf('%s-city%d', cc, i % 35),
		load: i % 100, score: (i % 300) / 100.0 + 0.5,
		hop_modes: [ (i % 9 == 0) ? 'double' : 'standard' ], ipv6: (i % 3 == 0),
		features: (i % 2) ? [ 'p2p', 'streaming' ] : [],
		aliases: [ sprintf('node-%s-%d.example.net', cc, i % 100) ],
		endpoints: eps
	});
}
let doc = _cache.build_document('generated', servers);
servers = null;
let h_build = hwm();
let path = (getenv('BURROW_RUN_DIR') || '/tmp') + '/storage_peak_cache.json';
if (global.mode == 'whole') {
	doc.schema_version = 2;
	_common.atomic_write(path, sprintf('%J', doc));
} else {
	_cache.write_cache(doc, path);
}
let h_write = hwm();
printf('cache_bytes %d\n', (stat(path) || {}).size || 0);
printf('hwm_build_kB %d\n', h_build);
printf('hwm_write_kB %d\n', h_write);
unlink(path);
