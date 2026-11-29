// SPDX-License-Identifier: MIT
// Peak-RSS measurement of the readers of a published server list: what a
// process holds while it selects a server, plans a rotation, answers the
// location picker or a page of servers. Each reader runs in its own process
// (test_proton_reader.uc starts one per mode), so VmHWM is that reader's own.
//
//   -D list=<path>   a list published by write_cache (measure_peak.uc keep=)
//   -D mode=whole    the whole document in memory (read_cache), for comparison
//          select    an apply's draw: 4 candidates from every server
//          plan      a rotation plan: 32 candidates, the current one left out
//          country   an apply's draw within one country
//          pin       a pinned server looked up by id
//          locations the picker's country/city tree
//          servers   one country's servers, trimmed for the page
//          head      the header alone (the daemon's refresh decision)
//
// Prints "mode <m> hwm_kB <n> base_kB <n> result <n>".

'use strict';

import { readfile } from 'fs';
const _cache = require('burrow.cache');
const _select = require('burrow.select');
const caps = require('burrow.provider.proton').capabilities;

function hwm() {
	let s = readfile('/proc/self/status') || '';
	let h = match(s, /VmHWM:\s*(\d+) kB/);
	return h ? int(h[1]) : -1;
}

const mode = global.mode || 'select';
const path = global.list;
let base = hwm();
let src = { path: path };
let settings = { hop_mode: 'standard', locations: [], country_code: '', city_code: '', max_retries: 32 };
let result = -1;

if (mode == 'whole') {
	let doc = _cache.read_cache(path);
	result = doc ? length(doc.countries) : -1;
} else if (mode == 'select') {
	result = length(_select.sample(src, settings, 4).list);
} else if (mode == 'plan') {
	result = length(_select.sample(src, settings, 32, 'US#3').list);
} else if (mode == 'country') {
	settings.locations = [ 'us' ];
	result = length(_select.sample(src, settings, 4).list);
} else if (mode == 'pin') {
	let r = _select.by_id(src, 'IS#17999');
	result = r ? 1 : 0;
} else if (mode == 'locations') {
	let t = _cache.locations_tree(src, caps);
	result = t ? length(t) : -1;
} else if (mode == 'servers') {
	result = length(_cache.pool_relays(src, [ 'us' ], 'standard', true));
} else if (mode == 'head') {
	result = _cache.cache_head(path) ? 1 : 0;
}
printf('mode %s hwm_kB %d base_kB %d result %d\n', mode, hwm(), base, result);
