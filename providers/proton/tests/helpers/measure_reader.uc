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
//          entry     a multi-hop entry near the router, from every server (the
//                    exit looked up by `pin` first)
//          locations the picker's country/city tree
//          servers   one country's servers, trimmed for the page
//          head      the header alone (the daemon's refresh decision)
//          rpc_page  rpcd's `servers` for every country of the list, first page
//          rpc_whole the same without paging (refused as too large, as it must be)
//   -D cc=<code>    the country of `country`/`servers` (default us)
//   -D pin=<id>     the server `pin` looks for
//   -D rpcd=<path>  rpcd's burrow.uc, for the rpc_* modes; the list's file must
//                   then be <dir>/burrow_servers_proton.json
//   -D hold=<ms>    after the reader, keep what it found and wait that long,
//                   then report the process's resident memory (a reader that
//                   keeps its result, as a rotation does while it connects)
//
// Prints "mode <m> hwm_kB <n> base_kB <n> result <n>", and with hold=
// "rss_kB <n>" after the wait.

'use strict';

import { readfile } from 'fs';
const _cache = require('burrow.cache');
const _select = require('burrow.select');
const caps = require('burrow.provider.proton').capabilities;
const _cachefile = require('burrow.cachefile');

// Every country code in the list, from its header-sized walk.
function _file_codes(path, out) {
	let seen = {};
	_cachefile.scan(path, function(c) {
		if (!seen[c.code]) {
			seen[c.code] = true;
			push(out, c.code);
		}
	});
}

function hwm() {
	let s = readfile('/proc/self/status') || '';
	let h = match(s, /VmHWM:\s*(\d+) kB/);
	return h ? int(h[1]) : -1;
}
function rss() {
	let s = readfile('/proc/self/status') || '';
	let h = match(s, /VmRSS:\s*(\d+) kB/);
	return h ? int(h[1]) : -1;
}

const mode = global.mode || 'select';
const path = global.list;
let base = hwm();
let src = { path: path };
let settings = { hop_mode: 'standard', locations: [], country_code: '', city_code: '', max_retries: 32 };
let result = -1;
let kept = null;

if (mode == 'whole') {
	let doc = _cache.read_cache(path);
	result = doc ? length(doc.countries) : -1;
} else if (mode == 'select') {
	result = length(_select.sample(src, settings, 4).list);
} else if (mode == 'plan') {
	settings.locations = [ global.cc || 'us' ];
	kept = _select.sample(src, settings, 32, 'US#3').list;
	result = length(kept);
} else if (mode == 'country') {
	settings.locations = [ global.cc || 'us' ];
	result = length(_select.sample(src, settings, 4).list);
} else if (mode == 'pin') {
	let r = _select.by_id(src, global.pin || 'IS#17999');
	result = r ? 1 : 0;
} else if (mode == 'entry') {
	let exit = _select.by_id(src, global.pin || 'IS#17999');
	let e = exit ? _select.pick_entry(src, settings, exit, { latitude: 50.11, longitude: 8.68 }) : null;
	result = e ? 1 : 0;
} else if (mode == 'locations') {
	let t = _cache.locations_tree(src, caps);
	result = t ? length(t) : -1;
} else if (mode == 'servers') {
	result = length(_cache.pool_relays(src, [ global.cc || 'us' ], 'standard', true));
} else if (mode == 'head') {
	result = _cache.cache_head(path) ? 1 : 0;
} else if (mode == 'rpc_page' || mode == 'rpc_whole') {
	let dir = replace(path, /\/[^\/]+$/, '');
	// One Proton account, of the highest plan, so every server counts.
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: dir },
		main: { '.type': 'instance', interface: 'burrow', account: 'proton1' },
		proton1: { '.type': 'account', provider: 'proton', label: 'Proton', n: '1' } },
		network: {} };
	require('burrow.common').write_account_tier('proton1', 2, require('burrow.common').account_session('proton1'));
	let all = [];
	_file_codes(path, all);
	let rpc = loadfile(global.rpcd)().burrow;
	let args = { account: 'proton1', locations: all, hop_mode: 'standard' };
	if (mode == 'rpc_page')
		args.offset = 0;
	let r = rpc.servers.call({ args: args });
	result = (mode == 'rpc_page') ? (r.relays ? length(r.relays) : -1) : (r.paged ? 1 : 0);
	if (mode == 'rpc_page')
		printf('total %d\n', r.total || -1);
}
printf('mode %s hwm_kB %d base_kB %d result %d\n', mode, hwm(), base, result);
if (global.hold) {
	sleep(int(global.hold));
	printf('rss_kB %d kept %d\n', rss(), kept ? length(kept) : 0);
}
