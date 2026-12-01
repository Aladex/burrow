// SPDX-License-Identifier: MIT
// The server list on disk and the walks over it (burrow.cachefile), and the
// selection that draws from a walk without holding the list
// (burrow.select sample, pick_entry, by_id).
//
// What has to hold: the file is a header line and one line per country; a
// reader asked for some countries parses only those; a damaged or foreign
// file is no list at all; at most READER_SLOTS walks run at once, and a walk
// that cannot get a slot fails as busy instead of piling up; and a draw of k
// is a uniformly random k of what the selection allows, exactly what
// shuffling the whole list and taking k gave.

'use strict';

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');

import { readfile, writefile, unlink, stat } from 'fs';
import { srand } from 'math';
const _common = require('burrow.common');
const _cache = require('burrow.cache');
const F = require('burrow.cachefile');
const S = require('burrow.select');
const SV = loadfile(HERE + '/fixtures/servers.uc')();

let failures = 0;
function ok(name, cond, detail) {
	print(cond ? 'ok   ' : 'FAIL ', name, '\n');
	if (!cond) {
		failures++;
		if (detail != null)
			print('       - ', detail, '\n');
	}
}
function eq(name, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(name, g == w, sprintf('got %s, want %s', g, w));
}

srand(time());

// Six countries, three servers each; one country also carries 'double', and
// two servers forward IPv6.
let servers = [];
for (let cc in [ 'nl', 'de', 'se', 'ch', 'us', 'jp' ])
	for (let i = 1; i <= 3; i++)
		push(servers, SV.server(sprintf('%s#%d', uc(cc), i), { country: cc, city: (i == 3) ? 'Second' : 'First',
			hop_modes: (cc == 'ch') ? [ 'standard', 'double' ] : [ 'standard' ],
			ipv6: (cc == 'nl' && i < 3), aliases: [ sprintf('%s-alias-%d', cc, i) ] }));
let path = RUN + '/cachefile_list.json';
ok('a list is published', SV.write(SV.doc(servers), path) == true);

// ── 1. the format ─────────────────────────────────────────────────────────
{
	let lines = split(trim(readfile(path)), '\n');
	eq('one header line and one line per country', length(lines), 7);
	let h = json(lines[0]);
	ok('the header carries the schema, the stamps and no countries',
		h.schema_version == _common.CACHE_SCHEMA_VERSION && h.generation != null && h.cached_at_epoch > 0 &&
		h.countries == null);
	let all_prefixed = true;
	for (let i = 1; i < length(lines); i++)
		if (!match(lines[i], /^\{ "code": "[a-z]{2}"/))
			all_prefixed = false;
	ok('each country line starts with its code', all_prefixed);
	let head = _cache.cache_head(path);
	eq('the header alone is read for the stamps', [ head.generation, head.stats.gateways ], [ h.generation, 18 ]);
	let whole = _cache.read_cache(path);
	eq('the whole document reads back as built', [ length(whole.countries), whole.stats.countries ], [ 6, 6 ]);
}

// ── 2. walking ────────────────────────────────────────────────────────────
{
	let seen = [];
	ok('a walk over the countries asked for', F.scan(path, function(c) { push(seen, c.code); }, { ch: true, jp: true }) != null);
	eq('visits those only', sort(seen), [ 'ch', 'jp' ]);
	let n = 0;
	F.scan(path, function(c) { n++; return false; });
	eq('fn returning false stops the walk', n, 1);

	// A country that was not asked for is skipped without being parsed: a
	// damaged line there does not matter. One that was asked for does.
	let lines = split(trim(readfile(path)), '\n');
	let damaged = RUN + '/cachefile_damaged.json';
	for (let i = 1; i < length(lines); i++)
		if (index(lines[i], '"code": "se"') >= 0)
			lines[i] = '{ "code": "se", "cities": [ {';
	writefile(damaged, join('\n', lines) + '\n');
	let out = {};
	ok('a damaged country that was not asked for is skipped', F.scan(damaged, function() {}, { nl: true }, null, out) != null);
	ok('one that was asked for fails the walk as invalid',
		F.scan(damaged, function() {}, { se: true }, null, out) == null && out.error == 'invalid');
	ok('and so does a walk over everything', F.scan(damaged, function() {}, null, null, out) == null);
	ok('a damaged list is no list for the whole read either', _cache.read_cache(damaged) == null);
	unlink(damaged);

	let old = RUN + '/cachefile_v2.json';
	writefile(old, sprintf('%J', { schema_version: 2, countries: [], cached_at_epoch: time() }));
	ok('a list of the old whole-document schema has no header', _cache.cache_head(old) == null);
	ok('and is no list', F.scan(old, function() {}, null, null, out) == null && out.error == 'invalid');
	unlink(old);
	ok('a missing list', F.scan(RUN + '/no_such_list.json', function() {}, null, null, out) == null &&
		out.error == 'missing');
	let leaked = filter([ 0, 1 ], (i) => _common.lock_busy(F.reader_slot_path(i)));
	ok('the failed walks above gave their reader slots back', !length(leaked), sprintf('%J', leaked));
	// Every later walk would wait for a slot that never comes back.
	if (length(leaked)) {
		printf('\nFAILURES: %d (stopped: reader slots leaked)\n', failures);
		exit(1);
	}
}

// ── 3. the reader slots ───────────────────────────────────────────────────
{
	let held = [];
	for (let i = 0; i < F.READER_SLOTS; i++)
		push(held, F.take_reader_slot(0));
	ok('READER_SLOTS walks can hold a slot at once', length(filter(held, (t) => t != null)) == F.READER_SLOTS);
	let out = {};
	ok('one more walk fails as busy instead of waiting without end',
		F.scan(path, function() {}, null, 0, out) == null && out.error == 'busy');
	let src = { path: path, wait_ms: 0 };
	ok('a selection over it says busy too', S.sample(src, { hop_mode: 'standard' }, 4).error == 'busy');
	_common.release_owned_lock(held[0]);
	ok('a slot let go is taken by the next walk', F.scan(path, function() {}, null, 0) != null);
	ok('which gives it back when it ends', F.take_reader_slot(0) != null);
	for (let i = 0; i < F.READER_SLOTS; i++)
		_common.release_owned_lock(F.reader_slot_path(i));
	let damaged = RUN + '/cachefile_damaged2.json';
	writefile(damaged, sprintf('%J', { schema_version: _common.CACHE_SCHEMA_VERSION }) + '\n{ "code": "nl"\n');
	F.scan(damaged, function() {});
	ok('a walk that fails gives its slot back as well', !_common.lock_busy(F.reader_slot_path(0)) &&
		!_common.lock_busy(F.reader_slot_path(1)));
	unlink(damaged);
}

// ── 4. a draw from the walk ───────────────────────────────────────────────
{
	let src = { path: path };
	let any = { hop_mode: 'standard', locations: [] };
	let r = S.sample(src, any, 4);
	ok('a draw of 4 gives 4 distinct servers', r.ok && length(r.list) == 4 &&
		length(uniq(map(r.list, (x) => x.id))) == 4);
	eq('and counts what the selection allows', [ r.matched, r.eligible, r.ipv6_filtered ], [ 18, 18, false ]);
	r = S.sample(src, any, 100);
	eq('a draw larger than the selection gives all of it', length(r.list), 18);

	r = S.sample(src, { hop_mode: 'standard', locations: [ 'nl', 'de-second' ] }, 10);
	eq('locations: whole countries and single cities',
		sort(map(r.list, (x) => x.id)), [ 'DE#3', 'NL#1', 'NL#2', 'NL#3' ]);
	r = S.sample(src, { hop_mode: 'standard', locations: [], country_code: 'SE', city_code: '' }, 10);
	eq('the legacy country selection', sort(map(r.list, (x) => x.id)), [ 'SE#1', 'SE#2', 'SE#3' ]);
	r = S.sample(src, { hop_mode: 'double', locations: [] }, 10);
	eq('a hop mode is its own fleet', sort(map(r.list, (x) => x.id)), [ 'CH#1', 'CH#2', 'CH#3' ]);

	let v6 = { hop_mode: 'standard', locations: [ 'nl', 'de' ], require_ipv6: true, mode_ipv6: true,
		ipv6_mode: 'auto', auto_routing: false, source_networks: [ 'lan' ], routing_table: '100' };
	let want_v6 = _common.require_ipv6_active(v6);
	ok('setup: the IPv6 requirement applies to these settings', want_v6);
	r = S.sample(src, v6, 10);
	eq('the IPv6 requirement narrows the draw and says so',
		[ sort(map(r.list, (x) => x.id)), r.matched, r.eligible, r.ipv6_filtered ],
		[ [ 'NL#1', 'NL#2' ], 6, 2, true ]);

	r = S.sample(src, { hop_mode: 'standard', locations: [ 'nl' ] }, 10, 'NL#2');
	eq('the excluded server is left out', sort(map(r.list, (x) => x.id)), [ 'NL#1', 'NL#3' ]);
	eq('and still counted as eligible', r.eligible, 3);
	r = S.sample(src, { hop_mode: 'standard', locations: [ 'nl' ] }, 10, 'nl-alias-3');
	eq('an exclusion by alias', sort(map(r.list, (x) => x.id)), [ 'NL#1', 'NL#2' ]);

	// Only the countries the selection names are read: a damaged line of
	// another country does not disturb it.
	let lines = split(trim(readfile(path)), '\n');
	let damaged = RUN + '/cachefile_damaged3.json';
	for (let i = 1; i < length(lines); i++)
		if (index(lines[i], '"code": "jp"') >= 0)
			lines[i] = '{ "code": "jp", ';
	writefile(damaged, join('\n', lines) + '\n');
	r = S.sample({ path: damaged }, { hop_mode: 'standard', locations: [ 'nl' ] }, 4);
	ok('a selection reads only the countries it names', r.ok && length(r.list) == 3);
	r = S.sample({ path: damaged }, { hop_mode: 'standard', locations: [] }, 4);
	ok('one that needs every country fails on the damaged one', !r.ok && r.error == 'invalid' &&
		length(r.list) == 0);
	unlink(damaged);

	// Uniform: every server of the selection is drawn about equally often.
	let count = {};
	let rounds = 3000;
	for (let i = 0; i < rounds; i++)
		for (let x in S.sample(src, any, 2).list)
			count[x.id] = (count[x.id] || 0) + 1;
	let expect = rounds * 2 / 18;
	let worst = 0;
	for (let id, n in count) {
		let d = (n > expect) ? (n - expect) / expect : (expect - n) / expect;
		if (d > worst)
			worst = d;
	}
	ok(sprintf('a draw is uniform over the selection (all 18 drawn, worst deviation %.0f%%)', worst * 100),
		length(keys(count)) == 18 && worst < 0.25);

	// And in random order: apply tries its draw first to last, so the first
	// place must not favour the order of the file.
	let first = {};
	for (let i = 0; i < 1500; i++) {
		let l = S.sample(src, { hop_mode: 'standard', locations: [ 'nl' ] }, 4).list;
		first[l[0].id] = (first[l[0].id] || 0) + 1;
	}
	ok(sprintf('the draw comes in random order (first place: %J)', first), length(keys(first)) == 3 &&
		length(filter(values(first), (n) => n < 350 || n > 650)) == 0);

	// The plan and apply's draw keep what the caller asked for, no more.
	let plan = require('burrow.rotate').plan_candidates(src, { hop_mode: 'standard', locations: [] }, 'US#1', 5);
	ok('a rotation plan is a draw of its limit, without the current server',
		length(plan) == 5 && length(filter(plan, (x) => x.id == 'US#1')) == 0);
	plan = require('burrow.rotate').plan_candidates(src, { hop_mode: 'standard', locations: [] }, null, 0);
	eq('without a limit, at most PLAN_MAX', length(plan), (S.PLAN_MAX < 18) ? S.PLAN_MAX : 18);
}

// ── 5. the pin and the entry ──────────────────────────────────────────────
{
	let src = { path: path };
	eq('a pin by id', S.by_id(src, 'SE#2').id, 'SE#2');
	eq('a pin by alias', S.by_id(src, 'se-alias-2').id, 'SE#2');
	ok('an unknown pin', S.by_id(src, 'XX#1') == null);
	let exit = S.by_id(src, 'CH#1');
	let seen = {}, shared = {};
	for (let i = 0; i < 300; i++) {
		let e = S.pick_entry(src, { hop_mode: 'double' }, exit);
		seen[e ? e.server.id : 'none'] = true;
		shared[e ? '' + e.shared : 'none'] = true;
	}
	eq('an entry is another server of the mode, any of them', sort(keys(seen)), [ 'CH#2', 'CH#3' ]);
	eq('in the exit\'s country, the only one there is, and said so', keys(shared), [ 'true' ]);
	ok('none when the exit is the only one', S.pick_entry(src, { hop_mode: 'double',
		entry_locations: [ 'ch-second' ] }, S.by_id(src, 'CH#3')) == null);
}

// ── 6. a big country, a big city: lines stay bounded ─────────────────────
{
	let big = [];
	for (let i = 1; i <= 250; i++)
		push(big, SV.server(sprintf('US#%d', i), { country: 'us', city: (i <= 150) ? 'Big' : sprintf('Town %d', i % 7),
			ipv6: (i % 5 == 0) }));
	push(big, SV.server('NL#1', { country: 'nl' }));
	let bpath = RUN + '/cachefile_big.json';
	SV.write(SV.doc(big), bpath);
	let lines = split(trim(readfile(bpath)), '\n');
	let most = 0, us_lines = 0;
	for (let i = 1; i < length(lines); i++) {
		let c = json(lines[i]);
		let n = 0;
		for (let city in c.cities)
			n += length(city.relays);
		if (n > most)
			most = n;
		if (c.code == 'us')
			us_lines++;
	}
	ok(sprintf('no line carries more than %d servers (most: %d)', F.LINE_SERVERS, most), most <= F.LINE_SERVERS);
	ok('a country of 250 goes on several lines', us_lines >= 3);
	let whole = _cache.read_cache(bpath);
	let us = filter(whole.countries, (c) => c.code == 'us')[0];
	let bigcity = filter(us.cities, (c) => c.name == 'Big')[0];
	eq('read whole, its pieces are one country and one city again',
		[ length(filter(whole.countries, (c) => c.code == 'us')), length(bigcity.relays),
		  length(filter(us.cities, (c) => c.name == 'Big')) ], [ 1, 150, 1 ]);
	let tree = _cache.locations_tree({ path: bpath }, { hop_modes: [ { id: 'standard', ipv6: true } ], ipv6: 'per_server' });
	let tus = filter(tree, (c) => c.code == 'us')[0];
	let tbig = filter(tus.cities, (c) => c.name == 'Big')[0];
	eq('the location tree counts across the pieces', [ length(tree), tus.modes.standard.count, tbig.gateway_count,
		tus.ipv6_count ], [ 2, 250, 150, 50 ]);
	let seen = {};
	for (let i = 0; i < 600; i++)
		for (let x in S.sample({ path: bpath }, { hop_mode: 'standard', locations: [ 'us-big' ] }, 3).list)
			seen[x.id] = true;
	eq('a draw reaches every server of a city split over lines', length(keys(seen)), 150);
	eq('a pin at the end of the last piece', S.by_id({ path: bpath }, 'US#250').id, 'US#250');

	// Paging while walking gives what the whole pool paged gives.
	let filt = _cache.relay_filter([ 'us', 'nl' ], null, null, 'standard');
	let pool = _cache.pool_relays({ path: bpath }, [ 'us', 'nl' ], 'standard', true);
	let p0 = _cache.page_scan({ path: bpath }, filt, 0, 20000);
	let want = _cache.page_relays(pool, 0, 20000);
	eq('a page built while walking is the page of the whole pool',
		[ map(p0.relays, (r) => r.id), p0.total, p0.next, p0.offset ],
		[ map(want.relays, (r) => r.id), want.total, want.next, want.offset ]);
	let p1 = _cache.page_scan({ path: bpath }, filt, p0.next, 20000);
	let want1 = _cache.page_relays(pool, want.next, 20000);
	eq('and so is the next one', [ map(p1.relays, (r) => r.id), p1.next ], [ map(want1.relays, (r) => r.id), want1.next ]);
	let beyond = _cache.page_scan({ path: bpath }, filt, 999, 20000);
	eq('an offset past the end is an empty page at the end', [ length(beyond.relays), beyond.offset, beyond.next ],
		[ 0, 251, null ]);
	let all = _cache.collect_scan({ path: bpath }, filt, 10000000, 0, 20000);
	eq('the whole selection, when it fits', length(all.list), 251);
	ok('and refused as too large as soon as it does not', _cache.collect_scan({ path: bpath }, filt, 30000, 0, 20000).too_large === true);
	unlink(bpath);
}

// ── 7. a walk that fails in its reader gives the slot back ───────────────
{
	for (let i = 0; i < 2; i++) {
		let threw = false;
		try {
			F.scan(path, function() { die('the reader failed'); });
		} catch (e) {
			threw = true;
		}
		ok(sprintf('a reader that throws (%d): the exception reaches the caller', i + 1), threw);
	}
	ok('and both slots are free: the next walk runs at once', F.scan(path, function() {}, null, 0) != null &&
		!_common.lock_busy(F.reader_slot_path(0)) && !_common.lock_busy(F.reader_slot_path(1)));
	let bad = RUN + '/cachefile_nullcity.json';
	writefile(bad, sprintf('%J', { schema_version: _common.CACHE_SCHEMA_VERSION }) + '\n' +
		'{ "code": "nl", "cities": [ null ] }\n');
	let tree = 'unset';
	let threw = false;
	try {
		tree = _cache.locations_tree({ path: bad, wait_ms: 0 }, { hop_modes: [ { id: 'standard' } ] });
	} catch (e) {
		threw = true;
	}
	ok('a city that is no object is a damaged list, not an exception', !threw && tree == null);
	ok('and its slot is free', !_common.lock_busy(F.reader_slot_path(0)) && !_common.lock_busy(F.reader_slot_path(1)));
	unlink(bad);
}

unlink(path);
printf('\n%s\n', failures ? ('FAILURES: ' + failures) : 'ALL CACHEFILE TESTS PASSED');
exit(failures ? 1 : 0);
