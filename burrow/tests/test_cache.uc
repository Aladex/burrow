// SPDX-License-Identifier: MIT
// Tests for the server-list cache and the selection over it. The core never
// sees a provider's own server format: it receives contract Server records
// from fetch_servers(), keeps the valid ones, files them into a
// country/city document, stores one file per provider and serves trimmed
// records and per-mode counts to the UI. The fleet below is built from
// Server records (fixtures/servers.uc) for the offline 'local' provider,
// whose capabilities declare three hop modes: 'standard' (IPv6), 'double'
// (a fixed entry, no IPv6) and 'multi' (an entry the core selects, IPv6).
// The refresh itself is driven end to end through that provider, with the
// server list served by the curl stub.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

// Runtime scratch dir of THIS run (tests/run.sh gives each run its own, so
// two suites can execute concurrently); never the shared /tmp.
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

import { readfile, writefile, unlink, popen, stat, open } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const _instance = require('burrow.instance');
const _cache = require('burrow.cache');
const locations_tree = _cache.locations_tree,
      pool_relays = _cache.pool_relays, city_relays = _cache.city_relays,
      write_cache = _cache.write_cache, read_cache = _cache.read_cache,
      cache_is_stale = _cache.cache_is_stale, valid_servers = _cache.valid_servers;
const _select = require('burrow.select');
const candidates = _select.candidates, location_candidates = _select.location_candidates,
      selection_candidates = _select.selection_candidates,
      by_id = _select.by_id, pick = _select.pick;
const SV = loadfile(HERE + '/fixtures/servers.uc')();

let failures = 0;

function ok(name, cond) {
	print(cond ? 'ok   ' : 'FAIL ', name, '\n');
	if (!cond)
		failures++;
}

function eq(name, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	print((g == w) ? 'ok   ' : 'FAIL ', name, '\n');
	if (g != w) {
		print('       got:  ', g, '\n');
		print('       want: ', w, '\n');
		failures++;
	}
}

const LOCAL = _instance.provider('local');
if (!LOCAL.ok)
	die(sprintf('the local test provider does not load: %J\n', LOCAL.problems));
const CAPS = LOCAL.provider.capabilities;

// Loads are chosen so every average below is known by hand: Tokyo standard
// (88, 90) = 89, JP standard over Tokyo and Osaka (88, 90, 77) = 85,
// Amsterdam (30, 46) = 38.
function fleet() {
	return [
		SV.server('JP#1', { country: 'jp', city: 'Tokyo', load: 88, score: 1.2,
			aliases: [ 'node-jp-01.example.invalid' ] }),
		SV.server('JP#2', { country: 'jp', city: 'Tokyo', load: 90 }),
		// A double-mode server: filed under its own country (the visible
		// exit), entering elsewhere. Its IPv6 flag must not count: the mode
		// carries no IPv6.
		SV.server('SE-JP#1', { country: 'jp', city: 'Tokyo', hop_modes: [ 'double' ],
			entry_country: 'se', load: 50, ipv6: true }),
		SV.server('JP#3', { country: 'jp', city: 'Osaka', load: 77 }),
		SV.server('NL#1', { country: 'nl', city: 'Amsterdam', load: 30, ipv6: true }),
		SV.server('NL#2', { country: 'nl', city: 'Amsterdam', load: 46 }),
		SV.server('FR#1', { country: 'fr', city: 'Paris', hop_modes: [ 'multi' ],
			hop_port: 3001, load: 98, ipv6: true })
	];
}

// One record the contract refuses (its key is not a WireGuard key): what a
// provider returns is validated before anything is stored.
function broken() {
	return SV.server('XX#1', { country: 'de', city: 'Berlin', key: 'not-a-key' });
}

const FLEET = fleet();
const V = valid_servers([ ...FLEET, broken() ], CAPS);
const doc = _cache.build_document('local', V.servers, length(FLEET) + 1);

function find(d, id) {
	for (let r in _cache.all_servers(d))
		if (r.id == id)
			return r;
	return null;
}

// 1. the document built from Server records
{
	eq('an invalid record is dropped, the rest kept', [ V.dropped, length(V.servers) ],
		[ 1, length(FLEET) ]);
	eq('servers_seen counts every record the provider returned', doc.stats.servers_seen,
		length(FLEET) + 1);
	eq('countries found', doc.stats.countries, 3);
	eq('gateways found', doc.stats.gateways, length(FLEET));
	eq('endpoints are counted across servers', doc.stats.endpoints, length(FLEET));
	eq('the document names its provider', doc.provider, 'local');

	// Every stored server must be usable: an endpoint with an address, a
	// port and a key — the peer is built from nothing else.
	let bad = 0;
	for (let r in _cache.all_servers(doc))
		if (!length(r.endpoints) || !r.endpoints[0].host || !r.endpoints[0].port ||
		    !r.endpoints[0].public_key)
			bad++;
	eq('every stored server has an endpoint with host, port and key', bad, 0);

	// Countries are keyed by Server.country: SE-JP#1 (entry se) lives under jp.
	let jp = null;
	for (let c in doc.countries)
		if (c.code == 'jp')
			jp = c;
	ok('country grouping (jp present)', jp != null);
	let sc = null;
	for (let city in jp.cities)
		for (let r in city.relays)
			if (r.id == 'SE-JP#1')
				sc = r;
	ok('a double-mode server is filed under its country, not its entry', sc != null);
	eq('the stored record keeps its entry_country', sc.entry_country, 'se');
	eq('a server is filed under its own city_code',
		map(filter(jp.cities, (c) => length(filter(c.relays, (r) => r.id == 'SE-JP#1'))), (c) => c.code),
		[ 'jp-tokyo' ]);
	eq('cities and servers are sorted by name',
		[ map(jp.cities, (c) => c.name), map(jp.cities[1].relays, (r) => r.id) ],
		[ [ 'Osaka', 'Tokyo' ], [ 'JP#1', 'JP#2', 'SE-JP#1' ] ]);

	let plain = find(doc, 'JP#1');
	eq('load carried over', plain.load, 88);
	eq('score carried over (lower is better)', plain.score, 1.2);
}

// 3. locations_tree carries per-mode counts for the UI
{
	let tree = locations_tree(doc, CAPS);
	ok('tree not empty', length(tree) > 0);
	let jp = null;
	for (let c in tree)
		if (c.code == 'jp')
			jp = c;
	ok('tree has jp', jp != null);
	eq('tree country total matches cache', jp.gateway_count,
		jp.modes.standard.count + jp.modes.double.count + jp.modes.multi.count);
	ok('tree cities present', length(jp.cities) > 0);

	// The average load rides next to the counts, per mode, null where the
	// mode is absent: the tree carries no per-server data, so the UI cannot
	// recompute it and must never invent one.
	let tokyo = null, amsterdam = null;
	for (let c in tree)
		for (let ct in c.cities) {
			if (ct.code == 'jp-tokyo')
				tokyo = ct;
			if (ct.code == 'nl-amsterdam')
				amsterdam = ct;
		}
	ok('tree has tokyo', tokyo != null);
	eq('tokyo standard load averages its gateways', tokyo.modes.standard.load, 89);
	eq('tokyo double load averages its gateways', tokyo.modes.double.load, 50);
	eq('tokyo has no multi load', tokyo.modes.multi.load, null);
	eq('jp standard load averages across cities', jp.modes.standard.load, 85);
	eq('jp double load', jp.modes.double.load, 50);
	eq('amsterdam standard load', amsterdam.modes.standard.load, 38);

	// Every declared mode is first-class: FR#1 (load 98) is the only multi
	// server, so Paris and FR must average to 98 — a present mode must never
	// collapse to 0 — while countries without the mode carry null at the
	// country level too.
	let fr = null, paris = null, nl = null;
	for (let c in tree) {
		if (c.code == 'fr')
			fr = c;
		if (c.code == 'nl')
			nl = c;
		for (let ct in c.cities)
			if (ct.code == 'fr-paris')
				paris = ct;
	}
	ok('tree has fr', fr != null);
	ok('tree has paris', paris != null);
	eq('paris counts its multi gateway', paris.modes.multi.count, 1);
	eq('paris multi load is its gateway load', paris.modes.multi.load, 98);
	eq('fr counts its multi gateway', fr.modes.multi.count, 1);
	eq('fr multi load averages its multi gateways', fr.modes.multi.load, 98);
	eq('paris has no standard load', paris.modes.standard.load, null);
	eq('jp has no country-level multi load', jp.modes.multi.load, null);
	eq('nl has no country-level multi load', nl.modes.multi.load, null);
	eq('nl has no country-level double load', nl.modes.double.load, null);

	eq('every declared hop mode is listed, also where it has no server',
		sort(keys(nl.modes)), [ 'double', 'multi', 'standard' ]);
	eq('nl counts its IPv6 server', nl.ipv6_count, 1);
	eq('a server in a mode without IPv6 does not count as IPv6', jp.ipv6_count, 0);
	eq('a multi server counts as IPv6 (the mode carries it)', fr.ipv6_count, 1);
	let one = { hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ], ipv6: 'none' };
	let t1 = locations_tree(doc, one);
	eq('only the declared modes are listed', keys(t1[0].modes), [ 'standard' ]);
	eq('a provider without IPv6 counts none', t1[0].ipv6_count + t1[1].ipv6_count + t1[2].ipv6_count, 0);
}

// 4. hop-mode filtering: the same location yields different pools
{
	let std = candidates(doc, 'jp', '', 'standard');
	let dbl = candidates(doc, 'jp', '', 'double');
	let multi = candidates(doc, 'jp', '', 'multi');
	ok('jp has standard relays', length(std) > 0);
	ok('jp has a double-mode server', length(dbl) > 0);
	eq('jp has no multi-mode server', length(multi), 0);

	// A server of another mode must never leak into the standard pool.
	let leaked = 0;
	for (let r in std)
		if (index(r.hop_modes, 'standard') < 0)
			leaked++;
	eq('standard pool holds only servers that list standard', leaked, 0);

	// Every hop mode is its own fleet: a mode no server lists yields nothing
	// rather than falling back to another mode's servers.
	eq('an unknown hop mode yields no server (no fallback fleet)',
		length(candidates(doc, 'jp', '', 'nonsense')), 0);
}

// 5. location sets: union, dedup, garbage
{
	let jpAll = location_candidates(doc, [ 'jp' ], 'standard');
	let both = location_candidates(doc, [ 'jp', 'nl' ], 'standard');
	ok('two countries give at least as many as one', length(both) >= length(jpAll));

	// A city inside an already-selected country must not double up.
	let dup = location_candidates(doc, [ 'jp', 'jp-tokyo' ], 'standard');
	let seen = {}, dupes = 0;
	for (let r in dup) {
		if (seen[r.id])
			dupes++;
		seen[r.id] = true;
	}
	eq('country plus its own city does not duplicate', dupes, 0);

	eq('garbage entries contribute nothing',
		length(location_candidates(doc, [ 'zzz', '', '-', 'not a code' ], 'standard')), 0);
	eq('empty set yields nothing', length(location_candidates(doc, [], 'standard')), 0);

	// A location set wins over the legacy single-country selection.
	let viaSet = selection_candidates(doc, { locations: [ 'nl' ], hop_mode: 'standard',
		country_code: 'jp', city_code: '' });
	let nlOnly = candidates(doc, 'nl', '', 'standard');
	eq('location set overrides country_code', length(viaSet), length(nlOnly));
	let viaLegacy = selection_candidates(doc, { locations: [], hop_mode: 'standard',
		country_code: 'jp', city_code: '' });
	eq('empty set falls back to country_code', length(viaLegacy), length(candidates(doc, 'jp', '', 'standard')));
}

// 6. pool_relays mirrors the selection but over the cache document
{
	let pool = pool_relays(doc, [ 'jp', 'nl' ], 'standard');
	ok('pool not empty', length(pool) > 0);
	let wrong = 0;
	for (let r in pool)
		if (r.country != 'jp' && r.country != 'nl')
			wrong++;
	eq('pool stays inside the requested countries', wrong, 0);
	eq('pool with an empty set is empty', length(pool_relays(doc, [], 'standard')), 0);

	let city = city_relays(doc, 'nl', 'nl-amsterdam', 'standard');
	ok('city relays found', length(city) > 0);
	let outside = 0;
	for (let r in city)
		if (r.city_code != 'nl-amsterdam')
			outside++;
	eq('city relays stay in that city', outside, 0);
	ok('city relays are trimmed (no endpoints, so no key or address)',
		city[0].endpoints == null && city[0].id == 'NL#1');
}

// 6b. many servers share ONE physical address
// A provider can run dozens of servers on the same machine (one address, one
// key), so deduping the pool by endpoint silently threw away most of the
// fleet: 940 Dutch servers once collapsed into 73. Dedup must key on the id.
{
	let mk = function(id, host) {
		return SV.server(id, { country: 'nl', city: 'Amsterdam', host: host });
	};
	let doc2 = SV.doc([
		mk('NL#1', '198.51.100.1'),
		mk('NL#2', '198.51.100.1'),
		mk('NL#3', '198.51.100.1'),
		mk('NL#4', '198.51.100.2')
	]);
	eq('all four servers are cached', doc2.stats.gateways, 4);
	eq('the pool keeps every server despite the shared address',
		length(pool_relays(doc2, [ 'nl' ], 'standard')), 4);
	eq('selection keeps them too',
		length(location_candidates(doc2, [ 'nl' ], 'standard')), 4);
	// The country+city overlap must still collapse to one entry each.
	eq('country plus its city still dedups',
		length(location_candidates(doc2, [ 'nl', 'nl-amsterdam' ], 'standard')), 4);
}

// 6c. page_relays cuts a relay list into replies that fit one ubus message
// (an oversized reply once took rpcd down). The rpcd-level walk lives in
// test_rpcd.uc; these pin the edges.
// Sizes are blobmsg bytes, the unit ubusd enforces, so blob_size() is pinned
// first on values worked out by hand from libubox's attribute layout:
// 4-byte blob_attr header, then u16 name length + name + NUL padded to 4,
// then the payload, the whole padded to 4.
{
	let blob_size = _cache.blob_size;
	eq('blob_size: unnamed u32', blob_size('', 7), 12);
	eq('blob_size: named bool', blob_size('tor', false), 4 + 8 + 4);
	eq('blob_size: a 64-bit integer', blob_size('', 5000000000), 16);
	eq('blob_size: a double', blob_size('', 1.5), 16);
	eq('blob_size: a string pays its NUL', blob_size('', 'abc'), 12);
	eq('blob_size: a NUL that crosses a word costs a word', blob_size('', 'abcd'), 16);
	eq('blob_size: null is an empty attribute', blob_size('', null), 8);
	eq('blob_size: nesting adds every child', blob_size('a', [ 'x', 1 ]), 4 + 4 + 12 + 12);
	eq('reply_size adds the ubus envelope', _cache.reply_size({ a: 1 }), 16 + 12);

	let page_relays = _cache.page_relays;
	let list = [];
	for (let i = 0; i < 10; i++)
		push(list, { name: sprintf('X#%d', i) });
	let one = blob_size('', list[0]);   // every entry is this size

	let p = page_relays(list, 0, one * 4);
	eq('a page holds as many relays as the budget allows', length(p.relays), 4);
	eq('a page says where the next one starts', p.next, 4);
	eq('a page reports the whole list size', p.total, 10);
	p = page_relays(list, 8, one * 4);
	eq('the last page holds the rest', length(p.relays), 2);
	eq('the last page has no continuation', p.next, null);
	// One record the budget cannot hold would otherwise go out alone and
	// oversized. It is refused, and the refusal carries no relays at all.
	let big = page_relays(list, 0, one - 1);
	ok('a relay larger than the whole budget is an error', type(big.error) == 'string');
	eq('and is not sent', big.relays, null);
	let mixed = [ list[0], { name: 'Y', blob: [ 1, 2, 3, 4, 5, 6, 7, 8 ] }, list[1] ];
	ok('an unsendable relay is refused even when it would start the next page',
		type(page_relays(mixed, 0, one * 2).error) == 'string');
	eq('the budget is never exceeded when two relays would not fit',
		page_relays(list, 0, one * 2 - 1).next, 1);
	eq('an offset past the end is an empty page at the end',
		page_relays(list, 99, one * 4), { relays: [], total: 10, offset: 10 });
	eq('a negative offset is the beginning', page_relays(list, -3, one).offset, 0);
	eq('a non-integer offset is the beginning', page_relays(list, '4', one).offset, 0);
	eq('an empty list is one empty page', page_relays([], 0, one),
		{ relays: [], total: 0, offset: 0 });
	ok('a full page plus its envelope stays under the bus limit',
		_cache.SERVERS_PAGE_BUDGET + 4096 <= _cache.REPLY_LIMIT &&
		_cache.REPLY_LIMIT <= 1048576);
}

// 6d. Only bounded, well-typed records reach the cache. The provider's API is
// the input behind every record, and a field of the wrong type or an absurd
// length survives into the cache and from there into a reply: a name of
// 1.1 million characters made one record larger than a
// ubus message, and a name that was an array of 90 000 zeros was small as
// JSON but over 1 MB as blob. valid_servers() drops such a record and keeps
// its well-formed neighbours.
{
	let long_name = 'x';
	for (let i = 0; i < 21; i++)
		long_name += long_name;
	long_name = substr(long_name, 0, 1100000);
	let zeros = [];
	for (let i = 0; i < 90000; i++)
		push(zeros, 0);
	let mk = function(over, ep_over, id) {
		let s = SV.server(id || 'US#1', { country: 'us', city: 'Chicago' });
		for (let k, v in (over || {}))
			s[k] = v;
		for (let k, v in (ep_over || {}))
			s.endpoints[0][k] = v;
		return s;
	};
	let kept = function(list) {
		return map(valid_servers(list, CAPS).servers, (r) => r.id);
	};
	eq('a well-formed server is kept', kept([ mk() ]), [ 'US#1' ]);
	let rejected = [
		[ 'a 1.1M-character name', { name: long_name } ],
		[ 'a name that is an array of 90 000 zeros', { name: zeros } ],
		[ 'a city that is an object', { city: { a: 1 } } ],
		[ 'an over-long city', { city: substr(long_name, 0, 4096) } ],
		[ 'a country that is an array', { country: [ 'us' ] } ],
		[ 'an entry_country that is an array', { entry_country: zeros } ]
	];
	for (let c in rejected)
		eq(`a server with ${c[0]} is dropped, its neighbour kept`,
			kept([ mk(c[1]), mk(null, null, 'US#2') ]), [ 'US#2' ]);
	let ep_rejected = [
		[ 'an alias that is an array', { aliases: [ zeros ] }, null ],
		[ 'an over-long alias', { aliases: [ substr(long_name, 0, 4096) ] }, null ],
		[ 'an endpoint host that is an object', null, { host: { ip: 1 } } ],
		[ 'an endpoint host that is a name', null, { host: 'vpn.example.invalid' } ],
		[ 'an over-long public key', null, { public_key: substr(long_name, 0, 4096) } ],
		[ 'no endpoints', { endpoints: [] }, null ]
	];
	for (let c in ep_rejected)
		eq(`a server with ${c[0]} is dropped`, kept([ mk(c[1], c[2]) ]), []);
	// Numbers are numbers: a load or score in any other shape is not carried
	// along in whatever shape it arrived (the provider makes them numbers or
	// leaves them out).
	eq('a server with a non-numeric load or score is dropped',
		kept([ mk({ load: zeros }), mk({ score: { s: 1 } }, null, 'US#2'),
			mk({ load: 'many' }, null, 'US#3') ]), []);
	eq('a hop mode the provider did not declare drops the server',
		kept([ mk({ hop_modes: [ 'tunnel' ] }) ]), []);
	let dup = valid_servers([ mk({ city: 'First' }), mk({ city: 'Second' }) ], CAPS);
	eq('a repeated id keeps the first record',
		[ length(dup.servers), dup.servers[0].city, dup.dropped ], [ 1, 'First', 1 ]);

	let r = _cache.trim_relay(mk({ aliases: [ 'node-us-01.example.invalid' ] }));
	ok('every field of a trimmed server is a scalar or a list of short strings',
		length(filter(values(r), (v) => type(v) == 'object' ||
			(type(v) == 'array' && length(filter(v, (e) => type(e) != 'string' ||
				length(e) > _cache.MAX_TEXT))))) == 0);
	ok('a normal server is far below the page budget',
		_cache.blob_size('', r) * 100 < _cache.SERVERS_PAGE_BUDGET);
}

// 7. lookup and picking
{
	let r = by_id(doc, 'NL#1');
	ok('lookup by id', r != null);
	eq('lookup returns the right server', r.id, 'NL#1');
	eq('lookup by alias also works', by_id(doc, 'node-jp-01.example.invalid').id, 'JP#1');
	ok('unknown id yields null', by_id(doc, 'nope') == null);

	let list = candidates(doc, 'nl', '', 'standard');
	ok('pick returns a member of the list', pick(list) != null);
	eq('pick from an empty list', pick([]), null);

	// Rotation must move away from the current server when there is anywhere
	// to go, and stay put rather than fail when there is not.
	if (length(list) > 1) {
		let cur = list[0].id;
		let other = pick(list, cur);
		ok('pick avoids the excluded server', other.id != cur);
	}
	let single = [ list[0] ];
	eq('excluding the only candidate falls back to it',
		pick(single, list[0].id).id, list[0].id);
	let tokyo = filter(candidates(doc, 'jp', 'jp-tokyo', 'standard'), (s) => s.id != 'SE-JP#1');
	let hits = 0;
	for (let i = 0; i < 20; i++)
		if (pick(tokyo, 'node-jp-01.example.invalid').id == 'JP#1')
			hits++;
	eq('an alias excludes its server too', hits, 0);
}

// 8. cache file: schema guard, staleness, atomic round-trip
{
	let doc = SV.doc(fleet());
	let path = RUN + '/burrow_test_cache.json';
	unlink(path);
	eq('missing cache is stale', cache_is_stale(path), true);
	ok('write_cache succeeds', write_cache(doc, path) == true);
	let back = read_cache(path);
	ok('cache reads back', back != null);
	eq('country count survives the round trip', length(back.countries), length(doc.countries));
	ok('cache_info stamped', back.cache_info != null && back.cache_info.gateways > 0);
	eq('fresh cache is not stale', cache_is_stale(path), false);

	// A cache from another schema version must be treated as missing, not
	// half-understood.
	let d2 = read_cache(path);
	d2.schema_version = 'other';
	require('burrow.common').atomic_write(path, sprintf('%J', d2));
	eq('foreign schema version is rejected', read_cache(path), null);
	eq('and therefore counts as stale', cache_is_stale(path), true);

	require('burrow.common').atomic_write(path, 'not json at all');
	eq('malformed cache is rejected', read_cache(path), null);
	eq('write_cache rejects a non-document', write_cache({ nope: true }, path), false);

	// Every publication gets its own generation, also two within one second:
	// the view tells caches apart by it while it pages through one.
	ok('write_cache stamps a generation', write_cache(doc, path) == true);
	let g1 = read_cache(path).generation;
	ok('write_cache again', write_cache(doc, path) == true);
	let g2 = read_cache(path).generation;
	ok('a generation is a non-empty string', type(g1) == 'string' && length(g1) > 0);
	ok('two publications in a row have different generations', g1 != g2);
	let back2 = read_cache(path);
	ok('the token names the cache and its generation',
		_cache.cache_generation(path, back2) != _cache.cache_generation(path + '.b', back2));
	unlink(path);
}

// 9b. publishing a large list costs no second copy of it. A provider's list
// is the biggest thing a refresh holds (18k servers, ~65 MB in memory on the
// dev build); serializing the whole document with one sprintf() put a
// complete text copy on top of it (+20 MB for a 6.7 MB cache) and pushed a
// real refresh past what small routers have. write_cache() streams the
// document instead. Measured in a CHILD process over a generated, brand-free
// fleet, so the number is the child's own VmHWM: what the publish adds to the
// peak must stay under the size of the cache it writes. The control publishes
// the same document with one sprintf() and must blow through that bound, or
// the bound proves nothing.
{
	let ucode = getenv('UCODE') || 'ucode';
	let lflags = getenv('PVT_UCODE_L') || '';
	let helper = getenv('PVT_HELPERS') + '/storage-peak.uc';
	let run = function(mode) {
		let p = popen(sprintf('%s %s -D mode=%s -S %s 2>&1', ucode, lflags, mode, helper), 'r');
		let out = p ? p.read('all') : '';
		let code = p ? p.close() : -1;
		let b = match(out, /cache_bytes (\d+)/), h1 = match(out, /hwm_build_kB (\d+)/), h2 = match(out, /hwm_write_kB (\d+)/);
		return { code: code, out: out, bytes: b ? int(b[1]) : 0,
			added: (h1 && h2) ? (int(h2[1]) - int(h1[1])) * 1024 : -1 };
	};
	let st = run('stream');
	ok('the publish measurement runs', st.code == 0 && st.bytes > 5000000 && st.added >= 0);
	ok(sprintf('publishing adds less than the cache\'s own size to the peak (got %.2fx)',
		st.added * 1.0 / (st.bytes || 1)), st.bytes > 0 && st.added <= st.bytes);
	let wh = run('whole');
	ok(sprintf('the control that serializes the whole document exceeds that bound (got %.2fx)',
		wh.added * 1.0 / (wh.bytes || 1)), wh.code == 0 && wh.added > wh.bytes);
}

// 10. refresh through the provider: fetch, validate, build, publish — and
// keep the old cache whenever anything on the way fails.
{
	const resp = RUN + '/curl-response';
	global.MOCK_UCI = {
		burrow: {
			globals: { '.type': 'globals' },
			main: { '.type': 'instance', interface: 'burrow', provider: 'local' }
		},
		network: {}
	};
	let uci = cursor();
	let path = _common.cache_file_path(_common.load_shared(uci), 'local');
	eq('the cache file is per provider', path, RUN + '/burrow/burrow_servers_local.json');
	unlink(path);

	let served = [ ...fleet(), broken() ];
	writefile(resp, '200\n' + sprintf('%J', { servers: served }));
	let r = _cache.refresh(uci, 'local');
	ok('a refresh through the provider succeeds', r.ok === true);
	eq('and says where it wrote', r.path, path);
	let back = read_cache(path);
	ok('the refreshed cache reads back', back != null);
	eq('it names its provider', back ? back.provider : null, 'local');
	eq('servers_seen counts what the provider returned', back ? back.stats.servers_seen : null,
		length(served));
	eq('the record the contract refuses is not stored', back ? back.stats.gateways : null,
		length(served) - 1);
	let stored = back ? find(back, 'NL#1') : null;
	eq('a stored server keeps its endpoints for the peer',
		stored ? stored.endpoints[0].public_key : null, SV.KEY);
	let st = _cache.read_fetch_status('local');
	eq('the fetch status says done, with the counts',
		st ? [ st.state, st.servers, st.gateways ] : null, [ 'done', length(served), length(served) - 1 ]);
	eq('another provider has no fetch status', _cache.read_fetch_status('other'), null);
	eq('a fetch status needs a valid provider id', _cache.write_fetch_status('../x', { state: 'done' }), false);
	let gen = back ? back.generation : null;

	writefile(resp, '503\n');
	r = _cache.refresh(uci, 'local');
	ok('a failed download is an error', type(r.error) == 'string');
	eq('and the old cache stays', (read_cache(path) || {}).generation, gen);
	eq('the fetch status says error', (_cache.read_fetch_status('local') || {}).state, 'error');

	writefile(resp, '200\nnot json');
	r = _cache.refresh(uci, 'local');
	ok('a body the provider cannot read is an error', type(r.error) == 'string');
	eq('and the old cache stays (unreadable body)', (read_cache(path) || {}).generation, gen);

	writefile(resp, '200\n' + sprintf('%J', { servers: [ broken() ] }));
	r = _cache.refresh(uci, 'local');
	ok('a list with no usable server is an error', type(r.error) == 'string');
	eq('and the old cache stays (nothing usable)', (read_cache(path) || {}).generation, gen);

	// A list that depends on the account is fetched only with a session.
	let base = LOCAL.provider;
	let gated = {};
	for (let k, v in base)
		gated[k] = v;
	gated.capabilities = {};
	for (let k, v in base.capabilities)
		gated.capabilities[k] = v;
	gated.capabilities.servers_need_login = true;
	let fetched = 0;
	gated.fetch_servers = function(ctx) {
		fetched++;
		return base.fetch_servers(ctx);
	};
	gated.session_status = function(ctx) { return { logged_in: false, action: 'login' }; };
	writefile(resp, '200\n' + sprintf('%J', { servers: fleet() }));
	r = _cache.fetch_and_build(gated, path, { uci: uci });
	ok('a list that needs a session is not fetched without one',
		r.skipped === true && r.not_logged_in === true && fetched == 0);
	eq('the fetch status says why', (_cache.read_fetch_status('local') || {}).error, 'not signed in');
	eq('and the old cache stays (no session)', (read_cache(path) || {}).generation, gen);
	gated.session_status = function(ctx) { return { logged_in: true }; };
	r = _cache.fetch_and_build(gated, path, { uci: uci });
	ok('with a session it is fetched and published', r.ok === true && fetched == 1 &&
		(read_cache(path) || {}).generation != gen);

	// One worker per list: a refresh that finds the list's lock held by
	// another stands back at once, without waiting. (Held through an open
	// file of its own: a flock conflicts with any other open file of it.)
	let hold = function(p) { let fh = open(_common.lock_file(p), 'a'); fh.lock('xn'); return fh; };
	let let_go = function(fh) { fh.lock('u'); fh.close(); };
	let lockp = _common.cache_lock_path('local');
	let other = hold(lockp);
	let g0 = (read_cache(path) || {}).generation;
	r = _cache.refresh(uci, 'local', { slot_wait_s: 0 });
	ok('a refresh while another one runs or waits is skipped', r.skipped === true &&
		index(r.reason, 'already running or waiting') >= 0);
	eq('and changes nothing', (read_cache(path) || {}).generation, g0);
	ok('and leaves the other\'s lock alone', _common.lock_busy(lockp) === true);
	// A lock its holder let go, or held as it died, is free; a lock file an
	// earlier version left (an owner record) is just a file.
	let_go(other);
	writefile(lockp, '1 1\n');
	r = _cache.refresh(uci, 'local', { slot_wait_s: 0 });
	ok('a lock nobody holds does not stop the refresh', r.ok === true);
	ok('and the refresh lets its own lock go', _common.lock_busy(lockp) === false);

	// One download at a time on the router: a refresh waits for the slot,
	// saying so, and gives up after its wait.
	let slot = hold(_common.REFRESH_SLOT);
	let states = [];
	let real_wfs = _cache.write_fetch_status;
	g0 = (read_cache(path) || {}).generation;
	r = _cache.refresh(uci, 'local', { slot_wait_s: 1 });
	ok('a refresh that cannot get the slot in time is skipped as busy', r.skipped === true && r.busy === true);
	eq('and changes nothing', (read_cache(path) || {}).generation, g0);
	eq('its status says why', (_cache.read_fetch_status('local') || {}).state, 'error');
	ok('it let its list\'s lock go, and left the slot to its owner', _common.lock_busy(lockp) === false &&
		_common.lock_busy(_common.REFRESH_SLOT) === true);
	let_go(slot);
	r = _cache.refresh(uci, 'local', { slot_wait_s: 0 });
	ok('with the slot free it runs', r.ok === true && _common.lock_busy(_common.REFRESH_SLOT) === false);
	// While it waits, the status says queued (seen from another process).
	slot = hold(_common.REFRESH_SLOT);
	let child = popen(sprintf('(sleep 1; cat %s) 2>/dev/null', _common.fetch_status_path('local')), 'r');
	r = _cache.refresh(uci, 'local', { slot_wait_s: 2 });
	let mid = child ? child.read('all') : '';
	if (child)
		child.close();
	ok('while it waits for the slot, the status says queued', index(mid, '"queued"') >= 0, mid);
	let_go(slot);

	// A new list that cannot be written leaves the old one in place.
	let dir = RUN + '/ro_cache';
	system([ 'mkdir', '-p', dir ]);
	let rpath = dir + '/burrow_servers_local.json';
	writefile(resp, '200\n' + sprintf('%J', { servers: fleet() }));
	ok('setup: a list in a directory of its own', _cache.fetch_and_build(LOCAL.provider, rpath, { uci: uci }).ok === true);
	let rgen = (read_cache(rpath) || {}).generation;
	system([ 'chmod', '0555', dir ]);
	let trial = dir + '/trial';
	if (writefile(trial, 'x')) {
		unlink(trial);
		printf('ok   (skipped: the directory stays writable for this user)\n');
	} else {
		r = _cache.fetch_and_build(LOCAL.provider, rpath, { uci: uci });
		ok('a list that cannot be written is an error', type(r.error) == 'string');
		eq('the previous list stays as it was', (read_cache(rpath) || {}).generation, rgen);
		eq('and the status says so', (_cache.read_fetch_status('local') || {}).error,
			'the new list could not be written; the previous one is kept');
	}
	system([ 'chmod', '0755', dir ]);
	system([ 'rm', '-rf', dir ]);

	ok('refreshing a provider that is not installed is an error',
		type(_cache.refresh(uci, 'nosuch').error) == 'string');
	unlink(resp);
	unlink(path);
}

// Whose list: a provider's or an account's, never the same file, lock or
// status even when the ids are the same text; and a command-line name is
// read as what it says, never guessed from the shape of the id.
{
	let p = 'wireguard1', a = { kind: 'account', id: 'wireguard1', provider: 'wireguard' };
	let s = { cache_dir: RUN };
	ok('provider wireguard1 and account wireguard1 have two lists',
		_common.cache_file_path(s, p) == RUN + '/burrow_servers_wireguard1.json' &&
		_common.cache_file_path(s, a) == RUN + '/burrow_servers_acct_wireguard1.json');
	ok('two refresh locks', _common.cache_lock_path(p) != _common.cache_lock_path(a) &&
		_common.cache_lock_path(a) == _common.RUN_DIR + '/burrow_acct_wireguard1_cache.lock');
	ok('two fetch statuses', _common.fetch_status_path(p) != _common.fetch_status_path(a));
	_cache.write_fetch_status(p, { state: 'done' });
	_cache.write_fetch_status(a, { state: 'queued' });
	eq('each list reads its own status', [ _cache.read_fetch_status(p).state, _cache.read_fetch_status(a).state ],
		[ 'done', 'queued' ]);
	unlink(_common.fetch_status_path(p));
	unlink(_common.fetch_status_path(a));
	ok('a key that names no list has no path', _common.cache_file_path(s, { kind: 'account', id: 'x' }) == null &&
		_common.fetch_status_path({ kind: 'other', id: 'wireguard1' }) == null &&
		_common.list_stem('Bad_Id') == null);
	eq('a bare provider id', _common.parse_list_arg('wireguard1'), 'wireguard1');
	eq('provider: names a provider', _common.parse_list_arg('provider:wireguard1'), 'wireguard1');
	eq('account: names an account', _common.parse_list_arg('account:wireguard1'), { kind: 'account', id: 'wireguard1' });
	eq('anything else names nothing', [ _common.parse_list_arg('account:wireguard'),
		_common.parse_list_arg('acct_wireguard1'), _common.parse_list_arg('') ], [ null, null, null ]);
}

print(failures ? sprintf('\nFAILURES: %d\n', failures) : '\nALL CACHE TESTS PASSED\n');
if (failures)
	exit(1);
