// SPDX-License-Identifier: MIT
// Peak-RSS measurement for the Proton server-list refresh, end to end: the
// ~13 MB /vpn/logicals body, the provider's incremental walk, and the core's
// validation, document build and cache write. A whole-document parse of that
// body peaked at about 14 times its size and got the service OOM-killed on
// routers with little free RAM; this is what keeps it from coming back.
//
// Invoked by test_proton_peak.uc (and test_proton_logicals.uc's generator).
// Three concerns, one script so they stay in lockstep:
//
//   generate: synthesize a realistic fleet of N logicals (default 18000, the
//     live fleet size) with exactly the field shape of the committed fixture
//     (fixtures/logicals_sample.json, a trimmed real /vpn/logicals response)
//     — a 13 MB fixture must never be committed — and write it as one JSON
//     document, the same shape curl leaves on disk for fetch_servers(). Every
//     public key is a valid WireGuard key, so the contract keeps every server.
//   measure: the refresh path after the download lands: read the body, run
//     the provider's walk over it (burrow.provider.proton.logicals
//     normalize_body), drop the text, validate the records and build the
//     document with the REAL burrow.cache (valid_servers, build_document),
//     publish it through write_cache(), and print VmHWM (/proc/self/status)
//     after each stage.
//   -D out=<path>: also write the built document (sans the volatile
//     generated_at stamp) so two builds can be diffed byte for byte.
//   -D shape=skewed (generate): a fleet shaped like the live one, a few large
//     countries and a long tail (skewed_plan); the default spreads evenly.
//   -D keep=<path>: keep the published list file there instead of removing
//     it (measure_reader.uc reads it).
//
// The provider's modules must be on the search path next to the core's.
//
// Usage (from providers/proton/tests):
//   ucode -L "../../../burrow/tests/mocks/*.uc" -L "../../../burrow/files/usr/share/ucode/*.uc" \
//     -L "../files/usr/share/ucode/*.uc" -D mode=generate -D fleet=/tmp/fleet.json \
//     -S helpers/measure_peak.uc
//   ucode -L ... -D mode=measure -D fleet=/tmp/fleet.json [-D out=/tmp/doc.json] \
//     -S helpers/measure_peak.uc

'use strict';

import { readfile, writefile, unlink, stat, rename } from 'fs';
const _cache = require('burrow.cache');

const mode = getenv('MODE') || global.mode || 'measure';
const fleet_path = getenv('FLEET') || global.fleet ||
	(getenv('BURROW_RUN_DIR') || '/tmp') + '/measure_fleet.json';
const N = int(getenv('N') || global.n || 18000);

// Peak and current RSS of this process in kB, Linux and the router alike.
function probe(stage) {
	let s = readfile('/proc/self/status') || '';
	let r = match(s, /VmRSS:\s*(\d+) kB/), h = match(s, /VmHWM:\s*(\d+) kB/);
	printf('stage %s rss_kB %d hwm_kB %d\n', stage,
		r ? int(r[1]) : -1, h ? int(h[1]) : -1);
}

function b64(chars) {
	const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	let out = '';
	for (let i = 0; i < chars; i++)
		out += substr(abc, (i * 37 + chars) % 64, 1);
	return out;
}

// One synthetic logical with exactly the field set the provider sends (see
// fixtures/logicals_sample.json next to this directory). `i` drives every varying field, so the
// output is deterministic.
// -D shape=skewed: where each logical is, as a live fleet is shaped: 90
// countries, the US with about 3,000 logicals and one city of 900, a few
// large countries, and a long tail of small ones (590 cities in all).
// Without it (the default) logicals are spread evenly over 30 countries.
let PLAN = null;
function skewed_plan(n) {
	const codes = [ 'US', 'DE', 'NL', 'GB', 'CH', 'SE', 'JP', 'CA', 'FR', 'AU', 'SG', 'ES', 'IT', 'PL', 'BE',
		'AT', 'NO', 'DK', 'FI', 'IE', 'CZ', 'RO', 'PT', 'HU', 'BG', 'GR', 'IS', 'LU', 'LV', 'LT', 'EE', 'SK', 'SI',
		'HR', 'RS', 'UA', 'MD', 'TR', 'IL', 'AE', 'IN', 'HK', 'TW', 'KR', 'MY', 'TH', 'VN', 'ID', 'PH', 'NZ', 'BR',
		'AR', 'CL', 'CO', 'MX', 'PE', 'ZA', 'NG', 'EG', 'KE', 'MA', 'CY', 'MT', 'AL', 'BA', 'MK', 'ME', 'GE', 'AM',
		'AZ', 'KZ', 'UZ', 'MN', 'NP', 'BD', 'LK', 'PK', 'KH', 'MM', 'EC', 'BO', 'PY', 'UY', 'CR', 'PA', 'GT', 'DO',
		'JM', 'PR', 'VE' ];
	// The US, then shares falling with the rank, each at least 8.
	let counts = [ 2968 ];
	let rest = n - 2968, weight = 0;
	for (let r = 1; r < length(codes); r++)
		weight += 1.0 / (r + 2);
	let given = 0;
	for (let r = 1; r < length(codes); r++) {
		let c = int(rest * (1.0 / (r + 2)) / weight);
		if (c < 8)
			c = 8;
		push(counts, c);
		given += c;
	}
	counts[1] += rest - given;
	let plan = [];
	let cities_left = 590;
	for (let r = 0; r < length(codes); r++) {
		let ncity = (r == 0) ? 60 : ((r < 10) ? 12 : ((r < 30) ? 6 : 5));
		if (r == length(codes) - 1 || ncity > cities_left)
			ncity = (cities_left > 0) ? cities_left : 1;
		cities_left -= (r == length(codes) - 1) ? 0 : ncity;
		for (let i = 0; i < counts[r]; i++) {
			// The US's first city takes 900 of its logicals.
			let k = (r == 0 && i < 900) ? 0 : (i % ncity);
			push(plan, { cc: codes[r], city: sprintf('%s City %d', codes[r], k) });
		}
	}
	return plan;
}

function mk_logical(i) {
	const ccs = [ 'NL', 'DE', 'JP', 'US', 'CH', 'SE', 'FR', 'GB', 'CA', 'AU',
		'PL', 'LV', 'IL', 'FI', 'NZ', 'BR', 'IN', 'SG', 'HK', 'AT',
		'BE', 'CZ', 'DK', 'ES', 'IT', 'NO', 'PT', 'RO', 'IE', 'IS' ];
	const feats = [ 0, 1, 2, 28, 12, 16, 4, 8 ];
	let cc = PLAN ? PLAN[i].cc : ccs[i % length(ccs)];
	let f = feats[i % length(feats)];
	let sc = (f & 1) ? true : false;
	let entry = sc ? ccs[(i + 7) % length(ccs)] : cc;
	// Live is ~750 bytes/logical (13.4 MB / 18k), i.e. barely over one physical
	// server per logical — most logicals wrap exactly one.
	let nservers = 1 + ((i % 10 == 0) ? 1 : 0);
	let servers = [];
	for (let s = 0; s < nservers; s++) {
		let ip = sprintf('10.%d.%d.%d', (i >> 8) & 255, i & 255, s + 2);
		push(servers, {
			EntryIP: ip, ExitIP: ip,
			Domain: sprintf('node-%s-%d.protonvpn.net', lc(cc), (i * 4 + s) % 100),
			ID: b64(86) + '==',
			Label: '',
			// A well-formed WireGuard key: 42 base64 characters, a 43rd
			// that carries only the four bits a 32-byte key leaves ('A'),
			// then the padding.
			X25519PublicKey: b64(42) + 'A=',
			Generation: 0,
			Status: 1,
			ServicesDown: 0,
			ServicesDownReason: null
		});
	}
	// A share of the fleet gets accented cities — the provider sends those as
	// \uXXXX escapes on the wire (450 in the 2026-09 capture), so the
	// generator must produce that byte class too (real bodies once fell back to the whole parse silently).
	let city = PLAN ? PLAN[i].city : sprintf('City%d', i % 250);
	if (PLAN)
		;
	else if (i % 7 == 3)
		city = sprintf('São Paulo %d', i % 50);
	else if (i % 11 == 5)
		city = sprintf('San José %d', i % 40);
	else if (i % 13 == 6)
		city = sprintf('Bogotá %d', i % 30);
	return {
		Name: sc ? sprintf('%s-%s#%d', entry, cc, i) : sprintf('%s#%d', cc, i),
		EntryCountry: entry,
		ExitCountry: cc,
		Domain: sprintf('%s-%d.protonvpn.net', lc(cc), i % 1000),
		Tier: (i % 11 == 0) ? 0 : 2,
		Features: f,
		Region: null,
		City: city,
		Score: (i % 300) / 100.0 + 0.5,
		HostCountry: null,
		OrganizationID: null,
		VPNGatewayID: null,
		ID: b64(86) + '==',
		Location: { Lat: 35.65, Long: 139.83 },
		Servers: servers,
		Status: 1,
		Load: i % 100
	};
}

if (mode == 'generate') {
	if (global.shape == 'skewed')
		PLAN = skewed_plan(N);
	let fleet = [];
	for (let i = 0; i < N; i++)
		push(fleet, mk_logical(i));
	// The real response shape: LogicalServers FIRST, then trailing root
	// fields (ResponseMetadata, Code) — the walk must handle both; a walk
	// that rejected the trailing fields once made real bodies fall back to
	// the whole parse silently.
	let body = sprintf('%J', { LogicalServers: fleet,
		ResponseMetadata: { ListIsTruncated: false }, Code: 1000 });
	fleet = null;
	// %J emits raw UTF-8, but the provider escapes non-ASCII as XXXX on the
	// wire (\u00e3/\u00e9/\u00e1 in the 2026-09 capture) — match that, so the
	// raw-body walk is measured against the byte sequences it will really
	// see. Only city names contain these characters. The doubled backslash
	// keeps the replacement a literal six-character escape sequence: ucode
	// string literals interpret \uXXXX in either quote style.
	body = replace(body, 'ã', '\\u00e3');
	body = replace(body, 'é', '\\u00e9');
	body = replace(body, 'á', '\\u00e1');
	if (!writefile(fleet_path, body))
		die(sprintf('could not write %s (directory missing?)\n', fleet_path));
	printf('generated %d logicals, %d bytes -> %s\n', N, length(body), fleet_path);
	exit(0);
}

// ── measure ──────────────────────────────────────────────────────────────
// The same path a refresh takes after the download lands: the provider walks
// the raw body one logical at a time (the point of the walk, with the
// whole-document parse as its own fallback, reported in `mode`), the text is
// released, and the core validates the records and builds the document.
const L = require('burrow.provider.proton.logicals');
const caps = require('burrow.provider.proton').capabilities;

let st = stat(fleet_path);
if (!st)
	die(sprintf('fleet file %s missing — run mode=generate first\n', fleet_path));
printf('input_bytes %d\n', st.size);
probe('start');

let raw = readfile(fleet_path);
probe('after_read');

let acc = L.normalize_body(raw, function(m) { warn(m + '\n'); });
raw = null;
if (!acc)
	die('normalize_body returned null for the synthetic fleet\n');
probe('after_normalize');
let walk_mode = acc.mode, logicals = acc.seen;
let list = acc.servers;
acc = null;
let returned = length(list);

let v = _cache.valid_servers(list, caps);
list = null;
let doc = _cache.build_document('proton', v.servers, returned);
let dropped = v.dropped;
v = null;
probe('after_build');
printf('mode %s\n', walk_mode);
printf('logicals %d servers %d dropped %d gateways %d countries %d cities %d\n',
	logicals, doc.stats.gateways, dropped, doc.stats.endpoints, doc.stats.countries,
	doc.stats.cities);

// Publishing the document is part of the real peak, so it is measured too:
// through write_cache() itself, into a file next to the fleet.
let cache_out = fleet_path + '.cache';
if (!_cache.write_cache(doc, cache_out))
	die('write_cache failed\n');
probe('after_serialize');
printf('serialized_bytes %d\n', (stat(cache_out) || {}).size || 0);
// -D keep=<path>: leave the published list there, for the reader
// measurements (measure_reader.uc).
if (global.keep)
	rename(cache_out, global.keep);
else
	unlink(cache_out);
gc();
probe('after_release');

if (global.out) {
	// The stamp differs between runs; everything else must not.
	delete doc.generated_at;
	writefile(global.out, sprintf('%J', doc));
	printf('document_written %s\n', global.out);
}
