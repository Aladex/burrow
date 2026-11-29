#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Proton /vpn/logicals normalizer: contract Server records from the real
// response shape, the incremental walk and its fallback, the record-level
// edge cases, and — over the same fixtures — agreement with the core's
// ported Proton cache normalizer on every relay it produces.

'use strict';

import { readfile, popen, unlink } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const FIX = ROOT + '/burrow/tests/fixtures';
const L = require('burrow.provider.proton.logicals');
const C = require('burrow.contract');
const P = require('burrow.provider.proton');
const OLD = require('burrow.cache');
const COMMON = require('burrow.common');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function by_id(list) {
	let out = {};
	for (let s in list)
		out[s.id] = s;
	return out;
}

const SAMPLE = readfile(FIX + '/logicals_sample.json');
const ESCAPES = readfile(FIX + '/logicals_escapes.json');

// ── the real response shape ──────────────────────────────────────────────
{
	let logs = [];
	let acc = L.normalize_body(SAMPLE, function(m) { push(logs, m); });
	check('the sample response walks one logical at a time', acc && acc.mode == 'walk', acc ? acc.mode : null);
	check('without a fallback line in the log', length(logs) == 0, sprintf('%J', logs));
	let servers = acc.servers;
	check('every logical becomes one server', length(servers) == 10, length(servers));
	let problems = C.validate_servers(servers, P.capabilities);
	check('every server is a valid contract Server', length(problems) == 0, sprintf('%J', problems));
	let s = by_id(servers);

	let sc = s['SE-JP#1'];
	check('a Secure Core logical serves secure_core', sprintf('%J', sc.hop_modes) == '[ "secure_core" ]');
	check('its country is the exit, its entry_country the entry', sc.country == 'jp' && sc.entry_country == 'se');
	check('it carries one endpoint per physical server', length(sc.endpoints) == 2 &&
		sc.endpoints[0].host == '185.159.156.56' && sc.endpoints[0].port == 51820);
	check('a Tor logical serves tor', sprintf('%J', s['FR#13-TOR'].hop_modes) == '[ "tor" ]');
	check('a plain logical serves standard and has no entry_country',
		sprintf('%J', s['LV#1'].hop_modes) == '[ "standard" ]' && s['LV#1'].entry_country == null);
	check('Features bit 16 is the IPv6 flag', s['NZ#13'].ipv6 === true && s['LV#1'].ipv6 === false &&
		s['NL#85'].ipv6 === true && s['NL#339'].ipv6 === false);
	check('bits 4 and 8 are p2p and streaming', sprintf('%J', s['NL#85'].features) == '[ "p2p", "streaming" ]' &&
		sprintf('%J', s['IL#14'].features) == '[ "p2p" ]' && sprintf('%J', s['FI#1'].features) == '[ "streaming" ]');
	check('Tier 0 is the free tag', index(s['JP-FREE#1'].features, 'free') >= 0 && index(s['LV#1'].features, 'free') < 0);
	// JP-FREE#1 lists one node four times: one alias, not four.
	check('the physical domains are aliases, once each',
		sprintf('%J', s['JP-FREE#1'].aliases) == '[ "node-jp-11.protonvpn.net" ]' &&
		sprintf('%J', s['SE-JP#1'].aliases) == '[ "node-jp-14.protonvpn.net", "node-jp-12.protonvpn.net" ]',
		sprintf('%J / %J', s['JP-FREE#1'].aliases, s['SE-JP#1'].aliases));
	check('city codes keep the slug of stored locations', s['IL#14'].city_code == 'il-telaviv' &&
		s['JP-FREE#3'].city_code == 'jp-sopaulo', sprintf('%s %s', s['IL#14'].city_code, s['JP-FREE#3'].city_code));
	check('load and score are carried', type(s['NL#85'].load) == 'int' && type(s['NL#85'].score) == 'double');

	let whole = L.normalize(json(SAMPLE).LogicalServers);
	check('the walk gives exactly the whole-document parse', sprintf('%J', whole.servers) == sprintf('%J', servers));

	let esc = L.normalize_body(ESCAPES);
	check('\\u escapes in city names walk too', esc && esc.mode == 'walk' && length(esc.servers) == 5);
	check('and decode in the display name', by_id(esc.servers)['IS-BR#2'].city == 'São Paulo' &&
		by_id(esc.servers)['IS-BR#2'].city_code == 'br-sopaulo');
	check('and match the whole parse', sprintf('%J', esc.servers) ==
		sprintf('%J', L.normalize(json(ESCAPES).LogicalServers).servers));
}

// ── agreement with the core's ported normalizer ──────────────────────────
// Every relay the old cache document lists is an endpoint of the server of
// the same logical, with the same address, key, mode, IPv6 flag, location,
// load, score and entry; and nothing else is.
for (let pair in [ [ 'sample', SAMPLE ], [ 'escapes', ESCAPES ] ]) {
	let doc = OLD.normalize_body(pair[1]);
	let mine = by_id(L.normalize_body(pair[1]).servers);
	let relays = [];
	for (let c in doc.countries)
		for (let city in c.cities)
			for (let r in city.relays)
				push(relays, r);
	let wrong = [];
	for (let r in relays) {
		let s = mine[r.name];
		if (!s) {
			push(wrong, r.name + ': missing');
			continue;
		}
		let ep = filter(s.endpoints, function(e) { return e.host == r.ip_address && e.public_key == r.public_key; });
		// A logical may list the same physical server more than once (the
		// free JP logicals list one node four times); the old document kept
		// a relay per listing, and so does the endpoint list.
		if (!length(ep))
			push(wrong, r.name + ': no endpoint ' + r.ip_address);
		if (s.hop_modes[0] != COMMON.relay_kind(r))
			push(wrong, r.name + ': mode ' + s.hop_modes[0] + ' vs ' + COMMON.relay_kind(r));
		if (s.ipv6 != COMMON.relay_ipv6_capable(r))
			push(wrong, r.name + ': ipv6');
		if (s.city_code != r.city_code || s.country != r.country_code || s.city != r.city)
			push(wrong, r.name + ': location');
		if (s.load != r.load || s.score != r.score)
			push(wrong, r.name + ': load/score');
		if (r.secure_core && s.entry_country != r.entry_country)
			push(wrong, r.name + ': entry');
		if ((index(s.features, 'free') >= 0) != (r.tier == 0))
			push(wrong, r.name + ': tier');
		if (ep[0] && ep[0].port != r.port)
			push(wrong, r.name + ': port');
	}
	let endpoints = 0;
	for (let id, s in mine)
		endpoints += length(s.endpoints);
	check(sprintf('every old relay of the %s fixture is the same endpoint here', pair[0]), length(wrong) == 0,
		sprintf('%J', wrong));
	check(sprintf('and there are no others (%d endpoints, %d relays)', endpoints, length(relays)),
		endpoints == length(relays) && endpoints == doc.stats.gateways);
}

// ── record-level edge cases ──────────────────────────────────────────────
{
	const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
	let phys = function(ip, extra) {
		let p = { EntryIP: ip, ExitIP: ip, Domain: 'node-' + replace(ip, /\./g, '-') + '.example.invalid',
			X25519PublicKey: KEY, Status: 1 };
		for (let k, v in (extra || {}))
			p[k] = v;
		return p;
	};
	let logical = function(name, extra, servers) {
		let l = { Name: name, ExitCountry: 'NL', EntryCountry: 'NL', City: 'Amsterdam', Features: 0,
			Tier: 2, Score: 1.5, Load: 30, Status: 1, Servers: servers || [ phys('10.0.0.1') ] };
		for (let k, v in (extra || {}))
			l[k] = v;
		return l;
	};
	let norm = function(list) { return by_id(L.normalize(list).servers); };

	let s = norm([ logical('A#1', { Status: 0 }) ]);
	check('an offline logical is skipped', s['A#1'] == null);
	s = norm([ logical('A#1', null, [ phys('10.0.0.1', { Status: 0 }), phys('10.0.0.2') ]) ]);
	check('a physical server that is down is skipped', length(s['A#1'].endpoints) == 1 &&
		s['A#1'].endpoints[0].host == '10.0.0.2');
	s = norm([ logical('A#1', null, [ phys('10.0.0.1', { Status: 0 }) ]) ]);
	check('a logical with no server up is skipped', s['A#1'] == null);
	s = norm([ logical('A#1', null, [ phys('vpn.example.invalid'), phys('10.0.0.3') ]) ]);
	check('an endpoint that is a name, not an address, is skipped', length(s['A#1'].endpoints) == 1 &&
		s['A#1'].endpoints[0].host == '10.0.0.3');
	s = norm([ logical('A#1', null, [ phys('10.0.0.1', { X25519PublicKey: 'not-a-key' }), phys('10.0.0.4') ]) ]);
	check('an endpoint without a WireGuard key is skipped', length(s['A#1'].endpoints) == 1);
	s = norm([ logical('A#1', null, [ phys('10.0.0.1', { EntryIP: '' }) ]) ]);
	check('ExitIP stands in for a missing EntryIP', s['A#1'].endpoints[0].host == '10.0.0.1');
	s = norm([ logical('A#1', null, [ phys('2001:db8::1') ]) ]);
	check('an IPv6 endpoint address is kept', s['A#1'].endpoints[0].host == '2001:db8::1');
	let long = '';
	for (let i = 0; i < 20; i++)
		long += 'abcdefgh';
	s = norm([ logical('A#1', { City: long }), logical('B#1', { Name: 42 }), logical('C#1', { ExitCountry: [ 'NL' ] }) ]);
	check('an oversized or mistyped field drops the logical', s['A#1'] == null && length(keys(s)) == 0);
	let many = [];
	for (let i = 1; i <= 20; i++)
		push(many, phys('10.0.1.' + i));
	s = norm([ logical('A#1', null, many) ]);
	check('endpoints are capped at the contract\'s 16', length(s['A#1'].endpoints) == 16);
	s = norm([ logical('UK#1', { ExitCountry: 'UK', City: 'London' }) ]);
	check('Proton\'s UK is ISO gb', s['UK#1'].country == 'gb' && s['UK#1'].city_code == 'gb-london');
	s = norm([ logical('A#1', { City: '東京' }), logical('B#1', { City: '' }) ]);
	check('a city name with no ASCII letter gets the unknown slug', s['A#1'].city_code == 'nl-unknown');
	check('a missing city is Unknown, as before', s['B#1'].city == 'Unknown' && s['B#1'].city_code == 'nl-unknown');
	s = norm([ logical('A#1', { Load: 140 }), logical('B#1', { Load: -3 }), logical('C#1', { Load: 'x' }) ]);
	check('load is clamped to a percentage', s['A#1'].load == 100 && s['B#1'].load == 0 && s['C#1'].load == 0);
	s = norm([ logical('A#1', { Features: 3 }) ]);
	check('Tor wins over Secure Core when both bits are set, as before', s['A#1'].hop_modes[0] == 'tor');
	let dup = L.normalize([ logical('A#1', { City: 'First' }), logical('A#1', { City: 'Second' }) ]);
	check('a duplicate logical name keeps the first', length(dup.servers) == 1 && dup.servers[0].city == 'First' &&
		dup.dropped == 1);
	s = norm([ logical('bad name', null) ]);
	check('a name that cannot be a server id is dropped', length(keys(s)) == 0);
}

// ── the walk's fallback ──────────────────────────────────────────────────
{
	let logs = [];
	let lf = function(m) { push(logs, m); };
	let wrap = json(SAMPLE);
	// A field between the array open and the first Name: walkable only by
	// dropping it, so the whole parse takes over.
	let first_id = replace(SAMPLE, /"LogicalServers":\s*\[\s*\{\s*"Name"/, '"LogicalServers": [ { "ID": "x", "Name"');
	check('the fallback input differs from the sample', first_id != SAMPLE);
	let acc = L.normalize_body(first_id, lf);
	check('a head that is not walkable falls back to the whole parse', acc && acc.mode == 'whole');
	check('and says so in the log', length(logs) == 1 && index(logs[0], 'whole body') >= 0, sprintf('%J', logs));
	check('with the same result', sprintf('%J', acc.servers) == sprintf('%J', L.normalize(wrap.LogicalServers).servers));
	logs = [];
	let trailing = replace(SAMPLE, /"Code":\s*1000\s*}\s*$/, '"Code": 1000, "LogicalServers": [] }');
	check('the duplicate-key input differs from the sample', trailing != SAMPLE);
	acc = L.normalize_body(trailing, lf);
	check('a second LogicalServers after the array sends it to the whole parse', acc && acc.mode == 'whole');
	check('which takes the last one, as JSON says', length(acc.servers) == 0);
	check('the walk that gave up is logged', length(logs) == 1 && index(logs[0], 'gave up') >= 0);
	check('a body that is not a logicals response is null', L.normalize_body('{"Code":1000}') == null &&
		L.normalize_body('') == null && L.normalize_body(null) == null);
}

// ── peak memory of the walk ──────────────────────────────────────────────
// The whole-document parse peaks at about 14 times the body; the walk must
// stay far below that over the live fleet size. Measured in a child so the
// number is the child's own.
{
	let ucode = getenv('UCODE') || 'ucode';
	let lflags = (getenv('PVT_UCODE_L') || '') + " -L '" + HERE + "/../files/usr/share/ucode/*.uc'";
	let measure = getenv('PVT_MEASURE');
	let fleet = (getenv('BURROW_RUN_DIR') || '/tmp') + '/proton_walk_fleet.json';
	let p = popen(sprintf('%s %s -D mode=generate -D fleet=%s -S %s 2>&1', ucode, lflags, fleet, measure), 'r');
	let gout = p ? p.read('all') : '';
	p.close();
	check('the fleet is generated', index(gout, 'generated 18000') >= 0, gout);
	// The generator's keys are base64 of the right length but not WireGuard
	// keys, which this normalizer refuses; give them a real one, in a child
	// of its own so the rewrite costs the measurement nothing.
	p = popen(sprintf('%s %s -D mode=fix -D fleet=%s -S %s 2>&1', ucode, lflags, fleet, HERE + '/helpers/measure_walk.uc'), 'r');
	let fout = p ? p.read('all') : '';
	p.close();
	check('its keys are made valid', index(fout, 'fixed') >= 0, fout);
	p = popen(sprintf('%s %s -D fleet=%s -S %s 2>&1', ucode, lflags, fleet, HERE + '/helpers/measure_walk.uc'), 'r');
	let out = p ? p.read('all') : '';
	let code = p.close();
	let bytes = match(out, /input_bytes (\d+)/), hwm = match(out, /hwm_kB (\d+)/), n = match(out, /servers (\d+)/);
	check('the walk runs over the generated fleet', code == 0 && index(out, 'mode walk') >= 0 && n && int(n[1]) == 18000,
		out);
	if (bytes && hwm)
		check(sprintf('its peak stays under 6x the body (got %.1fx)', int(hwm[1]) * 1024.0 / int(bytes[1])),
			int(hwm[1]) * 1024 <= 6 * int(bytes[1]));
	unlink(fleet);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON LOGICALS TESTS PASSED');
exit(fails ? 1 : 0);
