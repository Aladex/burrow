#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Proton /vpn/logicals normalizer: contract Server records from the real
// response shape, the incremental walk and its fallback, the record-level
// edge cases, and — over the same fixtures — agreement with what the earlier
// normalizer of this package produced for every relay
// (fixtures/previous_relays.json, recorded from it).

'use strict';

import { readfile, popen, unlink } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const FIX = HERE + '/fixtures';
const L = require('burrow.provider.proton.logicals');
const C = require('burrow.contract');
const P = require('burrow.provider.proton');
const PREVIOUS = json(readfile(HERE + '/fixtures/previous_relays.json'));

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
	// A line break is dropped like any other character outside a-z0-9, on
	// every ucode: whether a [^...] class takes a line break changed upstream
	// (8a8b4d1, after the ucode of OpenWrt 24.10).
	check('a line break in a city name is dropped too', L.city_code_of('us', 'New\nYork') == 'us-newyork',
		L.city_code_of('us', 'New\nYork'));
	check('load and score are carried', type(s['NL#85'].load) == 'int' && type(s['NL#85'].score) == 'double');

	// A NUL byte: a regex ends the text at it on every ucode, and lc()/uc()
	// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so
	// such a value is refused before it is case-folded, on all of them.
	check('a country with a NUL is no country', L.country_of('US' + chr(0) + 'JUNK') == null);
	let one = json(SAMPLE).LogicalServers[0];
	for (let f in [ 'ExitCountry', 'EntryCountry', 'Name', 'City' ]) {
		let rec = json(sprintf('%J', one));
		rec[f] = (f == 'Name' || f == 'City') ? rec[f] + chr(0) + 'JUNK' : 'US' + chr(0) + 'JUNK';
		let body = sprintf('%J', { Code: 1000, LogicalServers: [ rec ] });
		let got = L.normalize_body(body);
		check(sprintf('a record whose %s carries a NUL (escaped in the JSON) is dropped', f),
			index(body, '\\u0000') >= 0 && got && length(got.servers) == 0, sprintf('%J', got && got.servers));
	}
	let kept = L.normalize_body(sprintf('%J', { Code: 1000, LogicalServers: [ one ] }));
	check('and the same record without it is kept', kept && length(kept.servers) == 1);

	let whole = L.normalize(json(SAMPLE).LogicalServers);
	check('the walk gives exactly the whole-document parse', sprintf('%J', whole.servers) == sprintf('%J', servers));

	let esc = L.normalize_body(ESCAPES);
	check('\\u escapes in city names walk too', esc && esc.mode == 'walk' && length(esc.servers) == 5);
	check('and decode in the display name', by_id(esc.servers)['IS-BR#2'].city == 'São Paulo' &&
		by_id(esc.servers)['IS-BR#2'].city_code == 'br-sopaulo');
	check('and match the whole parse', sprintf('%J', esc.servers) ==
		sprintf('%J', L.normalize(json(ESCAPES).LogicalServers).servers));
}

// ── agreement with the earlier normalizer ────────────────────────────────
// Every relay the earlier normalizer listed is an endpoint of the server of
// the same logical, with the same address, key, mode, IPv6 flag, location,
// load, score and entry; and nothing else is.
for (let pair in [ [ 'sample', SAMPLE, 'logicals_sample' ], [ 'escapes', ESCAPES, 'logicals_escapes' ] ]) {
	let before = PREVIOUS[pair[2]];
	let mine = by_id(L.normalize_body(pair[1]).servers);
	let wrong = [];
	for (let r in before.relays) {
		let s = mine[r.name];
		if (!s) {
			push(wrong, r.name + ': missing');
			continue;
		}
		let ep = filter(s.endpoints, function(e) { return e.host == r.host && e.public_key == r.public_key; });
		// A logical may list the same physical server more than once (the
		// free JP logicals list one node four times); the earlier list kept
		// a relay per listing, and so does the endpoint list.
		if (!length(ep))
			push(wrong, r.name + ': no endpoint ' + r.host);
		if (s.hop_modes[0] != r.mode)
			push(wrong, r.name + ': mode ' + s.hop_modes[0] + ' vs ' + r.mode);
		if (s.ipv6 != r.ipv6)
			push(wrong, r.name + ': ipv6');
		if (s.city_code != r.city_code || s.country != r.country || s.city != r.city)
			push(wrong, r.name + ': location');
		if (s.load != r.load || s.score != r.score)
			push(wrong, r.name + ': load/score');
		if (r.entry_country != null && s.entry_country != r.entry_country)
			push(wrong, r.name + ': entry');
		if ((index(s.features, 'free') >= 0) != (r.tier == 0) || s.tier !== r.tier)
			push(wrong, r.name + ': tier');
		if (ep[0] && ep[0].port != r.port)
			push(wrong, r.name + ': port');
	}
	let endpoints = 0;
	for (let id, s in mine)
		endpoints += length(s.endpoints);
	check(sprintf('every earlier relay of the %s fixture is the same endpoint here', pair[0]), length(wrong) == 0,
		sprintf('%J', wrong));
	check(sprintf('and there are no others (%d endpoints, %d relays)', endpoints, length(before.relays)),
		endpoints == length(before.relays) && endpoints == before.gateways);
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

	// The plan tier is taken only as Proton's whole number 0..99. Anything
	// else is no tier: the core drops such a server, and it is never free.
	{
		const CAPS = require('burrow.provider.proton').capabilities;
		const CACHE = require('burrow.cache');
		for (let t in [ '2', '0', 'invalid', true, false, {}, [ 2 ], -1, 100, 1.5, null ]) {
			let n = L.normalize([ logical('T#1', { Tier: t }) ]).servers;
			let kept = CACHE.valid_servers(n, CAPS).servers;
			check(sprintf('Tier %J is no tier: the server is dropped, never free', t), length(n) == 1 &&
				n[0].tier == null && index(n[0].features, 'free') < 0 && length(kept) == 0,
				sprintf('%J / kept %d', n[0], length(kept)));
		}
		for (let t in [ [ 0, 0 ], [ 2, 2 ], [ 2.0, 2 ], [ 99, 99 ] ]) {
			let n = L.normalize([ logical('T#1', { Tier: t[0] }) ]).servers;
			check(sprintf('Tier %J is tier %d', t[0], t[1]), length(n) == 1 && n[0].tier === t[1] &&
				(index(n[0].features, 'free') >= 0) == (t[1] == 0) &&
				length(CACHE.valid_servers(n, CAPS).servers) == 1, sprintf('%J', n[0]));
		}
	}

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

// ── the walk, case by case ───────────────────────────────────────────────
// What the walk must agree with the whole-document parse about, and what it
// must refuse to guess at. `logs` collects what normalize_body() says when
// it gives up, so a fallback can never be silent.
{
	const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
	let logs = [];
	let nb = function(raw) {
		logs = [];
		return L.normalize_body(raw, function(m) { push(logs, m); });
	};
	let same = function(a, b) {
		return a != null && b != null && sprintf('%J', a.servers) == sprintf('%J', b.servers);
	};
	let want = L.normalize(json(SAMPLE).LogicalServers);
	let empty = L.normalize([]);

	let plain = by_id(L.normalize(json(SAMPLE).LogicalServers).servers)['NL#85'];
	check('combined features are standard', plain && sprintf('%J', plain.hop_modes) == '[ "standard" ]' &&
		plain.ipv6 === true && sprintf('%J', plain.features) == '[ "p2p", "streaming" ]');

	let four = L.normalize([
		{ Name: 'X#1', Status: 0, ExitCountry: 'DE', City: 'Berlin', Servers: [ { Status: 1, EntryIP: '1.2.3.4', X25519PublicKey: KEY } ] },
		{ Name: 'X#2', Status: 1, ExitCountry: 'DE', City: 'Berlin', Servers: [ { Status: 0, EntryIP: '1.2.3.5', X25519PublicKey: KEY } ] },
		{ Name: 'X#3', Status: 1, ExitCountry: 'DE', City: 'Berlin', Servers: [ { Status: 1, EntryIP: '1.2.3.6' } ] },
		{ Name: 'X#4', Status: 1, ExitCountry: 'DE', City: 'Berlin', Servers: [ { Status: 1, X25519PublicKey: KEY } ] } ]);
	check('all four logicals seen', four.seen == 4 && length(four.servers) == 0);

	let compact = sprintf('%J', json(SAMPLE));
	let c = nb(compact);
	check('raw-body parse is byte-identical on a compact body', same(c, want));
	check('and the walk was used (compact body)', c && c.mode == 'walk');

	let wrapped = '{"Code":1000,"LogicalServers":' + sprintf('%J', json(SAMPLE).LogicalServers) + ',"Trailing":1}';
	let w = nb(wrapped);
	check('a body with a leading Code and trailing root fields parses', same(w, want) && w.mode == 'walk');

	let reordered = map(json(SAMPLE).LogicalServers, function(l) {
		let re = {};
		for (let k in keys(l))
			if (k != 'Name')
				re[k] = l[k];
		re.Name = l.Name;
		return re;
	});
	let rb = nb(sprintf('%J', { Code: 1000, LogicalServers: reordered }));
	check('Name-not-first falls back to the whole parse', rb != null);
	check('and is byte-identical too (Name not first)', same(rb, want));
	check('and the fallback was used', rb && rb.mode == 'whole' && length(logs) == 1);

	// A key before Name in the FIRST logical only: the head no longer ends
	// with the array open, so the whole parse takes over — and loses nothing.
	let first_moved = function(key) {
		let ls = json(SAMPLE).LogicalServers;
		let re = {};
		re[key] = ls[0][key];
		for (let k in keys(ls[0]))
			if (k != key)
				re[k] = ls[0][k];
		ls[0] = re;
		return sprintf('%J', { Code: 1000, LogicalServers: ls });
	};
	let fc = nb(first_moved('City'));
	check('City before Name in the FIRST logical only still parses', fc != null);
	check('and the city is not lost to Unknown', same(fc, want));
	let fst = nb(first_moved('Status'));
	check('Status before Name in the FIRST logical only still parses', fst != null);
	check('and its servers survive (Status before Name)', same(fst, want));

	let fleet_j = sprintf('%J', json(SAMPLE).LogicalServers);
	let wrong = [
		{ body: '{"LogicalServers":[],"Other":' + fleet_j + '}', empty: true },
		{ body: '{"Code":1000,"LogicalServers":[],"Other":' + fleet_j + '}', empty: true },
		{ body: '{"Code":1000,"Other":' + fleet_j + '}', empty: false },
		{ body: '{"Code":1000,"A":[1,2,{"LogicalServers":' + substr(fleet_j, 0, length(fleet_j) - 2) + ',"B":0}]}]}', empty: false }
	];
	for (let i = 0; i < length(wrong); i++) {
		let rw = nb(wrong[i].body);
		if (!wrong[i].empty) {
			check(sprintf('non-root logicals are rejected, not walked (%d)', i), rw == null);
		} else {
			check(sprintf('logicals under a non-root key are not walked (%d)', i), rw != null && rw.mode == 'whole');
			check(sprintf('and only the real LogicalServers counts (%d)', i), same(rw, empty));
		}
		check(sprintf('and the fallback reported itself (%d)', i), length(logs) == 1, sprintf('%J', logs));
	}

	check('garbage yields null, not a crash', nb('{ not json') == null);
	check('garbage between the array open and the first logical is rejected',
		nb('{"LogicalServers":[ GARBAGE ' + substr(fleet_j, 1) + '}') == null);
	check('a syntactically invalid root prefix is rejected', nb('{"Code":,"LogicalServers":' + fleet_j + '}') == null);

	let esc_ls = sprintf('%J', json(ESCAPES).LogicalServers);
	check('a trailing LogicalServers:null rejects the body',
		nb('{"LogicalServers":' + esc_ls + ',"LogicalServers":null,"Code":1000}') == null);
	check('and the fallback reported itself (raw null duplicate)', length(logs) == 1);
	let dup2 = nb('{"LogicalServers":' + esc_ls + ',"Logical\\u0053ervers":[],"Code":1000}');
	check('an escaped trailing duplicate still parses', dup2 != null);
	check('and the LAST array wins, like the whole parse (escaped duplicate)', same(dup2, empty));
	check('and the fallback reported itself (escaped duplicate)', dup2 && dup2.mode == 'whole' && length(logs) == 1);
	check('an escaped trailing LogicalServers:null rejects the body',
		nb('{"LogicalServers":' + esc_ls + ',"Logical\\u0053ervers":null,"Code":1000}') == null);
	check('and the fallback reported itself (escaped null duplicate)', length(logs) == 1);

	// The parse mode belongs to each result now, so a later call can never
	// read a stale one.
	check('the mode comes with the result of a walk', nb(compact).mode == 'walk');
	check('an empty body has no result and no mode', nb('') == null && length(logs) == 0);
	check('a non-string body is rejected', nb(23) == null);

	let nest = function(n) {
		let d = 0;
		for (let i = 0; i < n; i++)
			d = [ d ];
		return d;
	};
	let deep_body = function(n, deep_last) {
		let one = { Name: 'DE#1', Status: 1, ExitCountry: 'DE', City: 'Berlin',
			Servers: [ { Status: 1, EntryIP: '1.2.3.4', X25519PublicKey: KEY } ] };
		let extra = { Name: 'DE#2', Status: 1, ExitCountry: 'DE', City: 'Berlin',
			Servers: [ { Status: 1, EntryIP: '1.2.3.5', X25519PublicKey: KEY } ], Extra: nest(n) };
		return sprintf('%J', { LogicalServers: deep_last ? [ one, extra ] : [ extra, one ],
			ResponseMetadata: {}, Code: 1000 });
	};
	let d28 = nb(deep_body(28, true));
	check('28 nested levels as the last logical still walks', d28 != null && d28.mode == 'walk');
	check('and both servers survive (28, last)', d28 && length(d28.servers) == 2);
	let d28f = nb(deep_body(28, false));
	check('28 nested levels as a middle logical still walks', d28f != null && d28f.mode == 'walk');
	check('and both servers survive (28, middle)', d28f && length(d28f.servers) == 2);
	for (let t in [ [ 29, true, 'in the last logical' ], [ 29, false, 'in a middle logical' ], [ 30, true, '' ], [ 31, true, '' ] ]) {
		let label = sprintf('%d nested levels %s reject like the whole parse', t[0], t[2]);
		check(replace(label, '  ', ' '), nb(deep_body(t[0], t[1])) == null);
		check(sprintf('and the fallback reported itself (%d%s)', t[0], t[1] ? ', last' : ', middle'), length(logs) == 1);
	}

	check('a forged array boundary inside a logical rejects the body',
		nb('{"LogicalServers":[{"Name":"A","Status":1,"ExitCountry":"DE","City":"Berlin","Servers":[{"Status":1,' +
			'"EntryIP":"1.2.3.4","X25519PublicKey":"' + KEY + '"}]}],[{"Z":1},{"Name":"B","Status":1,"ExitCountry":"DE",' +
			'"City":"Berlin","Servers":[{"Status":1,"EntryIP":"1.2.3.5","X25519PublicKey":"' + KEY + '"}]}],' +
			'"ResponseMetadata":{},"Code":1000}') == null);
	check('and the fallback reported itself (forged boundary)', length(logs) == 1);

	let fleet = [ { Name: 'T#1', Status: 1, ExitCountry: 'DE', City: 'Berlin',
		Servers: [ { Status: 1, EntryIP: '1.2.3.4', X25519PublicKey: KEY } ] } ];
	L.normalize(fleet);
	check('normalize releases each logical as it consumes it', fleet[0] == null);

	// A body cut short in its tail: the walk gives up on the last of the
	// escapes fixture's five logicals, and its log line says so, counting all
	// five pieces.
	let cut = substr(ESCAPES, 0, length(ESCAPES) - 12);
	check('a truncated body falls back and fails', nb(cut) == null);
	check('the fallback log counts every logical (5 of 5)', length(logs) == 1 && index(logs[0], 'at logical 5 of 5') >= 0,
		sprintf('%J', logs));
}

// ── peak memory of the walk ──────────────────────────────────────────────
// The whole-document parse peaks at about 14 times the body; the walk must
// stay far below that over the live fleet size. Measured in a child so the
// number is the child's own.
{
	let ucode = getenv('UCODE') || 'ucode';
	let lflags = (getenv('PVT_UCODE_L') || '') + " -L '" + HERE + "/../files/usr/share/ucode/*.uc'";
	let measure = HERE + '/helpers/measure_peak.uc';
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
