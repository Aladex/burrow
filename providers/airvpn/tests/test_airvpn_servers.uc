#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The public status answer normalized into contract servers and fetched
// without credentials, including a full-size response in normal HTTP mode.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const C = require('burrow.contract');
const CACHE = require('burrow.cache');
const SELECT = require('burrow.select');
const A = require('burrow.provider.airvpn');
let SERVERS = null;
try { SERVERS = require('burrow.provider.airvpn.servers'); } catch (e) {}

const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const FULL = json(readfile(HERE + '/fixtures/status_full.json'));
const EXPECTED_SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function invoke(fn) {
	try { return fn(); } catch (e) { return { threw: '' + e }; }
}
function env() {
	let holder = {}, t0 = time();
	let world = W.make({ now: function() { return holder.b ? holder.b.journal.now : t0; } });
	holder.b = CTXD.make({ provider: 'airvpn', capabilities: A.capabilities,
		settings: function(i) { return { name: i, hop_mode: 'standard' }; },
		options: { device: 'D1', device_made: '', entry: '1', port: '1637' }, now: t0,
		respond: function(req) { return world.respond(req); } });
	return { b: holder.b, world: world, j: holder.b.journal, t0: t0 };
}
function by_name(list, name) {
	for (let s in (list || []))
		if (s.id == name)
			return s;
	return null;
}
function codes(list) {
	let out = {};
	for (let s in (list || []))
		out[s.id] = s.city_code;
	return out;
}
function plain_slug(v) {
	let out = replace(lc(v), /[^a-z0-9]+/g, '-');
	out = replace(replace(out, /^-+/, ''), /-+$/, '');
	return out;
}
function location_hash(v) {
	let h = 0x811c9dc5;
	for (let i = 0; i < length(v); i++) {
		h = h ^ ord(v, i);
		h = (h * 0x01000193) & 0xffffffff;
	}
	return sprintf('%08x', h);
}
function normalize(doc) {
	return invoke(() => SERVERS.normalize(doc));
}
function fetch(e) {
	return invoke(() => A.fetch_servers(e.b.account()));
}

let normalized = normalize(SAMPLE), list = normalized.servers || [];
ok('the sample normalizes eleven usable rows and drops eight unusable ones', normalized.dropped == 8 &&
	length(list) == 11, { dropped: normalized.dropped, count: length(list), result: normalized });
eq('every normalized server passes the contract validator', C.validate_servers(list, A.capabilities), []);
eq('the usable rows keep their input order', map(list, (s) => s.id), [
	'Achernar', 'Achird', 'Adhara', 'Warnick', 'CommaVille', 'Unicode', 'StringLoad', 'HighLoad',
	'LowLoad', 'BadLoad', 'Multiline'
]);
for (let name in [ 'Broken', 'Unknown', 'OneEnd', 'EmptyV6', 'NoSlug', 'Bad Name', 'BadCountry', 'BadIP' ])
	ok(name + ' is dropped', by_name(list, name) == null);
{
	let s = by_name(list, 'Achernar');
	eq('a real row keeps its identity and location', s ? {
		id: s.id, name: s.name, country: s.country, city: s.city, city_code: s.city_code,
		load: s.load, hop_modes: s.hop_modes, ipv6: s.ipv6
	} : null, {
		id: 'Achernar', name: 'Achernar', country: 'ch', city: 'Zurich', city_code: 'ch-zurich-59dab0ce',
		load: 97, hop_modes: [ 'standard' ], ipv6: true
	});
	eq('entry 1 comes first with its own IPv4 and IPv6 literals', s ? s.endpoints[0] : null,
		{ host: '185.156.175.170', host6: '2001:ac8:28:8:c4d0:d13a:3b31:4d', port: 1637,
		  public_key: EXPECTED_SERVER_KEY });
	eq('entry 3 comes second with its own IPv4 and IPv6 literals', s ? s.endpoints[1] : null,
		{ host: '185.156.175.173', host6: '2001:ac8:28:8:a59c:62d3:7664:de71', port: 1637,
		  public_key: EXPECTED_SERVER_KEY });
	ok('the shared WireGuard key is the expected public protocol key', SERVERS != null &&
		SERVERS.SERVER_KEY == EXPECTED_SERVER_KEY && C.is_wg_key(SERVERS.SERVER_KEY),
		(SERVERS != null) ? SERVERS.SERVER_KEY : null);
}
ok('warning remains usable while error and unknown health are dropped', by_name(list, 'Warnick') != null &&
	by_name(list, 'Broken') == null && by_name(list, 'Unknown') == null);
eq('an odd location becomes a stable ASCII city code', by_name(list, 'CommaVille') ?
	by_name(list, 'CommaVille').city_code : null, 'us-atlanta-georgia-d9180ef4');
eq('non-ASCII input never reaches a city code', by_name(list, 'Unicode') ?
	by_name(list, 'Unicode').city_code : null, 'de-m-nchen-bf1608b3');
eq('a multiline location is single-lined before both uses', by_name(list, 'Multiline') ?
	{ city: by_name(list, 'Multiline').city, city_code: by_name(list, 'Multiline').city_code } : null,
	{ city: 'Two Cities', city_code: 'nl-two-cities-d313d496' });
{
	let sl = by_name(list, 'StringLoad'), hl = by_name(list, 'HighLoad'), ll = by_name(list, 'LowLoad'),
		bl = by_name(list, 'BadLoad');
	ok('numeric strings, clamping and an unknown load are normalized', sl != null && sl.load == 87 &&
		hl != null && hl.load == 100 && ll != null && ll.load == 0 && bl != null && bl.load == null,
		map(list, (s) => [ s.id, s.load ]));
}
{
	let a = CTXD.clone(SAMPLE.servers[0]), b = CTXD.clone(SAMPLE.servers[0]);
	a.public_name = 'CollisionA';
	a.location = 'Port-A';
	b.public_name = 'CollisionB';
	b.location = 'Port A';
	let direct = normalize({ servers: [ a, b ] }), reversed = normalize({ servers: [ b, a ] });
	ok('different locations which share a plain slug get distinct short ASCII codes', length(direct.servers) == 2 &&
		direct.servers[0].city_code != direct.servers[1].city_code &&
		match(direct.servers[0].city_code, /^ch-port-a-[0-9a-f]{8}$/) != null &&
		match(direct.servers[1].city_code, /^ch-port-a-[0-9a-f]{8}$/) != null &&
		direct.servers[0].city == 'Port-A' && direct.servers[1].city == 'Port A' &&
		length(C.validate_servers(direct.servers, A.capabilities)) == 0, direct);
	eq('reversing rows changes neither codes nor display names', {
		a_code: by_name(reversed.servers, 'CollisionA').city_code,
		b_code: by_name(reversed.servers, 'CollisionB').city_code,
		a_city: by_name(reversed.servers, 'CollisionA').city,
		b_city: by_name(reversed.servers, 'CollisionB').city
	}, {
		a_code: by_name(direct.servers, 'CollisionA').city_code,
		b_code: by_name(direct.servers, 'CollisionB').city_code,
		a_city: 'Port-A', b_city: 'Port A'
	});
	let c = CTXD.clone(a);
	c.public_name = 'CollisionC';
	let same = normalize({ servers: [ a, c ] });
	ok('servers of exactly the same location stay grouped', length(same.servers) == 2 &&
		same.servers[0].city_code == same.servers[1].city_code && same.servers[0].city == 'Port-A' &&
		same.servers[1].city == 'Port-A', same);
}
{
	let a = CTXD.clone(SAMPLE.servers[0]), b = CTXD.clone(SAMPLE.servers[0]), c = CTXD.clone(SAMPLE.servers[0]);
	a.public_name = 'CollisionA';
	a.location = 'Port-A';
	b.public_name = 'CollisionB';
	b.location = 'Port A';
	c.public_name = 'UnrelatedC';
	c.location = 'port-a-1cc39410';
	let three = normalize({ servers: [ a, b, c ] }), reversed = normalize({ servers: [ c, b, a ] });
	ok('a generated code cannot alias another location\'s plain slug', length(three.servers) == 3 &&
		length(keys(codes(three.servers))) == 3 && length(C.validate_servers(three.servers, A.capabilities)) == 0 &&
		by_name(three.servers, 'CollisionA').city_code != by_name(three.servers, 'UnrelatedC').city_code &&
		by_name(three.servers, 'CollisionB').city_code != by_name(three.servers, 'UnrelatedC').city_code, three);
	eq('the three-location codes and names are order-independent', {
		a: by_name(reversed.servers, 'CollisionA').city_code,
		b: by_name(reversed.servers, 'CollisionB').city_code,
		c: by_name(reversed.servers, 'UnrelatedC').city_code,
		a_city: by_name(reversed.servers, 'CollisionA').city,
		c_city: by_name(reversed.servers, 'UnrelatedC').city
	}, {
		a: by_name(three.servers, 'CollisionA').city_code,
		b: by_name(three.servers, 'CollisionB').city_code,
		c: by_name(three.servers, 'UnrelatedC').city_code,
		a_city: 'Port-A', c_city: 'port-a-1cc39410'
	});
	let cached = CACHE.build_document('airvpn', three.servers);
	ok('the cache keeps all three locations apart', cached.stats.cities == 3 && cached.stats.gateways == 3,
		cached.stats);

	let both = normalize({ servers: [ a, b ] }), pin = by_name(both.servers, 'CollisionA').city_code;
	b.health = 'error';
	let healthy = normalize({ servers: [ a ] });
	cached = CACHE.build_document('airvpn', healthy.servers);
	let selected = SELECT.candidates(cached, 'ch', pin, 'standard');
	ok('another location\'s health change leaves the healthy city code and saved pin intact',
		length(healthy.servers) == 1 && healthy.servers[0].city_code == pin &&
		map(selected, (s) => s.id)[0] == 'CollisionA' && length(selected) == 1,
		{ pin: pin, current: healthy.servers[0].city_code, selected: map(selected, (s) => s.id) });
}
{
	let x = CTXD.clone(SAMPLE.servers[0]), y = CTXD.clone(SAMPLE.servers[0]);
	x.public_name = 'HashA';
	x.location = 'Hash Town';
	y.public_name = 'HashB';
	y.location = 'hash town';
	let hash = (SERVERS != null) ? SERVERS.LOCATION_HASH : null, original = hash ? hash.fn : null;
	if (hash)
		hash.fn = function(v) { return '00000000'; };
	let collided = normalize({ servers: [ x, y ] });
	ok('a forced hash collision drops every row of both locations', length(collided.servers) == 0 &&
		collided.dropped == 2 && collided.collision_locations == 2, collided);
	let e = env();
	e.world.status_doc = { result: 'ok', servers: [ x, y, SAMPLE.servers[0] ] };
	let r = fetch(e);
	if (hash)
		hash.fn = original;
	ok('a collision is logged once without dropping an unrelated location', r.ok === true &&
		length(r.servers) == 1 && r.servers[0].id == 'Achernar' && length(e.j.logs) == 1 &&
		index(e.j.logs[0], '2') >= 0, { result: r, logs: e.j.logs });
}
{
	let real = normalize(FULL), raw = {}, unique = {}, unchanged = true;
	for (let row in FULL.servers)
		raw[row.public_name] = row;
	for (let s in real.servers) {
		unique[s.city_code] = true;
		let source = raw[s.id];
		if (source == null || s.city_code != source.country_code + '-' + plain_slug(source.location) + '-' +
		    location_hash(source.location))
			unchanged = false;
	}
	ok('the whole real answer keeps all 251 rows and all 39 established city codes', real.dropped == 0 &&
		length(real.servers) == 251 && length(keys(unique)) == 39 && unchanged &&
		length(C.validate_servers(real.servers, A.capabilities)) == 0,
		{ dropped: real.dropped, count: length(real.servers), cities: length(keys(unique)), unchanged: unchanged,
		  validation: C.validate_servers(real.servers, A.capabilities) });
}

{
	let e = env();
	e.world.status_doc = SAMPLE;
	let r = fetch(e), q = e.j.requests[0];
	ok('fetch_servers returns the normalized sample before sign-in', r.ok === true && length(r.servers) == 11 &&
		length(e.j.secrets) == 0, r);
	ok('its request is an ordinary keyless GET in normal mode', q != null && q.method == 'GET' &&
		q.headers['API-KEY'] == null && q.timeout == 15 && q.large === false && q.form == null, q);
	ok('dropped rows are reported in exactly one log line', length(e.j.logs) == 1 && index(e.j.logs[0], '8') >= 0,
		e.j.logs);
}
{
	let e = env();
	e.j.secrets.token = W.KEY;
	e.world.status_doc = SAMPLE;
	let r = fetch(e), q = e.j.requests[0];
	ok('an account context still sends no key with the public status request', r.ok === true &&
		q != null && q.headers['API-KEY'] == null, q);
}
{
	let e = env();
	e.j.secrets.token = W.KEY;
	e.j.secrets.cooldown_until = e.t0 + 600;
	e.world.status_doc = SAMPLE;
	let r = fetch(e);
	ok('the public fetch honors a stored account cooldown', r.ok === false && r.error.code == 'rate_limited' &&
		length(e.j.requests) == 0, r);
}
{
	let e = env();
	e.world.result = 'error';
	let r = fetch(e);
	ok('a non-ok status result is a provider error', r.ok === false && r.error.code == 'provider', r);
}
{
	let e = env();
	e.world.status_doc = { result: 'ok' };
	let r = fetch(e);
	ok('a status answer without a server array is a provider error', r.ok === false && r.error.code == 'provider', r);
}
{
	let e = env(), full = [];
	for (let i = 0; i < 260; i++) {
		let row = CTXD.clone(SAMPLE.servers[0]);
		row.public_name = 'Server' + i;
		push(full, row);
	}
	e.world.status_doc = { result: 'ok', servers: full };
	let r = fetch(e), q = e.j.requests[0];
	ok('a 260-row answer works in normal mode, without large mode', r.ok === true && length(r.servers) == 260 &&
		q != null && q.large === false, { result: r, request: q });
	eq('and all 260 normalized rows are valid', C.validate_servers(r.servers, A.capabilities), []);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN SERVER TESTS PASSED');
exit(fails ? 1 : 0);
