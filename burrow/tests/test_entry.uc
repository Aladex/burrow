#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The entry of a hop mode whose entry the core selects (a multi-hop through
// two relays): near the router when the instance names no entry locations,
// one of them when it does, and never in the exit's country while another
// country is left. Also where the router's position comes from (its time
// zone), where the servers' positions are kept (once per city in the list),
// and what the peer and the status say about the entry. Run via
// tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { unlink, symlink, writefile } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const Z = require('burrow.zones');
const S = require('burrow.select');
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const ST = require('burrow.status');
const FILE = require('burrow.cachefile');
const SV = loadfile(HERE + '/fixtures/servers.uc')();
const RUN = getenv('BURROW_RUN_DIR');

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
function near(a, b, tol) {
	return index([ 'int', 'double' ], type(a)) >= 0 && a >= b - tol && a <= b + tol;
}

// ── where the router is: its time zone ───────────────────────────────────
{
	let p = Z.place('Europe/Berlin');
	check('a zone gives its country and the position of its city', p != null && p.country == 'de' &&
		near(p.latitude, 52.5, 0.1) && near(p.longitude, 13.37, 0.1), sprintf('%J', p));
	check('the name an older LuCI wrote, with spaces, is the same zone',
		(Z.place('America/New York') || {}).zone == 'America/New_York');
	check('an older name of a zone is that zone', (Z.place('Europe/Kiev') || {}).country == 'ua' &&
		(Z.place('Asia/Calcutta') || {}).zone == 'Asia/Kolkata');
	check('a zone that names no place gives no position',
		Z.place('UTC') == null && Z.place('Etc/GMT+1') == null && Z.place('') == null && Z.place(null) == null &&
		Z.place('Nowhere/Atlantis') == null);
	check('a part of a zone\'s name is no zone', Z.place('Europe/Ber') == null && Z.place('America/Indiana') == null &&
		Z.place('Europe/Berlin de') == null && Z.place('Europe/Berlin\nde') == null);
	check('every position in the table is on the globe', (function() {
		for (let n in [ 'Pacific/Auckland', 'America/Anchorage', 'Antarctica/McMurdo', 'Asia/Tokyo' ]) {
			let x = Z.place(n);
			if (!x || x.latitude < -90 || x.latitude > 90 || x.longitude < -180 || x.longitude > 180)
				return false;
		}
		return true;
	})());

	global.MOCK_UCI = { system: { cfg01: { '.type': 'system', '.anonymous': true, hostname: 'OpenWrt',
		zonename: 'Europe/Prague' } } };
	check('the router\'s place is its system time zone', (Z.router_place(cursor()) || {}).country == 'cz');
	global.MOCK_UCI = { system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'UTC' } } };
	check('a router left on UTC has none', Z.router_place(cursor()) == null);
	global.MOCK_UCI = { system: { cfg01: { '.type': 'system', '.anonymous': true } } };
	check('nor one without a zone name', Z.router_place(cursor()) == null);
}

// ── distance ─────────────────────────────────────────────────────────────
check('Berlin to Prague is about 280 km', near(S.distance_km({ latitude: 52.52, longitude: 13.40 },
	{ latitude: 50.08, longitude: 14.42 }), 280, 10));
check('half way round the globe is about 20000 km', near(S.distance_km({ latitude: 0, longitude: 0 },
	{ latitude: 0, longitude: 180 }), 20015, 20));

// ── a fleet ──────────────────────────────────────────────────────────────
// Positions are the cities': Berlin, Frankfurt (420 km from Berlin), Prague
// (280), Copenhagen (355), Warsaw (520, three servers), Stockholm (810),
// New York; Brno has none.
const POS = {
	'de-ber': [ 52.52, 13.40 ], 'de-fra': [ 50.11, 8.68 ], 'cz-prg': [ 50.08, 14.42 ],
	'dk-cph': [ 55.68, 12.57 ], 'pl-waw': [ 52.23, 21.01 ], 'se-sto': [ 59.33, 18.07 ],
	'us-nyc': [ 40.71, -74.01 ]
};
function relay(id, cc, city, positioned) {
	let o = { country: substr(cc, 0, 2), city: city, city_code: cc, hop_modes: [ 'standard', 'multi' ],
		hop_port: 3000 + length(id) };
	let s = SV.server(id, o);
	if (positioned !== false && POS[cc]) {
		s.latitude = POS[cc][0];
		s.longitude = POS[cc][1];
	}
	return s;
}
function fleet(positioned) {
	return [
		relay('DE#1', 'de-ber', 'Berlin', positioned), relay('DE#2', 'de-fra', 'Frankfurt', positioned),
		relay('CZ#1', 'cz-prg', 'Prague', positioned), relay('CZ#2', 'cz-brn', 'Brno', positioned),
		relay('DK#1', 'dk-cph', 'Copenhagen', positioned),
		relay('PL#1', 'pl-waw', 'Warsaw', positioned), relay('PL#2', 'pl-waw', 'Warsaw', positioned),
		relay('PL#3', 'pl-waw', 'Warsaw', positioned),
		relay('SE#1', 'se-sto', 'Stockholm', positioned), relay('US#1', 'us-nyc', 'New York', positioned)
	];
}
const BERLIN = Z.place('Europe/Berlin');
const SETTINGS = { hop_mode: 'multi', tier: null, entry_locations: [] };

// What `n` draws give: { ids, cities, bases, shared, none }.
function draws(cache, settings, exit, place, n) {
	let out = { ids: {}, cities: {}, bases: {}, shared: {}, none: 0 };
	for (let i = 0; i < n; i++) {
		let e = S.pick_entry(cache, settings, exit, place);
		if (!e) {
			out.none++;
			continue;
		}
		out.ids[e.server.id] = (out.ids[e.server.id] || 0) + 1;
		out.cities[e.server.city_code] = true;
		out.bases[e.basis] = true;
		out.shared['' + e.shared] = true;
	}
	return out;
}
const sorted_keys = (o) => sort(keys(o));
const same = (a, b) => sprintf('%J', a) == sprintf('%J', b);

// ── positions live on the city, once ─────────────────────────────────────
{
	let doc = SV.doc(fleet());
	let waw = null, brn = null;
	for (let c in doc.countries)
		for (let city in c.cities) {
			if (city.code == 'pl-waw')
				waw = city;
			if (city.code == 'cz-brn')
				brn = city;
		}
	check('a city carries its servers\' position', waw && near(waw.latitude, 52.23, 0.001) &&
		near(waw.longitude, 21.01, 0.001), sprintf('%J', waw ? [ waw.latitude, waw.longitude ] : null));
	check('and its servers do not, each', waw && waw.relays[0].latitude == null && waw.relays[1].longitude == null);
	check('a city without one has none', brn && brn.latitude == null);

	let path = RUN + '/entry_positions.json';
	SV.write(doc, path);
	let back = null;
	FILE.each_country({ path: path }, function(c) {
		for (let city in c.cities)
			if (city.code == 'pl-waw')
				back = city;
	}, { pl: true });
	check('the position is kept in the list on disk', back && near(back.latitude, 52.23, 0.001) &&
		near(back.longitude, 21.01, 0.001), sprintf('%J', back ? [ back.latitude, back.longitude ] : null));
	unlink(path);
}

// ── automatic: near the router ───────────────────────────────────────────
{
	let doc = SV.doc(fleet());
	let exit = S.by_id(doc, 'DE#1');
	let d = draws(doc, SETTINGS, exit, BERLIN, 600);
	check('near a router in Berlin, with the exit in Germany, the entry is within reach of the nearest city',
		same(sorted_keys(d.cities), [ 'cz-prg', 'dk-cph', 'pl-waw' ]),
		sprintf('%J', sorted_keys(d.cities)));
	check('never in the exit\'s country, nor further than that', !d.ids['DE#2'] && !d.ids['SE#1'] && !d.ids['US#1']);
	check('never a city without a position while others have one', !d.ids['CZ#2']);
	check('and said to be near', same(sorted_keys(d.bases), [ 'near' ]) && same(sorted_keys(d.shared), [ 'false' ]),
		sprintf('%J', [ d.bases, d.shared ]));
	let waw = (d.ids['PL#1'] || 0) + (d.ids['PL#2'] || 0) + (d.ids['PL#3'] || 0);
	check('every server inside the reach equally likely: Warsaw, with three of five, about 60%',
		waw >= 600 * 0.45 && waw <= 600 * 0.75, sprintf('%d of 600', waw));

	exit = S.by_id(doc, 'CZ#1');
	d = draws(doc, SETTINGS, exit, BERLIN, 300);
	check('with the exit in Prague, the router\'s own city is the nearest entry, and Frankfurt and Copenhagen in reach',
		same(sorted_keys(d.cities), [ 'de-ber', 'de-fra', 'dk-cph' ]), sprintf('%J', sorted_keys(d.cities)));

	// A router in New York with the exit there: every other city is across
	// the ocean, and the entry is the nearest of them or within reach of it.
	let ny = Z.place('America/New_York');
	exit = S.by_id(doc, 'US#1');
	d = draws(doc, SETTINGS, exit, ny, 300);
	let least = null, nearest = null;
	for (let cc in POS)
		if (substr(cc, 0, 2) != 'us') {
			let km = S.distance_km(ny, { latitude: POS[cc][0], longitude: POS[cc][1] });
			if (least == null || km < least) {
				least = km;
				nearest = cc;
			}
		}
	let reach = true;
	for (let cc in d.cities)
		if (!POS[cc] || S.distance_km(ny, { latitude: POS[cc][0], longitude: POS[cc][1] }) > least + S.NEAR_KM)
			reach = false;
	check('across an ocean, the entry is the nearest city or within reach of it', reach && d.cities[nearest] &&
		!d.cities['us-nyc'], sprintf('%J nearest %s', sorted_keys(d.cities), nearest));
}

// ── automatic, without a position ────────────────────────────────────────
{
	let doc = SV.doc(fleet());
	let exit = S.by_id(doc, 'DE#1');
	let d = draws(doc, SETTINGS, exit, null, 600);
	check('a router without a place enters anywhere outside the exit\'s country',
		same(sorted_keys(d.cities), [ 'cz-brn', 'cz-prg', 'dk-cph', 'pl-waw', 'se-sto', 'us-nyc' ]),
		sprintf('%J', sorted_keys(d.cities)));
	check('and says so', same(sorted_keys(d.bases), [ 'anywhere' ]));

	let bare = SV.doc(fleet(false));
	d = draws(bare, SETTINGS, S.by_id(bare, 'DE#1'), BERLIN, 400);
	check('so does a list without positions, wherever the router is',
		same(sorted_keys(d.bases), [ 'anywhere' ]) && !d.ids['DE#2'] && d.ids['US#1'] > 0, sprintf('%J', d));

	let lone = SV.doc([ relay('DE#1', 'de-ber', 'Berlin'), relay('DE#2', 'de-fra', 'Frankfurt') ]);
	d = draws(lone, SETTINGS, S.by_id(lone, 'DE#1'), BERLIN, 20);
	check('when only the exit\'s country is left, the entry is there and that is said',
		same(sorted_keys(d.ids), [ 'DE#2' ]) && same(sorted_keys(d.shared), [ 'true' ]), sprintf('%J', d));
}

// ── chosen locations ─────────────────────────────────────────────────────
{
	let doc = SV.doc(fleet());
	let exit = S.by_id(doc, 'DE#1');
	let d = draws(doc, { ...SETTINGS, entry_locations: [ 'de', 'se' ] }, exit, BERLIN, 200);
	check('chosen locations leave out the exit\'s country while another is chosen',
		same(sorted_keys(d.ids), [ 'SE#1' ]) && same(sorted_keys(d.bases), [ 'chosen' ]) &&
		same(sorted_keys(d.shared), [ 'false' ]), sprintf('%J', d));
	d = draws(doc, { ...SETTINGS, entry_locations: [ 'us', 'se-sto' ] }, exit, BERLIN, 200);
	check('and are taken as they are, however far', same(sorted_keys(d.ids), [ 'SE#1', 'US#1' ]), sprintf('%J', d));
	d = draws(doc, { ...SETTINGS, entry_locations: [ 'de' ] }, exit, BERLIN, 50);
	check('a choice of the exit\'s country alone is honoured, and said to share it',
		same(sorted_keys(d.ids), [ 'DE#2' ]) && same(sorted_keys(d.shared), [ 'true' ]) &&
		same(sorted_keys(d.bases), [ 'chosen' ]), sprintf('%J', d));
	d = draws(doc, { ...SETTINGS, entry_locations: [ 'de-ber' ] }, exit, BERLIN, 20);
	check('the exit itself is never its own entry', d.none == 20 && length(keys(d.ids)) == 0, sprintf('%J', d));
}

// ── the edge of the reach ────────────────────────────────────────────────
// A router at 50N 10E with a city on it, one 499.5 km north and one 500.5 km
// north, all outside the exit's country: the first two are in reach, the
// third is not.
{
	let home = { latitude: 50, longitude: 10 };
	let at = function(id, cc, lat) {
		let s = SV.server(id, { country: substr(cc, 0, 2), city: cc, city_code: cc, hop_modes: [ 'multi' ],
			hop_port: 3300 });
		s.latitude = lat;
		s.longitude = 10;
		return s;
	};
	let doc = SV.doc([ at('AA#1', 'aa-one', 50), at('BB#1', 'bb-two', 54.4921), at('CC#1', 'cc-three', 54.5011),
		at('XX#1', 'xx-exit', 0) ]);
	let inside = S.distance_km(home, { latitude: 54.4921, longitude: 10 });
	let outside = S.distance_km(home, { latitude: 54.5011, longitude: 10 });
	check('the two cities lie half a kilometre either side of the edge', inside > 499 && inside < 500 &&
		outside > 500 && outside < 501, sprintf('%.3f and %.3f km', inside, outside));
	let d = draws(doc, SETTINGS, S.by_id(doc, 'XX#1'), home, 300);
	check('a city 499.5 km further than the nearest is in reach, one 500.5 km further is not',
		d.ids['AA#1'] > 0 && d.ids['BB#1'] > 0 && !d.ids['CC#1'], sprintf('%J', d.ids));
}

// ── one list for both walks ──────────────────────────────────────────────
// A near entry reads the list twice: once for how far the nearest city is,
// once to draw. A refresh that replaces the file in between must not mix the
// two: the reach of one list applied to the cities of another can leave no
// entry at all although each list has one.
{
	let path = RUN + '/entry_generations.json';
	let first = SV.doc([ relay('DE#1', 'de-ber', 'Berlin'), relay('CZ#1', 'cz-prg', 'Prague') ]);
	let second = SV.doc([ relay('DE#1', 'de-ber', 'Berlin'), relay('US#1', 'us-nyc', 'New York') ]);
	check('the first list is published', SV.write(first, path));
	let walk = FILE.each_country, walks = 0, published = null;
	FILE.each_country = function(src, fn, codes) {
		let ran = walk(src, fn, codes);
		if (++walks == 1)
			published = SV.write(second, path);
		return ran;
	};
	let e = null;
	try {
		e = S.pick_entry({ path: path }, SETTINGS, relay('DE#1', 'de-ber', 'Berlin'), BERLIN);
	} catch (err) {
		e = { error: '' + err };
	}
	FILE.each_country = walk;
	check('a refresh lands between the two walks', walks == 2 && published === true, sprintf('%d walks', walks));
	check('the entry still comes, from the list the first walk read', e != null && e.server &&
		e.server.id == 'CZ#1' && e.basis == 'near', sprintf('%J', e));
	let again = S.pick_entry({ path: path }, SETTINGS, relay('DE#1', 'de-ber', 'Berlin'), BERLIN);
	check('and the next pick reads the new list', again != null && again.server.id == 'US#1', sprintf('%J', again));
	let held = { path: path };
	FILE.hold(held);
	check('a held list is released again', held.fh != null && (FILE.release(held), held.fh == null));

	// A list that cannot be held: no entry, and the reason the walk gives,
	// as for any other reader of a list that is not there.
	let exit = S.by_id({ path: path }, 'DE#1');
	unlink(path);
	let gone = { path: path };
	let none = null;
	try {
		none = S.pick_entry(gone, SETTINGS, exit, BERLIN);
	} catch (err) {
		none = { error: '' + err };
	}
	check('a list removed after the exit was picked gives no entry, and says it is missing', none == null &&
		gone.error == 'missing', sprintf('%J / %J', none, gone.error));
	symlink(path, path);
	let looped = { path: path };
	try {
		none = S.pick_entry(looped, SETTINGS, exit, BERLIN);
	} catch (err) {
		none = { error: '' + err };
	}
	check('so does one that cannot be opened', none == null && looped.error == 'missing',
		sprintf('%J / %J', none, looped.error));
	unlink(path);

	// A hold that fails although the list is there (it was being replaced):
	// no entry, and the list is not walked unheld, where its two walks could
	// read two lists.
	check('a list is published again', SV.write(first, path));
	let hold = FILE.hold, scans = 0;
	FILE.hold = function(src) { return src; };
	FILE.each_country = function(src, fn, codes) {
		scans++;
		return walk(src, fn, codes);
	};
	let unheld = { path: path };
	none = S.pick_entry(unheld, SETTINGS, exit, BERLIN);
	FILE.hold = hold;
	FILE.each_country = walk;
	check('a list that could not be held gives no entry, unread, and says why', none == null && scans == 0 &&
		unheld.error == 'missing', sprintf('%J, %d walks, %J', none, scans, unheld.error));

	// A held list that is damaged: the walk's reason comes out of the held
	// reader to the caller.
	writefile(path, 'not a server list\n');
	let damaged = { path: path };
	none = S.pick_entry(damaged, SETTINGS, exit, BERLIN);
	check('a held list that is damaged gives no entry and says it is invalid', none == null &&
		damaged.error == 'invalid', sprintf('%J / %J', none, damaged.error));
	unlink(path);
}

// ── the peer and the status ──────────────────────────────────────────────
{
	global.MOCK_UCI = {
		burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', hop_mode: 'multi' } },
		network: {}, firewall: {}, dhcp: {},
		system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
	};
	let uci = cursor();
	let res = I.resolve(uci, 'main');
	let reg = R.ensure(uci, res);
	check('a key is registered', reg.ok === true, sprintf('%J', reg));
	let doc = SV.doc(fleet());
	let exit = S.by_id(doc, 'DE#1');
	let env = { res: res, cache: doc, reg: reg.registration, uci: uci };
	A.connect_one(uci, 'burrow', exit, env);
	let peer = null;
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	check('the apply enters near the router\'s time zone', peer && index([ 'CZ#1', 'DK#1', 'PL#1', 'PL#2', 'PL#3' ],
		peer.burrow_entry) >= 0, peer ? peer.burrow_entry : null);
	check('and stamps where the entry is and how it was chosen', peer && peer.burrow_entry_country ==
		substr(peer.burrow_entry_city || '', 0, 2) && peer.burrow_entry_basis == 'near', sprintf('%J', peer));

	let st = ST.status(uci, 'main');
	let det = st.entry_detail || {};
	check('the status names the entry, its place and the reason', st.entry == peer.burrow_entry &&
		det.country == peer.burrow_entry_country && det.city == peer.burrow_entry_city && det.basis == 'near' &&
		det.same_country === false && det.zone == 'Europe/Berlin', sprintf('%J', st.entry_detail));

	let saved = A.current_peer(uci, 'burrow');
	A.write_relay(uci, 'burrow', exit, A.build_peer(env, exit).peer, res.s, null);
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	check('a peer written without an entry carries no entry stamps', peer.burrow_entry == null &&
		peer.burrow_entry_country == null && peer.burrow_entry_city == null && peer.burrow_entry_basis == null,
		sprintf('%J', peer));
	A.restore_peer(uci, 'burrow', saved);
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	check('a rollback puts the entry stamps back', peer.burrow_entry == saved.entry &&
		peer.burrow_entry_country == saved.entry_country && peer.burrow_entry_city == saved.entry_city &&
		peer.burrow_entry_basis == 'near', sprintf('%J', peer));

	// A failed attempt at an exit in another country, rolled back: the exit's
	// place comes back with the exit, so the status compares the entry with
	// the exit it really goes with.
	let before = ST.status(uci, 'main');
	let cz = S.by_id(doc, 'CZ#1');
	let tried = A.build_peer(env, cz);
	A.write_relay(uci, 'burrow', cz, tried.peer, res.s, tried.entry, tried.entry_basis);
	check('the attempt stamps its own exit', uci.get('network', 'burrow', 'burrow_country_code') == 'cz');
	A.restore_peer(uci, 'burrow', saved);
	let after = ST.status(uci, 'main');
	check('a rollback puts the exit\'s place back with the exit', after.gateway == 'DE#1' &&
		uci.get('network', 'burrow', 'burrow_country_code') == 'de' &&
		uci.get('network', 'burrow', 'burrow_city_code') == 'de-ber',
		sprintf('%J', [ after.gateway, after.location ]));
	check('so the status after it is the status before the attempt', sprintf('%J', [ after.entry, after.entry_detail,
		after.location ]) == sprintf('%J', [ before.entry, before.entry_detail, before.location ]) &&
		after.entry_detail.same_country === false, sprintf('%J', [ after.entry_detail, after.location ]));

	global.MOCK_UCI.burrow.main.entry_locations = [ 'de' ];
	res = I.resolve(uci, 'main');
	env.res = res;
	A.connect_one(uci, 'burrow', exit, env);
	st = ST.status(uci, 'main');
	check('an entry the chosen locations put in the exit\'s country is reported as such',
		st.entry == 'DE#2' && st.entry_detail.basis == 'chosen' && st.entry_detail.same_country === true,
		sprintf('%J', [ st.entry, st.entry_detail ]));

	delete global.MOCK_UCI.burrow.main.entry_locations;
	global.MOCK_UCI.system.cfg01.zonename = 'UTC';
	res = I.resolve(uci, 'main');
	env.res = res;
	A.connect_one(uci, 'burrow', exit, env);
	st = ST.status(uci, 'main');
	check('a router on UTC enters anywhere but the exit\'s country, and the status says its zone is no place',
		st.entry_detail.basis == 'anywhere' && st.entry_detail.zone == null && st.entry_detail.country != 'de',
		sprintf('%J', st.entry_detail));
	// The reason is the one the entry was chosen for: setting the zone
	// afterwards changes the next choice, not the account of this one.
	global.MOCK_UCI.system.cfg01.zonename = 'Europe/Berlin';
	st = ST.status(uci, 'main');
	check('a zone set after the connect does not rewrite why this entry was picked anywhere',
		st.entry_detail.basis == 'anywhere' && st.entry_detail.zone == null, sprintf('%J', st.entry_detail));
	env.cache = SV.doc(fleet(false));
	A.connect_one(uci, 'burrow', S.by_id(env.cache, 'DE#1'), env);
	global.MOCK_UCI.system.cfg01.zonename = 'UTC';
	st = ST.status(uci, 'main');
	check('nor does a zone cleared after it: a list without positions stays the reason',
		st.entry_detail.basis == 'anywhere' && st.entry_detail.zone == 'Europe/Berlin', sprintf('%J', st.entry_detail));
	env.cache = doc;

	// A pinned entry server: it is the entry, whatever the locations or the
	// router's place, even in the exit's own country.
	global.MOCK_UCI.system.cfg01.zonename = 'Europe/Berlin';
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'US#1';
	res = I.resolve(uci, 'main');
	env.res = res;
	check('the pin is read from the instance', res.s.entry_fixed_server == 'US#1', res.s.entry_fixed_server);
	A.connect_one(uci, 'burrow', exit, env);
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	st = ST.status(uci, 'main');
	check('a pinned entry is the entry, however far from the router', peer.burrow_entry == 'US#1' &&
		st.entry_detail.basis == 'pinned' && st.entry_detail.zone == null, sprintf('%J', st.entry_detail));
	check('and the status names the pin, with nothing against it', sprintf('%J', st.entry_pin) ==
		sprintf('%J', { server: 'US#1', unmet: null }), sprintf('%J', st.entry_pin));
	global.MOCK_UCI.burrow.main.entry_locations = [ 'pl' ];
	res = I.resolve(uci, 'main');
	env.res = res;
	A.connect_one(uci, 'burrow', exit, env);
	check('it wins over chosen entry locations', ST.status(uci, 'main').entry == 'US#1');
	delete global.MOCK_UCI.burrow.main.entry_locations;
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'DE#2';
	res = I.resolve(uci, 'main');
	env.res = res;
	A.connect_one(uci, 'burrow', exit, env);
	st = ST.status(uci, 'main');
	check('a pin in the exit\'s own country is used, and said to share it', st.entry == 'DE#2' &&
		st.entry_detail.basis == 'pinned' && st.entry_detail.same_country === true, sprintf('%J', st.entry_detail));
	let b = A.build_peer(env, S.by_id(doc, 'DE#2'));
	check('the pinned entry is never its own exit: that server is skipped as an exit', b.peer == null &&
		index(b.error || '', 'pinned entry server DE#2 is this exit') >= 0, sprintf('%J', b.error));
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'XX#9';
	res = I.resolve(uci, 'main');
	env.res = res;
	b = A.build_peer(env, exit);
	check('a pinned entry gone from the list gives no peer, and says so', b.peer == null &&
		index(b.error || '', 'the pinned entry server XX#9 is not in the server list') >= 0, sprintf('%J', b.error));
	let standard_only = SV.doc([ ...fleet(), relay('NL#7', 'nl-ams', 'Amsterdam') ]);
	for (let c in standard_only.countries)
		for (let ci in c.cities)
			for (let r in ci.relays)
				if (r.id == 'NL#7')
					r.hop_modes = [ 'standard' ];
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'NL#7';
	res = I.resolve(uci, 'main');
	env.res = res;
	b = A.build_peer({ ...env, cache: standard_only }, exit);
	check('so does one that does not carry the hop mode', b.peer == null &&
		index(b.error || '', 'the pinned entry server NL#7 does not serve hop mode "multi"') >= 0, sprintf('%J', b.error));
	// A pinned entry the account's plan does not include is refused as a
	// pinned exit outside the plan is.
	let tiered = SV.doc(fleet());
	for (let c in tiered.countries)
		for (let ci in c.cities)
			for (let r in ci.relays)
				r.tier = (r.id == 'US#1') ? 1 : 0;
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'US#1';
	res = I.resolve(uci, 'main');
	b = A.build_peer({ ...env, res: { ...res, s: { ...res.s, tier: 0 } }, cache: tiered }, S.by_id(tiered, 'DE#1'));
	check('a pinned entry outside the account\'s plan gives no peer, and says so', b.peer == null &&
		index(b.error || '', 'the pinned entry server US#1 is not in this account\'s plan') >= 0, sprintf('%J', b.error));
	delete global.MOCK_UCI.burrow.main.entry_fixed_server;
	res = I.resolve(uci, 'main');
	env.res = res;

	global.MOCK_UCI.burrow.main.hop_mode = 'standard';
	res = I.resolve(uci, 'main');
	env.res = res;
	A.connect_one(uci, 'burrow', relay('NL#1', 'nl-ams', 'Amsterdam'), env);
	st = ST.status(uci, 'main');
	check('a one-hop instance has no entry to report', st.entry == null && st.entry_detail == null,
		sprintf('%J', [ st.entry, st.entry_detail ]));
	R.forget('main');
}

if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
printf('\nALL TESTS PASSED\n');
