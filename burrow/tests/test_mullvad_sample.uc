#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The trimmed real relay lists in tests/fixtures/mullvad_*_sample.json against
// what docs/provider-contract.md says the Mullvad API provides ("Fit check:
// Mullvad"). The samples were fetched from the public, unauthenticated
// endpoints and trimmed: six relays and their locations, one bridge relay,
// the long address arrays cut to two entries; nothing else was edited. The Mullvad provider is written from
// this verified shape, so a claim in the document that the data does not
// back up fails here instead of there.
//
// The second half maps the sample onto the contract the way the document
// describes and runs the contract's own validators on the result: the claim
// "Mullvad fits the contract without a core change" is checked on real data,
// not argued.

'use strict';

import { readfile } from 'fs';

const C = require('burrow.contract');
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const app = json(readfile(HERE + '/fixtures/mullvad_relays_sample.json'));
const www = json(readfile(HERE + '/fixtures/mullvad_www_relays_sample.json'));

let fails = 0;
function ok(l, c, extra) {
	if (c)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s%s\n', l, extra ? sprintf(' %J', extra) : '');
	}
}

// ── app/v1/relays: the top-level structure ───────────────────────────────
ok('app/v1/relays has locations, wireguard, bridge and openvpn',
	type(app.locations) == 'object' && type(app.wireguard) == 'object' &&
	type(app.bridge) == 'object' && type(app.openvpn) == 'object');
let wg = app.wireguard;
ok('wireguard carries the relays', type(wg.relays) == 'array' && length(wg.relays) > 0);
ok('wireguard.port_ranges is a list of inclusive [low, high] pairs',
	type(wg.port_ranges) == 'array' && length(wg.port_ranges) > 0 &&
	length(filter(wg.port_ranges, function(r) {
		return type(r) == 'array' && length(r) == 2 && type(r[0]) == 'int' && r[0] <= r[1];
	})) == length(wg.port_ranges));
ok('51820 lies in one of the port ranges',
	length(filter(wg.port_ranges, function(r) { return r[0] <= 51820 && 51820 <= r[1]; })) == 1);
ok('wireguard.ipv4_gateway is an IPv4 address (the in-tunnel resolver)',
	C.is_ip(wg.ipv4_gateway) && index(wg.ipv4_gateway, ':') < 0);
ok('wireguard.ipv6_gateway is an IPv6 address', C.is_ip(wg.ipv6_gateway) && index(wg.ipv6_gateway, ':') >= 0);

// ── locations ────────────────────────────────────────────────────────────
let loc_ok = true;
for (let code, l in app.locations)
	if (!match(code, /^[a-z]{2}-[a-z]+$/) || type(l.city) != 'string' || type(l.country) != 'string' ||
	    index([ 'int', 'double' ], type(l.latitude)) < 0 || index([ 'int', 'double' ], type(l.longitude)) < 0)
		loc_ok = false;
ok('every location is keyed "<cc>-<city>" and carries city, country, latitude, longitude', loc_ok);

// ── relays ───────────────────────────────────────────────────────────────
let fields_ok = true, missing = [];
for (let r in wg.relays)
	for (let f in [ 'hostname', 'location', 'active', 'owned', 'provider', 'ipv4_addr_in',
	                'public_key', 'weight', 'include_in_country' ])
		if (r[f] == null) {
			fields_ok = false;
			push(missing, r.hostname + '.' + f);
		}
ok('every relay carries hostname, location, active, owned, provider, ipv4_addr_in, public_key, ' +
	'weight, include_in_country', fields_ok, missing);
ok('every relay location is a key of locations',
	length(filter(wg.relays, function(r) { return app.locations[r.location] == null; })) == 0);
ok('every relay public key is a WireGuard key',
	length(filter(wg.relays, function(r) { return !C.is_wg_key(r.public_key); })) == 0);
ok('every relay ipv4_addr_in is an IPv4 literal',
	length(filter(wg.relays, function(r) { return !C.is_ip(r.ipv4_addr_in) || index(r.ipv4_addr_in, ':') >= 0; })) == 0);
ok('at least one relay has an IPv6 entry address',
	length(filter(wg.relays, function(r) { return C.is_ip(r.ipv6_addr_in) && index(r.ipv6_addr_in, ':') >= 0; })) > 0);
ok('the sample holds an inactive relay (active false), which the provider must drop',
	length(filter(wg.relays, function(r) { return r.active === false; })) > 0);
ok('the sample holds a relay of weight 0', length(filter(wg.relays, function(r) { return r.weight === 0; })) > 0);
// What the document says is NOT there, so nobody builds on it.
ok('relays carry no load figure (the contract\'s load stays null for Mullvad)',
	length(filter(wg.relays, function(r) { return r.load != null; })) == 0);
ok('relays in app/v1 carry no multihop_port',
	length(filter(wg.relays, function(r) { return r.multihop_port != null; })) == 0);

// ── www/relays/wireguard: the multihop port ──────────────────────────────
let by_host = {};
for (let r in wg.relays)
	by_host[r.hostname] = r;
ok('the www list covers the same relays', type(www) == 'array' && length(www) == length(wg.relays) &&
	length(filter(www, function(w) { return by_host[w.hostname] == null; })) == 0);
ok('every www relay carries an integer multihop_port',
	length(filter(www, function(w) { return !(type(w.multihop_port) == 'int' && w.multihop_port > 0); })) == 0);
ok('www pubkey equals the app/v1 public_key of the same relay',
	length(filter(www, function(w) { return w.pubkey != by_host[w.hostname].public_key; })) == 0);
ok('www ipv4_addr_in equals the app/v1 one',
	length(filter(www, function(w) { return w.ipv4_addr_in != by_host[w.hostname].ipv4_addr_in; })) == 0);

// ── the mapping onto the contract (docs, "Fit check: Mullvad") ───────────
let port_of = {};
for (let w in www)
	port_of[w.hostname] = w.multihop_port;

const CAPS = {
	login: 'account_number',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true }, { id: 'multihop', entry: 'select', ipv6: true } ],
	ipv6: 'all',
	dns: [ { id: 'standard', v4: [ wg.ipv4_gateway ], v6: [ wg.ipv6_gateway ] },
	       { id: 'block_ads', v4: [ '100.64.0.1' ] } ],
	device_limit: 5,
	key_source: 'core',
	servers_need_login: false,
	features: [ 'owned', 'daita' ],
	options: []
};
ok('the Mullvad capabilities in the document are valid', length(C.validate_capabilities(CAPS)) == 0,
	C.validate_capabilities(CAPS));

let servers = [];
for (let r in wg.relays) {
	if (r.active !== true)
		continue;
	let l = app.locations[r.location];
	let feats = [];
	if (r.owned)
		push(feats, 'owned');
	if (r.daita || (r.features && r.features.daita))
		push(feats, 'daita');
	let ep = { host: r.ipv4_addr_in, port: 51820, public_key: r.public_key,
		hop_port: port_of[r.hostname] };
	if (r.ipv6_addr_in)
		ep.host6 = r.ipv6_addr_in;
	push(servers, {
		id: r.hostname, name: r.hostname,
		country: split(r.location, '-')[0], city: l.city, city_code: r.location,
		load: null, score: null,
		hop_modes: [ 'standard', 'multihop' ],
		ipv6: true, features: feats,
		endpoints: [ ep ],
		raw: { weight: r.weight }
	});
}
let sp = C.validate_servers(servers, CAPS);
ok('the active relays normalize into valid contract servers', length(sp) == 0, sp);

// Multihop as Mullvad documents it for third-party clients: one peer, the
// ENTRY relay's address, the EXIT relay's multihop_port (carried as the exit
// endpoint's hop_port) and the EXIT relay's public key.
let exit_relay = servers[0], entry = servers[1];
let mh = { endpoint_host: entry.endpoints[0].host, endpoint_port: exit_relay.endpoints[0].hop_port,
	public_key: exit_relay.endpoints[0].public_key, allowed_ips: [ '0.0.0.0/0', '::/0' ] };
ok('a multihop peer built from two relays is a valid contract peer', length(C.validate_peer(mh)) == 0,
	C.validate_peer(mh));
// Device registration answers addresses in CIDR form (mullvad-api device.rs);
// a registration of that shape fits. The prefixes are an assumption until
// a live answer confirms them — the document says so.
let reg = { id: 'device-id', name: 'burrow main', addresses: [ '10.140.0.2/32', 'fc00:bbbb:bbbb:bb01::2/128' ] };
ok('a device registration of the documented shape is a valid contract registration',
	length(C.validate_registration(reg, CAPS)) == 0, C.validate_registration(reg, CAPS));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL MULLVAD SAMPLE TESTS PASSED');
exit(fails ? 1 : 0);
