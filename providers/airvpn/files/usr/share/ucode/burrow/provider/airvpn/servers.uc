// SPDX-License-Identifier: MIT
// The public status list normalized into contract servers. Only rows which
// can provide both WireGuard entry variants and both address families remain.

'use strict';

const C = require('burrow.contract');

const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
const PORT = 1637;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/;

function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

function text(v) {
	if (type(v) != 'string')
		return '';
	let out = join(' ', split(v, chr(0)));
	return substr(trim(replace(out, /[\r\n\t]+/g, ' ')), 0, C.MAX_TEXT);
}

function slug(v) {
	let out = replace(lc(v), /[^a-z0-9]+/g, '-');
	out = replace(replace(out, /^-+/, ''), /-+$/, '');
	return length(out) ? out : null;
}

// Every location's code carries this short FNV-1a of its exact string, so no
// other row's presence, health or position can change that location's identity.
function fnv(v) {
	let h = 0x811c9dc5;
	for (let i = 0; i < length(v); i++) {
		h = h ^ ord(v, i);
		h = (h * 0x01000193) & 0xffffffff;
	}
	return sprintf('%08x', h);
}

const LOCATION_HASH = { fn: fnv };

function load(v) {
	if (type(v) == 'string' && match(v, /^-?[0-9]+$/) != null)
		v = int(v);
	if (type(v) != 'int' && type(v) != 'double')
		return null;
	if (v < 0)
		return 0;
	if (v > 100)
		return 100;
	return int(v);
}

function endpoint(raw, n) {
	let v4 = raw['ip_v4_in' + n], v6 = raw['ip_v6_in' + n];
	if (!C.is_ip(v4) || index(v4, ':') >= 0 || !C.is_ip(v6) || index(v6, ':') < 0)
		return null;
	return { host: v4, host6: v6, port: PORT, public_key: SERVER_KEY };
}

function one(raw) {
	if (type(raw) != 'object' || (raw.health != 'ok' && raw.health != 'warning'))
		return null;
	if (!plain(raw.public_name) || match(raw.public_name, ID_RE) == null ||
	    !plain(raw.country_code) || match(raw.country_code, /^[a-z]{2}$/) == null)
		return null;
	let city = text(raw.location), city_slug = slug(city);
	if (city_slug == null)
		return null;
	let first = endpoint(raw, 1), third = endpoint(raw, 3);
	if (first == null || third == null)
		return null;
	return {
		id: raw.public_name,
		name: raw.public_name,
		country: raw.country_code,
		city: city,
		city_code: raw.country_code + '-' + city_slug + '-' + LOCATION_HASH.fn(raw.location),
		_location: raw.location,
		load: load(raw.currentload),
		hop_modes: [ 'standard' ],
		ipv6: true,
		endpoints: [ first, third ]
	};
}

function normalize(doc) {
	if (type(doc) != 'object' || type(doc.servers) != 'array')
		return null;
	let out = [], dropped = 0;
	for (let raw in doc.servers) {
		let s = one(raw);
		if (s == null)
			dropped++;
		else
			push(out, s);
	}

	// Check the complete final namespace, not only slugs which needed a
	// suffix. Two different locations with one final code are ambiguous input:
	// every row of every such location is refused, never merged into one city.
	let codes = {};
	for (let s in out) {
		if (codes[s.city_code] == null)
			codes[s.city_code] = {};
		codes[s.city_code][s._location] = true;
	}
	let bad = {};
	for (let code, locations in codes)
		if (length(keys(locations)) > 1)
			for (let s in out)
				if (s.city_code == code)
					bad[s.country + '\n' + s._location] = true;
	let kept = [], collision_locations = length(keys(bad));
	for (let s in out) {
		if (bad[s.country + '\n' + s._location])
			dropped++;
		else
			push(kept, s);
		delete s._location;
	}
	return { servers: kept, dropped: dropped, collision_locations: collision_locations };
}

return { SERVER_KEY, PORT, LOCATION_HASH, normalize };
