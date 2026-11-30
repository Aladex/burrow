// SPDX-License-Identifier: MIT
// Mullvad's relay lists, normalized into contract Servers.
//
//   GET /app/v1/relays          — public; locations, the WireGuard port
//                                 ranges and gateways, and every relay
//   GET /www/relays/wireguard/  — public; the same relays, plus each one's
//                                 multihop_port
//
// Both are public: the server picker works before sign-in. The first is the
// list the official app's relay selection reads; the second is the only
// place multihop_port is published, so it is merged in by hostname. Without
// it a relay can still be connected to directly, and only the multihop mode
// is missing.
//
// A relay becomes one Server: id and name = hostname, country = the prefix
// of its location ("se-got" -> "se"), city_code = the location, city = that
// location's city name, no load (Mullvad publishes none), ipv6 = true (every
// relay has an IPv6 ingress address, and capabilities.ipv6 is 'all'), one
// endpoint { host: IPv4 ingress, host6: IPv6 ingress, port: 51820,
// public_key, hop_port: multihop_port }, and the feature 'owned' for
// Mullvad's own hardware. Inactive relays and relays missing an address or a
// key are dropped. Relay `weight` (the app's selection weight) is not kept:
// the core's selection is uniform within the filters.

'use strict';

const C = require('burrow.contract');

const RELAYS_URL = 'https://api.mullvad.net/app/v1/relays';
const WWW_URL = 'https://api.mullvad.net/www/relays/wireguard/';
// About 700 KB and 300 KB today; both are read in large mode, which keeps
// them clear of the 1 MiB pipe cap of a normal response as they grow.
const LIST_MAX = 8 * 1024 * 1024;
const PORT = 51820;
const LOCATION_RE = /^([a-z]{2})-[a-z0-9]+(-[a-z0-9]+)*$/;

// A string on one line with no NUL byte (burrow.provider.mullvad.api plain).
function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// The WireGuard port ranges of the relay list, checked live: every relay
// listens on all of them. The `port` option has to fall inside one.
const PORT_RANGES = [ [ 53, 53 ], [ 123, 123 ], [ 4000, 33433 ], [ 33565, 51820 ], [ 52001, 60000 ] ];

function in_port_ranges(p) {
	if (type(p) != 'int')
		return false;
	for (let r in PORT_RANGES)
		if (p >= r[0] && p <= r[1])
			return true;
	return false;
}

function text(v) {
	return (type(v) == 'string') ? substr(replace(v, /[\r\n\t]+/g, ' '), 0, C.MAX_TEXT) : '';
}

// hostname -> multihop_port, from the www list (already parsed).
function hop_ports(www) {
	let out = {};
	for (let r in (type(www) == 'array' ? www : [])) {
		if (type(r) != 'object' || type(r.hostname) != 'string')
			continue;
		if (r.type != null && r.type != 'wireguard')
			continue;
		let p = r.multihop_port;
		if (type(p) == 'int' && p > 0 && p < 65536)
			out[r.hostname] = p;
	}
	return out;
}

// One relay of the app list as a Server, or null when it cannot be used.
function normalize(relay, locations, ports) {
	if (type(relay) != 'object' || relay.active !== true)
		return null;
	let id = relay.hostname;
	if (!plain(id) || !match(id, /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/))
		return null;
	let loc = relay.location;
	let lm = plain(loc) ? match(loc, LOCATION_RE) : null;
	if (!lm)
		return null;
	if (!C.is_ip(relay.ipv4_addr_in) || index(relay.ipv4_addr_in, ':') >= 0 ||
	    !C.is_ip(relay.ipv6_addr_in) || index(relay.ipv6_addr_in, ':') < 0 || !C.is_wg_key(relay.public_key))
		return null;
	// A location the list does not describe is not a place the page can
	// show or the selection can match: the relay is dropped.
	let place = (type(locations) == 'object') ? locations[loc] : null;
	if (type(place) != 'object')
		return null;
	let ep = { host: relay.ipv4_addr_in, host6: relay.ipv6_addr_in, port: PORT, public_key: relay.public_key };
	let modes = [ 'standard' ];
	if (ports[id] != null) {
		ep.hop_port = ports[id];
		push(modes, 'multihop');
	}
	let s = {
		id: id,
		name: id,
		country: lm[1],
		city: text(place.city),
		city_code: loc,
		load: null,
		hop_modes: modes,
		ipv6: true,
		endpoints: [ ep ]
	};
	// The city's position, which the core selects a multihop entry near the
	// router by. A location without a usable one only loses that.
	let lat = place.latitude, lon = place.longitude;
	if (index([ 'int', 'double' ], type(lat)) >= 0 && lat >= -90 && lat <= 90 &&
	    index([ 'int', 'double' ], type(lon)) >= 0 && lon >= -180 && lon <= 180) {
		s.latitude = lat;
		s.longitude = lon;
	}
	if (relay.owned === true)
		s.features = [ 'owned' ];
	return s;
}

return { RELAYS_URL, WWW_URL, LIST_MAX, PORT, PORT_RANGES, in_port_ranges, hop_ports, normalize };
