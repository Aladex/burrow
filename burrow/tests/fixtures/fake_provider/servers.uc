// SPDX-License-Identifier: MIT
// The fake provider's server-record normalizer, as a helper module of the
// provider's own. It is here so the contract suite has a provider-owned
// dependency to check: every file under the provider's directory is held to
// the same source rules as the entry module.

'use strict';

function slug(v) {
	return replace(lc(v || 'unknown'), /[^a-z0-9]/g, '');
}

function normalize(r) {
	let cc = lc(r.cc);
	let s = {
		id: r.host,
		name: r.name,
		country: cc,
		city: r.city,
		city_code: cc + '-' + slug(r.city),
		load: r.load,
		hop_modes: r.modes,
		ipv6: r.ipv6 ? true : false,
		features: r.p2p ? [ 'p2p' ] : [],
		endpoints: [ { host: r.ip, port: 51820, public_key: r.key } ]
	};
	if (r.hop_port)
		s.endpoints[0].hop_port = r.hop_port;
	if (r.ip6)
		s.endpoints[0].host6 = r.ip6;
	if (r.entry_cc)
		s.entry_country = lc(r.entry_cc);
	if (r.lat != null && r.lon != null) {
		s.latitude = r.lat;
		s.longitude = r.lon;
	}
	return s;
}

return { normalize };
