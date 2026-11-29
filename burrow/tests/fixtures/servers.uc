// SPDX-License-Identifier: MIT
// Contract Server records and cache documents for the core's tests, so a
// test states only what it is about and gets a valid record for the rest.
//
//   const SV = loadfile(<tests>/fixtures/servers.uc)();
//   let s = SV.server('NL#1', { country: 'nl', city: 'Amsterdam', ipv6: true });
//   let doc = SV.doc([ s, … ]);          // burrow.cache build_document('local', …)
//   SV.write(doc, path)                   // burrow.cache write_cache
//
// Defaults: hop mode 'standard', one endpoint 192.0.2.<n>:51820 with a valid
// key, no IPv6, city 'City' in the given country. `opts.host`, `opts.port`,
// `opts.key`, `opts.hop_port`, `opts.endpoints` replace the endpoint parts.

'use strict';

const _cache = require('burrow.cache');

const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
let seq = 0;

function slug(s) {
	let x = replace(lc(s || 'city'), /[^a-z0-9]/g, '');
	return length(x) ? x : 'city';
}

function server(id, opts) {
	opts = opts || {};
	seq++;
	let country = opts.country || 'nl';
	let city = (opts.city != null) ? opts.city : 'City';
	let ep = { host: opts.host || sprintf('192.0.2.%d', (seq % 250) + 1), port: opts.port || 51820,
		public_key: opts.key || KEY };
	if (opts.hop_port)
		ep.hop_port = opts.hop_port;
	let s = {
		id: id,
		name: opts.name || id,
		country: country,
		city: city,
		city_code: opts.city_code || (country + '-' + slug(city)),
		load: (opts.load != null) ? opts.load : 42,
		score: (opts.score != null) ? opts.score : 1.5,
		hop_modes: opts.hop_modes || [ 'standard' ],
		ipv6: opts.ipv6 === true,
		features: opts.features || [],
		endpoints: opts.endpoints || [ ep ]
	};
	if (opts.entry_country)
		s.entry_country = opts.entry_country;
	if (opts.aliases)
		s.aliases = opts.aliases;
	return s;
}

function doc(servers, provider) {
	return _cache.build_document(provider || 'local', servers);
}

function write(d, path) {
	return _cache.write_cache(d, path);
}

return { KEY, server, doc, write };
