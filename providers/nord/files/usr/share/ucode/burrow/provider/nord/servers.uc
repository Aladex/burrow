// SPDX-License-Identifier: MIT
// NordVPN's server list, normalized to the contract's Server
// (docs/provider-contract.md §7). Pure: no ctx, no network — the module
// above fetches the pages and hands each raw server here.
//
// What a raw server becomes:
//   id         its hostname (ee70.nordvpn.com) — what a pin names today
//   endpoint   `station`, the server's IP: the core's underlay gate and
//              endpoint guard key on an address, never on a name
//   hop mode   Double VPN by its hostname (de-nl12.nordvpn.com: enters in
//              de, leaves in nl; the entry is entry_country) or, failing
//              that, its name ("Germany - Netherlands #12"); Onion over VPN
//              by hostname (nl-onion1) or name ("Netherlands Onion #1");
//              anything else single hop. A server serves exactly one mode,
//              so an onion or Double VPN server is never chosen for an
//              ordinary connection.
//   country    ISO 3166 alpha-2. The list's location codes already are;
//              hostnames are too, except that they name the United Kingdom
//              "uk" (uk-fr11 enters there, fr-uk3 leaves there), so every
//              code goes through country_code(), which maps that one.
//   location   the exit: the country and city of its location record, the
//              city code built the way it always was (cc-<city, letters and
//              digits only>), so saved location choices keep matching
//
// A server without a WireGuard key, an IPv4 address, a hostname or a country
// is dropped, and so is one whose `status`, when the record carries one, is
// anything but online. A record without a status is kept.

'use strict';

const PORT = 51820;
const HOSTNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const IPV4_RE = /^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])([.](25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;
const KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;
const COUNTRY_RE = /^[a-z][a-z]$/;
// A country code that is not ISO 3166 alpha-2, and the code that is. The
// live list's Double VPN hostnames enter from ca ch dk fr hk nl se tw uk us:
// all ISO but the United Kingdom, which hostnames call uk and ISO calls gb.
const COUNTRY_ALIASES = { uk: 'gb' };
const TEXT_MAX = 128;

// A string on one line with no NUL byte, the precondition of every shape
// check here. A NUL ends the text for a regex on every ucode, and lc()/uc()
// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so a
// value carrying one would pass a pattern or come out case-folded differently
// from one ucode to the next; it is refused before either.
function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// A country code as the contract has it: ISO 3166 alpha-2, lower case.
function country_code(cc) {
	let c = lc(plain(cc) ? cc : '');
	return COUNTRY_ALIASES[c] || c;
}

function text(v) {
	if (type(v) != 'string')
		return '';
	let t = trim(replace(v, /[[:cntrl:]]/g, ' '));
	return (length(t) > TEXT_MAX) ? substr(t, 0, TEXT_MAX) : t;
}

// The WireGuard public key of the server's wireguard_udp technology.
function public_key(raw) {
	for (let t in ((type(raw.technologies) == 'array') ? raw.technologies : [])) {
		if (type(t) != 'object' || t.identifier != 'wireguard_udp')
			continue;
		for (let m in ((type(t.metadata) == 'array') ? t.metadata : []))
			if (type(m) == 'object' && m.name == 'public_key' && plain(m.value) &&
			    match(m.value, KEY_RE))
				return m.value;
		return null;
	}
	return null;
}

// The location code of a city, as the list has always been keyed.
// A line break is dropped too, named apart from the class: whether a [^...]
// class takes a line break depends on the ucode (upstream 8a8b4d1 compiles a
// regex without the `s` flag with REG_NEWLINE, the ucode of OpenWrt 24.10
// without), and the code must be the same on all of them.
function city_code(cc, city) {
	let slug = replace(lc(city), /[^a-z0-9]|\n/g, '');
	return cc + '-' + (length(slug) ? slug : 'unknown');
}

// Which mode a server serves, and where a Double VPN one enters:
// { mode, entry_country?, entry_name? }.
function classify(hostname, name, cc, country_name) {
	if (match(hostname, /^[a-z][a-z]-onion[0-9]+[.]/) || match(name, / Onion #/))
		return { mode: 'onion' };
	let hm = match(hostname, /^([a-z][a-z])-([a-z][a-z])[0-9]+[.]/);
	if (hm) {
		let entry = country_code(hm[1]);
		return (entry != cc) ? { mode: 'multihop', entry_country: entry } : { mode: 'single' };
	}
	let nm = match(name, /^ *([A-Za-z0-9 ]+)-([A-Za-z0-9 ]+)#/);
	if (nm && lc(trim(nm[1])) != lc(country_name))
		return { mode: 'multihop', entry_name: trim(nm[1]) };
	return { mode: 'single' };
}

// One raw server as a Server, or null when it cannot be used. A Double VPN
// server known only by its name carries `entry_name` until resolve_entries()
// has seen the whole list.
function normalize(raw) {
	if (type(raw) != 'object')
		return null;
	if (raw.status != null && raw.status != 'online')
		return null;
	let hostname = plain(raw.hostname) ? lc(raw.hostname) : '';
	if (!match(hostname, HOSTNAME_RE))
		return null;
	let host = raw.station;
	if (!plain(host) || !match(host, IPV4_RE))
		return null;
	let key = public_key(raw);
	if (!key)
		return null;
	let loc = (type(raw.locations) == 'array') ? raw.locations[0] : null;
	let country = (type(loc) == 'object') ? loc.country : null;
	if (type(country) != 'object')
		return null;
	let cc = country_code(country.code);
	if (!match(cc, COUNTRY_RE))
		return null;
	let country_name = text(country.name);
	let city = (type(country.city) == 'object') ? text(country.city.name) : '';
	let name = text(raw.name) || hostname;
	let kind = classify(hostname, name, cc, country_name);

	let s = {
		id: hostname,
		name: name,
		country: cc,
		city: city,
		city_code: city_code(cc, city),
		hop_modes: [ kind.mode ],
		ipv6: false,
		endpoints: [ { host: host, port: PORT, public_key: key } ]
	};
	if (type(raw.load) == 'int' && raw.load >= 0 && raw.load <= 100)
		s.load = raw.load;
	if (kind.entry_country)
		s.entry_country = kind.entry_country;
	if (kind.entry_name)
		s.entry_name = kind.entry_name;
	return s;
}

// The country names the list uses, with their codes: { lower-case name: cc }.
function note_country(names, raw) {
	let c = (type(raw) == 'object' && type(raw.locations) == 'array' && type(raw.locations[0]) == 'object')
		? raw.locations[0].country : null;
	let cc = (type(c) == 'object') ? country_code(c.code) : '';
	if (type(c) == 'object' && plain(c.name) && match(cc, COUNTRY_RE))
		names[lc(trim(c.name))] = cc;
}

// Double VPN servers known only by name get their entry country from the
// names the whole list used; `entry_name` never leaves this module.
function resolve_entries(servers, names) {
	for (let s in servers) {
		if (s.entry_name == null)
			continue;
		let cc = names[lc(s.entry_name)];
		if (cc && cc != s.country)
			s.entry_country = cc;
		delete s.entry_name;
	}
	return servers;
}

return { PORT, normalize, note_country, resolve_entries, classify, city_code, country_code, public_key };
