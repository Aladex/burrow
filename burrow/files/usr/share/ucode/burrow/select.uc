// SPDX-License-Identifier: MIT
// Shared server selection over a provider's cache document. Pure and
// testable; used by both the apply path (single pick) and the rotation
// worker (try many).
//
// Selection filters on what the contract normalizes and nothing else
// (docs/provider-contract.md, "What the core guarantees"): the hop modes a
// server lists, its country and city code, its id and aliases for a pin, and
// Server.ipv6 for the IPv6 requirement. Every hop mode is a separate fleet:
// a server is only ever a candidate for a mode it lists, so no mode falls
// back to another.

'use strict';

import { rand } from 'math';
const _common = require('burrow.common');
const require_ipv6_active = _common.require_ipv6_active;

function carries(r, hop_mode) {
	return type(r) == 'object' && type(r.hop_modes) == 'array' && index(r.hop_modes, hop_mode) >= 0;
}

// All servers matching country/city/hop_mode. city_code '' = any city.
function candidates(cache, country_code, city_code, hop_mode) {
	let out = [];
	if (!cache || type(cache.countries) != 'array')
		return out;
	let cc = (country_code && country_code != '') ? lc(country_code) : null;

	for (let country in cache.countries) {
		if (cc && lc(country.code) != cc)
			continue;
		for (let city in country.cities) {
			if (city_code && city_code != '' && city.code != city_code)
				continue;
			for (let relay in city.relays)
				if (carries(relay, hop_mode))
					push(out, relay);
		}
	}
	return out;
}

// Union of candidates() over a location set (country codes 'ch' or city
// codes 'ch-zurich'), deduplicated on Server.id.
function location_candidates(cache, locations, hop_mode) {
	let out = [], seen = {};
	if (type(locations) != 'array')
		return out;
	for (let entry in locations) {
		let list = [];
		if (type(entry) == 'string' && match(entry, /^[A-Za-z]{2}$/))
			list = candidates(cache, entry, '', hop_mode);
		else if (type(entry) == 'string' && index(entry, '-') > 0)
			list = candidates(cache, split(entry, '-')[0], lc(entry), hop_mode);
		for (let r in list) {
			if (seen[r.id])
				continue;
			seen[r.id] = true;
			push(out, r);
		}
	}
	return out;
}

// Everything geography and hop mode allow, before the IPv6 requirement gets a
// say. The location set wins when non-empty; otherwise the legacy
// country_code/city_code selection applies.
function geographic_candidates(cache, settings) {
	if (!settings)
		return [];
	let loc = settings.locations;
	if (loc && length(loc) > 0)
		return location_candidates(cache, loc, settings.hop_mode);
	return candidates(cache, settings.country_code, settings.city_code, settings.hop_mode);
}

// Whether a server forwards IPv6 in the instance's hop mode. The mode's own
// flag is already part of require_ipv6_active(); this is the server's half.
function forwards_ipv6(r) {
	return type(r) == 'object' && r.ipv6 === true;
}

// The candidate list plus enough context to explain an empty one.
//
// `matched` counts what the location set and hop mode alone select, so a
// caller can tell "you picked nowhere" apart from "you picked somewhere with
// no IPv6 server in it" — two very different things to tell a user, and the
// second one must never be answered by connecting anyway. `ipv6_filtered`
// says whether the requirement was applied at all, so the message is only
// ever blamed on IPv6 when IPv6 is what narrowed the list.
function selection_report(cache, settings) {
	let all = geographic_candidates(cache, settings);
	if (!require_ipv6_active(settings))
		return { list: all, matched: length(all), ipv6_filtered: false };
	return { list: filter(all, forwards_ipv6), matched: length(all),
		ipv6_filtered: true };
}

// The servers this instance may connect to, narrowed to servers that forward
// IPv6 when the instance requires it. Every selection path — the initial
// apply, scheduled rotation and the watchdog's recovery rotation — goes
// through here, so the requirement cannot be honoured on one and forgotten on
// another.
function selection_candidates(cache, settings) {
	return selection_report(cache, settings).list;
}

// Whether `r` is the server a pin or an exclusion names: its id or one of
// its aliases (a pin stored by an older name keeps matching).
function names(r, id) {
	if (type(r) != 'object' || id == null || id == '')
		return false;
	return r.id == id || (type(r.aliases) == 'array' && index(r.aliases, id) >= 0);
}

// One server by id or alias, or null. An id wins over another server's
// alias.
function by_id(cache, id) {
	if (!cache || type(cache.countries) != 'array' || !id)
		return null;
	let alias_hit = null;
	for (let country in cache.countries)
		for (let city in country.cities)
			for (let relay in city.relays) {
				if (relay.id == id)
					return relay;
				if (!alias_hit && names(relay, id))
					alias_hit = relay;
			}
	return alias_hit;
}

// Random pick, optionally excluding one server (by id or alias; falls back
// to the full list when the exclusion would empty it).
function pick(list, exclude) {
	if (type(list) != 'array' || length(list) == 0)
		return null;
	let pool = list;
	if (exclude) {
		pool = filter(list, function(r) { return !names(r, exclude); });
		if (length(pool) == 0)
			pool = list;
	}
	return pool[rand() % length(pool)];
}

// The entry server for a hop mode whose entry the core selects
// (capabilities.hop_modes[].entry 'select', a multi-hop through two relays): a
// DIFFERENT server that carries the same mode, in the instance's entry
// locations when it has any. Null when there is none — the exit cannot be
// reached in that mode then, and the caller says so rather than connecting
// single-hop.
function pick_entry(cache, settings, exit) {
	if (!settings || !exit)
		return null;
	let pool = (type(settings.entry_locations) == 'array' && length(settings.entry_locations))
		? location_candidates(cache, settings.entry_locations, settings.hop_mode)
		: candidates(cache, '', '', settings.hop_mode);
	pool = filter(pool, function(r) { return r.id != exit.id; });
	if (!length(pool))
		return null;
	return pool[rand() % length(pool)];
}

return { candidates, location_candidates, geographic_candidates, forwards_ipv6,
	selection_report, selection_candidates, names, by_id, pick, pick_entry };
