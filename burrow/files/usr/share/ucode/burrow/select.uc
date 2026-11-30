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

import { rand, sin, cos, atan2, sqrt } from 'math';
const _common = require('burrow.common');
const _file = require('burrow.cachefile');
const require_ipv6_active = _common.require_ipv6_active;

// `cache` everywhere below is a document in memory ({ countries }) or a list
// on disk ({ path, wait_ms? }). A list on disk is walked one country at a
// time (burrow.cachefile), reading only the countries a selection names, and
// a failed walk leaves its reason in `cache.error`.

// How many candidates a rotation plan keeps when no retry limit is set.
const PLAN_MAX = 32;

function carries(r, hop_mode) {
	return type(r) == 'object' && type(r.hop_modes) == 'array' && index(r.hop_modes, hop_mode) >= 0;
}

// fn(relay, country, city) for every server, in file order; fn returning
// false stops. `codes` limits the countries read. True when the walk ran.
function each_relay(cache, fn, codes) {
	let stop = false;
	return _file.each_country(cache, function(country) {
		for (let city in country.cities)
			for (let relay in city.relays)
				if (fn(relay, country, city) === false) {
					stop = true;
					return false;
				}
	}, codes);
}

// What a selection asks of a server, before IPv6: { codes, test(relay,
// country, city) }. The location set wins when non-empty; otherwise the
// legacy country_code/city_code selection applies. `codes` names the
// countries to read (null: all).
// Whether server `r` is one a plan of tier `tier` may use (null: a provider
// whose plans do not differ). A server without a tier is no plan's.
function eligible(r, tier) {
	return tier == null || (type(r.tier) == 'int' && r.tier <= tier);
}

function matcher(settings) {
	let hop = settings ? settings.hop_mode : null;
	let tier = settings ? settings.tier : null;
	let loc = settings ? settings.locations : null;
	if (type(loc) == 'array' && length(loc) > 0) {
		let whole = {}, cities = {}, codes = {};
		for (let e in loc) {
			if (type(e) != 'string')
				continue;
			if (match(e, /^[A-Za-z]{2}$/)) {
				whole[lc(e)] = true;
				codes[lc(e)] = true;
			} else if (index(e, '-') > 0) {
				cities[lc(e)] = true;
				codes[lc(split(e, '-')[0])] = true;
			}
		}
		return { codes: codes, test: function(r, country, city) {
			return (whole[lc('' + country.code)] || cities[city.code]) && carries(r, hop) && eligible(r, tier);
		} };
	}
	let cc = (settings && settings.country_code && settings.country_code != '') ? lc(settings.country_code) : null;
	let cityc = (settings && settings.city_code && settings.city_code != '') ? settings.city_code : null;
	let codes = null;
	if (cc) {
		codes = {};
		codes[cc] = true;
	}
	return { codes: codes, test: function(r, country, city) {
		return (!cc || lc('' + country.code) == cc) && (!cityc || city.code == cityc) && carries(r, hop) &&
			eligible(r, tier);
	} };
}

// All servers matching country/city/hop_mode. city_code '' = any city.
function candidates(cache, country_code, city_code, hop_mode) {
	let out = [];
	let m = matcher({ country_code: country_code, city_code: city_code, hop_mode: hop_mode });
	each_relay(cache, function(r, country, city) {
		if (m.test(r, country, city))
			push(out, r);
	}, m.codes);
	return out;
}

// Union of candidates() over a location set (country codes 'ch' or city
// codes 'ch-zurich'), each server once.
function location_candidates(cache, locations, hop_mode) {
	let out = [], seen = {};
	if (type(locations) != 'array' || !length(locations))
		return out;
	let m = matcher({ locations: locations, hop_mode: hop_mode });
	each_relay(cache, function(r, country, city) {
		if (!m.test(r, country, city) || seen[r.id])
			return;
		seen[r.id] = true;
		push(out, r);
	}, m.codes);
	return out;
}

// Everything geography and hop mode allow, before the IPv6 requirement gets a
// say.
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
// IPv6 when the instance requires it.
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

// Whether `r` is one `exclude` names: an id or alias, or a list of them
// (null entries ignored).
function excluded(r, exclude) {
	if (type(exclude) == 'array') {
		for (let x in exclude)
			if (x != null && names(r, x))
				return true;
		return false;
	}
	return exclude != null && names(r, exclude);
}

// Fisher-Yates, in place.
function shuffle_in_place(a) {
	for (let i = length(a) - 1; i > 0; i--) {
		let j = rand() % (i + 1);
		let t = a[i]; a[i] = a[j]; a[j] = t;
	}
	return a;
}

// What every selection path takes from the list, in one walk that keeps at
// most `k` servers whatever the list's size: up to `k` distinct candidates
// drawn uniformly at random (a reservoir sample, in random order) from the
// servers the instance may connect to — the location set or the legacy
// country/city, the hop mode, and IPv6 when it is required, exactly as
// selection_report() decides — leaving out the servers `exclude` names (by
// id or alias; one, or a list). Drawing `k` this way is the same as shuffling the whole list and
// taking its first `k`, which is what the callers did before.
//
// { ok, list, matched, eligible, ipv6_filtered, error? }: `matched` and
// `ipv6_filtered` as in selection_report(); `eligible` counts the candidates
// before the exclusion. ok false: the walk failed (`error` 'busy',
// 'invalid' or 'missing').
function sample(cache, settings, k, exclude) {
	let out = { ok: true, list: [], matched: 0, eligible: 0,
		ipv6_filtered: require_ipv6_active(settings) ? true : false };
	if (!settings)
		return out;
	if (type(k) != 'int' || k < 1)
		k = PLAN_MAX;
	let m = matcher(settings);
	let drawn = 0;
	let walked = each_relay(cache, function(r, country, city) {
		if (!m.test(r, country, city))
			return;
		out.matched++;
		if (out.ipv6_filtered && !forwards_ipv6(r))
			return;
		out.eligible++;
		if (excluded(r, exclude))
			return;
		drawn++;
		if (length(out.list) < k) {
			push(out.list, r);
		} else {
			let j = rand() % drawn;
			if (j < k)
				out.list[j] = r;
		}
	}, m.codes);
	if (!walked) {
		out.ok = false;
		out.error = cache ? (cache.error || 'missing') : 'missing';
		out.list = [];
		return out;
	}
	shuffle_in_place(out.list);
	return out;
}

// One server by id or alias, or null. An id wins over another server's
// alias. The walk stops at an exact id. With `tier`, a server the plan does
// not include is no answer: a pin cannot reach past the account's plan.
function by_id(cache, id, tier) {
	if (!id)
		return null;
	let hit = null, alias_hit = null;
	each_relay(cache, function(relay) {
		if (!eligible(relay, tier))
			return;
		if (relay.id == id) {
			hit = relay;
			return false;
		}
		if (!alias_hit && names(relay, id))
			alias_hit = relay;
	});
	return hit || alias_hit;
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

// How far past the nearest entry city an automatic entry may still be, in
// km: about 5 ms more round trip through fibre. The cities inside it share
// the draw, so a router near a border does not always enter in the same one.
const NEAR_KM = 500;
const EARTH_KM = 6371.0;
const RAD = 3.141592653589793 / 180;

function is_degrees(v, max) {
	return (type(v) == 'int' || type(v) == 'double') && v >= -max && v <= max;
}

// Whether `p` holds a position ({ latitude, longitude } in degrees).
function placed(p) {
	return type(p) == 'object' && is_degrees(p.latitude, 90) && is_degrees(p.longitude, 180);
}

// Great-circle distance in km between two positions (haversine).
function distance_km(a, b) {
	let dlat = (b.latitude - a.latitude) * RAD, dlon = (b.longitude - a.longitude) * RAD;
	let h = sin(dlat / 2) * sin(dlat / 2) +
		cos(a.latitude * RAD) * cos(b.latitude * RAD) * sin(dlon / 2) * sin(dlon / 2);
	return 2 * EARTH_KM * atan2(sqrt(h), sqrt(1 - h));
}

// The entry server for a hop mode whose entry the core selects
// (capabilities.hop_modes[].entry 'select', a multi-hop through two relays):
// a DIFFERENT server that carries the same mode and that the plan includes.
//
// - With entry locations, it is one of them ('chosen').
// - Without, it is near the router ('near'): in the city nearest to `place`
//   (burrow.zones router_place) or in another city at most NEAR_KM further.
//   With no place for the router, or no positions in the list, it is any
//   server ('anywhere').
// - Either way, never in the exit's country while another country is left:
//   two hops in one country are one jurisdiction. When nothing else is left
//   (the chosen locations are that country alone) the choice is honoured
//   and `shared` says so.
//
// Drawn uniformly among the servers that qualify. What a walk keeps is a few
// numbers and the server drawn so far, as in every other selection here,
// never a record per city: a near entry takes two walks, the first only to
// find how far the nearest city is. A list on disk is held open for both
// (burrow.cachefile hold), so a refresh in between cannot hand the second
// walk another list than the first measured. { server, basis, shared }, or null when
// there is none: the exit cannot be reached in that mode then, and the caller
// says so rather than connecting single-hop.
function pick_entry_in(cache, settings, exit, place) {
	let chosen = type(settings.entry_locations) == 'array' && length(settings.entry_locations) > 0;
	let m = chosen
		? matcher({ locations: settings.entry_locations, hop_mode: settings.hop_mode, tier: settings.tier })
		: matcher({ hop_mode: settings.hop_mode, tier: settings.tier });
	let exit_cc = lc('' + exit.country);
	let near = !chosen && placed(place);
	// The side of the exit's country a city is on ('away' outside it,
	// 'home' in it) and how far it is from the router (null: unknown),
	// worked out once per city: a walk hands over a city's servers together.
	let at = null, at_side = null, at_km = null;
	let locate = function(country, city) {
		if (city === at)
			return;
		at = city;
		at_side = (lc('' + country.code) == exit_cc) ? 'home' : 'away';
		at_km = (near && placed(city)) ? distance_km(place, city) : null;
	};

	// How far each side may reach: the nearest city with a position plus
	// NEAR_KM, or null for no limit.
	let reach = { away: null, home: null };
	if (near) {
		each_relay(cache, function(r, country, city) {
			if (r.id == exit.id || !m.test(r, country, city))
				return;
			locate(country, city);
			if (at_km != null && (reach[at_side] == null || at_km + NEAR_KM < reach[at_side]))
				reach[at_side] = at_km + NEAR_KM;
		}, m.codes);
		at = null;
	}

	let n = { away: 0, home: 0 }, drawn = { away: null, home: null };
	each_relay(cache, function(r, country, city) {
		if (r.id == exit.id || !m.test(r, country, city))
			return;
		locate(country, city);
		let limit = reach[at_side];
		if (limit != null && (at_km == null || at_km > limit))
			return;
		n[at_side]++;
		if (rand() % n[at_side] == 0)
			drawn[at_side] = r;
	}, m.codes);
	at = null;
	let s = n.away ? 'away' : 'home';
	if (!n[s])
		return null;
	return { server: drawn[s], basis: chosen ? 'chosen' : ((reach[s] != null) ? 'near' : 'anywhere'),
		shared: s == 'home' };
}

// pick_entry_in() over a list on disk held open for both its walks.
function pick_entry(cache, settings, exit, place) {
	if (!settings || !exit)
		return null;
	if (type(cache) != 'object' || type(cache.path) != 'string' || cache.fh != null)
		return pick_entry_in(cache, settings, exit, place);
	let src = _file.hold({ path: cache.path, wait_ms: cache.wait_ms });
	// Not held (gone, or not to be opened): no entry, for the reason a walk
	// that cannot open the list gives. Never walked unheld: two walks of the
	// path could read two lists.
	if (src.fh == null) {
		cache.error = 'missing';
		return null;
	}
	let r = null;
	try {
		r = pick_entry_in(src, settings, exit, place);
	} catch (e) {
		_file.release(src);
		die(e);
	}
	_file.release(src);
	if (src.error)
		cache.error = src.error;
	return r;
}

return { PLAN_MAX, eligible, candidates, location_candidates, geographic_candidates, forwards_ipv6,
	selection_report, selection_candidates, names, by_id, pick, pick_entry, sample, each_relay, NEAR_KM, distance_km };
