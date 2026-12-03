// SPDX-License-Identifier: MIT
// The server-list cache: one document per provider, built from the
// provider's normalized Server records (docs/provider-contract.md, "Servers")
// and kept as an atomic file with a single-writer lock and a schema version.
// Shared by the cache-update worker, apply, rotation and rpcd.
//
// The core never sees a provider's own server format. fetch_servers()
// returns contract Servers; this module validates them, groups them into the
// country/city tree the UI and the selection read, and stores them as they
// are — the endpoints stay in the file because peer() needs them, and only
// the trimmed form (trim_relay) leaves for the UI. The file format, and the
// walk every reader takes over it, are burrow.cachefile's.

'use strict';

import { readfile, unlink, open, rename } from 'fs';
const _common = require('burrow.common');
const C = require('burrow.contract');
const _instance = require('burrow.instance');
const _file = require('burrow.cachefile');
const CACHE_MAX_AGE = _common.CACHE_MAX_AGE,
      CACHE_SCHEMA_VERSION = _common.CACHE_SCHEMA_VERSION,
      atomic_write = _common.atomic_write,
      iso_ts = _common.iso_ts,
      log = _common.log;

// ── Fetch-status file (progress for the UI) ──────────────────────────────

// Whether `key` is the list of an account that is being removed or was
// (burrow.common account_dead): nothing is published or reported for it.
function dead_list(key) {
	return type(key) == 'object' && key.kind == 'account' && _common.account_dead(key.id);
}

// Stamp `updated_at` and atomically write one list's fetch-status file (`id`
// a list key: a provider id or an account key, burrow.common list_stem).
function write_fetch_status(id, status) {
	let path = _common.fetch_status_path(id);
	if (type(status) != 'object' || !path || dead_list(id))
		return false;
	status.updated_at = iso_ts();
	return atomic_write(path, sprintf('%J', status));
}

// One list's parsed fetch-status object, or null.
function read_fetch_status(id) {
	let path = _common.fetch_status_path(id);
	if (!path)
		return null;
	// Only this process's user's own file (burrow.common read_own).
	let raw = _common.read_own(path);
	if (!raw)
		return null;
	try {
		return json(raw);
	} catch (e) {
		return null;
	}
}

// ── The document ─────────────────────────────────────────────────────────
// { provider, countries: [ { code, name, display_name, gateway_count,
//     cities: [ { code, name, country, country_code, gateway_count,
//       latitude?, longitude?, relays: [ Server… ] } ] } ],
//   stats: { countries, cities, gateways, endpoints, servers_seen } }
// `relays` are the provider's Server records themselves, not copies: the
// list is the largest thing a refresh holds, and building the tree around
// the same objects keeps the peak at one list, not two.

// The country/city tree over a list of Servers, sorted by name so the UI
// order is stable. `seen` is how many records the provider returned (before
// any was dropped), for the stats.
function build_document(id, servers, seen) {
	let country_index = {}, countries = [], city_index = {};
	let endpoints = 0;
	for (let s in servers) {
		let c = country_index[s.country];
		if (!c) {
			// Providers send no country names; the UI resolves the ISO code
			// with Intl.DisplayNames, which localizes for free.
			c = { code: s.country, name: uc(s.country), display_name: uc(s.country),
				cities: [], gateway_count: 0 };
			country_index[s.country] = c;
			push(countries, c);
		}
		let city = city_index[s.city_code];
		if (!city) {
			city = { code: s.city_code, name: s.city, country: c.name, country_code: s.country,
				relays: [], gateway_count: 0 };
			city_index[s.city_code] = city;
			push(c.cities, city);
		}
		// A position is the city's, kept once on the city: the first
		// server to carry one gives it, and no server keeps its own (a
		// copy per server would cost the list a few hundred kB for nothing).
		if (s.latitude != null || s.longitude != null) {
			if (city.latitude == null && s.latitude != null && s.longitude != null) {
				city.latitude = s.latitude;
				city.longitude = s.longitude;
			}
			delete s.latitude;
			delete s.longitude;
		}
		push(city.relays, s);
		endpoints += length(s.endpoints);
	}
	let by_name = function(a, b) {
		return (a.name < b.name) ? -1 : (a.name > b.name) ? 1 : 0;
	};
	let cities = 0;
	for (let c in countries) {
		c.gateway_count = 0;
		for (let city in c.cities) {
			sort(city.relays, by_name);
			city.gateway_count = length(city.relays);
			c.gateway_count += city.gateway_count;
		}
		sort(c.cities, by_name);
		cities += length(c.cities);
	}
	sort(countries, by_name);
	return {
		provider: id,
		countries: countries,
		stats: { countries: length(countries), cities: cities, gateways: length(servers),
			endpoints: endpoints, servers_seen: (seen != null) ? seen : length(servers) },
		generated_at: iso_ts()
	};
}

// Every server in a document or a list on disk ({ path }), in tree order.
function all_servers(cache) {
	let out = [];
	_file.each_country(cache, function(c) {
		for (let city in c.cities)
			for (let r in city.relays)
				push(out, r);
	});
	return out;
}

// Longest text any server field may carry (contract MAX_TEXT); the reply
// paging below relies on the bound.
const MAX_TEXT = C.MAX_TEXT;

// ── For the UI ───────────────────────────────────────────────────────────

// Rounded mean load, or null when there is nothing to average. The `* 1.0`
// matters: ucode divides int/int as integers (676/8 is 84), which would
// truncate the +0.5 rounding away.
function load_avg(sum, n) {
	return n ? int(sum * 1.0 / n + 0.5) : null;
}

// The hop modes that can carry IPv6, by id.
function ipv6_modes(caps) {
	let out = {};
	if (type(caps) == 'object' && caps.ipv6 != 'none')
		for (let m in (caps.hop_modes || []))
			if (m.ipv6 === true)
				out[m.id] = true;
	return out;
}

// Whether a server forwards IPv6 in one of the modes it serves.
function serves_ipv6(r, v6modes) {
	if (r.ipv6 !== true)
		return false;
	for (let m in (r.hop_modes || []))
		if (v6modes[m])
			return true;
	return false;
}

// Per-country and per-city counts for the location picker: how many servers
// each declared hop mode has there, their mean load (null when the provider
// publishes none), and how many forward IPv6 in a mode that can carry it.
// `cache` is a document or a list on disk ({ path }), walked one country at
// a time; null when that walk fails (its reason in `cache.error`). With
// `tier`, only the servers a plan of that tier includes are counted
// (burrow.select eligible), and a city or a country where the plan has none
// is not offered at all.
function locations_tree(cache, caps, tier) {
	let out = [];
	let mode_ids = [];
	for (let m in ((type(caps) == 'object' && type(caps.hop_modes) == 'array') ? caps.hop_modes : []))
		push(mode_ids, m.id);
	let v6modes = ipv6_modes(caps);
	let tally = function(relays, acc) {
		for (let r in relays) {
			if (tier != null && !(type(r.tier) == 'int' && r.tier <= tier))
				continue;
			for (let m in (r.hop_modes || [])) {
				if (!acc.modes[m])
					acc.modes[m] = { count: 0, load_sum: 0, load_n: 0 };
				acc.modes[m].count++;
				if (type(r.load) == 'int') {
					acc.modes[m].load_sum += r.load;
					acc.modes[m].load_n++;
				}
			}
			if (serves_ipv6(r, v6modes))
				acc.ipv6++;
		}
		return acc;
	};
	let shape = function(acc) {
		let modes = {};
		for (let id in mode_ids) {
			let m = acc.modes[id];
			modes[id] = { count: m ? m.count : 0, load: m ? load_avg(m.load_sum, m.load_n) : null };
		}
		return modes;
	};
	// A list on disk comes in pieces (burrow.cachefile): a country's pieces
	// are consecutive, and so are a city's; their counts are added up here,
	// and only the counts are kept.
	let cur = null;
	let finish = function() {
		if (!cur)
			return;
		let cities = [], counted = 0;
		for (let city in cur.cities)
			counted += city.n;
		for (let city in cur.cities)
			if (tier == null || city.n > 0)
				push(cities, { code: city.code, name: city.name, gateway_count: city.n,
					modes: shape(city.acc), ipv6_count: city.acc.ipv6 });
		if (tier != null && counted == 0) {
			cur = null;
			return;
		}
		push(out, { code: cur.code, name: cur.name, display_name: cur.display_name,
			gateway_count: (tier == null) ? cur.gateway_count : counted, modes: shape(cur.total), ipv6_count: cur.total.ipv6,
			cities: cities });
		cur = null;
	};
	let walked = _file.each_country(cache, function(c) {
		if (!cur || cur.code != c.code) {
			finish();
			cur = { code: c.code, name: c.name, display_name: c.display_name, gateway_count: c.gateway_count,
				total: { modes: {}, ipv6: 0 }, cities: [] };
		}
		for (let city in c.cities) {
			let last = length(cur.cities) ? cur.cities[-1] : null;
			if (!last || last.code != city.code) {
				last = { code: city.code, name: city.name, n: 0, acc: { modes: {}, ipv6: 0 } };
				push(cur.cities, last);
			}
			last.n += (tier == null) ? length(city.relays)
				: length(filter(city.relays, (r) => type(r.tier) == 'int' && r.tier <= tier));
			tally(city.relays, last.acc);
			tally(city.relays, cur.total);
		}
	});
	finish();
	return walked ? out : null;
}

// What the UI gets of a server: everything but how to reach it. Endpoints
// and keys never leave the backend, and `raw` is the provider's own.
function trim_relay(r) {
	let out = {};
	for (let k, v in r)
		if (k != 'endpoints' && k != 'raw')
			out[k] = v;
	return out;
}

function carries(r, hop_mode) {
	return !hop_mode || index(r.hop_modes || [], hop_mode) >= 0;
}

// The country of a location code: 'ch' for 'ch' and for 'ch-zurich'.
function country_of(code) {
	return lc(split('' + code, '-')[0]);
}

// Server records for a location set (country codes and/or 'cc-city' codes),
// deduplicated on Server.id, filtered to one hop mode when given; trimmed
// for the UI when `trim` is set. Only the countries the set names are read.
function pool_relays(cache, locations, hop_mode, trim) {
	let out = [], seen = {};
	if (type(locations) != 'array')
		return out;
	let set = {}, codes = {};
	for (let e in locations)
		if (type(e) == 'string' && e != '') {
			set[lc(e)] = true;
			codes[country_of(e)] = true;
		}
	_file.each_country(cache, function(c) {
		let whole = set[c.code] ? true : false;
		for (let city in c.cities) {
			if (!whole && !set[city.code])
				continue;
			for (let r in city.relays) {
				if (!carries(r, hop_mode) || seen[r.id])
					continue;
				seen[r.id] = true;
				push(out, trim ? trim_relay(r) : r);
			}
		}
	}, codes);
	return out;
}

// Trimmed server list for one city, or one country when `city_code` is
// empty; hop_mode null/'' = no filter. Only that country is read.
function city_relays(cache, country_code, city_code, hop_mode) {
	let out = [];
	let cc = lc(country_code || ''), target = lc(city_code || '');
	if (!cc && target)
		cc = country_of(target);
	let codes = null;
	if (cc) {
		codes = {};
		codes[cc] = true;
	}
	_file.each_country(cache, function(c) {
		for (let city in c.cities) {
			if (target && city.code != target)
				continue;
			for (let r in city.relays)
				if (carries(r, hop_mode))
					push(out, trim_relay(r));
		}
	}, codes);
	return out;
}

// ── Reply size ───────────────────────────────────────────────────────────
// A `servers` reply crosses ubus, and ubusd disconnects any client that sends
// a frame over UBUS_MAX_MSGLEN (1 MiB) — for rpcd that means losing the bus and
// exiting, which takes every LuCI session with it. Sizes here are therefore
// counted in blobmsg bytes, the encoding rpcd sends and ubusd measures, not
// estimated from JSON: the two differ by a factor that depends on the field
// types, and an estimate is exactly what a hostile or broken record defeats.

// Padded length of one blobmsg attribute, as rpcd's ucode plugin encodes a
// value (rpcd ucode.c rpc_ucode_ucv_to_blob, libubox blobmsg layout): a 4-byte
// blob_attr header, the u16 name length + name + NUL padded to 4, then the
// payload — 1 for a bool, 4 or 8 for an integer, 8 for a double, the string
// with its NUL, or the children of an array/object — the whole padded to 4.
function blob_size(name, v) {
	let payload = 0, t = type(v);
	if (t == 'bool')
		payload = 1;
	else if (t == 'int')
		payload = (v >= -2147483648 && v <= 2147483647) ? 4 : 8;
	else if (t == 'double')
		payload = 8;
	else if (t == 'string')
		payload = length(v) + 1;
	else if (t == 'array')
		for (let e in v)
			payload += blob_size('', e);
	else if (t == 'object')
		for (let k, e in v)
			payload += blob_size(k, e);
	return (4 + ((2 + length(name) + 1 + 3) & ~3) + payload + 3) & ~3;
}

// Bytes ubusd sees for a reply object: ubus_send_reply() puts the message
// root, UBUS_ATTR_OBJID and the UBUS_ATTR_DATA header around the fields.
function reply_size(reply) {
	let n = 4 + 8 + 4;
	for (let k, v in reply)
		n += blob_size(k, v);
	return n;
}

// The largest reply `servers` sends. Kept under UBUS_MAX_MSGLEN by a margin
// rather than at it: what goes out must never be the frame that kills rpcd.
const REPLY_LIMIT = 1048576 - 16 * 1024;

// Relay bytes one page may carry; the rest of REPLY_LIMIT is room for the
// page's own fields. A page of the US list is about 1800 relays.
const SERVERS_PAGE_BUDGET = 512 * 1024;

// One page of `list` starting at `offset`: as many relays as fit `budget`
// blobmsg bytes. `next` is present only when relays remain. A negative,
// missing or non-integer offset means the beginning; one past the end is an
// empty page. A relay that cannot fit even an empty page is never sent: the
// page becomes { error } instead, since sending it alone would be the
// oversized frame this exists to prevent. Normalization keeps such records
// out of the cache, so this only meets one a cache from elsewhere carries.
function page_relays(list, offset, budget) {
	let total = length(list);
	let start = (type(offset) == 'int' && offset > 0) ? offset : 0;
	if (start > total)
		start = total;
	let relays = [], used = 0, i = start;
	for (; i < total; i++) {
		let n = blob_size('', list[i]);
		if (n > budget)
			return { error: sprintf('server entry %d is too large to send', i) };
		if (used + n > budget)
			break;
		push(relays, list[i]);
		used += n;
	}
	let page = { relays: relays, total: total, offset: start };
	if (i < total)
		page.next = i;
	return page;
}

// What a `servers` request selects: a location set (country codes and
// 'cc-city' codes), or one country and/or city, and a hop mode ('' or null:
// any). { codes, test(relay, country, city) }; `codes` names the countries
// to read.
function relay_filter(locations, country_code, city_code, hop_mode, tier) {
	let codes = {};
	let plan = function(r) {
		return tier == null || (type(r.tier) == 'int' && r.tier <= tier);
	};
	if (type(locations) == 'array' && length(locations)) {
		let set = {};
		for (let e in locations)
			if (type(e) == 'string' && e != '') {
				set[lc(e)] = true;
				codes[country_of(e)] = true;
			}
		return { codes: codes, test: function(r, c, city) {
			return (set[lc('' + c.code)] || set[city.code]) && carries(r, hop_mode) && plan(r);
		} };
	}
	let cc = lc(country_code || ''), target = lc(city_code || '');
	if (!cc && target)
		cc = country_of(target);
	codes[cc] = true;
	return { codes: codes, test: function(r, c, city) {
		return (!target || city.code == target) && carries(r, hop_mode) && plan(r);
	} };
}

// One page of what `filter` selects, built while the list is walked: the
// trimmed servers from `offset` on that fit `budget` blobmsg bytes, the
// total, and `next` when servers remain — page_relays' answer, holding no
// more than that page whatever the selection's size. A server that cannot
// fit even an empty page makes the page an error. null when the walk
// failed (its reason in `cache.error`).
function page_scan(cache, filter, offset, budget) {
	let start = (type(offset) == 'int' && offset > 0) ? offset : 0;
	let relays = [], used = 0, total = 0, next = null, err = null;
	let walked = _file.each_country(cache, function(c) {
		for (let city in c.cities)
			for (let r in city.relays) {
				if (!filter.test(r, c, city))
					continue;
				let i = total++;
				if (i < start || next != null)
					continue;
				let t = trim_relay(r);
				let n = blob_size('', t);
				if (n > budget) {
					err = sprintf('server entry %d is too large to send', i);
					return false;
				}
				if (used + n > budget) {
					next = i;
					continue;
				}
				push(relays, t);
				used += n;
			}
	}, filter.codes);
	if (!walked)
		return null;
	if (err)
		return { error: err };
	let page = { relays: relays, total: total, offset: (start > total) ? total : start };
	if (next != null)
		page.next = next;
	return page;
}

// Every server `filter` selects, trimmed, in one reply of at most `limit`
// bytes (with `base` bytes of the reply's own fields): { list }, or
// { too_large: true } as soon as it cannot fit (the walk stops there), or
// { error } for a server that cannot fit a page on its own. null when the
// walk failed.
function collect_scan(cache, filter, limit, base, budget) {
	let list = [], size = base, out = null;
	let walked = _file.each_country(cache, function(c) {
		for (let city in c.cities)
			for (let r in city.relays) {
				if (!filter.test(r, c, city))
					continue;
				let t = trim_relay(r);
				let n = blob_size('', t);
				if (n > budget) {
					out = { error: sprintf('server entry %d is too large to send', length(list)) };
					return false;
				}
				size += n;
				if (size > limit) {
					out = { too_large: true };
					return false;
				}
				push(list, t);
			}
	}, filter.codes);
	if (!walked)
		return null;
	return out || { list: list };
}

// ── Refresh through the provider ─────────────────────────────────────────

// Keep only records the contract accepts: one malformed server must not cost
// the whole list, and one that slips through would reach selection, ubus and
// the interface. Duplicate ids keep their first record (ids are what pins
// and exclusions match on). Returns { servers, dropped, problems }.
function valid_servers(list, caps) {
	let out = [], seen = {}, dropped = 0, problems = [];
	for (let s in list) {
		let p = C.validate_server(s, caps);
		if (!length(p) && seen[s.id])
			p = [ sprintf('server id "%s" occurs more than once', s.id) ];
		if (length(p)) {
			dropped++;
			if (length(problems) < 3)
				push(problems, p[0]);
			continue;
		}
		seen[s.id] = true;
		push(out, s);
	}
	return { servers: out, dropped: dropped, problems: problems };
}

// Fetch one provider's list and build its document. Returns the document or
// { error } / { skipped, reason }. opts: { uci, now, key? } and ctx
// relocations; `key` is the list's key (default the provider's id).
function fetch_servers(prov, opts) {
	let id = (opts && opts.key) || prov.id;
	let caps = prov.capabilities;
	// A list that depends on the account is fetched only with a session; the
	// refresh after a sign-in brings it.
	if (caps.servers_need_login) {
		let st = _instance.call(prov, 'session_status', opts, []);
		if (type(st) != 'object' || st.logged_in !== true) {
			write_fetch_status(id, { state: 'error', error: 'not signed in' });
			return { skipped: true, reason: 'not signed in', not_logged_in: true };
		}
	}
	write_fetch_status(id, { state: 'running', stage: 'download' });
	let res = _instance.call(prov, 'fetch_servers', opts, []);
	if (!res.ok) {
		let msg = (type(res.error) == 'object') ? res.error.message : 'the server list could not be fetched';
		write_fetch_status(id, { state: 'error', error: msg,
			code: (type(res.error) == 'object') ? res.error.code : 'provider' });
		return { error: msg, code: (type(res.error) == 'object') ? res.error.code : 'provider' };
	}
	let list = res.servers;
	res = null;
	if (type(list) != 'array')
		return { error: 'the provider returned no server list' };
	let seen = length(list);
	let v = valid_servers(list, caps);
	list = null;
	if (v.dropped)
		log(sprintf('cache: %s: %d of %d servers dropped as invalid (%s)', id, v.dropped, seen,
			join('; ', v.problems)));
	if (!length(v.servers)) {
		write_fetch_status(id, { state: 'error', error: 'the provider returned no usable server' });
		return { error: 'the provider returned no usable server' };
	}
	let doc = build_document(id, v.servers, seen);
	write_fetch_status(id, { state: 'done', servers: seen, gateways: doc.stats.gateways });
	return doc;
}

// ── Cache read/write ─────────────────────────────────────────────────────

// A whole cache in memory, or null when it is missing, damaged or of another
// schema version (treated as missing, so it is rebuilt rather than half
// understood). For small lists and tests: a provider's list is walked
// (burrow.cachefile) or read for its header (cache_head) instead.
function read_cache(path) {
	return _file.read_whole(path);
}

// The cache's header alone: its timestamps, generation and stats. One line.
function cache_head(path) {
	return _file.head(path);
}

// True when the cache is missing/malformed or older than CACHE_MAX_AGE.
function cache_is_stale(path) {
	let doc = cache_head(path);
	if (!doc || !doc.cached_at_epoch)
		return true;
	return (time() - doc.cached_at_epoch) > CACHE_MAX_AGE;
}

// A token no other publication of a cache shares. The kernel's random UUID
// where there is one (every Linux, the router included); otherwise the
// wall clock to the nanosecond plus a per-process counter.
let generation_seq = 0;
function new_generation() {
	let uuid = trim(readfile('/proc/sys/kernel/random/uuid') || '');
	if (length(uuid))
		return uuid;
	let c = clock() || [ time(), 0 ];
	return sprintf('%d.%09d-%d', c[0], c[1], ++generation_seq);
}

// What tells one published cache from another while a client pages through
// it: the generation write_cache() stamped, which changes on every
// publication even within one second, qualified by the cache file's path,
// since the directory is a setting and two files can hold one generation. A
// cache written before generations existed falls back to its timestamp.
function cache_generation(path, doc) {
	let g = (doc && doc.generation != null) ? doc.generation
		: ('t' + ((doc && doc.cached_at_epoch) || 0));
	return sprintf('%s#%s', path, g);
}

// Write a document without ever holding its whole text, in the line format
// of burrow.cachefile: the header, then one country per line. For a large
// provider the list is already the biggest thing in memory, and one sprintf()
// of all of it added another full copy on top (about 7 MB of text, 20 MB of
// peak, for 18k servers) — enough to push a refresh past what small routers
// have.
// Atomic like atomic_write(): a temp file, renamed over the old one once it
// is complete, so readers never see a partial cache. Like every writer, it
// writes nothing in the private directory while that cannot be used
// (burrow.common dir_usable): looked at before the temp file is made and
// again before the rename, since a list takes a while to write.
function write_streamed(path, doc) {
	if (!_common.dir_usable(path))
		return false;
	let fh = null, tmp = null;
	for (let n = 0; n < 1000 && !fh; n++) {
		tmp = sprintf('%s.tmp.%d.%d', path, time(), n);
		fh = open(tmp, 'wx');
	}
	if (!fh)
		return false;
	let ok = true, size = 0;
	let put = function(text) {
		if (ok && fh.write(text) !== length(text))
			ok = false;
		size += length(text);
	};
	_file.write_lines(doc, put);
	// Every byte must be on disk before the rename (burrow.common write_landed).
	if (!_common.write_landed(fh, tmp, size))
		ok = false;
	if (!ok || !_common.dir_usable(path) || !rename(tmp, path)) {
		unlink(tmp);
		return false;
	}
	return true;
}

// Stamp cached_at/schema_version/generation/cache_info and atomically write. Bool.
function write_cache(response, path) {
	if (!path || type(response) != 'object' || type(response.countries) != 'array')
		return false;
	response.schema_version = CACHE_SCHEMA_VERSION;
	response.cached_at = iso_ts();
	response.cached_at_epoch = time();
	response.generation = new_generation();
	response.cache_info = {
		countries: response.stats ? response.stats.countries : 0,
		cities: response.stats ? response.stats.cities : 0,
		gateways: response.stats ? response.stats.gateways : 0
	};
	return write_streamed(path, response);
}

// A monotonic clock in seconds: a wait measured on it is not stretched by
// the wall clock being stepped back meanwhile.
function monotonic() {
	let c = clock(true);
	return c ? c[0] + c[1] / 1e9 : time();
}

// Wait for the router's one refresh slot (burrow.common REFRESH_SLOT), up to
// `wait_s`; while it waits, the list's fetch status says 'queued'. The token
// or null.
function take_refresh_slot(key, wait_s) {
	let deadline = monotonic() + wait_s;
	let queued = false;
	for (;;) {
		let t = _common.acquire_owned_lock(_common.REFRESH_SLOT);
		if (t)
			return t;
		if (!queued) {
			write_fetch_status(key, { state: 'queued' });
			queued = true;
		}
		if (monotonic() >= deadline || _common.stop_requested())
			return null;
		sleep(1000);
	}
}

// Fetch one list and publish it; keep the old cache on any failure: a stale
// list still lets rotation work, an empty one does not.
//
// Two locks, in this order. The list's own lock (owner-aware) is held for
// the whole refresh and is never waited for: a second refresh of the same
// list, while one runs or waits, is skipped, so each list has at most one
// worker. Then the router's refresh slot, waited for (opts.slot_wait_s,
// default REFRESH_SLOT_WAIT_S): one list downloads and publishes at a time,
// so the router never holds two of the large ones being built at once.
// opts.key is the list's key (default the provider's id).
function fetch_and_build(prov, path, opts) {
	let key = (opts && opts.key) || prov.id;
	let lock = _common.acquire_owned_lock(_common.cache_lock_path(key));
	if (!lock)
		return { skipped: true, reason: 'a refresh of this list is already running or waiting' };
	// The list's lock is let go on every way out from here, the wait for the
	// slot and a provider's exception included; the slot too, once taken.
	return _common.holding(lock, function() {
		if (dead_list(key))
			return { skipped: true, reason: 'the account is being removed or was removed' };
		let wait = (opts && type(opts.slot_wait_s) == 'int') ? opts.slot_wait_s : _common.REFRESH_SLOT_WAIT_S;
		let slot = take_refresh_slot(key, wait);
		if (!slot) {
			write_fetch_status(key, { state: 'error', error: 'another list was being refreshed for too long; try again' });
			return { skipped: true, reason: 'another list is being refreshed', busy: true };
		}
		return _common.holding(slot, function() {
			let doc = fetch_servers(prov, opts);
			if (doc.error || doc.skipped)
				return doc;
			// The account may have been removed while the list was downloading: the
			// list is dropped, not published under an id nobody owns any more.
			if (dead_list(key))
				return { skipped: true, reason: 'the account is being removed or was removed' };
			if (prov.capabilities.tiered === true)
				doc.fetched_tier = (opts && type(opts.fetched_tier) == 'int') ? opts.fetched_tier : null;
			if (!write_cache(doc, path)) {
				// The private directory became unusable meanwhile: said as such.
				let refused = _common.dir_refusal(path);
				if (refused != null)
					return { error: 'the private directory cannot be used: ' + refused };
				// The old list stays usable (write_streamed never touches it on a
				// failure); the status says why the new one is not there, and the
				// next refresh is at its usual time.
				write_fetch_status(key, { state: 'error', error: 'the new list could not be written; the previous one is kept' });
				return { error: 'could not write the cache' };
			}
			log(sprintf('cache updated (%s): %d countries, %d cities, %d servers',
				_common.list_stem(key), doc.stats.countries, doc.stats.cities, doc.stats.gateways));
			return { ok: true, stats: doc.stats };
		});
	});
}

// Refresh the list `id` into its cache file (the shared cache options come
// from the globals section). `id` is a list key: a provider id, or an
// account key that carries its `provider`. Returns fetch_and_build()'s
// answer, or { error } when the provider cannot be loaded.
// The account a provider's shared list is fetched with: among the
// provider's accounts — the signed-in ones, when the list needs a session —
// the one of the highest tier recorded (burrow.common account_tier; none
// recorded counts lowest), ties to the lowest id. { id, tier } or null when
// there is none.
function fetch_account(uci, prov) {
	let best = null;
	for (let id in _common.provider_accounts(uci, prov.id)) {
		if (prov.capabilities.servers_need_login) {
			let st = _instance.call(prov, 'session_status', { uci: uci, scope: { kind: 'account', id: id } }, []);
			if (type(st) != 'object' || st.logged_in !== true)
				continue;
		}
		let t = _common.account_tier(id);
		let tier = t ? t.tier : -1;
		if (!best || tier > best.tier)
			best = { id: id, tier: tier };
	}
	return best ? { id: best.id, tier: (best.tier >= 0) ? best.tier : null } : null;
}

function refresh(uci, id, opts) {
	let pid = (type(id) != 'object') ? id : ((id.kind == 'provider') ? id.id : id.provider);
	if (!_common.list_stem(id))
		return { error: 'no such list' };
	let r = _instance.provider(pid);
	if (!r.ok)
		return { error: join('; ', r.problems) };
	let o = { uci: uci, key: id };
	// An account's list is fetched in that account's context (its secrets,
	// its locks): burrow.ctx `scope`.
	if (type(id) == 'object' && id.kind == 'account') {
		o.scope = { kind: 'account', id: id.id };
	} else {
		// A provider's list is shared among its accounts, and fetched with
		// the best of them; the list says which tier that was.
		// For a tiered list the account's plan is read again first: the list
		// says the tier it was fetched with, and a tier that cannot be read
		// is the last one known, or none (the lowest plan).
		let best = fetch_account(uci, r.provider);
		if (best) {
			o.scope = { kind: 'account', id: best.id };
			if (r.provider.capabilities.tiered === true) {
				_instance.read_account_tier(uci, r.provider, best.id);
				let t = _common.account_tier(best.id);
				o.fetched_tier = t ? t.tier : 0;
			}
		}
	}
	for (let k, v in (opts || {}))
		o[k] = v;
	let path = _common.cache_file_path(_common.load_shared(uci), id);
	let res = fetch_and_build(r.provider, path, o);
	res.path = path;
	return res;
}

return {
	refresh, write_fetch_status, read_fetch_status, build_document, all_servers,
	locations_tree, trim_relay, pool_relays, city_relays, ipv6_modes, serves_ipv6,
	MAX_TEXT, blob_size, reply_size, REPLY_LIMIT, SERVERS_PAGE_BUDGET, page_relays,
	cache_generation, valid_servers,
	fetch_servers, read_cache, cache_head, cache_is_stale, write_cache, fetch_and_build, country_of,
	take_refresh_slot, monotonic, relay_filter, page_scan, collect_scan, fetch_account
};
