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
// the trimmed form (trim_relay) leaves for the UI.

'use strict';

import { readfile, unlink, open, rename } from 'fs';
const _common = require('burrow.common');
const C = require('burrow.contract');
const _instance = require('burrow.instance');
const CACHE_MAX_AGE = _common.CACHE_MAX_AGE,
      CACHE_SCHEMA_VERSION = _common.CACHE_SCHEMA_VERSION,
      atomic_write = _common.atomic_write,
      acquire_lock = _common.acquire_lock,
      release_lock = _common.release_lock,
      iso_ts = _common.iso_ts,
      log = _common.log;

// ── Fetch-status file (progress for the UI) ──────────────────────────────

// Stamp `updated_at` and atomically write one provider's fetch-status file.
function write_fetch_status(id, status) {
	if (type(status) != 'object' || !_common.validate_provider_id(id))
		return false;
	status.updated_at = iso_ts();
	return atomic_write(_common.fetch_status_path(id), sprintf('%J', status));
}

// One provider's parsed fetch-status object, or null.
function read_fetch_status(id) {
	if (!_common.validate_provider_id(id))
		return null;
	let raw = readfile(_common.fetch_status_path(id));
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
//       relays: [ Server… ] } ] } ],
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

// Every server in a document, in tree order.
function all_servers(cache) {
	let out = [];
	if (!cache || type(cache.countries) != 'array')
		return out;
	for (let c in cache.countries)
		for (let city in c.cities)
			for (let r in city.relays)
				push(out, r);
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
function locations_tree(cache, caps) {
	let out = [];
	if (!cache || type(cache.countries) != 'array')
		return out;
	let mode_ids = [];
	for (let m in ((type(caps) == 'object' && type(caps.hop_modes) == 'array') ? caps.hop_modes : []))
		push(mode_ids, m.id);
	let v6modes = ipv6_modes(caps);
	let tally = function(relays, acc) {
		for (let r in relays) {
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
	for (let c in cache.countries) {
		let cities = [];
		let total = { modes: {}, ipv6: 0 };
		for (let city in c.cities) {
			let n = tally(city.relays, { modes: {}, ipv6: 0 });
			tally(city.relays, total);
			push(cities, { code: city.code, name: city.name, gateway_count: length(city.relays),
				modes: shape(n), ipv6_count: n.ipv6 });
		}
		push(out, { code: c.code, name: c.name, display_name: c.display_name,
			gateway_count: c.gateway_count, modes: shape(total), ipv6_count: total.ipv6,
			cities: cities });
	}
	return out;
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

// Full server records for a location set (country codes and/or 'cc-city'
// codes), deduplicated on Server.id, filtered to one hop mode when given.
function pool_relays(cache, locations, hop_mode) {
	let out = [], seen = {};
	if (!cache || type(cache.countries) != 'array' || type(locations) != 'array')
		return out;
	let set = {};
	for (let e in locations)
		if (type(e) == 'string' && e != '')
			set[lc(e)] = true;

	for (let c in cache.countries) {
		let whole = set[c.code] ? true : false;
		for (let city in c.cities) {
			if (!whole && !set[city.code])
				continue;
			for (let r in city.relays) {
				if (!carries(r, hop_mode) || seen[r.id])
					continue;
				seen[r.id] = true;
				push(out, r);
			}
		}
	}
	return out;
}

// Trimmed server list for one city; hop_mode null/'' = no filter.
function city_relays(cache, country_code, city_code, hop_mode) {
	let out = [];
	if (!cache || type(cache.countries) != 'array')
		return out;
	let cc = lc(country_code || ''), target = lc(city_code || '');
	for (let c in cache.countries) {
		if (cc && c.code != cc)
			continue;
		for (let city in c.cities) {
			if (target && city.code != target)
				continue;
			for (let r in city.relays)
				if (carries(r, hop_mode))
					push(out, trim_relay(r));
		}
	}
	return out;
}

// ── Reply size (issue #4) ────────────────────────────────────────────────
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
// { error } / { skipped, reason }. opts: { uci, now } and ctx relocations.
function fetch_servers(prov, opts) {
	let id = prov.id;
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

// Read a cache; reject a foreign schema_version. Object or null.
function read_cache(path) {
	if (!path)
		return null;
	let raw = readfile(path);
	if (!raw)
		return null;
	let doc;
	try {
		doc = json(raw);
	} catch (e) {
		return null;
	}
	if (type(doc) != 'object' || type(doc.countries) != 'array')
		return null;
	// A cache written by another schema version is not readable — treat it as
	// missing so it gets rebuilt instead of half-understood.
	if (doc.schema_version != CACHE_SCHEMA_VERSION)
		return null;
	return doc;
}

// True when the cache is missing/malformed or older than CACHE_MAX_AGE.
function cache_is_stale(path) {
	let doc = read_cache(path);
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
// it (issue #4): the generation write_cache() stamped, which changes on every
// publication even within one second, qualified by the cache file's path,
// since the directory is a setting and two files can hold one generation. A
// cache written before generations existed falls back to its timestamp.
function cache_generation(path, doc) {
	let g = (doc && doc.generation != null) ? doc.generation
		: ('t' + ((doc && doc.cached_at_epoch) || 0));
	return sprintf('%s#%s', path, g);
}

// Write a document as JSON without ever holding its whole text: every
// top-level field but the country list is serialized as it is, and the
// country list one country at a time. For a large provider the list is
// already the biggest thing in memory, and one sprintf() of all of it added
// another full copy on top (about 7 MB of text, 20 MB of peak, for 18k
// servers) — enough to push a refresh past what small routers have.
// Atomic like atomic_write(): a temp file, renamed over the old one once it
// is complete, so readers never see a partial cache.
function write_streamed(path, doc) {
	let fh = null, tmp = null;
	for (let n = 0; n < 1000 && !fh; n++) {
		tmp = sprintf('%s.tmp.%d.%d', path, time(), n);
		fh = open(tmp, 'wx');
	}
	if (!fh)
		return false;
	let ok = true;
	let put = function(text) {
		if (ok && fh.write(text) !== length(text))
			ok = false;
	};
	put('{');
	let first = true;
	for (let k, v in doc) {
		if (k == 'countries')
			continue;
		put((first ? '' : ',') + sprintf('%J', k) + ':' + sprintf('%J', v));
		first = false;
	}
	put((first ? '' : ',') + '"countries":[');
	for (let i, c in doc.countries)
		put((i ? ',' : '') + sprintf('%J', c));
	put(']}');
	if (!fh.flush())
		ok = false;
	fh.close();
	if (!ok || !rename(tmp, path)) {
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

// Fetch one provider's list under its single-writer lock and publish it;
// keep the old cache on any failure: a stale list still lets rotation work,
// an empty one does not.
function fetch_and_build(prov, path, opts) {
	let lock = acquire_lock(_common.cache_lock_path(prov.id), 600);
	if (!lock)
		return { skipped: true, reason: 'cache refresh already running' };

	let doc = fetch_servers(prov, opts);
	if (doc.error || doc.skipped) {
		release_lock(lock);
		return doc;
	}
	let ok = write_cache(doc, path);
	release_lock(lock);
	if (!ok)
		return { error: 'could not write the cache' };
	log(sprintf('cache updated (%s): %d countries, %d cities, %d servers',
		prov.id, doc.stats.countries, doc.stats.cities, doc.stats.gateways));
	return { ok: true, stats: doc.stats };
}

// Refresh the list of provider `id` into its cache file (the shared cache
// options come from the globals section). Returns fetch_and_build()'s answer,
// or { error } when the provider cannot be loaded.
function refresh(uci, id, opts) {
	let r = _instance.provider(id);
	if (!r.ok)
		return { error: join('; ', r.problems) };
	let o = { uci: uci };
	for (let k, v in (opts || {}))
		o[k] = v;
	let path = _common.cache_file_path(_common.load_settings(uci), id);
	let res = fetch_and_build(r.provider, path, o);
	res.path = path;
	return res;
}

return {
	refresh, write_fetch_status, read_fetch_status, build_document, all_servers,
	locations_tree, trim_relay, pool_relays, city_relays, ipv6_modes, serves_ipv6,
	MAX_TEXT, blob_size, reply_size, REPLY_LIMIT, SERVERS_PAGE_BUDGET, page_relays,
	cache_generation, valid_servers,
	fetch_servers, read_cache, cache_is_stale, write_cache, fetch_and_build
};
