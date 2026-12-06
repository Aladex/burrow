// SPDX-License-Identifier: MIT
// Which way a provider's API calls leave the router: straight out of the
// uplink, or through an up tunnel of the same provider.
//
// The router's own traffic leaves through the uplink. An operator that
// blocks a provider's API there (its name, its addresses, or both) makes
// every call burrow makes to that API fail, while the provider's tunnels
// themselves are up and carry the household's traffic. burrow.ctx then makes
// the call through such a tunnel: curl bound to the tunnel's device, to an
// address resolved through the same tunnel. This module answers what that
// takes:
//
//   tunnels(provider, prefer)   the provider's tunnels that are up now, as
//                               [ { instance, dev, kind } ]: an enabled
//                               instance whose account is of `provider`,
//                               WireGuard with a handshake at most WG_UP_S
//                               old, or a process tunnel whose published
//                               engine runs and whose probe through its TUN
//                               succeeded at most PROCESS_UP_S ago (the ages
//                               burrow.status calls connected). Never another
//                               provider's, never one that is not up.
//                               `prefer` (the calling instance) comes first.
//   first(provider)             'tunnel' when the last call that had to
//                               choose went through a tunnel and the uplink
//                               is not due for another try (REPROBE_S),
//                               'direct' otherwise;
//   went(provider, path, via, probed)
//                               a call went `path` ('direct' or 'tunnel', by
//                               instance `via`); `probed`: the uplink was
//                               tried in the same call and did not reach it;
//   addresses(provider, host, stale), keep(provider, host, list, ttl),
//   expire(provider, host)      the IPv4 addresses of `host` last resolved
//                               through a tunnel: fresh ones (within their
//                               TTL), or with `stale` the last good ones
//                               whatever their age; expire() makes them
//                               stale at once (they did not answer);
//   state(provider)             { path, via, since } for the status, or null.
//
// The memory is one small file per provider in the private run directory
// (tmpfs, root-only, gone at reboot), written whole and atomically, last
// writer wins, and bounded (MAX_HOSTS names, MAX_ADDRS addresses each, read
// back only up to MAX_FILE bytes). Nothing here takes a lock or waits: a call
// made while a rotation holds an instance (or replaces the very tunnel) is
// held up by nothing, and a tunnel being replaced is simply not up.
//
// CommonJS return, like the other core modules.

'use strict';

import { cursor } from 'uci';

const _common = require('burrow.common');

const WG_UP_S = 180;
const PROCESS_UP_S = 90;
// How long the uplink is left alone once a call had to go through a tunnel:
// a blocked uplink costs one failed attempt this often, no more.
const REPROBE_S = 3600;
const MAX_HOSTS = 8;
const MAX_ADDRS = 4;
const MAX_FILE = 8192;
const MIN_TTL = 60;
const MAX_TTL = 3600;
// The tunnels one call may try.
const MAX_TUNNELS = 2;

// What a test may replace.
const io = {
	cursor: function() { return cursor(); },
	mono: function() {
		let t = _common.clock.mono();
		return (t == null) ? null : int(t);
	},
	wall: function() { return _common.clock.now(); },
	// Newest WireGuard handshake age of device `dev` in seconds, or null
	// (no handshake, or wg cannot tell).
	handshake_age: function(dev) {
		let res = _common.run_quiet([ 'wg', 'show', dev, 'latest-handshakes' ]);
		if (res.code != 0)
			return null;
		let best = 0;
		for (let line in split(trim(res.stdout || ''), '\n')) {
			let p = split(line, '\t');
			if (length(p) >= 2 && int(p[1]) > best)
				best = int(p[1]);
		}
		if (best == 0)
			return null;
		let age = time() - best;
		return (age < 0) ? 0 : age;
	},
	// The TUN of process instance `name` (interface `iface`) when its
	// published engine runs and was last seen passing traffic at most
	// PROCESS_UP_S ago, else null.
	process_dev: function(name, iface) {
		let pb = require('burrow.publish').pub_instance(name);
		if (pb.why != null || type(pb.inst) != 'object')
			return null;
		let P = require('burrow.probe');
		let tag = P.tag_of(pb.inst.engine);
		let tun = _common.validate_interface(pb.inst.tun);
		if (tag == null || tun == null)
			return null;
		let id = P.io.identity(tag.pid);
		if (type(id) != 'object' || id.start !== tag.start || id.boot !== tag.boot)
			return null;
		let rec = P.read_record(iface);
		let now = P.io.mono_ms();
		if (rec == null || !P.same_tag(rec.tag, tag) || type(rec.ok_at) != 'int' || type(now) != 'int' ||
		    rec.ok_at > now || now - rec.ok_at > PROCESS_UP_S * 1000)
			return null;
		return tun;
	}
};

function up_dev(uci, name, iface) {
	if (require('burrow.tunnel').is_process(uci, name))
		return { dev: io.process_dev(name, iface), kind: 'process' };
	let age = io.handshake_age(iface);
	return { dev: (age != null && age <= WG_UP_S) ? iface : null, kind: 'wireguard' };
}

function tunnels(provider, prefer) {
	if (_common.validate_provider_id(provider) == null)
		return [];
	let uci = io.cursor();
	if (!uci)
		return [];
	let names = _common.list_instances(uci);
	if (prefer != null && index(names, prefer) > 0)
		names = [ prefer, ...filter(names, (n) => n != prefer) ];
	let out = [];
	for (let name in names) {
		if (length(out) >= MAX_TUNNELS)
			break;
		let s = _common.load_settings(uci, name);
		if (s == null || !s.enabled || s.provider !== provider || s.interface == null)
			continue;
		let u = up_dev(uci, name, s.interface);
		if (_common.validate_interface(u.dev))
			push(out, { instance: name, dev: u.dev, kind: u.kind });
	}
	return out;
}

// ── The memory ───────────────────────────────────────────────────────────

function file_of(provider) {
	if (_common.validate_provider_id(provider) == null)
		return null;
	let p = _common.private_path('burrow_api_' + provider + '.json');
	return p.path;
}

function ipv4(a) {
	let w = _common.ip_words(a);
	return (w != null && !w.v6) ? a : null;
}

// The content of the record file `f` when open_own takes it and it is no
// longer than MAX_FILE, or null. Never more than MAX_FILE + 1 bytes are
// read: a larger file is refused at that point, not after a read of it all.
function read_bounded(f) {
	let fh = _common.open_own(f);
	if (!fh)
		return null;
	let chunks = [], total = 0;
	while (total <= MAX_FILE) {
		let c = fh.read(MAX_FILE + 1 - total);
		if (c == null || c == '')
			break;
		push(chunks, c);
		total += length(c);
	}
	fh.close();
	return (total > MAX_FILE) ? null : join('', chunks);
}

// The record, checked and cut to its bounds: { path, via, at, probe_at,
// since, hosts }. A missing, unreadable or malformed file is an empty one.
function load(provider) {
	let empty = { path: null, via: null, at: null, probe_at: null, since: null, hosts: {} };
	let f = file_of(provider);
	let raw = f ? read_bounded(f) : null;
	if (raw == null)
		return empty;
	let r = null;
	try {
		r = json(raw);
	} catch (e) {
		return empty;
	}
	if (type(r) != 'object')
		return empty;
	let int_or_null = (v) => (type(v) == 'int') ? v : null;
	let out = {
		path: (r.path == 'direct' || r.path == 'tunnel') ? r.path : null,
		via: _common.validate_instance(r.via) || null,
		at: int_or_null(r.at),
		probe_at: int_or_null(r.probe_at),
		since: int_or_null(r.since),
		hosts: {}
	};
	let n = 0;
	for (let h, e in ((type(r.hosts) == 'object') ? r.hosts : {})) {
		if (n >= MAX_HOSTS || _common.validate_hostname(h) == null || type(e) != 'object' || type(e.a) != 'array')
			continue;
		let a = slice(filter(map(e.a, ipv4), (x) => x != null), 0, MAX_ADDRS);
		if (!length(a))
			continue;
		out.hosts[h] = { a: a, until: int_or_null(e.until) || 0, seen: int_or_null(e.seen) || 0 };
		n++;
	}
	return out;
}

function save(provider, r) {
	let f = file_of(provider);
	if (f == null)
		return false;
	// The names seen last are kept.
	let names = sort(keys(r.hosts), (a, b) => r.hosts[b].seen - r.hosts[a].seen);
	let hosts = {};
	for (let h in slice(names, 0, MAX_HOSTS))
		hosts[h] = r.hosts[h];
	return _common.atomic_write(f, sprintf('%J', { path: r.path, via: r.via, at: r.at, probe_at: r.probe_at,
		since: r.since, hosts: hosts }), 0o600);
}

function first(provider) {
	let r = load(provider);
	let now = io.mono();
	if (r.path != 'tunnel' || now == null || r.probe_at == null)
		return 'direct';
	// A clock that went back (another boot cannot have left the file:
	// tmpfs) is no reason to trust the record longer.
	return (now >= r.probe_at && now - r.probe_at < REPROBE_S) ? 'tunnel' : 'direct';
}

// Written only when something changes, so a steady state writes nothing.
function went(provider, path, via, probed) {
	let r = load(provider);
	let now = io.mono();
	if (path == 'direct') {
		if (r.path != 'tunnel')
			return true;
		r.path = 'direct';
		r.via = null;
		r.probe_at = null;
		r.at = now;
		r.since = io.wall();
		return save(provider, r);
	}
	if (r.path == 'tunnel' && r.via == via && !probed)
		return true;
	if (r.path != 'tunnel')
		r.since = io.wall();
	r.path = 'tunnel';
	r.via = via;
	r.at = now;
	if (probed || r.probe_at == null)
		r.probe_at = now;
	return save(provider, r);
}

function addresses(provider, host, stale) {
	let e = load(provider).hosts[host];
	if (e == null)
		return null;
	let now = io.mono();
	if (!stale && (now == null || now >= e.until))
		return null;
	return e.a;
}

function keep(provider, host, list, ttl) {
	if (_common.validate_hostname(host) == null)
		return false;
	let a = slice(filter(map(list || [], ipv4), (x) => x != null), 0, MAX_ADDRS);
	if (!length(a))
		return false;
	let now = io.mono();
	if (now == null)
		return false;
	ttl = (type(ttl) == 'int') ? ttl : MIN_TTL;
	ttl = (ttl < MIN_TTL) ? MIN_TTL : ((ttl > MAX_TTL) ? MAX_TTL : ttl);
	let r = load(provider);
	r.hosts[host] = { a: a, until: now + ttl, seen: now };
	return save(provider, r);
}

function expire(provider, host) {
	let r = load(provider);
	if (r.hosts[host] == null || r.hosts[host].until == 0)
		return true;
	r.hosts[host].until = 0;
	return save(provider, r);
}

function state(provider) {
	let r = load(provider);
	return (r.path == null) ? null : { path: r.path, via: r.via, since: r.since };
}

return { io, tunnels, first, went, addresses, keep, expire, state, load,
	WG_UP_S, PROCESS_UP_S, REPROBE_S, MAX_HOSTS, MAX_ADDRS, MAX_TUNNELS };
