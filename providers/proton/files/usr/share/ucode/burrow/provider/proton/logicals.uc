// SPDX-License-Identifier: MIT
// Proton VPN's /vpn/logicals response as contract Server records.
//
// One Server per logical server:
//   id, name   the logical Name ('NL#85', 'SE-JP#1') — what a pin is stored as
//   country    the EXIT country, lower case: that is the visible IP, and for
//              Secure Core the entry changes while the exit must not
//   city, city_code
//              the City name and '<country>-<slug>', slugged exactly as the
//              location codes in existing configurations were
//   entry_country
//              Secure Core only: where the tunnel enters
//   load, score
//              Load (percent) and Score (lower is better; Proton's own Quick
//              Connect picks the lowest)
//   hop_modes  'tor' (Features bit 2), 'secure_core' (bit 1) or 'standard',
//              in that order of precedence
//   ipv6       Features bit 16
//   features   'p2p' (bit 4), 'streaming' (bit 8), 'free' (Tier 0)
//   aliases    the per-server Domains
//   endpoints  one per physical server that is up: EntryIP (ExitIP when no
//              entry address is given), port 51820, X25519PublicKey
//
// The body is ~13 MB for ~18k logicals. Parsing it whole peaks at ~14 times
// its size, which got the service OOM-killed on small routers, so the text is
// walked one logical at a time (normalize_body), with the whole-document
// parse only as the fallback for a body that does not walk cleanly. Both
// produce the same list.

'use strict';

const C = require('burrow.contract');

const FEATURE_SECURE_CORE = 1;
const FEATURE_TOR = 2;
const FEATURE_P2P = 4;
const FEATURE_STREAMING = 8;
const FEATURE_IPV6 = 16;
const WG_PORT = 51820;

// Longest text a field may carry; the records cross ubus later, which refuses
// a message over 1 MiB, and one unbounded record could reach that alone.
const MAX_TEXT = 128;
const MAX_ENDPOINTS = 16;

const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/;
const COUNTRY_RE = /^[a-z]{2}$/;

// A text field: the string, '' when absent, or null when it is not a string
// of bounded length — the record is dropped then, since a field of the wrong
// shape cannot be trusted any more than an oversized one.
// A string on one line with no NUL byte, the precondition of every shape
// check here. A NUL ends the text for a regex on every ucode, and lc()/uc()
// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so a
// value carrying one would pass a pattern or come out case-folded differently
// from one ucode to the next; it is refused before either.
function plain(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// A text field of a record: '' when absent, null when it is no plain line.
function text_field(v) {
	if (v == null)
		return '';
	return (plain(v) && length(v) <= MAX_TEXT) ? v : null;
}

function num_field(v) {
	let t = type(v);
	return (t == 'int' || t == 'double') ? v : 0;
}

// A logical's plan tier: a number that is a whole 0..99, or null. Anything
// else Proton might send (text, a boolean, an object, a fraction, a number
// out of range) is no tier, so the server is dropped, never taken for a free
// one.
function plan_tier(v) {
	let t = type(v);
	if (t != 'int' && t != 'double')
		return null;
	if (v < 0 || v > 99 || v != int(v))
		return null;
	return int(v);
}

// Proton's country codes are ISO 3166 except for the United Kingdom.
function country_of(cc) {
	if (cc != null && !plain(cc))
		return null;
	let c = lc(cc || '');
	if (c == 'uk')
		c = 'gb';
	return match(c, COUNTRY_RE) ? c : null;
}

// The location code of a city. The slug rule is the one the stored location
// lists were written with ('Tel Aviv' -> 'telaviv', 'São Paulo' -> 'sopaulo'),
// so existing configurations keep matching; a name with no ASCII letter at all
// would give an empty slug, which is no code, so it becomes 'unknown'.
// A line break is dropped too, named apart from the class: whether a [^...]
// class takes a line break depends on the ucode (upstream 8a8b4d1 compiles a
// regex without the `s` flag with REG_NEWLINE, the ucode of OpenWrt 24.10
// without), and the code must be the same on all of them.
function city_code_of(country, city) {
	let slug = replace(lc(city || 'unknown'), /[^a-z0-9]|\n/g, '');
	return country + '-' + (length(slug) ? slug : 'unknown');
}

// The hop_modes and features arrays take a handful of values across the whole
// fleet, so every server of a kind refers to one shared array instead of
// carrying its own: over ~18k servers that is tens of megabytes less at the
// peak. Readers treat Server records as read-only, as the contract's JSON
// shapes are.
function begin() {
	return { servers: [], seen: 0, dropped: 0, shared: {} };
}

function shared_list(acc, key, items) {
	if (!acc.shared[key])
		acc.shared[key] = items;
	return acc.shared[key];
}

// Fold one raw logical into the accumulator.
function add_logical(acc, logical) {
	acc.seen++;
	if (type(logical) != 'object' || !logical.Status)
		return;                     // Status 0: the whole logical is offline
	let physical = logical.Servers;
	if (type(physical) != 'array' || !length(physical))
		return;

	let name = text_field(logical.Name), exit_cc = text_field(logical.ExitCountry),
	    entry_cc = text_field(logical.EntryCountry), city = text_field(logical.City);
	if (name == null || exit_cc == null || entry_cc == null || city == null) {
		acc.dropped++;
		return;
	}
	let country = country_of(exit_cc);
	if (!country || !match(name, SERVER_ID_RE)) {
		acc.dropped++;
		return;
	}
	city = city || 'Unknown';

	let features = num_field(logical.Features);
	let mode = (features & FEATURE_TOR) ? 'tor'
		: (features & FEATURE_SECURE_CORE) ? 'secure_core' : 'standard';

	let endpoints = [], aliases = [], seen_alias = {};
	for (let srv in physical) {
		if (type(srv) != 'object' || !srv.Status)
			continue;               // this physical server is down
		let domain = text_field(srv.Domain), key = text_field(srv.X25519PublicKey),
		    entry_ip = text_field(srv.EntryIP), exit_ip = text_field(srv.ExitIP);
		if (domain == null || key == null || entry_ip == null || exit_ip == null)
			continue;
		let host = entry_ip || exit_ip;
		if (!C.is_wg_key(key) || !C.is_ip(host))
			continue;               // unusable for WireGuard
		if (length(endpoints) >= MAX_ENDPOINTS)
			break;
		push(endpoints, { host: host, port: WG_PORT, public_key: key });
		if (length(domain) && domain != name && !seen_alias[domain] && match(domain, SERVER_ID_RE)) {
			seen_alias[domain] = true;
			push(aliases, domain);
		}
	}
	if (!length(endpoints))
		return;

	let feats = [];
	if (features & FEATURE_P2P)
		push(feats, 'p2p');
	if (features & FEATURE_STREAMING)
		push(feats, 'streaming');
	let tier = plan_tier(logical.Tier);
	if (tier === 0)
		push(feats, 'free');
	feats = shared_list(acc, 'f:' + join(',', feats), feats);

	let load = int(num_field(logical.Load));
	if (load < 0)
		load = 0;
	if (load > 100)
		load = 100;

	let s = {
		id: name,
		name: name,
		country: country,
		city: city,
		city_code: city_code_of(country, city),
		load: load,
		score: num_field(logical.Score),
		hop_modes: shared_list(acc, 'm:' + mode, [ mode ]),
		ipv6: (features & FEATURE_IPV6) ? true : false,
		features: feats,
		endpoints: endpoints
	};
	if (mode == 'secure_core') {
		let entry = country_of(entry_cc);
		if (entry)
			s.entry_country = entry;
	}
	if (length(aliases))
		s.aliases = aliases;
	// The plan tier the server needs (capabilities.tiered): 0 for the free
	// servers, the higher plans above. A server without one is dropped by the
	// core, never offered to everybody.
	if (tier != null)
		s.tier = tier;
	push(acc.servers, s);
}

// Logical names are unique in every real response; a repeated one keeps its
// first record. Checked once at the end over a sorted list of the ids, which
// costs far less at the peak than a map of eighteen thousand names built
// along the way.
function finish(acc) {
	let ids = sort(map(acc.servers, function(s) { return s.id; }));
	let dup = {}, any = false;
	for (let i = 1; i < length(ids); i++)
		if (ids[i] == ids[i - 1]) {
			dup[ids[i]] = true;
			any = true;
		}
	ids = null;
	if (any) {
		let seen = {}, kept = [];
		for (let s in acc.servers) {
			if (dup[s.id] && seen[s.id]) {
				acc.dropped++;
				continue;
			}
			seen[s.id] = true;
			push(kept, s);
		}
		acc.servers = kept;
	}
	delete acc.shared;
	return acc;
}

// A list of raw logicals, consumed: each one is released as it is folded
// in, so the parsed fleet and the growing list never coexist in full.
function normalize(list) {
	let acc = begin();
	if (type(list) == 'array')
		for (let i = 0; i < length(list); i++) {
			add_logical(acc, list[i]);
			list[i] = null;
		}
	return finish(acc);
}

// ── The walk ─────────────────────────────────────────────────────────────

const WS = " \t\n\r";

// Parse one logical's piece text (everything after its "Name" key up to and
// including the closing '}'), wrapped in the two array levels it sits under
// in the whole document, so the decoder's nesting limit accepts and rejects
// exactly what a whole-document parse would. Anything but exactly
// [[ logical ]] means the piece held more than one logical's worth of text.
function parse_logical(text) {
	let w = null;
	try {
		w = json('[[{"Name"' + text + ']]');
	} catch (e) {
		w = null;
	}
	if (type(w) != 'array' || length(w) != 1 ||
	    type(w[0]) != 'array' || length(w[0]) != 1)
		return null;
	return w[0][0];
}

// Trim a piece between two logicals back to the end of its object: from the
// end, ws '{' ws ',' ws must precede the next "Name". -1 when the piece does
// not end like that (the walk then gives up).
function piece_end(piece) {
	let j = length(piece) - 1;
	let skip_ws = function() {
		while (j >= 0 && index(WS, substr(piece, j, 1)) >= 0)
			j--;
	};
	skip_ws();
	if (j < 0 || substr(piece, j, 1) != '{')
		return -1;
	j--;
	skip_ws();
	if (j < 0 || substr(piece, j, 1) != ',')
		return -1;
	j--;
	skip_ws();
	return (j >= 0 && substr(piece, j, 1) == '}') ? j + 1 : -1;
}

// The last piece holds the final logical, the array close and the document
// tail (real responses end with "ResponseMetadata":{...},"Code":1000}). Each
// ']' from the end is tried as the array close: the logical before it must
// parse, the tail after it must parse as a document with an empty array, and
// the tail's root keys must not redefine LogicalServers (a whole-document
// parse would take the last duplicate, the walk the first).
function last_piece(piece, acc) {
	for (let p = length(piece) - 1; p > 0; p--) {
		if (substr(piece, p, 1) != ']')
			continue;
		let q = p - 1;
		while (q >= 0 && index(WS, substr(piece, q, 1)) >= 0)
			q--;
		if (q < 0 || substr(piece, q, 1) != '}')
			continue;
		let logical = parse_logical(substr(piece, 0, q + 1));
		if (type(logical) != 'object')
			continue;
		let tail = null;
		try {
			tail = json('{"LogicalServers":[]' + substr(piece, p + 1));
		} catch (e) {
			tail = null;
		}
		if (type(tail) != 'object')
			continue;
		let fields = substr(piece, p + 1);
		let f = 0;
		while (f < length(fields) && index(WS, substr(fields, f, 1)) >= 0)
			f++;
		if (substr(fields, f, 1) == ',') {
			let tail_keys = null;
			try {
				tail_keys = json('{' + substr(fields, f + 1));
			} catch (e) {
				tail_keys = null;
			}
			if (type(tail_keys) != 'object' || exists(tail_keys, 'LogicalServers'))
				continue;
		}
		add_logical(acc, logical);
		return true;
	}
	return false;
}

// The document head up to the first logical's "Name" key must be a valid
// root-object prefix ending in "LogicalServers" : [ { — anything looser
// (fields before the first Name, logicals under another key, a nested
// LogicalServers) would be misparsed silently, so it goes to the fallback.
function head_is_logicals_open(head) {
	const KEY = '"LogicalServers"';
	let j = length(head) - 1;
	let ws_back = function() {
		while (j >= 0 && index(WS, substr(head, j, 1)) >= 0)
			j--;
	};
	let back = function(ch) {
		ws_back();
		if (j < 0 || substr(head, j, 1) != ch)
			return false;
		j--;
		return true;
	};
	if (!back('{') || !back('[') || !back(':'))
		return false;
	ws_back();
	if (j < length(KEY) - 1 ||
	    substr(head, j - length(KEY) + 1, length(KEY)) != KEY)
		return false;
	let pre = substr(head, 0, j - length(KEY) + 1);
	let probe = null;
	try {
		probe = json(pre + '"LogicalServers":null}');
	} catch (e) {
		probe = null;
	}
	return type(probe) == 'object';
}

// The Server list of a raw /vpn/logicals body, or null when the body is not
// a logicals response. Returns { servers, mode, seen, dropped }: `mode` says
// which parse ran ('walk' or 'whole'), and a walk that gives up on a
// logicals-shaped body is logged through `logf`, because a silent fallback is
// how the walk once shipped while doing nothing on live data.
function normalize_body(raw, logf) {
	if (type(raw) != 'string' || raw == '')
		return null;
	let say = function(m) {
		if (logf)
			logf(m);
	};
	let pieces = split(raw, '"Name"');
	if (length(pieces) > 2 && head_is_logicals_open(pieces[0])) {
		let acc = begin();
		let ok = true, fail_at = -1;
		for (let i = 1; i < length(pieces) && ok; i++) {
			if (i == length(pieces) - 1) {
				ok = last_piece(pieces[i], acc);
				pieces[i] = null;
				if (!ok)
					fail_at = i;
				break;
			}
			let end = piece_end(pieces[i]);
			if (end < 0) {
				ok = false;
				fail_at = i;
				break;
			}
			let logical = parse_logical(substr(pieces[i], 0, end));
			pieces[i] = null;
			if (type(logical) != 'object') {
				ok = false;
				fail_at = i;
			} else {
				add_logical(acc, logical);
			}
		}
		if (ok) {
			acc.mode = 'walk';
			return finish(acc);
		}
		say(sprintf('servers: the logicals walk gave up at logical %d of %d; ' +
			'parsing the whole body instead (peak ~14x the body)', fail_at, length(pieces) - 1));
	} else if (length(pieces) > 2) {
		say('servers: the logicals head is not walkable; ' +
			'parsing the whole body instead (peak ~14x the body)');
	}
	pieces = null;

	let doc = null;
	try {
		doc = json(raw);
	} catch (e) {
		doc = null;
	}
	let list = (type(doc) == 'object') ? doc.LogicalServers : null;
	if (type(list) != 'array')
		return null;
	doc = null;
	let acc = normalize(list);
	acc.mode = 'whole';
	return acc;
}

return {
	FEATURE_SECURE_CORE, FEATURE_TOR, FEATURE_P2P, FEATURE_STREAMING, FEATURE_IPV6,
	WG_PORT, country_of, city_code_of, add_logical, normalize, normalize_body
};
