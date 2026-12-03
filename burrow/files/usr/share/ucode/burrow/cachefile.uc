// SPDX-License-Identifier: MIT
// The server list on disk, and how it is read.
//
// One JSON object per line. The first line is the header: every top-level
// field of the document but the countries (schema_version, provider, stats,
// cached_at, generation and the like). Each line after it is a piece of one
// country: its own fields, written with its "code" first, and some of its
// cities, each with its own fields and some of its servers — at most
// LINE_SERVERS servers on a line. A country or a city with more servers
// continues on the next lines, which repeat its fields; the pieces of one
// country are consecutive, and so are the pieces of one city. Nothing else is
// in the file, and %J never writes a newline inside a value.
//
// Why lines: a list decoded whole costs about twenty times its size in
// memory (a 7 MB Proton list held about 150 MB), and every process that
// selects a server, rotates, or answers the page used to decode all of it.
// Here a reader takes the header alone, or walks the list one line at a
// time, parsing only the countries it was asked for and keeping only what it
// needs. A line is bounded however the provider's fleet is shaped (a
// country of 3,000 servers, a city of 900), so what one line costs to parse
// is the most a walk holds beyond what its reader keeps.
//
// A walk over the countries also takes a reader slot (READER_SLOTS of them,
// owner-aware lock files), so only that many walks run at once on the router
// whatever asks: rpcd, an apply, every instance's rotation and the watchdog.
// A walk that cannot get a slot in time fails as busy, never unbounded.
//
// A list is read only as this process's user's own file (burrow.common
// open_own: a regular file with one link, as the opened file says), in the
// private directory by default and in a cache_dir of the owner's too: a
// pipe or another user's file at a list's name is no list.
//
// A leaf module: burrow.cache (the writer) and burrow.select (the readers)
// both build on it.

'use strict';

import { open, readfile } from 'fs';
const _common = require('burrow.common');

const SCHEMA = _common.CACHE_SCHEMA_VERSION;
// The most servers one line carries.
const LINE_SERVERS = 100;
const READER_SLOTS = 2;
// How long a walk waits for a slot by default, and how long rpcd waits: it
// answers one call at a time, so it gives up sooner and the page asks again.
const READER_WAIT_MS = 30000;
const RPC_READER_WAIT_MS = 5000;
// The prefix %J gives a country line, so a walk can skip a country it was
// not asked for without parsing it. A line that does not have it is parsed.
const CODE_PREFIX = /^\{ "code": "([a-z]{2})"/;

function reader_slot_path(i) {
	return _common.RUN_DIR + '/burrow_cache_reader_' + i + '.lock';
}

// Take one of the reader slots, waiting up to `wait_ms`; the token or null.
function take_reader_slot(wait_ms) {
	let limit = (type(wait_ms) == 'int') ? wait_ms : READER_WAIT_MS;
	for (let waited = 0; ; waited += 100) {
		for (let i = 0; i < READER_SLOTS; i++) {
			let t = _common.acquire_owned_lock(reader_slot_path(i));
			if (t)
				return t;
		}
		if (waited >= limit || _common.stop_requested())
			return null;
		sleep(100);
	}
}

// The header of the list at `path`, or null when there is none or it is not
// one this schema reads. Reads one line.
function head(path) {
	if (!path)
		return null;
	let fh = _common.open_own(path);
	if (!fh)
		return null;
	let line = fh.read('line');
	fh.close();
	let h = null;
	try {
		h = json(line);
	} catch (e) {
		return null;
	}
	if (type(h) != 'object' || h.schema_version != SCHEMA)
		return null;
	return h;
}

// Walk the list at `path` a line at a time, calling fn(piece) for each piece
// of a country in file order (a country's pieces are consecutive; see the
// top); fn returning false stops the walk. `codes`, when given, is an object
// whose keys are the lower-case country codes to visit: the others are
// skipped without being parsed. Returns the header, or null when the list is
// missing, of another schema, or damaged (a line that does not parse, or a
// city that is not an object with its servers); then `out.error` says
// 'busy' or 'invalid' when an `out` object is given. Takes a reader slot for
// the walk (`wait_ms`, default READER_WAIT_MS) and gives it back however the
// walk ends — an exception in fn included, which is raised again after.
// With `out.fh` (hold), the walk reads that open file from its start instead
// of opening `path`, and leaves it open.
function scan(path, fn, codes, wait_ms, out) {
	out = out || {};
	let held = out.fh != null;
	let fh = held ? out.fh : (path ? _common.open_own(path) : null);
	if (!fh || (held && fh.seek(0) !== true)) {
		out.error = 'missing';
		return null;
	}
	let done = function() {
		if (!held)
			fh.close();
	};
	let slot = take_reader_slot(wait_ms);
	if (!slot) {
		done();
		out.error = 'busy';
		return null;
	}
	let fail = function(why) {
		done();
		_common.release_owned_lock(slot);
		out.error = why;
		return null;
	};
	let h = null;
	try {
		h = json(fh.read('line'));
	} catch (e) {
		return fail('invalid');
	}
	if (type(h) != 'object' || h.schema_version != SCHEMA)
		return fail('invalid');
	let raised = null;
	for (let line = fh.read('line'); line != null && length(line); line = fh.read('line')) {
		if (codes) {
			let m = match(line, CODE_PREFIX);
			if (m && !codes[m[1]])
				continue;
		}
		let c = null;
		try {
			c = json(line);
		} catch (e) {
			return fail('invalid');
		}
		line = null;
		if (type(c) != 'object' || type(c.cities) != 'array')
			return fail('invalid');
		for (let city in c.cities)
			if (type(city) != 'object' || type(city.relays) != 'array')
				return fail('invalid');
		if (codes && !codes[lc('' + c.code)])
			continue;
		let stop = false;
		try {
			stop = (fn(c) === false);
		} catch (e) {
			raised = e;
			break;
		}
		if (stop)
			break;
	}
	done();
	_common.release_owned_lock(slot);
	if (raised)
		die(raised);
	return h;
}

// The same walk over either a document already in memory ({ countries }) or
// a source on disk ({ path, wait_ms? }); a failed walk leaves its reason in
// `src.error`. Returns true when the walk ran.
function each_country(src, fn, codes) {
	if (type(src) != 'object')
		return false;
	if (type(src.countries) == 'array') {
		for (let c in src.countries) {
			if (codes && !codes[lc('' + c.code)])
				continue;
			if (fn(c) === false)
				break;
		}
		return true;
	}
	if (type(src.path) != 'string')
		return false;
	src.error = null;
	return scan(src.path, fn, codes, src.wait_ms, src) != null;
}

// Keep the list of a source on disk ({ path }) open as it is now, so every
// walk of `src` until release() reads this one file: a refresh publishes a
// new list by renaming it over the path, which leaves an open file as it was.
// For a reader that walks twice and must see one list both times. Returns
// `src`; a list that cannot be opened leaves `src` as it was, and its walks
// then fail as they would have.
function hold(src) {
	if (type(src) == 'object' && type(src.path) == 'string' && src.fh == null) {
		let fh = _common.open_own(src.path);
		if (fh)
			src.fh = fh;
	}
	return src;
}

function release(src) {
	if (type(src) == 'object' && src.fh != null) {
		src.fh.close();
		delete src.fh;
	}
}

// The whole document at `path` in memory, header fields and countries, the
// pieces of each country and city joined again: for small lists and tests.
// A reader of a provider's list walks it instead.
function read_whole(path) {
	let countries = [];
	let h = scan(path, function(c) {
		let last = length(countries) ? countries[-1] : null;
		if (!last || last.code != c.code) {
			push(countries, c);
			return;
		}
		for (let city in c.cities) {
			let lc_ = length(last.cities) ? last.cities[-1] : null;
			if (lc_ && lc_.code == city.code)
				for (let r in city.relays)
					push(lc_.relays, r);
			else
				push(last.cities, city);
		}
	});
	if (!h)
		return null;
	h.countries = countries;
	return h;
}

// A copy of `obj`'s fields but `skip`, with `first` first when given.
function fields(obj, skip, first) {
	let out = {};
	if (first != null)
		out[first] = obj[first];
	for (let k, v in obj)
		if (k != skip && k != first)
			out[k] = v;
	return out;
}

// Write `doc` in this format: the header line, then each country in pieces
// of at most LINE_SERVERS servers. `put(text)` does the writing and records
// a failure itself.
function write_lines(doc, put) {
	put(sprintf('%J', fields(doc, 'countries')) + '\n');
	for (let c in doc.countries) {
		let head = fields(c, 'cities', 'code');
		let cities = [], n = 0;
		let flush = function() {
			let line = { ...head };
			line.cities = cities;
			put(sprintf('%J', line) + '\n');
			cities = [];
			n = 0;
		};
		for (let city in c.cities) {
			let ch = fields(city, 'relays');
			let relays = (type(city.relays) == 'array') ? city.relays : [];
			if (!length(relays)) {
				let piece = { ...ch };
				piece.relays = [];
				push(cities, piece);
				continue;
			}
			for (let i = 0; i < length(relays); ) {
				if (n >= LINE_SERVERS)
					flush();
				let part = slice(relays, i, i + (LINE_SERVERS - n));
				let piece = { ...ch };
				piece.relays = part;
				push(cities, piece);
				n += length(part);
				i += length(part);
			}
		}
		// A country with no city still has its line.
		if (length(cities) || !length(c.cities))
			flush();
	}
}

return { READER_SLOTS, READER_WAIT_MS, RPC_READER_WAIT_MS, LINE_SERVERS, reader_slot_path, take_reader_slot,
	head, scan, each_country, hold, release, read_whole, write_lines };
