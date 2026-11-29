// SPDX-License-Identifier: MIT
// The server list on disk, and how it is read.
//
// One JSON object per line. The first line is the header: every top-level
// field of the document but the countries (schema_version, provider, stats,
// cached_at, generation and the like). Each line after it is one country
// with its cities and their servers, written with its "code" first. Nothing
// else is in the file, and %J never writes a newline inside a value.
//
// Why lines: a list decoded whole costs about twenty times its size in
// memory (a 7 MB Proton list held about 150 MB), and every process that
// selects a server, rotates, or answers the page used to decode all of it.
// Here a reader takes the header alone, or walks the countries one line at a
// time, parsing only the countries it was asked for and keeping only what it
// needs of each. The largest country is then the most any reader holds.
//
// A walk over the countries also takes a reader slot (READER_SLOTS of them,
// owner-aware lock files), so only that many walks run at once on the router
// whatever asks: rpcd, an apply, every instance's rotation and the watchdog.
// A walk that cannot get a slot in time fails as busy, never unbounded.
//
// A leaf module: burrow.cache (the writer) and burrow.select (the readers)
// both build on it.

'use strict';

import { open, readfile } from 'fs';
const _common = require('burrow.common');

const SCHEMA = _common.CACHE_SCHEMA_VERSION;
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
		if (waited >= limit)
			return null;
		sleep(100);
	}
}

// The header of the list at `path`, or null when there is none or it is not
// one this schema reads. Reads one line.
function head(path) {
	if (!path)
		return null;
	let fh = open(path, 'r');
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

// Walk the countries of the list at `path`, calling fn(country) for each in
// file order; fn returning false stops the walk. `codes`, when given, is an
// object whose keys are the lower-case country codes to visit: the others are
// skipped without being parsed. Returns the header, or null when the list is
// missing, of another schema, or damaged (a line that does not parse); then
// `out.error` says 'busy' or 'invalid' when an `out` object is given. Takes a
// reader slot for the walk (`wait_ms`, default READER_WAIT_MS).
function scan(path, fn, codes, wait_ms, out) {
	out = out || {};
	let fh = path ? open(path, 'r') : null;
	if (!fh) {
		out.error = 'missing';
		return null;
	}
	let slot = take_reader_slot(wait_ms);
	if (!slot) {
		fh.close();
		out.error = 'busy';
		return null;
	}
	let fail = function(why) {
		fh.close();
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
		if (type(c) != 'object' || type(c.cities) != 'array')
			return fail('invalid');
		if (codes && !codes[lc('' + c.code)])
			continue;
		if (fn(c) === false)
			break;
	}
	fh.close();
	_common.release_owned_lock(slot);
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

// The whole document at `path` in memory, header fields and countries: for
// small lists and tests. A reader of a provider's list walks it instead.
function read_whole(path) {
	let countries = [];
	let h = scan(path, function(c) { push(countries, c); });
	if (!h)
		return null;
	h.countries = countries;
	return h;
}

// Write `doc` to `fh` in this format: the header line, then one line per
// country. `put(text)` does the writing and records a failure itself.
function write_lines(doc, put) {
	let header = {};
	for (let k, v in doc)
		if (k != 'countries')
			header[k] = v;
	put(sprintf('%J', header) + '\n');
	for (let c in doc.countries) {
		// The code first, as CODE_PREFIX expects, whatever order the
		// object was built in.
		let line = { code: c.code };
		for (let k, v in c)
			if (k != 'code')
				line[k] = v;
		put(sprintf('%J', line) + '\n');
	}
}

return { READER_SLOTS, READER_WAIT_MS, RPC_READER_WAIT_MS, reader_slot_path, take_reader_slot,
	head, scan, each_country, read_whole, write_lines };
