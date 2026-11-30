#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The three ways the backend writes a file whole: burrow.common atomic_write
// (state, status, marks), the provider context's secret store (burrow.ctx)
// and the server list (burrow.cache write_cache). Run via tests/run.sh.
//
// What has to hold, on every ucode the supported OpenWrt releases ship: a
// write that lands reports success and leaves exactly the new content and no
// temporary file; a write that cannot land (here a file-size limit) reports
// failure and leaves the previous file exactly as it was. Whether the write
// landed is not taken from fh.flush(): the ucode of OpenWrt 24.10 answers
// null when the flush succeeded and true when it failed.

'use strict';

import { readfile, writefile, unlink, stat, lsdir, popen, mkdir } from 'fs';

const _common = require('burrow.common');
const CTX = require('burrow.ctx');
const CACHE = require('burrow.cache');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

const RUN = getenv('BURROW_RUN_DIR');

// A child ucode with a 1 KiB file-size limit and SIGXFSZ ignored, so a write
// past the limit fails instead of killing the process.
function limited(helper, defs) {
	let ucode = getenv('UCODE') || 'ucode';
	// PVT_UCODE_L carries single-quoted patterns, so the inner script is in
	// double quotes.
	let p = popen(sprintf("sh -c \"trap '' XFSZ; ulimit -f 2; exec %s %s %s -S %s\" 2>&1",
		ucode, getenv('PVT_UCODE_L') || '', defs, getenv('PVT_HELPERS') + '/' + helper), 'r');
	let out = p ? p.read('all') : '';
	if (p)
		p.close();
	return out;
}

// ── atomic_write ─────────────────────────────────────────────────────────
{
	let dir = RUN + '/writes-atomic';
	mkdir(dir, 0o700);
	let path = dir + '/state.json';
	let data = sprintf('%J\n', { written: 'first', n: 1 });
	check('atomic_write reports a write that landed', _common.atomic_write(path, data) === true);
	check('and the file holds exactly what was written', readfile(path) == data);
	check('with no temporary file beside it', length(lsdir(dir)) == 1, sprintf('%J', lsdir(dir)));

	let again = sprintf('%J\n', { written: 'second', n: 2 });
	check('a second write replaces the file', _common.atomic_write(path, again, 0o600) === true &&
		readfile(path) == again);
	let st = stat(path);
	check('and creates it with the mode asked for', st != null && (st.mode & 0o777) == 0o600);
	check('an empty file is a write too', _common.atomic_write(dir + '/empty', '') === true &&
		readfile(dir + '/empty') == '');
	let wide = 'Ключ ✓ ' + sprintf('%J', { s: 'ü' });
	check('multi-byte text lands whole', _common.atomic_write(dir + '/wide', wide) === true &&
		readfile(dir + '/wide') == wide);
}

// ── the provider context's secret store ──────────────────────────────────
{
	let dir = RUN + '/writes-ctx';
	mkdir(dir, 0o700);
	let ctx = CTX.make({ provider: 'writes', instance: null, options: {}, state_dir: dir,
		sink: function() {} });
	check('a secret write reports success', ctx.secrets.set('token', 'value-Ab12Cd34') === true);
	check('and reads back', ctx.secrets.get('token') == 'value-Ab12Cd34');
	let path = CTX.store_path('writes', { state_dir: dir });
	check('the store holds it', index(readfile(path) || '', 'value-Ab12Cd34') >= 0, path);
	check('with no temporary file beside it', length(lsdir(dir)) == 1, sprintf('%J', lsdir(dir)));
}

// ── the server list ──────────────────────────────────────────────────────
{
	let dir = RUN + '/writes-cache';
	mkdir(dir, 0o700);
	let path = dir + '/list.json';
	let doc = { countries: [ { code: 'nl', name: 'Netherlands',
		cities: [ { code: 'ams', name: 'Amsterdam', relays: [ { id: 'nl-1', host: 'nl-1.example.net' } ] } ] } ],
		stats: { countries: 1, cities: 1, gateways: 1 } };
	check('a list write reports success', CACHE.write_cache(doc, path) === true);
	let back = CACHE.read_cache(path);
	check('and the list reads back', back && length(back.countries) == 1 &&
		back.countries[0].cities[0].relays[0].id == 'nl-1', sprintf('%J', back));
	check('with no temporary file beside it', length(lsdir(dir)) == 1, sprintf('%J', lsdir(dir)));

	let before = readfile(path);
	let out = limited('cache-write-limit.uc', sprintf('-D path=%s', path));
	check('a list write that cannot complete reports failure', index(out, 'write_result false') >= 0, out);
	check('and the previous list survives it', readfile(path) == before);
	check('without a partial file beside it', length(lsdir(dir)) == 1, sprintf('%J', lsdir(dir)));
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL WRITE TESTS PASSED\n');
