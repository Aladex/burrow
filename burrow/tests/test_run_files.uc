#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The files the package keeps in the run directory (burrow.common RUN_DIR,
// /tmp on a router, where any user can make a name) and reads back: the
// rotation states, the uplink records, the fetch and apply statuses, the
// records of a reload owed, the server lists (unless cache_dir names
// another directory) and what a provider's context stages. They are in the
// private directory (<run dir>/burrow, root's and 0700), and a reader takes
// only a regular file of this process's user with one link, as the opened
// file itself says (burrow.common open_own); a list in a cache_dir of the
// owner's gets the same check. What is at the old places at the run
// directory's top is not read; a record of a reload owed that 0.2.0 left
// there is taken over only when it is that version's own file, and owed
// from where it is while it cannot be. While the private directory cannot
// be used, a reader answers "none" and a writer writes nothing, the server
// lists' too, however a cache_dir naming it is spelled.
//
// Run via tests/run.sh. Each planted read is a child process under a time
// limit, so a reader that waits on a pipe fails its row instead of holding
// the suite. The same with another user planting is in tests/engine/run.sh.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, lstat, lsdir, symlink } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const PRIV = RUN + '/burrow';
const W = RUN + '/run-files-test';
const LISTS = W + '/lists';

global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
function ms() {
	let c = clock(true);
	return c[0] * 1000 + int(c[1] / 1000000);
}
let at = (p) => { let x = lstat(p); return x ? x.type : 'none'; };
// The package's names at the run directory's top now (other files of the
// suite's earlier tests among them), locks aside.
let top = () => sort(filter(lsdir(RUN) || [], (f) => index(f, 'burrow_') == 0 && index(f, '.lock') < 0));

const C = require('burrow.common');

// What each reader reads, where it is now and where 0.2.0 kept it, and a
// record it takes.
function readers() {
	const ROT = require('burrow.rotate');
	const UL = require('burrow.underlay');
	const CACHE = require('burrow.cache');
	const AP = require('burrow.apply');
	let list = sprintf('%J', { schema_version: C.CACHE_SCHEMA_VERSION, cached_at_epoch: time() - 60 }) + '\n';
	return {
		'rotation state': { now: PRIV + '/burrow_rotate_state_main.json', old: RUN + '/burrow_rotate_state_main.json',
			read: () => ROT.read_state('main'), text: '{ "last_attempt": 5 }\n' },
		'uplink record': { now: PRIV + '/burrow_uplink_main.json', old: RUN + '/burrow_uplink_main.json',
			read: () => UL.park_state('main'), text: '{ "reason": "planted", "leaks": 0, "last_leak": 0 }\n' },
		'fetch status': { now: PRIV + '/burrow_local_fetch_status.json', old: RUN + '/burrow_local_fetch_status.json',
			read: () => CACHE.read_fetch_status('local'), text: '{ "state": "done" }\n' },
		'apply status': { now: PRIV + '/burrow_apply_status.json', old: RUN + '/burrow_apply_status.json',
			read: () => AP.read_apply_status(), text: '{ "state": "success" }\n' },
		'server list': { now: PRIV + '/burrow_servers_local.json', old: RUN + '/burrow_servers_local.json',
			read: () => CACHE.cache_head(C.cache_file_path({}, 'local')), text: list },
		'server list, read whole': { now: PRIV + '/burrow_servers_local.json', old: RUN + '/burrow_servers_local.json',
			read: () => CACHE.read_cache(C.cache_file_path({}, 'local')), text: list },
		'server list in cache_dir': { now: LISTS + '/burrow_servers_local.json',
			read: () => CACHE.cache_head(C.cache_file_path({ cache_dir: LISTS }, 'local')), text: list },
		'server list in cache_dir, read whole': { now: LISTS + '/burrow_servers_local.json',
			read: () => CACHE.read_cache(C.cache_file_path({ cache_dir: LISTS }, 'local')), text: list }
	};
}

// ── the child: plant, then read ─────────────────────────────────────────
// PVT_RF_READER names the reader, PVT_RF_WHERE the place ('now' or 'old'),
// PVT_RF_PLANT what is put there: own (a record of this user, one link),
// pipe, symlink (to such a record elsewhere), link2 (a second link of one).
if (getenv('PVT_RF_READER') != null) {
	let r = readers()[getenv('PVT_RF_READER')];
	let path = r[getenv('PVT_RF_WHERE')], plant = getenv('PVT_RF_PLANT');
	C.private_dir();
	mkdir(LISTS, 0o755);
	sh(sprintf('rm -f %s %s/target', path, W));
	if (plant == 'own')
		writefile(path, r.text);
	else if (plant == 'pipe')
		sh('mkfifo ' + path);
	else if (plant == 'symlink') {
		writefile(W + '/target', r.text);
		symlink(W + '/target', path);
	} else if (plant == 'link2') {
		writefile(W + '/target', r.text);
		sh(sprintf('ln %s/target %s', W, path));
	}
	let planted = at(path);
	// PVT_RF_SWAP: the record is replaced by a pipe or a symlink to a record
	// between the reader's look at the name and its open of it.
	let swap = getenv('PVT_RF_SWAP');
	if (swap != null) {
		let real = C.opener.open;
		C.opener.open = function(p, mode) {
			if (p == path) {
				// The target is made while the record still holds its inode.
				// Made after the unlink, it may get the very inode number the
				// reader saw (ext4 reuses a freed one at once; tmpfs never
				// does), and then it really is the file that was checked.
				if (swap != 'pipe')
					writefile(W + '/target', r.text);
				unlink(path);
				if (swap == 'pipe')
					sh('mkfifo ' + path);
				else
					symlink(W + '/target', path);
				planted = at(path);
			}
			return real(p, mode);
		};
	}
	let t0 = ms();
	let res = r.read();
	printf('%J\n', { planted: planted, ms: ms() - t0, res: res });
	exit(0);
}

sh('rm -rf ' + W + ' ' + PRIV);
mkdir(W);

// A planted read in a child, killed after 5 s: { planted, ms, res } or
// { hung }.
let child = function(reader, where, plant, swap) {
	unlink(W + '/child.out');
	let cmd = sprintf('env PVT_RF_READER=%s PVT_RF_WHERE=%s PVT_RF_PLANT=%s %s%s %s -S %s', sprintf('%J', reader), where,
		plant, (swap != null) ? 'PVT_RF_SWAP=' + swap + ' ' : '', getenv('UCODE'), getenv('PVT_UCODE_L'), sourcepath());
	let t0 = ms();
	sh('timeout -k 1 5 ' + cmd + ' >' + W + '/child.out 2>&1 </dev/null');
	let took = ms() - t0;
	let r = readers()[reader];
	sh(sprintf('rm -f %s %s/target', r[where], W));
	let out = readfile(W + '/child.out') || '';
	let m = match(out, /\{ "planted": .*\}\s*$/);
	let res = null;
	try { res = m ? json(m[0]) : null; } catch (e) { res = null; }
	return res || { hung: took >= 4500, ms: took, raw: out };
};
const KIND = { own: 'file', pipe: 'fifo', symlink: 'link', link2: 'file' };

// ── where the files are ─────────────────────────────────────────────────
{
	const ROT = require('burrow.rotate');
	const UL = require('burrow.underlay');
	const CACHE = require('burrow.cache');
	const AP = require('burrow.apply');
	const RT = require('burrow.routing');
	sh('rm -rf ' + PRIV);
	let pre = top();
	let wrote = [
		ROT.record({ last_recover: 7 }, 'main') != null,
		CACHE.write_fetch_status('local', { state: 'done' }),
		AP.write_apply_status({ state: 'success' }),
		RT.mark_network_pending(), RT.owe_firewall(), RT.owe_odhcpd()
	];
	UL.park('main', 'a test reason');
	let names = [ 'burrow_rotate_state_main.json', 'burrow_uplink_main.json', 'burrow_local_fetch_status.json',
		'burrow_apply_status.json', 'burrow_network_pending', 'burrow_firewall_pending', 'burrow_odhcpd_pending' ];
	let there = map(names, (n) => at(PRIV + '/' + n));
	let post = top();
	ok('the rotation state, the uplink record, the fetch and apply statuses and the records of a reload owed are written ' +
		'in the private directory, none at the run directory\'s top', length(filter(wrote, (x) => x !== true)) == 0 &&
		length(filter(there, (t) => t != 'file')) == 0 && sprintf('%J', post) == sprintf('%J', pre), [ wrote, there, pre, post ]);
	ok('the server lists are there too unless cache_dir names another directory',
		C.cache_file_path({}, 'local') == PRIV + '/burrow_servers_local.json' && C.DEFAULT_CACHE_DIR == PRIV &&
		C.cache_file_path({ cache_dir: LISTS }, 'local') == LISTS + '/burrow_servers_local.json');
	ok('and so are the fetch statuses of every list', C.fetch_status_path('local') == PRIV + '/burrow_local_fetch_status.json' &&
		index(C.fetch_status_path({ kind: 'account', id: 'wireguard1', provider: 'wireguard' }) || '', PRIV + '/') == 0);
	ROT.record({ last_recover: null }, 'main');
	UL.unpark('main');
	sh('rm -rf ' + PRIV);
}

// What a provider's context stages and reads back (a command's input, an
// HTTP request's files) and its progress file.
{
	const CTX = require('burrow.ctx');
	let seen = [];
	let real_open = CTX.files.open;
	CTX.files.open = function(path, mode, perm) { push(seen, path); return real_open(path, mode, perm); };
	let r = CTX.run_tool([ 'cat' ], 'staged input');
	let ctx = CTX.make({ provider: { id: 'rftest' }, state_dir: W, options: {} });
	ctx.http({ url: 'https://api.example.invalid/nothing' });
	ctx.progress({ stage: 'download' });
	CTX.files.open = real_open;
	let out = filter(seen, (p) => index(p, PRIV + '/') != 0);
	ok('a provider\'s context stages its command input and its HTTP request\'s files in the private directory, and writes ' +
		'its progress there', r.code == 0 && r.stdout == 'staged input' && length(seen) >= 3 && !length(out) &&
		at(PRIV + '/burrow_rftest_fetch_status.json') == 'file' &&
		length(filter(seen, (p) => index(p, PRIV + '/burrow_exec_stdin') == 0)) == 1, [ r, seen ]);
	unlink(PRIV + '/burrow_rftest_fetch_status.json');
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	let pre = top();
	let t0 = ms();
	let r2 = CTX.run_tool([ 'cat' ], 'staged input');
	let resp = ctx.http({ url: 'https://api.example.invalid/nothing' });
	let took = ms() - t0;
	sh('rm -f ' + PRIV);
	let post = top();
	ok(sprintf('with the private directory refused: nothing staged, the command and the request fail at once (%d ms), ' +
		'nothing made at the run directory\'s top', took), r2.code == 126 && index(r2.error || '', 'could not stage') >= 0 &&
		resp.status == 0 && index('' + resp.error, 'could not stage') >= 0 && took < 2000 &&
		sprintf('%J', post) == sprintf('%J', pre), [ r2, resp, pre, post ]);
}

// ── a record of each reader: its own file is read, nothing else ─────────
for (let name in keys(readers())) {
	let r = child(name, 'now', 'own');
	ok(sprintf('%s: its own record is read', name), r.planted == 'file' && r.res != null, r);
	for (let plant in [ 'pipe', 'symlink', 'link2' ]) {
		r = child(name, 'now', plant);
		ok(sprintf('%s: a %s at its name is not read, answered at once (%s ms)', name,
			{ pipe: 'pipe', symlink: 'symlink to a record', link2: 'record with a second link' }[plant], r.ms),
			r.planted == KIND[plant] && r.res == null && r.hung !== true && r.ms < 2000, r);
	}
	if (readers()[name].old == null)
		continue;
	for (let plant in [ 'own', 'pipe', 'symlink' ]) {
		r = child(name, 'old', plant);
		ok(sprintf('%s: a %s at its old place at the run directory\'s top is not read (%s ms)', name,
			{ own: 'record of this user', pipe: 'pipe', symlink: 'symlink to a record' }[plant], r.ms),
			r.planted == KIND[plant] && r.res == null && r.hung !== true && r.ms < 2000, r);
	}
}

// The record replaced between the reader's look at its name and the open:
// what is read is the file the open gave, looked at after the open.
for (let name in [ 'rotation state', 'server list in cache_dir, read whole' ])
	for (let swap in [ 'pipe', 'symlink' ]) {
		let r = child(name, 'now', 'own', swap);
		ok(sprintf('%s: its record replaced by a %s just before the open is not read, answered at once (%s ms)', name,
			(swap == 'pipe') ? 'pipe' : 'symlink to a record', r.ms), r.planted == KIND[swap] && r.res == null &&
			r.hung !== true && r.ms < 2000, r);
	}

// ── a record of a reload owed that 0.2.0 left ───────────────────────────
// 0.2.0 kept it at the run directory's top. Taken over once when it is that
// version's own file (the reload it owes is not lost), then removed there;
// anything else at its name is left alone and owes nothing.
{
	const RT = require('burrow.routing');
	sh('rm -rf ' + PRIV);
	// Each asked in a child under a time limit: a reader that waits on a
	// pipe answers 'hung'.
	let call = function(f) {
		let out = trim(sh(sprintf('timeout -k 1 5 %s %s -e \'require("burrow.common").log_to("/dev/null"); let RT = require("burrow.routing"); ' +
			'print((type(RT.%s) == "function") ? sprintf("%%J", RT.%s()) : "null");\' </dev/null 2>/dev/null', getenv('UCODE'),
			getenv('PVT_UCODE_L'), f, f)));
		return (out == 'true') ? true : (out == 'false') ? false : (out == 'null') ? null : 'hung';
	};
	let owed = { network: () => call('network_pending'), firewall: () => call('firewall_owed'),
		odhcpd: () => call('odhcpd_owed') };
	for (let k in [ 'network', 'firewall', 'odhcpd' ]) {
		let old = RUN + '/burrow_' + k + '_pending', now = PRIV + '/burrow_' + k + '_pending';
		writefile(old, '12.34\n');
		let o = owed[k]();
		ok(sprintf('%s: the record 0.2.0 left, its own file: owed, taken over into the private directory and gone from the ' +
			'old place', k), o === true && at(old) == 'none' && readfile(now) == '12.34\n', [ o, at(old), readfile(now) ]);
		unlink(now);
		for (let plant in [ 'symlink', 'link2', 'pipe' ]) {
			sh(sprintf('rm -f %s %s/target', old, W));
			if (plant == 'pipe')
				sh('mkfifo ' + old);
			else {
				writefile(W + '/target', '12.34\n');
				if (plant == 'symlink')
					symlink(W + '/target', old);
				else
					sh(sprintf('ln %s/target %s', W, old));
			}
			let t0 = ms();
			o = owed[k]();
			let took = ms() - t0;
			ok(sprintf('%s: a %s at the old place owes nothing and is left there (%d ms)', k, plant, took), o === false &&
				at(old) == KIND[plant] && at(now) == 'none' && took < 2000, [ o, at(old), at(now) ]);
		}
		sh(sprintf('rm -f %s %s/target', old, W));
	}
	// While the private directory cannot be used, 0.2.0's own record is not
	// taken over: it stays where it is, and is owed from there. Anything
	// else at its name still owes nothing.
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	for (let k in [ 'network', 'firewall', 'odhcpd' ]) {
		let old = RUN + '/burrow_' + k + '_pending';
		writefile(old, '12.34\n');
		let o = owed[k]();
		ok(sprintf('%s: with the private directory refused, 0.2.0\'s record is owed and left where it is', k),
			o === true && readfile(old) == '12.34\n', o);
		sh(sprintf('rm -f %s; : > %s/target; ln -s %s/target %s', old, W, W, old));
		o = owed[k]();
		ok(sprintf('%s: with the private directory refused, a symlink at the old place owes nothing', k), o === false &&
			at(old) == 'link', o);
		sh(sprintf('rm -f %s %s/target', old, W));
	}
	sh('rm -f ' + PRIV);

	// Its copy in the private directory cannot be written (a full tmpfs; the
	// engine suite fills a real one): the record is owed from where it is,
	// the activation that pays it reloads, or answers unsettled while the
	// reload is refused, and the reload accepted leaves no record anywhere.
	const SD = getenv('BURROW_STATE_DIR');
	let fwlog = SD + '/firewall.log';
	let write = C.atomic_write;
	let pay = {
		network: function() {
			unlink(SD + '/ubus-reload-ok');
			let refused = RT.activate_network();
			writefile(SD + '/ubus-reload-ok', '');
			let r = [ refused, RT.activate_network() ];
			unlink(SD + '/ubus-reload-ok');
			return r;
		},
		firewall: function() {
			writefile(SD + '/firewall-reload-fails', '1');
			let refused = RT.activate_firewall();
			unlink(SD + '/firewall-reload-fails');
			return [ refused, RT.activate_firewall() ];
		},
		odhcpd: function() {
			// Paid by the removal (burrow.apply), once odhcpd accepted.
			RT.odhcpd_paid();
			return [ null, true ];
		}
	};
	let owes = { network: RT.network_pending, firewall: RT.firewall_owed, odhcpd: RT.odhcpd_owed };
	for (let k in [ 'network', 'firewall', 'odhcpd' ]) {
		let old = RUN + '/burrow_' + k + '_pending', now = PRIV + '/burrow_' + k + '_pending';
		sh('rm -rf ' + PRIV);
		C.private_dir();
		writefile(old, '12.34\n');
		let refusals = 0;
		C.atomic_write = function(path, data, perm) {
			if (path == now) {
				refusals++;
				return false;
			}
			return write(path, data, perm);
		};
		let o = (type(owes[k]) == 'function') ? owes[k]() : null;
		let left = [ at(old), at(now) ];
		let lines = () => length(filter(split(readfile(fwlog) || '', '\n'), (l) => l != ''));
		let reloads = lines();
		let paid = pay[k]();
		let reloaded = lines() - reloads;
		let after = (type(owes[k]) == 'function') ? owes[k]() : null;
		C.atomic_write = write;
		ok(sprintf('%s: 0.2.0\'s record, its copy not written: owed, and left where it is', k), o === true &&
			refusals > 0 && left[0] == 'file' && left[1] == 'none', [ o, refusals, left ]);
		ok(sprintf('%s: the activation answers unsettled while the reload is refused (odhcpd\'s is the removal\'s), and once ' +
			'one is accepted no record ' +
			'is left, here or at the old place', k), (k == 'odhcpd' || paid[0] === false) && paid[1] === true && after === false &&
			at(old) == 'none' && at(now) == 'none' && at(now + '.retired') == 'none' && (k != 'firewall' || reloaded == 2),
			[ paid, after, at(old), at(now), at(now + '.retired'), reloaded ]);
		sh('rm -f ' + old);
	}
	sh('rm -rf ' + PRIV);
}

// ── the private directory refused ───────────────────────────────────────
// Its name taken by a file: every reader answers "none" at once, every
// writer writes nothing, here or at the old places.
{
	const ROT = require('burrow.rotate');
	const UL = require('burrow.underlay');
	const CACHE = require('burrow.cache');
	const AP = require('burrow.apply');
	const RT = require('burrow.routing');
	let logf = W + '/refused.log';
	C.log_to(logf);
	sh('rm -rf ' + PRIV);
	C.private_path('used');
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	let pre = top();
	let t0 = ms();
	let read = [ ROT.read_state('main'), UL.park_state('main'), CACHE.read_fetch_status('local'), AP.read_apply_status(),
		CACHE.cache_head(C.cache_file_path({}, 'local')) ];
	UL.park('main', 'a test reason');
	let wrote = [ ROT.record({ last_recover: 7 }, 'main'), CACHE.write_fetch_status('local', { state: 'done' }),
		AP.write_apply_status({ state: 'success' }), RT.mark_network_pending(), RT.owe_firewall(), RT.owe_odhcpd(),
		C.atomic_write(PRIV + '/x', 'x') ];
	let took = ms() - t0;
	C.log_to('/dev/stderr');
	let post = top();
	let still = at(PRIV);
	sh('rm -f ' + PRIV);
	ok(sprintf('with the private directory\'s name taken by a file: every reader answers none, every writer writes nothing ' +
		'(%d ms), nothing is made at the run directory\'s top', took), length(filter(read, (x) => x != null)) == 0 &&
		wrote[0] == null && length(filter(slice(wrote, 1), (x) => x !== false)) == 0 && sprintf('%J', post) == sprintf('%J', pre) &&
		still == 'file' && took < 2000, [ read, wrote, pre, post ]);
	ok('said so', index(readfile(logf) || '', 'the private directory cannot be used') >= 0, readfile(logf));

	// A directory of this user at the name, but open to others (0755): not
	// used either, whatever is in it.
	sh('rm -rf ' + PRIV + '; mkdir -m 0755 ' + PRIV);
	let rd = readers();
	for (let n in [ 'rotation state', 'uplink record', 'fetch status', 'apply status', 'server list' ])
		writefile(rd[n].now, rd[n].text);
	let before = sort(lsdir(PRIV) || []);
	C.log_to(logf);
	t0 = ms();
	read = map([ 'rotation state', 'uplink record', 'fetch status', 'apply status', 'server list' ], (n) => rd[n].read());
	UL.park('media', 'a test reason');
	wrote = [ ROT.record({ last_recover: 7 }, 'media'), CACHE.write_fetch_status('other', { state: 'done' }),
		AP.write_apply_status({ state: 'success' }), RT.mark_network_pending(), RT.owe_firewall(), RT.owe_odhcpd() ];
	took = ms() - t0;
	C.log_to('/dev/stderr');
	let after = sort(lsdir(PRIV) || []);
	let mode = trim(sh('stat -c %a ' + PRIV));
	sh('rm -rf ' + PRIV);
	ok(sprintf('a directory of this user open to others at its name: its records are not read, nothing is written in it ' +
		'(%d ms)', took), length(filter(read, (x) => x != null)) == 0 && wrote[0] == null &&
		length(filter(slice(wrote, 1), (x) => x !== false)) == 0 && sprintf('%J', after) == sprintf('%J', before) &&
		mode == '755' && took < 2000, [ read, wrote, before, after ]);

	// The server list's writer: nothing written, its name taken by a file or
	// a directory open to others at it.
	let doc = () => ({ countries: [], stats: { countries: 0, cities: 0, gateways: 0 } });
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	C.log_to(logf);
	let w1 = CACHE.write_cache(doc(), C.cache_file_path({}, 'local'));
	let at1 = at(PRIV);
	sh('rm -rf ' + PRIV + '; mkdir -m 0755 ' + PRIV);
	// Not even a temp file is begun there: no line of the list is put.
	const FILE = require('burrow.cachefile');
	let lines = FILE.write_lines, begun = 0;
	FILE.write_lines = function(d, put) {
		begun++;
		return lines(d, put);
	};
	let w2 = CACHE.write_cache(doc(), C.cache_file_path({}, 'local'));
	FILE.write_lines = lines;
	C.log_to('/dev/stderr');
	let in2 = sort(lsdir(PRIV) || []);
	sh('rm -rf ' + PRIV);
	ok('the server list\'s writer writes nothing in a private directory that cannot be used, not even a temp file',
		w1 === false && at1 == 'file' && w2 === false && begun == 0 && length(in2) == 0, [ w1, at1, w2, begun, in2 ]);
	// The directory stops being usable while the list is being written: the
	// list does not take the place of the old one, and nothing of it is left.
	sh('rm -rf ' + PRIV);
	C.private_path('used');
	FILE.write_lines = function(d, put) {
		sh('chmod 0755 ' + PRIV);
		return lines(d, put);
	};
	C.log_to(logf);
	let w3 = CACHE.write_cache(doc(), C.cache_file_path({}, 'local'));
	C.log_to('/dev/stderr');
	FILE.write_lines = lines;
	let in3 = sort(lsdir(PRIV) || []);
	sh('rm -rf ' + PRIV);
	ok('the private directory refused while the list is written: no list, nothing of it left', w3 === false &&
		length(filter(in3, (f) => index(f, 'burrow_servers_') == 0)) == 0, [ w3, in3 ]);

	// A cache_dir naming the private directory, however it is spelled: the
	// same directory, refused the same way. Nothing read, nothing written.
	let spellings = [ PRIV + '/', PRIV + '//', PRIV + '/.', PRIV + '/./', RUN + '//burrow' ];
	for (let d in spellings) {
		sh('rm -rf ' + PRIV + '; mkdir -m 0700 ' + PRIV);
		let path = C.cache_file_path({ cache_dir: d }, 'local');
		writefile(PRIV + '/burrow_servers_local.json', rd['server list'].text);
		sh('chmod 0755 ' + PRIV);
		C.log_to(logf);
		let got = [ CACHE.cache_head(path), CACHE.read_cache(path) ];
		let wrote_list = CACHE.write_cache(doc(), path);
		C.log_to('/dev/stderr');
		let in_dir = sort(lsdir(PRIV) || []);
		let text = readfile(PRIV + '/burrow_servers_local.json');
		ok(sprintf('cache_dir %s, the private directory refused: the list there is not read, nothing is written', d),
			path == PRIV + '/burrow_servers_local.json' && got[0] == null && got[1] == null && wrote_list === false &&
			length(in_dir) == 1 && in_dir[0] == 'burrow_servers_local.json' && text == rd['server list'].text,
			[ path, got, wrote_list, in_dir ]);
	}
	sh('rm -rf ' + PRIV);
	// Reaching it through a symlink: to the private directory itself, or to
	// a parent of it. The same directory, refused the same way.
	let aliases = { 'a symlink to it': W + '/to-private', 'a symlinked parent': W + '/to-run/burrow' };
	for (let what, d in aliases) {
		sh(sprintf('rm -rf %s %s/to-private %s/to-run; mkdir -m 0700 %s; ln -s %s %s/to-private; ln -s %s %s/to-run',
			PRIV, W, W, PRIV, PRIV, W, RUN, W));
		let path = C.cache_file_path({ cache_dir: d }, 'local');
		writefile(PRIV + '/burrow_servers_local.json', rd['server list'].text);
		sh('chmod 0755 ' + PRIV);
		C.log_to(logf);
		let got = [ CACHE.cache_head(path), CACHE.read_cache(path) ];
		let wrote_list = CACHE.write_cache(doc(), path);
		C.log_to('/dev/stderr');
		let in_dir = sort(lsdir(PRIV) || []);
		let text = readfile(PRIV + '/burrow_servers_local.json');
		ok(sprintf('cache_dir through %s, the private directory refused: the list there is not read, nothing is written',
			what), got[0] == null && got[1] == null && wrote_list === false && length(in_dir) == 1 &&
			in_dir[0] == 'burrow_servers_local.json' && text == rd['server list'].text, [ path, got, wrote_list, in_dir ]);
	}
	sh(sprintf('rm -rf %s %s/to-private %s/to-run', PRIV, W, W));
	// The private directory's name a symlink to a cache_dir of the owner's:
	// the name is refused as the private directory, and the directory it
	// points to stays the owner's, read and written as before.
	let ext = W + '/external';
	sh(sprintf('rm -rf %s %s; mkdir -m 0700 %s; ln -s %s %s', PRIV, ext, ext, ext, PRIV));
	let epath = C.cache_file_path({ cache_dir: ext }, 'local');
	C.log_to(logf);
	let ewrote = CACHE.write_cache(doc(), epath);
	let ehead = CACHE.cache_head(epath);
	let erefused = C.private_dir().why;
	C.log_to('/dev/stderr');
	let eprivate = C.in_private(epath);
	sh(sprintf('rm -rf %s %s', PRIV, ext));
	ok('the private directory\'s name a symlink to a cache_dir of the owner\'s: that directory is still the owner\'s, ' +
		'its list written and read', ewrote === true && ehead != null && eprivate === false && erefused != null,
		[ ewrote, ehead, eprivate, erefused ]);
	// What counts as in the private directory: anything under it, however
	// the path is spelled; a path with a `..` component too (it cannot be
	// told apart); nothing beside it.
	let inside = [ PRIV + '/x', PRIV + '//x', PRIV + '/./x', PRIV + '/sub/x', RUN + '//burrow/x', PRIV + '/../x' ];
	let outside = [ RUN + '/x', RUN + '/burrowx/y', LISTS + '/x', PRIV ];
	ok('in the private directory: what is under it however spelled, and a path with `..`; nothing beside it',
		length(filter(inside, (x) => C.in_private(x) !== true)) == 0 &&
		length(filter(outside, (x) => C.in_private(x) !== false)) == 0,
		[ map(inside, (x) => C.in_private(x)), map(outside, (x) => C.in_private(x)) ]);
	// A `..` in it is refused: the default directory is used instead.
	ok('a cache_dir with a `..` component is refused for the default', C.validate_dir(RUN + '/x/../burrow') === null &&
		C.cache_file_path({ cache_dir: RUN + '/x/../burrow' }, 'local') == C.cache_file_path({}, 'local'),
		C.validate_dir(RUN + '/x/../burrow'));
	ok('a cache_dir of the owner\'s is used in one spelling', C.cache_file_path({ cache_dir: LISTS + '//./' }, 'local') ==
		LISTS + '/burrow_servers_local.json' && C.cache_file_path({ cache_dir: '/' }, 'local') == '/burrow_servers_local.json',
		[ C.cache_file_path({ cache_dir: LISTS + '//./' }, 'local'), C.cache_file_path({ cache_dir: '/' }, 'local') ]);
}

// ── a record read without blocking ──────────────────────────────────────
// What stands at a record's name is opened only when it is a regular file of
// ours with one link: a pipe put in place of the record of a netifd reload
// owed during the reload is not read (the activation answers at once, clears
// nothing, and the debt is still owed); nor is one at the recovery state's
// name. Each in a child under a time limit: a reader that waits on the pipe
// answers 'hung'.
{
	let child = function(code) {
		let out = trim(sh(sprintf('timeout -k 1 5 %s %s -e %s </dev/null 2>/dev/null', getenv('UCODE'), getenv('PVT_UCODE_L'),
			C.sh_quote('require("burrow.common").log_to("/dev/null"); global.MOCK_UCI = { burrow: {}, network: {}, ' +
				'firewall: {}, dhcp: {} }; ' + code))));
		let v = null;
		try { v = json(out); } catch (e) { v = 'hung'; }
		return v;
	};
	const SD = getenv('BURROW_STATE_DIR');
	sh('rm -rf ' + PRIV);
	writefile(SD + '/ubus-reload-ok', '');
	let t0 = ms();
	let r = child('let C = require("burrow.common"), RT = require("burrow.routing"), fs = require("fs"); ' +
		'C.private_dir(); RT.mark_network_pending(); let b = C.bounded; ' +
		'C.bounded = function(a, f) { let x = b(a, f); fs.unlink(RT.PENDING_FILE); ' +
		'system([ "mkfifo", RT.PENDING_FILE ]); return x; }; ' +
		'let act = RT.activate_network(); C.bounded = b; ' +
		'let l = fs.lstat(RT.PENDING_FILE); print(sprintf("%J", [ act, l ? l.type : "none", RT.network_pending() ]));');
	let took = ms() - t0;
	unlink(SD + '/ubus-reload-ok');
	ok(sprintf('a pipe in place of the record during the reload: not read, answered at once (%d ms), the debt still owed',
		took), type(r) == 'array' && r[0] === true && r[1] == 'fifo' && r[2] === true && took < 4000, r);
	// Every read of the record, before the reload and after it, goes through
	// the checked reader (burrow.common opener).
	sh('rm -rf ' + PRIV);
	writefile(SD + '/ubus-reload-ok', '');
	r = child('let C = require("burrow.common"), RT = require("burrow.routing"); C.private_dir(); ' +
		'RT.mark_network_pending(); let n = 0, o = C.opener.open; ' +
		'C.opener.open = function(p, m) { if (p == RT.PENDING_FILE) n++; return o(p, m); }; ' +
		'let owed = RT.network_pending(), before = n; let act = RT.activate_network(); ' +
		'print(sprintf("%J", [ owed, before, act, n - before, RT.network_pending() ]));');
	unlink(SD + '/ubus-reload-ok');
	ok('the record of a netifd reload owed is read through the checked reader, before the reload and after it',
		type(r) == 'array' && r[0] === true && r[1] >= 1 && r[2] === true && r[3] >= 2 && r[4] === false, r);
	sh('rm -rf ' + PRIV + '; mkdir -m 0700 ' + PRIV + '; mkfifo ' + PRIV + '/burrow_recover_main.json');
	t0 = ms();
	r = child('print(sprintf("%J", [ require("burrow.recover").state("main") ]));');
	took = ms() - t0;
	sh('rm -rf ' + PRIV);
	ok(sprintf('a pipe at the recovery state\'s name: not read, answered at once (%d ms)', took), type(r) == 'array' &&
		r[0] == null && took < 4000, r);
}

// ── a refresh while the private directory becomes refused ───────────────
// The provider's answer arrives after the directory has stopped being
// usable (its mode opened to others meanwhile): the list is not written,
// and the refresh answers not ok with the directory's reason.
{
	const CACHE = require('burrow.cache');
	push(REQUIRE_SEARCH_PATH, getenv('PVT_TESTS') + '/fixtures/loader/*.uc');
	const SV = loadfile(getenv('PVT_TESTS') + '/fixtures/servers.uc')();
	let prov = require('burrow.instance').provider('local').provider;
	sh('rm -rf ' + PRIV);
	C.private_path('used');
	prov.fetch_servers = function(ctx) {
		sh('chmod 0755 ' + PRIV);
		return { ok: true, servers: [ SV.server('NL#1') ] };
	};
	let path = C.cache_file_path({}, 'local');
	let logf = W + '/refresh.log';
	C.log_to(logf);
	let r = CACHE.fetch_and_build(prov, path, { uci: cursor() });
	C.log_to('/dev/stderr');
	let left = sort(filter(lsdir(PRIV) || [], (f) => index(f, 'burrow_servers_') == 0));
	sh('rm -rf ' + PRIV);
	ok('a refresh during which the private directory becomes refused: no list written, not ok, with the directory\'s ' +
		'reason', type(r) == 'object' && r.ok !== true && type(r.error) == 'string' &&
		index(r.error, 'the private directory cannot be used') == 0 && length(left) == 0 &&
		index(readfile(logf) || '', 'cache updated') < 0, [ r, left, readfile(logf) ]);
}

// ── what 0.2.0 left at the run directory's top ──────────────────────────
// Removed as the daemon starts, each only when it is that version's own
// file; its server lists only while cache_dir is the default. In a run
// directory of its own (OLD), by a process that runs with it.
{
	const OLD = W + '/old-run';
	mkdir(OLD, 0o755);
	let own = [ 'burrow_rotate_state_main.json', 'burrow_uplink_media.json', 'burrow_local_fetch_status.json',
		'burrow_acct_a1_fetch_status.json', 'burrow_apply_status.json' ];
	let lists = [ 'burrow_servers_local.json' ];
	let kept = [ 'burrow_x.lock', 'burrow_other.txt' ];
	for (let f in [ ...own, ...lists, ...kept ])
		writefile(OLD + '/' + f, '{}\n');
	sh(sprintf('mkfifo %s/burrow_rotate_state_pipe.json; : > %s/target; ln -s %s/target %s/burrow_uplink_sym.json; ' +
		'ln %s/target %s/burrow_apply2_fetch_status.json', OLD, W, W, OLD, W, OLD));
	let others = [ 'burrow_rotate_state_pipe.json', 'burrow_uplink_sym.json', 'burrow_apply2_fetch_status.json' ];
	let drop_old = (lists) => trim(sh(sprintf('BURROW_RUN_DIR=%s timeout -k 1 10 %s %s -e \'let C = require("burrow.common"); ' +
		'print((type(C.drop_old_run_files) == "function") ? C.drop_old_run_files(%s) : "none");\' </dev/null', OLD,
		getenv('UCODE'), getenv('PVT_UCODE_L'), lists ? 'true' : 'false')));
	let n = drop_old(false);
	let gone = filter(own, (f) => at(OLD + '/' + f) == 'none');
	let left = filter([ ...lists, ...kept, ...others ], (f) => at(OLD + '/' + f) != 'none');
	ok(sprintf('0.2.0\'s own rotation states, uplink records, fetch and apply statuses are removed (%s)', n),
		n == '' + length(own) && length(gone) == length(own), gone);
	ok('its server lists, while cache_dir names another directory, and every other name, a pipe, a symlink and a second ' +
		'link among them, are left', length(left) == length(lists) + length(kept) + length(others), left);
	n = drop_old(true);
	ok(sprintf('with cache_dir the default, its server lists go too, and still nothing else (%s)', n), n == '1' &&
		at(OLD + '/burrow_servers_local.json') == 'none' &&
		length(filter([ ...kept, ...others ], (f) => at(OLD + '/' + f) != 'none')) == length(kept) + length(others));
	sh('rm -rf ' + OLD + ' ' + W + '/target');
	let daemon = readfile(replace(sourcepath(), /\/[^\/]+$/, '') + '/../files/usr/bin/burrow-service') || '';
	let made = index(daemon, '\n_common.private_dir();\n');
	let drop = index(daemon, '\n_common.drop_old_run_files(!_common.validate_dir(_common.load_shared(cursor()).cache_dir));\n');
	ok('the daemon does that as it starts, right after the private directory is made, the lists with a default cache_dir',
		made > 0 && drop > made && drop < index(daemon, '\nuloop.init();\n'));
}

sh('rm -rf ' + W + ' ' + PRIV);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RUN FILE TESTS PASSED');
exit(fails ? 1 : 0);
