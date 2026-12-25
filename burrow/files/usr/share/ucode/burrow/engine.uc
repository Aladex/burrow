// SPDX-License-Identifier: MIT
// The engines of process tunnels: what is written for them, who they run as,
// how procd is told to run them, and how one is stopped. Each file here has
// exactly one writer:
//
//   /tmp/burrow-tunnel/                 0710 root:burrowtun  ensure_dirs()
//   /tmp/burrow-tunnel/<iface>/         0750 root:burrowtun  ensure_dirs()
//   …/<iface>/engine-<gen>.toml         0640 root:burrowtun  write_config()
//
// The engine user may traverse the run directory but not list it, read its
// own instance's configuration, and nothing else; no other user may read
// either. A configuration is immutable: one file per generation, written
// to a temporary file opened exclusively and renamed into place, so a
// generation being stopped never loses the file of the one about to start.
//
// `gen` is the SHA-256 of a canonical serialization (sorted keys) of what
// decides how the engine runs: { toml_text, argv, env, user, bound_if,
// endpoint, envelope, binary_id }. binary_id is the driver binary's device,
// inode, size and mtime, so a replaced binary is a new generation.
//
// Nothing in the package calls this module yet: the instance reconcile and
// the publisher will.
//
// BURROW_TUNNEL_DIR, BURROW_TEST_ROOT (passwd and group), BURROW_PROC_ROOT
// and BURROW_SYS_ROOT relocate /tmp/burrow-tunnel, /etc, /proc and /sys for
// the tests; nothing on a router sets them.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, writefile, mkdir, lstat, stat, chmod, chown, rename, unlink, open, opendir, error } from 'fs';

const _common = require('burrow.common');

const DRIVERS = { trusttunnel: require('burrow.engine.trusttunnel') };
const ENGINE_USER = 'burrowtun';
const SERVICE = 'burrow-engines';
// procd parses respawn as strings (atoi of each): threshold, timeout, retry.
const RESPAWN = [ '60', '5', '3' ];
const TERM_TIMEOUT = 5;
const GEN_KEYS = [ 'argv', 'binary_id', 'bound_if', 'endpoint', 'env', 'envelope', 'toml_text', 'user' ];
const GEN_RE = /^[0-9a-f]{64}$/;

// Whether `g` is a generation: exactly 64 lowercase hex digits. Checked by
// length and as one line as well as by the pattern: the ucode of 25.12 and
// later lets ^ and $ match at a line break.
function is_gen(g) {
	return _common.one_line(g) && length(g) == 64 && match(g, GEN_RE) != null;
}
const TOP_MODE = 0o710, DIR_MODE = 0o750, FILE_MODE = 0o640;
const PROBE_FILE = 'probe.json';
const STEP_MS = 100;
const GRACE_MS = 2000;
// How long a stop waits for procd to stop listing the engine once it is
// off the service: procd removes an instance only after its process has
// exited, which takes up to its term_timeout and the KILL after it. Looked
// at every LISTING_STEP_MS.
const LISTING_WAIT_MS = TERM_TIMEOUT * 1000 + GRACE_MS;
const LISTING_STEP_MS = 250;

// What a test may replace: the uid that owns what burrow creates (only root
// may give a file away), and the chown that gives it.
const io = {
	root_uid: 0,
	// lstat of an ancestor of the run directory (and of /): a test stands
	// in for it to give / an owner it cannot give it.
	lstat: (path) => lstat(path),
	chown: function(path, uid, gid) {
		return chown(path, uid, gid) == true;
	}
};

function tunnel_dir() {
	return getenv('BURROW_TUNNEL_DIR') || '/tmp/burrow-tunnel';
}
function etc() {
	return (getenv('BURROW_TEST_ROOT') || '') + '/etc';
}
function proc_root() {
	return getenv('BURROW_PROC_ROOT') || '/proc';
}
function sys_root() {
	return getenv('BURROW_SYS_ROOT') || '/sys';
}

function driver(id) {
	return (type(id) == 'string' && exists(DRIVERS, id)) ? DRIVERS[id] : null;
}

// ── SHA-256 ─────────────────────────────────────────────────────────────
const K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];
const M32 = 0xffffffff;

function rotr(x, n) {
	return ((x >> n) | (x << (32 - n))) & M32;
}

// The SHA-256 of string `s` (its bytes), in lowercase hex. In ucode itself:
// the digest module is not part of every router's ucode.
function sha256(s) {
	let n = length(s);
	let m = [];
	for (let i = 0; i < n; i++)
		push(m, ord(s, i));
	push(m, 0x80);
	while (length(m) % 64 != 56)
		push(m, 0);
	let bits = n * 8;
	for (let i = 7; i >= 0; i--)
		push(m, (bits >> (8 * i)) & 0xff);
	let h = [ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ];
	let w = [];
	for (let off = 0; off < length(m); off += 64) {
		for (let t = 0; t < 16; t++)
			w[t] = (m[off + 4 * t] << 24) | (m[off + 4 * t + 1] << 16) | (m[off + 4 * t + 2] << 8) | m[off + 4 * t + 3];
		for (let t = 16; t < 64; t++) {
			let s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
			let s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
			w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & M32;
		}
		let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		for (let t = 0; t < 64; t++) {
			let S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
			let ch = (e & f) ^ ((~e & M32) & g);
			let t1 = (hh + S1 + ch + K[t] + w[t]) & M32;
			let S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
			let mj = (a & b) ^ (a & c) ^ (b & c);
			let t2 = (S0 + mj) & M32;
			hh = g;
			g = f;
			f = e;
			e = (d + t1) & M32;
			d = c;
			c = b;
			b = a;
			a = (t1 + t2) & M32;
		}
		h = [ (h[0] + a) & M32, (h[1] + b) & M32, (h[2] + c) & M32, (h[3] + d) & M32,
		      (h[4] + e) & M32, (h[5] + f) & M32, (h[6] + g) & M32, (h[7] + hh) & M32 ];
	}
	return join('', map(h, (x) => sprintf('%08x', x)));
}

// ── generation ──────────────────────────────────────────────────────────

// JSON with the keys of every object sorted: one text per value.
function canonical(v) {
	let t = type(v);
	if (t == 'object')
		return '{' + join(',', map(sort(keys(v)), (k) => sprintf('%J', k) + ':' + canonical(v[k]))) + '}';
	if (t == 'array')
		return '[' + join(',', map(v, (x) => canonical(x))) + ']';
	return sprintf('%J', v);
}

// The generation of an engine: the SHA-256 of the canonical serialization
// of `parts` ({ toml_text, argv, env, user, bound_if, endpoint, envelope,
// binary_id }; a `gen` field is not part of it). Null when a part is
// missing or one that is not covered is given: what decides how the engine
// runs must all be in it.
function gen(parts) {
	if (type(parts) != 'object')
		return null;
	let p = {};
	for (let k, v in parts)
		if (k != 'gen')
			p[k] = v;
	if (sort(keys(p)) + '' != GEN_KEYS + '')
		return null;
	for (let k in GEN_KEYS)
		if (p[k] == null)
			return null;
	return sha256(canonical(p));
}

// The driver binary's identity: { dev, inode, size, mtime }, or null.
function binary_id(path) {
	let s = stat(path);
	if (s == null || s.type != 'file')
		return null;
	return { dev: sprintf('%d:%d', s.dev.major, s.dev.minor), inode: s.inode, size: s.size, mtime: s.mtime };
}

// ── packages that conflict with an engine ───────────────────────────────

// Where an installed package shows, relative to the root: what opkg records
// (info/<pkg>.control), what OpenWrt records for apk (packages/<pkg>.list),
// and the package's init script, which a forced or partial removal may
// leave running. Its configuration is not one: a removal may leave it
// behind.
const PACKAGE_MARKS = [ '/usr/lib/opkg/info/%s.control', '/lib/apk/packages/%s.list', '/etc/init.d/%s' ];

// Why engine driver `drv` must not run, or null: a package it conflicts
// with (its `conflicts`) is installed, or whether it is cannot be told.
// With no driver, every driver's conflicts count.
function conflict_why(drv) {
	let names = [];
	for (let d in (drv != null) ? [ drv ] : map(keys(DRIVERS), (k) => DRIVERS[k]))
		for (let n in (d.conflicts || []))
			if (index(names, n) < 0)
				push(names, n);
	let root = getenv('BURROW_TEST_ROOT') || '';
	for (let n in names)
		for (let m in PACKAGE_MARKS) {
			let p = sprintf(m, n);
			if (lstat(root + p) != null)
				return sprintf('the %s package is installed (%s); it runs the same client with routing and a ' +
					'firewall of its own, which conflict with burrow\'s: remove it (opkg remove %s, or apk del %s)',
					n, p, n, n);
			let e = error();
			if (e != 'No such file or directory')
				return sprintf('whether the %s package is installed cannot be told: %s: %s', n, p, e || 'unknown error');
		}
	return null;
}

// ── accounts ────────────────────────────────────────────────────────────

// { uid, gid } of user `name` from passwd, or null.
function account(name) {
	for (let line in split(readfile(etc() + '/passwd') || '', '\n')) {
		let f = split(line, ':');
		if (length(f) >= 4 && f[0] == name && match(f[2], /^[0-9]+$/) && match(f[3], /^[0-9]+$/))
			return { uid: int(f[2]), gid: int(f[3]) };
	}
	return null;
}

// The gid of group `name` from group, or null.
function group_gid(name) {
	for (let line in split(readfile(etc() + '/group') || '', '\n')) {
		let f = split(line, ':');
		if (length(f) >= 3 && f[0] == name && match(f[2], /^[0-9]+$/))
			return int(f[2]);
	}
	return null;
}

// Whether user `user` may run an engine: { uid, gid }, or { why }. Only
// the engine user; never root, never in root's group, and its primary group
// is the group the run directory is given to (else it could not traverse
// it).
function preflight(user) {
	if (user != ENGINE_USER)
		return { why: 'only the engine user ' + ENGINE_USER + ' runs an engine, not ' + user };
	let a = account(user);
	if (a == null)
		return { why: 'the engine user ' + user + ' does not exist' };
	if (a.uid == 0)
		return { why: 'the engine user ' + user + ' is root (uid 0): an engine never runs as root' };
	if (a.gid == 0)
		return { why: 'the engine user ' + user + ' is in root\'s group (gid 0)' };
	let g = group_gid(ENGINE_USER);
	if (g == null)
		return { why: 'the engine user\'s group ' + ENGINE_USER + ' does not exist' };
	if (g != a.gid)
		return { why: sprintf('the engine user\'s primary group (gid %d) is not the group %s (gid %d) the run directory ' +
			'is given to', a.gid, ENGINE_USER, g) };
	return a;
}

// Whether process `pid` runs as `want` ({ uid, gid }, neither 0): null when
// its real, effective, saved and filesystem uid and gid all are those, no
// supplementary group is root's, and it holds no effective or permitted
// capability; why
// otherwise. A line that is missing or cannot be read is a refusal.
function post_start(pid, want) {
	if (type(want) != 'object' || type(want.uid) != 'int' || type(want.gid) != 'int' || want.uid == 0 || want.gid == 0)
		return 'the engine must be checked against a user other than root';
	let st = readfile(proc_root() + '/' + pid + '/status');
	if (st == null)
		return 'process ' + pid + ' is not there';
	for (let f in [ [ 'Uid', want.uid ], [ 'Gid', want.gid ] ]) {
		let m = match(st, regexp('(^|\n)' + f[0] + ':[ \t]*([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]*(\n|$)'));
		if (!m)
			return 'process ' + pid + ' reports no ' + f[0];
		for (let i = 2; i <= 5; i++)
			if (int(m[i]) != f[1])
				return sprintf('process %d runs with %s %s, not %d', pid, f[0], join('/', slice(m, 2, 6)), f[1]);
	}
	let gm = match(st, /(^|\n)Groups:([ \t0-9]*)(\n|$)/);
	if (!gm)
		return 'process ' + pid + ' reports no Groups';
	for (let g in split(trim(gm[2]), /[ \t]+/))
		if (g != '' && int(g) == 0)
			return 'process ' + pid + ' has root\'s group (gid 0) among its groups';
	for (let c in [ 'CapEff', 'CapPrm' ]) {
		let cm = match(st, regexp('(^|\n)' + c + ':[ \t]*([0-9a-fA-F]{1,16})[ \t]*(\n|$)'));
		if (!cm)
			return 'process ' + pid + ' reports no ' + c;
		if (!match(cm[2], /^0+$/))
			return 'process ' + pid + ' holds capabilities (' + c + ' ' + cm[2] + ')';
	}
	return null;
}

// ── the run directory ───────────────────────────────────────────────────

// Why the ancestors of `path` are not safe to keep the run directory under,
// or null: each, and /, must be a directory (not a symlink) that no
// unprivileged identity of the router can rename or replace a name in
// (common owner_why: owned by root, or by a uid nobody here has that is not
// the engine user's; not writable by others unless sticky, like /tmp).
function ancestors_why(path) {
	let parts = filter(split(path, '/'), (x) => x != '');
	let a = account(ENGINE_USER);
	let engine_uid = (a != null) ? a.uid : null;
	let cur = '';
	for (let i = 0; i < length(parts) - 1; i++) {
		cur += '/' + parts[i];
		let s = io.lstat(cur);
		if (s == null)
			return cur + ' does not exist: the run directory ' + path + ' needs its ancestors';
		if (s.type == 'link' || s.type == 'symlink')
			return cur + ' is a symlink: the run directory ' + path + ' must be under real directories ' +
				'(make ' + cur + ' a directory of root\'s)';
		if (s.type != 'directory')
			return cur + ' is not a directory: the run directory ' + path + ' needs it to be one';
		let ow = _common.owner_why(cur, s, io.root_uid, engine_uid);
		if (ow != null)
			return ow;
	}
	let s = io.lstat('/');
	if (s == null || s.type != 'directory')
		return '/ cannot be read';
	return _common.owner_why('/', s, io.root_uid, engine_uid);
}

// Whether lstat of `path` failed because nothing is there (as opposed to
// failing for another reason, which establishes nothing).
function absent(path) {
	if (lstat(path) != null)
		return false;
	return error() == 'No such file or directory';
}

// How long a process procd just started for an engine gets to become it
// (procd's fork to its exec), and how often it is looked at, in ms.
const EXEC_WAIT_MS = 3000;
const EXEC_STEP_MS = 50;

// The words of a command line as /proc gives it (NUL-separated, the last
// one ended by a NUL), or null when `cmd` is null.
function cmd_words(cmd) {
	if (cmd == null)
		return null;
	let a = split(cmd, '\u0000');
	if (length(a) && a[length(a) - 1] == '')
		pop(a);
	return a;
}

function same_words(a, b) {
	if (length(a) != length(b))
		return false;
	for (let i = 0; i < length(a); i++)
		if (a[i] !== b[i])
			return false;
	return true;
}

// The parent of process `pid` (field 4 of its stat), or null.
function parent_of(pid) {
	let st = readfile(proc_root() + '/' + pid + '/stat');
	let i = (st != null) ? rindex(st, ')') : -1;
	if (i < 0)
		return null;
	let f = split(trim(substr(st, i + 1)), ' ');
	return (length(f) > 1 && match(f[1], /^[1-9][0-9]*$/)) ? int(f[1]) : null;
}

// What process `pid` runs: { state: 'engine' } when its command line is
// exactly `argv`, { state: 'gone' }, { state: 'unread' } when it is there but
// its command line cannot be read, or { state: 'other', shows, words } with
// the first word of what it runs instead, and all of them.
function exec_state(pid, argv) {
	let d = proc_root() + '/' + pid;
	let a = cmd_words(readfile(d + '/cmdline'));
	if (a == null)
		return { state: absent(d) ? 'gone' : 'unread' };
	if (same_words(a, argv))
		return { state: 'engine' };
	return { state: 'other', shows: length(a) ? a[0] : '', words: a };
}

// Whether process `pid`, which runs `words`, has not exec'd since its fork:
// it still runs what its parent runs (procd's child shows procd's command
// line until its exec). Unknown (the parent, or what it runs, cannot be
// read) counts as not exec'd: nothing is judged on it.
function not_execd(pid, words) {
	let pp = parent_of(pid);
	let pw = (pp != null) ? cmd_words(readfile(proc_root() + '/' + pp + '/cmdline')) : null;
	return pw == null || same_words(words, pw);
}

// Waits until process `pid`, which procd started for the engine `argv`, is
// that engine, before anything judges it: procd forks, sets the child's
// groups, gid and uid, and execs only then, so until the exec /proc shows
// procd's own command line, and for a moment root's uids. Bounded by
// EXEC_WAIT_MS as `t.now` (a monotonic clock in ms) measures it, and never
// past the deadline in force; looked at every EXEC_STEP_MS (`t.sleep`).
// { why: null } once its command line is `argv`, or once it is gone
// (post_start then says so). Otherwise { why, unfinished }: unfinished when
// the wait ended (its bound, or the deadline) with the process still not
// exec'd, or its command line unreadable: nothing about it is established,
// and it is not judged; not unfinished when it exec'd something that is not
// the engine, or the pid or the command line asked for is no such thing.
// `full`: the wait ran its whole bound (not cut short by the deadline).
function exec_wait(pid, argv, t) {
	if (type(pid) != 'int' || pid <= 0)
		return { why: 'the engine\'s process is not known', unfinished: false };
	if (type(argv) != 'array' || !length(argv))
		return { why: 'the engine\'s command line is not known', unfinished: false };
	let bound = EXEC_WAIT_MS;
	let left = _common.time_left();
	if (left != null && left * 1000 < bound)
		bound = (left > 0) ? left * 1000 : 0;
	let last = t.now(), spent = 0, still = 0, s;
	for (;;) {
		s = exec_state(pid, argv);
		if (s.state == 'engine' || s.state == 'gone')
			return { why: null, unfinished: false };
		let now = t.now();
		if (type(now) != 'int' || type(last) != 'int')
			break;
		if (now > last)
			spent += now - last;
		else
			still++;
		last = now;
		if (spent >= bound || still > int(EXEC_WAIT_MS / EXEC_STEP_MS) + 2 || _common.expired())
			break;
		t.sleep(EXEC_STEP_MS);
	}
	// Cut short: the deadline in force left less than the whole wait.
	let cut = bound < EXEC_WAIT_MS || _common.expired();
	let what;
	if (s.state == 'unread')
		what = 'its command line cannot be read';
	else if (s.shows == argv[0])
		what = 'it runs ' + argv[0] + ' with other arguments';
	else
		what = 'it still runs ' + ((s.shows != '') ? s.shows : 'nothing it names') + ', not ' + argv[0];
	return { why: sprintf('process %d did not become the engine within %d ms: %s', pid, spent, what),
		unfinished: s.state == 'unread' || not_execd(pid, s.words), full: !cut };
}

// exec_wait's reason alone: null once the process is the engine (or gone).
function await_exec(pid, argv, t) {
	return exec_wait(pid, argv, t).why;
}

// Why `path` is not what ensure_dirs or write_config left there, looked at
// without following or changing anything: a directory (or, with `file`, a
// regular file) owned by root and the engine user's group, with exactly
// `mode`. Null when it is.
function owned_why(path, mode, gid, file) {
	let s = lstat(path);
	if (s == null)
		return path + ' cannot be read';
	if (s.type == 'link' || s.type == 'symlink')
		return path + ' is a symlink';
	if (s.type != (file ? 'file' : 'directory'))
		return path + ' is not a ' + (file ? 'regular file' : 'directory');
	if (s.uid != io.root_uid)
		return sprintf('%s is not owned by root but by uid %d: burrow makes it itself; remove it (rm -rf %s) ' +
			'and it is made again', path, s.uid, path);
	if (s.gid != gid)
		return path + ' is not the engine user\'s group\'s';
	if ((s.mode & 0o7777) != mode)
		return sprintf('%s has mode %o, not %o', path, s.mode & 0o7777, mode);
	return null;
}

// One directory of the run directory: created if missing, refused if it is
// not a directory of root's, then given to root and the engine user's group
// with `mode`, and checked.
function own_dir(path, mode, gid) {
	let s = lstat(path);
	// Created here if missing; another writer may have created it at the
	// same moment, so a failed mkdir is looked at again before refusing.
	if (s == null && absent(path))
		mkdir(path, mode);
	s = lstat(path);
	if (s == null)
		return path + ' could not be created';
	if (s.type == 'link' || s.type == 'symlink')
		return path + ' is a symlink';
	if (s.type != 'directory')
		return path + ' is not a directory';
	if (s.uid != io.root_uid)
		return sprintf('%s is not owned by root but by uid %d: burrow makes it itself; remove it (rm -rf %s) ' +
			'and it is made again', path, s.uid, path);
	if (io.chown(path, io.root_uid, gid) !== true)
		return path + ' could not be given to the engine user\'s group';
	if (!chmod(path, mode))
		return path + ' could not be given its mode';
	s = lstat(path);
	if (s == null || (s.mode & 0o7777) != mode || s.uid != io.root_uid || s.gid != gid)
		return sprintf('%s is not %o root:%s', path, mode, ENGINE_USER);
	return null;
}

// The run directory and instance `iface`'s directory, made and checked:
// { top, dir }, or { why }. Idempotent.
function ensure_dirs(iface) {
	if (!_common.validate_interface(iface) || iface == '.' || iface == '..')
		return { why: 'not an interface name: ' + iface };
	let gid = group_gid(ENGINE_USER);
	if (gid == null)
		return { why: 'the engine user\'s group ' + ENGINE_USER + ' does not exist' };
	let top = tunnel_dir();
	let why = ancestors_why(top) || own_dir(top, TOP_MODE, gid) || own_dir(top + '/' + iface, DIR_MODE, gid);
	return (why != null) ? { why: why } : { top: top, dir: top + '/' + iface };
}

function config_path(iface, g) {
	return tunnel_dir() + '/' + iface + '/engine-' + g + '.toml';
}

// Writes generation `g`'s configuration of instance `iface`: { path }, or
// { why }. A file already there for the generation is kept when it holds
// the same text and refused otherwise: a generation's file never changes.
function write_config(iface, g, text) {
	if (!is_gen(g))
		return { why: 'not a generation: ' + g };
	if (type(text) != 'string')
		return { why: 'no configuration text' };
	let d = ensure_dirs(iface);
	if (d.why != null)
		return d;
	let path = config_path(iface, g);
	let gid = group_gid(ENGINE_USER);
	if (!absent(path)) {
		// Kept only when it is still what this writer made: root's, the
		// engine user's group's, 0640, a regular file, the same text.
		let why = owned_why(path, FILE_MODE, gid, true);
		if (why != null)
			return { why: why + ': a generation\'s configuration is not taken over' };
		if (readfile(path) !== text)
			return { why: path + ' exists with other content: a generation\'s configuration is immutable' };
		return { path: path };
	}
	let tmp = d.dir + '/.engine-' + g + '.tmp';
	unlink(tmp);
	let f = open(tmp, 'wx', FILE_MODE);
	if (f == null)
		return { why: tmp + ' could not be created' };
	// The text has landed only when the closed file holds all of it: on the
	// ucode of 24.10 and 25.12 neither the write count (stdio buffers it)
	// nor close() (true either way) says so; the size of the closed file
	// does (common.write_landed).
	f.write(text);
	if (!_common.write_landed(f, tmp, length(text)) || !chmod(tmp, FILE_MODE) ||
	    io.chown(tmp, io.root_uid, gid) !== true || owned_why(tmp, FILE_MODE, gid, true) != null || !rename(tmp, path)) {
		unlink(tmp);
		return { why: path + ' could not be written' };
	}
	let why = owned_why(path, FILE_MODE, gid, true);
	if (why != null) {
		unlink(path);
		return { why: why };
	}
	return { path: path };
}

// `argv` with each reference to a file of the render ('{name}') replaced by
// the path it was written to; null when one was not written.
function resolve_argv(argv, paths) {
	let out = [];
	for (let a in (argv || [])) {
		let m = _common.one_line(a) ? match(a, /^\{(.+)\}$/) : null;
		if (m) {
			if (type(paths) != 'object' || type(paths[m[1]]) != 'string')
				return null;
			push(out, paths[m[1]]);
		} else {
			push(out, a);
		}
	}
	return out;
}

// ── the procd service ───────────────────────────────────────────────────

// The `ubus call service set` payload for the engines service: one instance
// per engine ({ name, argv, env, user }), or null when an engine is refused
// (no command, or a user that may not run one). The JSON types are procd's:
// respawn is strings, term_timeout a number, stdout and stderr booleans.
function service_payload(engines) {
	let instances = {};
	for (let e in (engines || [])) {
		if (type(e) != 'object' || !_common.validate_interface(e.name))
			return null;
		if (type(e.argv) != 'array' || !length(e.argv) || length(filter(e.argv, (a) => type(a) != 'string')))
			return null;
		let env = {};
		for (let k, v in ((type(e.env) == 'object') ? e.env : {})) {
			if (type(v) != 'string')
				return null;
			env[k] = v;
		}
		if (preflight(e.user).why != null)
			return null;
		instances[e.name] = { command: [ ...e.argv ], env: env, user: e.user, respawn: [ ...RESPAWN ],
			term_timeout: TERM_TIMEOUT, stdout: true, stderr: true };
	}
	return { name: SERVICE, instances: instances };
}

// ── stopping an engine ──────────────────────────────────────────────────
//
// An engine of the instance is identified by what only it can have: a
// command line that names a configuration of this instance
// (<run dir>/<iface>/engine-<gen>.toml, a file in a directory only root
// writes, passed in argv by burrow alone), together with the engine user as
// its real and effective uid. Not by its binary: the binary at the
// installed path changes under a running engine (an upgrade, a symlinked
// directory, a file renamed aside), and a binary that reads as another file
// would make an engine look like another program, which is the direction in
// which a stop deletes while the engine runs.
//
// What /proc says about a process is established or it is not. A process
// is `gone` only when its /proc directory is confirmed absent; `other` only
// when its command line was read and does not name the configuration, or
// its uids were read and neither is the engine user's nor root's; `match`
// when the command line names it, both uids are the engine user's and its
// start time was read. Anything else is `unknown` (root among its uids
// included), which no stop takes as gone.

// The start time of process `pid` (field 22 of its stat), or null.
function starttime(pid) {
	let st = readfile(proc_root() + '/' + pid + '/stat');
	if (st == null)
		return null;
	let i = rindex(st, ')');
	if (i < 0)
		return null;
	let f = split(trim(substr(st, i + 1)), ' ');
	return (length(f) > 19 && match(f[19], /^[0-9]+$/)) ? f[19] : null;
}

// The boot this is, or null.
function boot_id() {
	let b = trim(readfile(proc_root() + '/sys/kernel/random/boot_id') || '');
	return (b != '') ? b : null;
}

// The identity of process `pid`: { pid, start, boot }, or null when its
// start time or the boot cannot be read.
function identity(pid) {
	if (type(pid) != 'int' || pid <= 0)
		return null;
	let s = starttime(pid), b = boot_id();
	return (s != null && b != null) ? { pid: pid, start: s, boot: b } : null;
}

// What process `pid` is: { state: 'gone' | 'other' | 'match' | 'unknown',
// start }. `wants` accepts an argument that names the configuration (it is
// given its place and the whole command line as well); `uid` is the engine
// user's.
function inspect(pid, uid, wants) {
	let d = proc_root() + '/' + pid;
	let unsure = () => ({ state: absent(d) ? 'gone' : 'unknown' });
	let cmd = readfile(d + '/cmdline');
	if (cmd == null)
		return unsure();
	let named = false;
	let argv = split(cmd, '\u0000');
	for (let i, a in argv)
		if (a != '' && wants(a, i, argv))
			named = true;
	if (!named)
		return { state: 'other' };
	let st = readfile(d + '/status');
	let m = (st != null) ? match(st, /(^|\n)Uid:[ \t]*([0-9]+)[ \t]+([0-9]+)[ \t]+[0-9]+[ \t]+[0-9]+[ \t]*(\n|$)/) : null;
	if (!m)
		return unsure();
	let real = int(m[2]), eff = int(m[3]);
	// Root naming the configuration may be an engine procd started as root
	// (it could not resolve the user) or root reading the file: neither is
	// signalled, and neither lets a stop be done while it lives.
	if (real == 0 || eff == 0)
		return { state: 'unknown' };
	if (real != uid && eff != uid)
		return { state: 'other' };
	if (real != uid || eff != uid)
		return { state: 'unknown' };
	let start = starttime(pid);
	if (start == null)
		return unsure();
	return { state: 'match', start: start };
}

// Every name in directory `path`: an array, or null when it cannot be
// listed to its end.
function list_dir(path) {
	let dh = opendir(path);
	if (dh == null)
		return null;
	let out = [];
	for (;;) {
		error();
		let name = dh.read();
		if (name == null) {
			let e = error();
			dh.close();
			return (e == null) ? out : null;
		}
		push(out, name);
	}
}

// Every process of the engine: { found: [ { pid, start } ], unknown: [ pid ] },
// or { error } when /proc cannot be listed.
function scan(uid, wants) {
	let names = list_dir(proc_root());
	if (names == null)
		return { error: proc_root() + ' cannot be listed' };
	let found = [], unknown = [];
	for (let name in names) {
		if (!_common.one_line(name) || !match(name, /^[0-9]+$/))
			continue;
		let pid = int(name);
		let r = inspect(pid, uid, wants);
		if (r.state == 'match')
			push(found, { pid: pid, start: r.start });
		else if (r.state == 'unknown')
			push(unknown, pid);
	}
	return { found: found, unknown: unknown };
}

// Whether argument `a` names an instance's engine configuration:
// <tunnel dir>/<interface>/engine-<hex>.toml.
function names_engine_config(a) {
	let top = tunnel_dir() + '/';
	if (!_common.one_line(a) || substr(a, 0, length(top)) != top)
		return false;
	let rest = split(substr(a, length(top)), '/');
	return length(rest) == 2 && _common.validate_interface(rest[0]) != null &&
		match(rest[1], /^engine-[0-9a-f]{64}\.toml$/) != null;
}

// Why an engine process may be alive anywhere, or null when none can be:
// /proc listed to its end, and no process whose command line names an
// instance's engine configuration is the engine user's (`match`) or cannot
// be told apart (`unknown`, root among its uids included). An engine user
// that fails its check rules nothing out.
function alive_why() {
	let engine = preflight(ENGINE_USER);
	if (engine.why != null)
		return 'the engine user fails its check: ' + engine.why;
	let look = scan(engine.uid, names_engine_config);
	if (look.error != null)
		return look.error;
	if (length(look.found))
		return 'engine process ' + look.found[0].pid + ' is alive';
	if (length(look.unknown))
		return 'process ' + look.unknown[0] + ' may be an engine';
	return null;
}

// Why a process may be an engine whoever runs it, or null when none can
// be: /proc listed to its end, and no process whose command line names an
// instance's engine configuration or cannot be read. For when the engine
// user cannot be established (it fails its check): its uid then tells no
// process apart, so any uid counts.
function named_why() {
	let names = list_dir(proc_root());
	if (names == null)
		return proc_root() + ' cannot be listed';
	for (let name in names) {
		if (!_common.one_line(name) || !match(name, /^[0-9]+$/))
			continue;
		let d = proc_root() + '/' + name;
		let cmd = readfile(d + '/cmdline');
		if (cmd == null) {
			if (absent(d))
				continue;
			return 'the command line of process ' + name + ' cannot be read';
		}
		for (let a in split(cmd, '\u0000'))
			if (a != '' && names_engine_config(a))
				return 'process ' + name + ' runs an engine configuration';
	}
	return null;
}

// What device `dev` is to the engine user `uid`: 'absent', 'ours', 'foreign'
// or null (cannot be told). One definition with the core's, the one that
// makes the TUN and puts nothing on any other (burrow.tun state): a TUN, not
// a TAP, persistent, single-queue, the engine user's. A stop deletes only
// such a device.
function tun_state(dev, uid) {
	return require('burrow.tun').state(dev, uid);
}

// Why the run directory and instance `iface`'s directory are not safe to
// delete through (looked at, never created or changed), or null; with
// { gone: true } when either is confirmed absent. The run directory may be
// as ensure_dirs leaves it (root:burrowtun 0710) or as the publisher makes
// it before any engine (root:root 0710): only root can write to either. The
// instance's directory is only ever made by ensure_dirs.
function instance_dir_state(iface) {
	let gid = group_gid(ENGINE_USER);
	if (gid == null)
		return { why: 'the engine user\'s group ' + ENGINE_USER + ' does not exist' };
	let top = tunnel_dir();
	let dir = top + '/' + iface;
	let why = ancestors_why(top);
	if (why != null)
		return { why: why };
	if (absent(top))
		return { gone: true };
	why = owned_why(top, TOP_MODE, gid);
	if (why != null && owned_why(top, TOP_MODE, 0) != null)
		return { why: why };
	if (absent(dir))
		return { gone: true };
	why = owned_why(dir, DIR_MODE, gid);
	return (why != null) ? { why: why } : { dir: dir };
}

// Whether instance `iface`'s directory holds a configuration (or one being
// written): true, false, or null when that cannot be told.
function has_configs(iface) {
	if (!_common.validate_interface(iface) || iface == '.' || iface == '..')
		return null;
	let st = instance_dir_state(iface);
	if (st.gone)
		return false;
	if (st.why != null)
		return null;
	let names = list_dir(st.dir);
	if (names == null)
		return null;
	for (let n in names)
		if (_common.one_line(n) && (match(n, /^engine-[0-9a-f]{64}\.toml$/) || match(n, /^\.engine-[0-9a-f]{64}\.tmp$/)))
			return true;
	return false;
}

// Why generation `g`'s configuration of instance `iface` is not ready to
// start an engine on, or null when it is: the file is there as
// write_config leaves it (a regular file, root's and the engine group's,
// 0640, under directories only root writes) and its text has SHA-256 `sha`.
function config_ready(iface, g, sha) {
	if (!_common.validate_interface(iface) || iface == '.' || iface == '..' || !is_gen(g))
		return 'not a configuration to start on';
	if (type(sha) != 'string' || !_common.one_line(sha) || length(sha) != 64)
		return 'no hash of the configuration';
	let st = instance_dir_state(iface);
	if (st.why != null)
		return st.why;
	if (st.dir == null)
		return 'the instance has no run directory';
	let gid = group_gid(ENGINE_USER);
	let path = config_path(iface, g);
	let why = owned_why(path, FILE_MODE, gid, true);
	if (why != null)
		return why;
	let text = readfile(path);
	if (text == null || sha256(text) !== sha)
		return path + ' does not hold the configuration of its generation';
	return null;
}

// Stops an engine, as the publisher carries it out under its lock.
//
// spec: { iface; gen, a generation (required without a teardown, checked
// when given); teardown: null, 'clear', 'disable' or 'delete'; deadline_ms,
// a positive integer; tun: null or { dev, an interface name; owned, a
// boolean: whether the ownership record names it }; probe: true to delete
// the instance's probe file (probe.json) }.
//
// io, each answer read strictly; anything but the answer named here is a
// stop debt:
//   mark_stopping()  true: the ownership record says stopping;
//   drop_service()   true: the engine is off the burrow-engines service;
//   procd_lists()    false: procd answered and does not list the engine
//                    (true, null or anything else: a debt);
//   now()            the time in ms on a monotonic clock, an integer (only
//                    its forward steps spend a wait; a clock that stands
//                    still, goes back or goes back and forth cannot hold
//                    the stop: each wait allows at most span / 100 ms + 2
//                    looks at /proc during which it did not go forward);
//   sleep(ms)        waits;
//   kill(pid, sig)   sends a signal; its answer is not trusted, the next
//                    look at /proc decides;
//   delete_tun(dev)  true: the device is deleted.
//
// Returns { done: true, signalled } or { debt: why }.
//
// A process whose command line names a configuration of the instance is,
// by its real and effective uid: both the engine user's, the engine
// (signalled); either of them root, unknown (never signalled, and the stop
// is a debt while it lives); neither the engine user's nor root, another
// program (left alone).
//
//   1. The ownership record says stopping, and the engine leaves the
//      service.
//   2. procd answers that it no longer lists it, asked again until it does
//      for at most LISTING_WAIT_MS (procd drops an instance only once its
//      process has exited), by the same clock rules as the waits below.
//   3. Every process of the engine user whose command line holds the
//      stopped generation's configuration (any of the instance's, on a
//      teardown) is found in /proc, whatever was observed of it before and
//      whatever binary it runs: procd may have respawned it since, and the
//      installed binary may have changed. Each gets until the deadline to
//      exit, then TERM, then KILL, its identity (pid, start time, boot, and
//      still the engine user's process naming the configuration) read again
//      and found unchanged immediately before every signal. A process /proc
//      cannot tell about is never taken as gone.
//   4. Once none is left: the stopped generation's configuration (and the
//      probe file) is deleted, unless spec.keep_file says that generation
//      is about to be admitted again, and on a teardown every configuration of the
//      instance and every temporary file of its writer, but only through a
//      run directory and an instance directory that only root can write
//      to; on a disable or delete, the TUN too, if the ownership record
//      names it and it is the engine user's TUN. A TUN that cannot be told
//      apart is a debt.
//
// Anything that cannot be established is a stop debt; nothing after it is
// done, and nothing is deleted.
function stop(spec, sio) {
	if (type(spec) != 'object' || !_common.validate_interface(spec.iface) || spec.iface == '.' || spec.iface == '..')
		return { debt: 'not an engine to stop' };
	let teardown = spec.teardown;
	if (teardown != null && index([ 'clear', 'disable', 'delete' ], teardown) < 0)
		return { debt: 'not a teardown: ' + teardown };
	if ((teardown == null || spec.gen != null) && !is_gen(spec.gen))
		return { debt: 'not a generation: ' + spec.gen };
	if (type(spec.deadline_ms) != 'int' || spec.deadline_ms <= 0)
		return { debt: 'not a deadline: ' + spec.deadline_ms };
	if (spec.keep_file != null && (type(spec.keep_file) != 'bool' || (spec.keep_file && teardown != null)))
		return { debt: 'keep_file is a bool, and only without a teardown' };
	if (spec.probe != null && type(spec.probe) != 'bool')
		return { debt: 'probe must be true or false' };
	if (spec.tun != null && (type(spec.tun) != 'object' || !_common.validate_interface(spec.tun.dev) ||
	    type(spec.tun.owned) != 'bool'))
		return { debt: 'tun must be { dev, owned } with owned true or false' };
	if (sio.mark_stopping() !== true)
		return { debt: 'the ownership record could not be marked stopping' };
	if (sio.drop_service() !== true)
		return { debt: 'the engine could not be taken off the ' + SERVICE + ' service' };
	let clock_bad = false;
	let now = function() {
		let t = sio.now();
		if (type(t) != 'int') {
			clock_bad = true;
			return null;
		}
		return t;
	};
	// Asked once, then again every LISTING_STEP_MS while procd still lists
	// the engine or does not answer, for at most LISTING_WAIT_MS of the
	// clock's forward steps; a look during which the clock did not go
	// forward counts against a bound of its own, and the process-wide
	// deadline ends the wait.
	let unlisted = (sio.procd_lists() === false);
	{
		let t0 = unlisted ? null : now();
		let left = LISTING_WAIT_MS, still = 0, most = int(LISTING_WAIT_MS / LISTING_STEP_MS) + 2, last = t0;
		while (!unlisted && t0 != null && still < most && !_common.expired()) {
			let t = now();
			if (t == null)
				break;
			if (t > last)
				left -= t - last;
			else
				still++;
			last = t;
			if (left <= 0)
				break;
			sio.sleep(LISTING_STEP_MS);
			unlisted = (sio.procd_lists() === false);
		}
	}
	if (!unlisted)
		return { debt: clock_bad ? 'the clock did not answer'
			: 'procd did not answer that it no longer lists the engine' };
	// Taking the engine off the service needs no uid: it is done whatever
	// passwd says. Telling its processes apart needs the engine user.
	let engine = preflight(ENGINE_USER);
	if (engine.why != null)
		return { debt: engine.why };
	let dir = tunnel_dir() + '/' + spec.iface;
	let mine = (teardown != null)
		? (a) => _common.one_line(a) && substr(a, 0, length(dir) + 1) == dir + '/' &&
			match(substr(a, length(dir) + 1), /^engine-[0-9a-f]{64}\.toml$/) != null
		: (a) => a == config_path(spec.iface, spec.gen);
	let boot = boot_id();
	let signalled = [];
	let look;
	let wait_gone = function(span) {
		let t0 = now();
		look = scan(engine.uid, mine);
		if (t0 == null)
			return;
		// The span is spent by the clock's forward steps only, so a clock set
		// back never lengthens it; a look during which the clock did not go
		// forward counts against a bound of its own, so a clock that stands
		// still or goes back and forth cannot hold the stop.
		let left = span, still = 0, most = int(span / STEP_MS) + 2, last = t0;
		while (look.error == null && (length(look.found) || length(look.unknown)) && still < most) {
			let t = now();
			if (t == null)
				break;
			if (t > last)
				left -= t - last;
			else
				still++;
			last = t;
			if (left <= 0)
				break;
			sio.sleep(STEP_MS);
			look = scan(engine.uid, mine);
		}
	};
	wait_gone(spec.deadline_ms);
	for (let sig in [ 'TERM', 'KILL' ]) {
		if (clock_bad || look.error != null || !length(look.found))
			break;
		for (let p in look.found) {
			// The same process still: its boot and start time read again
			// now and equal to what was recorded, and still the engine.
			let b = boot_id(), r = inspect(p.pid, engine.uid, mine);
			if (boot == null || b == null || b != boot || r.state != 'match' || r.start == null || r.start != p.start)
				continue;
			sio.kill(p.pid, sig);
			push(signalled, [ p.pid, sig ]);
		}
		wait_gone(GRACE_MS);
	}
	if (clock_bad)
		return { debt: 'the clock did not answer' };
	if (look.error != null)
		return { debt: look.error };
	if (length(look.found))
		return { debt: 'engine process ' + join(', ', map(look.found, (p) => p.pid)) + ' did not exit' };
	if (length(look.unknown))
		return { debt: 'process ' + join(', ', look.unknown) + ' could not be told apart from the engine' };
	let st = instance_dir_state(spec.iface);
	if (st.why != null)
		return { debt: st.why + ': nothing of the instance is deleted through it' };
	if (st.dir != null) {
		let gone = [];
		if (spec.gen != null && spec.keep_file !== true)
			push(gone, config_path(spec.iface, spec.gen));
		if (spec.probe === true)
			push(gone, dir + '/' + PROBE_FILE);
		if (teardown != null) {
			let names = list_dir(dir);
			if (names == null)
				return { debt: dir + ' cannot be listed' };
			for (let n in names)
				if (_common.one_line(n) && (match(n, /^engine-[0-9a-f]{64}\.toml$/) || match(n, /^\.engine-[0-9a-f]{64}\.tmp$/)))
					push(gone, dir + '/' + n);
		}
		for (let f in gone) {
			if (absent(f))
				continue;
			if (lstat(f) == null)
				return { debt: f + ' cannot be read' };
			if (!unlink(f) || !absent(f))
				return { debt: f + ' could not be deleted' };
		}
	}
	if ((teardown == 'disable' || teardown == 'delete') && spec.tun != null && spec.tun.owned === true) {
		let ts = tun_state(spec.tun.dev, engine.uid);
		if (ts == null)
			return { debt: 'the TUN ' + spec.tun.dev + ' cannot be told apart from another device' };
		if (ts == 'ours' && sio.delete_tun(spec.tun.dev) !== true)
			return { debt: 'the TUN ' + spec.tun.dev + ' could not be deleted' };
	}
	return { done: true, signalled: signalled };
}

return {
	DRIVERS, ENGINE_USER, SERVICE, RESPAWN, TERM_TIMEOUT, PROBE_FILE, LISTING_WAIT_MS, LISTING_STEP_MS, io,
	driver, sha256, canonical, gen, binary_id, conflict_why, account, group_gid, preflight, post_start, await_exec, exec_wait,
	tunnel_dir, ensure_dirs, config_path, write_config, config_ready, resolve_argv, service_payload, stop, identity,
	alive_why, named_why, instance_dir_state, has_configs, tun_state,
	is_gen, scan
};
