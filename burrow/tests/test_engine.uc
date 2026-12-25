#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The engine runtime (burrow.engine): the generation of an engine's
// configuration, the run directory and its one writer per file, the engine
// user's checks before and after a start, the procd service payload, and
// the stop protocol. Nothing in the package calls any of it yet: the
// instance reconcile will. Run via tests/run.sh; what needs a second uid
// is measured by tests/engine/run.sh.
//
// The test runs in a child process with BURROW_TUNNEL_DIR, BURROW_TEST_ROOT
// (passwd and group), BURROW_PROC_ROOT and BURROW_SYS_ROOT pointing into a
// scratch directory: /proc and /sys there are fakes this test writes.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat, lstat, symlink, chmod, glob, rmdir } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/engine-test';

if (getenv('PVT_ENGINE_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_ENGINE_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/base/burrow-tunnel BURROW_TEST_ROOT=' + W +
		'/root BURROW_PROC_ROOT=' + W + '/proc BURROW_SYS_ROOT=' + W + '/sys ' + getenv('UCODE') + ' ' +
		getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const E = require('burrow.engine');
const D = require('burrow.engine.trusttunnel');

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
function mode_of(path) {
	let s = stat(path);
	return s ? (s.mode & 0o7777) : null;
}

const ME = int(trim(sh('id -u')));
const MYGID = int(trim(sh('id -g')));
const TOP = W + '/base/burrow-tunnel';

// The engine user, in a relocated passwd and group. The test's own uid
// stands in for root as the owner of what burrow creates (only root may
// give a file away), and its own group for the engine user's group.
mkdir(W + '/root');
mkdir(W + '/root/etc');
writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
	sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) +
	'rootgroup:x:428:0:a user in root\'s group:/var:/bin/false\n');
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
let chowns = [];
E.io.root_uid = ME;
E.io.chown = function(path, uid, gid) {
	push(chowns, [ path, uid, gid ]);
	return true;
};

// ── SHA-256 ─────────────────────────────────────────────────────────────
for (let c in [
	[ '', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' ],
	[ 'abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' ],
	[ 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
		'248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1' ],
	[ join('', map(split(sprintf('%1000s', ''), ''), () => 'a')),
		'41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3' ],
	[ 'тест', 'e34f6dec12c4f4599eba078f31ae8139420d21b1bd2d7ced7d22b09c2074fb48' ]
])
	ok('sha256 of a ' + length(c[0]) + '-byte input', E.sha256(c[0]) == c[1], E.sha256(c[0]));

// ── gen ─────────────────────────────────────────────────────────────────
const TUNNEL = { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 'endpoint.example.net',
	options: { upstream_protocol: 'http2', post_quantum: false } };
const CRED = { username: 'USERNAME-PLACEHOLDER', password: 'PASSWORD-PLACEHOLDER', revision: 'rev-1' };
const HOST = { device: 'pv_main', mtu: 1280, bound_if: 'ds-wan', endpoint_v4: '192.0.2.10' };
const R = D.render(TUNNEL, CRED, HOST);
const PARTS = { toml_text: R.files['engine.toml'], argv: R.argv, env: R.env, user: 'burrowtun', bound_if: 'ds-wan',
	endpoint: { addr: '192.0.2.10', port: 443 }, envelope: [ { dev: 'eth1', family: 'ipv6', addr: '2001:db8:1::1',
		proto: 4 } ], binary_id: { dev: '8:1', inode: 1234, size: 4096, mtime: 1000 } };
{
	let g = E.gen(PARTS);
	ok('gen is a SHA-256 in hex', type(g) == 'string' && match(g, /^[0-9a-f]{64}$/), g);
	ok('gen is the SHA-256 of the canonical serialization', g == E.sha256(E.canonical(PARTS)), g);
	let reordered = {};
	for (let k in reverse(sort(keys(PARTS))))
		reordered[k] = PARTS[k];
	ok('gen does not depend on the order of keys', E.gen(reordered) == g);
	ok('canonical serialization sorts keys at every depth', E.canonical({ b: 1, a: { d: 2, c: [ { f: 1, e: 2 } ] } }) ==
		'{"a":{"c":[{"e":2,"f":1}],"d":2},"b":1}', E.canonical({ b: 1, a: { d: 2, c: [ { f: 1, e: 2 } ] } }));
	ok('a gen field in the input is not part of it', E.gen({ ...PARTS, gen: 'x' }) == g);
	for (let c in [
		[ 'the configuration text', { toml_text: PARTS.toml_text + '#' } ],
		[ 'the command line', { argv: [ ...PARTS.argv, 'x' ] } ],
		[ 'the environment', { env: { SSL_CERT_FILE: '/x' } } ],
		[ 'the user', { user: 'other' } ],
		[ 'the uplink device', { bound_if: 'eth1' } ],
		[ 'the endpoint', { endpoint: { addr: '192.0.2.10', port: 444 } } ],
		[ 'the envelope', { envelope: [] } ],
		[ 'the binary (its inode)', { binary_id: { ...PARTS.binary_id, inode: 1235 } } ],
		[ 'the binary (its mtime)', { binary_id: { ...PARTS.binary_id, mtime: 1001 } } ]
	])
		ok('gen changes with ' + c[0], E.gen({ ...PARTS, ...c[1] }) != g);
	ok('gen refuses an input it does not cover', E.gen({ ...PARTS, extra: 1 }) == null);
	ok('gen refuses an input that lacks a part', E.gen({ ...PARTS, binary_id: null }) == null);
}

// ── binary_id ───────────────────────────────────────────────────────────
{
	writefile(W + '/bin1', 'one');
	let a = E.binary_id(W + '/bin1');
	ok('binary_id is the device, inode, size and mtime of the binary', type(a) == 'object' &&
		a.inode == stat(W + '/bin1').inode && a.size == 3 &&
		a.dev == sprintf('%d:%d', stat(W + '/bin1').dev.major, stat(W + '/bin1').dev.minor) &&
		a.mtime == stat(W + '/bin1').mtime && length(keys(a)) == 4, a);
	writefile(W + '/bin2', 'two!');
	sh('mv ' + W + '/bin2 ' + W + '/bin1');
	ok('a replaced binary has another binary_id', E.gen({ ...PARTS, binary_id: E.binary_id(W + '/bin1') }) !=
		E.gen({ ...PARTS, binary_id: a }));
	ok('a binary that is not there has none', E.binary_id(W + '/nope') == null);
}

// ── the run directory ───────────────────────────────────────────────────
{
	mkdir(W + '/base');
	chmod(W + '/base', 0o755);
	let r = E.ensure_dirs('pv_main');
	ok('ensure_dirs creates the run directory and the instance\'s', r.why == null && r.dir == TOP + '/pv_main', r);
	ok('the run directory is 0710: the engine user may traverse it, not list it', mode_of(TOP) == 0o710,
		sprintf('%o', mode_of(TOP) || 0));
	ok('the instance\'s directory is 0750', mode_of(TOP + '/pv_main') == 0o750, sprintf('%o', mode_of(TOP + '/pv_main') || 0));
	ok('both are given to root and the engine user\'s group', length(filter(chowns, (c) =>
		(c[0] == TOP || c[0] == TOP + '/pv_main') && c[1] == ME && c[2] == MYGID)) == 2, chowns);
	chmod(TOP, 0o755);
	chmod(TOP + '/pv_main', 0o777);
	r = E.ensure_dirs('pv_main');
	ok('ensure_dirs is idempotent and puts the modes back', r.why == null && mode_of(TOP) == 0o710 &&
		mode_of(TOP + '/pv_main') == 0o750, r);
	ok('ensure_dirs refuses an interface name that is not one', E.ensure_dirs('../etc').why != null &&
		E.ensure_dirs('').why != null);
	// A symlink in place of the instance's directory.
	mkdir(W + '/elsewhere');
	symlink(W + '/elsewhere', TOP + '/pv_link');
	r = E.ensure_dirs('pv_link');
	ok('a symlink in place of the instance\'s directory is refused', r.why != null && index(r.why, 'symlink') >= 0, r);
	writefile(TOP + '/pv_file', 'x');
	r = E.ensure_dirs('pv_file');
	ok('a file in place of the instance\'s directory is refused', r.why != null, r);
	// Not owned by root.
	E.io.root_uid = 0;
	r = E.ensure_dirs('pv_main');
	ok('a directory not owned by root is refused', r.why != null && index(r.why, 'owned by root') >= 0, r);
	E.io.root_uid = ME;
	// A writable ancestor, and a symlinked one.
	chmod(W + '/base', 0o777);
	r = E.ensure_dirs('pv_main');
	ok('an ancestor others may write to is refused', r.why != null && index(r.why, 'writable') >= 0, r);
	chmod(W + '/base', 0o1777);
	r = E.ensure_dirs('pv_main');
	ok('a sticky ancestor others may write to (like /tmp) is not', r.why == null, r);
	chmod(W + '/base', 0o755);
	sh('mv ' + W + '/base ' + W + '/real-base && ln -s real-base ' + W + '/base');
	r = E.ensure_dirs('pv_main');
	ok('a symlinked ancestor is refused', r.why != null && index(r.why, 'symlink') >= 0, r);
	sh('rm ' + W + '/base && mv ' + W + '/real-base ' + W + '/base');
	ok('and the directories are fine again once it is not', E.ensure_dirs('pv_main').why == null);
	// A chown that does not answer true has not given the directory away.
	let real_chown = E.io.chown;
	E.io.chown = (path, uid, gid) => 1;
	r = E.ensure_dirs('pv_main');
	E.io.chown = real_chown;
	ok('a chown that does not answer true: refused', r.why != null, r);
}

// ── the configuration writer ────────────────────────────────────────────
const G1 = E.gen(PARTS);
const G2 = E.gen({ ...PARTS, bound_if: 'eth1' });
{
	chowns = [];
	let r = E.write_config('pv_main', G1, PARTS.toml_text);
	let path = TOP + '/pv_main/engine-' + G1 + '.toml';
	ok('write_config writes engine-<gen>.toml', r.path == path && readfile(path) == PARTS.toml_text, r);
	ok('it is 0640, given to root and the engine user\'s group', mode_of(path) == 0o640 &&
		length(filter(chowns, (c) => c[0] != null && c[1] == ME && c[2] == MYGID)) >= 1, [ sprintf('%o', mode_of(path) || 0),
		chowns ]);
	ok('no temporary file is left behind', length(glob(TOP + '/pv_main/.engine*')) == 0, glob(TOP + '/pv_main/.engine*'));
	let ino = stat(path).inode;
	r = E.write_config('pv_main', G1, PARTS.toml_text);
	ok('the same generation again: the file is kept as it is', r.path == path && stat(path).inode == ino, r);
	r = E.write_config('pv_main', G1, PARTS.toml_text + '# changed\n');
	ok('the same generation with other content: refused, the file is immutable', r.why != null &&
		readfile(path) == PARTS.toml_text, r);
	// The file of a generation is taken as it is only when it is still what
	// the writer made: a regular file, root's and the engine group's, 0640.
	for (let md in [ 0o660, 0o644, 0o666, 0o600 ]) {
		chmod(path, md);
		r = E.write_config('pv_main', G1, PARTS.toml_text);
		ok(sprintf('the same generation, the file left %o: refused, not taken over', md), r.why != null &&
			mode_of(path) == md, r);
	}
	chmod(path, 0o640);
	sh('mv ' + path + ' ' + W + '/real-config && ln -s ' + W + '/real-config ' + path);
	r = E.write_config('pv_main', G1, PARTS.toml_text);
	ok('the same generation, a symlink in place of the file: refused', r.why != null && index(r.why, 'symlink') >= 0, r);
	sh('rm ' + path + ' && mv ' + W + '/real-config ' + path);
	sh('mv ' + path + ' ' + W + '/real-config && mkdir ' + path);
	r = E.write_config('pv_main', G1, PARTS.toml_text);
	ok('the same generation, a directory in place of the file: refused', r.why != null, r);
	sh('rmdir ' + path + ' && mv ' + W + '/real-config ' + path);
	ok('and the file is accepted again once it is as written', E.write_config('pv_main', G1, PARTS.toml_text).path == path);
	r = E.write_config('pv_main', G2, 'other\n');
	ok('another generation gets a file of its own, the first one stays', r.path != path && readfile(path) == PARTS.toml_text &&
		readfile(r.path) == 'other\n', r);
	ok('a generation that is not a SHA-256 is refused', E.write_config('pv_main', '../x', 'x').why != null &&
		E.write_config('pv_main', 'abc', 'x').why != null);
	// A directory where the temporary file would go: the write fails.
	let g3 = E.gen({ ...PARTS, user: 'u3' });
	mkdir(TOP + '/pv_main/.engine-' + g3 + '.tmp');
	r = E.write_config('pv_main', g3, 'x');
	rmdir(TOP + '/pv_main/.engine-' + g3 + '.tmp');
	ok('a write that fails is an error, and nothing is left', r.why != null && length(glob(TOP + '/pv_main/*')) == 2 &&
		!length(glob(TOP + '/pv_main/.engine*')), r);
	unlink(TOP + '/pv_main/engine-' + G2 + '.toml');
}

// ── the command line ────────────────────────────────────────────────────
{
	let path = TOP + '/pv_main/engine-' + G1 + '.toml';
	let a = E.resolve_argv(R.argv, { 'engine.toml': path });
	ok('the command line names the generation\'s file', a != null && a[0] == D.binary && a[1] == '-c' && a[2] == path &&
		length(a) == 3, a);
	ok('a reference to a file that was not written is refused', E.resolve_argv([ 'x', '{other.toml}' ], { 'engine.toml': path }) == null);
}

// ── the engine user ─────────────────────────────────────────────────────
{
	let p = E.preflight('burrowtun');
	ok('preflight: the engine user, not root', p.why == null && p.uid == 427 && p.gid == MYGID, p);
	ok('preflight: root is refused', E.preflight('root').why != null);
	ok('preflight: another user is refused, even one that is not root', E.preflight('rootgroup').why != null);
	ok('preflight: a user that does not exist is refused', E.preflight('nobody-here').why != null);
	writefile(W + '/root/etc/passwd', 'burrowtun:x:0:0::/:/bin/false\n');
	ok('preflight: an engine user with uid 0 is refused', E.preflight('burrowtun').why != null);
	writefile(W + '/root/etc/passwd', sprintf('burrowtun:x:0:%d::/:/bin/false\n', MYGID));
	ok('preflight: an engine user with uid 0 and a group of its own is refused', E.preflight('burrowtun').why != null);
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID));
}

// ── after the start ─────────────────────────────────────────────────────
// A fake /proc: one process per pid, its exe, cmdline, stat and status.
const PROC = W + '/proc';
mkdir(PROC);
mkdir(PROC + '/sys');
mkdir(PROC + '/sys/kernel');
mkdir(PROC + '/sys/kernel/random');
writefile(PROC + '/sys/kernel/random/boot_id', 'b0071d00-0000-4000-8000-000000000001\n');
// The engine's binary and another program, as real files: a process's
// binary is told by what it is, so the fakes' exe links point at files.
const BINARY = W + '/opt/trusttunnel_client/trusttunnel_client';
const OTHER = W + '/usr/bin/other';
sh('mkdir -p ' + W + '/opt/trusttunnel_client ' + W + '/usr/bin');
writefile(BINARY, 'the engine\n');
writefile(OTHER, 'another program\n');
function fake_proc(pid, o) {
	let d = PROC + '/' + pid;
	sh('rm -rf ' + d);
	mkdir(d);
	symlink(o.exe || BINARY, d + '/exe');
	writefile(d + '/cmdline', join('\u0000', o.argv || []) + '\u0000');
	writefile(d + '/stat', sprintf('%d (trusttunnel_cl) S 1 %d %d 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n', pid,
		pid, pid, o.start || 1000));
	let u = (o.uid != null) ? o.uid : 427, g = (o.gid != null) ? o.gid : MYGID;
	writefile(d + '/status', sprintf('Name:\ttrusttunnel_cl\nUid:\t%s\nGid:\t%s\n%s%s',
		join('\t', (type(u) == 'array') ? u : [ u, u, u, u ]), join('\t', (type(g) == 'array') ? g : [ g, g, g, g ]),
		(o.groups === false) ? '' : 'Groups:\t' + ((o.groups != null) ? o.groups : '' + g) + ' \n',
		((o.capeff === false) ? '' : 'CapEff:\t' + ((o.capeff != null) ? o.capeff : '0000000000000000') + '\n') +
		((o.capprm === false) ? '' : 'CapPrm:\t' + ((o.capprm != null) ? o.capprm : '0000000000000000') + '\n')));
}
{
	let want = { uid: 427, gid: MYGID };
	fake_proc(501, {});
	ok('post-start: a process running as the engine user passes', E.post_start(501, want) == null, E.post_start(501, want));
	fake_proc(502, { uid: 0, gid: 0 });
	ok('post-start: a process running as root is refused', E.post_start(502, want) != null);
	fake_proc(503, { uid: [ 427, 0, 427, 427 ] });
	ok('post-start: an effective uid of root is refused', E.post_start(503, want) != null);
	fake_proc(504, { gid: [ MYGID, MYGID, 0, MYGID ] });
	ok('post-start: a saved gid of root is refused', E.post_start(504, want) != null);
	for (let i = 0; i < 4; i++) {
		let u = [ 427, 427, 427, 427 ], g = [ MYGID, MYGID, MYGID, MYGID ];
		u[i] = 0;
		fake_proc(506, { uid: u });
		ok('post-start: root in Uid field ' + (i + 1) + ' is refused', E.post_start(506, want) != null);
		g[i] = 0;
		fake_proc(506, { gid: g });
		ok('post-start: root in Gid field ' + (i + 1) + ' is refused', E.post_start(506, want) != null);
	}
	fake_proc(506, {});
	chmod(PROC + '/506/status', 0);
	ok('post-start: a status that cannot be read is refused', E.post_start(506, want) != null);
	sh('rm -rf ' + PROC + '/506');
	fake_proc(505, { uid: 428, gid: MYGID });
	ok('post-start: another user is refused', E.post_start(505, want) != null);
	ok('post-start: a process that is not there is refused', E.post_start(599, want) != null);
	for (let p in [ 501, 502, 503, 504, 505 ])
		sh('rm -rf ' + PROC + '/' + p);
}

// ── a root filesystem that is not root's ────────────────────────────────
// Community images often leave / (an overlay's upper directory) to the uid
// of whoever built the image: 1000:1000 0755, an uid with no account here.
// Whoever can act as the owner of / or of an ancestor could rename /tmp and
// put another in its place; nobody can act as an uid that no account, no
// subordinate uid range and no process has. Anything else stays refused,
// and every refusal says how to remedy it.
{
	const C = require('burrow.common');
	const PASSWD = W + '/root/etc/passwd', SUBUID = W + '/root/etc/subuid';
	const KEEP = readfile(PASSWD);
	let fake = {};
	let real_lstat = E.io.lstat;
	E.io.lstat = (p) => (fake[p] != null) ? fake[p] : real_lstat(p);
	let ensure = () => E.ensure_dirs('pv_main');
	// The router's uid 1000, unless the test itself runs as 1000 (it stands
	// in for root here).
	const B = (ME != 1000) ? 1000 : 1001;
	let dirst = (uid, mode) => ({ type: 'directory', uid: uid, gid: uid, mode: 0o40000 | mode });

	fake['/'] = dirst(B, 0o755);
	let r = ensure();
	ok('/ owned by uid 1000:1000 (no account, no process has it), 0755: the run directory is made', r.why == null, r);
	writefile(PASSWD, KEEP + sprintf('builder:x:%d:%d:builder:/home/builder:/bin/ash\n', B, B));
	r = ensure();
	ok('the same / with an account of that uid: refused, naming the account and the remedy (chown 0:0 /)',
		r.why != null && index(r.why, '/ is not owned by root but by uid ' + B) >= 0 &&
		index(r.why, 'the account builder') >= 0 && index(r.why, 'chown 0:0 /') >= 0, r);
	writefile(PASSWD, KEEP);
	writefile(SUBUID, sprintf('builder:%d:200\n', B - 100));
	r = ensure();
	ok('an uid inside a subordinate uid range (/etc/subuid): refused', r.why != null &&
		index(r.why, 'subordinate uids of builder') >= 0 && index(r.why, 'chown 0:0 /') >= 0, r);
	writefile(SUBUID, sprintf('builder:%d:200\n', B + 1000));
	r = ensure();
	ok('a subordinate uid range that does not cover it: the run directory is made', r.why == null, r);
	chmod(SUBUID, 0);
	r = ensure();
	ok('/etc/subuid that cannot be read: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0 &&
		index(r.why, 'chown 0:0 /') >= 0, r);
	unlink(SUBUID);
	fake_proc(530, { argv: [ '/bin/sh' ], uid: [ B, B, B, B ] });
	r = ensure();
	ok('a process running as that uid: refused, naming it', r.why != null && index(r.why, 'process 530') >= 0, r);
	fake_proc(530, { argv: [ '/bin/sh' ], uid: [ 500, 500, B, 500 ] });
	r = ensure();
	ok('a process with that uid only as its saved uid: refused', r.why != null && index(r.why, 'process 530') >= 0, r);
	fake_proc(530, { argv: [ '/bin/sh' ], uid: [ 500, 500, 500, B ] });
	r = ensure();
	ok('a process with that uid only as its filesystem uid: refused', r.why != null && index(r.why, 'process 530') >= 0, r);
	fake_proc(530, { argv: [ '/bin/sh' ] });
	chmod(PROC + '/530/status', 0);
	r = ensure();
	ok('a process whose uids cannot be read: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0,
		r);
	sh('rm -rf ' + PROC + '/530');
	chmod(PASSWD, 0);
	r = ensure();
	ok('a passwd that cannot be read: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0, r);
	chmod(PASSWD, 0o644);
	fake['/'] = dirst(427, 0o755);
	r = ensure();
	ok('/ owned by the engine user: refused, saying so', r.why != null && index(r.why, 'the engine user') >= 0 &&
		index(r.why, 'chown 0:0 /') >= 0, r);
	fake['/'] = dirst(B, 0o777);
	r = ensure();
	ok('/ of an uid nobody has but writable by others: refused, with the remedy (chmod go-w /)', r.why != null &&
		index(r.why, 'writable by others') >= 0 && index(r.why, 'chmod go-w /') >= 0, r);
	fake['/'] = dirst(B, 0o775);
	r = ensure();
	ok('/ of an uid nobody has but writable by its group: refused', r.why != null && index(r.why, 'writable') >= 0, r);
	fake['/'] = { ...dirst(B, 0o755), type: 'symlink' };
	r = ensure();
	ok('/ that is not a directory: refused', r.why != null, r);
	// An ancestor between / and the run directory, the same rule.
	delete fake['/'];
	fake[W + '/base'] = dirst(B, 0o755);
	r = ensure();
	ok('an ancestor of an uid nobody has: the run directory is made', r.why == null, r);
	writefile(PASSWD, KEEP + sprintf('builder:x:%d:%d:builder:/home/builder:/bin/ash\n', B, B));
	r = ensure();
	ok('an ancestor of an uid an account has: refused, naming it and its remedy', r.why != null &&
		index(r.why, W + '/base is not owned by root') >= 0 && index(r.why, 'chown 0:0 ' + W + '/base') >= 0, r);
	writefile(PASSWD, KEEP);
	delete fake[W + '/base'];
	// The remedy for / on an overlay root names its upper directory.
	writefile(PROC + '/mounts', 'overlayfs:/overlay / overlay rw,noatime,lowerdir=/,upperdir=/overlay/upper,' +
		'workdir=/overlay/work,xino=off 0 0\n');
	fake['/'] = dirst(427, 0o755);
	r = ensure();
	ok('on an overlay root the remedy names its upper directory', r.why != null && index(r.why, '/overlay/upper') >= 0, r);
	unlink(PROC + '/mounts');
	delete fake['/'];
	// The private directory's run directory (burrow.common): the same rule.
	ok('owner_why: an uid nobody has is accepted', C.owner_why('/tmp', dirst(B, 0o1777), ME) == null);
	ok('owner_why: root\'s is accepted', C.owner_why('/tmp', dirst(0, 0o1777), ME) == null);
	ok('owner_why: an uid an account has is refused, with the remedy', index(C.owner_why('/tmp', dirst(427, 0o1777), ME) || '',
		'chown 0:0 /tmp') >= 0);
	ok('owner_why: others may write, not sticky: refused', C.owner_why('/tmp', dirst(0, 0o777), ME) != null);

	// Each of the four uids of a process is looked at on its own.
	fake['/'] = dirst(B, 0o755);
	for (let c in [ [ 'real', [ B, 500, 500, 500 ] ], [ 'effective', [ 500, B, 500, 500 ] ] ]) {
		fake_proc(531, { argv: [ '/bin/sh' ], uid: c[1] });
		r = ensure();
		ok('a process with that uid only as its ' + c[0] + ' uid: refused, naming it', r.why != null &&
			index(r.why, 'process 531') >= 0, r);
	}
	// A process's name is printed as it is: a name that reads "Uid: 5 5 5 5"
	// does not hide the real Uid line.
	fake_proc(531, { argv: [ '/bin/sh' ], uid: [ B, B, B, B ] });
	writefile(PROC + '/531/status', sprintf('Name:\tUid:\t5\t5\t5\t5\nUid:\t%d\t%d\t%d\t%d\nGid:\t0\t0\t0\t0\n', B, B, B, B));
	r = ensure();
	ok('a process named "Uid: 5 5 5 5" with that uid: refused, naming it', r.why != null &&
		index(r.why, 'process 531') >= 0, r);
	// A status without a whole Uid line: cannot be told.
	for (let st in [ 'Name:\tx\nGid:\t0\t0\t0\t0\n', sprintf('Name:\tx\nUid:\t%d\t%d\n', 500, 500),
		sprintf('Name:\tx\n Uid:\t%d\t%d\t%d\t%d\n', 500, 500, 500, 500) ]) {
		writefile(PROC + '/531/status', st);
		r = ensure();
		ok('a process whose status has no whole Uid line: refused, it cannot be told (' + sprintf('%J', st) + ')',
			r.why != null && index(r.why, 'cannot be told') >= 0 && index(r.why, 'process 531') >= 0, r);
	}
	sh('rm -rf ' + PROC + '/531');
	// /proc that cannot be listed: cannot be told.
	chmod(PROC, 0o311);
	r = ensure();
	chmod(PROC, 0o755);
	ok('a /proc that cannot be listed: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0 &&
		index(r.why, 'cannot be listed') >= 0, r);
	// The first and the last uid of a subordinate range are in it; the one
	// after is not.
	for (let c in [ [ 'the first uid of a range', sprintf('builder:%d:1\n', B), true ],
		[ 'the last uid of a range', sprintf('builder:%d:101\n', B - 100), true ],
		[ 'the uid after a range', sprintf('builder:%d:100\n', B - 100), false ],
		[ 'an empty range', sprintf('builder:%d:0\n', B), false ],
		// The numbers as shadow's newuidmap reads them (strtoul, base 0).
		[ 'a range in hexadecimal', sprintf('builder:0x%x:200\n', B - 100), true ],
		[ 'a range in octal', sprintf('builder:0%o:200\n', B - 100), true ],
		[ 'a count in hexadecimal', sprintf('builder:%d:0xc8\n', B - 100), true ],
		[ 'a start after leading blanks', sprintf('builder: %d:200\n', B - 100), true ],
		[ 'a number shadow refuses (08)', sprintf('builder:08:%d\n', B + 10), false ],
		[ 'a decimal that reads as octal elsewhere (no range of it covers it)', sprintf('builder:0%d:200\n', B), false ] ]) {
		writefile(SUBUID, c[1]);
		r = ensure();
		ok('/etc/subuid with ' + c[0] + (c[2] ? ': refused' : ': not covered, the run directory is made'),
			c[2] ? (r.why != null && index(r.why, 'subordinate uids of builder (') >= 0 && index(r.why, ') have,') >= 0) :
			r.why == null, [ c[1], r ]);
	}
	writefile(SUBUID, sprintf('builder:-%d:200\n', 5));
	r = ensure();
	ok('/etc/subuid with a negative number, which shadow wraps: refused, it cannot be told', r.why != null &&
		index(r.why, 'cannot be told') >= 0, r);
	unlink(SUBUID);
	// The uid of a passwd line as musl reads it: wrapping at 2^32, leading
	// zeros, and a field that is not a number skipped.
	for (let c in [ [ 'a uid past 2^32 that wraps to it', sprintf('%d', B + 4294967296), true ],
		[ 'leading zeros', sprintf('0%d', B), true ], [ 'a sign', sprintf('+%d', B), false ],
		[ 'trailing letters', sprintf('%da', B), false ] ]) {
		writefile(PASSWD, KEEP + sprintf('builder:x:%s:%d:builder:/home/builder:/bin/ash\n', c[1], B));
		r = ensure();
		ok('passwd with ' + c[0] + (c[2] ? ': the account has it, refused' : ': no account of it, made'),
			c[2] ? (r.why != null && index(r.why, 'the account builder') >= 0) : r.why == null, [ c[1], r ]);
	}
	writefile(PASSWD, KEEP);
	// An nscd that may know more accounts: cannot be told.
	sh('mkdir -p ' + W + '/root/var/run/nscd && : > ' + W + '/root/var/run/nscd/socket');
	r = ensure();
	ok('an nscd serving accounts: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0 &&
		index(r.why, 'nscd') >= 0, r);
	sh('rm -rf ' + W + '/root/var/run/nscd');
	// A user namespace whose uid map covers it: its root acts as it.
	fake_proc(532, { argv: [ '/bin/sh' ], uid: [ 500, 500, 500, 500 ] });
	writefile(PROC + '/532/uid_map', sprintf('         0        500          1\n         1   %d      65536\n', B - 10));
	r = ensure();
	ok('a user namespace whose uid map covers it: refused, naming the process', r.why != null &&
		index(r.why, 'user namespace of process 532') >= 0, r);
	// The same map seen from inside that namespace (a container burrow runs
	// in): its second column counts the parent's uids, not ours, so a
	// process of our own namespace says nothing; one of another still does.
	writefile(PROC + '/532/uid_map', sprintf('         0        500          1\n         1   %d      65536\n', B - 10));
	sh('mkdir -p ' + PROC + '/self/ns ' + PROC + '/532/ns && ln -sfn "user:[4026532001]" ' + PROC + '/self/ns/user' +
		' && ln -sfn "user:[4026532001]" ' + PROC + '/532/ns/user');
	r = ensure();
	ok('a process of our own user namespace, whose map counts the parent\'s uids: says nothing, the run directory is made',
		r.why == null, r);
	sh('ln -sfn "user:[4026532002]" ' + PROC + '/532/ns/user');
	r = ensure();
	ok('one of another user namespace with the same map: refused, naming it', r.why != null &&
		index(r.why, 'user namespace of process 532') >= 0, r);
	sh('rm -rf ' + PROC + '/self ' + PROC + '/532/ns');
	writefile(PROC + '/532/uid_map', '         0          0 4294967295\n');
	r = ensure();
	ok('the initial namespace\'s map: says nothing, the run directory is made', r.why == null, r);
	writefile(PROC + '/532/uid_map', 'garbage\n');
	r = ensure();
	ok('a uid map that cannot be read: refused, it cannot be told', r.why != null && index(r.why, 'cannot be told') >= 0, r);
	sh('rm -rf ' + PROC + '/532');
	// A process listed that is gone when it is read: the processes are read
	// again; one that keeps going away leaves it untold.
	{
		let real_list = C.uid_scan.list, n = 0;
		C.uid_scan.list = function(d) { n++; let l = real_list(d); return (n == 1) ? [ ...l, '99991' ] : l; };
		r = ensure();
		ok('a process gone between the listing and the read, once: read again, the run directory is made',
			r.why == null && n == 2, [ r, n ]);
		n = 0;
		C.uid_scan.list = function(d) { n++; return [ ...real_list(d), '' + (99990 + n) ]; };
		r = ensure();
		ok('processes that keep going away: refused after ' + C.UID_SCANS + ' readings, it cannot be told',
			r.why != null && index(r.why, 'cannot be told') >= 0 && index(r.why, 'went away') >= 0 && n == C.UID_SCANS,
			[ r, n ]);
		fake_proc(533, { argv: [ '/bin/sh' ], uid: [ B, B, B, B ] });
		n = 0;
		r = ensure();
		ok('and a process that has it found meanwhile is named', r.why != null && index(r.why, 'process 533') >= 0, r);
		sh('rm -rf ' + PROC + '/533');
		C.uid_scan.list = real_list;
	}
	// The remedy for a directory others may write to also says how to keep
	// it theirs to write: the sticky bit, which the rule accepts.
	fake['/'] = dirst(B, 0o777);
	r = ensure();
	ok('/ writable by others: the remedy names chmod go-w and the sticky bit', r.why != null &&
		index(r.why, 'chmod go-w /') >= 0 && index(r.why, 'chmod +t /') >= 0, r);
	fake['/'] = dirst(B, 0o1777);
	r = ensure();
	ok('the same / made sticky: accepted', r.why == null, r);
	fake['/'] = dirst(B, 0o775);
	r = ensure();
	ok('writable by its group alone: said as such, not "by others"', r.why != null &&
		index(r.why, 'writable by its group') >= 0, r);
	delete fake['/'];
	// The run directory burrow makes itself is root's, exactly: one that
	// belongs to a uid nobody has is not taken over (here the test user
	// stands in for an uid nobody has: root is another for a moment).
	{
		r = ensure();
		let real_root = E.io.root_uid;
		E.io.root_uid = B;
		fake['/'] = dirst(B, 0o755);
		r = ensure();
		E.io.root_uid = real_root;
		delete fake['/'];
		ok('a run directory of a uid nobody has: refused, burrow makes it itself', r.why != null &&
			index(r.why, 'burrow makes it itself') >= 0, r);
	}
	E.io.lstat = real_lstat;
	r = ensure();
	ok('and with / as it really is, the run directory is made again', r.why == null, r);
}

// ── a process procd started, before and after its exec ──────────────────
// procd forks, drops to the user and execs only then: await_exec waits,
// bounded, until the command line is the engine's; post_start judges it
// only after.
{
	const C = require('burrow.common');
	const ARGV = [ BINARY, '-c', W + '/run/pv_main/engine-' + E.sha256('x') + '.toml' ];
	let ms = 0, sleeps = 0, then = null;
	let t = {
		now: () => ms,
		sleep: function(n) { ms += n; sleeps++; if (then && sleeps == then.at) then.fn(); }
	};
	let reset = function() { ms = 0; sleeps = 0; then = null; };
	fake_proc(520, { argv: ARGV });
	reset();
	ok('await_exec: a process that runs the engine\'s command line is the engine, at once',
		E.await_exec(520, ARGV, t) == null && sleeps == 0, sleeps);
	fake_proc(521, { argv: [ '/sbin/procd' ], uid: 0, gid: 0 });
	reset();
	then = { at: 4, fn: () => fake_proc(521, { argv: ARGV }) };
	ok('await_exec: procd\'s child, until it execs the engine: waited for in steps', E.await_exec(521, ARGV, t) == null &&
		sleeps == 4 && ms == 200, [ sleeps, ms ]);
	fake_proc(522, { argv: [ '/sbin/procd' ], uid: 0, gid: 0 });
	reset();
	let why = E.await_exec(522, ARGV, t);
	ok('await_exec: never exec\'d: refused after 3 s, naming what it runs', why != null && ms >= 3000 && ms <= 3050 &&
		index(why, 'did not become the engine') >= 0 && index(why, '/sbin/procd') >= 0, [ why, ms ]);
	ok('and post_start, asked anyway, refuses its root uids', E.post_start(522, { uid: 427, gid: MYGID }) != null);
	fake_proc(523, { argv: [ ...ARGV, '--extra' ] });
	reset();
	ok('await_exec: a command line that only begins like the engine\'s is not the engine',
		E.await_exec(523, ARGV, t) != null);
	fake_proc(524, { argv: slice(ARGV, 0, 2) });
	reset();
	ok('await_exec: a command line that is only part of the engine\'s is not the engine',
		E.await_exec(524, ARGV, t) != null);
	fake_proc(526, { argv: [ BINARY, '-c', W + '/run/pv_main/engine-' + E.sha256('y') + '.toml' ] });
	reset();
	ok('await_exec: the engine with another configuration is not this engine', E.await_exec(526, ARGV, t) != null);
	reset();
	ok('await_exec: a process that is gone is not waited for (post_start says it is not there)',
		E.await_exec(598, ARGV, t) == null && sleeps == 0 && E.post_start(598, { uid: 427, gid: MYGID }) != null);
	fake_proc(525, { argv: ARGV });
	chmod(PROC + '/525/cmdline', 0);
	reset();
	why = E.await_exec(525, ARGV, t);
	ok('await_exec: a command line that cannot be read is not the engine', why != null &&
		index(why, 'cannot be read') >= 0, why);
	// A clock that does not move still ends the wait.
	let stuck = { now: () => 7, sleep: function(n) { sleeps++; } };
	sleeps = 0;
	why = E.await_exec(522, ARGV, stuck);
	ok('await_exec: a monotonic clock that does not move: the wait still ends', why != null && sleeps <= 62, sleeps);
	let none = { now: () => null, sleep: function(n) { sleeps++; } };
	sleeps = 0;
	ok('await_exec: no monotonic clock: looked at once, not waited for', E.await_exec(522, ARGV, none) != null &&
		sleeps == 0, sleeps);
	ok('await_exec: no command line to wait for: refused', E.await_exec(520, [], t) != null &&
		E.await_exec(520, null, t) != null);
	// Each word is compared, the command among them, and each on its own.
	fake_proc(527, { argv: [ '/usr/bin/other', ...slice(ARGV, 1) ] });
	reset();
	why = E.await_exec(527, ARGV, t);
	ok('await_exec: another command with the engine\'s arguments is not the engine', why != null &&
		index(why, '/usr/bin/other') >= 0, why);
	fake_proc(528, { argv: [ ARGV[0], ARGV[1] + ' ' + ARGV[2] ] });
	reset();
	ok('await_exec: two of the engine\'s arguments shown as one are not the engine', E.await_exec(528, ARGV, t) != null);
	fake_proc(528, { argv: [ ARGV[0] + ' ' + ARGV[1], ARGV[2] ] });
	reset();
	ok('await_exec: the command and an argument shown as one are not the engine', E.await_exec(528, ARGV, t) != null);
	fake_proc(528, { argv: [ ARGV[0], ARGV[1] + ARGV[2] ] });
	reset();
	ok('await_exec: two arguments run together are not the engine', E.await_exec(528, ARGV, t) != null);
	// The same command with other arguments says so, not "X, not X".
	why = E.await_exec(523, ARGV, t);
	ok('await_exec: the engine\'s command with other arguments: said as such', why != null &&
		index(why, 'with other arguments') >= 0 && index(why, ', not ' + ARGV[0]) < 0, why);
	// A pid that is not a process id is never taken as a process that is gone.
	for (let bad in [ 0, -5, 1.5, '520', null ]) {
		reset();
		why = E.await_exec(bad, ARGV, t);
		ok('await_exec: a pid of ' + sprintf('%J', bad) + ' is refused, not taken as gone', why != null &&
			index(why, 'not known') >= 0 && sleeps == 0, why);
	}
	// A clock that goes back and forth gives no time back to the wait.
	let flip = 0;
	let rocking = { now: () => ((flip++ % 2) ? 1000 : 0),
		sleep: function(n) { if (++sleeps > 500) die('the wait does not end'); } };
	sleeps = 0;
	why = E.await_exec(522, ARGV, rocking);
	ok('await_exec: a clock that goes back and forth: the wait still ends, bounded', why != null && sleeps <= 64, sleeps);

	// What the wait ends with: the engine, a process that is something else
	// (judged), or one that has not exec'd yet (not judged: looked at again).
	fake_proc(1, { argv: [ '/sbin/procd' ], uid: 0, gid: 0 });
	reset();
	let w = E.exec_wait(522, ARGV, t);
	ok('exec_wait: procd\'s child still running procd when the wait runs out: not judged yet', w.why != null &&
		w.unfinished === true && ms >= 3000, [ w, ms ]);
	reset();
	w = E.exec_wait(527, ARGV, t);
	ok('exec_wait: a process that exec\'d something else: judged, not the engine', w.why != null && w.unfinished === false,
		w);
	reset();
	w = E.exec_wait(520, ARGV, t);
	ok('exec_wait: the engine: no reason', w.why == null && w.unfinished === false, w);
	reset();
	w = E.exec_wait(525, ARGV, t);
	ok('exec_wait: a command line that cannot be read: not judged yet', w.why != null && w.unfinished === true, w);
	fake_proc(529, { argv: [ '/sbin/procd' ], uid: 0, gid: 0 });
	writefile(PROC + '/529/stat', '529 (procd) S 777 529 529 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1000 0 0\n');
	reset();
	w = E.exec_wait(529, ARGV, t);
	ok('exec_wait: a process whose parent cannot be read: not judged yet', w.why != null && w.unfinished === true, w);
	fake_proc(529, { argv: [ '/bin/sh', '-c', 'x' ] });
	reset();
	w = E.exec_wait(529, ARGV, t);
	ok('exec_wait: one that runs something its parent does not: judged', w.why != null && w.unfinished === false, w);
	{
		let real_now = C.clock.now;
		let wall = 1000.0;
		C.clock.now = () => wall + ms / 1000.0;
		reset();
		w = C.with_deadline(wall + 0.1, () => E.exec_wait(522, ARGV, t));
		ok('exec_wait: cut short by the deadline in force: not judged yet', w.why != null && w.unfinished === true &&
			ms <= 150, [ w, ms ]);
		reset();
		w = C.with_deadline(wall - 1, () => E.exec_wait(522, ARGV, t));
		ok('exec_wait: with the deadline already past: looked at once, not judged yet', w.why != null &&
			w.unfinished === true && sleeps == 0, [ w, sleeps ]);
		C.clock.now = real_now;
	}
	for (let p in [ 1, 520, 521, 522, 523, 524, 525, 526, 527, 528, 529 ])
		sh('rm -rf ' + PROC + '/' + p);
}

// ── whether any engine can be alive ─────────────────────────────────────
// What a record that cannot be read is set aside on: no process anywhere
// is, or may be, an engine (its command line names an instance's engine
// configuration).
{
	let cfg = E.tunnel_dir() + '/pv_x/engine-' + E.sha256('x') + '.toml';
	ok('no process names an engine configuration: none can be alive', E.alive_why() == null, E.alive_why());
	fake_proc(510, { argv: [ BINARY, '-c', cfg ] });
	ok('the engine user\'s process naming one: alive', E.alive_why() == 'engine process 510 is alive', E.alive_why());
	sh('rm -rf ' + PROC + '/510');
	fake_proc(511, { argv: [ BINARY, '-c', cfg ], uid: 0, gid: 0 });
	ok('root\'s process naming one: it may be an engine', E.alive_why() == 'process 511 may be an engine', E.alive_why());
	sh('rm -rf ' + PROC + '/511');
	fake_proc(512, { argv: [ BINARY, '-c', cfg ], uid: 428 });
	fake_proc(513, { argv: [ BINARY, '-c', W + '/elsewhere/pv_x/engine-' + E.sha256('x') + '.toml' ] });
	fake_proc(514, { argv: [ BINARY, '-c', E.tunnel_dir() + '/pv_x/old/engine-' + E.sha256('x') + '.toml' ] });
	fake_proc(515, { argv: [ BINARY, '-c', E.tunnel_dir() + '/pv_x/engine.toml' ] });
	fake_proc(517, { argv: [ BINARY, '-c', E.tunnel_dir() + '/not-an-interface/engine-' + E.sha256('x') + '.toml' ] });
	fake_proc(518, { argv: [ BINARY, '-c', E.tunnel_dir() + '/engine-' + E.sha256('x') + '.toml' ] });
	ok('another user\'s process, and paths that are not an instance\'s engine configuration (another directory, one level too deep or too shallow, a directory that is no interface, another file name): none alive',
		E.alive_why() == null, E.alive_why());
	fake_proc(516, { argv: [ BINARY, '-c', cfg ] });
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
	ok('an engine user that fails its check rules nothing out', index(E.alive_why() || '', 'engine user') >= 0,
		E.alive_why());
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID));
	for (let p in [ 512, 513, 514, 515, 516, 517, 518 ])
		sh('rm -rf ' + PROC + '/' + p);
}

// ── the procd service payload ───────────────────────────────────────────
{
	let path = TOP + '/pv_main/engine-' + G1 + '.toml';
	let p = E.service_payload([ { name: 'pv_main', argv: E.resolve_argv(R.argv, { 'engine.toml': path }), env: R.env,
		user: 'burrowtun' } ]);
	let i = (p && p.instances) ? p.instances.pv_main : null;
	ok('the payload names the burrow-engines service', p != null && p.name == 'burrow-engines', p);
	ok('respawn is three strings: 60, 5, 3', i != null && type(i.respawn) == 'array' && length(i.respawn) == 3 &&
		i.respawn[0] === '60' && i.respawn[1] === '5' && i.respawn[2] === '3', i);
	ok('term_timeout is a number, 5', i != null && i.term_timeout === 5, i);
	ok('stdout and stderr are booleans', i != null && i.stdout === true && i.stderr === true, i);
	ok('the command is the argv, strings only', i != null && type(i.command) == 'array' && i.command[2] == path &&
		length(filter(i.command, (x) => type(x) != 'string')) == 0, i);
	ok('the environment is an object of strings', i != null && type(i.env) == 'object' &&
		i.env.SSL_CERT_FILE === '/etc/ssl/certs/ca-certificates.crt', i);
	ok('the user is the engine user', i != null && i.user == 'burrowtun', i);
	let rt = json(sprintf('%J', p));
	ok('the payload keeps its JSON types through a serialization', rt.instances.pv_main.respawn[0] === '60' &&
		rt.instances.pv_main.term_timeout === 5 && rt.instances.pv_main.stdout === true, rt);
	ok('an engine to run as root is refused', E.service_payload([ { name: 'x', argv: [ '/bin/x' ], env: {},
		user: 'root' } ]) == null);
	ok('an engine without a command is refused', E.service_payload([ { name: 'x', argv: [], env: {},
		user: 'burrowtun' } ]) == null);
	ok('an empty set is a service with no instances', length(keys(E.service_payload([]).instances)) == 0);
	// No secret leaves the configuration file.
	let blob = sprintf('%J', [ p, R.argv, R.env, PARTS.argv, readfile(PROC + '/sys/kernel/random/boot_id') ]);
	ok('no credential is in the command line, the environment or the payload',
		index(blob, CRED.password) < 0 && index(blob, CRED.username) < 0, blob);
	let files = glob(TOP + '/*', TOP + '/*/*');
	let leaks = filter(files, (f) => !match(f, /\/engine-[0-9a-f]{64}\.toml$/) && stat(f).type == 'file' &&
		index(readfile(f) || '', CRED.password) >= 0);
	ok('no file of the run directory but the engine\'s configuration holds a credential', !length(leaks), leaks);
}

// ── the stop protocol ───────────────────────────────────────────────────
// A virtual clock, signals that end fake processes, and a procd that lists
// what the test says.
let clock = 0, signals = [], procd_has = false, ignore_term = {}, deleted_tuns = [], steps = [];
function sio(extra) {
	return {
		mark_stopping: function() { push(steps, 'stopping'); return true; },
		drop_service: function() { push(steps, 'dropped'); return true; },
		procd_lists: function() { return procd_has; },
		now: function() { return clock; },
		sleep: function(ms) { clock += ms; },
		kill: function(pid, sig) {
			push(signals, [ pid, sig ]);
			if (sig == 'KILL' || !ignore_term[pid])
				sh('rm -rf ' + PROC + '/' + pid);
			return true;
		},
		delete_tun: function(dev) { push(deleted_tuns, dev); return true; },
		...(extra || {})
	};
}
function reset_stop() {
	clock = 0;
	signals = [];
	procd_has = false;
	ignore_term = {};
	deleted_tuns = [];
	steps = [];
}
const DIR = TOP + '/pv_main';
function config_of(g) {
	return DIR + '/engine-' + g + '.toml';
}
function spec(extra) {
	return { iface: 'pv_main', gen: G1, deadline_ms: 3000, ...(extra || {}) };
}
{
	// E1 was the engine the publisher saw; procd has since respawned it as
	// E2, which nothing has observed. The stop finds E2 in /proc.
	reset_stop();
	E.write_config('pv_main', G2, 'g2\n');
	fake_proc(701, { argv: [ D.binary, '-c', config_of(G1) ], start: 5000 });
	let r = E.stop(spec({ observed: { pid: 700, starttime: 4000 } }), sio());
	ok('stop: a respawned engine (E2) nobody observed is found and stopped', r.done === true &&
		stat(PROC + '/701') == null, r);
	ok('stop: it was asked to go with TERM at the deadline', length(filter(signals, (s) => s[0] == 701 &&
		s[1] == 'TERM')) == 1, signals);
	ok('stop: the engine was taken off the service first', steps[0] == 'stopping' && steps[1] == 'dropped', steps);
	ok('stop: only the stopped generation\'s file is deleted', stat(config_of(G1)) == null && stat(config_of(G2)) != null,
		glob(DIR + '/*'));
	// The generation about to be admitted again keeps its file.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(704, { argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec({ keep_file: true }), sio());
	ok('stop, keep_file: the engine is stopped and its generation\'s file kept', r.done === true &&
		stat(PROC + '/704') == null && stat(config_of(G1)) != null, [ r, glob(DIR + '/*') ]);
	// One that exits by itself before the deadline gets no signal.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(702, { argv: [ D.binary, '-c', config_of(G1) ] });
	let r2 = E.stop(spec(), sio({ sleep: function(ms) { clock += ms; sh('rm -rf ' + PROC + '/702'); } }));
	ok('stop: an engine that exits by itself is not signalled', r2.done === true && !length(signals), [ r2, signals ]);
	// TERM ignored: KILL follows.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(703, { argv: [ D.binary, '-c', config_of(G1) ] });
	ignore_term[703] = true;
	r = E.stop(spec(), sio());
	ok('stop: an engine that ignores TERM gets KILL', r.done === true && length(filter(signals, (s) => s[0] == 703 &&
		s[1] == 'KILL')) == 1, signals);
	// The same pid, another process (its start time changed): not signalled.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(704, { argv: [ D.binary, '-c', config_of(G1) ], start: 7000 });
	ignore_term[704] = true;
	let swap = sio({ kill: function(pid, sig) {
		push(signals, [ pid, sig ]);
		// Between TERM and KILL the pid is reused by an unrelated process.
		fake_proc(704, { exe: '/bin/other', argv: [ '/bin/other' ], start: 9000 });
		return true;
	} });
	r = E.stop(spec(), swap);
	ok('stop: a pid reused by another process before KILL is not signalled again', length(filter(signals,
		(s) => s[1] == 'KILL')) == 0 && r.done === true, [ r, signals ]);
	sh('rm -rf ' + PROC + '/704');
	// The pid taken by an unrelated process between the last look and the
	// signal: it is not signalled.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(710, { argv: [ D.binary, '-c', config_of(G1) ], start: 7100 });
	let swapped = false;
	r = E.stop(spec({ deadline_ms: 300 }), sio({ now: function() {
		if (clock >= 300 && !swapped) {
			swapped = true;
			fake_proc(710, { exe: '/bin/other', argv: [ '/bin/other' ], start: 9100 });
		}
		return clock;
	} }));
	ok('stop: a pid taken by another process just before the signal is not signalled', !length(filter(signals,
		(s) => s[0] == 710)) && stat(PROC + '/710') != null, [ r, signals ]);
	sh('rm -rf ' + PROC + '/710');
	// A process of another binary, or of another instance's configuration:
	// left alone.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(705, { exe: OTHER, argv: [ OTHER, '-c', config_of(G1) ], uid: 1000 });
	fake_proc(706, { argv: [ D.binary, '-c', TOP + '/pv_two/engine-' + G1 + '.toml' ] });
	r = E.stop(spec(), sio());
	ok('stop: a process of another user naming the configuration, and one of another instance, are left alone', r.done === true && !length(signals) &&
		stat(PROC + '/705') != null && stat(PROC + '/706') != null, signals);
	sh('rm -rf ' + PROC + '/705 ' + PROC + '/706');
	// The binary replaced while the engine runs: its exe reads "(deleted)".
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(707, { exe: BINARY + ' (deleted)', argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec(), sio());
	ok('stop: an engine whose binary was replaced is still found', stat(PROC + '/707') == null &&
		length(signals) == 1, signals);
	// procd still lists the instance: a stop debt, nothing deleted.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	procd_has = true;
	r = E.stop(spec(), sio());
	ok('stop: procd still listing the engine is a stop debt, and nothing is deleted', r.debt != null &&
		stat(config_of(G1)) != null, r);
	// An engine that survives KILL: a debt, and its file stays.
	reset_stop();
	fake_proc(708, { argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec(), sio({ kill: function(pid, sig) { push(signals, [ pid, sig ]); return true; } }));
	ok('stop: an engine that does not go is a stop debt, and its file stays', r.debt != null &&
		stat(config_of(G1)) != null, r);
	sh('rm -rf ' + PROC + '/708');
	// A failure to take it off the service: a debt.
	reset_stop();
	r = E.stop(spec(), sio({ drop_service: function() { return false; } }));
	ok('stop: a service set that fails is a stop debt', r.debt != null, r);
	// Teardown: every configuration of the instance goes; a disable or a
	// delete also removes the TUN, if it is the engine user's TUN burrow
	// owns.
	mkdir(W + '/sys');
	mkdir(W + '/sys/class');
	mkdir(W + '/sys/class/net');
	let tun = function(dev, owner) {
		sh('rm -rf ' + W + '/sys/class/net/' + dev);
		mkdir(W + '/sys/class/net/' + dev);
		writefile(W + '/sys/class/net/' + dev + '/tun_flags', '0x1801\n');
		writefile(W + '/sys/class/net/' + dev + '/owner', owner + '\n');
	};
	for (let c in [ [ 'clear', false ], [ 'disable', true ], [ 'delete', true ] ]) {
		reset_stop();
		E.write_config('pv_main', G1, PARTS.toml_text);
		E.write_config('pv_main', G2, 'g2\n');
		tun('pv_main', 427);
		r = E.stop(spec({ teardown: c[0], tun: { dev: 'pv_main', owned: true } }), sio());
		ok('stop, ' + c[0] + ': every configuration of the instance is deleted', r.done === true &&
			!length(glob(DIR + '/engine-*.toml')), glob(DIR + '/*'));
		ok('stop, ' + c[0] + ': the TUN is ' + (c[1] ? 'deleted' : 'kept'), length(deleted_tuns) == (c[1] ? 1 : 0),
			deleted_tuns);
	}
	for (let c in [ [ 'a TUN of another owner', () => tun('pv_main', 1000), true ],
	                [ 'a device that is not a TUN', () => { sh('rm -rf ' + W + '/sys/class/net/pv_main');
				mkdir(W + '/sys/class/net/pv_main'); }, true ],
	                [ 'a TUN the ownership record does not name', () => tun('pv_main', 427), false ] ]) {
		reset_stop();
		c[1]();
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: c[2] } }), sio());
		ok('stop, delete: ' + c[0] + ' is not deleted', r.done === true && !length(deleted_tuns), [ r, deleted_tuns ]);
	}
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	fake_proc(709, { argv: [ D.binary, '-c', config_of(G2) ] });
	r = E.stop(spec({ teardown: 'clear' }), sio());
	ok('stop, teardown: an engine of another generation of the instance is stopped too', stat(PROC + '/709') == null &&
		r.done === true, signals);
}

// ── what cannot be established is a debt ────────────────────────────────
// A stop deletes nothing through a run directory or instance directory
// that is not root's as ensure_dirs left it, and takes nothing /proc cannot
// tell about as gone.
{
	let keep_all = function(label, r, files) {
		ok(label + ': a stop debt', r.debt != null, r);
		ok(label + ': nothing is deleted', length(filter(files, (f) => lstat(f) == null)) == 0 && !length(deleted_tuns),
			[ files, deleted_tuns ]);
	};
	let tunf = function(flags, owner) {
		sh('rm -rf ' + W + '/sys/class/net/pv_main');
		mkdir(W + '/sys/class/net/pv_main');
		writefile(W + '/sys/class/net/pv_main/tun_flags', flags + '\n');
		writefile(W + '/sys/class/net/pv_main/owner', owner + '\n');
	};
	// A symlinked instance directory: the files behind it are not the
	// instance's.
	reset_stop();
	mkdir(W + '/foreign');
	let victim = W + '/foreign/engine-' + G1 + '.toml';
	writefile(victim, 'FOREIGN FILE\n');
	symlink(W + '/foreign', TOP + '/pv_foreign');
	let r = E.stop(spec({ iface: 'pv_foreign', teardown: 'delete' }), sio());
	keep_all('stop through a symlinked instance directory', r, [ victim ]);
	unlink(TOP + '/pv_foreign');
	// The instance directory not as ensure_dirs left it.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	chmod(DIR, 0o777);
	r = E.stop(spec({ teardown: 'clear' }), sio());
	keep_all('stop with the instance directory left 0777', r, [ config_of(G1) ]);
	chmod(DIR, 0o750);
	// A symlinked ancestor.
	reset_stop();
	sh('mv ' + W + '/base ' + W + '/real-base && ln -s real-base ' + W + '/base');
	r = E.stop(spec(), sio());
	keep_all('stop under a symlinked ancestor', r, [ W + '/real-base/burrow-tunnel/pv_main/engine-' + G1 + '.toml' ]);
	sh('rm ' + W + '/base && mv ' + W + '/real-base ' + W + '/base');
	// A probe that is not a yes or a no.
	reset_stop();
	r = E.stop(spec({ probe: '../engine-' + G1 + '.toml' }), sio());
	keep_all('stop with a probe that is not true or false', r, [ config_of(G1) ]);
	// A teardown that is none of clear, disable or delete.
	reset_stop();
	E.write_config('pv_main', G2, 'g2\n');
	r = E.stop(spec({ teardown: 'purge' }), sio());
	keep_all('stop with an unknown teardown', r, [ config_of(G1), config_of(G2) ]);
	unlink(config_of(G2));
	reset_stop();
	E.write_config('pv_main', G2, 'g2\n');
	r = E.stop(spec({ keep_file: true, teardown: 'clear' }), sio());
	keep_all('stop, keep_file with a teardown', r, [ config_of(G1), config_of(G2) ]);
	unlink(config_of(G2));
	reset_stop();
	r = E.stop(spec({ keep_file: 'yes' }), sio());
	keep_all('stop, keep_file that is not true or false', r, [ config_of(G1) ]);
	// An instance directory that is not there: nothing to delete, done.
	reset_stop();
	r = E.stop(spec({ iface: 'pv_none' }), sio());
	ok('stop of an instance whose directory is not there: done', r.done === true, r);

	// /proc that cannot be listed.
	reset_stop();
	tunf('0x1801', 427);
	chmod(PROC, 0);
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
	chmod(PROC, 0o755);
	keep_all('stop when /proc cannot be listed', r, [ config_of(G1) ]);
	// A process whose command line, binary or start time cannot be read.
	for (let c in [ [ 'command line', (d) => chmod(d + '/cmdline', 0) ],
	                [ 'status', (d) => chmod(d + '/status', 0) ],
	                [ 'start time', (d) => chmod(d + '/stat', 0) ] ]) {
		reset_stop();
		fake_proc(801, { argv: [ D.binary, '-c', config_of(G1) ] });
		c[1](PROC + '/801');
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true }, deadline_ms: 200 }), sio());
		keep_all('stop when a process\'s ' + c[0] + ' cannot be read', r, [ config_of(G1) ]);
		ok('stop when a process\'s ' + c[0] + ' cannot be read: it is not signalled', !length(signals), signals);
		sh('chmod -R u+rwX ' + PROC + '/801; rm -rf ' + PROC + '/801');
	}
	// The boot or the start time unreadable at the signal: no signal.
	reset_stop();
	fake_proc(802, { argv: [ D.binary, '-c', config_of(G1) ] });
	chmod(PROC + '/sys/kernel/random/boot_id', 0);
	r = E.stop(spec({ deadline_ms: 200 }), sio());
	chmod(PROC + '/sys/kernel/random/boot_id', 0o644);
	ok('stop when the boot cannot be read: no signal, a stop debt, the file kept', r.debt != null && !length(signals) &&
		lstat(config_of(G1)) != null, [ r, signals ]);
	reset_stop();
	let flip = false;
	r = E.stop(spec({ deadline_ms: 200 }), sio({ now: function() {
		if (clock >= 200 && !flip) {
			flip = true;
			chmod(PROC + '/802/stat', 0);
		}
		return clock;
	} }));
	ok('stop when the start time cannot be read just before the signal: no signal, a stop debt', r.debt != null &&
		!length(signals) && lstat(config_of(G1)) != null, [ r, signals ]);
	sh('chmod -R u+rwX ' + PROC + '/802; rm -rf ' + PROC + '/802');
	// A process that has really exited (its /proc directory gone) is gone.
	reset_stop();
	fake_proc(803, { argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec({ deadline_ms: 300 }), sio({ sleep: function(ms) { clock += ms; sh('rm -rf ' + PROC + '/803'); } }));
	ok('stop when the process has exited (its /proc directory gone): done, its file deleted', r.done === true &&
		lstat(config_of(G1)) == null, r);
	E.write_config('pv_main', G1, PARTS.toml_text);
	// A process of another program whose binary cannot be read is still
	// told apart by its command line.
	reset_stop();
	fake_proc(804, { exe: OTHER, argv: [ OTHER, '--x' ] });
	unlink(PROC + '/804/exe');
	r = E.stop(spec(), sio());
	ok('stop: an unrelated process whose binary cannot be read does not block it', r.done === true, r);
	sh('rm -rf ' + PROC + '/804');
	E.write_config('pv_main', G1, PARTS.toml_text);

	// Which devices are the engine user's TUN: the core's own shape (burrow.tun
	// state): a TUN, not a TAP, persistent, single-queue, the engine user's.
	for (let c in [ [ 'a persistent TUN (0x1801)', '0x1801', 427, true ],
	                [ 'a TUN that is not persistent (0x1001)', '0x1001', 427, false ],
	                [ 'a TUN without flags beyond IFF_TUN', '0x0001', 427, false ],
	                [ 'a multi-queue TUN (0x1901)', '0x1901', 427, false ],
	                [ 'a TAP (0x1002)', '0x1002', 427, false ], [ 'both TUN and TAP bits', '0x0003', 427, false ],
	                [ 'a TUN of another owner', '0x1801', 1000, false ], [ 'a TUN owned by 4270', '0x1801', 4270, false ],
	                [ 'a TUN of no owner (-1)', '0x1801', -1, false ],
	                [ 'malformed flags', 'tun', 427, 'debt' ], [ 'empty flags', '', 427, 'debt' ],
	                [ 'flags that only read as hex after two characters', 'zz1801', 427, 'debt' ],
	                [ 'an owner that is not a number', '0x1801', 'burrowtun', 'debt' ] ]) {
		reset_stop();
		tunf(c[1], c[2]);
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
		if (c[3] == 'debt')
			ok('stop, delete: ' + c[0] + ': a stop debt, the device kept', r.debt != null && !length(deleted_tuns),
				[ r, deleted_tuns ]);
		else
			ok('stop, delete: ' + c[0] + ' is ' + (c[3] ? '' : 'not ') + 'deleted', r.done === true &&
				length(deleted_tuns) == (c[3] ? 1 : 0), [ r, deleted_tuns ]);
		E.write_config('pv_main', G1, PARTS.toml_text);
	}
	E.write_config('pv_main', G1, PARTS.toml_text);
}

// ── the binary by what it is, io answers read strictly ──────────────────
{
	let keep_all = function(label, r, files) {
		ok(label + ': a stop debt', r.debt != null, r);
		ok(label + ': nothing is deleted', length(filter(files, (f) => lstat(f) == null)) == 0 && !length(deleted_tuns),
			[ files, deleted_tuns ]);
	};
	let tunf = function(flags, owner) {
		sh('rm -rf ' + W + '/sys/class/net/pv_main');
		mkdir(W + '/sys/class/net/pv_main');
		if (flags != null)
			writefile(W + '/sys/class/net/pv_main/tun_flags', flags + '\n');
		writefile(W + '/sys/class/net/pv_main/owner', owner + '\n');
	};
	let r;
	// The binary installed under a symlinked directory: the kernel reports
	// the resolved path, and the engine is still found.
	sh('mkdir -p ' + W + '/store/trusttunnel_client && cp ' + BINARY + ' ' + W + '/store/trusttunnel_client/ && ln -sfn ' +
		W + '/store ' + W + '/optlink');
	let via = W + '/optlink/trusttunnel_client/trusttunnel_client';
	reset_stop();
	tunf('0x1801', 427);
	fake_proc(901, { exe: W + '/store/trusttunnel_client/trusttunnel_client', argv: [ via, '-c', config_of(G1) ] });
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
	ok('stop: an engine whose binary sits under a symlinked directory is found and stopped', r.done === true &&
		length(filter(signals, (x) => x[0] == 901)) == 1 && lstat(PROC + '/901') == null, [ r, signals ]);
	E.write_config('pv_main', G1, PARTS.toml_text);
	// The engine user's process naming the configuration is the engine,
	// whatever its binary: one that reads as no file, one renamed aside
	// while it runs.
	for (let c in [ [ 'a binary that reads as no file', W + '/nowhere/trusttunnel_client' ],
	                [ 'a binary renamed aside', BINARY + '.old' ] ]) {
		reset_stop();
		tunf('0x1801', 427);
		fake_proc(902, { exe: c[1], argv: [ D.binary, '-c', config_of(G1) ] });
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true }, deadline_ms: 200 }), sio());
		ok('stop: the engine user\'s process naming the configuration, with ' + c[0] + ', is the engine: stopped',
			r.done === true && length(filter(signals, (x) => x[0] == 902)) == 1 && lstat(PROC + '/902') == null,
			[ r, signals ]);
		E.write_config('pv_main', G1, PARTS.toml_text);
	}
	// A process naming the configuration whose uids are not both the
	// engine user's, or cannot be read: not taken as gone, not signalled.
	for (let c in [ [ 'real uid the engine user\'s, effective root', { uid: [ 427, 0, 427, 427 ] } ],
	                [ 'effective uid the engine user\'s, real another', { uid: [ 1000, 427, 427, 427 ] } ],
	                [ 'no Uid line', { uidline: false } ] ]) {
		reset_stop();
		tunf('0x1801', 427);
		fake_proc(907, { argv: [ D.binary, '-c', config_of(G1) ], ...c[1] });
		if (c[1].uidline === false)
			writefile(PROC + '/907/status', 'Name:\tx\nGid:\t427\t427\t427\t427\n');
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true }, deadline_ms: 200 }), sio());
		keep_all('stop when a process naming the configuration has ' + c[0], r, [ config_of(G1) ]);
		ok('stop when a process naming the configuration has ' + c[0] + ': not signalled', !length(signals), signals);
		sh('rm -rf ' + PROC + '/907');
	}
	// A configuration-like name that is not one of the instance's.
	reset_stop();
	fake_proc(908, { argv: [ D.binary, '-c', DIR + '/engine-x.toml' ] });
	r = E.stop(spec({ teardown: 'clear' }), sio());
	ok('stop, teardown: a process naming no configuration of the instance is left alone', r.done === true &&
		!length(signals), [ r, signals ]);
	sh('rm -rf ' + PROC + '/908');
	E.write_config('pv_main', G1, PARTS.toml_text);

	// Each io answer, read strictly.
	for (let c in [
		[ 'procd could not be asked (null)', { procd_lists: () => null } ],
		[ 'procd answered nothing usable (0)', { procd_lists: () => 0 } ],
		[ 'procd answered nothing usable (an empty string)', { procd_lists: () => '' } ],
		[ 'procd still lists the engine', { procd_lists: () => true } ],
		[ 'the ownership record could not be marked (false)', { mark_stopping: () => false } ],
		[ 'the ownership record answer is not true (1)', { mark_stopping: () => 1 } ],
		[ 'the service drop answer is not true (null)', { drop_service: () => null } ],
		[ 'the clock does not answer', { now: () => null } ]
	]) {
		reset_stop();
		fake_proc(903, { argv: [ D.binary, '-c', config_of(G1) ] });
		r = E.stop(spec({ deadline_ms: 200 }), sio(c[1]));
		keep_all('stop when ' + c[0], r, [ config_of(G1) ]);
		ok('stop when ' + c[0] + ': nothing is signalled', !length(signals) && lstat(PROC + '/903') != null, signals);
		sh('rm -rf ' + PROC + '/903');
	}
	// procd drops an instance only once its process has exited: a listing
	// that lags the service change is waited for, within a bound.
	{
		let asked = 0;
		let late = function(n) {
			return function() { asked++; return asked <= n; };
		};
		reset_stop();
		r = E.stop(spec({ deadline_ms: 200 }), sio({ procd_lists: late(3) }));
		ok('stop: procd still lists the engine for three looks, then not: stopped, not a debt',
			r.done === true && asked == 4 && clock == 3 * E.LISTING_STEP_MS, [ r, asked, clock ]);
		reset_stop();
		asked = 0;
		r = E.stop(spec({ deadline_ms: 200 }), sio({ procd_lists: function() { asked++; return (asked <= 2) ? null : false; } }));
		ok('stop: procd does not answer twice, then answers without the engine: stopped',
			r.done === true && asked == 3, [ r, asked ]);
		reset_stop();
		asked = 0;
		fake_proc(905, { argv: [ D.binary, '-c', config_of(G1) ] });
		r = E.stop(spec({ deadline_ms: 200 }), sio({ procd_lists: function() { asked++; return true; } }));
		ok('stop: procd lists it past the bound: a debt, said as before, nothing signalled',
			r.debt == 'procd did not answer that it no longer lists the engine' && !length(signals) &&
			lstat(PROC + '/905') != null, [ r, signals ]);
		ok('and the wait is bounded by the clock: LISTING_WAIT_MS, no more',
			clock >= E.LISTING_WAIT_MS && clock <= E.LISTING_WAIT_MS + E.LISTING_STEP_MS &&
			asked == int(E.LISTING_WAIT_MS / E.LISTING_STEP_MS) + 1, [ clock, asked ]);
		ok('a bound that outlasts procd\'s own term timeout and the KILL after it',
			E.LISTING_WAIT_MS > E.TERM_TIMEOUT * 1000);
		reset_stop();
		asked = 0;
		r = E.stop(spec({ deadline_ms: 200 }), sio({ procd_lists: function() { asked++; return true; },
			now: () => 7, sleep: function(ms) {} }));
		ok('a clock that stands still while procd lists it: a debt, after a bounded number of looks',
			r.debt != null && asked <= int(E.LISTING_WAIT_MS / E.LISTING_STEP_MS) + 3, [ r, asked ]);
		reset_stop();
		asked = 0;
		r = E.stop(spec({ deadline_ms: 200 }), sio({ procd_lists: function() { asked++; return true; },
			now: function() { return (asked > 1) ? null : clock; } }));
		ok('a clock that stops answering while procd lists it: a debt, and procd is not asked again',
			r.debt == 'the clock did not answer' && asked == 2, [ r, asked ]);
		sh('rm -rf ' + PROC + '/905');
	}
	reset_stop();
	tunf('0x1801', 427);
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio({ delete_tun: () => 1 }));
	ok('stop when the TUN deletion answer is not true: a stop debt', r.debt != null, r);
	E.write_config('pv_main', G1, PARTS.toml_text);

	// Another boot at the signal: no signal.
	reset_stop();
	fake_proc(904, { argv: [ D.binary, '-c', config_of(G1) ] });
	let flipped = false;
	r = E.stop(spec({ deadline_ms: 200 }), sio({ now: function() {
		if (clock >= 200 && !flipped) {
			flipped = true;
			writefile(PROC + '/sys/kernel/random/boot_id', 'b0071d00-0000-4000-8000-000000000002\n');
		}
		return clock;
	} }));
	writefile(PROC + '/sys/kernel/random/boot_id', 'b0071d00-0000-4000-8000-000000000001\n');
	ok('stop when the boot is another at the signal: no signal, a stop debt', r.debt != null && !length(signals),
		[ r, signals ]);
	sh('rm -rf ' + PROC + '/904');
	// /proc listed, but a process directory cannot be looked at (its lstat
	// fails otherwise than with "no such file"): not gone.
	reset_stop();
	fake_proc(905, { argv: [ D.binary, '-c', config_of(G1) ] });
	chmod(PROC, 0o644);
	r = E.stop(spec({ deadline_ms: 200 }), sio());
	chmod(PROC, 0o755);
	keep_all('stop when a process directory cannot be looked at', r, [ config_of(G1) ]);
	sh('rm -rf ' + PROC + '/905');

	// The run directory itself not as only root could write it.
	reset_stop();
	chmod(TOP, 0o777);
	r = E.stop(spec({ teardown: 'clear' }), sio());
	chmod(TOP, 0o710);
	keep_all('stop with the run directory left 0777', r, [ config_of(G1) ]);
	E.write_config('pv_main', G1, PARTS.toml_text);

	// The probe file goes with the generation, and only when asked.
	reset_stop();
	writefile(DIR + '/probe.json', '{}');
	r = E.stop(spec(), sio());
	ok('stop without probe: the probe file stays', r.done === true && lstat(DIR + '/probe.json') != null, r);
	E.write_config('pv_main', G1, PARTS.toml_text);
	r = E.stop(spec({ probe: true }), sio());
	ok('stop with probe: the probe file is deleted', r.done === true && lstat(DIR + '/probe.json') == null, r);
	E.write_config('pv_main', G1, PARTS.toml_text);
	// A teardown takes the writer's temporary files too; a generation's
	// stop leaves the other files.
	reset_stop();
	writefile(DIR + '/.engine-' + G2 + '.tmp', PARTS.toml_text);
	writefile(DIR + '/notes', 'x');
	r = E.stop(spec(), sio());
	ok('stop of a generation: a temporary file of the writer stays', r.done === true &&
		lstat(DIR + '/.engine-' + G2 + '.tmp') != null, r);
	E.write_config('pv_main', G1, PARTS.toml_text);
	r = E.stop(spec({ teardown: 'clear' }), sio());
	ok('stop, teardown: the writer\'s temporary file (with the credentials) is deleted', r.done === true &&
		lstat(DIR + '/.engine-' + G2 + '.tmp') == null && lstat(DIR + '/notes') != null, [ r, glob(DIR + '/*', DIR + '/.*') ]);
	unlink(DIR + '/notes');
	E.write_config('pv_main', G1, PARTS.toml_text);

	// What a stop is given.
	for (let c in [
		[ 'a teardown with a generation that is not one', { teardown: 'clear', gen: '../../x' } ],
		[ 'a deadline of 0', { deadline_ms: 0 } ], [ 'a negative deadline', { deadline_ms: -5 } ],
		[ 'a deadline that is not an integer', { deadline_ms: 1.5 } ], [ 'a deadline as a string', { deadline_ms: '300' } ],
		[ 'a tun whose owned is not a boolean', { teardown: 'delete', tun: { dev: 'pv_main', owned: 1 } } ],
		[ 'a tun that is not an interface name', { teardown: 'delete', tun: { dev: '../x', owned: true } } ],
		[ 'a tun that is not an object', { teardown: 'delete', tun: 'pv_main' } ]
	]) {
		reset_stop();
		r = E.stop(spec(c[1]), sio());
		keep_all('stop with ' + c[0], r, [ config_of(G1) ]);
		ok('stop with ' + c[0] + ': nothing was asked of procd', !length(steps), steps);
	}

	// The TUN the ownership record names: deleted only when it is the
	// engine user's, left when it is positively another's, a debt when it
	// cannot be told.
	for (let c in [
		[ 'tun_flags cannot be read', () => { tunf('0x1801', 427); chmod(W + '/sys/class/net/pv_main/tun_flags', 0); }, 'debt' ],
		[ 'owner cannot be read', () => { tunf('0x1801', 427); chmod(W + '/sys/class/net/pv_main/owner', 0); }, 'debt' ],
		[ 'the engine user gone from passwd', () => { tunf('0x1801', 427);
			writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n'); }, 'debt' ],
		[ 'a device that is not a TUN (no tun_flags)', () => tunf(null, 427), 'kept' ],
		[ 'no such device', () => sh('rm -rf ' + W + '/sys/class/net/pv_main'), 'kept' ]
	]) {
		reset_stop();
		c[1]();
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
		if (c[2] == 'debt')
			ok('stop, delete, ' + c[0] + ': a stop debt, the device kept', r.debt != null && !length(deleted_tuns),
				[ r, deleted_tuns ]);
		else
			ok('stop, delete, ' + c[0] + ': done, nothing deleted', r.done === true && !length(deleted_tuns), [ r, deleted_tuns ]);
		sh('chmod -R u+rwX ' + W + '/sys/class/net');
		writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
			sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) + 'nobody:x:65534:65534::/:/bin/false\n');
		E.write_config('pv_main', G1, PARTS.toml_text);
	}

	// After a start: capabilities and supplementary groups.
	let want = { uid: 427, gid: MYGID };
	for (let c in [
		[ 'no supplementary group', { groups: '' }, true ],
		[ 'capabilities', { capeff: '0000000000003000' }, false ],
		[ 'every capability', { capeff: '000001ffffffffff' }, false ],
		[ 'no CapEff line', { capeff: false }, false ],
		[ 'a CapEff that cannot be read', { capeff: 'zz' }, false ],
		[ 'root\'s group among its groups', { groups: sprintf('%d 0', MYGID) }, false ],
		[ 'no Groups line', { groups: false }, false ]
	]) {
		fake_proc(906, c[1]);
		let v = E.post_start(906, want);
		ok('post-start, ' + c[0] + ': ' + (c[2] ? 'passes' : 'refused'), (v == null) == c[2], v);
	}
	fake_proc(906, { uid: 0, gid: 0, groups: '' });
	ok('post-start: a root process checked against root is refused', E.post_start(906, { uid: 0, gid: 0 }) != null);
	ok('post-start: a check against ids that are not numbers is refused', E.post_start(906, { uid: '427', gid: MYGID }) != null);
	sh('rm -rf ' + PROC + '/906');

	// Only the engine user runs an engine, with the group of its run
	// directory.
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) + sprintf('helper:x:429:%d::/:/bin/false\n', MYGID));
	ok('the payload refuses an engine for another user, even one of the engine group', E.service_payload([ { name: 'pv_main',
		argv: [ BINARY ], env: {}, user: 'helper' } ]) == null);
	ok('preflight refuses another user of the engine group', E.preflight('helper').why != null);
	writefile(W + '/root/etc/passwd', 'burrowtun:x:427:100::/:/bin/false\n');
	let p = E.preflight('burrowtun');
	ok('preflight: a primary group other than the run directory\'s group is refused, and says so', p.why != null &&
		index(p.why, 'primary group') >= 0, p);
	writefile(W + '/root/etc/passwd', 'burrowtun:x:427:0::/:/bin/false\n');
	ok('preflight: the engine user in root\'s group is refused', E.preflight('burrowtun').why != null);
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) + 'nobody:x:65534:65534::/:/bin/false\n');
	ok('and the engine user passes again', E.preflight('burrowtun').why == null);
}

// ── writes that land, listings that end, clocks that stand ──────────────
{
	let tunf = function(flags, owner) {
		sh('rm -rf ' + W + '/sys/class/net/pv_main');
		mkdir(W + '/sys/class/net/pv_main');
		writefile(W + '/sys/class/net/pv_main/tun_flags', flags + '\n');
		writefile(W + '/sys/class/net/pv_main/owner', owner + '\n');
	};
	let r;
	// A write that never reaches the file: the writer may not grow any file
	// (ulimit -f 0, SIGXFSZ ignored), so stdio takes the text and the flush
	// at close fails. Nothing may be left under either name, and the same
	// generation is written once there is room.
	let g9 = E.sha256('a configuration that does not land');
	let text9 = 'a configuration of sixty-nine bytes, the credentials among them';
	writefile(W + '/unflushed.uc', 'const E = require("burrow.engine");\nE.io.root_uid = int(me);\n' +
		'E.io.chown = function(p, u, g) { return true; };\nprintf("%J", E.write_config("pv_main", g9, text));\n');
	let out = sh('sh -c \'trap "" XFSZ; ulimit -f 0; exec "$@"\' sh ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') +
		' -D me=' + ME + ' -D g9=' + g9 + ' -D text="' + text9 + '" -S ' + W + '/unflushed.uc 2>&1');
	let wr = null;
	try { wr = json(out); } catch (e) { wr = null; }
	ok('a write that does not reach the file is refused', wr != null && wr.why != null, out);
	ok('and nothing is left under the generation\'s name or the temporary one', lstat(config_of(g9)) == null &&
		!length(glob(DIR + '/.engine-' + g9 + '*')), glob(DIR + '/*', DIR + '/.*'));
	r = E.write_config('pv_main', g9, text9);
	ok('the same generation is written once there is room', r.path == config_of(g9) && readfile(config_of(g9)) == text9, r);
	unlink(config_of(g9));

	// /proc that opens but cannot be read to its end. /proc/<pid>/net of a
	// zombie is such a directory: opendir succeeds, the first read fails.
	// The zombie's parent becomes `tail` before the child exits (a shell
	// would reap it); /bin/sleep, as the suite's PATH makes sleep instant.
	writefile(W + '/zombie.sh', 'echo $$ > "$1/zparent"\n' +
		'(while [ "$(cat /proc/$$/comm 2>/dev/null)" != tail ]; do :; done) &\n' +
		'echo $! > "$1/zpid"\nexec tail -f /dev/null\n');
	system('sh ' + W + '/zombie.sh ' + W + ' >/dev/null 2>&1 &');
	let zpid = null, zstate = null;
	for (let i = 0; i < 100 && zstate != 'Z'; i++) {
		system('/bin/sleep 0.1');
		zpid = trim(readfile(W + '/zpid') || '');
		zstate = (zpid != '') ? split(readfile('/proc/' + zpid + '/stat') || '', ' ')[2] : null;
	}
	let zls = trim(sh('ls /proc/' + zpid + '/net 2>&1 >/dev/null; echo " (ls rc=$?)"'));
	ok('a directory that opens and fails to list is at hand', zstate == 'Z' && index(zls, 'rc=0') < 0, [ zpid, zstate, zls ]);
	reset_stop();
	tunf('0x1801', 427);
	sh('mv ' + PROC + ' ' + PROC + '.real && ln -s /proc/' + zpid + '/net ' + PROC);
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true }, deadline_ms: 200 }), sio());
	let still = split(readfile('/proc/' + zpid + '/stat') || '', ' ')[2];
	sh('rm ' + PROC + ' && mv ' + PROC + '.real ' + PROC);
	system('kill $(cat ' + W + '/zparent) 2>/dev/null');
	ok('stop when /proc opens but cannot be read to its end: a stop debt, nothing deleted', still == 'Z' && r.debt != null &&
		lstat(config_of(G1)) != null && !length(deleted_tuns), [ r, deleted_tuns, still ]);
	E.write_config('pv_main', G1, PARTS.toml_text);

	// A clock that answers the same integer for ever: the stop still ends,
	// with a debt.
	reset_stop();
	fake_proc(912, { argv: [ D.binary, '-c', config_of(G1) ] });
	let sleeps = 0;
	try {
		r = E.stop(spec({ deadline_ms: 200 }), sio({ now: () => 0, kill: (pid, sig) => true, sleep: function(ms) {
			if (++sleeps > 1000)
				die('still waiting');
		} }));
	} catch (e) {
		r = { hung: sleeps };
	}
	ok('stop with a clock that stands still: it ends, with a stop debt and the file kept', r.debt != null &&
		lstat(config_of(G1)) != null, r);
	sh('rm -rf ' + PROC + '/912');

	// The engine user defined as root: no TUN of root's is taken as ours.
	reset_stop();
	tunf('0x1801', 0);
	writefile(W + '/root/etc/passwd', sprintf('burrowtun:x:0:%d::/:/bin/false\n', MYGID));
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) + 'nobody:x:65534:65534::/:/bin/false\n');
	ok('stop with the engine user defined as root: a stop debt, root\'s TUN kept', r.debt != null && !length(deleted_tuns),
		[ r, deleted_tuns ]);
	E.write_config('pv_main', G1, PARTS.toml_text);

	// Permitted capabilities count as well as effective ones.
	let want = { uid: 427, gid: MYGID };
	for (let c in [ [ 'permitted capabilities, none effective', { capprm: '0000000000003000' } ],
	                [ 'no CapPrm line', { capprm: false } ] ]) {
		fake_proc(909, c[1]);
		ok('post-start, ' + c[0] + ': refused', E.post_start(909, want) != null);
	}
	sh('rm -rf ' + PROC + '/909');
}

// ── which command lines name a configuration, and in what order ─────────
{
	let tunf = function(flags, owner) {
		sh('rm -rf ' + W + '/sys/class/net/pv_main');
		mkdir(W + '/sys/class/net/pv_main');
		writefile(W + '/sys/class/net/pv_main/tun_flags', flags + '\n');
		writefile(W + '/sys/class/net/pv_main/owner', owner + '\n');
	};
	let r;
	// Root naming the configuration (an engine procd started as root, or
	// root reading the file): never signalled, never done while it lives.
	reset_stop();
	E.write_config('pv_main', G1, PARTS.toml_text);
	tunf('0x1801', 427);
	fake_proc(921, { uid: 0, gid: 0, argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true }, deadline_ms: 200 }), sio());
	ok('stop when a root process names the configuration: a stop debt while it lives, nothing deleted', r.debt != null &&
		lstat(config_of(G1)) != null && !length(deleted_tuns), [ r, deleted_tuns ]);
	ok('and it is not signalled', !length(signals), signals);
	sh('rm -rf ' + PROC + '/921');

	// How a command line names a configuration: an argument that is exactly
	// the path. One process of the engine user per shape, for the stop of a
	// generation and for a teardown.
	let P = config_of(G1);
	let up = join('', map(split(G1, ''), (c) => uc(c)));
	let shapes = [
		[ 'the path as one argument (the engine)', [ D.binary, '-c', P ], true, true ],
		[ 'the path as argv[0]', [ P ], true, true ],
		[ '--config=<path>', [ D.binary, '--config=' + P ], false, false ],
		[ '<path>.bak', [ D.binary, '-c', P + '.bak' ], false, false ],
		[ 'x<path>', [ D.binary, '-c', 'x' + P ], false, false ],
		[ 'the path spelled with /./', [ D.binary, '-c', DIR + '/./engine-' + G1 + '.toml' ], false, false ],
		[ 'the path spelled with //', [ D.binary, '-c', DIR + '//engine-' + G1 + '.toml' ], false, false ],
		[ 'the path, a newline and more', [ D.binary, '-c', P + '\nx' ], false, false ],
		[ 'upper-case hex', [ D.binary, '-c', DIR + '/engine-' + up + '.toml' ], false, false ],
		[ '63 hex digits', [ D.binary, '-c', DIR + '/engine-' + substr(G1, 1) + '.toml' ], false, false ],
		[ 'another generation of the instance', [ D.binary, '-c', config_of(G2) ], false, true ],
		[ 'another instance\'s configuration', [ D.binary, '-c', TOP + '/pv_two/engine-' + G1 + '.toml' ], false, false ],
		[ 'an instance whose name begins the same', [ D.binary, '-c', TOP + '/pv_main2/engine-' + G1 + '.toml' ], false, false ]
	];
	for (let mode in [ null, 'clear' ]) {
		let wrong = [];
		for (let i = 0; i < length(shapes); i++) {
			let x = shapes[i];
			reset_stop();
			E.write_config('pv_main', G1, PARTS.toml_text);
			fake_proc(930 + i, { argv: x[1] });
			r = E.stop(spec({ teardown: mode, deadline_ms: 200 }), sio());
			let hit = length(filter(signals, (y) => y[0] == 930 + i)) > 0;
			if (hit != x[(mode == null) ? 2 : 3])
				push(wrong, x[0] + (hit ? ': signalled' : ': left alone'));
			sh('rm -rf ' + PROC + '/' + (930 + i));
		}
		ok(((mode == null) ? 'stop of a generation' : 'teardown') +
			': only an argument that is exactly a configuration of the instance names it', !length(wrong), wrong);
	}
	E.write_config('pv_main', G1, PARTS.toml_text);

	// A generation followed by a newline and more is no generation, and a
	// teardown leaves nothing behind.
	let gnl = G1 + '\nx';
	reset_stop();
	let wnl = E.write_config('pv_main', gnl, 'a configuration, the credentials among them\n');
	let rt = E.stop(spec({ gen: null, teardown: 'clear' }), sio());
	let left = filter(glob(DIR + '/*', DIR + '/.*'), (f) => !match(f, /\/\.\.?$/));
	r = E.stop(spec({ gen: gnl }), sio());
	ok('a generation followed by a newline and more is refused by write_config and by stop', wnl.why != null &&
		r.debt != null, [ wnl, r ]);
	ok('and a teardown leaves no configuration behind', rt.done === true && !length(left), left);
	for (let f in left)
		unlink(f);
	E.write_config('pv_main', G1, PARTS.toml_text);
	// A name in the instance's directory with a line break is no
	// configuration of it: a teardown leaves it.
	reset_stop();
	let odd = DIR + '/engine-' + G1 + '.toml\nkept';
	writefile(odd, 'not a configuration\n');
	rt = E.stop(spec({ gen: null, teardown: 'clear' }), sio());
	ok('a teardown leaves a name with a line break alone', rt.done === true && lstat(odd) != null, [ rt, glob(DIR + '/*') ]);
	unlink(odd);
	E.write_config('pv_main', G1, PARTS.toml_text);
	// A TUN owner or flags with a line break are not read as a number.
	for (let c in [ [ 'an owner with a line break', '0x1801', '427\n5' ], [ 'flags with a line break', '0x1801\n0x1002', 427 ] ]) {
		reset_stop();
		tunf(c[1], c[2]);
		r = E.stop(spec({ teardown: 'delete', tun: { dev: 'pv_main', owned: true } }), sio());
		ok('stop, delete: ' + c[0] + ': a stop debt, the device kept', r.debt != null && !length(deleted_tuns), [ r, deleted_tuns ]);
		E.write_config('pv_main', G1, PARTS.toml_text);
	}

	// The engine user gone from passwd: the engine still goes off the
	// service first (that needs no uid), then the stop is a debt, before any
	// look at /proc or deletion.
	reset_stop();
	fake_proc(950, { argv: [ D.binary, '-c', config_of(G1) ] });
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
	r = E.stop(spec({ deadline_ms: 200 }), sio());
	writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		sprintf('burrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID) + 'nobody:x:65534:65534::/:/bin/false\n');
	ok('stop without the engine user: taken off the service, then a stop debt, nothing signalled or deleted',
		r.debt != null && steps[0] == 'stopping' && steps[1] == 'dropped' && !length(signals) &&
		lstat(config_of(G1)) != null, [ r, steps, signals ]);
	sh('rm -rf ' + PROC + '/950');

	// A sleep that returns at once under a clock that runs: the full deadline
	// and grace still hold.
	reset_stop();
	fake_proc(951, { argv: [ D.binary, '-c', config_of(G1) ] });
	let t = 0, at = {};
	r = E.stop(spec({ deadline_ms: 3000 }), sio({ now: () => t++, sleep: (ms) => null, kill: function(pid, sig) {
		at[sig] = t;
		if (sig == 'KILL')
			sh('rm -rf ' + PROC + '/' + pid);
		return true;
	} }));
	ok('a sleep that returns at once under a running clock: TERM after the deadline, KILL after the grace',
		r.done === true && at.TERM >= 3000 && at.KILL - at.TERM >= 2000, [ at, r ]);
	sh('rm -rf ' + PROC + '/951');
	E.write_config('pv_main', G1, PARTS.toml_text);
}

// ── clocks that are not monotonic ───────────────────────────────────────
{
	let r, n = 0, sleeps = 0;
	E.write_config('pv_main', G1, PARTS.toml_text);
	// Back and forth (5, 4, 5, …): it cannot hold the stop. The test ends
	// it after 20000 readings by answering null.
	reset_stop();
	fake_proc(961, { argv: [ D.binary, '-c', config_of(G1) ] });
	r = E.stop(spec({ deadline_ms: 3000 }), sio({ now: function() {
		n++;
		return (n > 20000) ? null : 4 + (n % 2);
	}, sleep: function(ms) { sleeps++; return null; } }));
	ok('a clock that goes back and forth cannot hold the stop', n <= 20000, [ n, sleeps, r ]);
	sh('rm -rf ' + PROC + '/961');
	E.write_config('pv_main', G1, PARTS.toml_text);
	// Set back by an hour once: the wait is not lengthened.
	reset_stop();
	fake_proc(962, { argv: [ D.binary, '-c', config_of(G1) ] });
	let t = 1000000000, back = false, gave_up = false, at = {};
	sleeps = 0;
	r = E.stop(spec({ deadline_ms: 3000 }), sio({ now: () => gave_up ? null : t, sleep: function(ms) {
		sleeps++;
		t += 100;
		if (sleeps == 5 && !back) {
			back = true;
			t -= 3600000;
		}
		if (sleeps >= 5000)
			gave_up = true;
		return null;
	}, kill: function(pid, sig) {
		at[sig] = sleeps;
		if (sig == 'KILL')
			sh('rm -rf ' + PROC + '/' + pid);
		return true;
	} }));
	ok('a clock set back once does not lengthen the wait', at.TERM != null && at.TERM <= 40, [ at, sleeps ]);
	sh('rm -rf ' + PROC + '/962');
	E.write_config('pv_main', G1, PARTS.toml_text);
	// Forward once, then standing still: it cannot hold the stop.
	reset_stop();
	fake_proc(965, { argv: [ D.binary, '-c', config_of(G1) ] });
	n = 0;
	r = E.stop(spec({ deadline_ms: 3000 }), sio({ now: function() {
		n++;
		return (n > 20000) ? null : ((n == 1) ? 0 : 50);
	}, sleep: (x) => null }));
	ok('a clock that advances once and then stands still cannot hold the stop', n <= 20000, [ n, r ]);
	sh('rm -rf ' + PROC + '/965');
	E.write_config('pv_main', G1, PARTS.toml_text);
}

// ── who calls the engine runtime ─────────────────────────────────────────
// The publisher (which starts and stops engines) and the reconcile (which
// writes their configurations) only; each acts on process instances alone.
// The liveness probe, the status and the recovery read it: identities,
// names, paths and the state of the instance's directory, nothing that
// makes, starts or stops anything (the recovery signals the engine's
// process itself, and leaves starting and stopping to procd and the
// publisher). The core's TUN module asks only whether the engine user
// passes its check (preflight), to make the TUNs at boot with its uid. The
// relay of a WireGuard instance is no engine: it only shares the checks of a
// process and of a user, and may use nothing of an engine's.
{
	let lib = sourcepath(0, true) + '/../files';
	let hits = trim(sh('grep -rlE "burrow\\.engine|burrow/engine" ' + lib + ' | grep -v "/usr/share/ucode/burrow/engine\\.uc$" | ' +
		'grep -v "/usr/share/ucode/burrow/engine/" | grep -v "/usr/share/ucode/burrow/publish\\.uc$" | ' +
		'grep -v "/usr/share/ucode/burrow/reconcile\\.uc$" | grep -v "/usr/share/ucode/burrow/probe\\.uc$" | ' +
		'grep -v "/usr/share/ucode/burrow/status\\.uc$" | grep -v "/usr/share/ucode/burrow/recover\\.uc$" | ' +
		'grep -v "/usr/share/ucode/burrow/process\\.uc$" | grep -v "/usr/share/ucode/burrow/tun\\.uc$" | ' +
		'grep -v "/usr/share/ucode/burrow/relay\\.uc$"'));
	ok('no shipped file but the publisher, the reconcile, the probe, the status, the recovery, the apply side of ' +
		'process tunnels, the TUN module, the relay and the engine modules themselves requires them', hits == '', hits);
	const READS = [ 'identity', 'is_gen', 'tunnel_dir', 'instance_dir_state', 'PROBE_FILE' ];
	let other = [];
	const READS_OF = { tun: [ 'preflight' ],
		relay: [ 'account', 'group_gid', 'binary_id', 'canonical', 'exec_wait', 'post_start', 'scan' ] };
	for (let f in [ 'probe', 'status', 'recover', 'tun', 'relay' ]) {
		let allowed = READS_OF[f] || READS;
		let src = readfile(lib + '/usr/share/ucode/burrow/' + f + '.uc') || '';
		let uses = [ ...(match(src, /[^A-Za-z_.]E\.([A-Za-z_]+)/g) || []),
			...(match(src, /require\('burrow\.engine'\)\.([A-Za-z_]+)/g) || []) ];
		for (let m in uses)
			if (index(allowed, m[1]) < 0)
				push(other, f + ': ' + m[1]);
	}
	ok('and the probe, the status and the recovery only read it (identities, names, paths, the directory\'s state), ' +
		'the TUN module only the engine user\'s check, the relay only the checks of a process and a user',
		!length(other),
		other);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ENGINE TESTS PASSED');
exit(fails ? 1 : 0);
