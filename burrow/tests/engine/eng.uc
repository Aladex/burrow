// SPDX-License-Identifier: MIT
// The engine runtime, driven from tests/engine/run.sh against the real
// filesystem, the real /proc and real processes:
//
//   -D cmd=write -D iface=I [-D bound_if=D]   ensure_dirs, render, gen, write_config: { path, gen } or { why }
//   -D cmd=ensure -D iface=I                   ensure_dirs: { top, dir } or { why }
//   -D cmd=preflight -D user=U                 { uid, gid } or { why }
//   -D cmd=post_start -D pid=P -D uid=U -D gid=G  null or why
//   -D cmd=stop -D iface=I -D gen=G [-D teardown=T] [-D deadline=MS]   { done } or { debt }
//   -D cmd=signal -D pid=P -D sig=S             the recovery's signal (burrow.recover io.kill): true or false
//   -D cmd=recover_state                        the recovery state of instance main, read (burrow.recover
//                                               state, what each step reads first): { ms, state }, after the
//                                               engine user planted a pipe at its name at the top of the
//                                               run directory
//   -D cmd=bounded [-D plant=P] [-D what=drops]  a bounded command of root (burrow.common run_bounded, or the
//                                               status's read of the drop counter), a name first planted by
//                                               the engine user: P dir (the private directory, made by it, a
//                                               pipe in it at the next output's path), in_dir (a pipe in
//                                               root's private directory), old (a pipe in the run directory):
//                                               { planted (its exit code), ms, res }
//   -D cmd=lock -D taker=T -D plant=P            a lock of root's taken by its taker T (plain, publication,
//                                               instance, rotation_state, apply, rpc_write, accounts, uplink)
//                                               after the engine user planted P at the lock's old places in
//                                               the run directory: name_fifo, flk_fifo (a pipe at its own
//                                               name, at <name>.flk), name_live (a file naming a process of
//                                               its own that runs), flk_held (a file it holds under flock),
//                                               flk_symlink (a symlink to one): { planted, ms, taken }
//   -D cmd=files -D reader=R -D plant=P [-D where=lists]  a read of root's (R: rotation_state, uplink, waiting,
//                                               fetch_status, apply_status, list_head, list_whole,
//                                               network_owed; the daemon's tick reads the first three and
//                                               the list's head) after the engine user planted P at the
//                                               file's old place at the top of the run directory, or with
//                                               where=lists in cache_dir /tmp/lists (root's, 1777): pipe,
//                                               own (a file of its own holding a record), symlink (to a
//                                               record of root's): { planted, ms, res }
//   -D cmd=full_adopt                           0.2.0's three records of a reload owed (root's own files at
//                                               the run directory's top), the run directory a tmpfs filled
//                                               to the last block so that their copies cannot be written:
//                                               { filled, full, owed, refused, paid, after, left } (owed before
//                                               paying, the activations while the reloads are refused, then
//                                               accepted, owed after, what is left at either place)
//   -D cmd=reload_race                          root's record of a netifd reload owed; during the reload
//                                               (accepted) the private directory stops being usable (0777)
//                                               and the engine user puts a pipe in place of the record:
//                                               { reload, planted, ms, activation, kind (at the record's
//                                               name after), owed (with the directory back at 0700) }
//   -D cmd=retire -D step=S                     0.2.0's three records of a reload owed, in a run directory
//                                               of their own (the suite bind-mounts each onto itself, so
//                                               that its unlink is refused): S plant (the records and the
//                                               private directory); pay (two payments with the private
//                                               directory full, then two with room: { full, unretired,
//                                               retired, reloads, said }); again (a new record of root's in
//                                               place of each, the mounts gone: { owed, paid, after, left })
//   -D cmd=rewrite                              0.2.0's record of a netifd reload owed, bind-mounted onto
//                                               itself (its unlink refused), paid and so retired; then, in
//                                               the same second, written again in place with another token
//                                               of the same size: { same_identity, owed } (owed again); then
//                                               the retirement given that file's identity, as a reused inode
//                                               would: { reused_owed }; and untouched, the retired file:
//                                               { untouched_owed, reloads }; one that holds no token, paid:
//                                               { invalid_owed } (still owed, not retired)

'use strict';

const E = require('burrow.engine');
const D = require('burrow.engine.trusttunnel');

function now_ms() {
	let c = clock(true);
	return c[0] * 1000 + int(c[1] / 1000000);
}

if (cmd == 'write') {
	let host = { device: iface, mtu: 1280, bound_if: (global.bound_if != null) ? global.bound_if : 'eth9', endpoint_v4: '192.0.2.10' };
	let r = D.render({ endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 'endpoint.example.net',
		options: { upstream_protocol: 'http2' } },
		{ username: 'USERNAME-PLACEHOLDER', password: 'PASSWORD-PLACEHOLDER', revision: 'rev-1' }, host);
	if (r.problems) {
		printf('%J\n', { why: join('; ', r.problems) });
		exit(0);
	}
	let g = E.gen({ toml_text: r.files['engine.toml'], argv: r.argv, env: r.env, user: E.ENGINE_USER,
		bound_if: host.bound_if, endpoint: { addr: '192.0.2.10', port: 443 }, envelope: [],
		binary_id: E.binary_id(D.binary) });
	if (g == null) {
		printf('%J\n', { why: 'no generation (is the binary there?)' });
		exit(0);
	}
	let w = E.write_config(iface, g, r.files['engine.toml']);
	printf('%J\n', (w.why != null) ? w : { path: w.path, gen: g, sha: E.sha256(r.files['engine.toml']),
		argv: E.resolve_argv(r.argv, { 'engine.toml': w.path }) });
} else if (cmd == 'publish') {
	// The publisher, with procd's service object answered by
	// tests/engine/procd.uc (ubus on PATH) and netifd's dump from a file.
	const PUB = require('burrow.publish');
	PUB.io.netifd_dump = function() {
		let raw = require('fs').readfile(getenv('NETIFD_DUMP') || '/nonexistent');
		return raw ? json(raw) : null;
	};
	PUB.io.stop_deadline_ms = 500;
	printf('%J\n', PUB.publish('update', { caller: 'engine-suite' }));
} else if (cmd == 'ensure') {
	printf('%J\n', E.ensure_dirs(iface));
} else if (cmd == 'preflight') {
	printf('%J\n', E.preflight(user));
} else if (cmd == 'post_start') {
	printf('%J\n', E.post_start(int(pid), { uid: int(uid), gid: int(gid) }));
} else if (cmd == 'signal') {
	printf('%J\n', require('burrow.recover').io.kill(int(pid), sig));
} else if (cmd == 'recover_state') {
	let C = require('burrow.common');
	let planted = system(sprintf('setpriv --reuid 427 --regid 427 --clear-groups mkfifo -m 0666 %s/burrow_recover_main.json ' +
		'2>/dev/null', C.RUN_DIR));
	let t0 = now_ms();
	let st = require('burrow.recover').state('main');
	printf('%J\n', { planted: planted, ms: now_ms() - t0, state: st });
} else if (cmd == 'bounded') {
	let C = require('burrow.common');
	let me = match(require('fs').readfile('/proc/self/stat'), /^([0-9]+) /)[1];
	let as = 'setpriv --reuid 427 --regid 427 --clear-groups ';
	// Where the private directory is (burrow.common PRIVATE_DIR).
	let priv = C.RUN_DIR + '/burrow';
	let planted = null;
	if (global.plant == 'dir')
		planted = system(as + sprintf("sh -c 'mkdir -m 0700 %s && mkfifo -m 0666 %s/burrow_out_%s_1' 2>/dev/null",
			priv, priv, me));
	else if (global.plant == 'in_dir')
		planted = system(as + sprintf('mkfifo -m 0666 %s/burrow_out_%s_1 2>/dev/null', priv, me));
	else if (global.plant == 'old')
		planted = system(as + sprintf('mkfifo -m 0666 %s/burrow_out_%s_1 2>/dev/null', C.RUN_DIR, me));
	let t0 = now_ms();
	let r = (global.what == 'drops') ? require('burrow.status').process_io.drops()
		: C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
	printf('%J\n', { planted: planted, ms: now_ms() - t0, res: r });
} else if (cmd == 'lock') {
	let C = require('burrow.common');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let PUB = require('burrow.publish'), RG = require('burrow.registration');
	let run = C.RUN_DIR;
	let t = {
		plain: [ run + '/burrow_x.lock', () => C.acquire_owned_lock(run + '/burrow_x.lock') != null ],
		publication: [ PUB.LOCK, () => PUB.under_lock(() => 'ran', 1000).held === true ],
		instance: [ RG.instance_lock_path('main'), () => RG.with_instance('main', () => 'ran', 1000) == 'ran' ],
		rotation_state: [ run + '/burrow_rotate_state_main.lock',
			() => require('burrow.rotate').record({ last_recover: 1 }, 'main') != null ],
		apply: [ C.APPLY_LOCK_FILE, () => C.acquire_lock(C.APPLY_LOCK_FILE, C.APPLY_MAX_RUNTIME) != null ],
		rpc_write: [ C.RPC_WRITE_LOCK, () => C.acquire_owned_lock(C.RPC_WRITE_LOCK) != null ],
		accounts: [ C.ACCOUNTS_LOCK, () => C.with_accounts_lock(() => 'ran', 1000) == 'ran' ],
		uplink: [ run + '/burrow_uplink.lock', () => C.acquire_lock(run + '/burrow_uplink.lock', 60) != null ]
	}[taker];
	let as = 'setpriv --reuid 427 --regid 427 --clear-groups ';
	let path = t[0], planted = null;
	if (plant == 'name_fifo')
		planted = system(as + sprintf('mkfifo -m 0666 %s 2>/dev/null', path));
	else if (plant == 'flk_fifo')
		planted = system(as + sprintf('mkfifo -m 0666 %s.flk 2>/dev/null', path));
	else if (plant == 'name_live')
		planted = system(as + sprintf("sh -c 'sleep 9.4421 >/dev/null 2>&1 & p=$!; " +
			"printf \"%%s %%s\\n\" $p $(cut -d\" \" -f22 /proc/$p/stat) > %s' 2>/dev/null", path));
	else if (plant == 'flk_held' || plant == 'flk_symlink') {
		let f = (plant == 'flk_held') ? path + '.flk' : run + '/theirs_held';
		planted = system(as + sprintf("sh -c 'umask 0; : > %s; (flock -x 9; exec sleep 9.4422) 9<%s >/dev/null 2>&1 &' 2>/dev/null",
			f, f));
		if (plant == 'flk_symlink' && planted == 0)
			planted = system(as + sprintf('ln -s %s %s.flk 2>/dev/null', f, path));
		sleep(300);
	}
	let t0 = now_ms();
	let taken = t[1]();
	printf('%J\n', { planted: planted, ms: now_ms() - t0, taken: taken });
} else if (cmd == 'files') {
	let C = require('burrow.common');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let ROT = require('burrow.rotate'), UL = require('burrow.underlay'), CACHE = require('burrow.cache');
	let run = C.RUN_DIR, lists = run + '/lists';
	let list = sprintf('%J', { schema_version: C.CACHE_SCHEMA_VERSION, cached_at_epoch: time() - 60 }) + '\n';
	let in_lists = global.where == 'lists';
	let list_path = in_lists ? lists + '/burrow_servers_local.json' : run + '/burrow_servers_local.json';
	let list_of = () => C.cache_file_path(in_lists ? { cache_dir: lists } : {}, 'local');
	let r = {
		rotation_state: [ run + '/burrow_rotate_state_main.json', () => ROT.read_state('main'), '{ "last_attempt": 5 }\n' ],
		uplink: [ run + '/burrow_uplink_main.json', () => UL.park_state('main'), '{ "reason": "planted" }\n' ],
		waiting: [ run + '/burrow_uplink_main.json', () => UL.waiting('main'), '{ "reason": "planted" }\n' ],
		fetch_status: [ run + '/burrow_local_fetch_status.json', () => CACHE.read_fetch_status('local'),
			'{ "state": "done" }\n' ],
		apply_status: [ run + '/burrow_apply_status.json', () => require('burrow.apply').read_apply_status(),
			'{ "state": "success" }\n' ],
		list_head: [ list_path, () => CACHE.cache_head(list_of()), list ],
		list_whole: [ list_path, () => CACHE.read_cache(list_of()), list ],
		network_owed: [ run + '/burrow_network_pending', () => require('burrow.routing').network_pending() || null,
			'12.34\n' ]
	}[reader];
	let fs = require('fs');
	if (in_lists) {
		fs.mkdir(lists, 0o1777);
		fs.chmod(lists, 0o1777);
	}
	// A record of root's, for the symlink to point at.
	fs.writefile(run + '/root_record', r[2]);
	let as = 'setpriv --reuid 427 --regid 427 --clear-groups ';
	let path = r[0], planted = null;
	if (plant == 'pipe')
		planted = system(as + sprintf('mkfifo -m 0666 %s 2>/dev/null', path));
	else if (plant == 'own')
		planted = system(as + sprintf("sh -c 'printf %%s \"$1\" > %s' x '%s' 2>/dev/null", path, trim(r[2])));
	else if (plant == 'symlink')
		planted = system(as + sprintf('ln -s %s/root_record %s 2>/dev/null', run, path));
	let t0 = now_ms();
	let res = r[1]();
	printf('%J\n', { planted: planted, ms: now_ms() - t0, res: res, left: (fs.lstat(path) || {}).type });
} else if (cmd == 'full_adopt') {
	let C = require('burrow.common');
	let RT = require('burrow.routing');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let fs = require('fs');
	let sd = getenv('BURROW_STATE_DIR');
	C.private_dir();
	for (let k in [ 'network', 'firewall', 'odhcpd' ])
		fs.writefile(C.RUN_DIR + '/burrow_' + k + '_pending', '12.34\n');
	let filled = 0, f = fs.open(C.RUN_DIR + '/filler', 'w'), block = '';
	for (let i = 0; i < 4096; i++)
		block += 'x';
	while (filled < 4096 && f.write(block) == 4096)
		filled++;
	f.close();
	// Full: not even a record's few bytes can be written in the private
	// directory.
	let full = C.atomic_write(C.PRIVATE_DIR + '/probe', '12.34\n', 0o600) === false;
	let owed = () => [ RT.network_pending(), RT.firewall_owed(), RT.odhcpd_owed() ];
	let before = owed();
	fs.writefile(sd + '/firewall-reload-fails', '1');
	let refused = [ RT.activate_network(), RT.activate_firewall() ];
	fs.unlink(sd + '/firewall-reload-fails');
	fs.writefile(sd + '/ubus-reload-ok', '');
	let paid = [ RT.activate_network(), RT.activate_firewall() ];
	RT.odhcpd_paid();
	let left = [];
	for (let k in [ 'network', 'firewall', 'odhcpd' ])
		for (let at in [ C.RUN_DIR + '/burrow_' + k + '_pending', C.PRIVATE_DIR + '/burrow_' + k + '_pending' ])
			if (fs.lstat(at) != null)
				push(left, at);
	printf('%J\n', { filled: filled, full: full, owed: before, refused: refused, paid: paid, after: owed(), left: left });
} else if (cmd == 'reload_race') {
	let C = require('burrow.common');
	let RT = require('burrow.routing');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let fs = require('fs');
	C.log_to('/dev/null');
	C.private_dir();
	RT.mark_network_pending();
	let bounded = C.bounded, seen = {};
	C.bounded = function(argv, run) {
		let r = bounded(argv, run);
		seen.reload = r.code;
		fs.chmod(C.PRIVATE_DIR, 0o777);
		seen.planted = system([ 'setpriv', '--reuid', '427', '--regid', '427', '--clear-groups', 'sh', '-c',
			'rm -f -- "$1" && mkfifo -m 0666 -- "$1"', 'x', RT.PENDING_FILE ]);
		return r;
	};
	let t0 = now_ms();
	let activation = RT.activate_network();
	let ms = now_ms() - t0;
	C.bounded = bounded;
	let kind = fs.lstat(RT.PENDING_FILE);
	fs.chmod(C.PRIVATE_DIR, 0o700);
	printf('%J\n', { reload: seen.reload, planted: seen.planted, ms: ms, activation: activation,
		kind: kind ? kind.type : 'none', owed: RT.network_pending() });
	fs.unlink(RT.PENDING_FILE);
} else if (cmd == 'retire') {
	let C = require('burrow.common');
	let RT = require('burrow.routing');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let fs = require('fs');
	let sd = getenv('BURROW_STATE_DIR');
	let marks = [ 'network', 'firewall', 'odhcpd' ];
	let old = (k) => C.RUN_DIR + '/burrow_' + k + '_pending';
	let now = (k) => C.PRIVATE_DIR + '/burrow_' + k + '_pending';
	let owed = () => [ RT.network_pending(), RT.firewall_owed(), RT.odhcpd_owed() ];
	let pay = function() {
		let r = [ RT.activate_network(), RT.activate_firewall(), null ];
		if (RT.odhcpd_owed()) {
			RT.odhcpd_paid();
			r[2] = true;
		}
		return r;
	};
	let lines = (f, text) => length(filter(split(fs.readfile(f) || '', '\n'), (l) => index(l, text) >= 0));
	let fwlog = sd + '/firewall.log';
	if (global.step == 'plant') {
		C.private_dir();
		for (let k in marks)
			fs.writefile(old(k), '12.34\n');
		printf('%J\n', { planted: map(marks, (k) => C.own_plain(old(k))) });
	} else if (global.step == 'pay') {
		let logf = sd + '/retire.log';
		C.log_to(logf);
		fs.writefile(sd + '/ubus-reload-ok', '');
		// The private directory full: not even the retirement can be recorded.
		let f = fs.open(C.RUN_DIR + '/filler', 'w'), block = '', filled = 0;
		for (let i = 0; i < 4096; i++)
			block += 'x';
		while (filled < 4096 && f.write(block) == 4096)
			filled++;
		f.close();
		let full = C.atomic_write(C.PRIVATE_DIR + '/probe', '12.34\n', 0o600) === false;
		let unretired = [];
		for (let i = 0; i < 2; i++)
			push(unretired, { owed: owed(), paid: pay() });
		let said_unretired = map(marks, (k) => lines(logf, old(k) + ' is paid, but could neither be removed'));
		fs.unlink(C.RUN_DIR + '/filler');
		let fw0 = lines(fwlog, 'reload');
		let retired = [];
		for (let i = 0; i < 2; i++)
			push(retired, { owed: owed(), paid: pay(), after: owed() });
		printf('%J\n', { full: full, unretired: unretired, said_unretired: said_unretired, retired: retired,
			fw_reloads: lines(fwlog, 'reload') - fw0,
			said: map(marks, (k) => lines(logf, old(k) + ' is paid, but could not be removed')),
			records: map(marks, (k) => fs.lstat(now(k) + '.retired') != null),
			old_left: map(marks, (k) => C.own_plain(old(k))) });
	} else if (global.step == 'again') {
		for (let k in marks) {
			fs.unlink(old(k));
			fs.writefile(old(k), '56.78\n');
		}
		let o = owed();
		let p = pay();
		let after = owed();
		let left = [];
		for (let k in marks)
			for (let at in [ old(k), now(k), now(k) + '.retired' ])
				if (fs.lstat(at) != null)
					push(left, at);
		printf('%J\n', { owed: o, paid: p, after: after, left: left });
	}
} else if (cmd == 'rewrite') {
	let C = require('burrow.common');
	let RT = require('burrow.routing');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let fs = require('fs');
	C.log_to('/dev/null');
	fs.writefile(getenv('BURROW_STATE_DIR') + '/ubus-reload-ok', '');
	let old = C.RUN_DIR + '/burrow_network_pending', rec = RT.PENDING_FILE + '.retired';
	let id = function(p) {
		let s = fs.lstat(p);
		return s ? sprintf('%J', [ s.dev.major, s.dev.minor, s.inode, s.size, s.mtime, s.ctime ]) : null;
	};
	let reloads = 0, bounded = C.bounded;
	C.bounded = function(argv, run) {
		reloads++;
		return bounded(argv, run);
	};
	let out = null;
	for (let attempt = 0; attempt < 5 && out == null; attempt++) {
		// The start of a second, so that what follows stays within it.
		while (now_ms() % 1000 > 100)
			sleep(10);
		C.private_dir();
		let t = time();
		fs.writefile(old, sprintf('%d.%09d\n', t, 111111111));
		system([ 'mount', '--bind', old, old ]);
		let paid = RT.activate_network();
		let before = id(old);
		let retired_then = !RT.network_pending();
		fs.writefile(old, sprintf('%d.%09d\n', t, 222222222));
		let same = id(old) === before && time() == t;
		let owed = RT.network_pending();
		// A reused inode: the retirement given the identity of the file there
		// now, its token still the one paid (the copy taken over just now
		// gone, so that only the old place can owe).
		fs.unlink(RT.PENDING_FILE);
		let r = null;
		try { r = json(fs.readfile(rec)); } catch (e) { r = null; }
		let reused_owed = null;
		if (type(r) == 'object') {
			r.id = json(id(old));
			C.atomic_write(rec, sprintf('%J\n', r), 0o600);
			reused_owed = RT.network_pending();
		} else if (type(r) == 'array') {
			C.atomic_write(rec, id(old) + '\n', 0o600);
			reused_owed = RT.network_pending();
		}
		system([ 'umount', old ]);
		fs.unlink(old);
		fs.unlink(rec);
		fs.unlink(RT.PENDING_FILE);
		if (same)
			out = { paid: paid, retired_then: retired_then, same_identity: same, owed: owed, reused_owed: reused_owed };
	}
	// Untouched: the retired file owes nothing, and nothing is reloaded for it.
	C.private_dir();
	fs.writefile(old, '12.34\n');
	system([ 'mount', '--bind', old, old ]);
	RT.activate_network();
	let n = reloads;
	let untouched = [ RT.network_pending(), RT.activate_network(), reloads - n ];
	system([ 'umount', old ]);
	fs.unlink(old);
	fs.unlink(rec);
	// What it holds is not a debt's token: it cannot be retired, and stays
	// owed after its payment.
	fs.writefile(old, 'not a token\n');
	system([ 'mount', '--bind', old, old ]);
	let invalid = [ RT.activate_network(), RT.network_pending(), fs.lstat(rec) != null ];
	system([ 'umount', old ]);
	fs.unlink(old);
	fs.unlink(RT.PENDING_FILE);
	C.bounded = bounded;
	printf('%J\n', { attempt: out, untouched_owed: untouched[0], untouched_paid: untouched[1], reloads_after: untouched[2],
		invalid_paid: invalid[0], invalid_owed: invalid[1], invalid_retired: invalid[2] });
} else if (cmd == 'stop') {
	let sio = {
		mark_stopping: () => true,
		drop_service: () => true,
		procd_lists: () => false,
		now: now_ms,
		sleep: function(ms) { system(sprintf('sleep %.3f', ms / 1000.0)); },
		kill: function(p, sig) { return system(sprintf('kill -s %s %d', sig, p)) == 0; },
		delete_tun: () => true
	};
	printf('%J\n', E.stop({ iface: iface, gen: global.gen, teardown: global.teardown,
		deadline_ms: (global.deadline != null) ? int(global.deadline) : 500 }, sio));
}
