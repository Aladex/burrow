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
