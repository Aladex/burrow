#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The AdGuard VPN provider driven by the core as it runs on a router: the
// production context, the rpcd sign-in, draft and apply of a process
// tunnel, the core's renewal and the deletion, with the scripted API of
// fixtures/adguard_world.uc behind the curl stub (each request's answer is
// written where the stub reads it, so the request still goes through
// ctx.http() and curl). The publisher, the activation, the engine and
// netifd are models, as in burrow/tests/test_process_apply.uc, which runs
// the core's own process fixture through them. A regression of the core
// that leaves AdGuard without a tunnel shows here, not only in the
// provider's own contract tests. Run via tests/run.sh, in a child process
// whose tunnel, /etc, /sys and /proc are relocated and whose `ip` and `nft`
// are models (helpers/kernel.uc): the host's are never run.

'use strict';

import { readfile, writefile, unlink, mkdir, popen, symlink } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/adguard-core-test';

function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const KERNEL = loadfile(HERE + '/../../../burrow/tests/helpers/kernel.uc')();
KERNEL.modelled(sourcepath(), {
	env: 'BURROW_TUNNEL_DIR=' + W + '/base/burrow-tunnel BURROW_TEST_ROOT=' + W + '/root BURROW_SYS_ROOT=' + W +
		'/sys BURROW_PROC_ROOT=' + W + '/proc',
	before: function() {
		sh('rm -rf ' + W);
		mkdir(W);
		symlink('/proc', W + '/proc');
	},
	after: function() { sh('rm -rf ' + W); }
});
// Nothing below may write the router's own tunnel directory, /etc or /sys.
if (index(getenv('BURROW_TUNNEL_DIR') || '', W + '/') != 0 || index(getenv('BURROW_SYS_ROOT') || '', W + '/') != 0 ||
    index(getenv('BURROW_TEST_ROOT') || '', W + '/') != 0)
	die('the tunnel directory, /etc and /sys are not relocated: run this file through tests/run.sh');

const AW = loadfile(HERE + '/fixtures/adguard_world.uc')();
const ME = int(trim(sh('id -u')));
const MYGID = int(trim(sh('id -g')));
const TD = getenv('BURROW_TUNNEL_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';
mkdir(W + '/base');
sh('chmod 0755 ' + W + '/base');
sh('mkdir -p ' + W + '/root/etc ' + W + '/sys/class/net');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));

const E = require('burrow.engine');
E.io.root_uid = ME;
E.io.chown = (p, u, g) => true;
const COM = require('burrow.common');
const P = require('burrow.process');
const R = require('burrow.registration');
const AL = require('burrow.alloc');
const RT = require('burrow.routing');
const A = require('burrow.apply');
const RC = require('burrow.reconcile');
const I = require('burrow.instance');
const CACHE = require('burrow.cache');
const CTX = require('burrow.ctx');
const RPC = loadfile(global.RPCD)().burrow;
function rpc(method, args) {
	return RPC[method].call({ args: args || {} });
}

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
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function u() {
	return cursor();
}

// ── the clock, and the scripted API behind the curl stub ────────────────
// The test's clock: read once, then moved only by the test, so a stamp the
// provider takes and one the test computes agree however long a step runs.
const T0 = time();
let offset = 0;
function now() {
	return T0 + offset;
}
let world = AW.make({ now: now });
function answer(res) {
	if (res == null) {
		unlink(RESPONSES + '/https');
		return;
	}
	let status = (type(res.status) == 'int') ? res.status : 200;
	let headers = 'HTTP/1.1 ' + status + ' X\r\n';
	for (let k, v in (type(res.headers) == 'object' ? res.headers : {}))
		headers += '' + k + ': ' + v + '\r\n';
	writefile(RESPONSES + '/https.headers', headers + '\r\n');
	writefile(RESPONSES + '/https', status + '\n' +
		((type(res.body) == 'string') ? res.body : sprintf('%J', res.body)) + '\n');
}
let real_make = CTX.make;
CTX.make = function(o) {
	o.now = now;
	let c = real_make(o);
	let h = c.http;
	c.http = function(req) {
		if (type(req) == 'object' && type(req.url) == 'string')
			answer(world.respond(json(sprintf('%J', req))));
		return h(req);
	};
	return c;
};
function count(kind, n) {
	return length(filter(world.log, (r, i) => i >= n && r.kind == kind));
}

// ── the configuration ───────────────────────────────────────────────────
global.MOCK_UCI = {
	burrow: {
		globals: { '.type': 'globals', cache_dir: RUN },
		adguard1: { '.type': 'account', provider: 'adguard', label: 'AdGuard', n: '1' }
	},
	network: {
		loopback: { '.type': 'interface', proto: 'static', device: 'lo' },
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' }
	},
	firewall: {
		lz: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
		gz: { '.type': 'zone', name: 'guest', network: [ 'guest' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
		wz: { '.type': 'zone', name: 'wan', network: [ 'wan' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT',
			masq: '1' }
	},
	dhcp: {}
};

// ── the models: the allocator's kernel, netifd, the guard table, the
// publisher, the engine (as test_process_apply.uc has them) ─────────────
AL.io.read_kernel = () => ({ addrs: [ { ifname: 'br-lan', addr_info: [ { family: 'inet', local: '192.168.1.1',
	prefixlen: 24 } ] } ], routes: [] });
AL.io.boot_id = () => 'b0a1f9c2-0000-4000-8000-0000000000aa';
AL.io.self = () => ({ pid: 4242, starttime: 777 });
AL.io.starttime = (pid) => (pid == 4242) ? 777 : null;

let K = { rules: [], floor: [], table: false, tun: false };
let gen = 0;
function dev_of(net) {
	return u().get('network', net, 'device');
}
function netifd_reload() {
	K.rules = [];
	K.floor = [];
	let c = u();
	c.foreach('network', 'rule', function(s) {
		if (s[RT.MARK] == '1' && s.lookup != null)
			push(K.rules, { iif: dev_of(s['in']), priority: int(s.priority), table: s.lookup });
	});
	for (let t in [ 'route', 'route6' ])
		c.foreach('network', t, function(s) {
			if (s[RT.MARK] == '1' && s.burrow_role == 'floor')
				push(K.floor, { fam: t, table: s.table });
		});
}
P.io.settle_network = function() {
	netifd_reload();
	return true;
};
P.io.reload_firewall = () => true;
P.io.reload_odhcpd = () => true;
P.io.ip_json = function(args) {
	if (args[1] == 'rule')
		return (args[0] == '-4') ? map(K.rules, (r) => ({ iif: r.iif, priority: r.priority, table: r.table })) : [];
	if (args[1] == 'route') {
		let fam = (args[0] == '-4') ? 'route' : 'route6';
		return map(filter(K.floor, (f) => f.fam == fam), (f) => ({ type: 'blackhole', dst: 'default', metric: 4096 }));
	}
	return [];
};
P.io.activation_guards = (claims, tun, epoch) => K.table ? null : 'the guard table is not in the kernel';
P.io.admission = function(uci, name, nets) {
	let refused = filter(nets, (n) => n == 'wan');
	return { admitted: map(filter(nets, (n) => index(refused, n) < 0), (n) => ({ net: n, device: dev_of(n) })),
		refused: map(refused, (n) => ({ net: n, why: 'the network is the router\'s way out' })) };
};
function load_ps() {
	let raw = readfile(TD + '/pubstate.json');
	return raw ? json(raw) : { epoch: 1, instances: {} };
}
function save_ps(ps) {
	sh('mkdir -p ' + TD);
	writefile(TD + '/pubstate.json', sprintf('%J', ps));
}
function intent_of(iface) {
	let raw = readfile(TD + '/' + iface + '/intent.json');
	return raw ? json(raw) : {};
}
// The publisher: claims for an enabled process instance; a stop carried out.
function publish() {
	let ps = load_ps();
	let c = u();
	let seen = {};
	for (let n in COM.list_instances(c)) {
		if (!require('burrow.tunnel').is_process(c, n))
			continue;
		seen[n] = true;
		let s = COM.load_settings(c, n);
		let inst = ps.instances[n] || {};
		let it = intent_of(s.interface);
		if (it.run === false && type(inst.engine) == 'object') {
			delete inst.engine;
			if (it.teardown != null && it.teardown != 'clear')
				K.tun = false;
		}
		// procd: the engine follows an intent to run on its TUN, a new
		// generation of it started anew.
		if (it.run === true && it.gen != null && K.tun && !(type(inst.engine) == 'object' && inst.engine.gen == it.gen))
			inst.engine = { gen: it.gen, pid: 5000 + (++gen), start: '1', boot: 'b' };
		if (s.enabled) {
			inst.tun = s.interface;
			inst.last_safe_claims = map(s.source_networks || [], (net) => ({ net: net, dev: dev_of(net) }));
			ps.instances[n] = inst;
		} else if (type(inst.engine) == 'object') {
			ps.instances[n] = inst;
		} else {
			delete ps.instances[n];
		}
	}
	for (let n in keys(ps.instances))
		if (!seen[n])
			delete ps.instances[n];
	K.table = length(keys(ps.instances)) > 0;
	save_ps(ps);
	return { ok: true };
}
P.io.publish = (caller) => publish();
P.io.publish_uninstall = () => publish();
// The reconcile: the activation when the user asks, an engine started once
// the TUN is up and the tunnel is written.
P.io.reconcile = function(name, opts) {
	let ps = load_ps();
	if (opts.user && ps.instances[name] != null) {
		ps.instances[name].activated_epoch = ps.epoch;
		save_ps(ps);
	}
	let c = u();
	let iface = c.get('burrow', name, 'interface');
	if (!K.tun || require('burrow.tunnel').section(c, iface) == null)
		return { ok: true, run: false, reason: 'not ready to attach' };
	gen++;
	E.ensure_dirs(iface);
	let id = { gen: sprintf('%064x', gen), pid: 5000 + gen, start: '1', boot: 'b' };
	writefile(TD + '/' + iface + '/intent.json', sprintf('%J', { run: true, gen: id.gen }));
	ps.instances[name].engine = id;
	save_ps(ps);
	return { ok: true, run: true, reason: 'ready', identity: id };
};
P.io.verify = (name, seconds, tag, uci) => ({ ok: true });
P.io.reset_recovery = (name) => null;
// The TUN the core makes: up, the engine user's, with its MTU, as the
// kernel shows it under /sys.
function make_tun(uci, iface) {
	let d = W + '/sys/class/net/' + iface;
	sh('mkdir -p ' + d);
	writefile(d + '/tun_flags', '0x1001\n');
	writefile(d + '/owner', '427\n');
	writefile(d + '/flags', '0x1003\n');
	writefile(d + '/mtu', (uci.get('network', iface, 'mtu') || '1280') + '\n');
	K.tun = true;
	return { ok: true, created: true };
}
P.io.ensure_tun = (uci, iface) => make_tun(uci, iface);
P.io.ifup = (iface) => true;
P.io.withdraw_tun_rules = () => true;
P.io.ifdown = (iface) => true;
P.io.attach_why = (iface, uid, mtu) => K.tun ? null : 'the TUN does not exist';
P.io.engine_uid = () => 427;
P.io.log = (m) => null;
// The reconcile the daemon and a renewal run (burrow.reconcile): its own
// view of the same models. What it decides, the credentials it asks the
// provider for and the intent it writes are the core's own.
RC.io.uninstalling = () => false;
RC.io.publish = (caller) => publish();
RC.io.activate = (name, opts) => ({ activated: true, epoch: 1 });
RC.io.reset_activation = (name) => null;
RC.io.ensure_tun = (uci, iface, uid) => make_tun(uci, iface);
RC.io.route_device = (addr) => 'eth1';
RC.io.netifd_dump = () => ({ interface: [ { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1' } ] });
RC.io.uplink_envelope = (dev, proto) => ({ elements: [] });
RC.io.follow_locals = (uci, s) => ({ changed: false });
RC.io.binary_id = (path) => ({ dev: '8:1', inode: 7, size: 9, mtime: 1 });
RC.io.probe = (name) => null;
RC.io.recover = (name) => null;

// ── the router ───────────────────────────────────────────────────────────
sh('rm -rf ' + RESPONSES + ' ' + STATE + '/registrations.json ' + STATE + '/accounts/adguard1.json ' +
	RUN + '/burrow_servers_adguard*');
mkdir(RESPONSES);

// ── sign-in, server list and draft through the page's calls ─────────────
let r1 = rpc('login', { account: 'adguard1', payload: { step: 'start' } });
world.confirm(world.last_code);
offset += 10;
let r2 = rpc('login', { account: 'adguard1', payload: { step: 'poll' } });
ok('the device-code sign-in through rpcd and the production context works', type(r2) == 'object' && r2.ok === true,
	sprintf('%J', [ r1, r2 ]));
let rf = CACHE.refresh(u(), 'adguard');
ok('the core refreshes the server list', type(rf) == 'object' && rf.ok === true, sprintf('%J', rf));
let made = rpc('create_instance', { instance: 'main', account: 'adguard1' });
let iface = made.interface;
ok('a new instance on the account is a draft', type(made) == 'object' && made.ok === true && made.draft === true &&
	type(iface) == 'string', sprintf('%J', made));
{
	let c = u();
	c.set('burrow', 'main', 'source_network', [ 'guest' ]);
	c.set('burrow', 'main', 'routing_table', 'pv_main');
	c.set('burrow', 'main', 'routing_mode', 'steered');
	c.set('burrow', 'main', 'vpn_dns', 'adguard');
	c.set('burrow', 'main', 'locations', [ 'de' ]);
	c.commit('burrow');
}

// ── a full apply ─────────────────────────────────────────────────────────
let n = length(world.log);
let ap = rpc('apply', { instance: 'main' });
ok('an apply through rpcd connects to the German server', type(ap) == 'object' && ap.state == 'success' &&
	ap.interface == iface && ap.gateway == AW.LOCATIONS[0].id && ap.endpoint == AW.LOCATIONS[0].endpoints[0].ipv4_address + ':443',
	sprintf('%J', ap));
eq('one pair of proxy credentials is asked for', count('credentials', n), 1);
let c = u();
let rec = R.read('main');
ok('the interface is the process tunnel\'s, on the TUN of its name', c.get('network', iface, 'proto') == 'none' &&
	c.get('network', iface, 'device') == iface && c.get('network', iface, 'burrow_tunnel') == 'process' &&
	c.get('network', iface, 'ipv6') == '0', sprintf('%J', c.get_all('network', iface)));
ok('the registration is recorded for the instance and its account, its address active', type(rec) == 'object' &&
	rec.provider == 'adguard' && rec.account == 'adguard1' && rec.pending == null && type(rec.alloc) == 'object' &&
	rec.alloc.state == 'active' && type(rec.registration) == 'object' && rec.registration.expires_at == now() + 604799,
	sprintf('%J', rec));
eq('and the interface has that address', c.get('network', iface, 'addresses'),
	[ ((type(rec) == 'object' && type(rec.alloc) == 'object') ? rec.alloc.v4 : '?') + '/32' ]);
let creds = values(world.cred_by_app);
ok('the credentials are nowhere in the configuration', length(creds) == 1 &&
	index(sprintf('%J', global.MOCK_UCI), creds[0]) < 0, sprintf('%J', creds));

// ── a cached apply ───────────────────────────────────────────────────────
n = length(world.log);
let expires = rec.registration.expires_at;
ap = rpc('apply', { instance: 'main' });
ok('applying again connects', type(ap) == 'object' && ap.state == 'success', sprintf('%J', ap));
ok('from the credentials it has: none asked for, the registration the same', count('credentials', n) == 0 &&
	R.read('main').registration.expires_at == expires && R.read('main').alloc.v4 == rec.alloc.v4,
	sprintf('%J', R.read('main')));

// ── the core's renewal once the pair has run out ─────────────────────────
// The service hands out another pair this time, so the engine's
// configuration shows which one it was given.
offset += 7 * 86400 + 1;
n = length(world.log);
let old_pair = creds[0];
world.cred_by_app = {};
let before = intent_of(iface);
let rn = A.renew_registration(u(), 'main');
ok('a renewal a week on goes through, its reconcile of the engine too', type(rn) == 'object' && rn.ok === true &&
	rn.error == null, sprintf('%J', rn));
ok('it asks for one new pair and records it, the address kept', count('credentials', n) == 1 &&
	R.read('main').registration.expires_at == now() + 604799 && R.read('main').alloc.v4 == rec.alloc.v4,
	sprintf('%J', R.read('main')));
{
	let it = intent_of(iface), eng = (load_ps().instances.main || {}).engine;
	let cr = RC.io.credentials(I.provider('adguard').provider, 'main', u());
	let conf = (type(it.argv) == 'array' && type(it.argv[2]) == 'string') ? readfile(it.argv[2]) : null;
	ok('the engine is given the new pair: a new intent of its revision, to the same server, the engine on it',
		it.run === true && it.gen != before.gen && type(cr) == 'object' && cr.ok === true &&
		cr.credentials.password != old_pair && it.revision == cr.credentials.revision &&
		type(it.endpoint) == 'object' && it.endpoint.addr == AW.LOCATIONS[0].endpoints[0].ipv4_address &&
		type(eng) == 'object' && eng.gen == it.gen, sprintf('%J', [ before, it, eng ]));
	ok('its configuration carries the new password, not the old one', conf != null &&
		index(conf, cr.credentials.password) >= 0 && index(conf, old_pair) < 0);
}

// ── delete ───────────────────────────────────────────────────────────────
let del = rpc('delete_instance', { instance: 'main' });
ok('deleting the instance removes it, its interface and its record', type(del) == 'object' && del.ok === true &&
	u().get('burrow', 'main') == null && u().get('network', iface) == null && R.read('main') == null,
	sprintf('%J', del));

ok('ip and nft are the models, and nothing of the router\'s kernel was asked of them', KERNEL.active() &&
	!length(KERNEL.calls()), KERNEL.calls());

// ── cleanup ──────────────────────────────────────────────────────────────
CTX.make = real_make;
sh('rm -rf ' + RESPONSES + ' ' + STATE + '/registrations.json ' + STATE + '/accounts/adguard1.json ' +
	RUN + '/burrow_servers_adguard*');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD CORE TESTS PASSED');
exit(fails ? 1 : 0);
