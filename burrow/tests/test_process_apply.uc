#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The apply side of a process tunnel (burrow.process and its callers): what
// the user's actions do to a process instance, and in which order.
//
//   * a new instance on a process account is a disabled draft; nothing of
//     it is published;
//   * Connect: claim admission before anything is committed or published
//     (a refused network leaves the draft as it was); the claims published,
//     then netifd's guards, then the activation asked as the user's action;
//     the registration (address reserved, provider asked, record with the
//     address active, interface); then each candidate: written, the guards
//     confirmed again, and only then `ifup`, the reconcile and the probe;
//   * no resolvers on a process tunnel's interface, ever; the floor of its
//     table while it steers;
//   * Disable and Delete give the guards back only once the publication no
//     longer holds the instance; a stop that is owed keeps them, and the
//     tick gives them back once it is paid; Delete deletes nothing before;
//   * Clear and the sign-out stop the engine and keep every guard and the
//     address; the change of account to a WireGuard one releases the
//     address; the removal asks every engine to stop for good first;
//   * nothing secret in the configuration or the run directory;
//   * the completion of a device-code sign-in, in recorded stages.
//
// The publisher, the activation, the engine and netifd are models here
// (the netns suite runs the real ones); the provider is the fake process
// provider, its API answered by the curl stub. Run via tests/run.sh, in a
// child process.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat, lsdir, symlink } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/process-apply-test';

if (getenv('PVT_PAPPLY_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	// The engine's /proc: the real one, through a link a row below points
	// at a process table of its own for a while.
	symlink('/proc', W + '/proc');
	let p = popen('PVT_PAPPLY_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/base/burrow-tunnel BURROW_TEST_ROOT=' + W +
		'/root BURROW_SYS_ROOT=' + W + '/sys BURROW_PROC_ROOT=' + W + '/proc ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -D RPCD=' +
		global.RPCD + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	// The run directory is shared: whoever walks it next must not get to /proc.
	unlink(W + '/proc');
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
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
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
// Whether `a` comes before `b` in `list` (both present).
function before(list, a, b) {
	let i = index(list, a), j = index(list, b);
	return i >= 0 && j >= 0 && i < j;
}

const HERE = getenv('PVT_TESTS');
const ME = int(trim(sh('id -u')));
const MYGID = int(trim(sh('id -g')));
const TD = getenv('BURROW_TUNNEL_DIR');
const STATE = getenv('BURROW_STATE_DIR');
mkdir(W + '/base');
sh('chmod 0755 ' + W + '/base');
sh('mkdir -p ' + W + '/root/etc ' + W + '/plib/burrow/provider ' + W + '/sys/class/net');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
// Installed as a provider package would be, its engine the one this core
// drives (the fixture names a placeholder engine the loader refuses).
let FIXTURE = readfile(HERE + '/fixtures/fake_process_provider.uc');
FIXTURE = replace(FIXTURE, "engine: 'fake'", "engine: 'trusttunnel'");
// The candidates' TLS fingerprint is the test's to set (global.FAKE_TLS):
// none unless a test asks for one.
FIXTURE = replace(FIXTURE, 'options: { mode: ctx.options.speed }',
	"options: { upstream_protocol: 'http2', ...(global.FAKE_TLS ? { tls_profile: global.FAKE_TLS } : {}) }");
writefile(W + '/plib/burrow/provider/fakeproc.uc', FIXTURE);
push(REQUIRE_SEARCH_PATH, W + '/plib/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const E = require('burrow.engine');
E.io.root_uid = ME;
E.io.chown = (p, u, g) => true;
const COM = require('burrow.common');
const P = require('burrow.process');
const R = require('burrow.registration');
const AL = require('burrow.alloc');
const RT = require('burrow.routing');
const PUB = require('burrow.publish');
const ACC = require('burrow.account');
const AP = require('burrow.apply');
const RC = require('burrow.reconcile');
const I = require('burrow.instance');
const RPC = loadfile(global.RPCD)().burrow;
function rpc(method, args) {
	return RPC[method].call({ args: args || {} });
}

// ── the secrets the provider holds, and what must never leave its store ──
const TOKEN = 'tok-a91f4c7e2b';
const PASSWORD = 'pw-5d0c83aa17';

// ── the configuration ───────────────────────────────────────────────────
function config() {
	global.MOCK_UCI = {
		burrow: {
			acc1: { '.type': 'account', provider: 'fakeproc', label: 'Process', n: '1' },
			wgacct2: { '.type': 'account', provider: 'local', label: 'WireGuard', n: '2' }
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
}
function u() {
	return cursor();
}
function iface_of(name) {
	return u().get('burrow', name, 'interface');
}

// ── the provider's API (the curl stub) and its secrets ───────────────────
const NOW = time();
function api(name, status, body) {
	sh('mkdir -p ' + RUN + '/curl-responses');
	writefile(RUN + '/curl-responses/' + name, status + '\n' + sprintf('%J', body) + '\n');
}
function no_api() {
	sh('rm -rf ' + RUN + '/curl-responses ' + RUN + '/curl-fail-sequence');
}
function signed_in(epoch) {
	let pr = I.provider('fakeproc');
	if (!pr.ok)
		die('the fake process provider does not load: ' + join('; ', pr.problems));
	let ctx = I.context(pr.provider, { scope: { kind: 'account', id: 'acc1' } });
	ctx.secrets.set('session', { token: TOKEN, epoch: epoch || 1, expires_at: NOW + 30 * 86400 });
	ctx.secrets.delete('auth');
}
function locations() {
	api('locations', 200, { locations: [
		{ id: 'de1', cc: 'DE', city: 'Berlin', ip: '192.0.2.10', host: 'de1.example.net' },
		{ id: 'de2', cc: 'DE', city: 'Hamburg', ip: '192.0.2.11', host: 'de2.example.net' },
		{ id: 'nl1', cc: 'NL', city: 'Amsterdam', ip: '192.0.2.12', host: 'nl1.example.net' }
	] });
	api('credentials', 200, { credentials: PASSWORD, expires_in: 30 * 86400 });
}

// ── the kernel, the allocator's view of it ───────────────────────────────
AL.io.read_kernel = () => ({ addrs: [ { ifname: 'br-lan', addr_info: [ { family: 'inet', local: '192.168.1.1',
	prefixlen: 24 } ] } ], routes: [] });
AL.io.boot_id = () => 'b0a1f9c2-0000-4000-8000-0000000000aa';
AL.io.self = () => ({ pid: 4242, starttime: 777 });
AL.io.starttime = (pid) => (pid == 4242) ? 777 : null;

// ── the models: netifd, the guard table, the publisher, the engine ──────
// What netifd and nft hold: the steering rules and the floor routes of the
// configuration as of the last reload, whether the guard table is loaded,
// and whether the TUN is up.
let K = { rules: [], floor: [], table: false, tun: false };
let trace = [];
let owe = false;            // the publisher cannot stop the engine
let guards_lost = false;    // the guard table is not in the kernel
let refuse_act = false;     // the activation is not committed (its drain failed)
const DRAIN_WHY = 'offload drain failed (offloaded flows of the claimed networks are still in conntrack); next attempt ' +
	'at the next tick, fw4 reloaded 1 times for these claims';
let refuse_wan = true;      // admission refuses the WAN
let verify_ok = true;
let teardowns = [];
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
	push(trace, 'settle');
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
P.io.activation_guards = (claims, tun, epoch) => (K.table && !guards_lost) ? null : 'the guard table is not in the kernel';
const real_admission = P.io.admission;
// The completion's real calls, before the rows that answer them.
const real_login_io = { ...ACC.login_io };
P.io.admission = function(uci, name, nets) {
	push(trace, 'admission');
	let refused = filter(nets, (n) => refuse_wan && n == 'wan');
	return { admitted: map(filter(nets, (n) => index(refused, n) < 0), (n) => ({ net: n, device: dev_of(n) })),
		refused: map(refused, (n) => ({ net: n, why: 'the network is the router\'s way out' })) };
};
function load_ps() {
	let raw = readfile(TD + '/pubstate.json');
	let ps = raw ? json(raw) : { epoch: 1, instances: {} };
	return ps;
}
function save_ps(ps) {
	sh('mkdir -p ' + TD);
	writefile(TD + '/pubstate.json', sprintf('%J', ps));
}
function intent_of(iface) {
	let raw = readfile(TD + '/' + iface + '/intent.json');
	return raw ? json(raw) : {};
}
// The publisher: claims for an enabled process instance; a stop with a
// teardown carried out (or owed); a disabled one released once nothing of
// its engine is left.
function fake_publish(mode) {
	push(trace, 'publish');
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
		if (it.run === false && it.teardown != null && (type(inst.engine) == 'object' || inst.stop_debt != null ||
		    (it.teardown != 'clear' && K.tun))) {
			if (owe) {
				inst.stop_debt = 'the engine did not stop';
			} else {
				delete inst.stop_debt;
				delete inst.engine;
				push(teardowns, n + ':' + it.teardown);
				if (it.teardown != 'clear')
					K.tun = false;
			}
		}
		// A stop without a teardown (a change of server): the engine ends,
		// everything else stays.
		if (it.run === false && it.teardown == null && type(inst.engine) == 'object') {
			if (owe) {
				inst.stop_debt = 'the engine did not stop';
			} else {
				// A stop that went through pays the debt (publish engines_phase).
				delete inst.stop_debt;
				delete inst.engine;
				push(trace, 'stopped');
			}
		}
		if (mode != 'uninstall' && s.enabled) {
			inst.tun = s.interface;
			inst.last_safe_claims = map(s.source_networks || [], (net) => ({ net: net, dev: dev_of(net) }));
			ps.instances[n] = inst;
		} else if (inst.stop_debt != null || type(inst.engine) == 'object') {
			ps.instances[n] = inst;
		} else {
			delete ps.instances[n];
		}
	}
	for (let n in keys(ps.instances))
		if (!seen[n] && ps.instances[n].stop_debt == null)
			delete ps.instances[n];
	K.table = length(keys(ps.instances)) > 0;
	save_ps(ps);
	return { ok: true };
}
P.io.publish = (caller) => fake_publish('update');
P.io.publish_uninstall = () => fake_publish('uninstall');
// The reconcile: the activation when the user asks, an engine started once
// the TUN is up and the tunnel is written.
P.io.reconcile = function(name, opts) {
	push(trace, opts.user ? 'reconcile:user' : 'reconcile');
	let ps = load_ps();
	if (refuse_act && ps.instances[name] != null && ps.instances[name].activated_epoch == null)
		return { ok: true, run: false, reason: 'protection_not_activated: ' + DRAIN_WHY };
	if (opts.user && ps.instances[name] != null) {
		ps.instances[name].activated_epoch = ps.epoch;
		save_ps(ps);
	}
	let c = u();
	let iface = iface_of(name);
	if (!K.tun || require('burrow.tunnel').section(c, iface) == null)
		return { ok: true, run: false, reason: 'not ready to attach' };
	gen++;
	E.ensure_dirs(iface);
	writefile(TD + '/' + iface + '/intent.json', sprintf('%J', { run: true, gen: sprintf('%064x', gen) }));
	ps.instances[name].engine = { gen: sprintf('%064x', gen), pid: 5000 + gen, start: '1', boot: 'b' };
	save_ps(ps);
	return { ok: true, run: true, reason: 'ready', identity: { gen: sprintf('%064x', gen), pid: 5000 + gen, start: '1',
		boot: 'b' } };
};
P.io.verify = function(name, seconds, tag, uci) {
	push(trace, 'verify');
	return verify_ok ? { ok: true } : { ok: false, why: 'no answer' };
};
P.io.reset_recovery = (name) => push(trace, 'reset');
let commit_network = P.io.commit_network;
P.io.commit_network = function(uci) {
	push(trace, 'commit');
	return commit_network(uci);
};
// Whether interface `iface` is written the way a process tunnel's is: proto
// none on the TUN of its name, marked as a process tunnel's.
function proc_iface(iface) {
	let c = u();
	return c.get('network', iface, 'proto') == 'none' && c.get('network', iface, 'device') == iface &&
		c.get('network', iface, 'burrow_tunnel') == 'process' && c.get('network', iface, 'ipv6') == '0';
}
// The last position of `x` in `list`, or -1.
function last_of(list, x) {
	for (let i = length(list) - 1; i >= 0; i--)
		if (list[i] == x)
			return i;
	return -1;
}
// The core makes the TUN (burrow.tun ensure); netifd's ifup does not.
let tun_r = null, tun_asked = [];
P.io.ensure_tun = function(uci, iface) {
	push(trace, 'tun');
	push(tun_asked, [ iface, uci.get('network', iface, 'proto'), uci.get('network', iface, 'auto') ]);
	if (tun_r != null)
		return tun_r;
	K.tun = true;
	return { ok: true, created: true };
};
P.io.ifup = function(iface) {
	push(trace, 'ifup');
	return true;
};
// The rules the core made for the TUNs' addresses, taken out by the removal.
let withdrawn = 0;
P.io.withdraw_tun_rules = function() { withdrawn++; return true; };
P.io.ifdown = function(iface) {
	push(trace, 'ifdown');
	return true;
};
P.io.attach_why = (iface, uid, mtu) => K.tun ? null : 'the TUN does not exist';
P.io.engine_uid = () => 427;
P.io.log = (m) => null;
RC.io.uninstalling = () => false;

function fresh() {
	config();
	sh('rm -rf ' + TD + ' ' + STATE + '/registrations.json ' + STATE + '/accounts ' + RUN + '/burrow_servers_*');
	no_api();
	K = { rules: [], floor: [], table: false, tun: false };
	trace = [];
	owe = false;
	guards_lost = false;
	refuse_act = false;
	refuse_wan = true;
	verify_ok = true;
	tun_r = null;
	tun_asked = [];
	teardowns = [];
	signed_in(1);
	locations();
	let cr = require('burrow.cache').refresh(u(), 'fakeproc');
	if (cr.error != null)
		die('the location list cannot be fetched: ' + cr.error);
}
function rules_of(iface) {
	let out = [];
	u().foreach('network', 'rule', function(s) {
		if (s[RT.MARK] == '1' && s.burrow_iface == iface)
			push(out, s.burrow_role);
	});
	return out;
}
function floors_of(iface) {
	let n = 0;
	for (let t in [ 'route', 'route6' ])
		u().foreach('network', t, function(s) {
			if (s[RT.MARK] == '1' && s.burrow_role == 'floor' && s.burrow_iface == iface)
				n++;
		});
	return n;
}
function alloc_of(name) {
	let rec = R.all()[name];
	return (type(rec) == 'object') ? rec.alloc : null;
}
// Instance `n`'s context with the fake process provider (account acc1):
// its instance keys and the account's session.
function instance_context(n) {
	let res = I.resolve(u(), 'main');
	return I.context(res.provider, { uci: u(), instance: n, settings: { ...res.s, name: n },
		scope: { kind: 'account', id: 'acc1' } });
}
// A draft with the guest network to protect, through the page's calls.
function draft(nets) {
	let r = rpc('create_instance', { instance: 'main', account: 'acc1' });
	let c = u();
	c.set('burrow', 'main', 'source_network', nets || [ 'guest' ]);
	c.set('burrow', 'main', 'routing_table', 'pv_main');
	c.set('burrow', 'main', 'routing_mode', 'steered');
	c.set('burrow', 'main', 'vpn_dns', 'plain');
	c.commit('burrow');
	return r;
}

// ── the daemon's upkeep, on its real event loop ─────────────────────────
// Run by tests/service-stop.sh (a ucode with uloop), with DAEMON defined:
// an account no instance uses, its device-code sign-in recorded up to the
// server list; the daemon (burrow-service) runs until it is stopped with
// SIGTERM, and what its upkeep task, a job child, did is read back from
// the journal and a count kept in a file.
if (global.DAEMON != null) {
	fresh();
	COM.new_account_session('acc1', 1);
	writefile(ACC.login_journal_path('acc1'), sprintf('%J', { provider_epoch: 1, stage: 'cache' }));
	let counted = STATE + '/list-calls';
	ACC.login_io.refresh_list = function(uci, key) {
		writefile(counted, '' + (int(readfile(counted) || '0') + 1));
		return {};
	};
	loadfile(global.DAEMON)();
	let j = ACC.login_journal('acc1');
	let n = int(readfile(counted) || '0');
	ok('the daemon\'s upkeep completes a device-code sign-in no instance uses: the server list once, then done',
		n == 1 && j != null && j.provider_epoch == 1 && j.stage == 'done' && COM.account_session('acc1') == 1,
		{ list_calls: n, journal: j, session: COM.account_session('acc1') });
	exit(fails ? 1 : 0);
}

// ── the draft ────────────────────────────────────────────────────────────
{
	fresh();
	let r = draft();
	ok('a new instance on a process account is a draft: disabled, a process tunnel\'s',
		r.ok === true && r.draft === true && u().get('burrow', 'main', 'enabled') == '0' &&
		u().get('burrow', 'main', 'tunnel') == 'process', r);
	ok('and nothing of it is published', index(trace, 'publish') < 0 && load_ps().instances.main == null, trace);
}

// ── Connect: admission before anything ───────────────────────────────────
{
	fresh();
	draft([ 'wan' ]);
	let r = rpc('apply', { instance: 'main' });
	ok('a network admission refuses: Connect fails and says which', r.state == 'failure' &&
		index(r.error || '', 'claim refused: wan') == 0, r);
	ok('nothing was committed: the draft stays disabled', u().get('burrow', 'main', 'enabled') == '0');
	ok('nothing was published, nothing came up', index(trace, 'publish') < 0 && index(trace, 'ifup') < 0 &&
		load_ps().instances.main == null, trace);
	ok('and no address was taken', alloc_of('main') == null, R.all());
}

// ── Connect: the order ───────────────────────────────────────────────────
{
	fresh();
	draft();
	// Resolvers left on the interface from when it was a WireGuard one.
	let c = u();
	let iface = iface_of('main');
	c.set('network', iface, 'interface');
	c.set('network', iface, 'proto', 'wireguard');
	c.set('network', iface, 'dns', [ '9.9.9.9' ]);
	c.set('network', iface, RT.MARK + '_dns', '9.9.9.9');
	c.commit('network');
	let r = rpc('apply', { instance: 'main' });
	ok('Connect of a draft on the fake process provider succeeds', r.state == 'success', [ r, trace ]);
	ok('it is enabled', u().get('burrow', 'main', 'enabled') == '1');
	ok('admission, then the claims published, then netifd\'s guards',
		before(trace, 'admission', 'publish') && before(trace, 'publish', 'settle'), trace);
	ok('the activation is asked as the user\'s action, after the guards', before(trace, 'settle', 'reconcile:user'),
		trace);
	ok('`ifup` only after the activation, then the reconcile, then the probe',
		before(trace, 'reconcile:user', 'ifup') && before(trace, 'ifup', 'reconcile') &&
		before(trace, 'reconcile', 'verify'), trace);
	ok('the TUN made by the core after the activation, before `ifup`, on the interface written and set to come up',
		before(trace, 'reconcile:user', 'tun') && before(trace, 'tun', 'ifup') && length(tun_asked) >= 1 &&
		tun_asked[0][0] == iface_of('main') && tun_asked[0][1] == 'none' && tun_asked[0][2] == '1', [ trace, tun_asked ]);
	let a = alloc_of('main');
	ok('its address is the core\'s, active', type(a) == 'object' && a.state == 'active' &&
		match(a.v4, /^172\.16\.219\.[0-9]+$/), a);
	ok('the interface is the process tunnel\'s: proto none on its TUN, marked, the address as a /32, no key',
		proc_iface(iface) &&
		sprintf('%J', u().get('network', iface, 'addresses')) == sprintf('%J', [ a.v4 + '/32' ]) &&
		u().get('network', iface, 'private_key') == null && u().get('network', iface, 'auto') == '1',
		u().get_all('network', iface));
	ok('it routes from its address into its own table (ip4table)', u().get('network', iface, 'ip4table') == 'pv_main');
	let sec = require('burrow.tunnel').section(u(), iface);
	ok('its tunnel is written: the endpoint the provider gave', sec != null &&
		match(u().get('network', sec, 'endpoint_host'), /^192\.0\.2\.1[0-2]$/) &&
		u().get('network', sec, 'endpoint_port') == '443', sec ? u().get_all('network', sec) : null);
	ok('no resolvers on a process tunnel\'s interface, and the stale ones are gone',
		u().get('network', iface, 'dns') == null && u().get('network', iface, RT.MARK + '_dns') == null,
		u().get_all('network', iface));
	ok('its steering rule and the floor of its table are in the configuration',
		index(rules_of(iface), 'steer_lookup') >= 0 && floors_of(iface) == 2, [ rules_of(iface), floors_of(iface) ]);
	// Nothing secret in the configuration or the run directory: the
	// provider's store keeps it, the engine's configuration file gets it.
	let conf = sprintf('%J', global.MOCK_UCI);
	let leaked = trim(sh('grep -rlF -e ' + TOKEN + ' -e ' + PASSWORD + ' ' + RUN + ' ' + TD +
		' | grep -v "/curl-" | grep -v "/engine-[0-9a-f]*\\.toml$" || true'));
	ok('nothing secret in the configuration', index(conf, TOKEN) < 0 && index(conf, PASSWORD) < 0);
	ok('nor in the run directory', leaked == '', leaked);
}

// ── Connect of a draft whose interface does not exist yet ───────────────
{
	fresh();
	draft();
	let iface = iface_of('main');
	ok('a draft has no interface yet', u().get('network', iface) == null);
	let r = rpc('apply', { instance: 'main' });
	let sec = require('burrow.tunnel').section(u(), iface);
	ok('Connect writes it, its routing stamped, and its tunnel routes into its table',
		r.state == 'success' && u().get('network', iface, RT.MARK + '_routing') == '1' && sec != null &&
		u().get('network', sec, 'route_allowed_ips') == '1' && u().get('network', iface, 'ip4table') == 'pv_main',
		[ r, u().get_all('network', iface), sec ? u().get_all('network', sec) : null ]);
}

// ── a draft set back after its publication failed ───────────────────────
{
	// The admission: what the others hold cannot be read, so nothing is
	// admitted.
	fresh();
	draft();
	sh('mkdir -p ' + TD);
	writefile(PUB.PUBSTATE, '{');
	let adm = real_admission(u(), 'main', [ 'guest' ]);
	unlink(PUB.PUBSTATE);
	ok('the publication\'s state cannot be read: the admission refuses every claim, and says why',
		type(adm) == 'object' && !length(adm.admitted || []) && length(adm.refused || []) == 1 &&
		index(adm.refused[0].why || '', 'cannot be read') >= 0, adm);

	// The publication holds one network of two; the draft is set back, and
	// the publication that would release it fails.
	fresh();
	draft([ 'guest', 'lan' ]);
	let pubs = 0;
	let real_publish = P.io.publish;
	P.io.publish = function(caller) {
		if (++pubs == 1) {
			fake_publish('update');
			let ps = load_ps();
			ps.instances.main.last_safe_claims = [ { net: 'guest', dev: 'br-guest' } ];
			save_ps(ps);
			return { ok: true };
		}
		return { ok: false, error: 'the publication failed' };
	};
	let r = rpc('apply', { instance: 'main' });
	P.io.publish = real_publish;
	let jobs = map(RC.tick_jobs(u()), (j) => j.key);
	ok('a draft set back while the publication still holds its claim: the tick has a publication to release it',
		r.state == 'failure' && u().get('burrow', 'main', 'enabled') == '0' && load_ps().instances.main != null &&
		index(jobs, 'publish') >= 0, [ r, load_ps().instances.main, jobs ]);
	let pj = filter(RC.tick_jobs(u()), (j) => j.key == 'publish');
	// The tick's job publishes with the real publisher: here its model.
	fake_publish('update');
	jobs = map(RC.tick_jobs(u()), (j) => j.key);
	ok('once a publication released it, the claim is gone and nothing more is owed', length(pj) == 1 &&
		load_ps().instances.main == null && index(jobs, 'publish') < 0, jobs);

	// The draft cannot be set back: it says so, and Connect works later.
	fresh();
	draft();
	pubs = 0;
	P.io.publish = function(caller) {
		pubs++;
		global.MOCK_UCI_REFUSE = [ 'burrow' ];
		return { ok: false, error: 'the publication failed' };
	};
	r = rpc('apply', { instance: 'main' });
	P.io.publish = real_publish;
	global.MOCK_UCI_REFUSE = [];
	// (The mock has no staging: what it holds is not looked at.)
	ok('the draft cannot be set back: Connect fails and says it stays enabled', r.state == 'failure' && pubs == 1 &&
		index(r.error || '', 'could not be set back to a draft') >= 0, r);
	u().set('burrow', 'main', 'enabled', '1');
	r = rpc('apply', { instance: 'main' });
	ok('and Connect, asked again, goes through', r.state == 'success', r);
}

// ── a routing table changed on an enabled instance ──────────────────────
// The steering rule follows the table (it is changed in place, so netifd
// swaps it on the reload with no moment without a rule), the interface's
// table with it, and Apply and the guards' confirmation go through.
{
	fresh();
	draft();
	let r = rpc('apply', { instance: 'main' });
	ok('table change: connected on pv_main first', r.state == 'success', r);
	let iface = iface_of('main');
	let lookups = function() {
		let out = [];
		u().foreach('network', 'rule', function(s) {
			if (s[RT.MARK] == '1' && s.burrow_iface == iface && s.lookup != null)
				push(out, s.burrow_role + ':' + s.lookup);
		});
		return out;
	};
	let c = u();
	c.set('burrow', 'main', 'routing_table', 'pv_other');
	c.commit('burrow');
	let steer_before = filter(lookups(), (x) => index(x, 'steer_lookup:') == 0);
	r = rpc('apply', { instance: 'main' });
	let steer = filter(lookups(), (x) => index(x, 'steer_lookup:') == 0);
	ok('table change: Apply succeeds', r.state == 'success', [ r, lookups() ]);
	ok('table change: one steering rule, into the new table (it was one into the old)',
		length(steer_before) == 1 && steer_before[0] == 'steer_lookup:pv_main' &&
		length(steer) == 1 && steer[0] == 'steer_lookup:pv_other', [ steer_before, steer ]);
	ok('table change: no stamped rule names the old table', length(filter(lookups(), (x) => index(x, ':pv_main') > 0)) == 0,
		lookups());
	ok('table change: the interface takes the new table', u().get('network', iface, 'ip4table') == 'pv_other',
		u().get('network', iface, 'ip4table'));
	ok('table change: the kernel has the rule into the new table', length(filter(K.rules, (x) => x.table == 'pv_other')) >= 1 &&
		length(filter(K.rules, (x) => x.table == 'pv_main')) == 0, K.rules);
	let ro = P.rotate(u(), 'main');
	ok('table change: the guards are confirmed for a rotation', index(ro.error || '', 'protection_not_confirmed') < 0, ro);
}

// ── a table change that stops before the tunnel is written ──────────────
// A process tunnel's route is the core's, into the table its interface
// names: the routing enforcement moves the steering rule and the floor, not
// the interface's table. An Apply that ends there leaves the network looking
// into the new table, where only the floor is: cut off, never into main. The
// tunnel's next write (a Connect, a rotation) brings the interface's table
// and the rules together.
{
	fresh();
	draft();
	let r = rpc('apply', { instance: 'main' });
	ok('failed Apply after a table change: connected on pv_main first', r.state == 'success', r);
	let iface = iface_of('main');
	let c = u();
	c.set('burrow', 'main', 'routing_table', 'pv_other');
	c.commit('burrow');
	let uc = u();
	RT.enforce(uc, COM.load_settings(uc, 'main'));
	uc.commit('network');
	netifd_reload();
	let steer = () => {
		let out = [];
		u().foreach('network', 'rule', function(s) {
			if (s[RT.MARK] == '1' && s.burrow_iface == iface && s.burrow_role == 'steer_lookup')
				push(out, s.lookup);
		});
		return out;
	};
	let floor_in = (t) => {
		let n = 0;
		u().foreach('network', 'route', function(s) {
			if (s[RT.MARK] == '1' && s.burrow_role == 'floor' && s.burrow_iface == iface && s.table == t)
				n++;
		});
		return n;
	};
	ok('failed Apply after a table change: the steering rule looks into the new table, where the floor is',
		join(',', steer()) == 'pv_other' && floor_in('pv_other') == 1, [ steer(), K.floor ]);
	ok('failed Apply after a table change: the interface keeps its table until its tunnel is written',
		u().get('network', iface, 'ip4table') == 'pv_main', u().get('network', iface, 'ip4table'));
	ok('failed Apply after a table change: no steering rule looks into main',
		!length(filter(steer(), (t) => t == 'main' || t == '254' || t == null)), steer());
	// The rotation writes the tunnel, and with it the interface's table and
	// the rules, in one commit.
	let ro = P.rotate(u(), 'main');
	ok('a rotation then: the interface\'s table and the steering rule both on the new table',
		u().get('network', iface, 'ip4table') == 'pv_other' && join(',', steer()) == 'pv_other',
		[ ro, u().get('network', iface, 'ip4table'), steer() ]);
	// The tunnel's write itself carries the rules to the table it writes on
	// the interface, whatever enforced them before.
	let uw = u();
	let st = COM.load_settings(uw, 'main');
	st.routing_table = 'pv_third';
	P.write_tunnel(uw, iface, { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 's1', options: {} },
		{ id: 'g1' }, st);
	ok('the tunnel\'s write brings the steering rule to the table it writes on the interface',
		u().get('network', iface, 'ip4table') == 'pv_third' && join(',', steer()) == 'pv_third',
		[ u().get('network', iface, 'ip4table'), steer() ]);
	// The TLS fingerprint is one of the endpoint's keys: written when the
	// tunnel has one, taken back with the rest, and gone once the tunnel
	// has none.
	let TS = require('burrow.tunnel');
	let fp = () => u().get('network', TS.section(u(), iface), 'tls_profile');
	uw = u();
	P.write_tunnel(uw, iface, { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 's1',
		options: { upstream_protocol: 'http2', tls_profile: 'safari' } }, { id: 'g1' }, st);
	ok('a fingerprint on the tunnel: written into its endpoint section', fp() == 'safari', fp());
	let saved = P.current_tunnel(u(), iface);
	ok('and kept with the endpoint\'s keys for putting it back', saved != null && saved.sec.tls_profile == 'safari',
		saved);
	uw = u();
	P.write_tunnel(uw, iface, { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 's1',
		options: { upstream_protocol: 'http2' } }, { id: 'g1' }, st);
	ok('a tunnel without a fingerprint: the key is gone', fp() == null, fp());
}

// ── the gate: nothing comes up before the guards are confirmed ──────────
{
	fresh();
	draft();
	guards_lost = true;
	let r = rpc('apply', { instance: 'main' });
	ok('guards not confirmed: Connect fails', r.state == 'failure' &&
		index(r.error || '', 'protection_not_activated') == 0, r);
	ok('and nothing was brought up', index(trace, 'ifup') < 0, trace);
	ok('it stays enabled, its networks guarded', u().get('burrow', 'main', 'enabled') == '1' &&
		load_ps().instances.main != null);
}

// ── the activation not committed: the rest of the Connect owed ────────
// The owner's Apply: the drain of offloaded flows failed within it. Its
// networks stay blocked; the daemon's tick, which retries the activation,
// finishes the Connect once the guards are confirmed, never before.
function tunnel_of(name) {
	return require('burrow.tunnel').section(u(), iface_of(name));
}
// The tick's activation, committed (the model: the epoch recorded).
function tick_activates() {
	let ps = load_ps();
	ps.instances.main.activated_epoch = ps.epoch;
	save_ps(ps);
}
{
	fresh();
	draft();
	refuse_act = true;
	let r = rpc('apply', { instance: 'main' });
	ok('the activation not committed: Connect fails with the activation\'s own reason',
		r.state == 'failure' && index(r.error || '', 'protection_not_activated: ' + DRAIN_WHY + ';') == 0, r);
	ok('the reason does not name the activation twice', length(split(r.error || '', 'protection_not_activated')) == 2,
		r.error);
	ok('it says its networks stay blocked and that the router finishes connecting by itself',
		index(r.error || '', '; its networks stay blocked, and the router finishes connecting by itself') > 0 &&
		r.connect_owed === true && r.protected === true, r);
	ok('nothing was brought up and no tunnel written', index(trace, 'ifup') < 0 && tunnel_of('main') == null, trace);
	ok('the rest of the Connect is owed', P.connect_owed('main') === true);
	trace = [];
	ok('the tick while the activation is still not committed: nothing is connected, the Connect still owed',
		P.finish_connect('main') == null && index(trace, 'ifup') < 0 && index(trace, 'admission') < 0 &&
		tunnel_of('main') == null && P.connect_owed('main') === true, trace);
	tick_activates();
	guards_lost = true;
	trace = [];
	ok('activated, but the guards not in the kernel: nothing is connected, the Connect still owed',
		P.finish_connect('main') == null && index(trace, 'ifup') < 0 && tunnel_of('main') == null &&
		P.connect_owed('main') === true, trace);
	guards_lost = false;
	trace = [];
	let f = P.finish_connect('main');
	ok('activated and the guards confirmed: the tick finishes the Connect, through the gate and `ifup`',
		type(f) == 'object' && f.state == 'success' && tunnel_of('main') != null && before(trace, 'admission', 'ifup') &&
		before(trace, 'reconcile:user', 'ifup'), [ f, trace ]);
	ok('nothing is owed after it', P.connect_owed('main') === false);
	trace = [];
	ok('the next tick does nothing', P.finish_connect('main') == null && !length(trace), trace);
}
// What forgets it: the next Connect, whatever it answers; Disable, Clear,
// Delete, the sign-out; the instance disabled by any other way.
{
	let owed_after = function(action) {
		fresh();
		draft();
		refuse_act = true;
		rpc('apply', { instance: 'main' });
		if (!P.connect_owed('main'))
			return 'not owed before';
		refuse_act = false;
		let r = action();
		return { owed: P.connect_owed('main'), r: r };
	};
	let o = owed_after(() => rpc('apply', { instance: 'main' }));
	ok('a Connect that succeeds forgets it', type(o) == 'object' && o.r.state == 'success' && o.owed === false, o);
	o = owed_after(function() {
		let c = u();
		c.set('burrow', 'main', 'source_network', [ 'guest', 'wan' ]);
		c.commit('burrow');
		return rpc('apply', { instance: 'main' });
	});
	ok('a Connect refused before anything (a claim refused) forgets it too', type(o) == 'object' &&
		o.r.state == 'failure' && index(o.r.error || '', 'claim refused') == 0 && o.owed === false, o);
	o = owed_after(() => rpc('disconnect', { instance: 'main' }));
	ok('Disable forgets it', type(o) == 'object' && o.owed === false, o);
	o = owed_after(() => rpc('clear_credentials', { instance: 'main' }));
	ok('Clear forgets it', type(o) == 'object' && o.owed === false, o);
	o = owed_after(() => rpc('logout', { account: 'acc1' }));
	ok('the sign-out forgets it', type(o) == 'object' && o.owed === false, o);
	o = owed_after(() => rpc('delete_instance', { instance: 'main' }));
	ok('Delete forgets it', type(o) == 'object' && o.owed === false, o);
	o = owed_after(() => ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true } }));
	ok('the change to a WireGuard account forgets it', type(o) == 'object' && o.owed === false, o);
	o = owed_after(function() {
		let c = u();
		c.set('burrow', 'main', 'enabled', '0');
		c.commit('burrow');
		tick_activates();
		trace = [];
		let f = P.finish_connect('main');
		return { f: f, ifup: index(trace, 'ifup') >= 0 };
	});
	ok('disabled some other way: the tick connects nothing and forgets it', type(o) == 'object' && o.r.f == null &&
		!o.r.ifup && o.owed === false, o);
}
// An Apply whose process ended between the enforcement and the tunnel
// write (the steering rule loaded, no tunnel yet): its networks would stay
// cut off through every tick. Owed from its enforcement on, it is finished
// by the tick, under the lock: never while another operation holds it.
{
	fresh();
	draft();
	let real_commit = R.io.commit_network;
	R.io.commit_network = function(uci) {
		die('the process ended');
	};
	let died = false;
	try {
		require('burrow.apply').apply(u(), 'main');
	} catch (e) {
		died = true;
	}
	R.io.commit_network = real_commit;
	ok('the Apply ended after the enforcement, before its tunnel write', died && length(K.rules) > 0 &&
		tunnel_of('main') == null, K);
	ok('the Connect it did not finish is owed', P.connect_owed('main') === true);
	trace = [];
	// The tick's job does not wait for it either: its deadline is the
	// other instances' too.
	let held = R.with_instance('main', function() {
		let t0 = clock(true);
		let f = P.finish_connect('main');
		let t1 = clock(true);
		return { f: f, ms: (t1[0] - t0[0]) * 1000 + (t1[1] - t0[1]) / 1000000 };
	}, 0);
	ok('a tick while another operation holds the lock: nothing done, still owed', type(held) == 'object' &&
		held.f == null && index(trace, 'ifup') < 0 && tunnel_of('main') == null && P.connect_owed('main') === true,
		[ held, trace ]);
	ok('and it does not wait for the lock', type(held) == 'object' && held.ms < 1000, held);
	// A Connect of the user's that answers between the tick's first look
	// and its lock: what it settled is not done again.
	let real_with = R.with_instance;
	R.with_instance = function(n, fn, w, h) {
		unlink(TD + '/connect-owed-' + n);
		return real_with(n, fn, w, h);
	};
	trace = [];
	let raced = P.finish_connect('main');
	R.with_instance = real_with;
	ok('a Connect that answered just before the tick had the lock: nothing done again', raced == null &&
		index(trace, 'ifup') < 0 && index(trace, 'admission') < 0, [ raced, trace ]);
	writefile(TD + '/connect-owed-main', '{}\n');
	trace = [];
	let f = P.finish_connect('main');
	ok('the next tick finishes it: the tunnel written, through the gate and `ifup`', type(f) == 'object' &&
		f.state == 'success' && tunnel_of('main') != null && before(trace, 'reconcile:user', 'ifup'), [ f, trace ]);
	ok('and nothing is owed after it', P.connect_owed('main') === false);
}
// An Apply whose process ended inside its enforcement (netifd's guards not
// all loaded): the tick does not enforce, so it could never finish such a
// Connect. Nothing is owed and nothing promised; the networks stay blocked
// until the next Apply, which goes through.
{
	fresh();
	draft();
	let real_settle = P.io.settle_network;
	P.io.settle_network = function() {
		die('the process ended');
	};
	let died = false;
	try {
		require('burrow.apply').apply(u(), 'main');
	} catch (e) {
		died = true;
	}
	P.io.settle_network = real_settle;
	ok('the Apply ended inside its enforcement, after the publication', died && index(trace, 'publish') >= 0 &&
		tunnel_of('main') == null, trace);
	ok('nothing is owed by it', P.connect_owed('main') === false);
	tick_activates();
	trace = [];
	ok('and the tick does nothing for it', P.finish_connect('main') == null && !length(trace), trace);
	let r = rpc('apply', { instance: 'main' });
	ok('the next Apply goes through', r.state == 'success' && tunnel_of('main') != null && P.connect_owed('main') === false,
		r);
}
// A record owed to an instance that is no longer an enabled process
// instance: no job of its own looks at it again, so the tick forgets it,
// under the instance's lock, and a later hand-enable connects nothing by it.
{
	let owed_then = function(change) {
		fresh();
		draft();
		refuse_act = true;
		rpc('apply', { instance: 'main' });
		refuse_act = false;
		if (!P.connect_owed('main'))
			return 'not owed before';
		change(u());
		return { stale: P.stale_owed(u()) };
	};
	let o = owed_then(function(c) {
		c.set('burrow', 'main', 'enabled', '0');
		c.commit('burrow');
	});
	ok('disabled by hand in the configuration: the record is stale', type(o) == 'object' &&
		sprintf('%J', o.stale) == '[ "main" ]', o);
	let held = R.with_instance('main', () => P.forget_stale([ 'main' ]), 0);
	ok('while an operation holds its lock the tick leaves it', sprintf('%J', held) == '[ ]' &&
		P.connect_owed('main') === true, held);
	let c = u();
	c.set('burrow', 'main', 'enabled', '1');
	c.commit('burrow');
	ok('enabled again before the tick forgot it: asked again under the lock, it is kept',
		sprintf('%J', P.forget_stale([ 'main' ])) == '[ ]' && P.connect_owed('main') === true);
	c = u();
	c.set('burrow', 'main', 'enabled', '0');
	c.commit('burrow');
	ok('disabled again: the tick forgets it', sprintf('%J', P.forget_stale([ 'main' ])) == '[ "main" ]' &&
		P.connect_owed('main') === false);
	c = u();
	c.set('burrow', 'main', 'enabled', '1');
	c.commit('burrow');
	tick_activates();
	trace = [];
	ok('enabled by hand later, protected: the tick connects nothing by it', P.finish_connect('main') == null &&
		index(trace, 'ifup') < 0 && tunnel_of('main') == null, trace);
	o = owed_then(function(c) {
		c.delete('burrow', 'main');
		c.commit('burrow');
	});
	ok('its section gone from the configuration: the record is stale, and forgotten', type(o) == 'object' &&
		sprintf('%J', o.stale) == '[ "main" ]' && sprintf('%J', P.forget_stale(o.stale)) == '[ "main" ]' &&
		P.connect_owed('main') === false, o);
	o = owed_then(function(c) {
		c.set('burrow', 'main', 'tunnel', 'wireguard');
		c.delete('burrow', 'main', 'interface');
		c.commit('burrow');
	});
	ok('enabled, but no process instance any more (another kind of tunnel): the record is stale, and forgotten',
		type(o) == 'object' && sprintf('%J', o.stale) == '[ "main" ]' &&
		sprintf('%J', P.forget_stale(o.stale)) == '[ "main" ]' && P.connect_owed('main') === false, o);
	o = owed_then((c) => null);
	ok('an enabled process instance\'s record is not stale', type(o) == 'object' && !length(o.stale), o);
	writefile(TD + '/connect-owed-x..y', '{}\n');
	writefile(TD + '/connect-owed-', '{}\n');
	let st = P.stale_owed(u());
	unlink(TD + '/connect-owed-x..y');
	unlink(TD + '/connect-owed-');
	ok('a file whose name is no instance\'s is not read', !length(filter(st, (n) => n != 'main')), st);
}
// The record cannot be written: nothing is promised.
{
	fresh();
	draft();
	refuse_act = true;
	sh('mkdir -p ' + TD + '/connect-owed-main/x');
	let r = rpc('apply', { instance: 'main' });
	let read_as = P.connect_owed('main');
	sh('rm -rf ' + TD + '/connect-owed-main');
	ok('what is in the record\'s place is not read as a Connect owed', read_as === false, read_as);
	ok('the Connect cannot be recorded as owed: it says to connect again, and promises nothing',
		r.state == 'failure' && index(r.error || '', 'protection_not_activated: ' + DRAIN_WHY + ';') == 0 &&
		index(r.error || '', 'connect again once it is activated') > 0 && index(r.error || '', 'by itself') < 0 &&
		r.connect_owed !== true, r);
}

// ── the gate of each candidate: the guards confirmed again ─────────────
{
	fresh();
	draft();
	// The guards confirmed when the activation was asked, then lost while
	// the registration is written: no candidate is brought up.
	let real_commit = R.io.commit_network;
	R.io.commit_network = function(uci) {
		guards_lost = true;
		return real_commit(uci);
	};
	let r = rpc('apply', { instance: 'main' });
	R.io.commit_network = real_commit;
	ok('guards lost after they were confirmed: no candidate is brought up, Connect fails and says why',
		r.state == 'failure' && index(r.error || '', 'protection_not_confirmed') >= 0 && index(trace, 'ifup') < 0,
		[ r, trace ]);
}

// ── the profile: refused after the guards, not before ───────────────────
{
	fresh();
	draft();
	let c = u();
	c.delete('burrow', 'main', 'routing_table');
	c.commit('burrow');
	let r = rpc('apply', { instance: 'main' });
	ok('an invalid profile fails Connect, after its networks are guarded',
		r.state == 'failure' && index(r.error || '', 'profile invalid') == 0 && r.protected === true &&
		load_ps().instances.main != null, r);
	ok('and nothing came up', index(trace, 'ifup') < 0, trace);
}

// ── rotate ───────────────────────────────────────────────────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	let was = u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway');
	trace = [];
	let r = rpc('rotate_now', { instance: 'main' });
	let now = u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway');
	ok('rotate moves the process tunnel to another server', r.ok === true && now != was && r.server == now, [ r, was ]);
	ok('through the gate, `ifup`, the reconcile and the probe', before(trace, 'ifup', 'reconcile') &&
		before(trace, 'reconcile', 'verify') && index(trace, 'reset') >= 0, trace);
	ok('the engine of the server before stopped, its stop confirmed, before the next server is written and ' +
		'brought up', before(trace, 'stopped', 'commit') && before(trace, 'commit', 'ifup'), trace);
	guards_lost = true;
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	ok('guards not confirmed: no rotation, nothing brought up', r.error != null &&
		index(r.error, 'protection_not_confirmed') == 0 && index(trace, 'ifup') < 0, [ r, trace ]);
	guards_lost = false;
	verify_ok = false;
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	let back = u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway');
	ok('no candidate answers: the tunnel before is put back', r.error != null && back == now, [ r, back, now ]);
	// Its TLS fingerprint with it, whichever way the candidates differ:
	// a saved one comes back after candidates without one, and a tunnel
	// before without one stays without it after candidates that had one.
	{
		let TS = require('burrow.tunnel');
		let fp = () => u().get('network', TS.section(u(), iface), 'tls_profile');
		let cu = u();
		cu.set('network', TS.section(cu, iface), 'tls_profile', 'firefox');
		cu.commit('network');
		trace = [];
		r = rpc('rotate_now', { instance: 'main' });
		ok('a failed rotation restores the saved TLS fingerprint', r.error != null && fp() == 'firefox' &&
			u().get('network', TS.section(u(), iface), 'burrow_gateway') == now, [ r, fp() ]);
		cu = u();
		cu.delete('network', TS.section(cu, iface), 'tls_profile');
		cu.commit('network');
		global.FAKE_TLS = 'safari';
		trace = [];
		r = rpc('rotate_now', { instance: 'main' });
		global.FAKE_TLS = null;
		ok('a failed rotation with fingerprinted candidates leaves the tunnel before without one',
			r.error != null && fp() == null && u().get('network', TS.section(u(), iface), 'burrow_gateway') == now,
			[ r, fp() ]);
	}
	ok('put back the same way: the engine of the last candidate stopped after its probe, then the tunnel written, ' +
		'then `ifup`', last_of(trace, 'verify') >= 0 && last_of(trace, 'verify') < last_of(trace, 'stopped') &&
		last_of(trace, 'stopped') < last_of(trace, 'commit') && last_of(trace, 'commit') < last_of(trace, 'ifup'),
		trace);
	verify_ok = true;
	owe = true;
	trace = [];
	let at = u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway');
	r = rpc('rotate_now', { instance: 'main' });
	ok('the engine running cannot be stopped: no rotation, nothing written, nothing brought up', r.error != null &&
		index(r.error, 'could not be stopped') >= 0 && index(trace, 'commit') < 0 && index(trace, 'ifup') < 0 &&
		u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway') == at, [ r, trace ]);
	owe = false;

	// What the restore says is what it did: one candidate each time.
	let c = u();
	c.set('burrow', 'main', 'max_retries', '1');
	c.commit('burrow');
	verify_ok = false;
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	ok('no candidate answers, the tunnel before put back and its engine running again: it says it is restored',
		r.error != null && r.restored === true && index(r.error, 'restored the previous connection') >= 0 &&
		type(load_ps().instances.main.engine) == 'object', [ r, load_ps().instances.main ]);
	// The publication's state cannot be read once the candidate failed:
	// whether its engine was stopped is not known, so the tunnel before is
	// not written back.
	let real_verify = P.io.verify, ps_held = null;
	P.io.verify = function(name, seconds, tag, uci) {
		let v = real_verify(name, seconds, tag, uci);
		ps_held = readfile(PUB.PUBSTATE);
		writefile(PUB.PUBSTATE, '{');
		return v;
	};
	// The reconcile after it publishes, which writes the state again (here
	// the model's, as it was).
	let real_rc = P.io.reconcile;
	P.io.reconcile = function(name, opts) {
		if (ps_held != null && readfile(PUB.PUBSTATE) == '{')
			writefile(PUB.PUBSTATE, ps_held);
		return real_rc(name, opts);
	};
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	P.io.verify = real_verify;
	P.io.reconcile = real_rc;
	writefile(PUB.PUBSTATE, ps_held);
	ok('the publication\'s state cannot be read after a candidate failed: nothing written back, nothing more ' +
		'brought up, not restored', r.error != null && r.restored !== true && index(r.error, 'cannot be read') >= 0 &&
		length(filter(trace, (x) => x == 'commit')) == 1 && length(filter(trace, (x) => x == 'ifup')) == 1, [ r, trace ]);
	rpc('apply', { instance: 'main' });
	// The state cannot be read right after the publication that stopped
	// the engine before: the stop is not confirmed, nothing is written.
	let real_pub = P.io.publish, pubs = 0;
	P.io.publish = function(caller) {
		let v = real_pub(caller);
		if (++pubs == 1) {
			ps_held = readfile(PUB.PUBSTATE);
			writefile(PUB.PUBSTATE, '{');
		}
		return v;
	};
	P.io.reconcile = function(name, opts) {
		if (ps_held != null && readfile(PUB.PUBSTATE) == '{')
			writefile(PUB.PUBSTATE, ps_held);
		return real_rc(name, opts);
	};
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	P.io.publish = real_pub;
	P.io.reconcile = real_rc;
	if (readfile(PUB.PUBSTATE) == '{')
		writefile(PUB.PUBSTATE, ps_held);
	ok('the state cannot be read after the publication that stopped the engine: the stop is not confirmed, ' +
		'nothing written, nothing brought up', r.error != null && index(r.error, 'cannot be read') >= 0 &&
		index(trace, 'commit') < 0 && index(trace, 'ifup') < 0, [ r, trace ]);
	rpc('apply', { instance: 'main' });
	let real_commit = P.io.commit_network, commits = 0;
	P.io.commit_network = function(uci) {
		if (++commits == 2)
			return false;
		return real_commit(uci);
	};
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	P.io.commit_network = real_commit;
	ok('the tunnel before cannot be written back: not restored, and nothing more brought up', r.error != null &&
		r.restored !== true && commits == 2 && length(filter(trace, (x) => x == 'ifup')) == 1 &&
		index(r.error, 'was not restored') >= 0, [ r, trace ]);
	rpc('apply', { instance: 'main' });
	let real_reconcile = P.io.reconcile, reconciles = 0;
	P.io.reconcile = function(name, opts) {
		if (++reconciles == 2)
			return { ok: false, error: 'the publication failed' };
		return real_reconcile(name, opts);
	};
	trace = [];
	r = rpc('rotate_now', { instance: 'main' });
	P.io.reconcile = real_reconcile;
	ok('the reconcile of the tunnel before fails: not restored, and it says why', r.error != null &&
		r.restored !== true && reconciles == 2 && index(r.error, 'was not restored (the reconcile failed: the ' +
		'publication failed)') >= 0, [ r, load_ps().instances.main ]);
	// The engine of the tunnel before takes a moment to start: the restore
	// waits for it.
	rpc('apply', { instance: 'main' });
	reconciles = 0;
	let waited = null;
	P.io.reconcile = function(name, opts) {
		if (++reconciles == 2) {
			waited = opts.wait_ms;
			if (!(opts.wait_ms >= 100))
				return { ok: true, run: true, reason: 'ready', waiting: true };
		}
		return real_reconcile(name, opts);
	};
	r = rpc('rotate_now', { instance: 'main' });
	P.io.reconcile = real_reconcile;
	ok('the engine of the tunnel before takes a moment to start: the restore waits for it, and it is restored',
		reconciles == 2 && waited >= 100 && r.restored === true, [ r, waited ]);
	// Its engine started, but not seen running in time.
	rpc('apply', { instance: 'main' });
	reconciles = 0;
	P.io.reconcile = function(name, opts) {
		if (++reconciles == 2)
			return { ok: true, run: true, reason: 'ready', waiting: true };
		return real_reconcile(name, opts);
	};
	r = rpc('rotate_now', { instance: 'main' });
	P.io.reconcile = real_reconcile;
	ok('the engine of the tunnel before is not seen running: not restored, and it says why', r.error != null &&
		r.restored !== true && reconciles == 2 && index(r.error, 'was not restored (the engine was not seen running') >= 0,
		r);
	ok('it stays enabled with the tunnel before written, for the daemon\'s reconcile', u().get('burrow', 'main',
		'enabled') == '1' && u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway') != null &&
		length(filter(RC.tick_jobs(u()), (j) => j.key == 'instance main')) == 1, map(RC.tick_jobs(u()), (j) => j.key));
	verify_ok = true;
}

// ── Disable: the guards stay until the stop is confirmed ────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	owe = true;
	trace = [];
	let r = rpc('disconnect', { instance: 'main' });
	ok('a stop that is owed: Disable says so', r.error != null && index(r.error, 'stay guarded') >= 0, r);
	ok('the instance is disabled, its stop asked with teardown disable',
		u().get('burrow', 'main', 'enabled') == '0' && intent_of(iface).teardown == 'disable', intent_of(iface));
	ok('and its guards stay: the steering rule and the floor, the claims published',
		index(rules_of(iface), 'steer_lookup') >= 0 && floors_of(iface) == 2 && load_ps().instances.main != null,
		rules_of(iface));
	ok('nothing was taken down', index(trace, 'ifdown') < 0, trace);
	// The tick: still owed, nothing given back; once paid, given back.
	ok('while the stop is owed, the tick gives nothing back', sprintf('%J', P.teardowns_owed(u())) == '[ ]', P.teardowns_owed(u()));
	owe = false;
	fake_publish('update');
	let owed = P.teardowns_owed(u());
	ok('once the publication released it, the tick sees the guards to give back',
		sprintf('%J', owed) == '[ "main" ]', owed);
	let done = P.finish_teardowns(owed);
	ok('and gives them back', sprintf('%J', done) == '[ "main" ]' && !length(rules_of(iface)) && floors_of(iface) == 0 &&
		u().get('network', iface, 'auto') == '0', [ done, rules_of(iface) ]);
	// A stop that goes through: given back at once, after the release.
	rpc('apply', { instance: 'main' });
	trace = [];
	r = rpc('disconnect', { instance: 'main' });
	ok('Disable with the stop confirmed: the guards go, after the publication released the instance',
		r.ok === true && !length(rules_of(iface)) && floors_of(iface) == 0 && before(trace, 'publish', 'settle') &&
		index(teardowns, 'main:disable') >= 0, [ r, trace, teardowns ]);
	ok('the address stays with the disabled instance', alloc_of('main') != null && alloc_of('main').state == 'active');
	// The interface cannot be kept down: Disable says so.
	rpc('apply', { instance: 'main' });
	let real_commit = P.io.commit_network;
	P.io.commit_network = (uci) => false;
	r = rpc('disconnect', { instance: 'main' });
	P.io.commit_network = real_commit;
	ok('the network configuration cannot be written as the guards are given back: Disable fails and says so',
		r.ok !== true && index(r.error || '', 'could not keep the interface down') >= 0, r);

	// The publication's state cannot be read, and the publication says an
	// engine's stop is not confirmed: nothing says this one was released.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	let ps_held = readfile(PUB.PUBSTATE);
	writefile(PUB.PUBSTATE, '{');
	let real_publish = P.io.publish;
	P.io.publish = (caller) => ({ ok: true, engines: 'main: the engine stop is not confirmed' });
	r = rpc('disconnect', { instance: 'main' });
	P.io.publish = real_publish;
	ok('the publication\'s state cannot be read and an engine\'s stop is not confirmed: Disable fails and says so, ' +
		'its guards stay', r.ok !== true && index(r.error || '', 'cannot be read') >= 0 &&
		index(rules_of(iface), 'steer_lookup') >= 0 && floors_of(iface) == 2, [ r, rules_of(iface) ]);
	ok('nor does the tick give its guards back while that state cannot be read', !length(P.teardowns_owed(u())) &&
		index(map(RC.tick_jobs(u()), (j) => j.key), 'publish') >= 0, map(RC.tick_jobs(u()), (j) => j.key));
	writefile(PUB.PUBSTATE, ps_held);
	r = rpc('disconnect', { instance: 'main' });
	ok('once it can be read, Disable goes through', r.ok === true && !length(rules_of(iface)), r);

	// A state that parses but is of another shape is no better known: its
	// instances not a map, or the instance's entry not a record.
	for (let shape in [ { instances: 7 }, { instances: { main: 'not an instance record' } } ]) {
		rpc('apply', { instance: 'main' });
		let held = readfile(PUB.PUBSTATE);
		writefile(PUB.PUBSTATE, sprintf('%J', shape));
		P.io.publish = (caller) => ({ ok: true, engines: 'main: the engine stop is not confirmed' });
		let d = rpc('disconnect', { instance: 'main' });
		P.io.publish = real_publish;
		ok(sprintf('the publication\'s state is %J and an engine\'s stop is not confirmed: Disable fails and says so, ' +
			'its guards stay', shape), d.ok !== true && index(d.error || '', 'cannot be read') >= 0 &&
			index(rules_of(iface), 'steer_lookup') >= 0 && floors_of(iface) == 2, [ d, rules_of(iface) ]);
		writefile(PUB.PUBSTATE, held);
		rpc('disconnect', { instance: 'main' });
	}

	// Another instance's engine could not be stopped: this one's stop is
	// confirmed all the same.
	rpc('apply', { instance: 'main' });
	P.io.publish = function(caller) {
		let v = fake_publish('update');
		return { ...v, engines: 'other: the engine stop is not confirmed' };
	};
	r = rpc('disconnect', { instance: 'main' });
	P.io.publish = real_publish;
	ok('another instance\'s engine could not be stopped: this one, released, is disabled all the same', r.ok === true &&
		!length(rules_of(iface)), r);
}

// ── the reloads the guards owe ───────────────────────────────────────────
// A reload of the firewall or odhcpd that is refused stays owed (recorded
// before the change is committed) and is paid by the next enforcement,
// which may find nothing left to change.
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	let real_fw = P.io.reload_firewall, real_dh = P.io.reload_odhcpd;
	P.io.reload_firewall = () => false;
	let r = rpc('disconnect', { instance: 'main' });
	P.io.reload_firewall = real_fw;
	ok('the firewall refuses the reload as the guards are given back: Disable fails and says so, the reload owed',
		r.ok !== true && index(r.error || '', 'firewall reload') >= 0 && RT.firewall_owed(), r);
	let reloads = 0;
	P.io.reload_firewall = function() { reloads++; return true; };
	r = rpc('disconnect', { instance: 'main' });
	P.io.reload_firewall = real_fw;
	ok('asked again: the owed reload is paid, nothing more owed', r.ok === true && reloads >= 1 && !RT.firewall_owed(),
		[ r, reloads ]);
	// odhcpd's, owed from before: Connect pays it first.
	RT.owe_odhcpd();
	P.io.reload_odhcpd = () => false;
	r = rpc('apply', { instance: 'main' });
	P.io.reload_odhcpd = real_dh;
	ok('an odhcpd reload owed from before is refused: Connect fails and says so, still owed', r.state == 'failure' &&
		index(r.error || '', 'odhcpd reload') >= 0 && RT.odhcpd_owed(), r);
	r = rpc('apply', { instance: 'main' });
	ok('Connect again: it is paid, and it goes through', r.state == 'success' && !RT.odhcpd_owed(), r);
}

// ── Clear and the sign-out: every guard stays ───────────────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	let a = alloc_of('main');
	let r = rpc('clear_credentials', { instance: 'main' });
	ok('Clear stops the engine with teardown clear', r.ok === true && index(teardowns, 'main:clear') >= 0, [ r, teardowns ]);
	ok('its registration is forgotten, its address kept', R.read('main') == null &&
		alloc_of('main') != null && alloc_of('main').v4 == a.v4, R.all());
	ok('its tunnel is off the interface; its guards and its claims stay; it stays enabled',
		require('burrow.tunnel').section(u(), iface) == null && index(rules_of(iface), 'steer_lookup') >= 0 &&
		floors_of(iface) == 2 && load_ps().instances.main != null && u().get('burrow', 'main', 'enabled') == '1');
	ok('nothing was taken down by netifd', index(trace, 'ifdown') < 0);
	// Connect again, then sign out.
	r = rpc('apply', { instance: 'main' });
	teardowns = [];
	r = rpc('logout', { account: 'acc1' });
	ok('signing out stops the process tunnel with teardown clear, and signs out', r.ok === true &&
		index(teardowns, 'main:clear') >= 0, [ r, teardowns ]);
	ok('its guards and claims stay, it stays enabled: blocked, not leaking', index(rules_of(iface), 'steer_lookup') >= 0 &&
		load_ps().instances.main != null && u().get('burrow', 'main', 'enabled') == '1');
	signed_in(2);
	rpc('apply', { instance: 'main' });
	owe = true;
	r = rpc('logout', { account: 'acc1' });
	ok('a stop that is owed: not signed out', r.error != null && index(r.error, 'not signed out') >= 0, r);
}

// ── Delete: nothing deleted before the stop is confirmed ────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	owe = true;
	let r = rpc('delete_instance', { instance: 'main' });
	ok('a stop that is owed: Delete deletes nothing, says so', r.error != null && index(r.error, 'was not deleted') >= 0 &&
		u().get('burrow', 'main') == 'instance' && u().get('network', iface) != null && alloc_of('main') != null &&
		index(rules_of(iface), 'steer_lookup') >= 0, r);
	ok('it is disabled, its stop asked with teardown delete', u().get('burrow', 'main', 'enabled') == '0' &&
		intent_of(iface).teardown == 'delete');
	owe = false;
	r = rpc('delete_instance', { instance: 'main' });
	ok('the stop confirmed: Delete removes the instance, its interface and its tunnel', r.ok === true &&
		u().get('burrow', 'main') == null && u().get('network', iface) == null &&
		require('burrow.tunnel').section(u(), iface) == null, r);
	ok('its guards and floor are gone, its address released', !length(rules_of(iface)) && floors_of(iface) == 0 &&
		R.all().main == null, R.all());
}

// ── Clear and Delete: an answer only once the cleanup is durable ────────
{
	let real_store = R.io.write_store;
	let gave_up = [];
	let real_call = I.call;
	I.call = function(prov, fname, opts, args) {
		if (fname == 'unregister_key')
			push(gave_up, fname);
		return real_call(prov, fname, opts, args);
	};
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	let rec = R.read('main');
	R.io.write_store = (all) => false;
	let r = rpc('clear_credentials', { instance: 'main' });
	R.io.write_store = real_store;
	ok('the store refuses the write: Clear fails and says so, the registration kept and not given up',
		r.ok !== true && index(r.error || '', 'was not cleared') >= 0 && R.read('main') != null &&
		R.read('main').gen === rec.gen && !length(gave_up), [ r, R.read('main'), gave_up ]);
	r = rpc('clear_credentials', { instance: 'main' });
	ok('asked again once the store can be written: cleared, given up, the address kept', r.ok === true &&
		R.read('main') == null && length(gave_up) == 1 && alloc_of('main') != null, [ r, R.all(), gave_up ]);
	// The interface cannot be committed.
	rpc('apply', { instance: 'main' });
	let real_commit = P.io.commit_network;
	P.io.commit_network = (uci) => false;
	r = rpc('clear_credentials', { instance: 'main' });
	P.io.commit_network = real_commit;
	// (The mock's changes are in place before their commit: what is left on
	// the interface is not looked at here.)
	ok('the interface cannot be written: Clear fails and says so', r.ok !== true &&
		index(r.error || '', 'could not be taken off the interface') >= 0, r);
	r = rpc('clear_credentials', { instance: 'main' });
	ok('asked again: its tunnel is off the interface', r.ok === true &&
		require('burrow.tunnel').section(u(), iface) == null, r);

	// Delete.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	let a = alloc_of('main');
	R.io.write_store = (all) => false;
	r = rpc('delete_instance', { instance: 'main' });
	R.io.write_store = real_store;
	ok('the store refuses the write: Delete fails and says so, and keeps the instance, its registration and its address',
		r.ok !== true && index(r.error || '', 'was not deleted') >= 0 && u().get('burrow', 'main') == 'instance' &&
		u().get('network', iface) != null && R.read('main') != null && alloc_of('main') != null &&
		alloc_of('main').v4 == a.v4, [ r, R.all() ]);
	ok('it stays disabled and guarded', u().get('burrow', 'main', 'enabled') == '0' &&
		index(rules_of(iface), 'steer_lookup') >= 0);
	r = rpc('delete_instance', { instance: 'main' });
	ok('asked again once the store can be written: deleted, nothing of it left in the store or the configuration',
		r.ok === true && R.all().main == null && u().get('burrow', 'main') == null && u().get('network', iface) == null,
		[ r, R.all() ]);

	// Clear, the store unreadable: what it holds is not known.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	let gw = u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway');
	let held = readfile(R.STORE);
	let n = length(gave_up);
	teardowns = [];
	writefile(R.STORE, '{');
	r = rpc('clear_credentials', { instance: 'main' });
	writefile(R.STORE, held);
	ok('the store cannot be read: Clear fails and says so, and changes nothing', r.ok !== true &&
		index(r.error || '', 'cannot be read') >= 0 && R.read('main') != null && length(gave_up) == n &&
		!length(teardowns) && gw != null &&
		u().get('network', require('burrow.tunnel').section(u(), iface), 'burrow_gateway') == gw, [ r, teardowns ]);
	r = rpc('clear_credentials', { instance: 'main' });
	ok('asked again once it can be read: cleared, the registration forgotten', r.ok === true &&
		R.read('main') == null && length(gave_up) == n + 1, [ r, R.all() ]);

	// Delete, the store unreadable.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	held = readfile(R.STORE);
	writefile(R.STORE, '{');
	r = rpc('delete_instance', { instance: 'main' });
	let left = u().get('burrow', 'main');
	writefile(R.STORE, held);
	ok('the store cannot be read: Delete fails and keeps the instance', r.ok !== true && left == 'instance', r);
	r = rpc('delete_instance', { instance: 'main' });
	ok('asked again once it can be read: deleted, nothing of it left in the store', r.ok === true &&
		R.all().main == null && u().get('burrow', 'main') == null, [ r, R.all() ]);

	// Delete, the network configuration refused: a commit that is refused
	// leaves what was committed before (the mock has no staging: the
	// refusal puts the last committed network back).
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	let copy = (x) => json(sprintf('%J', x));
	let durable = copy(global.MOCK_UCI.network);
	let refused = 0;
	real_commit = P.io.commit_network;
	P.io.commit_network = function(uci) {
		// The commit that takes its interface out of the configuration.
		if (uci.get('network', iface) == null) {
			refused++;
			global.MOCK_UCI.network = copy(durable);
			return false;
		}
		let done = real_commit(uci);
		if (done)
			durable = copy(global.MOCK_UCI.network);
		return done;
	};
	r = rpc('delete_instance', { instance: 'main' });
	P.io.commit_network = real_commit;
	ok('its interface cannot be removed from the network configuration: Delete fails and says so, and keeps ' +
		'the instance, disabled', r.ok !== true && refused == 1 && index(r.error || '', 'was not deleted') >= 0 &&
		u().get('burrow', 'main') == 'instance' && u().get('burrow', 'main', 'enabled') == '0' &&
		u().get('network', iface) != null, [ r, refused ]);
	r = rpc('delete_instance', { instance: 'main' });
	ok('asked again once it can be written: deleted, nothing of it left: its interface, its tunnel, its ' +
		'registration, its address', r.ok === true && u().get('burrow', 'main') == null &&
		u().get('network', iface) == null && require('burrow.tunnel').section(u(), iface) == null &&
		R.all().main == null, [ r, R.all() ]);

	// Delete, its guards not given back: the interface cannot be kept down
	// (that commit refused, the rest written).
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	refused = 0;
	real_commit = P.io.commit_network;
	P.io.commit_network = function(uci) {
		if (uci.get('network', iface) != null && uci.get('network', iface, 'auto') == '0') {
			refused++;
			global.MOCK_UCI.network[iface].auto = '1';
			return false;
		}
		return real_commit(uci);
	};
	r = rpc('delete_instance', { instance: 'main' });
	P.io.commit_network = real_commit;
	ok('its guards cannot be given back in full: Delete fails and says so, and keeps the instance and its interface',
		r.ok !== true && refused >= 1 && index(r.error || '', 'routing guards could not be given back') >= 0 &&
		u().get('burrow', 'main') == 'instance' && u().get('network', iface) != null, [ r, refused ]);
	r = rpc('delete_instance', { instance: 'main' });
	ok('asked again: deleted, its interface gone', r.ok === true && u().get('burrow', 'main') == null &&
		u().get('network', iface) == null, r);

	// Delete, the account's store of keys unreadable: the instance's keys
	// in it cannot be dropped.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	const CTX = require('burrow.ctx');
	let ks = CTX.store_path({ kind: 'account', id: 'acc1' });
	let keys_held = readfile(ks);
	writefile(ks, '{');
	r = rpc('delete_instance', { instance: 'main' });
	left = u().get('burrow', 'main');
	writefile(ks, keys_held);
	ok('the account\'s store of keys cannot be read: Delete fails and says so, and keeps the instance',
		keys_held != null && r.ok !== true && index(r.error || '', 'its keys could not be removed') >= 0 &&
		left == 'instance', r);
	r = rpc('delete_instance', { instance: 'main' });
	let doc = json(readfile(ks) || '{}');
	ok('asked again once it can be read: deleted, no keys of it left in the account\'s store', r.ok === true &&
		u().get('burrow', 'main') == null && (type(doc.instances) != 'object' || doc.instances.main == null),
		[ r, doc.instances ]);

	// Clear: the instance's own keys go, whatever the provider answers to
	// the give-up; the account's session stays.
	fresh();
	let prov = I.provider('fakeproc').provider;
	let real_register = prov.register_key, real_unregister = prov.unregister_key;
	prov.register_key = function(ctx, key, prev, opts) {
		let v = real_register(ctx, key, prev, opts);
		if (v.ok)
			ctx.instance_secrets.set('identity_seed', 'local-private-material');
		return v;
	};
	prov.unregister_key = (ctx, record) => ({ ok: false, error: { code: 'network', message: 'give-up unavailable' } });
	draft();
	rpc('apply', { instance: 'main' });
	let own = instance_context('main');
	let seeded = own.instance_secrets.get('identity_seed');
	r = rpc('clear_credentials', { instance: 'main' });
	ok('Clear, the give-up refused by the provider: the instance\'s keys are dropped, the account\'s session kept',
		seeded != null && r.ok === true && own.instance_secrets.get('identity_seed') == null &&
		own.secrets.get('session') != null, [ r, seeded ]);
	// The account's store cannot be read: the clear is not done, and asked
	// again (its registration already forgotten) it drops them.
	rpc('apply', { instance: 'main' });
	ks = CTX.store_path({ kind: 'account', id: 'acc1' });
	keys_held = readfile(ks);
	writefile(ks, '{');
	r = rpc('clear_credentials', { instance: 'main' });
	writefile(ks, keys_held);
	ok('the account\'s store of keys cannot be read: Clear fails and says so', r.ok !== true &&
		index(r.error || '', 'its keys could not be removed') >= 0 && R.read('main') == null, r);
	ok('the instance\'s keys are still there until it is asked again', instance_context('main').instance_secrets.get(
		'identity_seed') != null);
	r = rpc('clear_credentials', { instance: 'main' });
	ok('asked again: cleared, its keys dropped, the account\'s session kept', r.ok === true &&
		instance_context('main').instance_secrets.get('identity_seed') == null &&
		instance_context('main').secrets.get('session') != null, r);
	prov.register_key = real_register;
	prov.unregister_key = real_unregister;

	// Delete drops its own keys only.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	rpc('create_instance', { instance: 'peer', account: 'acc1' });
	own = instance_context('main');
	let peer = instance_context('peer');
	let saved = own.instance_secrets.set('identity_seed', 'own-material') &&
		peer.instance_secrets.set('identity_seed', 'peer-material');
	r = rpc('delete_instance', { instance: 'main' });
	ok('Delete drops its own keys, and keeps the other instance\'s and the account\'s session', saved && r.ok === true &&
		own.instance_secrets.get('identity_seed') == null && peer.instance_secrets.get('identity_seed') == 'peer-material' &&
		peer.secrets.get('session') != null, r);

	// Delete, its section's removal refused: a commit that is refused leaves
	// the section as committed before.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	iface = iface_of('main');
	let kept_burrow = null;
	real_commit = P.io.commit_network;
	P.io.commit_network = function(uci) {
		let v = real_commit(uci);
		// Its interface removed: the next commit is the section's.
		if (v && uci.get('network', iface) == null) {
			kept_burrow = copy(global.MOCK_UCI.burrow);
			global.MOCK_UCI_REFUSE = [ 'burrow' ];
		}
		return v;
	};
	r = rpc('delete_instance', { instance: 'main' });
	P.io.commit_network = real_commit;
	global.MOCK_UCI_REFUSE = [];
	if (kept_burrow != null)
		global.MOCK_UCI.burrow = kept_burrow;
	ok('its section cannot be removed from the configuration: Delete fails and says so, and the instance stays',
		kept_burrow != null && r.ok !== true && index(r.error || '', 'its section could not be removed') >= 0 &&
		u().get('burrow', 'main') == 'instance', r);
	r = rpc('delete_instance', { instance: 'main' });
	ok('asked again: deleted, nothing of it left', r.ok === true && u().get('burrow', 'main') == null &&
		R.all().main == null, [ r, R.all() ]);

	// Delete, netifd refuses the reload of the removal: deleted when the
	// reload is recorded as owed (the tick pays it), kept when it cannot be.
	for (let recordable in [ false, true ]) {
		fresh();
		draft();
		rpc('apply', { instance: 'main' });
		iface = iface_of('main');
		let rec_ok = recordable;
		let real_settle = P.io.settle_network, real_write = COM.atomic_write, real_run = COM.run;
		let refuse = true, reloads = 0, loaded = true;
		COM.run = function(argv) {
			if (argv[0] == 'ubus' && index(argv, 'network') >= 0 && index(argv, 'reload') >= 0) {
				reloads++;
				if (refuse)
					return { code: 1, stdout: '', stderr: 'refused' };
				loaded = (u().get('network', iface) != null);
				return { code: 0, stdout: '{}', stderr: '' };
			}
			return real_run(argv);
		};
		COM.atomic_write = function(path, data, mode) {
			if (!rec_ok && path == RT.PENDING_FILE)
				return false;
			return real_write(path, data, mode);
		};
		// The settle of the removal is the real one.
		P.io.settle_network = function() {
			return (u().get('network', iface) != null) ? real_settle() : RT.settle_network();
		};
		r = rpc('delete_instance', { instance: 'main' });
		let owed = RT.network_pending(), left = u().get('burrow', 'main');
		refuse = false;
		COM.atomic_write = real_write;
		if (!recordable) {
			ok('netifd refuses the reload of the removal and it cannot be recorded as owed: Delete fails and says ' +
				'so, and the instance stays', r.ok !== true && index(r.error || '', 'could not be recorded as owed') >= 0 &&
				left == 'instance' && !owed, [ r, owed, left ]);
			r = rpc('delete_instance', { instance: 'main' });
			ok('asked again once netifd takes it: deleted, the removal loaded', r.ok === true &&
				u().get('burrow', 'main') == null && !loaded, [ r, loaded ]);
		} else {
			let paid = RT.activate_network();
			ok('netifd refuses the reload of the removal, recorded as owed: deleted, and the owed reload loads it',
				r.ok === true && left == null && owed && paid && !RT.network_pending() && !loaded, [ r, owed, loaded ]);
		}
		COM.run = real_run;
		P.io.settle_network = real_settle;
	}
	I.call = real_call;
}

// ── the change of account ────────────────────────────────────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	let r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true } });
	ok('to a WireGuard account: the engine stopped with teardown disable, the address released',
		index(teardowns, 'main:disable') >= 0 && alloc_of('main') == null, [ r, teardowns, R.all() ]);
	ok('it is no longer a process tunnel\'s: proto wireguard, no device or mark of the TUN',
		u().get('burrow', 'main', 'tunnel') == null && u().get('network', iface, 'proto') == 'wireguard' &&
		u().get('network', iface, 'device') == null && u().get('network', iface, 'burrow_tunnel') == null &&
		u().get('network', iface, 'ipv6') == null &&
		!require('burrow.tunnel').is_process_iface(u(), iface), u().get_all('network', iface));
	ok('its steering rule stays: its networks are blocked until it connects again',
		index(rules_of(iface), 'steer_lookup') >= 0, rules_of(iface));
}
{
	fresh();
	let c = u();
	c.set('burrow', 'wgi', 'instance');
	c.set('burrow', 'wgi', 'interface', 'wg7');
	c.set('burrow', 'wgi', 'account', 'wgacct2');
	c.set('burrow', 'wgi', 'enabled', '1');
	c.commit('burrow');
	let r = ACC.set_instance_account(u(), 'wgi', 'acc1', { confirm: { all: true } });
	ok('a WireGuard instance whose profile a process tunnel cannot run is not moved to a process account',
		r.ok !== true && u().get('burrow', 'wgi', 'account') == 'wgacct2' && u().get('burrow', 'wgi', 'tunnel') == null &&
		u().get('burrow', 'wgi', 'account_pending') == null, r);
}

// Its MTU does not come along when burrow had set it: a process tunnel runs
// with 1280, or with what the user set for the instance.
for (let own in [ null, '1400' ]) {
	fresh();
	let c = u();
	c.set('burrow', 'wgm', 'instance');
	for (let k, v in { interface: 'wg6', account: 'wgacct2', enabled: '1', killswitch: '1', ipv6_mode: 'block',
		source_network: [ 'guest' ], routing_table: 'pv_wgm', mtu: own })
		if (v != null)
			c.set('burrow', 'wgm', k, v);
	c.commit('burrow');
	c.set('network', 'wg6', 'interface');
	for (let k, v in { proto: 'wireguard', vpn_type: 'burrow', mtu: own || '1380', burrow_wan_mtu: '1460' })
		c.set('network', 'wg6', k, v);
	c.commit('network');
	writefile(STATE + '/ubus-reload-ok', '');
	let r = ACC.set_instance_account(u(), 'wgm', 'acc1', { confirm: { all: true } });
	let a = rpc('apply', { instance: 'wgm' });
	unlink(STATE + '/ubus-reload-ok');
	ok('a WireGuard instance moved to a process account runs with ' + (own ? 'its own MTU' : 'the process tunnel\'s MTU'),
		r.ok === true && u().get('network', 'wg6', 'proto') == 'none' && u().get('network', 'wg6', 'mtu') == (own || '1280'),
		[ r, a, u().get_all('network', 'wg6') ]);
}

// A WireGuard instance set up as a process tunnel needs. Its VPN DNS off
// (unset, empty) stays off: a process tunnel runs with it as WireGuard
// does, burrow not touching DNS. Another provider's variant becomes the
// new provider's first.
for (let v in [ null, '', 'custom', 'nosuch' ]) {
	fresh();
	let c = u();
	c.set('burrow', 'wgd', 'instance');
	c.set('burrow', 'wgd', 'interface', 'wg8');
	c.set('burrow', 'wgd', 'account', 'wgacct2');
	c.set('burrow', 'wgd', 'enabled', '1');
	c.set('burrow', 'wgd', 'killswitch', '1');
	c.set('burrow', 'wgd', 'ipv6_mode', 'block');
	c.set('burrow', 'wgd', 'source_network', [ 'guest' ]);
	c.set('burrow', 'wgd', 'routing_table', 'pv_wgd');
	if (v != null)
		c.set('burrow', 'wgd', 'vpn_dns', v);
	c.commit('burrow');
	let first = I.provider('fakeproc').provider.capabilities.dns[0].id;
	let r = ACC.set_instance_account(u(), 'wgd', 'acc1', { confirm: { all: true } });
	let want = (v == null || v == '') ? v : first;
	ok('a WireGuard instance with the VPN DNS ' + ((v == null) ? 'unset' : sprintf('%J', v)) +
		' moves to a process account, ' + ((want == first) ? 'with the provider\'s first DNS variant' : 'its DNS left so'),
		r.ok === true && (u().get('burrow', 'wgd', 'vpn_dns') || '') == (want || '') &&
		u().get('burrow', 'wgd', 'account') == 'acc1', r);
}
{
	// The same, off: it stays off, in the preview and in the change.
	fresh();
	let c = u();
	c.set('burrow', 'wgd', 'instance');
	c.set('burrow', 'wgd', 'interface', 'wg8');
	c.set('burrow', 'wgd', 'account', 'wgacct2');
	c.set('burrow', 'wgd', 'enabled', '1');
	c.set('burrow', 'wgd', 'killswitch', '1');
	c.set('burrow', 'wgd', 'ipv6_mode', 'block');
	c.set('burrow', 'wgd', 'source_network', [ 'guest' ]);
	c.set('burrow', 'wgd', 'routing_table', 'pv_wgd');
	c.set('burrow', 'wgd', 'vpn_dns', 'off');
	c.commit('burrow');
	let first = I.provider('fakeproc').provider.capabilities.dns[0].id;
	let r = ACC.set_instance_account(u(), 'wgd', 'acc1', { confirm: { all: true }, preview: true });
	ok('a WireGuard instance with its VPN DNS off may move to a process account: it stays off, said',
		r.ok === true && r.plan.set.vpn_dns == null &&
		!length(filter(r.plan.notes, (n) => index(n, first) >= 0)) &&
		length(filter(r.plan.notes, (n) => index(n, 'VPN DNS stays off') >= 0)) == 1, r);
	r = ACC.set_instance_account(u(), 'wgd', 'acc1', { confirm: { all: true } });
	ok('and the change is made with it off', r.ok === true && u().get('burrow', 'wgd', 'vpn_dns') == 'off' &&
		u().get('burrow', 'wgd', 'account') == 'acc1', r);
}
{
	// What a process tunnel runs with whatever is stored, the change stores
	// and says: the kill switch on, IPv6 blocked, and, with none set, the
	// interface's name as its routing table.
	fresh();
	let c = u();
	c.set('burrow', 'wgk', 'instance');
	c.set('burrow', 'wgk', 'interface', 'wg9');
	c.set('burrow', 'wgk', 'account', 'wgacct2');
	c.set('burrow', 'wgk', 'killswitch', '0');
	c.set('burrow', 'wgk', 'ipv6_mode', 'off');
	c.set('burrow', 'wgk', 'source_network', [ 'guest' ]);
	c.set('burrow', 'wgk', 'vpn_dns', 'off');
	c.commit('burrow');
	let said = (r, what) => length(filter((r.plan || {}).notes || [], (n) => index(n, what) >= 0)) == 1;
	let r = ACC.set_instance_account(u(), 'wgk', 'acc1', { confirm: { all: true }, preview: true });
	ok('moved to a process account, the kill switch is stored on, said', r.ok === true &&
		r.plan.set.killswitch === '1' && said(r, 'kill switch'), r);
	ok('and the preview writes none of it', u().get('burrow', 'wgk', 'killswitch') == '0' &&
		u().get('burrow', 'wgk', 'ipv6_mode') == 'off' && u().get('burrow', 'wgk', 'routing_table') == null);
	ok('IPv6 is stored blocked, said', r.ok === true && r.plan.set.ipv6_mode === 'block' && said(r, 'IPv6'), r);
	ok('a routing table is the interface\'s name when none is set, said', r.ok === true &&
		r.plan.set.routing_table === 'wg9' && said(r, 'wg9'), r);
	r = ACC.set_instance_account(u(), 'wgk', 'acc1', { confirm: { all: true } });
	ok('and the change writes them', r.ok === true && u().get('burrow', 'wgk', 'killswitch') == '1' &&
		u().get('burrow', 'wgk', 'ipv6_mode') == 'block' && u().get('burrow', 'wgk', 'routing_table') == 'wg9', r);

	fresh();
	c = u();
	c.set('burrow', 'wgs', 'instance');
	c.set('burrow', 'wgs', 'interface', 'wg6');
	c.set('burrow', 'wgs', 'account', 'wgacct2');
	c.set('burrow', 'wgs', 'killswitch', '1');
	c.set('burrow', 'wgs', 'source_network', [ 'guest' ]);
	c.set('burrow', 'wgs', 'routing_table', 'pv_wgs');
	c.set('burrow', 'wgs', 'vpn_dns', 'off');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'wgs', 'acc1', { confirm: { all: true }, preview: true });
	ok('what is already so is neither set nor said', r.ok === true && r.plan.set.killswitch == null &&
		r.plan.set.ipv6_mode == null && r.plan.set.routing_table == null &&
		!said(r, 'kill switch') && !said(r, 'IPv6') && !said(r, 'routing table'), r);

	// Routing only the user can choose is refused, every part of it named
	// at once; what the change sets itself is not among them.
	fresh();
	c = u();
	c.set('burrow', 'wga', 'instance');
	c.set('burrow', 'wga', 'interface', 'wg5');
	c.set('burrow', 'wga', 'account', 'wgacct2');
	c.set('burrow', 'wga', 'auto_routing', '1');
	c.set('burrow', 'wga', 'vpn_dns', 'off');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'wga', 'acc1', { confirm: { all: true }, preview: true });
	let has = (what) => length(filter(r.problems || [], (p) => index(p, what) >= 0)) == 1;
	ok('all LAN traffic through the VPN is refused with every problem listed, none of what the change sets',
		r.ok !== true && r.stage === 0 && has('automatic routing') && has('source network') &&
		!has('routing table') && !has('kill switch') && !has('IPv6') && !has('DNS'), r);
	ok('and a refusal carries no plan to confirm', r.plan == null && r.needs == null, r);

	// Back to WireGuard: the protection the tunnel ran with stays, said,
	// rather than whatever was stored under it.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'main', 'killswitch', '0');
	c.set('burrow', 'main', 'ipv6_mode', 'auto');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
	ok('moved to WireGuard, the kill switch it ran with stays on, said', r.ok === true &&
		r.plan.set.killswitch === '1' && said(r, 'kill switch'), r);
	ok('and IPv6 stays blocked, said', r.ok === true && r.plan.set.ipv6_mode === 'block' && said(r, 'IPv6'), r);
	ok('its routing table is its own already: not set', r.ok === true && r.plan.set.routing_table == null, r);

	// The same once its tunnel ran, when a process tunnel's settings read
	// as forced: what the section stores decides. Made without the page
	// (nothing of either stored: the kill switch reads off, IPv6 blocked),
	// or stored off and auto by hand.
	for (let store in [ {}, { killswitch: '0', ipv6_mode: 'auto' } ]) {
		fresh();
		draft();
		c = u();
		for (let k, v in store)
			c.set('burrow', 'main', k, v);
		c.set('burrow', 'main', 'enabled', '1');
		c.commit('burrow');
		let st = rpc('apply', { instance: 'main' });
		r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
		ok(sprintf('an instance whose tunnel ran (stored %J), moved to WireGuard: the kill switch stays on, said', store),
			st.state == 'success' && r.ok === true && r.plan.set.killswitch === '1' && said(r, 'kill switch'), [ st, r ]);
		ok(sprintf('and IPv6 by what is stored (%J)', store), r.ok === true && (store.ipv6_mode
			? (r.plan.set.ipv6_mode === 'block' && said(r, 'IPv6'))
			: (r.plan.set.ipv6_mode == null && !said(r, 'IPv6'))), r);
		r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true } });
		let after = COM.load_settings(u(), 'main');
		ok(sprintf('and it comes out as WireGuard with the kill switch on and IPv6 blocked (%J)', store), r.ok === true &&
			u().get('network', iface_of('main'), 'proto') != 'burrowtun' &&
			after.killswitch === true && after.ipv6_mode == 'block', [ r, after ]);
	}
	// Stored as the page saves it: nothing to set, nothing said.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'main', 'killswitch', '1');
	c.set('burrow', 'main', 'ipv6_mode', 'block');
	c.set('burrow', 'main', 'enabled', '1');
	c.commit('burrow');
	rpc('apply', { instance: 'main' });
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
	ok('stored on and blocked, the way back sets and says nothing of either', r.ok === true &&
		r.plan.set.killswitch == null && r.plan.set.ipv6_mode == null && !said(r, 'kill switch') && !said(r, 'IPv6'), r);

	// A stored IPv6 mode that is none of the three reads as blocked
	// already: nothing of it to set or say.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'main', 'killswitch', '1');
	c.set('burrow', 'main', 'ipv6_mode', 'sideways');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
	ok('a stored IPv6 mode that is none of the three reads as blocked: neither set nor said', r.ok === true &&
		r.plan.set.ipv6_mode == null && !said(r, 'IPv6'), r);

	// The way back that also needs a confirmation: the answer asking for
	// it already carries the kill switch.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'main', 'hop_mode', 'onion');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { preview: true });
	ok('the way back asking for a confirmation carries the kill switch, said', r.code == 'confirm' &&
		r.plan.set.killswitch === '1' && said(r, 'kill switch'), r);

	// A change left pending part of the way and tried again: the kill
	// switch is decided from the section as on the first try.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'main', 'account_pending', 'wgacct2');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
	ok('a change pending and tried again still sets the kill switch, said', r.ok === true &&
		r.plan.set.killswitch === '1' && said(r, 'kill switch'), r);

	// Between two process accounts the protection stays, as the tunnel
	// ran with it, and is stored so.
	fresh();
	draft();
	c = u();
	c.set('burrow', 'acc3', 'account');
	c.set('burrow', 'acc3', 'provider', 'fakeproc');
	c.set('burrow', 'acc3', 'label', 'Process 3');
	c.set('burrow', 'acc3', 'n', '3');
	c.set('burrow', 'main', 'killswitch', '0');
	c.set('burrow', 'main', 'ipv6_mode', 'auto');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'acc3', { confirm: { all: true }, preview: true });
	let stays = (what) => length(filter((r.plan || {}).notes || [], (n) => index(n, what) >= 0 && index(n, 'stays') >= 0)) == 1;
	ok('between process accounts the kill switch and IPv6 are stored as the tunnel ran, said as staying', r.ok === true &&
		r.plan.set.killswitch === '1' && r.plan.set.ipv6_mode === 'block' && stays('kill switch') && stays('IPv6'), r);

	// The way back is no process target: no table proposed, no profile
	// checked, whatever a process tunnel would refuse.
	fresh();
	draft();
	c = u();
	c.delete('burrow', 'main', 'routing_table');
	c.set('burrow', 'main', 'auto_routing', '1');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'main', 'wgacct2', { confirm: { all: true }, preview: true });
	ok('moved to WireGuard, no routing table is proposed and no profile refused', r.ok === true &&
		r.plan.set.routing_table == null && r.problems == null && !said(r, 'routing table'), r);

	// Between WireGuard accounts nothing of it is set or said.
	fresh();
	c = u();
	c.set('burrow', 'wgacct3', 'account');
	c.set('burrow', 'wgacct3', 'provider', 'local');
	c.set('burrow', 'wgacct3', 'label', 'WireGuard 3');
	c.set('burrow', 'wgacct3', 'n', '3');
	c.set('burrow', 'wgw', 'instance');
	c.set('burrow', 'wgw', 'interface', 'wg4');
	c.set('burrow', 'wgw', 'account', 'wgacct2');
	c.set('burrow', 'wgw', 'killswitch', '0');
	c.set('burrow', 'wgw', 'ipv6_mode', 'off');
	c.set('burrow', 'wgw', 'auto_routing', '1');
	c.commit('burrow');
	r = ACC.set_instance_account(u(), 'wgw', 'wgacct3', { confirm: { all: true }, preview: true });
	ok('between WireGuard accounts the kill switch, IPv6 and the table are neither set nor said', r.ok === true &&
		r.plan.set.killswitch == null && r.plan.set.ipv6_mode == null && r.plan.set.routing_table == null &&
		!said(r, 'kill switch') && !said(r, 'IPv6') && !said(r, 'routing table') && r.problems == null, r);

	// A move that also needs a confirmation: the answer asking for it
	// already carries what the change sets, and a profile the tunnel
	// cannot run is refused before anything is asked.
	for (let shape in [ 'steered', 'all LAN' ]) {
		fresh();
		c = u();
		c.set('network', 'wg9', 'interface');
		c.set('network', 'wg9', 'proto', 'wireguard');
		c.commit('network');
		c.set('burrow', 'wgk', 'instance');
		c.set('burrow', 'wgk', 'interface', 'wg9');
		c.set('burrow', 'wgk', 'account', 'wgacct2');
		c.set('burrow', 'wgk', 'killswitch', '0');
		c.set('burrow', 'wgk', 'ipv6_mode', 'off');
		c.set('burrow', 'wgk', 'hop_mode', 'double');
		c.set('burrow', 'wgk', 'vpn_dns', 'off');
		if (shape == 'steered')
			c.set('burrow', 'wgk', 'source_network', [ 'guest' ]);
		else
			c.set('burrow', 'wgk', 'auto_routing', '1');
		c.commit('burrow');
		r = ACC.set_instance_account(u(), 'wgk', 'acc1', { preview: true });
		if (shape == 'steered')
			ok('the confirmation carries the kill switch, IPv6 and the table, said', r.code == 'confirm' &&
				r.plan.set.killswitch === '1' && r.plan.set.ipv6_mode === 'block' && r.plan.set.routing_table === 'wg9' &&
				said(r, 'kill switch') && said(r, 'IPv6') && said(r, 'wg9'), r);
		else
			ok('a profile the tunnel cannot run is refused before any confirmation', r.code != 'confirm' &&
				r.stage === 0 && length(r.problems || []) > 0, r);
	}
}

// ── the removal ──────────────────────────────────────────────────────────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	owe = true;
	let r = P.uninstall(u());
	ok('the removal asks every process engine to stop for good, and fails while one is owed',
		r.ok === false && intent_of(iface).teardown == 'delete' && index(r.error, 'could not be stopped') >= 0, r);
	ok('and takes out no rule of a TUN while an engine is still owed', withdrawn == 0, withdrawn);
	owe = false;
	r = P.uninstall(u());
	ok('once it stopped, the removal goes on: nothing of it is published', r.ok === true &&
		load_ps().instances.main == null && index(teardowns, 'main:delete') >= 0, [ r, teardowns ]);
	ok('and the rules the core made for the TUNs\' addresses are taken out', withdrawn == 1, withdrawn);
	P.io.withdraw_tun_rules = () => { withdrawn++; return false; };
	ok('a rule that cannot be taken out is said, not a reason to keep the package', P.uninstall(u()).ok === true);
	P.io.withdraw_tun_rules = function() { withdrawn++; return true; };
	// The removal's last step: one more publication in uninstall mode, its
	// failure the removal's.
	let asked = 0;
	let real_pu = P.io.publish_uninstall;
	P.io.publish_uninstall = () => { asked++; return real_pu(); };
	r = P.uninstall_last();
	ok('the removal\'s last step publishes once more in uninstall mode', r.ok === true && asked == 1, [ r, asked ]);
	P.io.publish_uninstall = () => ({ ok: false, error: 'nft refused' });
	r = P.uninstall_last();
	ok('and a publication that fails fails the removal, saying why', r.ok === false && index(r.error, 'nft refused') >= 0, r);
	P.io.publish_uninstall = real_pu;
}

// ── the TUN the core cannot make ─────────────────────────────────────────
{
	fresh();
	draft();
	tun_r = { ok: false, code: 'FOREIGN_DEVICE', why: 'pv_main exists and is not the engine user\'s TUN' };
	let r = rpc('apply', { instance: 'main' });
	ok('a TUN the core refuses to make or take: Connect fails and says why', r.state == 'failure' &&
		index(r.error || '', 'the TUN could not be made ready: pv_main exists and is not the engine user\'s TUN') >= 0,
		[ r, trace ]);
	ok('and netifd is not asked to bring the interface up on that device, nor an engine started',
		index(trace, 'ifup') < 0 && index(trace, 'reconcile') < 0 && index(trace, 'tun') >= 0, trace);
	fresh();
	draft();
	tun_r = 'garbage';
	r = rpc('apply', { instance: 'main' });
	ok('an answer that is not one: the same', r.state == 'failure' && index(trace, 'ifup') < 0, [ r, trace ]);
}

// ── enabled again: the teardown of the disable is withdrawn first ──────
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	rpc('disconnect', { instance: 'main' });
	ok('after Disable its intent asks for the teardown', intent_of(iface).teardown == 'disable');
	let seen = [];
	let real = P.io.publish;
	P.io.publish = function(caller) {
		push(seen, intent_of(iface).teardown);
		return real(caller);
	};
	let r = rpc('apply', { instance: 'main' });
	P.io.publish = real;
	ok('Connect again: no publication of it sees the teardown of the disable', r.state == 'success' &&
		length(seen) > 0 && !length(filter(seen, (t) => t != null)), [ r, seen ]);
	// Any other way back to enabled: the reconcile withdraws it before its
	// publication.
	P.write_teardown(iface, 'disable');
	let rseen = [];
	let rpub = RC.io.publish;
	RC.io.publish = function(name) {
		push(rseen, intent_of(iface).teardown);
		return { ok: true };
	};
	RC.decide(u(), 'main');
	RC.io.publish = rpub;
	ok('an enabled instance: the reconcile withdraws the teardown before it publishes',
		length(rseen) == 1 && rseen[0] == null && intent_of(iface).teardown == null, [ rseen, intent_of(iface) ]);
}

// ── the reconcile keeps the teardown on every stop after it ─────────────
{
	fresh();
	draft();
	let iface = iface_of('main');
	P.write_teardown(iface, 'disable');
	let d = RC.decide(u(), 'main');
	ok('a stop written after a teardown keeps it', d.run === false && intent_of(iface).teardown == 'disable' &&
		intent_of(iface).reason == 'disabled', intent_of(iface));
}

// ── the registration of a process tunnel, step by step ──────────────────
{
	fresh();
	draft();
	let c = u();
	let res = I.resolve(c, 'main');
	let iface = iface_of('main');
	let seen = {};
	let real_call = I.call;
	I.call = function(prov, fname, opts, args) {
		if (fname == 'register_key' && seen.at_register == null)
			seen.at_register = { alloc: alloc_of('main'), rec: R.read('main') };
		return real_call(prov, fname, opts, args);
	};
	let real_commit = R.io.commit_network;
	R.io.commit_network = function(uci) {
		if (seen.at_iface == null)
			seen.at_iface = { alloc: alloc_of('main'), rec: R.read('main') };
		return real_commit(uci);
	};
	let r = R.ensure(c, res, true);
	I.call = real_call;
	R.io.commit_network = real_commit;
	ok('the address is reserved before the provider is asked',
		seen.at_register && seen.at_register.alloc && seen.at_register.alloc.state == 'reserved' &&
		seen.at_register.rec == null, seen);
	ok('the record, with the address active, before the interface is written',
		seen.at_iface && seen.at_iface.alloc && seen.at_iface.alloc.state == 'active' && seen.at_iface.rec != null, seen);
	ok('and the interface carries it', r.ok === true && proc_iface(iface), r);
	// An interface an older build wrote (proto burrowtun): the ensure writes
	// it again in this version's shape, same address, nothing registered.
	let c3 = u();
	let before_v4 = alloc_of('main').v4;
	c3.set('network', iface, 'proto', 'burrowtun');
	c3.delete('network', iface, 'device');
	c3.delete('network', iface, 'burrow_tunnel');
	c3.delete('network', iface, 'ipv6');
	c3.commit('network');
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	ok('an interface an older build wrote: written again as proto none on its TUN, same address', r.ok === true &&
		proc_iface(iface) && alloc_of('main').v4 == before_v4 &&
		sprintf('%J', u().get('network', iface, 'addresses')) == sprintf('%J', [ before_v4 + '/32' ]),
		u().get_all('network', iface));
	// One that lost its mark (a hand edit) is not a process tunnel's: written
	// again with it.
	let c4 = u();
	c4.delete('network', iface, 'burrow_tunnel');
	c4.commit('network');
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	ok('an interface without the mark of a process tunnel: written again with it', r.ok === true && proc_iface(iface),
		u().get_all('network', iface));
	// A crash after the record, before the interface: ensure writes it.
	let c2 = u();
	c2.delete('network', iface, 'addresses');
	c2.set('network', iface, 'proto', 'wireguard');
	c2.commit('network');
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	ok('a record whose interface was never written: ensure writes it, same address', r.ok === true &&
		proc_iface(iface) &&
		sprintf('%J', u().get('network', iface, 'addresses')) == sprintf('%J', [ alloc_of('main').v4 + '/32' ]),
		u().get_all('network', iface));
	// The provider refuses: the reservation is released.
	fresh();
	draft();
	api('credentials', 500, { error: 'down' });
	let pr = I.provider('fakeproc');
	I.context(pr.provider, { scope: { kind: 'account', id: 'acc1' } }).secrets.delete('cred');
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	ok('the provider refuses: nothing recorded, the reservation released', r.ok === false && R.all().main == null,
		[ r, R.all() ]);
	// The interface cannot be committed: the record is put back, the address
	// kept for the next attempt.
	locations();
	R.io.commit_network = (uci) => false;
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	R.io.commit_network = real_commit;
	ok('the interface cannot be written: no registration recorded, the address kept', r.ok === false &&
		R.read('main') == null && alloc_of('main') != null, [ r, R.all() ]);
	// A renewal writes nothing on the interface of a process tunnel.
	r = R.ensure(u(), I.resolve(u(), 'main'), true);
	let before_iface = sprintf('%J', u().get_all('network', iface));
	let rn = R.renew(u(), I.resolve(u(), 'main'), true);
	ok('a renewal changes nothing on the interface', rn.ok === true &&
		sprintf('%J', u().get_all('network', iface)) == before_iface, [ rn, u().get_all('network', iface) ]);
}

// ── a restart between the record and the interface ─────────────────────
// The process ends inside the interface's commit (before it, or right after
// it): what it committed survives, the rest of its configuration does not.
// The next ensure finds the record with its mark.
function crash_at_commit(after_commit) {
	fresh();
	draft();
	let committed = json(sprintf('%J', global.MOCK_UCI));
	let real_commit = R.io.commit_network;
	R.io.commit_network = function(uci) {
		if (after_commit) {
			real_commit(uci);
			committed = json(sprintf('%J', global.MOCK_UCI));
		}
		die('the process ended here');
	};
	let crashed = false;
	try {
		R.ensure(u(), I.resolve(u(), 'main'), true);
	} catch (e) {
		crashed = true;
	}
	R.io.commit_network = real_commit;
	global.MOCK_UCI = committed;
	return { crashed: crashed, rec: R.read('main'), alloc: alloc_of('main') };
}
// The provider's calls on the resume; register_key would fail there.
function resume(commit) {
	let events = [];
	let real_call = I.call;
	I.call = function(prov, fname, opts, args) {
		if (fname == 'register_key' || fname == 'unregister_key')
			push(events, fname);
		if (fname == 'register_key')
			return { ok: false, error: { code: 'network', message: 'the provider cannot be reached' } };
		return real_call(prov, fname, opts, args);
	};
	let real_commit = R.io.commit_network;
	if (commit != null)
		R.io.commit_network = commit;
	let r = R.ensure(u(), I.resolve(u(), 'main'), true);
	I.call = real_call;
	R.io.commit_network = real_commit;
	return { r: r, events: events };
}
{
	let iface = iface_of('main');
	let cr = crash_at_commit(false);
	ok('the registration recorded with its address active, its interface not committed, when the process ends',
		cr.crashed && cr.rec != null && cr.rec.pending != null && cr.rec.pending.stage == 'register' &&
		cr.alloc != null && cr.alloc.state == 'active' && !proc_iface(iface), cr);
	let rs = resume();
	let rec = R.read('main');
	ok('the next ensure finishes the interface from the record: nothing registered again, nothing given up',
		rs.r.ok === true && !length(rs.events) && rec != null && rec.pending == null && rec.gen === cr.rec.gen &&
		alloc_of('main').v4 == cr.alloc.v4 && alloc_of('main').state == 'active', [ rs, rec ]);
	ok('and the interface carries the record: the process tunnel\'s, its address, its tag',
		proc_iface(iface) &&
		sprintf('%J', u().get('network', iface, 'addresses')) == sprintf('%J', [ cr.alloc.v4 + '/32' ]) &&
		u().get('network', iface, R.IFACE_TAG) == cr.rec.pending.tag, u().get_all('network', iface));

	cr = crash_at_commit(true);
	rs = resume();
	rec = R.read('main');
	ok('ended right after the interface was committed: the next ensure keeps it, nothing registered again',
		cr.crashed && rs.r.ok === true && !length(rs.events) && rec != null && rec.pending == null &&
		rec.gen === cr.rec.gen && proc_iface(iface), [ cr, rs, rec ]);

	cr = crash_at_commit(false);
	rs = resume((uci) => false);
	rec = R.read('main');
	ok('the interface cannot be written on the resume: Connect fails, the record, its mark and its address kept',
		rs.r.ok === false && !length(rs.events) && rec != null && rec.pending != null &&
		rec.pending.tag == cr.rec.pending.tag && alloc_of('main').v4 == cr.alloc.v4 &&
		alloc_of('main').state == 'active', [ rs, rec ]);
	rs = resume();
	rec = R.read('main');
	ok('and once it can be written, the next ensure finishes it', rs.r.ok === true && !length(rs.events) &&
		rec.pending == null && proc_iface(iface), [ rs, rec ]);
}

// ── the completion of a device-code sign-in ─────────────────────────────
{
	fresh();
	let st = { logged_in: true, session_epoch: 7 };
	let calls = [];
	let crash = null;
	ACC.login_io.session_status = (uci, prov, id) => st;
	ACC.login_io.read_tier = function(uci, id) {
		push(calls, 'tier');
		if (crash == 'tier')
			die('crashed in the tier');
	};
	ACC.login_io.refresh_list = function(uci, key) {
		push(calls, 'list');
		if (crash == 'list')
			die('crashed in the list');
		return {};
	};
	let gen0 = COM.account_session('acc1');
	let r = ACC.finish_login(u(), 'acc1', { defer_list: true });
	ok('the page\'s completion: a new session, the tier, the list left to the daemon',
		r.ok === true && r.stage == 'cache' && COM.account_session('acc1') == gen0 + 1 &&
		sprintf('%J', calls) == '[ "tier" ]' && ACC.login_journal('acc1').stage == 'cache', [ r, calls ]);
	r = ACC.finish_login(u(), 'acc1');
	ok('the daemon completes it: the list, then done; the session is not begun again',
		r.ok === true && r.stage == 'done' && COM.account_session('acc1') == gen0 + 1 &&
		sprintf('%J', calls) == '[ "tier", "list" ]', [ r, calls ]);
	ok('done is done: nothing runs again', ACC.finish_login(u(), 'acc1').stage == 'done' && length(calls) == 2 &&
		!ACC.login_unfinished('acc1', st));
	// An ordinary tier read and list refresh after it leave the journal alone.
	COM.write_account_tier('acc1', 1, COM.account_session('acc1'));
	ok('an ordinary tier write after the completion leaves the journal as it was',
		ACC.login_journal('acc1').stage == 'done' && ACC.login_journal('acc1').provider_epoch == 7);
	// A crash in each stage resumes there, and begins no second session.
	st = { logged_in: true, session_epoch: 8 };
	calls = [];
	crash = 'tier';
	try { ACC.finish_login(u(), 'acc1'); } catch (e) { }
	let g = COM.account_session('acc1');
	ok('a crash in the tier stage: the session begun once, the journal at the tier',
		g == gen0 + 2 && ACC.login_journal('acc1').stage == 'tier', ACC.login_journal('acc1'));
	crash = 'list';
	try { ACC.finish_login(u(), 'acc1'); } catch (e) { }
	ok('resumed, then a crash in the list: still one session, the journal at the list',
		COM.account_session('acc1') == g && ACC.login_journal('acc1').stage == 'cache', ACC.login_journal('acc1'));
	crash = null;
	r = ACC.finish_login(u(), 'acc1');
	ok('resumed again: done, still one session for the sign-in', r.stage == 'done' && COM.account_session('acc1') == g,
		[ r, calls ]);
	// A crash between the new session and the journal's step: the session
	// stands for the provider's epoch, so the rerun does not begin another.
	st = { logged_in: true, session_epoch: 9 };
	let jp = ACC.login_journal_path('acc1');
	writefile(jp, sprintf('%J', { provider_epoch: 9, stage: 'session' }));
	COM.new_account_session('acc1', 9);
	g = COM.account_session('acc1');
	r = ACC.finish_login(u(), 'acc1');
	ok('a crash right after the new session: the rerun begins none', r.stage == 'done' && COM.account_session('acc1') == g,
		[ r, COM.account_session('acc1'), g ]);
	// A session begun since the sign-in was recorded, not by it: the run
	// stops at once, reads nothing and records nothing.
	st = { logged_in: true, session_epoch: 13 };
	writefile(ACC.login_journal_path('acc1'), sprintf('%J', { provider_epoch: 13, stage: 'tier' }));
	COM.new_account_session('acc1');
	calls = [];
	r = ACC.finish_login(u(), 'acc1');
	ok('a session begun since, not by this sign-in: the run stops, reads nothing, records nothing',
		r.ok === false && !length(calls) && ACC.login_journal('acc1').stage == 'tier', [ r, calls ]);
	// A sign-out while the tier is read: the old run stops there.
	st = { logged_in: true, session_epoch: 10 };
	ACC.login_io.read_tier = function(uci, id) {
		push(calls, 'tier');
		COM.new_account_session('acc1');
	};
	r = ACC.finish_login(u(), 'acc1');
	ok('a sign-out during the tier: the run stops, it does not mark the sign-in done',
		r.ok === false && ACC.login_journal('acc1').stage == 'tier', [ r, ACC.login_journal('acc1') ]);
	// A new sign-in after it: its own run, from the start.
	ACC.login_io.read_tier = (uci, id) => push(calls, 'tier');
	st = { logged_in: true, session_epoch: 11 };
	g = COM.account_session('acc1');
	r = ACC.finish_login(u(), 'acc1');
	ok('the next sign-in completes on its own: a new session, done', r.stage == 'done' &&
		COM.account_session('acc1') == g + 1 && ACC.login_journal('acc1').provider_epoch == 11, [ r, g ]);
	// The page and the daemon, one after the other on the same sign-in.
	st = { logged_in: true, session_epoch: 12 };
	g = COM.account_session('acc1');
	let a1 = ACC.finish_login(u(), 'acc1', { defer_list: true });
	let a2 = ACC.finish_login(u(), 'acc1');
	let a3 = ACC.finish_login(u(), 'acc1', { defer_list: true });
	ok('the page and the daemon on one sign-in: one session, done', a1.ok && a2.stage == 'done' && a3.stage == 'done' &&
		COM.account_session('acc1') == g + 1, [ a1, a2, a3 ]);
	// Not signed in: nothing recorded.
	st = { logged_in: false };
	r = ACC.finish_login(u(), 'acc1');
	ok('not signed in: nothing to complete', r.ok === false && ACC.login_journal('acc1').provider_epoch == 12);
	// The session record, read back: generations as before for the bare
	// counter a WireGuard sign-in writes.
	COM.new_account_session('acc1');
	ok('a sign-in without an epoch writes the bare counter',
		match(readfile(STATE + '/accounts/acc1.session') || '', /^[0-9]+\n$/) != null,
		readfile(STATE + '/accounts/acc1.session'));
}

// ── a completion that observed a session another one has replaced ───────
// The provider's status is read, then, before the run goes on, a newer
// sign-in completes (or the account signs out): the run of the older
// observation changes nothing and starts no work.
{
	fresh();
	let st = null;
	let between = null;
	let calls = [];
	ACC.login_io.session_status = function(uci, prov, id) {
		let seen = st;
		if (between != null) {
			let f = between;
			between = null;
			f();
		}
		return seen;
	};
	ACC.login_io.read_tier = (uci, id) => push(calls, 'tier');
	ACC.login_io.refresh_list = function(uci, key) {
		push(calls, 'list');
		return {};
	};
	let state = () => ({ journal: ACC.login_journal('acc1'), gen: COM.account_session('acc1'),
		epoch: COM.account_session_epoch('acc1') });
	st = { logged_in: true, session_epoch: 20 };
	ACC.finish_login(u(), 'acc1');
	let after = null;
	between = function() {
		st = { logged_in: true, session_epoch: 21 };
		ACC.finish_login(u(), 'acc1');
		after = state();
		calls = [];
	};
	st = { logged_in: true, session_epoch: 20 };
	let r = ACC.finish_login(u(), 'acc1');
	ok('a newer sign-in completed after this run read the provider: it answers superseded, changes nothing, ' +
		'starts no work', r.ok === true && r.superseded === true && after.journal.provider_epoch == 21 &&
		after.journal.stage == 'done' && sprintf('%J', state()) == sprintf('%J', after) && !length(calls),
		[ r, after, state(), calls ]);
	// A sign-out (the page's method) in the same gap.
	signed_in(30);
	st = { logged_in: true, session_epoch: 30 };
	ACC.finish_login(u(), 'acc1');
	let lo = null;
	between = function() {
		lo = rpc('logout', { account: 'acc1' });
		st = { logged_in: false };
		after = state();
		calls = [];
	};
	st = { logged_in: true, session_epoch: 30 };
	r = ACC.finish_login(u(), 'acc1');
	ok('a sign-out after this run read the provider: it answers superseded, changes nothing, starts no work',
		lo != null && lo.ok === true && r.ok === true && r.superseded === true && after.epoch == null &&
		sprintf('%J', state()) == sprintf('%J', after) && !length(calls), [ lo, r, after, state(), calls ]);

	// A sign-out right after this run reserved its sign-in: the session
	// is not begun, nothing more is done.
	signed_in(35);
	st = { logged_in: true, session_epoch: 35 };
	let real_with = COM.with_account_session;
	COM.with_account_session = function(id, g, e, fn) {
		let v = real_with(id, g, e, fn);
		COM.with_account_session = real_with;
		lo = rpc('logout', { account: 'acc1' });
		after = state();
		calls = [];
		return v;
	};
	r = ACC.finish_login(u(), 'acc1');
	COM.with_account_session = real_with;
	ok('a sign-out right after this run reserved the sign-in: no session begun, no work started',
		lo.ok === true && r.ok === true && r.superseded === true && after.epoch == null &&
		COM.account_session('acc1') == after.gen && COM.account_session_epoch('acc1') == null && !length(calls),
		[ lo, r, after, state(), calls ]);

	// A newer sign-in reserved the journal after this run read the provider,
	// and ended (the process stopped) before it began its session: the
	// journal it left is the newer one's, and stays.
	signed_in(40);
	st = { logged_in: true, session_epoch: 40 };
	ACC.finish_login(u(), 'acc1');
	let reserved = null;
	between = function() {
		signed_in(41);
		st = { logged_in: true, session_epoch: 41 };
		let real_lock = COM.with_accounts_lock;
		COM.with_accounts_lock = function(fn, wait) {
			let v = real_lock(fn, wait);
			COM.with_accounts_lock = real_lock;
			reserved = state();
			die('the process ended');
		};
		try {
			ACC.finish_login(u(), 'acc1');
		} catch (e) {
		}
		COM.with_accounts_lock = real_lock;
		calls = [];
	};
	st = { logged_in: true, session_epoch: 40 };
	r = ACC.finish_login(u(), 'acc1');
	ok('a newer sign-in reserved the journal after this run read the provider, and ended before its session: ' +
		'this run answers superseded, leaves the newer journal, starts no work', reserved != null &&
		reserved.journal.provider_epoch == 41 && reserved.journal.stage == 'session' && r.ok === true &&
		r.superseded === true && sprintf('%J', state()) == sprintf('%J', reserved) && !length(calls),
		[ r, reserved, state(), calls ]);
	st = { logged_in: true, session_epoch: 41 };
	r = ACC.finish_login(u(), 'acc1');
	ok('the newer one, run again, completes from the journal it left', r.ok === true && r.stage == 'done' &&
		COM.account_session_epoch('acc1') == 41 && ACC.login_journal('acc1').stage == 'done', [ r, state() ]);

	// A tiered provider whose plan cannot be read: not done, retried.
	signed_in(40);
	st = { logged_in: true, session_epoch: 40 };
	let prov = I.provider('fakeproc').provider;
	let was_tiered = prov.capabilities.tiered;
	prov.capabilities.tiered = true;
	let info = { ok: false, error: { code: 'network', message: 'the provider cannot be reached' } };
	prov.account_info = (ctx) => info;
	ACC.login_io.read_tier = (uci, id) => ACC.read_tier(uci, id);
	r = ACC.finish_login(u(), 'acc1');
	ok('a tiered provider whose plan cannot be read: the sign-in is not done, the journal stays at the tier',
		r.ok === false && r.stage == 'tier' && ACC.login_journal('acc1').stage == 'tier' &&
		ACC.login_unfinished('acc1', st), [ r, ACC.login_journal('acc1') ]);
	info = { ok: true, account: { tier: 2 } };
	r = ACC.finish_login(u(), 'acc1');
	ok('the next completion reads it and finishes', r.ok === true && r.stage == 'done' &&
		COM.account_tier('acc1') != null && COM.account_tier('acc1').tier == 2, [ r, COM.account_tier('acc1') ]);
	prov.capabilities.tiered = was_tiered;
	delete prov.account_info;
}

// ── the watchdog's change of server, after a failed in-place recovery ──
{
	fresh();
	draft();
	let rotated = [];
	let saved = RC.io.rotate;
	RC.io.rotate = function(n) {
		push(rotated, n);
		return { ok: true };
	};
	let set = function(opt, val) {
		let c = u();
		c.set('burrow', 'main', opt, val);
		c.commit('burrow');
	};
	set('watchdog', '1');
	let r = RC.server_change('main', { reason: 'dead_path', action: 'episode 1 failed' });
	ok('a recovery that asks for no change of server: no rotation', r == null && !length(rotated));
	let failed = { reason: 'dead_path', action: 'the in-place recovery failed', server_change: true };
	r = RC.server_change('main', failed);
	ok('the in-place recovery failed, the watchdog on: rotated', sprintf('%J', rotated) == '[ "main" ]' && r.ok === true,
		[ rotated, r ]);
	rotated = [];
	set('watchdog', '0');
	r = RC.server_change('main', failed);
	ok('the watchdog off: no rotation, recovered in place', !length(rotated) && r.skipped === true, r);
	set('watchdog', '1');
	set('exit_mode', 'server');
	set('exit_country', 'de');
	set('exit_server', 'de1');
	r = RC.server_change('main', failed);
	ok('a pinned server: no rotation, recovered in place', !length(rotated) && r.skipped === true, r);
	RC.io.rotate = saved;
	let src = readfile(HERE + '/../files/usr/share/ucode/burrow/reconcile.uc') || '';
	ok('the tick\'s job asks for it right after the recovery, with what the recovery answered',
		index(src, '\t\t\tlet rec = io.recover(n);\n\t\t\tlet change = server_change(n, rec);\n') >= 0);
}

// ── the daemon's part ────────────────────────────────────────────────────
// Its event loop is not run here (see test_service), so its source is held
// to what it does with the functions above.
{
	let daemon = readfile(HERE + '/../files/usr/bin/burrow-service') || '';
	let jobs = (uci) => map(RC.tick_jobs(uci), (j) => j.key);
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	owe = true;
	rpc('disconnect', { instance: 'main' });
	ok('while the stop is owed, the tick starts no release of the guards', index(jobs(u()), 'guards') < 0, jobs(u()));
	owe = false;
	fake_publish('update');
	let js = filter(RC.tick_jobs(u()), (j) => j.key == 'guards');
	ok('once it is paid, the tick has a job that gives them back', length(js) == 1, jobs(u()));
	let iface = iface_of('main');
	let given = length(js) ? js[0].run() : null;
	ok('and the job gives them back', sprintf('%J', given) == '[ "main" ]' && !length(rules_of(iface)), given);
	ok('then the tick has no such job any more', index(jobs(u()), 'guards') < 0, jobs(u()));
	ok('the daemon starts the tick\'s jobs as it did', index(daemon,
		'\t_reconcile.start_jobs(_reconcile.tick_jobs(uci), process_jobs, run_task, running);\n') >= 0);
	// That the upkeep completes it is run on the daemon's real event loop
	// (tests/service-stop.sh); its pause, half a minute and more, is not.
	ok('the tick retries an unfinished sign-in no sooner than its pause',
		index(daemon, '(login_tried[a.id] == null || now - login_tried[a.id] >= LOGIN_RETRY_S)') >= 0);
	let rpcd = readfile(global.RPCD) || '';
	ok('the page\'s sign-in completes a device-code one in stages, the list left to the daemon',
		index(rpcd, "_account.finish_login(uci, p.account, { defer_list: true })") >= 0);
}

// ── a state that is unknown is repaired, and none is not unknown ────────
// The real publisher (procd, nft and netifd answered here): the
// publication the tick owes for a state that cannot be read sets it aside
// and rebuilds it, with nothing enabled too; a router with no state at all
// publishes nothing.
{
	let real_pio = { ...PUB.io };
	let counts = { nft: 0, service_list: 0, service_set: 0 };
	PUB.io.uid = () => 427;
	PUB.io.service_list = function() { counts.service_list++; return {}; };
	PUB.io.service_set = function(payload) { counts.service_set++; return true; };
	PUB.io.nft = function(args) { counts.nft++; return { code: 0, stdout: '', stderr: '' }; };
	PUB.io.netifd_dump = () => ({ interface: [] });
	let publish_jobs = () => filter(RC.tick_jobs(u()), (j) => j.key == 'publish');
	// The state is there, parses, and holds a map of instances.
	let ps_known = function() {
		let v = null;
		try { v = json(readfile(PUB.PUBSTATE) || 'null'); } catch (e) { v = null; }
		return type(v) == 'object' && type(v.instances) == 'object';
	};
	let real_uninstall_pub = P.io.publish_uninstall;
	P.io.publish_uninstall = () => PUB.publish('uninstall', { caller: 'uninstall' });

	// A WireGuard-only router, no state: nothing owed, nothing published.
	fresh();
	global.MOCK_UCI.burrow = {
		wga: { '.type': 'account', provider: 'local', label: 'WireGuard', n: '1' },
		main: { '.type': 'instance', account: 'wga', interface: 'wg0', enabled: '1', tunnel: 'wireguard' }
	};
	global.MOCK_UCI.network.wg0 = { '.type': 'interface', proto: 'wireguard',
		private_key: b64enc('01234567890123456789012345678901'), addresses: [ '10.99.0.2/32' ] };
	sh('rm -rf ' + TD);
	let un = P.uninstall(u());
	ok('a WireGuard-only router with no publication state: nothing owed, nothing asked of procd or nft, no state ' +
		'written, and the removal\'s part goes through', !length(publish_jobs()) && !P.claims_owed(u()) &&
		counts.nft == 0 && counts.service_list == 0 && counts.service_set == 0 && stat(PUB.PUBSTATE) == null &&
		un.ok === true, [ counts, un ]);
	un = P.uninstall_last();
	ok('and its last step asks nothing of nft or procd either', un.ok === true && counts.nft == 0 &&
		counts.service_list == 0 && counts.service_set == 0 && stat(PUB.PUBSTATE) == null, [ counts, un ]);

	// The same router with a state left that cannot be read: one
	// publication repairs it, then nothing more is owed.
	sh('mkdir -p ' + TD);
	writefile(PUB.PUBSTATE, '{');
	let js = publish_jobs();
	let runs = map(js, (j) => j.run());
	ok('a WireGuard-only router with a publication state that cannot be read: the tick owes one publication, which ' +
		'sets it aside and rebuilds it', length(js) == 1 && runs[0].ok === true &&
		ps_known() && readfile(PUB.PUBSTATE + '.bad') == '{', [ runs, readfile(PUB.PUBSTATE) ]);
	ok('then the tick owes nothing more, and the removal\'s part goes through', !length(publish_jobs()) &&
		!P.claims_owed(u()) && P.uninstall(u()).ok === true, map(RC.tick_jobs(u()), (j) => j.key));

	// An engine still running that no record names (its command line names
	// a configuration in an interface's directory under the tunnel
	// directory), and a state that cannot be read: the removal does not
	// repair the state away, nor delete the table that guards the engine's
	// networks, while that process may be an engine. Whether the engine
	// user checks out or has gone since (its uid then cannot tell the
	// process apart) changes nothing; only a /proc read to its end with no
	// such process lets the state be repaired.
	{
		let fake = W + '/proc-orphan';
		let pid = '58001';
		let passwd = readfile(W + '/root/etc/passwd');
		let table = true;
		let pk = { nft: 0, kills: 0, set: 0 };
		let saved = { nft: PUB.io.nft, kill: PUB.io.kill, service_set: PUB.io.service_set };
		PUB.io.nft = function(argv) {
			pk.nft++;
			if (argv[0] == 'delete') {
				table = false;
				return { code: 0, stdout: '', stderr: '' };
			}
			return { code: 0, stdout: table ? 'table inet burrow {\n\tcounter burrow_epoch_1 {\n\t}\n}' : '', stderr: '' };
		};
		PUB.io.kill = function(p, sig) { pk.kills++; return false; };
		PUB.io.service_set = function(payload) { pk.set++; return true; };
		// One process; `cmdline` false leaves its command line unreadable.
		let procs_with = function(cmdline) {
			sh('rm -rf ' + fake + ' && mkdir -p ' + fake + '/' + pid);
			if (cmdline)
				writefile(fake + '/' + pid + '/cmdline', '/usr/bin/trusttunnel_client\u0000' + TD +
					'/pv_orphan/engine-' + sprintf('%064x', 1) + '.toml\u0000');
			writefile(fake + '/' + pid + '/status', 'Name:\ttrusttunnel\nUid:\t427\t427\t427\t427\n');
			writefile(fake + '/' + pid + '/stat', pid + ' (trusttunnel) S ' + join(' ', map([ 1, 2, 3, 4, 5, 6, 7, 8,
				9, 10, 11, 12, 13, 14, 15, 16, 17, 18 ], () => '0')) + ' 19 0\n');
		};
		let wg_router = function() {
			fresh();
			global.MOCK_UCI.burrow = {
				wga: { '.type': 'account', provider: 'local', label: 'WireGuard', n: '1' },
				main: { '.type': 'instance', account: 'wga', interface: 'wg0', enabled: '1', tunnel: 'wireguard' }
			};
			global.MOCK_UCI.network.wg0 = { '.type': 'interface', proto: 'wireguard',
				private_key: b64enc('01234567890123456789012345678901'), addresses: [ '10.99.0.2/32' ] };
			sh('mkdir -p ' + TD);
			E.ensure_dirs('pv_orphan');
			writefile(PUB.PUBSTATE, '{');
			table = true;
			pk.nft = 0;
			pk.kills = 0;
			pk.set = 0;
		};
		let point = function(to) {
			unlink(W + '/proc');
			symlink(to, W + '/proc');
		};
		let kept = function(r) {
			return r.ok !== true && table && readfile(PUB.PUBSTATE) == '{' && stat(PUB.PUBSTATE + '.bad') == null &&
				pk.kills == 0 && pk.set == 0;
		};
		point(fake);
		for (let gone in [ false, true ]) {
			wg_router();
			procs_with(true);
			if (gone)
				writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
			let r = P.uninstall(u());
			ok('an engine no record names, a state that cannot be read' + (gone ? ', the engine user gone' : '') +
				': the removal refuses, the state and the guard table are kept', kept(r),
				[ r, table, readfile(PUB.PUBSTATE), pk ]);
			writefile(W + '/root/etc/passwd', passwd);
		}
		// The engine user gone, and a process whose command line cannot be
		// read: it may be an engine.
		wg_router();
		procs_with(false);
		writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
		let r = P.uninstall(u());
		ok('the engine user gone, a process whose command line cannot be read: kept as well', kept(r),
			[ r, table, readfile(PUB.PUBSTATE), pk ]);
		// The engine user gone, and the process table cannot be listed.
		wg_router();
		point(W + '/no-such-proc');
		r = P.uninstall(u());
		ok('the engine user gone, a process table that cannot be listed: kept as well', kept(r),
			[ r, table, readfile(PUB.PUBSTATE), pk ]);
		// The engine user gone, the process table read to its end, nothing
		// in it names an engine: the state is repaired, once.
		wg_router();
		sh('rm -rf ' + fake + ' && mkdir -p ' + fake + '/' + pid);
		writefile(fake + '/' + pid + '/cmdline', '/sbin/procd\u0000');
		point(fake);
		r = P.uninstall(u());
		ok('the engine user gone, no process names an engine: the state is repaired and the removal goes through',
			r.ok === true && ps_known() && readfile(PUB.PUBSTATE + '.bad') == '{', [ r, readfile(PUB.PUBSTATE) ]);
		writefile(W + '/root/etc/passwd', passwd);
		// The engine user there, under another uid since (removed and added
		// again), while a process of its old uid runs an engine's
		// configuration: that process is no longer the user's, and still may
		// be an engine.
		let renumbered = replace(passwd, 'burrowtun:x:427:', 'burrowtun:x:428:');
		wg_router();
		procs_with(true);
		writefile(W + '/root/etc/passwd', renumbered);
		r = P.uninstall(u());
		ok('the engine user under another uid since, an engine of its old uid: the removal refuses, the state and ' +
			'the guard table are kept', kept(r), [ r, table, readfile(PUB.PUBSTATE), pk ]);
		// The same with no process naming an engine: repaired, once.
		wg_router();
		sh('rm -rf ' + fake + ' && mkdir -p ' + fake + '/' + pid);
		writefile(fake + '/' + pid + '/cmdline', '/sbin/procd\u0000');
		writefile(W + '/root/etc/passwd', renumbered);
		r = P.uninstall(u());
		ok('the engine user under another uid since, no process names an engine: the state is repaired and the ' +
			'removal goes through', r.ok === true && ps_known() && readfile(PUB.PUBSTATE + '.bad') == '{',
			[ r, readfile(PUB.PUBSTATE) ]);
		// The engine user gone where an ownership record names a tunnel: the
		// record says an engine was started, so nothing on /proc rules it out.
		wg_router();
		writefile(W + '/root/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n');
		writefile(STATE + '/tunnels.json', sprintf('%J', { pv_orphan: { iface: 'pv_orphan', kind: 'process',
			engine: 'trusttunnel', device: 'pv_orphan', uid: 427, state: 'active' } }));
		r = PUB.publish('boot', { caller: 'boot' });
		ok('the engine user gone, an ownership record naming a tunnel, no process names an engine: the state and the ' +
			'guard table are kept', r.ok !== true && table && readfile(PUB.PUBSTATE) == '{' &&
			stat(PUB.PUBSTATE + '.bad') == null && pk.kills == 0, [ r, table, readfile(PUB.PUBSTATE), pk ]);
		unlink(STATE + '/tunnels.json');
		writefile(W + '/root/etc/passwd', passwd);
		point('/proc');
		for (let k, v in saved)
			PUB.io[k] = v;
	}

	// A disabled draft, nothing of an engine, a state that cannot be read:
	// the same repair, and the admission works again.
	fresh();
	draft();
	sh('mkdir -p ' + TD);
	writefile(PUB.PUBSTATE, '{');
	let refused = real_admission(u(), 'main', [ 'guest' ]);
	js = publish_jobs();
	runs = map(js, (j) => j.run());
	let real_claims = RT.claim_admission;
	RT.claim_admission = (uci, name, nets, opts) => ({ admitted: map(nets, (n) => ({ net: n, device: dev_of(n) })),
		refused: [] });
	let adm = real_admission(u(), 'main', [ 'guest' ]);
	RT.claim_admission = real_claims;
	ok('a disabled draft and a publication state that cannot be read: the admission refuses until one publication ' +
		'repairs it, nothing enabled', length(refused.refused) == 1 && length(js) == 1 && runs[0].ok === true &&
		ps_known() && !P.claims_owed(u()) && !length(publish_jobs()), [ refused, runs ]);
	ok('and then the admission admits the claim', length(adm.admitted) == 1 && !length(adm.refused), adm);

	// Claims an instance that is gone still holds: a publication is owed.
	fresh();
	sh('mkdir -p ' + TD);
	save_ps({ epoch: 1, instances: { gone: { tun: 'pv_gone', last_safe_claims: [ { net: 'guest', dev: 'br-guest' } ] } } });
	ok('the claims of an instance no longer in the configuration: the tick owes a publication to release them',
		length(publish_jobs()) == 1 && P.claims_owed(u()), map(RC.tick_jobs(u()), (j) => j.key));
	unlink(PUB.PUBSTATE);

	P.io.publish_uninstall = real_uninstall_pub;
	for (let k, v in real_pio)
		PUB.io[k] = v;
}

// ── the reload debts: a token each ──────────────────────────────────────
// Recorded before the change it covers is committed (a change whose debt
// cannot be recorded is not committed: libuci's cursor drops it, modelled
// here by the staged mock), and cleared only of the token the reload that
// was accepted covers: a newer writer's stays.
{
	let clear_debts = function() {
		for (let f in [ RT.FIREWALL_PENDING, RT.ODHCPD_PENDING ])
			unlink(f);
	};
	let real_fw = P.io.reload_firewall, real_dh = P.io.reload_odhcpd, real_write = COM.atomic_write;
	let real_enforce = RT.enforce;
	// A dhcp change for odhcpd's rows, found by every enforcement until it
	// is committed.
	let dhcp_change = false;
	RT.enforce = function(uci, s) {
		let v = real_enforce(uci, s);
		if (dhcp_change && uci.get('dhcp', 'pv_test') == null) {
			uci.set('dhcp', 'pv_test', 'host');
			v.changed_dhcp = true;
		}
		return v;
	};
	for (let each_kind in [ 'firewall', 'odhcpd' ]) {
		let kind = each_kind;
		let path = (kind == 'firewall') ? RT.FIREWALL_PENDING : RT.ODHCPD_PENDING;
		let conf = (kind == 'firewall') ? 'firewall' : 'dhcp';
		for (let each_mode in [ false, true ]) {
			// Copies in the body: the stand-ins below close over these.
			let recordable = each_mode;
			fresh();
			clear_debts();
			draft();
			dhcp_change = (kind == 'odhcpd');
			global.MOCK_UCI_STAGED = true;
			global.MOCK_UCI_DURABLE = json(sprintf('%J', global.MOCK_UCI));
			let attempts = 0, loaded = false, fail = true;
			COM.atomic_write = function(p, data, mode) {
				if (!recordable && p == path)
					return false;
				return real_write(p, data, mode);
			};
			let reload = function() {
				attempts++;
				if (fail)
					return false;
				loaded = true;
				return true;
			};
			if (kind == 'firewall')
				P.io.reload_firewall = reload;
			else
				P.io.reload_odhcpd = reload;
			let first = rpc('apply', { instance: 'main' });
			let left = sprintf('%J', global.MOCK_UCI[conf]) == sprintf('%J', global.MOCK_UCI_DURABLE[conf]);
			let first_attempts = attempts, owed = (kind == 'firewall') ? RT.firewall_owed() : RT.odhcpd_owed();
			COM.atomic_write = real_write;
			fail = false;
			let retry = rpc('apply', { instance: 'main' });
			let owed_after = (kind == 'firewall') ? RT.firewall_owed() : RT.odhcpd_owed();
			global.MOCK_UCI_STAGED = null;
			global.MOCK_UCI_DURABLE = null;
			dhcp_change = false;
			P.io.reload_firewall = real_fw;
			P.io.reload_odhcpd = real_dh;
			if (!recordable)
				ok(sprintf('the %s reload a change needs cannot be recorded as owed: Connect fails and says so, nothing ' +
					'of the change is committed and nothing reloaded; asked again, it is committed and loaded', kind),
					first.state == 'failure' && index(first.error || '', 'could not be recorded as owed') >= 0 && left &&
					first_attempts == 0 && !owed && retry.state == 'success' && attempts >= 1 && loaded && !owed_after,
					[ first, left, first_attempts, owed, retry, attempts, owed_after ]);
			else
				ok(sprintf('the %s reload is refused once recorded: Connect fails, the reload owed; asked again, it is ' +
					'paid and nothing more is owed', kind), first.state == 'failure' && owed && first_attempts == 1 &&
					retry.state == 'success' && attempts == 2 && loaded && !owed_after,
					[ first, first_attempts, owed, retry, attempts, owed_after ]);
		}
	}

	// A newer debt recorded while an older one's reload runs: the older
	// payment leaves it.
	fresh();
	clear_debts();
	draft();
	rpc('apply', { instance: 'main' });
	let older = null, newer = null, refused = null, calls = 0;
	P.io.reload_firewall = function() {
		calls++;
		if (calls == 1) {
			older = readfile(RT.FIREWALL_PENDING);
			RT.owe_firewall();
			newer = readfile(RT.FIREWALL_PENDING);
			let c = u();
			c.set('firewall', 'lz', 'input', 'REJECT');
			c.commit('firewall');
			let real = COM.run_merged;
			COM.run_merged = (argv) => ({ code: 1, stdout: 'refused', stderr: '' });
			refused = RT.reload_firewall();
			COM.run_merged = real;
		}
		return true;
	};
	let r = rpc('disconnect', { instance: 'main' });
	P.io.reload_firewall = real_fw;
	ok('a firewall debt recorded by another writer while an older one\'s reload ran, and its own reload refused: ' +
		'the older payment leaves it owed', older != null && newer != null && older != newer && refused.code == 1 &&
		calls == 1 && RT.firewall_owed() && readfile(RT.FIREWALL_PENDING) == newer, [ r, older, newer ]);

	// odhcpd's, owed from before and paid by Connect: a newer one stays.
	fresh();
	clear_debts();
	draft();
	RT.owe_odhcpd();
	older = readfile(RT.ODHCPD_PENDING);
	newer = null;
	// The first reload is accepted (the older debt's); the newer writer's
	// own, and every one after, refused.
	P.io.reload_odhcpd = function() {
		if (newer != null)
			return false;
		RT.owe_odhcpd();
		newer = readfile(RT.ODHCPD_PENDING);
		return true;
	};
	r = rpc('apply', { instance: 'main' });
	P.io.reload_odhcpd = real_dh;
	ok('an odhcpd debt recorded by another writer while the one owed from before is reloaded: the older payment ' +
		'leaves it owed', older != null && newer != null && older != newer && RT.odhcpd_owed() &&
		readfile(RT.ODHCPD_PENDING) == newer, [ r, older, newer ]);

	// The two kinds apart: odhcpd's payment leaves the firewall's.
	fresh();
	clear_debts();
	draft();
	RT.owe_firewall();
	RT.owe_odhcpd();
	P.io.reload_firewall = () => false;
	P.io.reload_odhcpd = () => true;
	r = rpc('apply', { instance: 'main' });
	P.io.reload_firewall = real_fw;
	P.io.reload_odhcpd = real_dh;
	ok('the firewall\'s reload refused and odhcpd\'s accepted: odhcpd\'s debt is paid, the firewall\'s stays',
		r.state == 'failure' && RT.firewall_owed() && !RT.odhcpd_owed(), r);

	// Two writers of the firewall's debt. This one (a Connect) records its
	// debt and commits its change as one step; another writer that comes
	// between the two (it would record its own debt, commit, have its reload
	// accepted and pay) finds the debts' lock held and records nothing, so
	// it commits and pays nothing. This one's reload refused, its change is
	// owed, and the retry loads it. The same without the other writer.
	for (let each in [ false, true ]) {
		let between = each;
		fresh();
		clear_debts();
		draft();
		let other = { tried: false, token: null, paid: null }, seam = false;
		let real_oc = RT.owe_committing, real_owe = RT.owe;
		let other_writer = function() {
			seam = true;
			other.tried = true;
			other.token = real_owe('firewall');
			if (other.token != null) {
				let c = u();
				c.set('firewall', 'lz', 'input', 'REJECT');
				c.commit('firewall');
				other.paid = RT.paid('firewall', other.token);
			}
		};
		if (real_oc != null)
			RT.owe_committing = function(kinds, commit) {
				return real_oc(kinds, function() {
					if (between && !seam && index(kinds, 'firewall') >= 0)
						other_writer();
					return commit();
				});
			};
		else
			RT.owe = function(kind) {
				let t = real_owe(kind);
				if (between && !seam && kind == 'firewall')
					other_writer();
				return t;
			};
		let attempts = 0, fail = true, loaded = false;
		P.io.reload_firewall = function() {
			attempts++;
			if (fail)
				return false;
			loaded = true;
			return true;
		};
		let first = rpc('apply', { instance: 'main' });
		RT.owe_committing = real_oc;
		RT.owe = real_owe;
		let owed_after_failure = RT.firewall_owed(), first_attempts = attempts;
		fail = false;
		let retry = rpc('apply', { instance: 'main' });
		P.io.reload_firewall = real_fw;
		ok(between ? 'another firewall writer between this one\'s debt and its commit records nothing, commits nothing ' +
			'and pays nothing; this one\'s reload refused, its change stays owed, and the retry loads it'
			: 'one firewall writer, its reload refused: its change stays owed, and the retry loads it',
			first.state == 'failure' && first_attempts == 1 && owed_after_failure && retry.state == 'success' &&
			attempts > first_attempts && loaded && !RT.firewall_owed() && (!between || other.tried),
			[ first, other, owed_after_failure, first_attempts, retry, attempts ]);
	}

	// activate_firewall pays the debt it read before its reload: one that
	// another writer records while that reload runs stays owed.
	clear_debts();
	RT.owe_firewall();
	let before_reload = readfile(RT.FIREWALL_PENDING), during = null;
	let real_rm = COM.run_merged;
	COM.run_merged = function(argv) {
		if (argv[0] == RT.FIREWALL_INIT) {
			RT.owe_firewall();
			during = readfile(RT.FIREWALL_PENDING);
			return { code: 0, stdout: '', stderr: '' };
		}
		return real_rm(argv);
	};
	let act = RT.activate_firewall();
	COM.run_merged = real_rm;
	ok('a firewall debt another writer records while activate_firewall reloads stays owed', before_reload != null &&
		during != null && before_reload != during && RT.firewall_owed() && readfile(RT.FIREWALL_PENDING) == during,
		[ act, before_reload, during ]);
	clear_debts();
	RT.enforce = real_enforce;
}

// ── an intent, a journal, a registration store that cannot be read ─────
// Each is never taken for none: the reconcile decides nothing on an intent
// it cannot read (a teardown it may ask for is not dropped), a completion
// does not take a journal it could not read for one that is not there,
// and Delete does not take a store it cannot read for one without a
// registration.
{
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let iface = iface_of('main');
	rpc('disconnect', { instance: 'main' });
	let ipath = TD + '/' + iface + '/intent.json';
	writefile(ipath, '{');
	let real_rpub = RC.io.publish;
	RC.io.publish = (caller) => ({ ok: true });
	let r = RC.reconcile('main', {});
	RC.io.publish = real_rpub;
	ok('an intent that cannot be read: the reconcile decides nothing on it, says why, and leaves it as it is',
		r.ok !== true && index(r.error || '', 'cannot be read') >= 0 && readfile(ipath) == '{', [ r, readfile(ipath) ]);
	ok('nor are the guards given back on it', !length(P.teardowns_owed(u())), P.teardowns_owed(u()));
	r = rpc('apply', { instance: 'main' });
	let it = null;
	try { it = json(readfile(ipath) || 'null'); } catch (e) { it = null; }
	ok('Connect writes it again, and goes through', r.state == 'success' && type(it) == 'object', [ r, it ]);

	// The journal.
	for (let k, v in real_login_io)
		ACC.login_io[k] = v;
	let jpath = ACC.login_journal_path('acc1');
	signed_in(NOW + 300);
	writefile(jpath, '{');
	ACC.login_io.session_status = function(uci, prov, id) {
		let v = real_login_io.session_status(uci, prov, id);
		unlink(jpath);
		return v;
	};
	r = ACC.finish_login(u(), 'acc1');
	ACC.login_io.session_status = real_login_io.session_status;
	ok('a journal that cannot be read, gone (a sign-out) while the provider is asked: the completion is superseded ' +
		'and records nothing', r.ok === true && r.superseded === true && readfile(jpath) == null, [ r, readfile(jpath) ]);
	writefile(jpath, '{');
	r = ACC.finish_login(u(), 'acc1');
	ok('a journal that cannot be read, still so: replaced by this session\'s, and the sign-in completed',
		r.ok === true && r.stage == 'done' && ACC.login_journal('acc1') != null &&
		ACC.login_journal('acc1').stage == 'done', [ r, readfile(jpath) ]);

	// The registration store, unreadable once the stop is confirmed.
	fresh();
	draft();
	rpc('apply', { instance: 'main' });
	let held = readfile(R.STORE);
	let real_publish = P.io.publish;
	P.io.publish = function(caller) {
		let v = fake_publish('update');
		writefile(R.STORE, '{');
		return v;
	};
	r = rpc('delete_instance', { instance: 'main' });
	P.io.publish = real_publish;
	ok('the registration store cannot be read once the stop is confirmed: Delete fails and says so, and the instance ' +
		'stays', r.ok !== true && index(r.error || '', 'registration store cannot be read') >= 0 &&
		u().get('burrow', 'main') != null, r);
	writefile(R.STORE, held);
	r = rpc('delete_instance', { instance: 'main' });
	ok('once it can be read: deleted', r.ok === true && u().get('burrow', 'main') == null, r);
}

// ── the session generation over a record that cannot be read ────────────
// A generation begun over a record that is unknown is one no reader can
// hold already: a tier read under the generation before is never recorded
// into the new session.
{
	fresh();
	for (let k, v in real_login_io)
		ACC.login_io[k] = v;
	let prov = I.provider('fakeproc').provider;
	let tiered = prov.capabilities.tiered, real_info = prov.account_info, real_list = ACC.login_io.refresh_list;
	prov.capabilities.tiered = true;
	let path = COM.ACCOUNTS_DIR + '/acc1.session';
	unlink(path);
	ok('no record: the first session is generation 1', COM.account_session('acc1') == 0 &&
		COM.new_account_session('acc1') && COM.account_session('acc1') == 1, COM.account_session('acc1'));
	let epoch = NOW + 100, entered = false, newer = null, newer_gen = null;
	signed_in(epoch);
	COM.new_account_session('acc1', epoch);
	let old_gen = COM.account_session('acc1');
	writefile(ACC.login_journal_path('acc1'), sprintf('%J', { provider_epoch: epoch, stage: 'tier' }));
	ACC.login_io.refresh_list = (uci, key) => ({});
	prov.account_info = function(ctx) {
		if (entered)
			return { ok: true, account: { tier: 0 } };
		entered = true;
		writefile(path, '{');
		signed_in(epoch + 1);
		newer = ACC.finish_login(u(), 'acc1');
		newer_gen = COM.account_session('acc1');
		return { ok: true, account: { tier: 2 } };
	};
	let old = ACC.finish_login(u(), 'acc1');
	let tier = COM.account_tier('acc1');
	ok('the record becomes unreadable while a completion reads the tier, and another completes a new session: the ' +
		'new one is fenced, and the old reply is not recorded into it', type(newer) == 'object' && newer.ok === true &&
		newer_gen != old_gen && newer_gen > 1 && tier != null && tier.tier == 0 &&
		COM.account_session_epoch('acc1') == epoch + 1, [ old_gen, newer, newer_gen, old, tier ]);
	// The tier of a generation held from before is not recorded while the
	// record is unknown, nor into the generation begun over it.
	writefile(path, '{');
	let held = old_gen;
	ok('while the record cannot be read: its generation is unknown, and no tier is recorded', COM.account_session('acc1') ==
		COM.SESSION_UNKNOWN && !COM.write_account_tier('acc1', 2, held) && !COM.write_account_tier('acc1', 2, 0),
		COM.account_session('acc1'));
	ok('a sign-in over it begins a generation that is neither the one held nor the first', COM.new_account_session('acc1') &&
		COM.account_session('acc1') != held && COM.account_session('acc1') > 1 && !COM.write_account_tier('acc1', 2, held) &&
		COM.write_account_tier('acc1', 1, COM.account_session('acc1')), COM.account_session('acc1'));

	// A completion that read a generation begins no session once the record
	// has become unknown since; one that saw it unknown itself begins a
	// fenced one.
	writefile(path, '3\n');
	let seen = COM.account_session('acc1');
	writefile(path, 'x\n');
	let began = COM.new_account_session('acc1', epoch + 7, seen);
	let left = readfile(path);
	let seen_unknown = COM.account_session('acc1');
	let began_unknown = COM.new_account_session('acc1', epoch + 7, seen_unknown);
	ok('a completion that read generation 3 begins no session over a record that has become unknown since; one that ' +
		'saw it unknown begins a fenced one', seen == 3 && began === false && left == 'x\n' &&
		seen_unknown == COM.SESSION_UNKNOWN && began_unknown === true && COM.account_session('acc1') > 1,
		[ seen, began, left, seen_unknown, began_unknown, COM.account_session('acc1') ]);

	// The plan read (burrow.instance read_account_tier, a tiered provider)
	// over each state of the record: the plan is recorded. Over one that
	// cannot be read (an empty file after a power cut, or garbage), under a
	// generation begun there: neither unknown, nor the first, nor one held.
	let tprov = { id: 'tiered', name: 'Tiered', capabilities: { tiered: true },
		account_info: (ctx) => ({ ok: true, account: { tier: 2 } }) };
	for (let each in [ [ 'absent', null ], [ 'valid', '3\n' ], [ 'empty', '' ], [ 'garbage', 'x\n' ] ]) {
		let c = each;
		let damaged = (c[1] == '' || c[1] == 'x\n');
		unlink(COM.account_tier_path('acc1'));
		if (c[1] == null)
			unlink(path);
		else
			writefile(path, c[1]);
		let t = I.read_account_tier(u(), tprov, 'acc1');
		let rec = COM.account_tier('acc1'), gen = COM.account_session('acc1');
		ok(sprintf('the plan read over a session record %s: the plan is recorded%s', c[0],
			damaged ? ', under a generation begun over it, neither the first nor one held' : ''),
			t == 2 && rec != null && rec.tier == 2 && (!damaged || (gen > 1 && gen != 3)), [ t, rec, gen ]);
	}
	writefile(path, '');
	unlink(COM.account_tier_path('acc1'));
	let signed = COM.new_account_session('acc1');
	ok('the plan read after a sign-in over a record that could not be read: recorded', signed &&
		I.read_account_tier(u(), tprov, 'acc1') == 2 && COM.account_tier('acc1').tier == 2, COM.account_session('acc1'));
	// A read begun on generation 3, the record unreadable since: nothing is
	// recorded, and the record is left for a read that saw it unknown.
	writefile(path, '3\n');
	unlink(COM.account_tier_path('acc1'));
	let s3 = COM.account_session('acc1');
	writefile(path, '');
	ok('a plan read begun on generation 3, the record unreadable since: nothing recorded, nothing begun',
		!COM.write_account_tier('acc1', 2, s3) && COM.account_tier('acc1') == null && readfile(path) == '',
		[ s3, COM.account_tier('acc1'), readfile(path) ]);
	prov.capabilities.tiered = tiered;
	prov.account_info = real_info;
	ACC.login_io.refresh_list = real_list;
}

// The run directory is the suite's: the stub's answers by address would
// answer the files after this one; the records here are this file's.
no_api();
sh('rm -rf ' + STATE + '/registrations.json ' + STATE + '/accounts/acc1.* ' + RUN + '/burrow_servers_fakeproc*');

// ── what counts as the interface written for the allocation ─────────────
// Every option this version writes is part of it: an interface that lacks
// one (its device, IPv6 off) is written again, not taken as it is.
{
	const A = { v4: '172.16.219.2' };
	const FULL = { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', device: 'pv_w', ipv6: '0',
		addresses: [ '172.16.219.2/32' ] };
	for (let c in [ [ 'everything this version writes', {}, true ], [ 'no device', { device: null }, false ],
	                [ 'another device', { device: 'eth0' }, false ], [ 'no ipv6 0', { ipv6: null }, false ],
	                [ 'ipv6 1', { ipv6: '1' }, false ], [ 'another address', { addresses: [ '172.16.219.3/32' ] }, false ],
	                [ 'no mark', { burrow_tunnel: null }, false ], [ 'a private key', { private_key: 'k' }, false ] ]) {
		let sec = { ...FULL };
		for (let k, v in c[1]) {
			if (v == null)
				delete sec[k];
			else
				sec[k] = v;
		}
		global.MOCK_UCI = { network: { pv_w: sec } };
		ok('process_iface_written: ' + c[0] + ': ' + (c[2] ? 'written' : 'not written'),
			R.process_iface_written(cursor(), 'pv_w', A) === c[2], sec);
	}
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROCESS APPLY TESTS PASSED');
exit(fails ? 1 : 0);
