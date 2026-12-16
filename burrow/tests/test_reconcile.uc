#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The instance reconcile of a process tunnel (burrow.reconcile): the
// ordered rules that decide intent.run, each with its reason; the intent
// and the generation's configuration written; the publication; the wait for
// a new engine's identity and the answer at once when nothing changed; the
// generation that runs kept while the provider or its credentials are
// unavailable.
//
// The publisher, the activation, the provider, the uplink and the clock are
// fakes; the run directory, the TUN (/sys) and passwd are relocated. Run via
// tests/run.sh, in a child process.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/reconcile-test';

if (getenv('PVT_REC_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_REC_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/base/burrow-tunnel BURROW_TEST_ROOT=' + W +
		'/root BURROW_SYS_ROOT=' + W + '/sys ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' +
		sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const R = require('burrow.reconcile');
const E = require('burrow.engine');
const PUB = require('burrow.publish');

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

const ME = int(trim(sh('id -u')));
const MYGID = int(trim(sh('id -g')));
const TD = getenv('BURROW_TUNNEL_DIR');
mkdir(W + '/base');
sh('chmod 0755 ' + W + '/base');
mkdir(W + '/root');
mkdir(W + '/root/etc');
const PASSWD = sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n', MYGID);
writefile(W + '/root/etc/passwd', PASSWD);
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
E.io.root_uid = ME;
E.io.chown = (p, u, g) => true;

// The TUN in a relocated /sys.
function tun(o) {
	o = o || {};
	let d = W + '/sys/class/net/pv_main';
	sh('rm -rf ' + W + '/sys; mkdir -p ' + d);
	if (o.absent)
		return sh('rm -rf ' + d);
	writefile(d + '/tun_flags', (o.flags || '0x1001') + '\n');
	writefile(d + '/owner', ((o.owner != null) ? o.owner : 427) + '\n');
	writefile(d + '/flags', (o.up === false ? '0x1002' : '0x1003') + '\n');
	writefile(d + '/mtu', ((o.mtu != null) ? o.mtu : 1280) + '\n');
}

// The configuration: one process instance, its interface and endpoint.
function config(extra, net_extra) {
	global.MOCK_UCI = {
		burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', tunnel: 'process',
			provider: 'fakeproc', source_network: [ 'guest' ], routing_table: 'pv_main', vpn_dns: 'adguard',
			...(extra || {}) } },
		network: {
			guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
			pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', addresses: [ '172.16.219.2/32' ] },
			ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
				endpoint_port: '443', server_name: 'endpoint.example.net', upstream_protocol: 'http2' },
			...(net_extra || {})
		},
		firewall: {}, dhcp: {}
	};
	for (let cfg in [ 'burrow', 'network' ])
		for (let k in keys(global.MOCK_UCI[cfg]))
			if (global.MOCK_UCI[cfg][k] == null)
				delete global.MOCK_UCI[cfg][k];
	for (let k in keys(global.MOCK_UCI.burrow.main))
		if (global.MOCK_UCI.burrow.main[k] == null)
			delete global.MOCK_UCI.burrow.main[k];
}

// ── the fakes ────────────────────────────────────────────────────────────
const CAPS = { tunnel: { kind: 'process', engine: 'trusttunnel' }, dns: [ { id: 'adguard' } ] };
let uplink_dev = 'eth1';
let provider_ok = true, creds_ok = true, route_dev = 'eth1', uplink_proto = 'dhcp', envelope_why = null,
	activated = true, activate_why = null, publishes = 0, clock = 0, start_after = 1, starts_seen = 0,
	claims = [ { net: 'guest', dev: 'br-guest' } ], refused = [], backoff = null, uninstalling = false, bin_ok = true,
	engines_said = null;
// The publisher: pubstate as it would leave it. An engine whose intent runs
// is "seen" (its identity recorded) after `start_after` more publications.
function fake_publish() {
	publishes++;
	let raw = readfile(TD + '/pubstate.json');
	let ps = raw ? json(raw) : { epoch: 1, instances: {} };
	let inst = ps.instances.main || {};
	inst.tun = 'pv_main';
	inst.last_safe_claims = claims;
	inst.claim_refused = refused;
	if (backoff != null)
		inst.backoff_until = backoff;
	else
		delete inst.backoff_until;
	let intent = json(readfile(TD + '/pv_main/intent.json') || '{}');
	if (intent.run === true && (inst.engine == null || inst.engine.gen != intent.gen)) {
		if (++starts_seen > start_after)
			inst.engine = { gen: intent.gen, pid: 4000 + publishes, start: '1', boot: 'b' };
	} else if (intent.run !== true) {
		delete inst.engine;
	}
	ps.instances.main = inst;
	sh('mkdir -p ' + TD);
	writefile(TD + '/pubstate.json', sprintf('%J', ps));
	return { ok: true, mode: 'update', loaded: 'noop', epoch: 1, ...((engines_said != null) ? { engines: engines_said } : {}) };
}
R.io.cursor = () => cursor();
// The tick's probe of an engine: recorded, not sent.
let probed = [];
R.io.probe = (n) => push(probed, n);
R.io.recover = (n) => null;
R.io.provider = (id) => provider_ok ? { ok: true, provider: { capabilities: CAPS } } : { ok: false };
R.io.credentials = (prov, name, uci) => creds_ok ? { ok: true, credentials: { username: 'USERNAME-PLACEHOLDER',
	password: 'PASSWORD-PLACEHOLDER', revision: 'rev-1' } } : { ok: false, error: { code: 'network' } };
R.io.dns4 = (uci, name) => '94.140.14.14';
R.io.route_device = (addr) => route_dev;
let uplink_ifc = 'wan';
R.io.netifd_dump = () => ({ interface: [ { interface: uplink_ifc, up: true, proto: uplink_proto, l3_device: uplink_dev } ] });
// The core's TUN (burrow.tun ensure): recorded; `ensure_r` answers, `ensure_fx`
// is what it does (by default nothing: the TUN as tun() left it).
let ensured = [], ensure_r = null, ensure_fx = null;
R.io.ensure_tun = function(uci, iface, uid) {
	push(ensured, [ iface, uid ]);
	if (ensure_fx)
		ensure_fx();
	return (ensure_r != null) ? ensure_r : { ok: true, created: false };
};
R.io.uplink_envelope = (dev, proto) => (envelope_why != null) ? { why: envelope_why } : { elements: [] };
R.io.publish = (caller) => fake_publish();
// `commit_now`: the activation is committed by this call, as the real one
// commits: just before, `before_commit` is called; then the commit's own
// publication runs. `seen_at_commit` is the intent that publication saw.
let commit_now = false, seen_at_commit = null;
R.io.activate = function(name, opts) {
	if (!activated)
		return { activated: false, why: activate_why || 'not yet' };
	if (!commit_now)
		return { activated: true, epoch: 1 };
	commit_now = false;
	let cut = (opts && type(opts.before_commit) == 'function') ? opts.before_commit() : null;
	if (cut != null)
		return { activated: false, why: cut };
	seen_at_commit = json(readfile(TD + '/pv_main/intent.json') || '{}');
	return { activated: true, epoch: 1, publication: fake_publish() };
};
R.io.uninstalling = () => uninstalling;
// The table's local routes (burrow.routing follow_local_routes): who was
// asked, and what it answers.
let followed = [], follow_r = null;
const real_follow_locals = R.io.follow_locals;
R.io.follow_locals = function(uci, s) { push(followed, s.name); return follow_r || { changed: false }; };
R.io.with_instance = (name, fn, wait, held) => fn();
R.io.binary_id = (path) => bin_ok ? { dev: '8:1', inode: 7, size: 9, mtime: 1 } : null;
R.io.now = () => 1000;
R.io.mono_ms = () => clock;
// A wait that would never end is let go after 10000 looks (the engine
// appears), so the row that bounds it fails instead of the suite hanging.
let sleeps = 0;
R.io.sleep = function(ms) { clock += ms; if (++sleeps > 10000) start_after = 0; };

function healthy() {
	config();
	tun();
	sh('rm -rf ' + TD);
	writefile(W + '/root/etc/passwd', PASSWD);
	provider_ok = true; creds_ok = true; route_dev = 'eth1'; uplink_dev = 'eth1'; uplink_proto = 'dhcp'; envelope_why = null;
	activated = true; activate_why = null; publishes = 0; clock = 0; start_after = 1; starts_seen = 0;
	claims = [ { net: 'guest', dev: 'br-guest' } ]; refused = []; backoff = null; uninstalling = false; bin_ok = true;
	commit_now = false; seen_at_commit = null; engines_said = null;
	uplink_ifc = 'wan'; ensured = []; ensure_r = null; ensure_fx = null;
}
function intent() {
	return json(readfile(TD + '/pv_main/intent.json') || '{}');
}

// A job of the daemon's tick in a process of its own, as the daemon forks
// one (burrow-service run_task), its log sent to PVT_REC_JOB_LOG: its
// answer, as JSON. Its probe and recovery are the real ones; the reconcile
// is not let in (the instance's operation answers busy).
if (getenv('PVT_REC_JOB') == '1') {
	require('burrow.common').log_to(getenv('PVT_REC_JOB_LOG'));
	config();
	R.io.with_instance = (name, fn, wait, held) => ({ ok: false, error: { code: 'busy', message: 'not reconciled here' } });
	R.io.probe = (n) => require('burrow.probe').tick(n);
	R.io.recover = (n) => require('burrow.recover').tick(n);
	let j = filter(R.tick_jobs(cursor()), (x) => x.key == 'instance main')[0];
	printf('%J\n', j ? j.run() : 'no job');
	exit(0);
}

// ── everything in place ──────────────────────────────────────────────────
healthy();
let r = R.reconcile('main', { wait_ms: 5000 });
let it = intent();
ok('everything in place: run, with the rendered generation', r.ok === true && r.run === true && E.is_gen(r.gen) &&
	it.run === true && it.gen == r.gen, [ r, it ]);
ok('the intent carries what the publisher needs: the command line, the environment, the hash, the uplink',
	type(it.argv) == 'array' && it.argv[2] == E.config_path('pv_main', r.gen) && it.env.SSL_CERT_FILE != null &&
	it.config_sha == E.sha256(readfile(it.argv[2])) && it.bound_if == 'eth1' && type(it.envelope) == 'array' &&
	it.endpoint.addr == '192.0.2.10' && it.endpoint.port == 443 && it.revision == 'rev-1' && it.dns4 == '94.140.14.14' &&
	type(it.binary_id) == 'object', it);
ok('the generation\'s configuration is written and ready', E.config_ready('pv_main', it.gen, it.config_sha) == null);
ok('a provider variant: the intent does not say the DNS is off', it.dns == null, it);
// The TLS fingerprint of the endpoint section reaches the engine's
// configuration; none there writes none, and one the engine does not take
// is refused rather than handed on.
ok('no fingerprint on the endpoint: none in the configuration', index(readfile(it.argv[2]), 'tls_profile') < 0);
{
	let ep = (fp) => ({ ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
		endpoint_port: '443', server_name: 'endpoint.example.net', upstream_protocol: 'http2', tls_profile: fp } });
	healthy();
	config(null, ep('firefox'));
	let rf = R.reconcile('main', { wait_ms: 5000 });
	let itf = intent();
	ok('a fingerprint on the endpoint: another generation, written into the configuration',
		rf.run === true && rf.gen != r.gen && itf.gen == rf.gen &&
		index(readfile(E.config_path('pv_main', rf.gen)) || '', '\ntls_profile = "firefox"\n') >= 0, [ rf, itf ]);
	healthy();
	config(null, ep('edge'));
	rf = R.reconcile('main', { wait_ms: 5000 });
	ok('a fingerprint the engine does not take: nothing runs', rf.run === false && intent().run === false, rf);
	healthy();
	r = R.reconcile('main', { wait_ms: 5000 });
	it = intent();
}
{
	// The instance's table follows the local networks on every reconcile
	// (the tick's too), once its protection is activated; a failure of it
	// does not stop the instance (a table behind its guard fails closed).
	healthy();
	followed = [];
	R.reconcile('main', { wait_ms: 0 });
	ok('each reconcile brings the instance\'s table in step with the local networks', length(followed) == 1 &&
		followed[0] == 'main', followed);
	healthy();
	followed = [];
	activated = false;
	R.reconcile('main', { wait_ms: 0 });
	ok('not before its protection is activated', !length(followed), followed);
	healthy();
	follow_r = { changed: true, why: 'netifd did not reload' };
	let rf = R.reconcile('main', { wait_ms: 5000 });
	ok('a table that could not be loaded does not stop the instance', rf.ok === true && rf.run === true, rf);
	follow_r = null;
	healthy();
}
{
	// VPN DNS off, as on WireGuard: burrow does not touch the networks' DNS,
	// and the intent says so to the publisher, with no resolver.
	config({ vpn_dns: 'off' });
	let ro = R.reconcile('main', { wait_ms: 5000 });
	let io_ = intent();
	ok('VPN DNS off: the instance runs', ro.ok === true && ro.run === true, ro);
	ok('and its intent says dns off, with no resolver', io_.dns === 'off' && io_.dns4 == null, io_);
	config({ vpn_dns: null });
	ro = R.reconcile('main', { wait_ms: 5000 });
	io_ = intent();
	ok('VPN DNS unset is off as well', ro.run === true && io_.dns === 'off' && io_.dns4 == null, io_);
	config();
	R.reconcile('main', { wait_ms: 5000 });
	ok('and a variant again: no longer off, its resolver back', intent().dns == null && intent().dns4 == '94.140.14.14',
		intent());
}
ok('no credential in the intent', index(readfile(TD + '/pv_main/intent.json'), 'PASSWORD-PLACEHOLDER') < 0 &&
	index(readfile(TD + '/pv_main/intent.json'), 'USERNAME-PLACEHOLDER') < 0);
ok('the intent is 0600', (stat(TD + '/pv_main/intent.json').mode & 0o777) == 0o600);
ok('it waited for the new engine and answers its identity', r.identity != null && r.identity.gen == r.gen &&
	!r.waiting, r);
let pubs = publishes;
r = R.reconcile('main', { wait_ms: 5000 });
ok('nothing changed and the generation runs: its identity at once, no waiting, one publication', r.identity != null &&
	publishes - pubs == 1 && clock == 200, [ r, publishes - pubs, clock ]);

// Uplink devices are named by the kernel and netifd, hyphens and dots
// included: DS-Lite (ds-<iface>), PPPoE (pppoe-<iface>), a VLAN (eth0.2).
for (let up in [ [ 'ds-dslite', 'dslite' ], [ 'pppoe-wan', 'pppoe' ], [ 'eth0.2', 'dhcp' ] ]) {
	healthy();
	route_dev = up[0]; uplink_dev = up[0]; uplink_proto = up[1];
	let rr = R.reconcile('main', { wait_ms: 5000 });
	let ii = intent();
	ok('the engine is bound to uplink device ' + up[0], rr.ok === true && rr.run === true && ii.bound_if == up[0],
		[ rr, ii.bound_if, ii.reason ]);
}
for (let bad in [ '', '.', '..', 'a/b', 'eth 1', 'eth1\nx', 'averyverylongname0', 'eth1\u0000x', 'eth1\u0000/../x' ]) {
	healthy();
	route_dev = bad; uplink_dev = bad;
	let rr = R.reconcile('main');
	ok('no engine bound to a device the kernel cannot have named: ' + sprintf('%J', bad), rr.run !== true, rr);
}
{
	let V = require('burrow.common').validate_device;
	ok('device names the kernel gives uplinks are valid',
		V('eth1') == 'eth1' && V('ds-dslite') == 'ds-dslite' && V('pppoe-wan') == 'pppoe-wan' && V('eth0.2') == 'eth0.2' &&
		V('br_x') == 'br_x' && V('abcdefghijklmno') == 'abcdefghijklmno');
	ok('names no device of an uplink has, or that would be read as an option, are not',
		V(null) == null && V('') == null && V('.') == null && V('..') == null && V('a/b') == null && V('eth 1') == null &&
		V('eth1\nx') == null && V('a:b') == null && V('a@b') == null && V('-x') == null && V('abcdefghijklmnop') == null &&
		V(5) == null);
	ok('nor a name with a NUL byte, which a pattern would read only up to it',
		V('a\u0000b') == null && V('eth1\u0000/../x') == null && V('eth1\u0000') == null && V('\u0000') == null);
}
healthy();

// The configuration of the running generation gone: written again.
unlink(E.config_path('pv_main', r.gen));
r = R.reconcile('main');
ok('a missing configuration of the same generation is written again', r.run === true &&
	stat(E.config_path('pv_main', r.gen)) != null, r);

// No wait asked: the start is not waited for.
healthy();
r = R.reconcile('main');
ok('no wait asked: run, and the engine not yet seen', r.run === true && r.waiting === true && clock == 0, r);
healthy();
start_after = 1000;
r = R.reconcile('main', { wait_ms: 1000 });
ok('an engine that does not appear: the wait ends at its bound', r.run === true && r.waiting === true &&
	clock >= 1000 && clock <= 1400, [ r, clock ]);
healthy();
start_after = 1000000;
R.io.mono_ms = () => 0;
sleeps = 0;
r = R.reconcile('main', { wait_ms: 1000 });
R.io.mono_ms = () => clock;
ok('a clock that stands still does not hold the wait', r.run === true && r.waiting === true && sleeps <= 8, [ r, sleeps ]);

// The TUN is the core's: made ready before the attach is checked, for the
// instance's interface and the engine user.
healthy();
tun({ absent: true });
ensure_fx = () => tun();
r = R.reconcile('main', { wait_ms: 5000 });
ok('rule 6: a TUN that is missing is made by the core, and the engine runs on it', r.run === true &&
	length(ensured) == 1 && ensured[0][0] == 'pv_main' && ensured[0][1] == 427, [ r, ensured ]);
healthy();
uplink_ifc = 'lan_up'; uplink_proto = 'none';
r = R.reconcile('main', { wait_ms: 5000 });
ok('an uplink of proto none that is not a process tunnel\'s is an uplink', r.run === true, r);
healthy();
config({ enabled: '0' });
R.reconcile('main');
ok('a stop (rule 1) makes no TUN', !length(ensured), ensured);
healthy();
refused = [ { net: 'guest', why: 'is an uplink' } ];
R.reconcile('main');
ok('a claim refused (rule 2) makes no TUN', !length(ensured), ensured);

// ── each rule, on its own ────────────────────────────────────────────────
for (let c in [
	[ 1, 'disabled', () => config({ enabled: '0' }) ],
	[ 1, 'uninstalling', () => { uninstalling = true; } ],
	[ 2, 'claim refused', () => { refused = [ { net: 'guest', why: 'is an uplink' } ]; } ],
	[ 2, 'no network is claimed', () => { claims = []; } ],
	[ 2, 'protection_not_activated', () => { activated = false; activate_why = 'offload drain failed (x)'; } ],
	[ 3, 'profile invalid', () => config({ routing_table: 'main' }) ],
	[ 4, 'uplink unresolved', () => config(null, { ep: null }) ],
	[ 4, 'uplink unsupported', () => { route_dev = null; } ],
	[ 4, 'uplink unsupported', () => { uplink_proto = 'burrowtun'; } ],
	[ 4, 'uplink unsupported', () => { uplink_ifc = 'pv_main'; uplink_proto = 'none'; } ],
	[ 4, 'uplink unsupported', () => { envelope_why = 'the uplink is not supported'; } ],
	[ 5, 'preflight', () => writefile(W + '/root/etc/passwd', 'root:x:0:0::/:/bin/ash\n') ],
	[ 6, 'not ready to attach', () => tun({ absent: true }) ],
	[ 6, 'not ready to attach', () => tun({ owner: 1000 }) ],
	[ 6, 'not ready to attach', () => tun({ up: false }) ],
	[ 6, 'not ready to attach', () => tun({ mtu: 1500 }) ],
	[ 6, 'not ready to attach', () => tun({ flags: '0x1002' }) ],
	[ 6, 'not ready to attach', () => tun({ flags: '0x1003' }) ],
	[ 6, 'not ready to attach', () => { ensure_r = { ok: false, code: 'FOREIGN_DEVICE', why: 'pv_main is not ours' }; } ],
	[ 6, 'pv_main is not ours', () => { ensure_r = { ok: false, code: 'FOREIGN_DEVICE', why: 'pv_main is not ours' }; } ],
	[ 6, 'not ready to attach', () => { ensure_r = 'garbage'; } ],
	[ 7, 'backed off', () => { backoff = 5000; } ],
	[ 8, 'the provider is unavailable', () => { provider_ok = false; } ],
	[ 8, 'the credentials are unavailable', () => { creds_ok = false; } ],
	[ 9, 'binary', () => { bin_ok = false; } ]
]) {
	healthy();
	c[2]();
	r = R.reconcile('main');
	let it = intent();
	ok(sprintf('rule %d, %s: run = false, the reason says so', c[0], c[1]), r.run === false && it.run === false &&
		index(it.reason, c[1]) >= 0 && it.reason == r.reason, [ r, it ]);
	// Backed off, the intent names the generation it holds out (rule 7):
	// still nothing to run.
	ok(sprintf('rule %d, %s: nothing to run is written', c[0], c[1]), (it.gen == null || c[0] == 7) && it.argv == null &&
		it.config_sha == null);
}

// Not a process instance (a WireGuard one): not reconciled at all.
healthy();
config({ tunnel: null }, { pv_main: { '.type': 'interface', proto: 'wireguard' } });
r = R.reconcile('main');
ok('not a process instance: refused, nothing written, nothing published', r.ok === false &&
	index(r.error, 'not a process instance') >= 0 && stat(TD + '/pv_main') == null && stat(TD) == null &&
	publishes == 0, [ r, publishes ]);
// An intent that changes (a stop): published again after it is written.
healthy();
R.reconcile('main');
config({ enabled: '0' });
let before = publishes;
r = R.reconcile('main');
ok('an intent that changed is published after it is written', r.run === false && publishes - before == 1 &&
	intent().run === false, [ r, publishes - before ]);
before = publishes;
r = R.reconcile('main');
ok('and again unchanged: one publication', publishes - before == 1, publishes - before);
healthy();
R.reconcile('main');
activated = false;
before = publishes;
r = R.reconcile('main');
ok('a stop decided after rule 2 published: the intent changed, published again', r.run === false &&
	publishes - before == 2 && intent().run === false, [ r, publishes - before ]);
// While the activation is backed off its reason is the same on every tick
// (burrow.activation names the time of the next attempt, not a countdown):
// each reconcile then asks for one publication.
healthy();
R.reconcile('main');
activated = false;
activate_why = 'backed off until ' + require('burrow.activation').wall_text(time() + 600) +
	' after 4 failed attempts (the last: offload drain failed (x))';
let counts = [];
for (let t = 0; t < 3; t++) {
	before = publishes;
	R.reconcile('main');
	push(counts, publishes - before);
}
ok('three ticks while the activation is backed off: two publications for the first (the intent changed), then one each',
	counts[0] == 2 && counts[1] == 1 && counts[2] == 1, counts);
activated = true;
activate_why = null;
// An explicit action of the user (apply, Connect: reconcile with `user`)
// forgets the activation's failed attempts before the activation is tried;
// the daemon's tick does not.
healthy();
let uorder = [];
let real_reset = R.io.reset_activation, real_activate = R.io.activate;
R.io.reset_activation = (n) => push(uorder, 'reset ' + n);
R.io.activate = function(n, o) { push(uorder, 'activate ' + n); return real_activate(n, o); };
R.reconcile('main', { user: true });
let user_uorder = [ ...uorder ];
uorder = [];
R.reconcile('main');
// The tick's jobs, its publication a fake here (the real publisher would
// run nft): only what they ask of the activation is looked at.
let P = require('burrow.publish');
let real_pub = P.publish;
P.publish = (mode, o) => { push(uorder, 'publish'); return { ok: true }; };
for (let job in R.tick_jobs(R.io.cursor()))
	job.run();
P.publish = real_pub;
R.io.reset_activation = real_reset;
R.io.activate = real_activate;
ok('a reconcile the user asked for forgets the failed attempts first', user_uorder[0] == 'reset main' &&
	index(user_uorder, 'activate main') > 0, user_uorder);
ok('a reconcile of the tick, or one not marked as the user\'s, does not', index(uorder, 'reset main') < 0 &&
	index(uorder, 'activate main') >= 0, uorder);

// ── an activation committed within the reconcile ─────────────────────────
// The engine ran with its intent; the claims changed, so the activation is
// committed again in this reconcile. The commit's own publication must not
// let the engine in on the intent the last reconcile wrote: rules 3 to 9
// have not run yet.
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
let g0 = r.gen;
commit_now = true;
pubs = publishes;
r = R.reconcile('main');
ok('the commit\'s own publication sees no intent to run', seen_at_commit != null && seen_at_commit.run === false &&
	index(seen_at_commit.reason, 'protection_not_activated') == 0, seen_at_commit);
ok('then rules 3 to 9 write it again, and the reconcile publishes it, though it is the one before',
	r.run === true && r.gen == g0 && intent().run === true && intent().gen == g0 && publishes - pubs == 3,
	[ r, publishes - pubs ]);
// With no intent to run before, nothing is withdrawn.
healthy();
activated = false;
R.reconcile('main');
activated = true;
commit_now = true;
pubs = publishes;
r = R.reconcile('main');
ok('an intent that did not run before is left as it is at the commit', seen_at_commit.run === false &&
	index(seen_at_commit.reason, 'protection_not_activated: not yet') == 0 && r.run === true, [ seen_at_commit, r ]);
// What the publication says of the engines is in the answer, and it is the
// last publication's, after the commit.
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
engines_said = 'pv_main: not started, its configuration is not ready (x)';
commit_now = true;
r = R.reconcile('main');
ok('the answer carries what the last publication said of the engines', r.engines == engines_said, r);
engines_said = null;
r = R.reconcile('main');
ok('and nothing when it said nothing', r.engines == null, r);

// ── the feed's own trusttunnel package installed ─────────────────────────
// It runs the same client with routing, a firewall table and a hotplug
// restart of its own. apk refuses it beside burrow-adguard whichever comes
// second (the provider's `!trusttunnel` depends item); opkg refuses only
// burrow-adguard after it (opkg reads the new package's Conflicts, not the
// installed ones'), so `opkg install trusttunnel` later goes through.
// However it got there, the engine does not run while it is installed: the
// reason names it and says to remove it. The claims are published and
// activated before (rule 2), so the protected networks stay cut off rather
// than leak. Installed is what either package manager records (opkg's
// info/<pkg>.control, OpenWrt's apk packages/<pkg>.list), or its init script
// still being there. Its configuration alone, which a removal may leave
// behind, is not.
for (let c in [
	[ 'opkg', '/usr/lib/opkg/info/trusttunnel.control' ],
	[ 'apk', '/lib/apk/packages/trusttunnel.list' ],
	[ 'its init script', '/etc/init.d/trusttunnel' ]
]) {
	healthy();
	r = R.reconcile('main');
	let ran = (r.run === true);
	let path = W + '/root' + c[1];
	sh('mkdir -p ' + replace(path, /\/[^\/]+$/, '') + ' && : > ' + path);
	let pubs0 = publishes;
	r = R.reconcile('main');
	it = intent();
	ok(sprintf('trusttunnel installed (%s): the engine that ran is stopped, the reason names the package and says to remove it',
		c[0]), ran && r.run === false && it.run === false && it.reason == r.reason &&
		index(it.reason, 'the trusttunnel package is installed') >= 0 && index(it.reason, 'remove it') >= 0 &&
		it.gen == null && it.argv == null, [ ran, r, it ]);
	ok(sprintf('trusttunnel installed (%s): the claims were published and activated first (the networks stay cut off)',
		c[0]), publishes > pubs0 && activated === true, publishes - pubs0);
	sh('rm -f ' + path);
	r = R.reconcile('main');
	ok(sprintf('trusttunnel removed (%s): the engine runs again', c[0]), r.run === true && intent().run === true, r);
}
// A mark that is a dangling symlink is still the package's mark: it was
// put there by the package and is not proof of a removal.
for (let c in [
	[ 'opkg', '/usr/lib/opkg/info/trusttunnel.control' ],
	[ 'apk', '/lib/apk/packages/trusttunnel.list' ],
	[ 'its init script', '/etc/init.d/trusttunnel' ]
]) {
	healthy();
	R.reconcile('main');
	let path = W + '/root' + c[1];
	sh('mkdir -p ' + replace(path, /\/[^\/]+$/, '') + ' && ln -sf /nonexistent/trusttunnel ' + path);
	r = R.reconcile('main');
	ok(sprintf('trusttunnel\'s mark a dangling symlink (%s): the engine is stopped, the package named', c[0]),
		r.run === false && index(intent().reason || '', 'the trusttunnel package is installed') >= 0, [ r, intent() ]);
	sh('rm -f ' + path);
}
// The engine's own package and burrow's page for it are no conflict: their
// records, and what the feed's package left behind but its configuration,
// do not stop the engine.
{
	healthy();
	let marks = [ '/usr/lib/opkg/info/trusttunnel-client.control', '/usr/lib/opkg/info/trusttunnel-client.list',
		'/lib/apk/packages/trusttunnel-client.list', '/usr/lib/opkg/info/luci-app-trusttunnel.control',
		'/lib/apk/packages/luci-app-trusttunnel.list', '/usr/lib/opkg/info/trusttunnel.conffiles',
		'/etc/init.d/trusttunnel-client' ];
	for (let m in marks)
		sh('mkdir -p ' + replace(W + '/root' + m, /\/[^\/]+$/, '') + ' && : > ' + W + '/root' + m);
	r = R.reconcile('main');
	ok('the engine\'s own package installed (trusttunnel-client, luci-app-trusttunnel): the engine runs',
		r.run === true && intent().run === true, [ r, intent() ]);
	for (let m in marks)
		sh('rm -f ' + W + '/root' + m);
}
// With the credentials unavailable a running generation is kept
// (render_unavailable), but not with the package installed.
{
	healthy();
	r = R.reconcile('main');
	let ran = r.run === true;
	creds_ok = false;
	sh('mkdir -p ' + W + '/root/etc/init.d && : > ' + W + '/root/etc/init.d/trusttunnel');
	r = R.reconcile('main');
	ok('credentials unavailable with trusttunnel installed: the generation that ran is not kept', ran &&
		r.run === false && index(intent().reason || '', 'the trusttunnel package is installed') >= 0, [ r, intent() ]);
	sh('rm -f ' + W + '/root/etc/init.d/trusttunnel');
	creds_ok = true;
}
{
	healthy();
	sh('mkdir -p ' + W + '/root/etc/config && : > ' + W + '/root/etc/config/trusttunnel');
	r = R.reconcile('main');
	ok('only the configuration trusttunnel left behind: the engine runs', r.run === true, r);
	sh('rm -f ' + W + '/root/etc/config/trusttunnel');
	// Whether it is installed cannot be told: refused all the same.
	healthy();
	sh('mkdir -p ' + W + '/root/usr/lib && rm -rf ' + W + '/root/usr/lib/opkg && : > ' + W + '/root/usr/lib/opkg');
	r = R.reconcile('main');
	ok('whether trusttunnel is installed cannot be told: the engine does not run, the reason says so',
		r.run === false && index(intent().reason, 'trusttunnel') >= 0 && index(intent().reason, 'cannot be told') >= 0,
		[ r, intent() ]);
	sh('rm -f ' + W + '/root/usr/lib/opkg');
	// With the provider unavailable (its engine not known), every engine's
	// conflicts count: a generation that runs is not kept.
	healthy();
	R.reconcile('main');
	provider_ok = false;
	sh('mkdir -p ' + W + '/root/etc/init.d && : > ' + W + '/root/etc/init.d/trusttunnel');
	r = R.reconcile('main');
	ok('provider unavailable with trusttunnel installed: the generation that ran is not kept', r.run === false &&
		index(intent().reason, 'the trusttunnel package is installed') >= 0, [ r, intent() ]);
	sh('rm -f ' + W + '/root/etc/init.d/trusttunnel');
	// Backed off, the package's reason is still the one given: what has to
	// change first is the package.
	healthy();
	backoff = 5000;
	sh('mkdir -p ' + W + '/root/etc/init.d && : > ' + W + '/root/etc/init.d/trusttunnel');
	r = R.reconcile('main');
	ok('backed off with trusttunnel installed: the reason is the package', r.run === false &&
		index(r.reason, 'the trusttunnel package is installed') >= 0, r);
	sh('rm -f ' + W + '/root/etc/init.d/trusttunnel');
	backoff = null;
}

// ── the order of the rules ───────────────────────────────────────────────
// Everything wrong at once; each fix reveals the next rule's reason.
healthy();
let breaks = [
	[ 'disabled', () => config({ enabled: '0', routing_table: 'main' }, { ep: null }), () => config({ routing_table: 'main' }, { ep: null }) ],
	[ 'claim refused', () => { refused = [ { net: 'guest', why: 'x' } ]; }, () => { refused = []; } ],
	[ 'protection_not_activated', () => { activated = false; }, () => { activated = true; } ],
	[ 'profile invalid', null, () => config(null, { ep: null }) ],
	[ 'uplink unresolved', null, () => config() ],
	[ 'uplink unsupported', () => { route_dev = 'eth9'; }, () => { route_dev = 'eth1'; } ],
	[ 'preflight', () => writefile(W + '/root/etc/passwd', 'root:x:0:0::/:/bin/ash\n'), () => writefile(W + '/root/etc/passwd', PASSWD) ],
	[ 'not ready to attach', () => tun({ absent: true }), () => tun() ],
	[ 'backed off', () => { backoff = 5000; }, () => { backoff = null; } ],
	[ 'the credentials are unavailable', () => { creds_ok = false; }, () => { creds_ok = true; } ]
];
for (let b in breaks)
	if (b[1])
		b[1]();
let order = [];
for (let b in breaks) {
	r = R.reconcile('main');
	push(order, (index(r.reason || '', b[0]) >= 0) ? b[0] : ('expected ' + b[0] + ', got ' + r.reason));
	b[2]();
}
r = R.reconcile('main');
ok('the rules decide in their order', length(filter(order, (x) => index(x, 'expected') == 0)) == 0 && r.run === true,
	[ order, r ]);

// ── rule 8: the generation that runs is kept ─────────────────────────────
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
let g1 = r.gen;
creds_ok = false;
r = R.reconcile('main');
ok('credentials unavailable while the generation runs: it is kept (render_unavailable)', r.run === true &&
	r.gen == g1 && index(r.reason, 'render_unavailable') == 0 && intent().gen == g1, r);
unlink(E.config_path('pv_main', g1));
r = R.reconcile('main');
ok('but not without its configuration: run = false', r.run === false, r);
healthy();
creds_ok = false;
r = R.reconcile('main');
ok('credentials unavailable and nothing runs: run = false', r.run === false, r);
// The intent names a generation that never ran (the engine still runs the
// one before): that one is not kept.
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
g1 = r.gen;
start_after = 1000000;
starts_seen = 0;
config(null, { ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
	endpoint_port: '8443', server_name: 'endpoint.example.net', upstream_protocol: 'http2' } });
r = R.reconcile('main');
let g2 = r.gen;
creds_ok = false;
r = R.reconcile('main');
ok('credentials unavailable, the intent\'s generation not the one that runs: run = false', g2 != g1 &&
	r.run === false && intent().run === false, [ r, intent() ]);

// ── a new generation ─────────────────────────────────────────────────────
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
g1 = r.gen;
config(null, { ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
	endpoint_port: '8443', server_name: 'endpoint.example.net', upstream_protocol: 'http2' } });
r = R.reconcile('main', { wait_ms: 5000 });
ok('a changed endpoint is another generation, waited for', r.run === true && r.gen != g1 && r.identity != null &&
	r.identity.gen == r.gen, r);
ok('and the old generation\'s configuration is the publisher\'s to delete (still there)', stat(E.config_path('pv_main', g1)) != null);
// While the old generation is still the recorded engine (its stop not
// done), the wait does not take it for the new one.
healthy();
r = R.reconcile('main', { wait_ms: 5000 });
g1 = r.gen;
start_after = 1000000;
starts_seen = 0;
config(null, { ep: { '.type': 'burrowtun_pv_main', interface: 'pv_main', endpoint_host: '192.0.2.10',
	endpoint_port: '8443', server_name: 'endpoint.example.net', upstream_protocol: 'http2' } });
r = R.reconcile('main', { wait_ms: 1000 });
ok('the old generation still recorded: the wait ends without an identity', r.run === true && r.gen != g1 &&
	r.waiting === true && r.identity == null, r);

// ── one job per instance at a time ──────────────────────────────────────
{
	let mk = (k) => ({ key: k, run: () => k, done: null });
	let started = [], tasks = {};
	let start = function(run, done) {
		let t = { name: run(), ended: false };
		push(started, t.name);
		return t;
	};
	let alive = (t) => t != null && !t.ended;
	R.start_jobs([ mk('publish'), mk('instance main'), mk('instance two') ], tasks, start, alive);
	ok('the first tick starts each job', sprintf('%J', started) == '[ "publish", "instance main", "instance two" ]', started);
	tasks['publish'].task.ended = true;
	tasks['instance two'].task.ended = true;
	started = [];
	R.start_jobs([ mk('publish'), mk('instance main'), mk('instance two') ], tasks, start, alive);
	ok('a job still running at the next tick: no second job for that instance; the others start again',
		sprintf('%J', started) == '[ "publish", "instance two" ]', started);
	tasks['instance main'].task.ended = true;
	started = [];
	R.start_jobs([ mk('instance main') ], tasks, start, alive);
	ok('once it has ended, the next tick starts its job again', sprintf('%J', started) == '[ "instance main" ]', started);
	started = [];
	R.start_jobs([ mk('instance main') ], { 'instance main': null }, start, alive);
	ok('a job that could not be started (none recorded): started at the next tick', length(started) == 1, started);
	// A job that never ends (what it waits for heeds no deadline): its
	// instance gets no second job, and it is said once in the log when it
	// has run three times its bound.
	let said = [], log0 = R.io.log;
	R.io.log = (m) => push(said, m);
	tasks = {};
	started = [];
	let t0 = 5000;
	for (let i = 0; i <= 40; i++) {
		R.start_jobs([ mk('publish'), mk('instance main') ], tasks, start, alive, t0 + 30 * i);
		tasks['publish'].task.ended = true;
	}
	R.io.log = log0;
	let mine = length(filter(started, (x) => x == 'instance main'));
	ok(sprintf('a job of an instance that never ends: no second job of it in 20 min (%d started; the publication\'s %d)', mine,
		length(filter(started, (x) => x == 'publish'))), mine == 1, started);
	ok(sprintf('and it is said once in the log, once it has run %d s (three times its %d s)', R.JOB_STUCK_S, R.TICK_JOB_MOST_S),
		length(said) == 1 && index(said[0], '"instance main"') >= 0 && index(said[0], 'past its ' + R.TICK_JOB_MOST_S + ' s') >= 0 &&
		R.JOB_STUCK_S == 3 * R.TICK_JOB_MOST_S, said);
	said = [];
	R.io.log = (m) => push(said, m);
	tasks = {};
	R.start_jobs([ mk('instance main') ], tasks, start, alive, t0);
	R.start_jobs([ mk('instance main') ], tasks, start, alive, t0 + R.JOB_STUCK_S - 1);
	R.io.log = log0;
	ok('a job younger than that is not said', !length(said), said);
}
{
	// The daemon keeps what each job's recovery answered.
	let seen = [];
	let rec0 = R.io.recovered;
	R.io.recovered = (n, res) => push(seen, [ n, res ]);
	let j = filter(R.tick_jobs(R.io.cursor()), (x) => x.key == 'instance main')[0];
	j.done({ reconcile: { ok: true }, recovery: { reason: 'dead_path', action: null, debt: 'x' } });
	j.done(null);
	R.io.recovered = rec0;
	ok('an instance\'s job hands its recovery\'s answer to the daemon (burrow.recover note)', j != null &&
		sprintf('%J', seen) == sprintf('%J', [ [ 'main', { reason: 'dead_path', action: null, debt: 'x' } ], [ 'main', null ] ]),
		seen);
}

{
	// The Connect an instance owes (burrow.process finish_connect): asked
	// after the job's reconcile, which may have just committed the
	// activation, and before the probe of its engine; its answer is the
	// job's.
	let seen = [], at = null;
	let fin0 = R.io.finish_connect, probe0 = R.io.probe;
	let p0 = publishes;
	R.io.finish_connect = function(n) {
		push(seen, 'finish ' + n);
		at = publishes - p0;
		return { state: 'success', gateway: 'g1' };
	};
	R.io.probe = (n) => push(seen, 'probe ' + n);
	let j = filter(R.tick_jobs(R.io.cursor()), (x) => x.key == 'instance main')[0];
	let res = j.run();
	R.io.finish_connect = fin0;
	R.io.probe = probe0;
	ok('an instance\'s job finishes the Connect it owes after its reconcile, before the probe, and answers it',
		join(',', seen) == 'finish main,probe main' && at > 0 && type(res) == 'object' &&
		sprintf('%J', res.connect) == sprintf('%J', { state: 'success', gateway: 'g1' }), [ seen, at, res ]);
}

// ── procd gives up: the job's reconcile, then its recovery ─────────────
// The job of the daemon's tick as it is (tick_jobs): the real reconcile,
// then the real recovery (burrow.recover tick). Of the recovery only the
// provider call, the store and the read of the log are recorded instead of
// made; its lift of the backoff and its reconcile are the real ones. The
// publisher is the fake: at the give-up it records what burrow.publish
// records (gave_up_at, gave_up_gen: the generation it had started,
// gave_ups, backoff_until), in one publication.
{
	const RC = require('burrow.recover');
	let rcalls = [];
	let io0 = { ...RC.io };
	RC.io.registration = (name) => ({ provider: 'fakeproc', registration: { id: 'r1' }, registered_at: 1 });
	RC.io.register = function(uci, name, opts, prev) {
		push(rcalls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: true, registration: { id: 'r2' } };
	};
	RC.io.record = function(uci, name, registration, prev) { push(rcalls, 'record'); return true; };
	RC.io.lift_backoff = function(name) {
		push(rcalls, 'lift');
		// The publisher's backoff is gone once lifted.
		backoff = null;
		return PUB.lift_backoff(name);
	};
	RC.io.reconcile = function(name) { push(rcalls, 'reconcile'); return R.reconcile(name, { wait_ms: 0 }); };
	RC.io.logread = () => '';
	let recover0 = R.io.recover, publish0 = R.io.publish;
	R.io.recover = (n) => RC.tick(n, cursor());
	let gives_up = false;
	R.io.publish = function(caller) {
		let gen = intent().gen;
		let now_giving = gives_up;
		gives_up = false;
		if (now_giving)
			backoff = 5000;
		let res = fake_publish();
		if (now_giving) {
			let ps = json(readfile(TD + '/pubstate.json'));
			ps.instances.main.gave_up_at = 1000;
			ps.instances.main.gave_up_gen = gen;
			ps.instances.main.gave_ups = 1;
			writefile(TD + '/pubstate.json', sprintf('%J', ps));
		}
		return res;
	};
	let job = function() {
		let js = filter(R.tick_jobs(cursor()), (j) => j.key == 'instance main');
		return js[0].run();
	};
	let begin = function() {
		healthy();
		sh('rm -f ' + RUN + '/burrow/burrow_recover_main.json ' + RUN + '/burrow/burrow_recover_main.debt');
		rcalls = [];
		gives_up = false;
		R.reconcile('main', { wait_ms: 5000 });
		return intent();
	};
	let registers = () => length(filter(rcalls, (c) => index(c, 'register') == 0));
	let published = (n) => (json(readfile(TD + '/pubstate.json') || '{}').instances || {})[n] || {};
	let it0 = begin();
	gives_up = true;
	let res = job();
	let it1 = intent();
	ok('procd gives up on the engine that runs: the job of that tick (its reconcile, which backs the engine off, then ' +
		'its recovery) runs the credential ladder', it0.run === true && type(res) == 'object' && type(res.recovery) == 'object' &&
		res.recovery.reason == 'process_down' && registers() == 1 && rcalls[0] == 'register { "force": true }',
		[ it0.run, res, rcalls, RC.state('main') ]);
	ok('its new credentials lift the backoff, and the engine is started again at once: the intent runs the same generation',
		index(rcalls, 'lift') >= 0 && it1.run === true && it1.gen == it0.gen && published('main').backoff_until == null,
		[ it1, rcalls, published('main') ]);
	// The ticks after: no second ladder for the same give-up.
	for (let i = 0; i < 4; i++)
		job();
	ok('the ticks after it: no second ladder for that give-up', registers() == 1, rcalls);
	// Without new credentials (the same ones answered) the backoff stays,
	// and the engine is not started before it ends.
	it0 = begin();
	RC.io.register = function(uci, name, opts, prev) {
		push(rcalls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: false, registration: { id: 'r1' } };
	};
	gives_up = true;
	res = job();
	it1 = intent();
	ok('the same credentials answered: the ladder ran, the backoff stays, the engine stays out',
		registers() == 1 && index(rcalls, 'lift') < 0 && it1.run === false && it1.reason == R.BACKED_OFF &&
		published('main').backoff_until == 5000, [ res, rcalls, it1 ]);
	// The endpoint changed (another server: another generation is the one
	// to run) before the give-up of the old generation is seen, backed off:
	// the give-up is obsolete.
	RC.io.register = function(uci, name, opts, prev) {
		push(rcalls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: true, registration: { id: 'r2' } };
	};
	it0 = begin();
	job();
	gives_up = true;
	R.io.publish('tick');
	global.MOCK_UCI.network.ep.endpoint_host = '192.0.2.99';
	res = job();
	let it_b = intent();
	let asked = registers();
	// Held out: nothing of the new generation is written but the intent.
	let cfg_b = (it_b.gen != null) ? stat(E.config_path('pv_main', it_b.gen)) : 'no gen';
	// What rules 8 and 9 could not run while backed off still says
	// "backed off" (the engine's binary gone, then its configuration
	// refused), with no generation named.
	bin_ok = false;
	R.reconcile('main', { wait_ms: 0 });
	let it_nobin = intent();
	bin_ok = true;
	backoff = null;
	job();
	let it_after = intent();
	ok('the endpoint changed before the give-up of the old generation is seen, backed off: the intent names the new ' +
		'generation, and the give-up is dropped (no provider call); after the backoff the new generation runs',
		it_b.run === false && it_b.reason == R.BACKED_OFF && it_b.gen != null && it_b.gen != it0.gen && asked == 0 &&
		it_after.run === true && it_after.gen == it_b.gen, [ res.recovery, it_b, rcalls ]);
	ok('while backed off, the generation held out has no configuration written yet', cfg_b == null, cfg_b);
	ok('backed off, and the engine\'s binary gone: the reason stays "backed off", no generation named',
		it_nobin.run === false && it_nobin.reason == R.BACKED_OFF && it_nobin.gen == null, it_nobin);
	// The same, the endpoint unchanged: the intent names the generation
	// given up on, and the give-up is taken.
	it0 = begin();
	job();
	gives_up = true;
	R.io.publish('tick');
	res = job();
	it_b = intent();
	ok('the endpoint unchanged: the backed-off intent names the generation given up on, and the give-up is taken',
		it_b.gen == it0.gen && registers() == 1, [ res.recovery, it_b, rcalls ]);

	// Who is first at the private directory's name. A fresh run directory
	// (as /tmp after a boot), then the daemon's job with the instance's own
	// lock: the reconcile publishes the engine (procd starts it as the
	// engine's user), the probe and the recovery follow.
	{
		it0 = begin();
		sh('rm -rf ' + RUN + '/burrow');
		let seen = {}, publish1 = R.io.publish, wi = R.io.with_instance;
		R.io.with_instance = (name, fn, wait, held) => require('burrow.registration').with_instance(name, fn, wait, held);
		R.io.publish = function(caller) {
			let r = publish1(caller);
			if (seen.published == null) {
				let s = stat(RUN + '/burrow');
				seen.published = s != null && s.type == 'directory' && (s.mode & 0o7777) == 0o700;
			}
			return r;
		};
		global.MOCK_UCI.network.ep.endpoint_host = '192.0.2.77';
		job();
		R.io.publish = publish1;
		R.io.with_instance = wi;
		ok('the private directory is there, 0700, before the job\'s reconcile publishes the engine (so that the engine\'s ' +
			'user cannot be first at its name)', seen.published === true, seen);
	}

	for (let k, v in io0)
		RC.io[k] = v;
	R.io.recover = recover0;
	R.io.publish = publish0;
	sh('rm -f ' + RUN + '/burrow/burrow_recover_main.json');
}

// ── the private directory's problem, said once by the daemon ────────────
// Every job of a tick is a process of its own (the daemon forks it); the
// job's answer carries the problem, and the daemon says it once per cause.
// Three ticks' jobs, the private directory's name taken by a file.
{
	const Cm = require('burrow.common');
	healthy();
	sh('rm -rf ' + RUN + '/burrow; : > ' + RUN + '/burrow');
	let logf = W + '/daemon.log';
	unlink(logf);
	Cm.log_to(logf);
	let j = filter(R.tick_jobs(cursor()), (x) => x.key == 'instance main')[0];
	let rec0 = R.io.recovered;
	R.io.recovered = (n, res) => null;
	let answers = [];
	for (let i = 0; i < 3; i++) {
		let out = sh(sprintf('PVT_REC_JOB=1 PVT_REC_JOB_LOG=%s %s %s -S %s', logf, getenv('UCODE'), getenv('PVT_UCODE_L'),
			sourcepath()));
		let a = null;
		try { a = json(trim(out)); } catch (e) { a = { raw: out }; }
		push(answers, a);
		j.done(a);
	}
	R.io.recovered = rec0;
	Cm.log_to('/dev/stderr');
	sh('rm -f ' + RUN + '/burrow');
	let lines = filter(split(readfile(logf) || '', '\n'), (l) => index(l, 'the private directory cannot be used') >= 0);
	ok(sprintf('three ticks, a job each, the private directory\'s name taken: its problem is said once in the daemon\'s log ' +
		'(%d lines), and each job\'s answer carries it', length(lines)), length(lines) == 1 &&
		length(filter(answers, (a) => type(a) == 'object' && type(a.private) == 'string' && index(a.private, RUN + '/burrow') >= 0)) == 3,
		[ lines, answers ]);
}

// Said once while it lasts, and once more when it comes back after a tick
// whose job could use the directory: taken for three ticks, free for one,
// taken for two.
{
	const Cm = require('burrow.common');
	healthy();
	let logf = W + '/daemon-again.log';
	unlink(logf);
	Cm.log_to(logf);
	// The daemon used the directory before.
	sh('rm -rf ' + RUN + '/burrow');
	Cm.private_path('used');
	let j = filter(R.tick_jobs(cursor()), (x) => x.key == 'instance main')[0];
	let rec0 = R.io.recovered;
	R.io.recovered = (n, res) => null;
	let found = [];
	for (let taken in [ true, true, true, false, true, true ]) {
		sh('rm -rf ' + RUN + '/burrow' + (taken ? '; : > ' + RUN + '/burrow' : ''));
		let out = sh(sprintf('PVT_REC_JOB=1 PVT_REC_JOB_LOG=%s %s %s -S %s', logf, getenv('UCODE'), getenv('PVT_UCODE_L'),
			sourcepath()));
		let a = null;
		try { a = json(trim(out)); } catch (e) { a = { raw: out }; }
		push(found, (type(a) == 'object') ? a.private : a);
		j.done(a);
	}
	R.io.recovered = rec0;
	Cm.log_to('/dev/stderr');
	sh('rm -rf ' + RUN + '/burrow');
	let lines = filter(split(readfile(logf) || '', '\n'), (l) => index(l, 'the private directory cannot be used') >= 0);
	ok(sprintf('taken for three ticks, free for one, taken for two: said twice in the daemon\'s log (%d lines), the free ' +
		'tick\'s job having used the directory', length(lines)), length(lines) == 2 && found[3] === '', [ lines, found ]);
}

// ── a Connect owed to an instance that is no longer one ─────────────────
// The tick runs jobs for enabled process instances only: a record owed to
// any other name gets a job of its own, which forgets it.
{
	healthy();
	mkdir(TD);
	writefile(TD + '/connect-owed-gone', '{}\n');
	writefile(TD + '/connect-owed-main', '{}\n');
	let js = filter(R.tick_jobs(cursor()), (x) => x.key == 'connect owed');
	let forgot = length(js) ? js[0].run() : null;
	ok('a record of an instance that is gone: the tick forgets it, and keeps the enabled instance\'s',
		length(js) == 1 && sprintf('%J', forgot) == '[ "gone" ]' && !stat(TD + '/connect-owed-gone') &&
		stat(TD + '/connect-owed-main') != null, [ js, forgot ]);
	ok('nothing stale: no such job', !length(filter(R.tick_jobs(cursor()), (x) => x.key == 'connect owed')));
	unlink(TD + '/connect-owed-main');
}

// ── the follow step itself ───────────────────────────────────────────────
// What the tick runs when the instance's local routes changed: the network
// configuration committed, then netifd told, in that order; a commit that
// fails is said and netifd is not told; nothing changed, nothing done.
{
	const ROUT = require('burrow.routing');
	let keep_follow = ROUT.follow_local_routes, keep_settle = ROUT.settle_network;
	let steps = [], changed = true, commit_ok = true, settle_ok = true;
	ROUT.follow_local_routes = function(uci, s) { push(steps, 'follow ' + s.name); return changed; };
	ROUT.settle_network = function() { push(steps, 'settle'); return settle_ok; };
	let uci = { commit: function(pkg) { push(steps, 'commit ' + pkg); return commit_ok; } };
	let r = call(real_follow_locals, R.io, null, uci, { name: 'main' });
	ok('the follow step: committed, then netifd told', r.changed === true && r.why == null &&
		join(',', steps) == 'follow main,commit network,settle', [ r, steps ]);
	steps = [];
	commit_ok = false;
	r = call(real_follow_locals, R.io, null, uci, { name: 'main' });
	ok('a commit that fails is said, and netifd is not told', r.changed === true &&
		index(r.why || '', 'could not be committed') >= 0 && join(',', steps) == 'follow main,commit network', [ r, steps ]);
	steps = [];
	commit_ok = true;
	settle_ok = false;
	r = call(real_follow_locals, R.io, null, uci, { name: 'main' });
	ok('netifd that does not reload is said', r.changed === true && index(r.why || '', 'did not reload') >= 0, r);
	steps = [];
	changed = false;
	r = call(real_follow_locals, R.io, null, uci, { name: 'main' });
	ok('nothing changed: nothing committed, netifd not told', r.changed === false && join(',', steps) == 'follow main',
		[ r, steps ]);
	ROUT.follow_local_routes = keep_follow;
	ROUT.settle_network = keep_settle;
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RECONCILE TESTS PASSED');
exit(fails ? 1 : 0);
