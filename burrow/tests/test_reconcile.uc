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
			pv_main: { '.type': 'interface', proto: 'burrowtun', addresses: [ '172.16.219.2/32' ] },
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
let provider_ok = true, creds_ok = true, route_dev = 'eth1', uplink_proto = 'dhcp', envelope_why = null,
	activated = true, activate_why = null, publishes = 0, clock = 0, start_after = 1, starts_seen = 0,
	claims = [ { net: 'guest', dev: 'br-guest' } ], refused = [], backoff = null, uninstalling = false, bin_ok = true;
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
	return { ok: true, mode: 'update', loaded: 'noop', epoch: 1 };
}
R.io.cursor = () => cursor();
R.io.provider = (id) => provider_ok ? { ok: true, provider: { capabilities: CAPS } } : { ok: false };
R.io.credentials = (prov, name, uci) => creds_ok ? { ok: true, credentials: { username: 'USERNAME-PLACEHOLDER',
	password: 'PASSWORD-PLACEHOLDER', revision: 'rev-1' } } : { ok: false, error: { code: 'network' } };
R.io.dns4 = (uci, name) => '94.140.14.14';
R.io.route_device = (addr) => route_dev;
R.io.netifd_dump = () => ({ interface: [ { interface: 'wan', up: true, proto: uplink_proto, l3_device: 'eth1' } ] });
R.io.uplink_envelope = (dev, proto) => (envelope_why != null) ? { why: envelope_why } : { elements: [] };
R.io.publish = (caller) => fake_publish();
R.io.activate = (name) => activated ? { activated: true, epoch: 1 } : { activated: false, why: activate_why || 'not yet' };
R.io.uninstalling = () => uninstalling;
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
	provider_ok = true; creds_ok = true; route_dev = 'eth1'; uplink_proto = 'dhcp'; envelope_why = null;
	activated = true; activate_why = null; publishes = 0; clock = 0; start_after = 1; starts_seen = 0;
	claims = [ { net: 'guest', dev: 'br-guest' } ]; refused = []; backoff = null; uninstalling = false; bin_ok = true;
}
function intent() {
	return json(readfile(TD + '/pv_main/intent.json') || '{}');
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
ok('no credential in the intent', index(readfile(TD + '/pv_main/intent.json'), 'PASSWORD-PLACEHOLDER') < 0 &&
	index(readfile(TD + '/pv_main/intent.json'), 'USERNAME-PLACEHOLDER') < 0);
ok('the intent is 0600', (stat(TD + '/pv_main/intent.json').mode & 0o777) == 0o600);
ok('it waited for the new engine and answers its identity', r.identity != null && r.identity.gen == r.gen &&
	!r.waiting, r);
let pubs = publishes;
r = R.reconcile('main', { wait_ms: 5000 });
ok('nothing changed and the generation runs: its identity at once, no waiting, one publication', r.identity != null &&
	publishes - pubs == 1 && clock == 200, [ r, publishes - pubs, clock ]);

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
	[ 4, 'uplink unsupported', () => { envelope_why = 'the uplink is not supported'; } ],
	[ 5, 'preflight', () => writefile(W + '/root/etc/passwd', 'root:x:0:0::/:/bin/ash\n') ],
	[ 6, 'not ready to attach', () => tun({ absent: true }) ],
	[ 6, 'not ready to attach', () => tun({ owner: 1000 }) ],
	[ 6, 'not ready to attach', () => tun({ up: false }) ],
	[ 6, 'not ready to attach', () => tun({ mtu: 1500 }) ],
	[ 6, 'not ready to attach', () => tun({ flags: '0x1002' }) ],
	[ 6, 'not ready to attach', () => tun({ flags: '0x1003' }) ],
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
	ok(sprintf('rule %d, %s: nothing to run is written', c[0], c[1]), it.gen == null && it.argv == null);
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
R.io.activate = function(n) { push(uorder, 'activate ' + n); return real_activate(n); };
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
	job();
P.publish = real_pub;
R.io.reset_activation = real_reset;
R.io.activate = real_activate;
ok('a reconcile the user asked for forgets the failed attempts first', user_uorder[0] == 'reset main' &&
	index(user_uorder, 'activate main') > 0, user_uorder);
ok('a reconcile of the tick, or one not marked as the user\'s, does not', index(uorder, 'reset main') < 0 &&
	index(uorder, 'activate main') >= 0, uorder);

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

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RECONCILE TESTS PASSED');
exit(fails ? 1 : 0);
