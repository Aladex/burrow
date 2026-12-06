#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The status of a process instance (burrow.status, its process branch):
// the state from the guards, the intent, the engine's process and the
// probe record tagged with it; the new fields (tunnel_kind, protection with
// the activation's pending attempts, engine, liveness); the reason a kept
// unreadable ownership record blocks the engines. The WireGuard status is
// pinned by test_status.uc, unchanged.
//
// pubstate, the intent, the activation and probe records are files in a
// relocated tunnel directory; the kernel (guards, drop counter), the
// processes and the clocks are fakes. Run via tests/run.sh, in a child
// process.

'use strict';

import { writefile, readfile, mkdir, popen, unlink } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/status-process-test';

if (getenv('PVT_STP_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_STP_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/burrow-tunnel BURROW_TEST_ROOT=' + W + '/root ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const ST = require('burrow.status');
const E = require('burrow.engine');
const P = require('burrow.probe');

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
const TD = getenv('BURROW_TUNNEL_DIR');
const MYGID = int(trim(sh('id -g')));
mkdir(W + '/root');
mkdir(W + '/root/etc');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
E.io.root_uid = int(trim(sh('id -u')));
E.io.chown = (p, u, g) => true;

const G1 = E.sha256('generation one'), G2 = E.sha256('generation two');
const T1 = { gen: G1, pid: 4100, start: '700', boot: 'boot-a' };
const T2 = { gen: G2, pid: 4200, start: '900', boot: 'boot-a' };
const CLAIMS = [ { net: 'guest', dev: 'br-guest' } ];

// ── the fakes ────────────────────────────────────────────────────────────
let mono = 5000000, wall = 0, procs = {}, guards = null, drops = 12;
ST.process_io.mono_ms = () => mono;
ST.process_io.now = () => wall;
ST.process_io.identity = (pid) => procs[pid];
ST.process_io.guards_why = (claims, tun, epoch) => guards;
ST.process_io.drops = () => drops;

function config(extra) {
	global.MOCK_UCI = {
		burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', tunnel: 'process',
			provider: 'fakeproc', source_network: [ 'guest' ], ...(extra || {}) } },
		network: {
			guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
			pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', addresses: [ '172.16.219.2/32' ] }
		}
	};
	return cursor();
}
function put(path, v) {
	E.ensure_dirs('pv_main');
	writefile(TD + '/' + path, sprintf('%J', v));
}
// A healthy running instance: published and committed, the intent to run
// generation `gen`, the engine `tag` published and alive.
function healthy(tag, gen) {
	sh('rm -rf ' + TD);
	config();
	wall = time();
	mono = 5000000;
	guards = null;
	drops = 12;
	tag = tag || T1;
	procs = { [tag.pid]: { pid: tag.pid, start: tag.start, boot: tag.boot } };
	put('pubstate.json', { epoch: 4, instances: { main: { tun: 'pv_main', last_safe_claims: CLAIMS, activated_epoch: 4,
		engine: { ...tag, since: wall - 600, restarts: 2 } } } });
	put('pv_main/intent.json', { run: true, gen: gen || tag.gen, reason: 'ready' });
}
function edit(f) {
	let ps = json(readfile(TD + '/pubstate.json'));
	f(ps, ps.instances.main);
	put('pubstate.json', ps);
}
let st = () => ST.status(cursor(), 'main');

// ── the states ───────────────────────────────────────────────────────────
healthy();
let s = st();
ok('running the desired generation, no probe yet: connecting', s.state == 'connecting' && s.tunnel_kind == 'process' &&
	s.liveness.age_seconds == null && s.liveness.misses == 0, s);
ok('the engine fields: running, its pid, since, restarts, the drops of its filter', s.engine.running === true &&
	s.engine.pid == T1.pid && s.engine.since == wall - 600 && s.engine.restarts == 2 && s.engine.blocked_packets == 12 &&
	s.engine.gave_up === false && s.engine.backoff_until == null && s.engine.reason == null, s.engine);
ok('the protection: confirmed, nothing missing, no pending activation', s.protection.confirmed === true &&
	!length(s.protection.missing) && s.protection.activation == null, s.protection);
ok('no WireGuard handshake for a process tunnel', s.latest_handshake_seconds == null && s.configured === true, s);
ok('no Connect owed: none said', s.connect_owed === null, s.connect_owed);
writefile(TD + '/connect-owed-main', '{}\n');
s = st();
unlink(TD + '/connect-owed-main');
ok('a Connect owed: said, for the page to show after a reload', s.connect_owed === true, s.connect_owed);
s = st();
P.note('pv_main', T1, { ok: true }, mono - 30000);
s = st();
ok('a success of this engine 30 s ago: connected, its age', s.state == 'connected' && s.liveness.age_seconds == 30, s);
mono += 60000;
s = st();
ok('90 s ago: still connected', s.state == 'connected' && s.liveness.age_seconds == 90, s.liveness);
mono += 1000;
P.note('pv_main', T1, { ok: false }, mono);
P.note('pv_main', T1, { ok: false }, mono);
s = st();
ok('91 s ago, two misses since: degraded', s.state == 'degraded' && s.liveness.age_seconds == 91 &&
	s.liveness.misses == 2, s);
// Another engine's success does not count.
healthy();
P.note('pv_main', { ...T1, pid: 4101 }, { ok: true }, mono - 5000);
s = st();
ok('a success recorded for another process: connecting, not connected', s.state == 'connecting' &&
	s.liveness.age_seconds == null, s);
// The process of the published identity is gone, or another one.
healthy();
procs = {};
s = st();
ok('the engine\'s process gone: disconnected, not running', s.state == 'disconnected' && s.engine.running === false &&
	s.engine.pid == null && s.engine.reason == 'not running yet', s.engine);
healthy();
procs = { [T1.pid]: { pid: T1.pid, start: '1', boot: T1.boot } };
P.note('pv_main', T1, { ok: true }, mono);
s = st();
ok('its pid now another process: disconnected, its old success not counted', s.state == 'disconnected' &&
	s.liveness.age_seconds == null, s);
// An older generation still runs while a new one is wanted.
healthy(T1, G2);
P.note('pv_main', T1, { ok: true }, mono);
s = st();
ok('an older generation runs, a new one wanted: connecting, and the reason says so', s.state == 'connecting' &&
	index(s.engine.reason, 'older generation') >= 0, s);
// Nothing of an engine published.
healthy();
edit((ps, i) => { delete i.engine; });
s = st();
ok('no engine published: disconnected', s.state == 'disconnected' && s.engine.running === false &&
	s.engine.restarts == 0, s.engine);
// The intent not to run: its reason.
healthy();
put('pv_main/intent.json', { run: false, reason: 'not ready to attach: the TUN pv_main is not up' });
s = st();
ok('no intent to run: disconnected, with the intent\'s reason', s.state == 'disconnected' &&
	s.engine.reason == 'not ready to attach: the TUN pv_main is not up', s.engine);
// procd gave up: backed off.
healthy();
edit((ps, i) => { i.gave_up_at = wall - 10; i.backoff_until = wall + 290; });
s = st();
ok('procd gave up, backed off: disconnected, gave_up and backoff_until', s.state == 'disconnected' &&
	s.engine.gave_up === true && s.engine.backoff_until == wall + 290 && index(s.engine.reason, 'gave up') >= 0, s.engine);
edit((ps, i) => { i.backoff_until = wall - 1; });
s = st();
ok('the backoff over: no longer reported', s.engine.gave_up === false && s.engine.backoff_until == null, s.engine);
// Refused after its start, and started but not judged yet.
healthy();
edit((ps, i) => { delete i.engine; i.refused = { gen: T1.gen, why: 'process 4100 runs with Uid 0/0/0/0' }; });
s = st();
ok('refused after its start: disconnected, with the refusal', s.state == 'disconnected' &&
	s.engine.reason == 'refused after its start: process 4100 runs with Uid 0/0/0/0', s.engine);
healthy();
edit((ps, i) => { delete i.engine; i.unjudged = { gen: T1.gen, pid: 4100, waits: 1,
	why: 'process 4100 did not become the engine within 3000 ms: it still runs /sbin/procd, not /x' }; });
s = st();
ok('started, not judged yet: not connected, and the reason says it is looked at again', s.state != 'connected' &&
	s.engine.reason == 'started, not judged yet: process 4100 did not become the engine within 3000 ms: it still runs ' +
	'/sbin/procd, not /x; looked at again at the next check', s.engine);
edit((ps, i) => { i.unjudged.gen = G2; });
ok('not judged yet, of another generation: not said', index(st().engine.reason || '', 'not judged') < 0, st().engine);
// A stop owed.
healthy();
edit((ps, i) => { i.stop_debt = 'process 4100 did not exit'; });
ok('a stop owed: its reason', index(st().engine.reason, 'a stop is owed') == 0);
// The ownership record cannot be read and is kept: the reason the
// engines are blocked.
healthy();
edit((ps, i) => { ps.own_bad = 'the ownership record /etc/burrow/tunnels.json cannot be read and the engine user fails ' +
	'its check: x: it is kept, and no engine is admitted'; delete i.engine; });
s = st();
ok('an unreadable ownership record kept: its reason, disconnected', s.state == 'disconnected' &&
	index(s.engine.reason, 'the ownership record') == 0, s.engine);
// The guards.
healthy();
guards = 'the guards of br-guest are not in the kernel';
P.note('pv_main', T1, { ok: true }, mono);
s = st();
ok('the guards not in the kernel: disconnected, the protection not confirmed, and what is missing',
	s.state == 'disconnected' && s.protection.confirmed === false && s.protection.missing[0] == guards, s.protection);
healthy();
edit((ps, i) => { delete i.activated_epoch; });
s = st();
ok('the activation not committed: not confirmed', s.state == 'disconnected' &&
	index(s.protection.missing, 'the activation is not committed') >= 0, s.protection);
healthy();
edit((ps, i) => { i.last_safe_claims = []; i.claim_refused = [ { net: 'guest', why: 'is an uplink' } ]; });
s = st();
ok('a claim refused and none admitted: both named', s.protection.confirmed === false &&
	s.protection.missing[0] == 'guest is refused: is an uplink' && s.protection.missing[1] == 'no network is claimed',
	s.protection);
// The activation's pending attempts: reason, reloads, next attempt and
// next reload.
healthy();
edit((ps, i) => { delete i.activated_epoch; });
put('activation-main.json', { claims: 'br-guest>pv_main', failures: 3, reloads: 2, first_at: 1, retry_at: mono + 20000,
	drain_at: mono + 100000, drain_wall: wall + 100, why: 'offload drain failed (x)' });
s = st();
ok('the activation pending: its reason, failures, reloads, the next attempt and the next reload',
	s.protection.activation != null && s.protection.activation.reason == 'offload drain failed (x)' &&
	s.protection.activation.failures == 3 && s.protection.activation.reloads == 2 &&
	s.protection.activation.next_attempt == wall + 20 && s.protection.activation.next_reload == wall + 100,
	s.protection.activation);
put('activation-main.json', { claims: 'br-kids>pv_main', failures: 3, reloads: 2, retry_at: 1, why: 'x' });
ok('a record of another claim set is not this one\'s', st().protection.activation == null);
// Not configured: no address yet.
healthy();
global.MOCK_UCI.network.pv_main.addresses = [];
s = ST.status(cursor(), 'main');
ok('no address yet: not_configured, the process fields still given', s.state == 'not_configured' &&
	s.tunnel_kind == 'process' && s.engine != null, s);
// The drop counter unknown.
healthy();
drops = null;
ok('a drop counter that cannot be read: null', st().engine.blocked_packets == null);

// ── a coherent sample ────────────────────────────────────────────────────
healthy();
P.note('pv_main', T1, { ok: true }, mono + 600000);
s = st();
ok('a success recorded with a time still to come is no result: not connected, no age', s.state == 'connecting' &&
	s.liveness.age_seconds == null, { state: s.state, liveness: s.liveness });
healthy();
P.note('pv_main', T1, { ok: true }, mono);
{
	let read0 = P.read_record;
	P.read_record = function(iface) { procs = {}; return read0(iface); };
	s = st();
	P.read_record = read0;
}
ok('the engine gone while its record is read: not connected', s.state != 'connected' && s.state != 'degraded',
	{ state: s.state, engine: s.engine });
healthy();
P.note('pv_main', T1, { ok: true }, mono);
{
	let read0 = P.read_record;
	P.read_record = function(iface) { edit((ps, i) => { i.engine = { ...T2 }; }); procs[T2.pid] = T2; return read0(iface); };
	s = st();
	P.read_record = read0;
}
ok('the publication changed while the record is read: not connected on the old engine\'s record',
	s.state != 'connected' && s.state != 'degraded', { state: s.state, engine: s.engine });
healthy();
P.note('pv_main', T1, { ok: true }, mono);
{
	let read0 = P.read_record, n = 0;
	P.read_record = function(iface) { if (n++ == 0) procs = {}; return read0(iface); };
	s = st();
	P.read_record = read0;
	ok('a sample that changes once is taken again: the second, coherent, says nothing runs', n == 1 &&
		s.state == 'disconnected' && s.engine.running === false, { n: n, state: s.state, engine: s.engine });
}
healthy();
P.note('pv_main', T1, { ok: true }, mono);
{
	let read0 = P.read_record, n = 0;
	P.read_record = function(iface) {
		n++;
		edit((ps, i) => { i.engine = { ...((n % 2) ? T2 : T1) }; });
		procs = { [T1.pid]: T1, [T2.pid]: T2 };
		return read0(iface);
	};
	s = st();
	P.read_record = read0;
	ok('a sample that changes twice: no liveness, never connected', n == 2 && s.liveness.age_seconds == null &&
		s.state != 'connected' && s.state != 'degraded', { n: n, state: s.state, liveness: s.liveness });
}
healthy();
P.note('pv_main', T1, { ok: true }, mono - 10000);
{
	let id0 = ST.process_io.identity, n = 0;
	// The process reads as itself before each sample's reads, as another
	// after them: no sample is coherent.
	ST.process_io.identity = function(pid) { n++; return (n % 2) ? procs[pid] : { ...procs[pid], start: '1' }; };
	s = st();
	ST.process_io.identity = id0;
	ok('two samples, neither coherent, the record matching each: no liveness, connecting, not connected',
		n == 4 && s.state == 'connecting' && s.liveness.age_seconds == null, { n: n, state: s.state, liveness: s.liveness });
}
healthy();
P.note('pv_main', { ...T1, boot: 'boot-b' }, { ok: true }, mono);
s = st();
ok('a success of the same pid and start under another boot: no result (connecting)', s.state == 'connecting',
	s.liveness);

// What the engine block says when neither sample was coherent.
healthy();
P.note('pv_main', T1, { ok: true }, mono - 10000);
{
	let id0 = ST.process_io.identity, n = 0;
	ST.process_io.identity = function(pid) { n++; return (n % 2) ? procs[pid] : { ...procs[pid], start: '1' }; };
	s = st();
	ST.process_io.identity = id0;
	ok('two samples, neither coherent: the engine block does not say that process runs (no pid, no since), and says why',
		n == 4 && s.engine.running !== true && s.engine.pid == null && s.engine.since == null &&
		index(s.engine.reason || '', 'changed while it was read') >= 0, { n: n, state: s.state, engine: s.engine });
}

// ── which way each protected network's DNS goes ─────────────────────────
// One entry per source network, read from the kernel's rules (`nft -j list
// ruleset`), not from the configuration: a NAT rule of the user's that
// comes before burrow's (named, with its target), the provider's resolver
// through the tunnel, refused at the router, or not touched; plain lines,
// with what each means for names only the router knows and for lookups
// that leave through a local resolver.
function dns_of(st_) {
	return (type(st_.dns) == 'array') ? st_.dns : [];
}
let RS = null;
const real_ruleset = ST.process_io.ruleset;
ST.process_io.ruleset = () => RS;
// burrow's table as the kernel lists it: the devices whose DNS it guards,
// their resolvers; `fallback`: the minimal table (no protect_dns_devs).
function burrow_t(guarded, resolver, fallback) {
	let out = [ { table: { family: 'inet', name: 'burrow', handle: 1 } },
		{ set: { family: 'inet', name: 'protected_devs', table: 'burrow', type: 'ifname', handle: 2,
			elem: [ 'br-guest', 'br-lan' ] } } ];
	if (!fallback) {
		let d = { family: 'inet', name: 'protect_dns_devs', table: 'burrow', type: 'ifname', handle: 3 };
		if (length(guarded))
			d.elem = guarded;
		push(out, { set: d });
		let m = { family: 'inet', name: 'protect_dns4', table: 'burrow', type: 'ifname', handle: 4, map: 'ipv4_addr' };
		if (length(keys(resolver || {})))
			m.elem = map(keys(resolver), (k) => [ k, resolver[k] ]);
		push(out, { map: m });
	}
	return out;
}
function iif(dev) {
	return { match: { op: '==', left: { meta: { key: 'iifname' } }, right: dev } };
}
function dport(right, proto) {
	return { match: { op: '==', left: { payload: { protocol: proto || 'th', field: 'dport' } }, right: right } };
}
function dnat(addr) {
	return { dnat: { family: 'ip', addr: addr, port: 53 } };
}
// fw4's NAT as the kernel lists it: its dstnat chain at priority dstnat
// jumping to the guest zone's chain, whose rules are `rules` (each a list
// of expressions, with an optional comment); `extra`: more objects.
function fw4(rules, extra, prio) {
	let out = [ { table: { family: 'inet', name: 'fw4', handle: 9 } },
		{ chain: { family: 'inet', table: 'fw4', name: 'dstnat', handle: 1, type: 'nat', hook: 'prerouting',
			prio: (prio != null) ? prio : -100, policy: 'accept' } },
		{ chain: { family: 'inet', table: 'fw4', name: 'dstnat_guest', handle: 2 } },
		{ rule: { family: 'inet', table: 'fw4', chain: 'dstnat', handle: 3,
			comment: '!fw4: Handle guest IPv4/IPv6 dstnat traffic', expr: [ iif('br-guest'), { jump: { target: 'dstnat_guest' } } ] } } ];
	let h = 10;
	for (let r in (rules || []))
		push(out, { rule: { family: 'inet', table: 'fw4', chain: 'dstnat_guest', handle: h++,
			...((type(r) == 'object') ? { comment: r.comment, expr: r.expr } : { expr: r }) } });
	return [ ...out, ...(extra || []) ];
}
function rs_of(guarded, resolver, rules, extra) {
	return [ { metainfo: { version: '1.1.1', json_schema_version: 1 } }, ...burrow_t(guarded, resolver), ...fw4(rules, extra) ];
}
{
	healthy();
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns4: '94.140.14.14' });
	config({ vpn_dns: 'adguard' });
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.15.15' });
	let d = dns_of(st());
	ok('a provider variant, no rule of the user\'s: the provider\'s resolver the kernel has, through the tunnel',
		length(d) == 1 && d[0].net == 'guest' && d[0].path == 'provider' && d[0].resolver == '94.140.15.15' &&
		index(d[0].line, 'through the tunnel') >= 0 && index(d[0].line, 'only the router knows') >= 0, d);
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.15.15' }, [ { comment: '!fw4: Force-DNS-guest',
		expr: [ { match: { op: '==', left: { meta: { key: 'nfproto' } }, right: 'ipv4' } },
			{ match: { op: '==', left: { meta: { key: 'l4proto' } }, right: { set: [ 'tcp', 'udp' ] } } }, dport(53),
			{ counter: { packets: 0, bytes: 0 } }, dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('fw4\'s Force-DNS to a local resolver comes first: named, its target, and where internet names then go',
		length(d) == 1 && d[0].path == 'redirect' && d[0].rule == 'Force-DNS-guest' && d[0].target == '192.168.1.1' &&
		d[0].target_local === true && d[0].scope == null && index(d[0].line, '"Force-DNS-guest"') >= 0 &&
		index(d[0].line, 'wherever it forwards them') >= 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: To the router', expr: [ dport(53), { redirect: null } ] } ]);
	d = dns_of(st());
	ok('a redirect sends it to the router itself', d[0].path == 'redirect' && d[0].target == null &&
		d[0].target_local === true && index(d[0].line, 'the router') >= 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: Public', expr: [ dport(53), dnat('9.9.9.9') ] } ]);
	d = dns_of(st());
	ok('one to a resolver on the internet: through the tunnel', d[0].path == 'redirect' && d[0].target_local === false &&
		index(d[0].line, 'through the tunnel') >= 0, d);
	for (let c in [ [ '172.31.0.1', true ], [ '172.32.0.1', false ], [ '100.127.0.1', true ], [ '100.128.0.1', false ],
	                [ '10.0.0.1', true ], [ '192.169.0.1', false ] ]) {
		RS = rs_of([ 'br-guest' ], {}, [ [ dport(53), dnat(c[0]) ] ]);
		d = dns_of(st());
		ok(sprintf('a rule to %s: %s', c[0], c[1] ? 'a resolver no internet route reaches' : 'one on the internet'),
			d[0].target_local === c[1], d);
	}
	RS = [ ...burrow_t([ 'br-guest' ], {}), { table: { family: 'inet', name: 'owner', handle: 5 } },
		{ chain: { family: 'inet', table: 'owner', name: 'pre', handle: 1, type: 'nat', hook: 'prerouting', prio: -100,
			policy: 'accept' } },
		{ rule: { family: 'inet', table: 'owner', chain: 'pre', handle: 2,
			expr: [ iif('br-guest'), dport(53), dnat('192.168.1.2') ] } } ];
	d = dns_of(st());
	ok('a rule of another table (an include of the user\'s), not in the configuration: found, named by its table',
		d[0].path == 'redirect' && d[0].rule == 'owner pre' && d[0].target == '192.168.1.2', d);
	for (let c in [
		[ 'a rule for another device', [ iif('br-lan'), dport(53), dnat('192.168.1.1') ] ],
		[ 'a rule for another port', [ dport(853), dnat('192.168.1.1') ] ],
		[ 'a rule for a range of ports below DNS', [ dport({ range: [ 1, 52 ] }), dnat('192.168.1.1') ] ],
		[ 'a rule for a set of other ports', [ dport({ set: [ 853, { range: [ 54, 60 ] } ] }), dnat('192.168.1.1') ] ],
		[ 'a rule for IPv6 only', [ { match: { op: '==', left: { meta: { key: 'nfproto' } }, right: 'ipv6' } }, dport(53),
			{ redirect: null } ] ],
		[ 'a rule that excludes the device', [ { match: { op: '!=', left: { meta: { key: 'iifname' } }, right: 'br-guest' } },
			dport(53), dnat('192.168.1.1') ] ],
		[ 'a rule after a return', [ { return: null } ], [ dport(53), dnat('192.168.1.1') ] ]
	]) {
		RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, slice(c, 1));
		d = dns_of(st());
		ok(c[0] + ' is not the network\'s DNS path: the provider\'s', d[0].path == 'provider', d);
	}
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ [ dport(53), dnat('192.168.1.1') ] ], null);
	RS = [ ...burrow_t([ 'br-guest' ], { 'br-guest': '94.140.14.14' }), ...fw4([ [ dport(53), dnat('192.168.1.1') ] ], null, -90) ];
	ok('a NAT chain after burrow\'s (priority -90): burrow\'s comes first, the provider\'s',
		dns_of(st())[0].path == 'provider', dns_of(st()));
	for (let port in [ 53, { range: [ 53, 53 ] }, { range: [ 1, 1024 ] }, { set: [ 853, 53 ] }, { set: [ { range: [ 50, 60 ] } ] } ]) {
		RS = rs_of([ 'br-guest' ], {}, [ [ dport(port), dnat('192.168.1.1') ] ]);
		ok(sprintf('a rule of port %J covers DNS', port), dns_of(st())[0].path == 'redirect', dns_of(st()));
	}
	RS = rs_of([ 'br-guest' ], {}, [ [ dnat('192.168.1.1') ] ]);
	ok('a rule of every port covers DNS', dns_of(st())[0].path == 'redirect', dns_of(st()));
	RS = rs_of([ 'br-guest' ], {}, [ [ dport(53), dnat('192.168.1.1') ] ]);
	ok('a rule with no comment is named by its table and chain', dns_of(st())[0].rule == 'fw4 dstnat_guest', dns_of(st()));
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: first', expr: [ dport(53), dnat('192.168.1.1') ] },
		{ comment: '!fw4: second', expr: [ dport(53), dnat('192.168.1.2') ] } ]);
	ok('of two rules, the one the kernel runs first is named', dns_of(st())[0].rule == 'first', dns_of(st()));
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: one host', expr: [
		{ match: { op: '==', left: { payload: { protocol: 'ip', field: 'saddr' } }, right: '192.168.3.5' } },
		dport(53), dnat('192.168.1.5') ] }, { comment: '!fw4: the rest', expr: [ dport(53), dnat('192.168.1.1') ] } ]);
	ok('a rule for one host before one for all: the first is named, and said as some of it',
		dns_of(st())[0].rule == 'one host' && dns_of(st())[0].scope == 'some', dns_of(st()));
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ { comment: '!fw4: one host',
		expr: [ { match: { op: '==', left: { payload: { protocol: 'ip', field: 'saddr' } }, right: '192.168.3.5' } },
			dport(53), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a rule for one host: said as taking some of it, and where the rest goes', d[0].path == 'redirect' &&
		d[0].scope == 'some' && d[0].protocols == null && index(d[0].line, 'for some of its hosts') >= 0 && index(d[0].line, '94.140.14.14') >= 0, d);

	// A rule for one protocol takes some of the network's DNS: the other
	// protocol's lookups go on, to the provider or refused. Whichever way the
	// protocol is matched: by the port's header, by meta l4proto (a name, a
	// number, a set, a negation), or by the rule that jumps to the redirect.
	let l4 = (op, right) => ({ match: { op: op, left: { meta: { key: 'l4proto' } }, right: right } });
	let one_proto = [
		[ 'tcp dport 53 alone', [ dport(53, 'tcp'), { redirect: null } ], 'tcp' ],
		[ 'udp dport 53 alone', [ dport(53, 'udp'), dnat('192.168.1.1') ], 'udp' ],
		[ 'meta l4proto tcp, th dport 53', [ l4('==', 'tcp'), dport(53), dnat('192.168.1.1') ], 'tcp' ],
		[ 'meta l4proto 17, th dport 53', [ l4('==', 17), dport(53), dnat('192.168.1.1') ], 'udp' ],
		[ 'meta l4proto { udp }, th dport 53', [ l4('==', { set: [ 'udp' ] }), dport(53), dnat('192.168.1.1') ], 'udp' ],
		[ 'meta l4proto != udp, th dport 53', [ l4('!=', 'udp'), dport(53), dnat('192.168.1.1') ], 'tcp' ]
	];
	for (let c in one_proto) {
		RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ { comment: '!fw4: ' + c[0], expr: c[1] } ]);
		d = dns_of(st());
		ok('a rule for one protocol (' + c[0] + '): named, and said as taking some of it, by its protocol',
			d[0].path == 'redirect' && d[0].rule == c[0] && d[0].scope == 'some' && length(d[0].protocols) == 1 &&
			d[0].protocols[0] == c[2] && index(d[0].line, 'over ' + uc(c[2]) + ' only') >= 0 &&
			index(d[0].line, 'for some of its hosts') < 0, d);
	}
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: both', expr: [ l4('==', { set: [ 'tcp', 'udp' ] }), dport(53),
		dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a rule for both protocols takes all of it', d[0].rule == 'both' && d[0].scope == null, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: udp', expr: [ dport(53, 'udp'), dnat('192.168.1.1') ] },
		{ comment: '!fw4: tcp', expr: [ dport(53, 'tcp'), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a rule for UDP and one for TCP to the same place: one redirect that takes all of it, both named',
		length(d) == 1 && d[0].path == 'redirect' && d[0].rule == 'udp' && join('|', d[0].rules || []) == 'udp|tcp' &&
		d[0].scope == null && d[0].protocols == null && d[0].target == '192.168.1.1' &&
		d[0].line == 'DNS of guest: your firewall rules "udp" and "tcp" send it to 192.168.1.1; names it does not know ' +
		'itself go wherever it forwards them, not necessarily through the tunnel', d);
	// The owner's media network: fw4's Force-DNS redirect written once for
	// each protocol, both to the router's LAN address, as the kernel lists
	// them (meta nfproto ipv4 udp dport 53 counter dnat ip to ...:53).
	let fw4_dns = (name, proto) => ({ comment: '!fw4: ' + name, expr: [
		{ match: { op: '==', left: { meta: { key: 'nfproto' } }, right: 'ipv4' } }, dport(53, proto),
		{ counter: { packets: 12, bytes: 840 } }, dnat('10.207.83.1') ] });
	RS = rs_of([], {}, [ fw4_dns('Force-DNS-media-udp', 'udp'), fw4_dns('Force-DNS-media-tcp', 'tcp') ]);
	config({ vpn_dns: 'off' });
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns: 'off' });
	d = dns_of(st());
	ok('fw4\'s Force-DNS for UDP and for TCP to 10.207.83.1, VPN DNS off: one complete redirect, said once',
		length(d) == 1 && d[0].path == 'redirect' && d[0].scope == null && d[0].protocols == null &&
		join('|', d[0].rules || []) == 'Force-DNS-media-udp|Force-DNS-media-tcp' && d[0].target == '10.207.83.1' &&
		d[0].target_local === true && d[0].line == 'DNS of guest: your firewall rules "Force-DNS-media-udp" and ' +
		'"Force-DNS-media-tcp" send it to 10.207.83.1; names it does not know itself go wherever it forwards them, not ' +
		'necessarily through the tunnel', d);
	config({ vpn_dns: 'adguard' });
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns4: '94.140.14.14' });
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ fw4_dns('Force-DNS-media-tcp', 'tcp'),
		fw4_dns('Force-DNS-media-udp', 'udp') ]);
	d = dns_of(st());
	ok('TCP\'s first, then UDP\'s: one complete redirect, in the kernel\'s order, the provider\'s resolver not named',
		d[0].scope == null && join('|', d[0].rules || []) == 'Force-DNS-media-tcp|Force-DNS-media-udp' &&
		index(d[0].line, 'rules "Force-DNS-media-tcp" and "Force-DNS-media-udp" send it to 10.207.83.1') >= 0 &&
		index(d[0].line, '94.140.14.14') < 0, d);
	// One fw4 redirect of the default protocols ("tcp udp") with a port is
	// written as two rules, TCP's then UDP's, under the redirect's one name
	// (fw4.uc's loop over redir.proto; its tests/03_rules/07_redirect).
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ fw4_dns('Force-DNS', 'tcp'), fw4_dns('Force-DNS', 'udp') ]);
	d = dns_of(st());
	ok('one fw4 redirect for TCP and UDP, as fw4 writes it (two rules, one name): all of it, the name said once',
		length(d) == 1 && d[0].path == 'redirect' && d[0].rule == 'Force-DNS' && join('|', d[0].rules || []) == 'Force-DNS' &&
		d[0].scope == null && d[0].protocols == null && d[0].target == '10.207.83.1' &&
		d[0].line == 'DNS of guest: your firewall rule "Force-DNS" sends it to 10.207.83.1; names it does not know itself ' +
		'go wherever it forwards them, not necessarily through the tunnel', d);
	let fw4_intercept = (proto) => ({ comment: '!fw4: Intercept-DNS', expr: [
		{ match: { op: '==', left: { meta: { key: 'nfproto' } }, right: 'ipv4' } }, dport(53, proto),
		{ counter: { packets: 3, bytes: 210 } }, { redirect: { port: 53 } } ] });
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' }, [ fw4_intercept('tcp'), fw4_intercept('udp') ]);
	d = dns_of(st());
	ok('fw4\'s Intercept-DNS (redirect to :53), TCP\'s rule then UDP\'s: all of it, to the router',
		length(d) == 1 && d[0].path == 'redirect' && d[0].rule == 'Intercept-DNS' && d[0].scope == null &&
		d[0].protocols == null && d[0].target == null && d[0].target_local === true &&
		d[0].line == 'DNS of guest: your firewall rule "Intercept-DNS" sends it to the router; names it does not know ' +
		'itself go wherever it forwards them, not necessarily through the tunnel', d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: udp', expr: [ dport(53, 'udp'), dnat('192.168.1.1') ] },
		{ comment: '!fw4: tcp', expr: [ dport(53, 'tcp'), dnat('192.168.1.2') ] } ]);
	d = dns_of(st());
	ok('a rule for UDP and one for TCP to two places: the first named, over UDP only, the TCP one for the rest',
		length(d) == 1 && d[0].rule == 'udp' && d[0].rules == null && d[0].scope == 'some' &&
		index(d[0].line, 'over UDP only') >= 0 && index(d[0].line, 'for the rest, your firewall rule "tcp" sends it to ' +
		'192.168.1.2') >= 0 && index(d[0].line, 'refused') < 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: udp', expr: [ dport(53, 'udp'), dnat('192.168.1.1') ] },
		{ comment: '!fw4: one host', expr: [ { match: { op: '==', left: { payload: { protocol: 'ip', field: 'saddr' } },
			right: '192.168.2.7' } }, dport(53), dnat('192.168.1.9') ] },
		{ comment: '!fw4: tcp', expr: [ dport(53, 'tcp'), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a rule for one host between them: not one redirect, the first said as taking some of it', d[0].rules == null &&
		d[0].scope == 'some' && index(d[0].line, 'over UDP only') >= 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: udp', expr: [ dport(53, 'udp'), dnat('192.168.1.1') ] },
		{ comment: '!fw4: tcp hosts', expr: [ { match: { op: '==', left: { payload: { protocol: 'ip', field: 'saddr' } },
			right: '192.168.2.7' } }, dport(53, 'tcp'), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a TCP rule for one host after the UDP one: not one redirect', d[0].rules == null && d[0].scope == 'some', d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: one host', expr: [ { match: { op: '==',
		left: { payload: { protocol: 'ip', field: 'saddr' } }, right: '192.168.2.7' } }, dport(53), dnat('192.168.1.1') ] },
		{ comment: '!fw4: all', expr: [ dport(53), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('a rule for one host, then one for all of it to the same place: said as one for some of its hosts, the other ' +
		'for the rest', d[0].rule == 'one host' && d[0].rules == null && d[0].scope == 'some' &&
		index(d[0].line, 'for some of its hosts') >= 0 && index(d[0].line, 'for the rest, your firewall rule "all"') >= 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: tcp only', expr: [ dport(53, 'tcp'), { redirect: null } ] } ]);
	d = dns_of(st());
	ok('a rule for TCP alone: over TCP only, and UDP the way burrow sends it (refused, no resolver)',
		index(d[0].line, 'over TCP only') >= 0 && index(d[0].line, 'for the rest, refused at the router') >= 0, d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: tcp only', expr: [ dport(53, 'tcp'), { accept: null } ] },
		{ comment: '!fw4: the rest', expr: [ dport(53), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('an accept for TCP alone leaves UDP to the next rule', d[0].rule == 'the rest' && d[0].scope == 'some', d);
	RS = [ { metainfo: { version: '1.1.1', json_schema_version: 1 } }, ...burrow_t([ 'br-guest' ], {}),
		{ table: { family: 'inet', name: 'fw4', handle: 9 } },
		{ chain: { family: 'inet', table: 'fw4', name: 'dstnat', handle: 1, type: 'nat', hook: 'prerouting', prio: -100,
			policy: 'accept' } },
		{ chain: { family: 'inet', table: 'fw4', name: 'dns_tcp', handle: 2 } },
		{ rule: { family: 'inet', table: 'fw4', chain: 'dstnat', handle: 3, expr: [ iif('br-guest'), dport(53, 'tcp'),
			{ jump: { target: 'dns_tcp' } } ] } },
		{ rule: { family: 'inet', table: 'fw4', chain: 'dns_tcp', handle: 4, comment: '!fw4: by a jump',
			expr: [ dnat('192.168.1.1') ] } } ];
	d = dns_of(st());
	ok('a jump for TCP alone into a chain that redirects: said as taking some of it',
		d[0].rule == 'by a jump' && d[0].scope == 'some', d);

	// Shapes of the kernel's NAT rules the status follows as the kernel does.
	let nat_t = (fam, tname, rules) => {
		let out = [ { table: { family: fam, name: tname, handle: 20 } },
			{ chain: { family: fam, table: tname, name: 'pre', handle: 1, type: 'nat', hook: 'prerouting', prio: -100,
				policy: 'accept' } } ];
		let h = 30;
		for (let c in rules[0])
			push(out, { chain: { family: fam, table: tname, name: c, handle: h++ } });
		for (let r in rules[1])
			push(out, { rule: { family: fam, table: tname, chain: r[0], handle: h++, comment: r[1], expr: r[2] } });
		return out;
	};
	let with_nat = (extra) => [ { metainfo: { version: '1.1.1', json_schema_version: 1 } },
		...burrow_t([ 'br-guest' ], { 'br-guest': '94.140.14.14' }), ...extra ];
	// A goto does not come back: the rules after it in the calling chain
	// are not read for what the chain it went to let through.
	RS = with_nat(nat_t('inet', 'mine', [ [ 'nothing' ], [
		[ 'pre', null, [ dport(53), { goto: { target: 'nothing' } } ] ],
		[ 'pre', '!fw4: after the goto', [ dport(53), dnat('192.168.1.1') ] ] ] ]));
	d = dns_of(st());
	ok('a goto into a chain that redirects nothing: the rule after it is never reached, the provider has it',
		d[0].path == 'provider', d);
	// A jump comes back, unless the chain it went to accepts.
	RS = with_nat(nat_t('inet', 'mine', [ [ 'acc' ], [
		[ 'pre', null, [ dport(53), { jump: { target: 'acc' } } ] ],
		[ 'acc', null, [ { accept: null } ] ],
		[ 'pre', '!fw4: after the jump', [ dport(53), dnat('192.168.1.1') ] ] ] ]));
	d = dns_of(st());
	ok('a jump into a chain that accepts: the rule after the jump is never reached', d[0].path == 'provider', d);
	RS = with_nat(nat_t('inet', 'mine', [ [ 'ret' ], [
		[ 'pre', null, [ dport(53), { jump: { target: 'ret' } } ] ],
		[ 'ret', null, [ { return: null } ] ],
		[ 'pre', '!fw4: after the return', [ dport(53), dnat('192.168.1.1') ] ] ] ]));
	d = dns_of(st());
	ok('a jump into a chain that returns: the rule after the jump takes it', d[0].rule == 'after the return', d);
	// iptables-nft writes its NAT chains into an ip table.
	RS = with_nat(nat_t('ip', 'nat', [ [], [ [ 'pre', null, [ dport(53, 'udp'), { redirect: null } ] ],
		[ 'pre', null, [ dport(53, 'tcp'), { redirect: null } ] ] ] ]));
	d = dns_of(st());
	ok('a redirect for UDP and one for TCP in an ip table (iptables-nft), named by its table and chain: one redirect',
		d[0].path == 'redirect' && d[0].rule == 'nat pre' && d[0].scope == null &&
		join('|', d[0].rules || []) == 'nat pre' &&
		index(d[0].line, 'DNS of guest: your firewall rule "nat pre" sends it to the router;') == 0, d);
	// A device match with a wildcard holds the device.
	RS = with_nat(nat_t('inet', 'mine', [ [], [ [ 'pre', '!fw4: bridges', [ iif('br-*'), dport(53), dnat('192.168.1.1') ] ],
		[ 'pre', '!fw4: none', [ iif('eth*'), dport(53), dnat('192.168.1.2') ] ] ] ]));
	d = dns_of(st());
	ok('a device match br-* holds br-guest; eth* does not', d[0].rule == 'bridges' && d[0].scope == null, d);
	// The device the guard has (the published claim's), not the one the
	// configuration gives for the network.
	edit((ps, i) => { i.last_safe_claims = [ { net: 'guest', dev: 'br-guest2' } ]; });
	RS = with_nat(nat_t('inet', 'mine', [ [], [ [ 'pre', '!fw4: the old bridge', [ iif('br-guest'), dport(53), dnat('192.168.1.1') ] ],
		[ 'pre', '!fw4: the claimed bridge', [ iif('br-guest2'), dport(53), dnat('192.168.1.2') ] ] ] ]));
	d = dns_of(st());
	ok('the status asks about the device the network is claimed on', d[0].rule == 'the claimed bridge', d);
	edit((ps, i) => { i.last_safe_claims = CLAIMS; });

	// burrow's own part, as the kernel has it.
	config({ vpn_dns: 'off' });
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns: 'off' });
	RS = rs_of([], {});
	d = dns_of(st());
	ok('VPN DNS off: not touched, and lookups may not go through the tunnel', d[0].path == 'off' &&
		index(d[0].line, 'not touched') >= 0 && index(d[0].line, 'not necessarily through the tunnel') >= 0, d);
	put('pv_main/intent.json', { run: false, reason: 'preflight: the engine user fails its check' });
	RS = rs_of([ 'br-guest' ], {});
	d = dns_of(st());
	ok('VPN DNS off, yet the kernel still refuses it: the status says refused, as the rules do', d[0].path == 'refused', d);
	RS = rs_of([ 'br-guest' ], {}, [ { comment: '!fw4: Force-DNS-guest', expr: [ dport(53), dnat('192.168.1.1') ] } ]);
	d = dns_of(st());
	ok('VPN DNS off with a rule of the user\'s: the rule is the way it goes, said so', d[0].path == 'redirect' &&
		d[0].rule == 'Force-DNS-guest', d);
	config({ vpn_dns: 'adguard' });
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready' });
	RS = rs_of([ 'br-guest' ], {});
	d = dns_of(st());
	ok('a variant whose resolver is not known yet: refused at the router', d[0].path == 'refused', d);
	RS = [ ...burrow_t([], {}, true) ];
	d = dns_of(st());
	ok('the minimal table: refused at the router', d[0].path == 'refused', d);
	RS = rs_of([], {});
	d = dns_of(st());
	ok('a variant, the kernel not guarding it: not said as the provider\'s, said as not guarded', d[0].path == 'unguarded' &&
		index(d[0].line, 'not guarded by burrow right now') >= 0, d);
	RS = [ { metainfo: {} } ];
	ok('no table of burrow\'s at all: not guarded', dns_of(st())[0].path == 'unguarded', dns_of(st()));
	RS = null;
	d = dns_of(st());
	ok('the rules cannot be read: said so, nothing claimed', d[0].path == 'unknown' && index(d[0].line, 'cannot be told') >= 0,
		d);
	config({ vpn_dns: 'adguard', source_network: [ 'guest', 'lan' ] });
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns4: '94.140.14.14' });
	RS = rs_of([ 'br-guest' ], { 'br-guest': '94.140.14.14' });
	d = dns_of(st());
	ok('one entry per source network', length(d) == 2 && d[0].net == 'guest' && d[1].net == 'lan', d);
	RS = null;
}

// ── how the ruleset is read ───────────────────────────────────────────────
// Beside another package's large set the listing must stay small: every
// table tersely (no elements of named sets), burrow's own by name in full.
{
	let asked = [];
	let terse = null, own = null;
	ST.process_io.nft_json = function(args) {
		push(asked, join(' ', args));
		return (args[0] == '-t') ? terse : own;
	};
	let meta = { metainfo: { version: '1.1.1', json_schema_version: 1 } };
	let full = burrow_t([ 'br-guest' ], { 'br-guest': '94.140.14.14' });
	let bare = map(full, (o) => {
		let k = keys(o)[0];
		let v = { ...o[k] };
		delete v.elem;
		return { [k]: v };
	});
	let foreign = [ { table: { family: 'inet', name: 'adblock', handle: 7 } },
		{ set: { family: 'inet', table: 'adblock', name: 'blocked', type: 'ipv4_addr', handle: 1 } } ];
	terse = [ meta, ...foreign, ...bare, ...fw4([ [ dport(53, 'tcp'), { redirect: null } ] ]) ];
	own = [ meta, ...full ];
	let rs = call(real_ruleset, ST.process_io);
	ok('the ruleset is read tersely, then burrow\'s table by name, and nothing else',
		join('|', asked) == '-t list ruleset|list table inet burrow', asked);
	ok('burrow\'s sets come with their elements, once each, and the other tables stay as listed',
		type(rs) == 'array' && length(filter(rs, (o) => o.metainfo != null)) == 1 &&
		length(filter(rs, (o) => o.table && o.table.name == 'burrow')) == 1 &&
		length(filter(rs, (o) => o.set && o.set.table == 'burrow' && o.set.elem == null)) == 0 &&
		length(filter(rs, (o) => o.set && o.set.name == 'blocked')) == 1 &&
		length(filter(rs, (o) => o.rule && o.rule.table == 'fw4')) == 2, rs);
	RS = rs;
	healthy();
	put('pv_main/intent.json', { run: true, gen: T1.gen, reason: 'ready', dns4: '94.140.14.14' });
	config({ vpn_dns: 'adguard' });
	let d = dns_of(st());
	ok('so read, the status still knows burrow\'s resolver and the user\'s rule',
		d[0].path == 'redirect' && index(d[0].line, 'the provider\'s resolver 94.140.14.14') >= 0, d);
	asked = [];
	terse = [ meta, ...foreign ];
	rs = call(real_ruleset, ST.process_io);
	ok('no burrow table: one read only', length(asked) == 1 && length(rs) == 3, [ asked, rs ]);
	terse = [ meta, ...foreign, ...bare ];
	own = null;
	ok('burrow\'s table listed but not readable by name: cannot be told', call(real_ruleset, ST.process_io) == null);
	terse = null;
	asked = [];
	ok('the terse listing fails: cannot be told, and nothing more is asked', call(real_ruleset, ST.process_io) == null && length(asked) == 1, asked);
	RS = null;
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROCESS STATUS TESTS PASSED');
exit(fails ? 1 : 0);
