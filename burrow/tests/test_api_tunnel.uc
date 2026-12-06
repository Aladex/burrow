#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The way around a blocked uplink (burrow.ctx, burrow.apipath): a provider
// call whose uplink cannot reach the API is made once through an up tunnel
// of the same provider, bound to its device, to an address resolved through
// that tunnel; the provider's next calls take the tunnel first and the
// uplink again after a while. With no such tunnel up, the call goes as it
// always did.
//
// curl is tests/stubs/curl: curl-uplink-fail fails every call not bound to a
// device, curl-tunnel-fail every bound one, curl-bound lists the bound ones,
// curl-gone names devices that are not there and curl-leaked the calls that
// took such a name for a host and left through the uplink.
// The tunnels' state (handshake ages, a process tunnel's published engine
// and probe record) and the clocks are fakes; the process tunnel's files are
// real ones in a relocated tunnel directory. Run via tests/run.sh, in a child
// process (the tunnel directory is read at load).

'use strict';

import { readfile, writefile, unlink, stat, mkdir, popen, lsdir } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/api-tunnel-test';

if (getenv('PVT_APT_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_APT_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/burrow-tunnel BURROW_TEST_ROOT=' + W + '/root ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const CTX = require('burrow.ctx');
const AP = require('burrow.apipath');
const _common = require('burrow.common');
const E = require('burrow.engine');
const P = require('burrow.probe');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}

const STATE = getenv('BURROW_STATE_DIR');
const TD = getenv('BURROW_TUNNEL_DIR');
const RESPS = RUN + '/curl-responses';

// The engine user, for the process tunnel's directories.
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
const MYGID = int(trim(sh('id -g')));
mkdir(W + '/root');
mkdir(W + '/root/etc');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
E.io.root_uid = int(trim(sh('id -u')));
E.io.chown = (p, u, g) => true;
const API = 'https://api.example.test/v1/thing';
const API_IP = '203.0.113.10';
const CTX_ERR = { '52': 'the server sent nothing', '56': 'the connection broke off' };

// ── the fakes ────────────────────────────────────────────────────────────
let clock = function() { return int(trim(readfile(STATE + '/clock') || '0')); };
let set_clock = function(t) { writefile(STATE + '/clock', sprintf('%d\n', t)); };
_common.clock.now = clock;
_common.clock.mono = clock;
writefile(STATE + '/sleep-advances-clock', '');

// Handshake ages by device; a device not listed has none.
let ages = {};
AP.io.handshake_age = (dev) => ages[dev];

function config() {
	global.MOCK_UCI = {
		burrow: {
			acc1: { '.type': 'account', provider: 'testprov' },
			acc2: { '.type': 'account', provider: 'otherprov' },
			acc3: { '.type': 'account', provider: 'testprov' },
			// The instance of another provider sorts first.
			aaother: { '.type': 'instance', enabled: '1', account: 'acc2' },
			home: { '.type': 'instance', enabled: '1', account: 'acc1' },
			off: { '.type': 'instance', enabled: '0', account: 'acc1' },
			proc: { '.type': 'instance', enabled: '1', account: 'acc3' },
			third: { '.type': 'instance', enabled: '1', account: 'acc1' },
			work: { '.type': 'instance', enabled: '1', account: 'acc3' }
		},
		network: {
			pv_aaother: { '.type': 'interface', proto: 'wireguard' },
			pv_home: { '.type': 'interface', proto: 'wireguard' },
			pv_off: { '.type': 'interface', proto: 'wireguard' },
			pv_proc: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' },
			pv_third: { '.type': 'interface', proto: 'wireguard' },
			pv_work: { '.type': 'interface', proto: 'wireguard' }
		}
	};
}
config();

let infos = [];
function make(extra) {
	let o = { provider: { id: 'testprov', capabilities: {} }, instance: null, options: {},
		sink: function(line) { push(infos, 'LOG ' + line); },
		info_sink: function(line) { push(infos, line); } };
	for (let k, v in (extra || {}))
		o[k] = v;
	return CTX.make(o);
}

function lines(f) {
	return filter(split(readfile(RUN + '/' + f) || '', '\n'), (l) => l != '');
}
function respond_api(status, body) {
	writefile(RESPS + '/thing', sprintf('%d\n%J\n', status, body));
}
function doh(addrs, ttl) {
	let ans = map(addrs, (a) => ({ name: 'api.example.test', type: 1, TTL: ttl || 300, data: a }));
	writefile(RESPS + '/dns-query', sprintf('200\n%J\n', { Status: 0, Answer: ans }));
}
function no_doh() {
	unlink(RESPS + '/dns-query');
	unlink(RESPS + '/resolve');
}
function uplink(code, said) {
	if (code == null)
		unlink(RUN + '/curl-uplink-fail');
	else
		writefile(RUN + '/curl-uplink-fail', code + '\n' + (said || '') + '\n');
}
function tunnel_fails(code, said) {
	if (code == null)
		unlink(RUN + '/curl-tunnel-fail');
	else
		writefile(RUN + '/curl-tunnel-fail', code + '\n' + (said || '') + '\n');
}
function gone(devs) {
	if (devs == null)
		unlink(RUN + '/curl-gone');
	else
		writefile(RUN + '/curl-gone', join('\n', devs) + '\n');
}
function memory() {
	let f = RUN + '/burrow/burrow_api_testprov.json';
	let raw = readfile(f);
	return raw ? json(raw) : null;
}
function forget() {
	unlink(RUN + '/burrow/burrow_api_testprov.json');
	unlink(RUN + '/burrow/burrow_api_otherprov.json');
}
// One call: what it returned, the curl calls (all, and the bound ones),
// the time it paused, its info lines.
function call(req, extra, at) {
	set_clock(at || 1000);
	unlink(RUN + '/curl-calls');
	unlink(RUN + '/curl-bound');
	unlink(RUN + '/curl-leaked');
	unlink(RUN + '/curl-body');
	infos = [];
	let r = make(extra).http(req || { url: API });
	return { r: r, calls: length(lines('curl-calls')), bound: lines('curl-bound'), leaked: lines('curl-leaked'),
		paused: clock() - (at || 1000),
		infos: infos, argv: readfile(RUN + '/curl-argv') || '', config: readfile(RUN + '/curl-config') || '' };
}
// The provider's calls go through the tunnel of home first, its address
// at hand.
function remember_tunnel() {
	set_clock(1000);
	AP.went('testprov', 'tunnel', 'home', true);
	AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
}
function reset() {
	forget();
	popen('rm -rf ' + RESPS).close();
	mkdir(RESPS);
	respond_api(200, { ok: true });
	doh([ API_IP ]);
	uplink(null);
	tunnel_fails(null);
	gone(null);
	ages = {};
	config();
}

// ── no tunnel of the provider up: the call goes as it always did ─────────
reset();
uplink(7);
let a = call();
check('no tunnel up: the uplink is tried three times, as before', a.r.status == 0 && a.calls == 3 &&
	a.r.error == 'could not connect after 3 attempts' && a.paused == 4, a);
check('and nothing is bound to a device', !length(a.bound), a.bound);
check('and nothing is remembered', memory() == null, memory());

// A tunnel of another provider is up, and one of this provider that is
// down (no handshake), one that is stale and one that is disabled.
ages = { pv_aaother: 5, pv_work: AP.WG_UP_S + 1, pv_off: 5 };
a = call();
check('another provider\'s tunnel, a stale one, a disabled one: none carries the call', a.r.status == 0 &&
	a.calls == 3 && !length(a.bound), a);

// ── a blocked uplink, a tunnel of the provider up ────────────────────────
reset();
ages = { pv_home: 20, pv_aaother: 5 };
uplink(6, 'curl: (6) Could not resolve host: api.example.test');
a = call({ url: API, headers: { Authorization: 'Bearer tok-Zx81Qw33' } });
check('the uplink cannot resolve the API: the call goes through the provider\'s tunnel', a.r.status == 200 &&
	a.r.json.ok === true, a);
check('after one failed attempt on the uplink, no pause', a.calls == 3 && a.paused == 0, a);
check('the name is asked of the resolver through the tunnel, by its address', length(a.bound) == 2 &&
	a.bound[0] == 'pv_home https://1.1.1.1/dns-query?name=api.example.test&type=A', a.bound);
check('the call itself is bound to the tunnel\'s device', a.bound[1] == 'pv_home ' + API, a.bound);
check('to the address resolved through it, so curl asks no resolver',
	index(a.argv, '--resolve\napi.example.test:443:' + API_IP + '\n') >= 0 &&
	index(a.argv, '--interface\nif!pv_home\n') >= 0 && index(a.argv, '-4\n') >= 0 &&
	index(a.argv, '--noproxy\n*\n') >= 0, a.argv);
check('with the call\'s own credentials, in the config as always, not in argv',
	index(a.config, 'header = "Authorization: Bearer tok-Zx81Qw33"') >= 0 && index(a.argv, 'tok-Zx81Qw33') < 0, a);
check('never through another provider\'s tunnel', length(filter(a.bound, (b) => index(b, 'pv_aaother') == 0)) == 0,
	a.bound);
check('one line says it went through the tunnel, and why', length(a.infos) == 1 &&
	index(a.infos[0], 'api.example.test: the request went through the tunnel of home (pv_home)') >= 0 &&
	index(a.infos[0], 'could not resolve the host') >= 0, a.infos);
let m = memory();
check('the provider remembers the tunnel', m && m.path == 'tunnel' && m.via == 'home' && m.probe_at == 1000 &&
	m.hosts['api.example.test'].a[0] == API_IP, m);
check('in a root-only file on the run directory', (stat(RUN + '/burrow/burrow_api_testprov.json').perm || {}).other_read
	=== false && (stat(RUN + '/burrow/burrow_api_testprov.json').mode & 0o077) == 0,
	stat(RUN + '/burrow/burrow_api_testprov.json'));
check('the status carries the last path', AP.state('testprov').path == 'tunnel' && AP.state('testprov').via == 'home',
	AP.state('testprov'));

// The next call: the tunnel first, the address kept.
a = call(null, null, 1100);
check('the next call goes through the tunnel first: one curl, no failed attempt, no pause', a.r.status == 200 &&
	a.calls == 1 && length(a.bound) == 1 && a.bound[0] == 'pv_home ' + API && a.paused == 0, a);
check('and says so in one line', length(a.infos) == 1 && index(a.infos[0], 'through the tunnel of home') >= 0, a.infos);

// After REPROBE_S the uplink is tried again, once.
a = call(null, null, 1000 + AP.REPROBE_S);
check('after an hour the uplink is tried again first, once, then the tunnel (the kept address has expired)',
	a.r.status == 200 && a.calls == 3 && length(a.bound) == 2 && a.paused == 0, a);
check('and the next try of the uplink is an hour later', memory().probe_at == 1000 + AP.REPROBE_S, memory());
uplink(null);
a = call(null, null, 1000 + 2 * AP.REPROBE_S);
check('an uplink that reaches the API again takes the calls back', a.r.status == 200 && a.calls == 1 &&
	!length(a.bound) && memory().path == 'direct' && length(a.infos) == 0, a);
a = call(null, null, 1000 + 2 * AP.REPROBE_S + 10);
check('and the next call goes straight out of it', a.calls == 1 && !length(a.bound), a);

// ── what may go through a tunnel ─────────────────────────────────────────
reset();
ages = { pv_home: 20 };
writefile(RESPS + '/thing', '403\n{"error":"forbidden"}\n');
a = call();
check('an answer the server sent (403) is not asked again through a tunnel', a.r.status == 403 && a.calls == 1 &&
	!length(a.bound), a);
respond_api(200, { ok: true });

for (let c in [ 6, 7, 35, 60 ]) {
	reset();
	ages = { pv_home: 20 };
	uplink(c);
	a = call({ method: 'POST', url: API, body: { k: 1 } });
	check(sprintf('a POST that failed before sending (curl %d) goes through the tunnel', c), a.r.status == 200 &&
		length(a.bound) == 2, a);
}
reset();
ages = { pv_home: 20 };
uplink(28, 'curl: (28) Connection timed out after 15001 milliseconds');
a = call({ method: 'POST', url: API, body: { k: 1 } });
check('so does a POST whose connection timed out', a.r.status == 200 && length(a.bound) == 2, a);
reset();
ages = { pv_home: 20 };
uplink(28, 'curl: (28) Operation timed out after 60000 milliseconds with 0 bytes received');
a = call({ method: 'POST', url: API, body: { k: 1 } });
check('a POST that may have been sent (timed out after connecting) is not made again', a.r.status == 0 &&
	a.calls == 1 && !length(a.bound), a);
for (let c in [ 28, 52, 56 ]) {
	reset();
	ages = { pv_home: 20 };
	uplink(c);
	a = call();
	check(sprintf('a GET that failed with curl %d goes through the tunnel', c), a.r.status == 200 &&
		length(a.bound) == 2, a);
}

// ── the name, through the tunnel only ────────────────────────────────────
reset();
ages = { pv_home: 20 };
uplink(6);
no_doh();
a = call();
check('no resolver answers through the tunnel and nothing is kept: no call is made through it', a.r.status == 0 &&
	length(a.bound) == 2 && length(filter(a.bound, (b) => index(b, API) >= 0)) == 0, a);
check('both resolvers were asked through the tunnel, by address',
	index(a.bound[0], 'pv_home https://1.1.1.1/') == 0 && index(a.bound[1], 'pv_home https://8.8.8.8/') == 0, a.bound);
check('and the uplink is tried as before', a.calls == 5 && a.r.error == 'could not resolve the host after 3 attempts',
	a);
writefile(RESPS + '/resolve', sprintf('200\n%J\n', { Status: 0, Answer: [ { name: 'api.example.test', type: 5,
	data: 'cdn.example.test.' }, { name: 'cdn.example.test.', type: 1, TTL: 30, data: '198.51.100.7' } ] }));
a = call();
check('the second resolver answers: its address is used', a.r.status == 200 &&
	index(a.argv, '--resolve\napi.example.test:443:198.51.100.7\n') >= 0, a);
check('kept for the shortest TTL, a minute at least', memory().hosts['api.example.test'].until == 1000 + 60, memory());
// The kept address went stale; the resolvers do not answer: the last good
// one is used.
no_doh();
forget();
AP.keep('testprov', 'api.example.test', [ '198.51.100.8' ], 60);
a = call(null, null, 5000);
check('no resolver answers: the last good address is used', a.r.status == 200 &&
	index(a.argv, '--resolve\napi.example.test:443:198.51.100.8\n') >= 0, a);
// Every bound call goes to an address: either an IP-literal resolver, or
// the API with --resolve.
check('every call through a tunnel names an address, never a name curl would resolve',
	length(filter(a.bound, (b) => !match(b, /^pv_home https:\/\/[0-9.]+\//) && b != 'pv_home ' + API)) == 0,
	a.bound);

// The tunnel fails too: the uplink as before, the address forgotten.
reset();
ages = { pv_home: 20 };
uplink(7);
tunnel_fails(7);
AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
a = call();
check('a tunnel that fails too: the uplink is tried as before', a.r.status == 0 &&
	a.r.error == 'could not connect after 3 attempts' && a.paused == 4, a);
check('and the failure through the tunnel is said', length(filter(a.infos, (l) =>
	index(l, 'not through the tunnel of home either') >= 0)) == 1, a.infos);
check('nothing remembers a path that did not work; the address that did not answer is asked for again next time',
	(memory() || {}).path == null && memory().hosts['api.example.test'].until == 0, memory());

// ── a device gone between its check and the call ─────────────────────────
// The tunnel was up when it was picked and its device is gone when curl
// starts. Named as an interface and nothing else, the device that is not
// there fails the attempt (curl 45): it is never looked up as a host name
// through the uplink's resolver, whose answer curl would bind to.
reset();
ages = { pv_home: 20 };
remember_tunnel();
gone([ 'pv_home' ]);
a = call({ method: 'POST', url: API, headers: { Authorization: 'Bearer tok-Zx81Qw33' }, body: { op: 'make' } });
check('a device gone by the time curl starts: the call is not made through the uplink in its name',
	length(a.leaked) == 0, a.leaked);
check('the bound attempt named the device as an interface only, and failed for it',
	length(a.bound) == 1 && a.bound[0] == 'pv_home ' + API, a);
check('it sent nothing (curl 45), so the POST goes on to the uplink, once', a.r.status == 200 && a.calls == 2,
	a);
check('and nothing says it went through the tunnel', length(filter(a.infos, (l) =>
	index(l, 'went through the tunnel') >= 0)) == 0 && memory().path == 'direct', { infos: a.infos, m: memory() });
// The lookup through the tunnel, too.
reset();
ages = { pv_home: 20 };
uplink(6);
gone([ 'pv_home' ]);
a = call();
check('nor are its resolvers asked through the uplink in its name', length(a.leaked) == 0 &&
	length(a.bound) == 2 && length(filter(a.bound, (b) => index(b, API) >= 0)) == 0, a);
check('and the uplink is tried as before', a.r.status == 0 && a.r.error == 'could not resolve the host after 3 attempts',
	a);

// ── a request that may have reached the server is not made again ─────────
// The tunnel first; the bound POST loses its answer before the headers.
let before = null;
for (let c in [ 52, 56 ]) {
	reset();
	ages = { pv_home: 20, pv_third: 15 };
	remember_tunnel();
	tunnel_fails(c);
	before = sprintf('%J', memory());
	a = call({ method: 'POST', url: API, body: { op: 'make' } });
	check(sprintf('a POST through the tunnel without an answer (curl %d) is made once, by no other path', c),
		a.calls == 1 && length(a.bound) == 1 && a.r.status == 0 && a.r.error == CTX_ERR['' + c], a);
}
check('and one line says it may have reached the server', length(filter(a.infos, (l) =>
	index(l, 'may have reached the server through the tunnel of home') >= 0)) == 1, a.infos);
check('nothing is remembered of it', sprintf('%J', memory()) == before, { before: before, after: memory() });
// The uplink could not resolve the name; the POST through the tunnel then
// breaks off: its own failure, no second tunnel, no retry on the uplink.
reset();
ages = { pv_home: 20, pv_third: 15 };
AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
uplink(6);
tunnel_fails(52);
a = call({ method: 'POST', url: API, body: { op: 'make' } });
check('a POST the uplink could not send, then sent through a tunnel without an answer: that is the call',
	a.calls == 2 && length(a.bound) == 1 && a.r.status == 0 && a.r.error == 'the server sent nothing' && a.paused == 0,
	a);
// A transfer timed out after the connection: as sent. While connecting: not.
reset();
ages = { pv_home: 20, pv_third: 15 };
remember_tunnel();
tunnel_fails(28, 'curl: (28) Operation timed out after 9000 milliseconds with 0 bytes received');
a = call({ method: 'POST', url: API, body: { op: 'make' } });
check('a bound POST that timed out after connecting is not made again', a.calls == 1 && a.r.status == 0, a);
tunnel_fails(28, 'curl: (28) Connection timed out after 9001 milliseconds');
a = call({ method: 'POST', url: API, body: { op: 'make' } });
check('one that timed out while connecting goes on to the next tunnel and the uplink',
	length(filter(a.bound, (b) => index(b, ' ' + API) > 0)) == 2 && a.r.status == 200, a);
// curl finished, but its answer was refused here (no status line, no
// headers): curl ran, so the request went out.
reset();
ages = { pv_home: 20 };
remember_tunnel();
writefile(RESPS + '/thing', '000\n\n');
writefile(RESPS + '/thing.headers', '');
a = call({ method: 'POST', url: API, body: { op: 'make' } });
check('a bound POST curl finished without a status is not made again on the uplink', a.calls == 1 &&
	a.r.status == 0 && a.r.error == 'no response', a);
unlink(RESPS + '/thing.headers');
// An answer too large to hand over arrived through the tunnel: it was sent,
// and it went through the tunnel.
writefile(RESPS + '/thing', '200\n"' + sprintf('%1100000s', '') + '"\n');
a = call({ method: 'POST', url: API, body: { op: 'make' } });
check('a bound POST whose answer is too large is not made again', a.calls == 1 && a.r.status == 0 &&
	index(a.r.error, 'exceeds 1 MiB') >= 0, a);
respond_api(200, { ok: true });
// A GET may be: it is the same retry the uplink already makes.
reset();
ages = { pv_home: 20, pv_third: 15 };
remember_tunnel();
tunnel_fails(56);
a = call();
check('a GET through the tunnel without an answer goes on, as a retry would',
	length(filter(a.bound, (b) => index(b, ' ' + API) > 0)) == 2 && a.r.status == 200, a);

// ── which tunnels ────────────────────────────────────────────────────────
reset();
ages = { pv_home: 20, pv_work: 10 };
uplink(7);
a = call(null, { instance: 'work' });
check('the calling instance\'s own tunnel comes first', length(a.bound) >= 1 && index(a.bound[0], 'pv_work ') == 0,
	a.bound);
reset();
ages = { pv_home: 20, pv_work: 10, pv_third: 15 };
uplink(7);
tunnel_fails(7);
AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
a = call();
check('of three tunnels of the provider up, two at most are tried, each once',
	length(filter(a.bound, (b) => index(b, API) > 0)) == 2, a.bound);

// A process tunnel: its published engine runs and its probe through the
// TUN succeeded lately.
reset();
uplink(7);
const TAG = { gen: E.sha256('generation one'), pid: 4100, start: '700', boot: 'boot-a' };
let procs = { [TAG.pid]: { pid: TAG.pid, start: TAG.start, boot: TAG.boot } };
let mono_ms = 9000000;
P.io.identity = (pid) => procs[pid];
P.io.mono_ms = () => mono_ms;
E.ensure_dirs('pv_proc');
writefile(TD + '/pubstate.json', sprintf('%J', { epoch: 4, instances: { proc: { tun: 'pv_proc', last_safe_claims: [],
	engine: { ...TAG, since: 1, restarts: 0 } } } }));
writefile(TD + '/pv_proc/' + E.PROBE_FILE, sprintf('%J', { tag: TAG, ok_at: mono_ms - 30000, tried_at: mono_ms - 30000,
	misses: 0 }));
global.MOCK_UCI.burrow.home.account = 'acc2';
a = call();
check('a process tunnel of the provider that is connected carries the call', a.r.status == 200 &&
	length(a.bound) == 2 && index(a.bound[1], 'pv_proc ') == 0, a);
check('its state says so', AP.state('testprov').via == 'proc', AP.state('testprov'));
forget();
mono_ms += AP.PROCESS_UP_S * 1000;
a = call();
check('one whose last probe is older than its connected age does not', a.r.status == 0 && !length(a.bound), a);
mono_ms -= AP.PROCESS_UP_S * 1000;
procs = {};
a = call();
check('nor one whose engine is not the published one', a.r.status == 0 && !length(a.bound), a);

// ── what holds the call up ───────────────────────────────────────────────
reset();
ages = { pv_home: 20 };
uplink(6);
let locks = [ _common.acquire_lock(_common.RUN_DIR + '/burrow_rotate_home.lock', 60),
	_common.acquire_lock(require('burrow.registration').instance_lock_path('home'), 60) ];
a = call();
check('a rotation holding the instance does not hold the call up', locks[0] && locks[1] && a.r.status == 200 &&
	a.paused == 0, a);
for (let l in locks)
	if (l)
		_common.release_lock(l);
a = _common.with_accounts_lock(() => call());
check('under the accounts lock the tunnel is tried, without a pause', a.r.status == 200 && a.paused == 0, a);
forget();
_common.request_stop();
a = call();
_common.clear_stop();
check('once a stop is asked for, nothing goes through a tunnel', a.calls == 0 && !length(a.bound), a);
AP.went('testprov', 'tunnel', 'home', true);
AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
_common.request_stop();
a = call();
_common.clear_stop();
check('nor when the tunnel would be tried first', a.calls == 0 && !length(a.bound), a);

// The time: a call never outlives its timeout through a tunnel.
reset();
ages = { pv_home: 20 };
uplink(7);
a = call({ url: API, timeout: 4 });
check('no time left for an attempt through the tunnel: none is made', a.r.status == 0 && !length(a.bound), a);
AP.keep('testprov', 'api.example.test', [ API_IP ], 300);
a = call({ url: API, timeout: 4 });
check('not even with the address at hand', a.r.status == 0 && !length(a.bound), a);
a = call({ url: API, timeout: 12 });
check('the lookup leaves the call its time, and the call gets only what is left', a.r.status == 200 &&
	index(a.argv, '--max-time\n12\n') >= 0, a.argv);

// A caller may forbid it.
reset();
ages = { pv_home: 20 };
uplink(7);
a = call(null, { api_tunnel: false });
check('a context made with api_tunnel false never uses a tunnel', a.r.status == 0 && !length(a.bound), a);

// ── the memory is bounded and checked ────────────────────────────────────
reset();
for (let i = 0; i < 20; i++) {
	set_clock(100 + i);
	AP.keep('testprov', sprintf('h%d.example.test', i), [ '192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4',
		'192.0.2.5', '2001:db8::1' ], 300);
}
m = memory();
check('at most MAX_HOSTS names are kept, the last ones seen', length(keys(m.hosts)) == AP.MAX_HOSTS &&
	m.hosts['h19.example.test'] != null && m.hosts['h0.example.test'] == null, keys(m.hosts));
check('each with at most MAX_ADDRS IPv4 addresses', length(m.hosts['h19.example.test'].a) == AP.MAX_ADDRS &&
	index(m.hosts['h19.example.test'].a, '2001:db8::1') < 0, m.hosts['h19.example.test']);
writefile(RUN + '/burrow/burrow_api_testprov.json', '{ "path": "tunnel", "probe_at": "x", "hosts": [ 1 ] }');
check('a malformed record is no record', AP.first('testprov') == 'direct' && AP.state('testprov').via == null,
	AP.load('testprov'));
writefile(RUN + '/burrow/burrow_api_testprov.json', 'not json');
check('nor is one that does not parse', AP.state('testprov') == null, AP.load('testprov'));
writefile(RUN + '/burrow/burrow_api_testprov.json', sprintf('{"path":"tunnel","probe_at":1,"pad":"%s"}',
	join('', map([ 1, 2, 3, 4, 5, 6, 7, 8, 9 ], () => sprintf('%1024s', '')))));
check('nor one larger than it can be', AP.state('testprov') == null, AP.load('testprov'));
// A large file is refused after MAX_FILE + 1 bytes, not after a read of all
// of it.
writefile(RUN + '/burrow/burrow_api_testprov.json', sprintf('{"path":"tunnel","pad":"%s"}',
	sprintf('%2097152s', '')));
let read_bytes = 0;
let real_open = _common.opener.open;
_common.opener.open = function(path, mode) {
	let fh = real_open(path, mode);
	if (!fh)
		return fh;
	return {
		read: function(n) {
			let c = fh.read(n);
			read_bytes += length(c || '');
			return c;
		},
		fileno: () => fh.fileno(),
		close: () => fh.close()
	};
};
let st2 = AP.state('testprov');
_common.opener.open = real_open;
check('a 2 MiB record is refused after MAX_FILE + 1 bytes read', st2 == null && read_bytes > 0 &&
	read_bytes <= 8193, read_bytes);
forget();

popen('rm -rf ' + RESPS).close();
uplink(null);
tunnel_fails(null);
unlink(STATE + '/sleep-advances-clock');

if (fails) {
	printf('\n%d API TUNNEL TEST(S) FAILED\n', fails);
	exit(1);
}
print('\nALL API TUNNEL TESTS PASSED\n');
