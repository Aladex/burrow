#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The relay of a WireGuard instance over a transport other than plain UDP
// (burrow.relay): when it is started, replaced and stopped, and in which order
// with its tunnel. The instance goes through the real apply, rotation, gate and
// tick; procd, /proc, netifd and the kernel's routes are a small model of
// theirs, which writes down what happens in one list.
//
//   R1  a connect: the relay first, then the tunnel
//   R2  what is right is left alone
//   R3  another server, device or mode is another relay
//   R4  whatever keeps a relay from running keeps the tunnel down, and says so
//   R5  a relay that dies
//   R6  the device
//   R7  the uplink goes, comes back, changes
//   R8  the leak check asks for the relay's own packets
//   R9  keepalives
//   R10 nothing is left by any verb
//   R11 a verb that is interrupted is finished by the tick
//   R12 a dry question changes nothing
//   R13 processes nobody knows of
//   R14 an instance over plain UDP
//   R15 the program is replaced, or removed
//   R16 the status
//   R17 the removal of the package
//   R18 the routes are only its own
//   R19 a tunnel that does not go down
//   R20 a process that cannot be told
//   R21 a route that cannot be made
//   R22 the router's own default route
//   R23 what may leave the tunnel is settled before it is up
//
// Real processes, and the kernel's routes and rules, are measured by
// tests/relay/run.sh.
//
// Runs in a child process with BURROW_TEST_ROOT and BURROW_PROC_ROOT pointing
// into the test's directory. Run: part of tests/run.sh.

'use strict';

import { readfile, writefile, unlink, mkdir, symlink, lsdir, popen, chmod, lstat } from 'fs';
import { cursor } from 'uci';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = (getenv('BURROW_RUN_DIR') || '/tmp') + '/relay-test';

if (getenv('PVT_RELAY_CHILD') != '1') {
	system('mkdir -p ' + W + '/root/etc ' + W + '/root/usr/libexec ' + W + '/proc/net');
	let p = popen('PVT_RELAY_CHILD=1 BURROW_TEST_ROOT=' + W + '/root BURROW_PROC_ROOT=' + W + '/proc ' + getenv('UCODE') +
		' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath(), 'r');
	let line;
	while ((line = p.read('line')) && length(line))
		print(line);
	exit(p.close() ? 1 : 0);
}

push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');
const _cmn = require('burrow.common');

// Before anything else is loaded: the modules keep the reference they find.
let EV = [], LOG = [], MONO = 0, UP = {}, WANS = {}, TABLE = [], KERNEL = {}, KINDS = {}, ASKED = [], CALLS = [];
let PENDING = {}, PROCD = {}, NEXT = 1000, HOW = null, SILENT = false, DIE = null, IFUP = true, STUCK = false;
// What an ifdown does: true, false (it fails and the tunnel stays), or 'asked'
// (it answers success and the tunnel stays). NETIFD false is one that does not
// answer. ABSENT are the interfaces it does not know (any more). NOROUTE says of
// an `ip` command whether it fails.
let DOWN = true, NETIFD = true, ABSENT = {}, NOROUTE = null;
// How often the routes were listed for a relay (by number).
let LISTED = 0;
// With AUTO the main table has a default route: the WAN's until the tunnel comes
// up and netifd puts the tunnel's in its place ("create or replace", metric 0
// both), and after an ifdown none, since netifd believes the WAN's still there.
// LINGER is a tunnel whose route is not gone yet when the ifdown returns.
// LOOKED counts the questions about the default, SLEPT the pauses.
let AUTO = false, LINGER = false, LOOKED = 0, SLEPT = 0;
const is_default = (r) => r.dst == 'default';
// Without AUTO the tunnel has none, and the WANs' are there as netifd says.
function defaults() {
	return AUTO ? filter(TABLE, is_default) : map(filter(values(WANS), (w) => w.up !== false && !w.noroute),
		(w) => ({ dst: 'default', dev: w.dev, gateway: (w.via != '0.0.0.0') ? w.via : null, metric: w.metric || 0, proto: 4 }));
}
function wan_default() { return { dst: 'default', dev: 'eth0', gateway: '192.0.2.1', metric: 0, proto: 4 }; }

// A verb killed at an event: nothing it does afterwards happens either, until
// the test says it is over.
let DEAD = false;
function alive() {
	if (DEAD)
		die('stopped here');
}
function event(e) {
	alive();
	push(EV, e);
	if (DIE != null && match(e, DIE)) {
		DIE = null;
		DEAD = true;
		alive();
	}
}

// Told of each command before it is run; what it returns is its answer.
let WATCH = null;
const real_run = _cmn.run;
_cmn.run = function(argv) {
	alive();
	let told = WATCH ? WATCH(argv) : null;
	if (told != null)
		return told;
	if (argv[0] == 'ubus') {
		if (argv[4] == 'service')
			push(CALLS, 'ubus service');
		return { code: 0, stdout: '' };
	}
	if (argv[0] == 'sleep')
		SLEPT++;
	if (argv[0] == 'ifup' || argv[0] == 'ifdown') {
		event(argv[0] + ' ' + argv[1]);
		if ((argv[0] == 'ifup' && !IFUP) || ABSENT[argv[1]])
			return { code: 1, stdout: '' };
		if (argv[0] == 'ifdown' && DOWN !== true)
			return { code: DOWN ? 0 : 1, stdout: '' };
		UP[argv[1]] = argv[0] == 'ifup';
		if (AUTO && UP[argv[1]])
			TABLE = [ ...filter(TABLE, (r) => !(is_default(r) && r.metric == 0)), { dst: 'default', dev: argv[1], metric: 0, proto: 4 } ];
		else if (AUTO && !LINGER)
			TABLE = filter(TABLE, (r) => !(is_default(r) && r.dev == argv[1]));
		return { code: 0, stdout: '' };
	}
	return real_run(argv);
};

// `ip` as far as the relay asks it: the main table with the protocol of each
// route, by name or as a number as it is asked for, and what the kernel
// answers about a socket. A route is added only where none of its destination
// and metric is, and one is deleted by everything that is said about it.
const PROTO = 113, NAMES = { '2': 'kernel', '3': 'boot', '4': 'static' };
const real_ip = _cmn.run_ip;
_cmn.run_ip = function(argv) {
	let at = (k) => (index(argv, k) >= 0) ? argv[index(argv, k) + 1] : null;
	let words = filter(argv, (a) => substr(a, 0, 1) != '-');
	if (words[0] != 'route' || index(argv, '-6') >= 0)
		return real_ip(argv);
	alive();
	if ((NOROUTE != null && NOROUTE(argv)) || length(filter(argv, (a) => a == null)))
		return { code: 2, stdout: '' };
	if (words[1] == 'show' && index(argv, '-N') >= 0)
		LISTED++;
	if (words[1] == 'show' && words[2] == 'default') {
		LOOKED++;
		if (index(argv, '-j') < 0)
			return { code: 0, stdout: join('', map(defaults(), (r) => 'default dev ' + r.dev + '\n')) };
	}
	if (words[1] == 'show')
		return { code: 0, stdout: sprintf('%J', map((words[2] == 'default') ? defaults() : TABLE, function(r) {
			let o = { dst: r.dst, dev: r.dev, protocol: (index(argv, '-N') >= 0) ? '' + r.proto : NAMES[r.proto] || '' + r.proto, flags: [] };
			if (r.gateway != null) o.gateway = r.gateway;
			if (r.metric) o.metric = r.metric;
			return o;
		})) };
	if (words[1] == 'get') {
		push(ASKED, join(' ', [ words[2], at('oif') || '-', at('uid') ]));
		let dev = at('oif'), to = (dev != null) ? (exists(KERNEL, dev) ? KERNEL[dev] : dev) : KERNEL.plain;
		return to ? { code: 0, stdout: sprintf('%J', [ { dst: words[2], dev: to, flags: [] } ]) } : { code: 2, stdout: '' };
	}
	let r = { dst: replace(words[2], '/32', ''), dev: at('dev'), gateway: at('via'), metric: int(at('metric') || 0),
		proto: (at('proto') == 'static') ? 4 : (at('proto') != null) ? int(at('proto')) : null };
	let key = (x) => x.dst == r.dst && x.metric == r.metric;
	if (words[1] == 'del') {
		let hit = filter(TABLE, (x) => key(x) && x.dev == r.dev && (r.gateway == null || x.gateway == r.gateway) &&
			(r.proto == null || x.proto == r.proto))[0];
		event('route del ' + r.dst + ' ' + r.dev);
		if (hit == null)
			return { code: 2, stdout: '' };
		TABLE = filter(TABLE, (x) => x != hit);
		return { code: 0, stdout: '' };
	}
	event('route add ' + words[2] + ((r.gateway != null) ? ' via ' + r.gateway : '') + ' ' + r.dev);
	if (words[1] == 'add' && length(filter(TABLE, key)))
		return { code: 2, stdout: '' };
	TABLE = [ ...filter(TABLE, (x) => !key(x)), r ];
	return { code: 0, stdout: '' };
};

const _registration = require('burrow.registration');
const SV = loadfile(HERE + '/fixtures/servers.uc')();
const _routing = require('burrow.routing');
const _underlay = require('burrow.underlay');
const _apply = require('burrow.apply');
const _rotate = require('burrow.rotate');
const _status = require('burrow.status');
const _transport = require('burrow.transport');
const _relay = require('burrow.relay');

let fails = 0;
function ok(l, c, extra) {
	if (c) printf('ok   %s\n', l);
	else { fails++; printf('FAIL %s%s\n', l, extra ? ' (' + extra + ')' : ''); }
}
function eq(l, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(l, g == w, 'got ' + g + ', want ' + w);
}

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const ROOT = getenv('BURROW_TEST_ROOT'), PROC = getenv('BURROW_PROC_ROOT');
const BIN = ROOT + '/usr/libexec/burrow-relay';
const KEY = SV.KEY, CDIR = RUN + '/relay-cache';
const S1 = '198.51.100.1', S2 = '198.51.100.2';
const RID = 431, PORT = 28460;
const REC = RUN + '/burrow/burrow_relay_pv_a.json';

// ── The router ───────────────────────────────────────────────────────────

// A process: what /proc shows of it, its socket included.
function process(argv, how) {
	let pid = NEXT++, d = PROC + '/' + pid, ids = join('\t', map([ 1, 2, 3, 4 ], () => how.uid ?? RID));
	mkdir(d);
	mkdir(d + '/fd');
	symlink('/dev/null', d + '/fd/0');
	writefile(d + '/cmdline', join('\u0000', argv) + '\u0000');
	writefile(d + '/status', sprintf('Name:\tx\nUid:\t%s\nGid:\t%s\nGroups:\t%s \nCapPrm:\t%s\nCapEff:\t%s\n',
		ids, ids, how.groups ?? RID, how.caps ?? '0000000000000000', how.caps ?? '0000000000000000'));
	writefile(d + '/stat', pid + ' (x) S 1' + join('', map([ 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17 ], () => ' 0')) + ' ' + (5000 + pid) + ' 0\n');
	if (!how.noport && !how.late)
		symlink('socket:[' + (900000 + pid) + ']', d + '/fd/3');
	return pid;
}
function gone(pid) {
	system('rm -rf ' + PROC + '/' + pid);
}
// /proc/net/udp of the processes that hold a port; `other` is one of somebody
// else's: [ address, port ].
let OTHER = null;
function sockets() {
	let s = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n';
	let row = (at, port, inode) => sprintf('  12: %s:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000   431        0 %d 2 0 0\n', at, port, inode);
	for (let pid in (lsdir(PROC) || [])) {
		let c = readfile(PROC + '/' + pid + '/cmdline');
		let m = match(filter(split(c || '', '\u0000'), (a) => index(a, '127.0.0.1:') == 0)[0] || '', /:([0-9]+)$/);
		if (m && lstat(PROC + '/' + pid + '/fd/3'))
			s += row('0100007F', int(m[1]), 900000 + int(pid));
	}
	if (OTHER)
		s += row(OTHER[0], OTHER[1], 77);
	writefile(PROC + '/net/udp', s);
}

// procd's `service` object, as its source has it: an instance that is removed
// is listed until its process has gone; one that ends within the threshold
// more than three times in a row is given up and has no `respawn` any more.
let ended;
function start(name) {
	let i = PROCD[name], how = HOW ? HOW(name, i) : {};
	delete i.exit_code;
	i.pid = process(i.command, how);
	i.running = true;
	i.started = MONO;
	if (how.late)
		i.binds = MONO + how.late;
	if (how.exit != null)
		ended(name, how.exit);
	sockets();
}
ended = function(name, code) {
	let i = PROCD[name];
	gone(i.pid);
	i.running = false;
	delete i.pid;
	i.exit_code = code;
	i.quick = (MONO - i.started < 60000) ? (i.quick || 0) + 1 : 0;
	if (i.quick > 3)
		i.respawn = null;
	else
		i.again = MONO + 5000;
	sockets();
};
function passes(ms) {
	MONO += ms;
	for (let n, i in PROCD) {
		if (i.binds != null && i.pid != null && MONO >= i.binds) {
			i.binds = null;
			symlink('socket:[' + (900000 + i.pid) + ']', PROC + '/' + i.pid + '/fd/3');
			sockets();
		}
		if (i.leaves != null && MONO >= i.leaves) {
			gone(i.pid);
			delete PROCD[n];
			sockets();
		} else if (i.running === false && i.respawn != null && i.again != null && MONO >= i.again) {
			i.again = null;
			start(n);
		}
	}
}
function shown(i) {
	let o = { running: i.running, command: i.command, user: i.user };
	for (let k in [ 'pid', 'exit_code', 'respawn' ])
		if (i[k] != null)
			o[k] = i[k];
	return o;
}
_relay.io.mono_ms = () => MONO;
_relay.io.sleep = function(ms) { passes(ms); };
_relay.io.list = function() {
	alive();
	push(CALLS, 'list');
	if (SILENT)
		return null;
	let out = {};
	for (let n, i in PROCD)
		out[n] = shown(i);
	return out;
};
_relay.io.add = function(instances) {
	push(CALLS, 'add');
	for (let n, i in instances) {
		event('start ' + n);
		PROCD[n] = { ...i };
		start(n);
	}
	return true;
};
_relay.io.del = function(name) {
	push(CALLS, 'del ' + (name || 'service'));
	for (let n in (name != null) ? [ name ] : keys(PROCD)) {
		if (PROCD[n] == null)
			return false;
		event('stop ' + n);
		if (STUCK)
			continue;
		if (PROCD[n].running)
			PROCD[n].leaves = MONO + 300;
		else
			delete PROCD[n];
	}
	return true;
};
let SURVIVES = null;
_relay.io.kill = function(pid, sig) {
	event('kill ' + sig);
	if (SURVIVES != sig)
		gone(pid);
	sockets();
	return true;
};
_relay.io.ifdown = (iface) => _cmn.run([ 'ifdown', iface ]).code == 0;

_cmn.log = function(m) { push(LOG, m); };
// A command line whole (burrow.common shell_bounded) is run as it is: what it runs
// is a stub.
let real_system = _cmn.exec.system;
_cmn.exec.system = function(argv, ms) { return (type(argv) == 'string') ? real_system(argv, ms) : _cmn.run(argv).code; };

const DEFAULT = { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', source: '0.0.0.0/0' };
_routing.netifd_dump = function() {
	let out = [];
	if (!NETIFD)
		return null;
	for (let n in filter([ 'pv_a', 'pv_b' ], (n) => !ABSENT[n]))
		push(out, { interface: n, up: !!UP[n], pending: !!PENDING[n], proto: 'wireguard', l3_device: UP[n] ? n : null, metric: 0,
			route: UP[n] ? [ { ...DEFAULT, nexthop: '0.0.0.0' } ] : [], 'ipv4-address': [] });
	for (let n, w in WANS)
		push(out, { interface: n, up: w.up !== false, pending: false, proto: w.proto || 'dhcp', l3_device: w.dev, metric: w.metric || 0,
			route: (w.up === false) ? [] : w.noroute ? (w.beside || []) : [ ...(w.beside || []), { ...DEFAULT, nexthop: w.via, metric: w.metric, ...(w.more || {}) } ], 'ipv4-address': w.addr || [] });
	return { interface: out };
};
_routing.stack_refusal = (dev) => exists(KINDS, dev) ? KINDS[dev] : 'device kind could not be determined';
_routing.route_device = function(family, addr) { push(ASKED, addr); return KERNEL.plain; };

function accounts(passwd, group) {
	writefile(ROOT + '/etc/passwd', 'root:x:0:0:root:/root:/bin/sh\n' + (passwd ?? 'burrowrelay:x:431:431:r:/var:/bin/false\n'));
	writefile(ROOT + '/etc/group', 'root:x:0:\n' + (group ?? 'burrowrelay:x:431:\n'));
}
function installed(text) {
	unlink(BIN);
	writefile(BIN, text || 'relay');
}

mkdir(CDIR);
function server(name, ip) {
	return SV.server(name, { country: 'nl', city: 'Amsterdam', host: ip, load: 10, score: 1 });
}
function list(servers) {
	SV.write(SV.doc(servers, 'relayed'), _cmn.cache_file_path({ cache_dir: CDIR }, 'relayed'));
}
function config(inst, net) {
	let put = function(o, more) {
		for (let k, v in (more || {}))
			if (v == null) delete o[k]; else o[k] = v;
		return o;
	};
	let instance = (n) => ({ '.type': 'instance', account: 'relayed1', interface: 'pv_' + n, enabled: '1',
		country_code: 'nl', max_retries: '3', verify_timeout: '2' });
	let iface = () => ({ '.type': 'interface', proto: 'wireguard', private_key: KEY, addresses: [ '10.64.1.2/32' ],
		vpn_type: 'burrow', auto: '1' });
	return { burrow: { globals: { '.type': 'globals', cache_dir: CDIR },
			relayed1: { '.type': 'account', provider: 'relayed', label: 'r', n: '1' },
			a: put({ ...instance('a'), transport: 'stealth' }, inst), b: { ...instance('b'), enabled: '0' } },
		network: { pv_a: put(iface(), net), pv_b: iface() }, firewall: {}, dhcp: {} };
}
function reset(inst, net) {
	global.MOCK_UCI = config(inst, net);
	for (let n in (lsdir(PROC) || []))
		if (n != 'net')
			gone(n);
	for (let f in (lsdir(RUN + '/burrow') || []))
		if (match(f, /^burrow_(relay|uplink|network|default)/))
			unlink(RUN + '/burrow/' + f);
	EV = []; LOG = []; UP = {}; PENDING = {}; TABLE = []; ASKED = []; CALLS = []; PROCD = {}; OTHER = null;
	HOW = null; SILENT = false; DIE = null; DEAD = false; IFUP = true; STUCK = false; SURVIVES = null;
	DOWN = true; NETIFD = true; ABSENT = {}; NOROUTE = null; AUTO = false; LINGER = false; LOOKED = 0; SLEPT = 0;
	WANS = { wan: { dev: 'eth0', via: '192.0.2.1' } };
	KINDS = { eth0: null, eth1: null, 'pppoe-wan': null };
	KERNEL = { plain: 'eth0' };
	accounts();
	installed();
	sockets();
	for (let n in [ 'a', 'b' ])
		_registration.record(n, 'relayed', { public_key: KEY, addresses: [ '10.64.1.2/32' ], id: 'dev-' + n,
			expires_at: time() + 86400 }, KEY, null, null, 'relayed1');
	list([ server('NL#1', S1) ]);
}
function net() { return global.MOCK_UCI.network; }
function peer() { return filter(values(net()), (x) => x['.type'] == 'wireguard_pv_a')[0]; }
function apply(n) { return _apply.apply(cursor(), n || 'a'); }
function tick(ms) { passes(ms ?? 30000); EV = []; return _rotate.uplink_reconcile(cursor()).a; }
function connected(inst, net) { reset(inst, net); apply(); let was = EV; EV = []; LOG = []; ASKED = []; CALLS = []; return was; }
function waits() { return _underlay.waiting('a') || ''; }
function pid() { return PROCD.pv_a ? PROCD.pv_a.pid : null; }
function arg(k) { let c = PROCD.pv_a ? PROCD.pv_a.command : []; return c[index(c, k) + 1]; }
function rec() { let r = readfile(REC); return r ? json(r) : null; }
// Everything a relay can leave: process, service, record, route.
function left() {
	return [ filter(lsdir(PROC), (n) => n != 'net'), keys(PROCD),
		filter(lsdir(RUN + '/burrow') || [], (f) => match(f, /^burrow_relay_/)), TABLE ];
}
const NOTHING = [ [], [], [], [] ];
// The route of a relay to the first server through the first WAN.
const OWN = { dst: S1, dev: 'eth0', gateway: '192.0.2.1', metric: PORT, proto: PROTO };

// ════════════════════════════════════════════════════════════════════════
// R1 — a connect
// ════════════════════════════════════════════════════════════════════════
{
	reset();
	let seen = null, add = _relay.io.add;
	_relay.io.add = function(i) { seen = [ rec() != null, i ]; return add(i); };
	let r = apply();
	_relay.io.add = add;
	eq('R1: connected', [ r.state, _underlay.waiting('a') ], [ 'success', null ]);
	eq('R1: the server\'s route, the relay, and only then the tunnel', EV,
		[ 'route add 198.51.100.1/32 via 192.0.2.1 eth0', 'start pv_a', 'ifup pv_a' ]);
	eq('R1: it was recorded before procd was asked', seen[0], true);
	eq('R1: what procd is given', seen[1], { pv_a: { command: [ '/usr/libexec/burrow-relay', '-mode', 'proton-tls',
		'-listen', '127.0.0.1:28460', '-remote', '198.51.100.1:443', '-device', 'eth0' ], user: 'burrowrelay',
		respawn: [ '60', '5', '3' ], term_timeout: 5, no_new_privs: true, stdout: true, stderr: true } });
	eq('R1: the route is burrow\'s own, with the relay\'s port for its metric', TABLE, [ OWN ]);
	eq('R1: one line about it', filter(LOG, (l) => match(l, /relay/)), [ 'a: its relay runs, connecting through eth0' ]);

	// It takes a moment to be there, and the tunnel waits for that.
	reset();
	HOW = () => ({ late: 1500 });
	eq('R1: a relay that takes a moment is waited for', [ apply().state, EV[-1], MONO - rec().started >= 1500 ], [ 'success', 'ifup pv_a', true ]);

	// An uplink without a gateway (PPPoE, DS-Lite) gets the route on its device.
	reset();
	WANS = { wan: { dev: 'pppoe-wan', via: '0.0.0.0', proto: 'pppoe' } };
	apply();
	eq('R1: on a point-to-point uplink the route is on the device', [ EV, arg('-device') ],
		[ [ 'route add 198.51.100.1/32 pppoe-wan', 'start pv_a', 'ifup pv_a' ], 'pppoe-wan' ]);
	eq('R1: with no gateway, and in the record', [ TABLE, rec().route ], [ [ { ...OWN, dev: 'pppoe-wan', gateway: null } ],
		{ dst: S1, gateway: null, dev: 'pppoe-wan', metric: PORT } ]);
	// One in the uplink's own subnet has the kernel's.
	reset();
	WANS.wan.addr = [ { address: '198.51.100.7', mask: 24 } ];
	apply();
	eq('R1: a server in the uplink\'s own subnet needs none', [ EV, TABLE ], [ [ 'start pv_a', 'ifup pv_a' ], [] ]);

	// A gateway outside the uplink's subnet has to be said to be on the link.
	reset();
	NOROUTE = (argv) => (index(argv, 'add') >= 0 || index(argv, 'replace') >= 0) && argv[-1] != 'onlink';
	apply();
	NOROUTE = null;
	eq('R1: a gateway the kernel does not find on the link is taken all the same', [ length(TABLE), UP.pv_a ], [ 1, true ]);

	// Two instances have a service each other's stop does not touch.
	connected();
	global.MOCK_UCI.burrow.b.enabled = '1';
	global.MOCK_UCI.burrow.b.transport = 'wrapped';
	apply('b');
	eq('R1: another instance has a relay of its own', [ keys(PROCD), PROCD.pv_b.command[2], PROCD.pv_b.command[4] ], [ [ 'pv_a', 'pv_b' ], 'udp2tcp', '127.0.0.1:28461' ]);
	let was = PROCD.pv_b.pid;
	CALLS = [];
	_apply.disconnect(cursor(), 'a');
	eq('R1: which outlives the first', [ keys(PROCD), PROCD.pv_b.pid == was, index(CALLS, 'del pv_a') >= 0, map(TABLE, (x) => x.metric) ], [ [ 'pv_b' ], true, true, [ 28461 ] ]);
	CALLS = [];
	_apply.disconnect(cursor(), 'b');
	eq('R1: the last one takes the service with it', [ left(), index(CALLS, 'del service') >= 0 ], [ NOTHING, true ]);
}

// ════════════════════════════════════════════════════════════════════════
// R2 — what is right is left alone
// ════════════════════════════════════════════════════════════════════════
{
	connected();
	let was = pid(), before = sprintf('%J', global.MOCK_UCI), file = readfile(REC);
	for (let n in [ 1, 2, 3 ])
		eq('R2: tick ' + n + ' touches nothing', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	eq('R2: no write, no record, no line', [ sprintf('%J', global.MOCK_UCI) == before, readfile(REC) == file, LOG ], [ true, true, [] ]);
	EV = [];
	apply();
	eq('R2: a further apply of the same keeps the relay', [ EV, pid() == was ], [ [ 'ifup pv_a' ], true ]);
	// The daemon starts anew and finds everything as it was.
	unlink(RUN + '/burrow/burrow_uplink_a.json');
	eq('R2: so does a new daemon', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	// The route was lost with the uplink's own, and the tunnel's took its place.
	TABLE = [];
	eq('R2: only a route that is gone is made again', [ tick(), EV ], [ 'up', [ 'route add 198.51.100.1/32 via 192.0.2.1 eth0' ] ]);
	WANS.wan.via = '192.0.2.254';
	eq('R2: or one whose gateway changed', [ tick(), EV, pid() == was ],
		[ 'up', [ 'route del 198.51.100.1 eth0', 'route add 198.51.100.1/32 via 192.0.2.254 eth0' ], true ]);
	SILENT = true;
	eq('R2: procd that does not answer is no reason to end it', [ tick(), EV ], [ 'up', [] ]);
	connected();
	UP.pv_a = false;
	PENDING.pv_a = true;
	eq('R2: nor is a tunnel that is still being set up', [ tick(), EV, length(keys(PROCD)) ], [ 'pending', [], 1 ]);
}

// ════════════════════════════════════════════════════════════════════════
// R3 — another server, device or mode
// ════════════════════════════════════════════════════════════════════════
{
	const OVER = [ 'ifdown pv_a', 'stop pv_a', 'route del 198.51.100.1 eth0' ];
	connected();
	let was = pid();
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	let r = _rotate.rotate(cursor(), 'a');
	eq('R3: a rotation takes the tunnel down, replaces the relay and brings it up', [ r.ok, EV ],
		[ true, [ ...OVER, 'route add 198.51.100.2/32 via 192.0.2.1 eth0', 'start pv_a', 'ifup pv_a' ] ]);
	eq('R3: to the new server', [ arg('-remote'), pid() != was, arg('-listen') ], [ S2 + ':443', true, '127.0.0.1:28460' ]);

	connected();
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	IFUP = false;
	r = _rotate.rotate(cursor(), 'a');
	eq('R3: one that fails goes back to the old server\'s relay', [ r.ok, r.restored, arg('-remote'), length(keys(PROCD)) ], [ null, true, S1 + ':443', 1 ]);

	connected();
	global.MOCK_UCI.burrow.a.transport = 'wrapped';
	apply();
	eq('R3: another mode as well', [ EV, arg('-mode') ], [ [ ...OVER, 'route add 198.51.100.1/32 via 192.0.2.1 eth0', 'start pv_a', 'ifup pv_a' ], 'udp2tcp' ]);

	// The relay that ran before does not end: nothing new is started over it.
	connected();
	STUCK = true;
	global.MOCK_UCI.burrow.a.transport = 'wrapped';
	r = apply();
	eq('R3: over one that cannot be stopped nothing is started', [ r.state, index(EV, 'start pv_a'), index(EV, 'ifup pv_a'), UP.pv_a, arg('-mode') ],
		[ 'failure', -1, -1, false, 'proton-tls' ]);
	ok('R3: and that is the reason', match(waits(), /could not be stopped/), waits());
	STUCK = false;
	eq('R3: the next tick gets further', [ tick(), arg('-mode') ], [ 'brought up', 'udp2tcp' ]);
}

// ════════════════════════════════════════════════════════════════════════
// R4 — whatever keeps a relay from running
// ════════════════════════════════════════════════════════════════════════
{
	const NAMES = /install the package burrow-relay/;
	// [ what, how, the reason, whether something is started, whether there is a pause ]
	const CASES = [
		[ 'no program', () => unlink(BIN), NAMES, false ],
		[ 'a directory in its place', () => { unlink(BIN); mkdir(BIN); }, NAMES, false ],
		[ 'no user', () => accounts(''), NAMES, false ],
		[ 'no group', () => accounts(null, ''), /is not the one the package/, false ],
		[ 'a user that is root', () => accounts('burrowrelay:x:0:431:r:/:/bin/false\n'), /is not the one the package/, false ],
		[ 'a user in root\'s group', () => accounts('burrowrelay:x:431:0:r:/:/bin/false\n', 'burrowrelay:x:0:\n'), /is not the one the package/, false ],
		[ 'a user of another group', () => accounts('burrowrelay:x:431:9:r:/:/bin/false\n'), /is not the one the package/, false ],
		[ 'a user who is in a second group', () => accounts(null, 'burrowrelay:x:431:\nnet:x:9:x,burrowrelay\n'), /also in net/, false ],
		[ 'a port somebody else has', () => { OTHER = [ '0100007F', PORT ]; }, /port 28460 .*another program/, false ],
		[ 'a port somebody has on every address', () => { OTHER = [ '00000000', PORT ]; }, /port 28460 .*another program/, false ],
		[ 'procd that does not answer', () => { SILENT = true; }, /procd did not answer/, false ],
		[ 'a record that cannot be written', () => { mkdir(REC); }, /could not be recorded/, false ],
		[ 'a bad argument', () => { HOW = () => ({ exit: 2 }); }, /ended by itself \(exit code 2\)/, true ],
		[ 'a program for another machine', () => { HOW = () => ({ exit: 127 }); }, /another architecture/, true ],
		[ 'a port it never holds', () => { HOW = () => ({ noport: true }); }, /does not hold its port 28460/, true ],
		[ 'root as its user', () => { HOW = () => ({ uid: 0 }); }, /does not run as the user/, true ],
		[ 'a capability', () => { HOW = () => ({ caps: '0000000000002000' }); }, /capabilities/, true ],
		[ 'a group too many', () => { HOW = () => ({ groups: '431 9' }); }, /group \(9\)/, true ]
	];
	for (let c in CASES) {
		let l = 'R4 ' + c[0] + ': ';
		reset();
		c[1]();
		sockets();
		let r = apply();
		eq(l + 'the tunnel is not brought up', [ r.state, index(EV, 'ifup pv_a'), index(EV, 'start pv_a') >= 0 ], [ 'failure', -1, c[3] ]);
		ok(l + 'and the reason is said', match(r.error || '', c[2]) && match(waits(), c[2]), r.error + ' / ' + waits());
		eq(l + 'no process is left', [ left()[0], left()[1], TABLE ], [ [], [], [] ]);
		// The same at the next ticks, in silence.
		let lines = length(LOG);
		eq(l + 'a tick changes nothing', [ tick(1000), index(EV, 'ifup pv_a'), length(LOG) - lines, left()[1] ], [ 'waiting', -1, 0, [] ]);
		if (c[3]) {
			eq(l + 'within the pause it is not tried', EV, []);
			tick(30000);
			eq(l + 'after it, it is, and says nothing new', [ index(EV, 'start pv_a') >= 0, slice(LOG, lines) ], [ true, [] ]);
			tick(31000);
			eq(l + 'and the pause has grown', index(EV, 'start pv_a'), -1);
		}
		system('rm -rf ' + BIN + ' ' + REC);
		HOW = null; OTHER = null; SILENT = false;
		accounts();
		installed('another');
		sockets();
		eq(l + 'once that is over the tick brings it up', [ tick(1000), UP.pv_a, length(keys(PROCD)) ], [ 'brought up', true, 1 ]);
		eq(l + 'and nobody says why any more', _underlay.waiting('a'), null);
	}
	// The pause is about the program that failed.
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	HOW = null;
	eq('R4: the same program waits for its pause', [ tick(1000), rec().fails ], [ 'waiting', 1 ]);
	installed('another one');
	eq('R4: another one is tried at once', tick(1000), 'brought up');
	// The pause has an end.
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	for (let n = 0; n < 12; n++)
		tick(3600000);
	let gap = json(readfile(REC)).until - MONO;
	ok('R4: the pause is at most 15 minutes', gap > 800000 && gap <= 900000, gap);
	eq('R4: one line for all of it', length(filter(LOG, (l) => match(l, /kept down/))), 1);
}

// ════════════════════════════════════════════════════════════════════════
// R5 — a relay that dies
// ════════════════════════════════════════════════════════════════════════
{
	connected();
	let was = pid();
	ended('pv_a', 1);
	eq('R5: while procd starts it again the tunnel stays', [ tick(1000), EV, UP.pv_a ], [ 'up', [], true ]);
	eq('R5: and it is back', [ tick(5000), EV, pid() != was, pid() != null ], [ 'up', [], true, true ]);
	ended('pv_a', 1);
	EV = [];
	apply();
	eq('R5: an apply waits for it rather than start a second one', [ EV, length(keys(PROCD)) ], [ [ 'ifup pv_a' ], 1 ]);

	connected();
	HOW = () => ({ exit: 3 });
	ended('pv_a', 3);
	for (let n = 0; n < 5; n++) passes(5000);
	eq('R5: procd gave up', [ PROCD.pv_a.running, PROCD.pv_a.respawn ], [ false, null ]);
	eq('R5: the tunnel goes down, then what is left of the relay', [ tick(1000), slice(EV, 0, 2), UP.pv_a, left()[1] ], [ 'waiting', [ 'ifdown pv_a', 'stop pv_a' ], false, [] ]);
	eq('R5: nothing is started before the pause is over', index(EV, 'start pv_a'), -1);
	ok('R5: the reason is the relay', match(waits(), /^transport: .*ended by itself \(exit code 3\)/), waits());
	HOW = null;
	eq('R5: the pause holds', [ tick(10000), EV ], [ 'waiting', [] ]);
	eq('R5: and ends', [ tick(30000), UP.pv_a ], [ 'brought up', true ]);
	eq('R5: the last failure is remembered', [ rec().fails, !!match(rec().error, /exit code 3/) ], [ 1, true ]);
	tick(60000);
	eq('R5: for a while', rec().fails, 1);
	tick(300000);
	eq('R5: until the relay has run for long', [ rec().fails, rec().error, pid() != null ], [ null, null, true ]);

	// It runs, and its port is somebody else's now.
	connected();
	unlink(PROC + '/' + pid() + '/fd/3');
	OTHER = [ '0100007F', PORT ];
	sockets();
	eq('R5: one that lost its port to another program ends', [ tick(), EV[0], left()[1] ], [ 'waiting', 'ifdown pv_a', [] ]);
	ok('R5: by that name', match(waits(), /port 28460 .*another program/), waits());

	// Taken out of procd by hand.
	connected();
	gone(pid());
	PROCD = {};
	sockets();
	eq('R5: one that is just gone is started again, tunnel down first', [ tick(), EV ],
		[ 'brought up', [ 'ifdown pv_a', 'route del 198.51.100.1 eth0', 'route add 198.51.100.1/32 via 192.0.2.1 eth0', 'start pv_a', 'ifup pv_a' ] ]);
}

// ════════════════════════════════════════════════════════════════════════
// R6 — the device
// ════════════════════════════════════════════════════════════════════════
{
	// The user routes the endpoint: the kernel's own route.
	const OWN = { nohostroute: '1' };
	reset(null, OWN);
	KERNEL.plain = 'eth1';
	apply();
	eq('R6: the user\'s nohostroute means the kernel\'s route', [ arg('-device'), ASKED[0], TABLE ], [ 'eth1', S1 + ' - 431', [] ]);
	for (let c in [ [ 'pv_b', 'it is a WireGuard tunnel', 'a tunnel' ], [ 'br-x', 'br-x > tun0: tunnel', 'one with a tunnel underneath' ], [ 'lo', null, 'the loopback' ] ]) {
		reset(null, OWN);
		KERNEL.plain = c[0];
		KINDS[c[0]] = c[1];
		let r = apply();
		eq('R6: ' + c[2] + ' is refused', [ r.state, EV, left() ], [ 'failure', [], NOTHING ]);
		ok('R6: by name', index(waits(), 'may not leave by ' + c[0]) > 0, waits());
	}
	reset(null, OWN);
	KERNEL.plain = null;
	apply();
	ok('R6: with no route there is no device', index(EV, 'start pv_a') < 0 && match(waits(), /no route to 198/), waits());

	// Automatic routing: with the tunnel up the plain route leads into it.
	connected(null, OWN);
	let was = pid();
	KERNEL.plain = 'pv_a';
	eq('R6: the tunnel\'s own route does not move the relay', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	KERNEL.plain = null;
	eq('R6: nor does a route that is gone for a moment', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	apply();
	eq('R6: nor does an apply then', [ EV, pid() == was ], [ [ 'ifup pv_a' ], true ]);
	KERNEL.plain = 'eth1';
	eq('R6: another route of the user\'s does', [ tick(), arg('-device'), EV[0] ], [ 'brought up', 'eth1', 'ifdown pv_a' ]);
	KERNEL.plain = 'pv_b';
	KINDS.pv_b = 'it is a WireGuard tunnel';
	eq('R6: and one into another tunnel ends it', [ tick(), UP.pv_a, left()[1] ], [ 'waiting', false, [] ]);

	// Pinned by burrow: a device that has become part of a tunnel since.
	connected();
	KINDS.eth0 = 'eth0 > tun0: tunnel';
	KERNEL.eth0 = null;
	eq('R6: a device that is no uplink any more ends it', [ tick(), UP.pv_a, left()[1] ], [ 'waiting', false, [] ]);
}

// ════════════════════════════════════════════════════════════════════════
// R7 — the uplink
// ════════════════════════════════════════════════════════════════════════
{
	connected();
	WANS.wan.up = false;
	eq('R7: with no uplink the tunnel goes down and the relay after it', [ tick(), slice(EV, 0, 2), left() ], [ 'waiting', [ 'ifdown pv_a', 'stop pv_a' ], NOTHING ]);
	ok('R7: which is an outage', match(waits(), /^no uplink covers/), waits());
	tick();
	let said = length(LOG);
	eq('R7: and stays so in silence', [ tick(), EV, length(LOG) - said ], [ 'waiting', [], 0 ]);
	delete WANS.wan.up;
	eq('R7: the uplink is back and so are both, at once', [ tick(1000), EV[-1], pid() != null ], [ 'brought up', 'ifup pv_a', true ]);

	// An apply that finds no uplink does not wait for the tick.
	WANS.wan.up = false;
	EV = [];
	apply();
	eq('R7: nor does an apply leave a relay without its uplink', [ slice(EV, 0, 2), left()[1] ], [ [ 'ifdown pv_a', 'stop pv_a' ], [] ]);
	delete WANS.wan.up;
	tick(1000);

	WANS = { wan: { dev: 'eth0', via: '192.0.2.1', up: false }, wanb: { dev: 'eth1', via: '203.0.113.1' } };
	eq('R7: another uplink takes over in the same pass', [ tick(), EV, arg('-device') ], [ 'brought up',
		[ 'ifdown pv_a', 'stop pv_a', 'route del 198.51.100.1 eth0', 'route add 198.51.100.1/32 via 203.0.113.1 eth1', 'start pv_a', 'ifup pv_a' ], 'eth1' ]);
	let was = pid();
	delete WANS.wan.up;
	eq('R7: the first one coming back moves nothing', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	WANS.wanb.dev = 'eth0';
	eq('R7: the same uplink on another device is another relay', [ tick(), arg('-device'), pid() != was ], [ 'brought up', 'eth0', true ]);

	// An uplink that stays up and has no route to the server any more is none.
	for (let how in [ 'its route is gone', 'it has no device' ]) {
		connected({ fixed_server: 'NL#1', watchdog: '0' });
		WANS.wanb = { dev: 'eth1', via: '203.0.113.1' };
		tick();
		eq('R7: a second uplink that appears moves nothing', [ EV, arg('-device') ], [ [], 'eth0' ]);
		if (how == 'its route is gone')
			WANS.wan.noroute = true;
		else
			WANS.wan.dev = null;
		eq('R7: up, but ' + how + ': the other one takes over in the same pass', [ tick(), arg('-device'), UP.pv_a, map(TABLE, (r) => r.dev) ],
			[ 'brought up', 'eth1', true, [ 'eth1' ] ]);
		was = pid();
		delete WANS.wan.noroute;
		WANS.wan.dev = 'eth0';
		eq('R7: and keeps it when ' + how + ' no more', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	}
	// With no other one the tunnel waits, for as long as that lasts.
	connected({ fixed_server: 'NL#1', watchdog: '0' });
	WANS.wan.noroute = true;
	eq('R7: with no other one both go down', [ tick(), slice(EV, 0, 2), left() ], [ 'waiting', [ 'ifdown pv_a', 'stop pv_a' ], NOTHING ]);
	ok('R7: as for an outage', match(waits(), /^no uplink covers/), waits());
	eq('R7: and wait', [ tick(), EV ], [ 'waiting', [] ]);
	delete WANS.wan.noroute;
	eq('R7: for the next event after the route is back', [ tick(1000), arg('-device'), UP.pv_a ], [ 'brought up', 'eth0', true ]);
	// Where the user routes the server, what netifd says of an uplink is no matter.
	connected({ fixed_server: 'NL#1', watchdog: '0' }, { nohostroute: '1' });
	WANS.wan.noroute = true;
	eq('R7: a server the user routes needs no uplink', [ tick(), EV, arg('-device') ], [ 'up', [], 'eth0' ]);
}

// ════════════════════════════════════════════════════════════════════════
// R8 — the leak check
// ════════════════════════════════════════════════════════════════════════
{
	connected();
	KERNEL.plain = 'pv_a';
	eq('R8: the plain route into the tunnel itself is no leak', [ tick(), EV ], [ 'up', [] ]);
	ok('R8: what is asked is the relay\'s socket', index(ASKED, S1 + ' eth0 431') >= 0 && index(ASKED, S1) < 0, sprintf('%J', ASKED));
	KERNEL.eth0 = 'pv_b';
	KINDS.pv_b = 'it is a WireGuard tunnel';
	UP.pv_b = true;
	eq('R8: the relay\'s own packets in another tunnel are one', [ tick(), EV[0], UP.pv_a, left()[1] ], [ 'leak', 'ifdown pv_a', false, [] ]);
	ok('R8: said as one', length(filter(LOG, (l) => match(l, /LEAK.*198\.51\.100\.1.*pv_b/))) == 1 && match(waits(), /^leak: /), waits());
	// The hold after it: the plain route in a tunnel is not the relay's either.
	delete KERNEL.eth0;
	KERNEL.plain = 'pv_b';
	eq('R8: it is held for a while', [ tick(1000), EV ], [ 'leak backoff', [] ]);
	let held = _underlay.park_state('a');
	writefile(_underlay.park_path('a'), sprintf('%J', { ...held, last_leak: time() - 86400 }));
	eq('R8: and then comes back', [ tick(1000), UP.pv_a ], [ 'brought up', true ]);
	// What it is bound to runs through a tunnel now.
	connected();
	KINDS.eth0 = 'eth0 > wg9: it is a WireGuard tunnel';
	eq('R8: so is a tunnel under its device', [ tick(), EV[0], left()[1] ], [ 'leak', 'ifdown pv_a', [] ]);
	// Over plain UDP the question is what it was.
	reset({ transport: null });
	apply();
	EV = []; ASKED = [];
	tick();
	eq('R8: over udp the plain route is asked, and nothing else', uniq(ASKED), [ S1 ]);
	KERNEL.plain = 'pv_b';
	KINDS.pv_b = 'it is a WireGuard tunnel';
	eq('R8: and judged', tick(), 'leak');
}

// ════════════════════════════════════════════════════════════════════════
// R9 — keepalives
// ════════════════════════════════════════════════════════════════════════
{
	for (let v in [ null, 0, '0', -1, 'x' ])
		eq(sprintf('R9: %J over a relay is the default', v), _transport.keepalive(v), '25');
	eq('R9: any other value is kept', [ _transport.keepalive(15), _transport.keepalive('40') ], [ '15', '40' ]);
	for (let v in [ null, '0' ]) {
		connected();
		if (v == null) delete peer().persistent_keepalive; else peer().persistent_keepalive = v;
		UP.pv_a = false;
		tick();
		eq(sprintf('R9: a peer with %J gets it before the tunnel comes up', v), [ peer().persistent_keepalive, UP.pv_a ], [ '25', true ]);
	}
	const P = require('burrow.instance').provider('relayed').provider, real = P.peer;
	P.peer = function(...a) { let r = real(...a); r.peer.persistent_keepalive = 0; return r; };
	reset();
	apply();
	eq('R9: a provider\'s 0 is not taken over a relay', peer().persistent_keepalive, '25');
	reset({ transport: null });
	apply();
	eq('R9: and is over udp', peer().persistent_keepalive, '0');
	P.peer = real;
}

// ════════════════════════════════════════════════════════════════════════
// R10 — nothing is left
// ════════════════════════════════════════════════════════════════════════
const VERBS = [
	[ 'disable', () => _apply.disconnect(cursor(), 'a') ],
	[ 'clear', () => _apply.clear_credentials(cursor(), 'a') ],
	[ 'delete', () => _apply.delete_instance(cursor(), 'a') ],
	[ 'change of account', () => _apply.stop_tunnel_keep_guards(cursor(), 'pv_a') ],
	[ 'IPv6 teardown', () => _apply.tear_down_peer(cursor(), 'pv_a') ],
	[ 'back to udp', () => { delete global.MOCK_UCI.burrow.a.transport; return apply(); } ]
];
{
	for (let v in VERBS) {
		connected();
		v[1]();
		eq('R10 ' + v[0] + ': no process, no service, no record, no route', left(), NOTHING);
		eq('R10 ' + v[0] + ': the tunnel first, then the relay', slice(filter(EV, (e) => !match(e, /route/)), 0, 2), [ 'ifdown pv_a', 'stop pv_a' ]);
		eq('R10 ' + v[0] + ': and nothing starts again', index(EV, 'start pv_a'), -1);
	}
	eq('R10 back to udp: the tunnel is up on the plain peer', [ EV[-1], UP.pv_a, peer().endpoint_host ], [ 'ifup pv_a', true, S1 ]);
	// The failures a relay had go with it.
	for (let v in VERBS) {
		reset();
		HOW = () => ({ exit: 2 });
		apply();
		HOW = null;
		v[1]();
		tick();
		eq('R10 ' + v[0] + ': nor its failures', left()[2], []);
	}
	// Back over UDP after a relay that failed: what is left of that is its
	// history, and dropping it is nothing the tunnel notices.
	for (let other in [ false, true ]) {
		let l = 'R10 back to udp after a failure' + (other ? ', beside another relay' : '') + ': ';
		reset({ fixed_server: 'NL#1', watchdog: '0' });
		if (other) {
			global.MOCK_UCI.burrow.b.enabled = '1';
			global.MOCK_UCI.burrow.b.transport = 'wrapped';
			apply('b');
		}
		HOW = () => ({ exit: 2 });
		apply();
		HOW = null;
		eq(l + 'there is a history', _relay.state('pv_a'), 'idle');
		delete global.MOCK_UCI.burrow.a.transport;
		apply();
		CALLS = [];
		eq(l + 'the ticks leave the tunnel up', [ tick(), EV, tick(), EV, UP.pv_a ], [ 'up', [], 'up', [], true ]);
		eq(l + 'and the history is gone', _relay.state('pv_a'), null);
		if (!other)
			eq(l + 'without a question to procd', CALLS, []);
	}
	// The same when the instance was switched off instead.
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	HOW = null;
	global.MOCK_UCI.burrow.a.enabled = '0';
	eq('R10: the history of one that is off goes without an ifdown', [ tick(), EV, _relay.state('pv_a') ], [ 'inactive', [], null ]);
	// A process procd still has from before, its record lost: it is ended, and
	// the tunnel over UDP is not its own.
	connected({ fixed_server: 'NL#1', watchdog: '0' });
	global.MOCK_UCI.burrow.b.enabled = '1';
	global.MOCK_UCI.burrow.b.transport = 'wrapped';
	apply('b');
	unlink(REC);
	delete global.MOCK_UCI.burrow.a.transport;
	apply();
	UP.pv_a = true;
	eq('R10: a relay nobody remembers goes without the tunnel over UDP', [ tick(), filter(EV, (e) => match(e, /^if/)), keys(PROCD), tick(), UP.pv_a ],
		[ 'up', [], [ 'pv_b' ], 'up', true ]);
	// A verb over UDP whose ifdown is not confirmed, with only the history there.
	for (let v in [ VERBS[0], VERBS[1], VERBS[3] ]) {
		reset({ fixed_server: 'NL#1', watchdog: '0' });
		HOW = () => ({ exit: 2 });
		apply();
		HOW = null;
		delete global.MOCK_UCI.burrow.a.transport;
		apply();
		DOWN = 'asked';
		let r = v[1]();
		eq('R10 ' + v[0] + ' over udp: a history holds nothing up', [ r.error, _relay.state('pv_a') ], [ null, null ]);
	}
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	HOW = null;
	UP.pv_a = true;
	DOWN = 'asked';
	_relay.stop('pv_a', true, null, '127.0.0.1:28460');
	eq('R10: nor does it become a relay to wait for', _relay.state('pv_a'), 'idle');
	// The setting alone was changed.
	connected();
	delete global.MOCK_UCI.burrow.a.transport;
	eq('R10: a setting nobody applied takes both down', [ tick(), slice(EV, 0, 2), left()[1] ], [ 'waiting', [ 'ifdown pv_a', 'stop pv_a' ], [] ]);
	connected();
	global.MOCK_UCI.burrow.a.enabled = '0';
	eq('R10: so does an instance that was switched off in the file', [ tick(), slice(EV, 0, 2), left() ], [ 'inactive', [ 'ifdown pv_a', 'stop pv_a' ], NOTHING ]);
	connected();
	IFUP = false;
	UP.pv_a = false;
	eq('R10: a tunnel that does not come up leaves no relay running', [ tick(), left()[1] ], [ 'waiting', [] ]);
}

// ════════════════════════════════════════════════════════════════════════
// R11 — interrupted
// ════════════════════════════════════════════════════════════════════════
{
	const AT = [ /^ifdown/, /^stop/, /^route del/, /^start/, /^ifup/ ];
	let hit = 0;
	for (let v in [ ...VERBS, [ 'connect', () => apply() ] ])
		for (let at in AT) {
			if (v[0] == 'connect') reset(); else connected();
			DIE = at;
			try { v[1](); } catch (e) { }
			let died = DEAD;
			DEAD = false;
			if (!died) {
				DIE = null;
				continue;
			}
			hit++;
			// What was killed leaves no lock behind.
			let l = sprintf('R11 %s, stopped at %s: ', v[0], at);
			passes(1000);
			tick(1000);
			tick(1000);
			let on = global.MOCK_UCI.burrow.a != null && global.MOCK_UCI.burrow.a.enabled != '0' && peer() != null;
			let relay = on && global.MOCK_UCI.burrow.a.transport != null;
			// An ifup that was never made is the watchdog's over plain UDP,
			// with or without a relay before it.
			if (v[0] == 'back to udp' && match('ifup', at))
				UP.pv_a = true;
			eq(l + 'the ticks leave what is wanted', [ length(keys(PROCD)), !!UP.pv_a, length(left()[0]), length(TABLE) ],
				relay ? [ 1, true, 1, 1 ] : [ 0, on, 0, 0 ]);
			if (!relay)
				eq(l + 'and no record', left()[2], []);
		}
	ok('R11: verbs were interrupted', hit >= 20, hit);

	// A stop that did not succeed.
	connected();
	STUCK = true;
	_apply.disconnect(cursor(), 'a');
	eq('R11: a relay that does not end is still known', [ _relay.state('pv_a'), length(filter(LOG, (l) => match(l, /could not be stopped/))) ], [ 'stopping', 1 ]);
	STUCK = false;
	tick();
	eq('R11: and is stopped by the tick', left(), NOTHING);
	connected();
	STUCK = true;
	delete global.MOCK_UCI.burrow.a.transport;
	apply();
	eq('R11: back on udp the tunnel does not wait for that', UP.pv_a, true);
	EV = [];
	STUCK = false;
	eq('R11: nor is it taken down again for it', [ tick(), index(EV, 'ifdown pv_a'), left() ], [ 'up', -1, NOTHING ]);
	// What looks left over is asked about again under the instance's lock.
	connected();
	let real = _transport.relay_leftovers, n = 0;
	_transport.relay_leftovers = (u) => n++ ? real(u) : [ 'pv_a' ];
	tick();
	_transport.relay_leftovers = real;
	eq('R11: a relay an apply has just started is not taken for a leftover', [ EV, n, length(keys(PROCD)) ], [ [], 2, 1 ]);
	// The record is gone with the memory it was in.
	connected();
	unlink(REC);
	tick();
	eq('R11: a relay without a record is replaced by one with', [ length(left()[0]), UP.pv_a, rec() != null ], [ 1, true, true ]);
	global.MOCK_UCI.burrow.b.enabled = '1';
	global.MOCK_UCI.burrow.b.transport = 'stealth';
	unlink(REC);
	delete global.MOCK_UCI.burrow.a;
	tick();
	eq('R11: and stopped when no instance has it', PROCD.pv_a, null);
}

// ════════════════════════════════════════════════════════════════════════
// R12 — a dry question
// ════════════════════════════════════════════════════════════════════════
{
	let ask = (more) => ({ instance: 'a', interface: 'pv_a', transport: 'stealth', mode: 'proton-tls', server: { host: S1, port: 443 },
		listen: { host: '127.0.0.1', port: PORT }, uplink: 'wan', dry: true, ...(more || {}) });
	let quiet = function(l, setup, want, more) {
		setup();
		passes(0);
		let before = sprintf('%J', [ PROCD, TABLE, readfile(REC) ]);
		EV = [];
		CALLS = [];
		let r = _transport.relay_ready(ask(more));
		eq('R12 ' + l + ': the answer', r.ready, want);
		eq('R12 ' + l + ': and nothing else', [ EV, filter(CALLS, (c) => c != 'list'), sprintf('%J', [ PROCD, TABLE, readfile(REC) ]) == before ], [ [], [], true ]);
	};
	quiet('running', connected, true);
	quiet('running, asked as such', connected, true, { running: true });
	quiet('running, its route gone', () => { connected(); TABLE = []; }, true);
	quiet('an uplink that is down', () => { connected(); WANS.wan.up = false; }, false);
	quiet('another server', connected, true, { server: { host: S2, port: 443 } });
	quiet('another server, asked as running', connected, false, { server: { host: S2, port: 443 }, running: true });
	quiet('not running, could be', reset, true);
	quiet('not running, asked as such', reset, false, { running: true });
	quiet('a port that is taken', () => { reset(); OTHER = [ '0100007F', PORT ]; sockets(); }, false);
	quiet('procd gave up', () => { connected(); HOW = () => ({ exit: 3 }); ended('pv_a', 3); for (let n = 0; n < 5; n++) passes(5000); }, false);
	quiet('in a pause', () => { reset(); HOW = () => ({ exit: 2 }); apply(); HOW = null; }, false);
	quiet('procd starts it again', () => { connected(); ended('pv_a', 1); }, true);
	quiet('procd starts it again, asked as running', () => { connected(); ended('pv_a', 1); }, true, { running: true });
	// A rotation asks dry first.
	reset();
	apply();
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	unlink(BIN);
	EV = [];
	let r = _rotate.rotate(cursor(), 'a');
	eq('R12: a rotation that could not have its relay touches nothing', [ r.skipped, EV, peer().burrow_server_host ], [ true, [], S1 ]);
}

// ════════════════════════════════════════════════════════════════════════
// R13 — processes nobody knows of
// ════════════════════════════════════════════════════════════════════════
{
	const ARGV = [ '/usr/libexec/burrow-relay', '-mode', 'proton-tls', '-listen', '127.0.0.1:28460', '-remote', '198.51.100.9:443', '-device', 'eth1' ];
	for (let s in [ null, 'TERM' ]) {
		reset();
		process(ARGV, {});
		sockets();
		SURVIVES = s;
		let r = apply();
		eq('R13: an orphan ' + (s ? 'that ignores TERM ' : '') + 'is ended before a relay starts',
			[ r.state, filter(EV, (e) => match(e, /^(kill|start|ifup)/)), length(left()[0]) ],
			[ 'success', [ 'kill TERM', ...(s ? [ 'kill KILL' ] : []), 'start pv_a', 'ifup pv_a' ], 1 ]);
	}
	// The relay of another instance and somebody else's program are not ours.
	reset();
	process([ ...slice(ARGV, 0, 4), '127.0.0.1:28461', ...slice(ARGV, 5) ], {});
	process(ARGV, { uid: 1000 });
	for (let p in filter(lsdir(PROC), (n) => n != 'net'))
		unlink(PROC + '/' + p + '/fd/3');
	sockets();
	apply();
	eq('R13: others are left alone', [ index(EV, 'kill TERM'), length(left()[0]) ], [ -1, 3 ]);
}

// ════════════════════════════════════════════════════════════════════════
// R14 — plain UDP
// ════════════════════════════════════════════════════════════════════════
{
	reset({ transport: null });
	let before = sort(lsdir(RUN + '/burrow') || []);
	apply();
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	_rotate.rotate(cursor(), 'a');
	for (let n in [ 1, 2, 3 ])
		tick();
	WANS.wan.up = false; UP.pv_a = false;
	tick();
	delete WANS.wan.up;
	tick();
	_status.status(cursor(), 'a');
	let st = _status.status(cursor(), 'a');
	for (let v in [ 0, 1, 3, 4, 2 ]) {
		VERBS[v][1]();
		tick();
	}
	eq('R14: over udp nothing of a relay is asked, started or written', [ CALLS, left(), exists(st, 'relay') ], [ [], NOTHING, false ]);
	eq('R14: nor said', filter(LOG, (l) => match(l, /relay/)), []);
	eq('R14: nor routed', filter(EV, (e) => match(e, /route|start|stop/)), []);
	// In a process of its own: the module is not even loaded.
	let loaded = function(more) {
		writefile(W + '/loads.uc', "'use strict';\nimport { cursor } from 'uci';\nglobal.MOCK_UCI = " +
			sprintf('%J', { burrow: config({ transport: null }).burrow, network: {}, firewall: {}, dhcp: {} }) + ";\n" +
			"let t = require('burrow.transport'), u = cursor();\n" +
			"require('burrow.rotate');\nt.relay_state('pv_a'); t.relay_leftovers(u); t.has_relay(u, 'pv_a');\n" +
			"t.relay_route('pv_a', '" + S1 + "'); t.relay_tend({ interface: 'pv_a' });\n" + (more || '') +
			"print(length(filter(keys(global.modules || {}), (m) => index(m, 'burrow.relay') == 0)));\n");
		let p = popen(getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + W + '/loads.uc', 'r');
		let out = trim(p.read('all'));
		p.close();
		return out;
	};
	eq('R14: the module is not loaded for it', [ loaded(), loaded("require('burrow.relay');\n") ], [ '0', '1' ]);
}

// ════════════════════════════════════════════════════════════════════════
// R15 — the program
// ════════════════════════════════════════════════════════════════════════
{
	connected();
	let was = pid();
	installed('a newer relay');
	eq('R15: a new program is taken into use, the tunnel down meanwhile', [ tick(), EV[0], EV[-1], pid() != was ], [ 'brought up', 'ifdown pv_a', 'ifup pv_a', true ]);
	was = pid();
	eq('R15: once', [ tick(), EV, pid() == was ], [ 'up', [], true ]);
	unlink(BIN);
	eq('R15: without the program the relay does not run on', [ tick(), slice(EV, 0, 2), left() ], [ 'waiting', [ 'ifdown pv_a', 'stop pv_a' ], NOTHING ]);
	ok('R15: and the package is named', match(waits(), /install the package burrow-relay/), waits());
	installed('back');
	eq('R15: until it is back', tick(), 'brought up');
}

// ════════════════════════════════════════════════════════════════════════
// R16 — the status
// ════════════════════════════════════════════════════════════════════════
{
	let of = () => _status.status(cursor(), 'a').relay;
	connected();
	eq('R16: a relay that runs', of(), { running: true, device: 'eth0', error: null });
	ended('pv_a', 1);
	let st = of();
	eq('R16: one that ended', [ st.running, st.device, !!match(st.error, /ended by itself \(exit code 1\)/) ], [ false, null, true ]);
	passes(6000);
	reset();
	unlink(BIN);
	st = of();
	eq('R16: none, and why', [ st.running, st.device, !!match(st.error, /install the package burrow-relay/) ], [ false, null, true ]);
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	HOW = null;
	st = of();
	eq('R16: the last failure', [ st.running, !!match(st.error, /exit code 2/) ], [ false, true ]);
	tick(31000);
	st = of();
	eq('R16: which stays for a while beside one that runs', [ st.running, st.device, !!match(st.error, /exit code 2/) ], [ true, 'eth0', true ]);

	// After the IPv6 requirement took the peer away, the watchdog may look for
	// a server; it does not for an instance that waits for anything else.
	connected();
	_apply.tear_down_peer(cursor(), 'pv_a');
	tick();
	ok('R16: an instance without a peer is the watchdog\'s', _transport.missing_peer(waits()), waits());
	list([ server('NL#1', S1), server('NL#2', S2) ]);
	eq('R16: and its rotation finds it a server', [ _rotate.rotate(cursor(), 'a').ok, UP.pv_a, length(keys(PROCD)) ], [ true, true, 1 ]);
	unlink(BIN);
	tick();
	ok('R16: one that waits for a relay is not', waits() != '' && !_transport.missing_peer(waits()), waits());
	ok('R16: nor is one that waits for nothing', !_transport.missing_peer(null));
}

// ════════════════════════════════════════════════════════════════════════
// R17 — the removal
// ════════════════════════════════════════════════════════════════════════
{
	const real = [ _routing.activate_network, _routing.activate_firewall ];
	_routing.activate_firewall = () => true;
	connected();
	_routing.activate_network = function() { event('reload'); return true; };
	let r = _apply.uninstall(cursor());
	eq('R17: the relays go after the tunnels', [ r.ok, filter(EV, (e) => !match(e, /route/)), left() ], [ true, [ 'reload', 'stop pv_a' ], NOTHING ]);
	connected();
	_routing.activate_network = () => false;
	r = _apply.uninstall(cursor());
	eq('R17: not while netifd still has them', [ r.ok, length(keys(PROCD)) ], [ false, 1 ]);
	_routing.activate_network = () => true;
	r = _apply.uninstall(cursor());
	eq('R17: but with the retry', [ r.ok, left() ], [ true, NOTHING ]);
	connected();
	STUCK = true;
	r = _apply.uninstall(cursor());
	eq('R17: one that does not end fails the removal', [ r.ok, r.failed ], [ false, [ 'relays' ] ]);
	STUCK = false;
	r = _apply.uninstall(cursor());
	eq('R17: which is retried', [ r.ok, left() ], [ true, NOTHING ]);
	reset({ transport: null });
	unlink(BIN);
	accounts('');
	_apply.uninstall(cursor());
	eq('R17: without the package nobody asks procd', CALLS, []);
	_routing.activate_network = real[0];
	_routing.activate_firewall = real[1];
}

// ════════════════════════════════════════════════════════════════════════
// R18 — the routes are only its own
// ════════════════════════════════════════════════════════════════════════
{
	// Somebody else's, whatever their metric: there before, or come later.
	const THEIRS = [ { dst: 'default', dev: 'eth1', gateway: '203.0.113.1', metric: PORT, proto: 4 },
		{ dst: '203.0.113.0/24', dev: 'eth1', metric: PORT, proto: 3 },
		{ dst: S2, dev: 'eth1', gateway: '203.0.113.1', metric: PORT, proto: 4 },
		// The number of burrow's protocol on what is no route of a relay.
		{ dst: '203.0.113.7', dev: 'eth1', gateway: '203.0.113.1', metric: 100, proto: PROTO },
		{ dst: '203.0.114.0/24', dev: 'eth1', gateway: '203.0.113.1', metric: PORT + 1, proto: PROTO } ];
	let foreign = () => filter(TABLE, (r) => r.dst != S1);
	for (let when in [ 'before', 'after' ]) {
		reset();
		if (when == 'before')
			TABLE = [ ...THEIRS ];
		apply();
		if (when == 'after')
			TABLE = [ ...TABLE, ...THEIRS ];
		eq('R18: routes that were there ' + when + ' it stay at a tick', [ tick(), foreign(), length(TABLE) ], [ 'up', THEIRS, 6 ]);
		WANS.wan.via = '192.0.2.254';
		tick();
		eq('R18: ' + when + ': and when its own changes', [ foreign(), filter(TABLE, (r) => r.dst == S1) ], [ THEIRS, [ { ...OWN, gateway: '192.0.2.254' } ] ]);
		_apply.disconnect(cursor(), 'a');
		eq('R18: ' + when + ': and when it goes', TABLE, THEIRS);
	}

	// The same route made by somebody else is used, and stays theirs.
	const SAME = { ...OWN, proto: 4 };
	reset();
	TABLE = [ SAME ];
	eq('R18: an identical route is used as it is', [ apply().state, TABLE, filter(EV, (e) => match(e, /route/)) ], [ 'success', [ SAME ], [] ]);
	eq('R18: and not claimed', rec().route, null);
	tick();
	_apply.disconnect(cursor(), 'a');
	eq('R18: so it outlives the relay', TABLE, [ SAME ]);
	reset();
	TABLE = [ SAME ];
	apply();
	TABLE = [];
	tick();
	eq('R18: when its owner takes it away burrow makes its own', TABLE, [ OWN ]);
	// Burrow's was taken away and somebody made the same one.
	TABLE = [ SAME ];
	_apply.disconnect(cursor(), 'a');
	eq('R18: one somebody put in the place of burrow\'s is theirs', TABLE, [ SAME ]);

	// A router may have a name for the number.
	connected();
	NAMES[PROTO] = 'somename';
	TABLE = [ ...TABLE, { ...OWN, dst: S2, metric: PORT + 7 } ];
	tick();
	eq('R18: its own are known by the number, whatever that is called', [ EV, TABLE, rec().route != null ], [ [ 'route del ' + S2 + ' eth0' ], [ OWN ], true ]);
	delete NAMES[PROTO];

	// Recorded first.
	reset();
	DIE = /^route add/;
	try { apply(); } catch (e) { }
	DEAD = false;
	eq('R18: what is added is recorded before it is', rec() ? rec().route : null, { dst: S1, gateway: '192.0.2.1', dev: 'eth0', metric: PORT });
	connected();
	eq('R18: and so it stands in the record', rec().route, { dst: S1, gateway: '192.0.2.1', dev: 'eth0', metric: PORT });

	// The record is lost, and whatever it was about with it.
	connected();
	gone(pid());
	PROCD = {};
	unlink(REC);
	_apply.disconnect(cursor(), 'a');
	eq('R18: without the record its route is found all the same', left(), NOTHING);
	reset();
	TABLE = [ { ...OWN, dst: S2, metric: PORT + 7 }, ...THEIRS ];
	apply();
	eq('R18: one left by a relay nobody remembers goes with the next one', filter(TABLE, (r) => index(THEIRS, r) < 0), [ OWN ]);
	reset({ transport: null });
	TABLE = [ { ...OWN, dst: S2, metric: PORT + 7 }, ...THEIRS ];
	eq('R18: or with the package', [ _relay.stop_all(), TABLE ], [ true, THEIRS ]);
	reset({ transport: null });
	unlink(BIN);
	accounts('');
	LISTED = 0;
	eq('R18: a router without anything of a relay is not even asked', [ _relay.stop_all(), LISTED ], [ true, 0 ]);

	// One that does not go stays owed.
	let undeletable = (argv) => index(argv, 'del') >= 0;
	connected();
	NOROUTE = undeletable;
	_apply.disconnect(cursor(), 'a');
	eq('R18: a route that is still there keeps the record', [ TABLE, _relay.state('pv_a'), left()[0], left()[1] ], [ [ OWN ], 'stopping', [], [] ]);
	ok('R18: with the reason', match(_relay.status('pv_a').error || '', /route to .* could not be removed/), _relay.status('pv_a').error);
	tick(); tick();
	eq('R18: and is tried again, with one line', [ TABLE, length(filter(LOG, (l) => match(l, /could not be stopped/))) ], [ [ OWN ], 1 ]);
	NOROUTE = null;
	tick();
	eq('R18: until it is gone', left(), NOTHING);
	connected();
	UP.pv_a = false;
	NOROUTE = undeletable;
	eq('R18: stop says so', _relay.stop('pv_a', true), false);
	NOROUTE = (argv) => index(argv, 'del') >= 0 || index(argv, 'show') >= 0;
	eq('R18: and does not take no answer for gone', _relay.stop('pv_a', true), false);
	NOROUTE = undeletable;
	TABLE = [ { ...OWN, proto: 4 } ];
	eq('R18: somebody else\'s in its place is no reason', [ _relay.stop('pv_a', true), left()[2], TABLE ], [ true, [], [ { ...OWN, proto: 4 } ] ]);
	connected();
	UP.pv_a = false;
	NOROUTE = undeletable;
	TABLE = [];
	eq('R18: nor is one that has gone already', [ _relay.stop('pv_a', true), left() ], [ true, NOTHING ]);
	for (let stray in [ false, true ]) {
		connected();
		if (stray)
			unlink(REC);
		NOROUTE = undeletable;
		eq('R18: the removal waits for ' + (stray ? 'a stray' : 'its route'), [ _relay.stop_all(), TABLE ], [ false, [ OWN ] ]);
		NOROUTE = (argv) => index(argv, 'show') >= 0;
		eq('R18: and does not take no answer for gone', _relay.stop_all(), false);
		NOROUTE = null;
		eq('R18: and passes when it has gone', [ _relay.stop_all(), left() ], [ true, NOTHING ]);
	}
	// One left behind by a change of the gateway is tried again as well.
	connected();
	NOROUTE = undeletable;
	WANS.wan.via = '192.0.2.77';
	tick();
	eq('R18: an old route that does not go is in the way of the new one, which is said', [ TABLE, _relay.status('pv_a').error != null ], [ [ OWN ], true ]);
	NOROUTE = null;
	tick(); tick();
	eq('R18: and both are put right by the ticks', TABLE, [ { ...OWN, gateway: '192.0.2.77' } ]);
	// The same for a route on a device alone.
	const PTP = { dev: 'pppoe-wan', via: '0.0.0.0', proto: 'pppoe' }, ALONE = { ...OWN, dev: 'pppoe-wan', gateway: null };
	let ptp = function() { reset(); WANS = { wan: { ...PTP } }; apply(); };
	ptp();
	eq('R18: a route without a gateway stays as it is', [ tick(), EV, TABLE ], [ 'up', [], [ ALONE ] ]);
	TABLE = [];
	tick();
	eq('R18: is put back', TABLE, [ ALONE ]);
	_apply.disconnect(cursor(), 'a');
	eq('R18: and goes with the relay', left(), NOTHING);
	for (let how in [ [ 'the removal', () => _relay.stop_all() ], [ 'a tick', () => { tick(); tick(); } ] ]) {
		ptp();
		_apply.disconnect(cursor(), 'a');
		// Some relay is known, so a tick looks.
		if (how[0] == 'a tick') {
			global.MOCK_UCI.burrow.b.enabled = '1';
			global.MOCK_UCI.burrow.b.transport = 'wrapped';
			apply('b');
			TABLE = [];
		}
		TABLE = [ ALONE, { ...ALONE, dst: S2, proto: 4 }, { ...ALONE, dst: '203.0.114.0/24' }, { ...ALONE, dst: S2, metric: 100 } ];
		how[1]();
		eq('R18: ' + how[0] + ' takes out one nobody remembers, and no other', filter(TABLE, (r) => r.metric != PORT + 1),
			[ { ...ALONE, dst: S2, proto: 4 }, { ...ALONE, dst: '203.0.114.0/24' }, { ...ALONE, dst: S2, metric: 100 } ]);
	}
	// The WAN is dialled another way: the one route takes the other's place.
	ptp();
	WANS.wan = { dev: 'eth0', via: '192.0.2.1' };
	tick();
	eq('R18: a gateway in place of none', TABLE, [ OWN ]);
	WANS.wan = { ...PTP };
	tick();
	eq('R18: and none in place of a gateway', TABLE, [ ALONE ]);
	// On one device only the gateway tells the two apart.
	WANS.wan = { ...PTP, via: '203.0.113.1' };
	tick();
	eq('R18: on the same device too', TABLE, [ { ...ALONE, gateway: '203.0.113.1' } ]);
	WANS.wan = { ...PTP };
	tick();
	eq('R18: and back', TABLE, [ ALONE ]);
	// It is in the record before it is in the table.
	reset();
	WANS = { wan: { ...PTP } };
	DIE = /^route add/;
	try { apply(); } catch (e) { }
	DEAD = false;
	eq('R18: one without a gateway is recorded before it is added', rec() ? rec().route : null,
		{ dst: S1, gateway: null, dev: 'pppoe-wan', metric: PORT });
	// DS-Lite is such an uplink.
	reset();
	KINDS['ds-wan'] = null;
	WANS = { wan: { dev: 'ds-wan', via: '0.0.0.0', proto: 'dslite' } };
	apply();
	eq('R18: over DS-Lite the server has its route', TABLE, [ { ...ALONE, dev: 'ds-wan' } ]);
	TABLE = [];
	tick();
	eq('R18: and gets it back', TABLE, [ { ...ALONE, dev: 'ds-wan' } ]);
	reset();
	WANS = { wan: { ...PTP } };
	NOROUTE = (argv) => index(argv, 'add') >= 0;
	let tried = [], no = NOROUTE;
	NOROUTE = (argv) => { if (no(argv)) push(tried, argv); return no(argv); };
	apply();
	eq('R18: one that cannot be made is said with its device', _relay.status('pv_a').error,
		'the route to 198.51.100.1 on pppoe-wan could not be made: `ip` failed');
	eq('R18: and tried in one way', tried, [ [ '-4', 'route', 'add', '198.51.100.1/32', 'dev', 'pppoe-wan', 'proto', '113', 'metric', '28460' ] ]);
	ptp();
	UP.pv_a = false;
	NOROUTE = (argv) => index(argv, 'del') >= 0;
	eq('R18: nor is one that cannot be removed forgotten', [ _relay.stop('pv_a', true), TABLE, rec().route.dev,
		length(filter(LOG, (l) => match(l, /its route to 198\.51\.100\.1 on pppoe-wan could not be removed/))) ], [ false, [ ALONE ], 'pppoe-wan', 1 ]);
	NOROUTE = null;
	eq('R18: and goes the next time', [ _relay.stop('pv_a', true), left() ], [ true, NOTHING ]);
	// A server the user routes gets none here either.
	reset(null, { nohostroute: '1' });
	WANS = { wan: { ...PTP } };
	KERNEL.plain = 'pppoe-wan';
	apply();
	eq('R18: the user\'s own routing is left alone', [ arg('-device'), TABLE ], [ 'pppoe-wan', [] ]);
	// Another relay's is not taken for one.
	connected();
	global.MOCK_UCI.burrow.b.enabled = '1';
	global.MOCK_UCI.burrow.b.transport = 'wrapped';
	apply('b');
	tick();
	eq('R18: two relays keep one each', sort(map(TABLE, (r) => r.metric)), [ PORT, PORT + 1 ]);
	_apply.disconnect(cursor(), 'a');
	eq('R18: and one its own when the other stops', map(TABLE, (r) => r.metric), [ PORT + 1 ]);
}

// ════════════════════════════════════════════════════════════════════════
// R19 — a tunnel that does not go down
// ════════════════════════════════════════════════════════════════════════
{
	let stops = () => length(filter(LOG, (l) => match(l, /could not be stopped/)));
	for (let how in [ false, 'asked' ])
		for (let v in [ VERBS[0], VERBS[1], VERBS[2], VERBS[4] ]) {
			let l = sprintf('R19 %s, the ifdown %s: ', v[0], how ? 'answers but the tunnel stays' : 'fails');
			connected();
			let was = pid();
			DOWN = how;
			let r = v[1]();
			eq(l + 'the relay stays under it', [ UP.pv_a, pid() == was, index(EV, 'stop pv_a'), _relay.state('pv_a') ], [ true, true, -1, 'running' ]);
			if (type(r) == 'object')
				ok(l + 'and that is no success', r.ok !== true && match(r.error || '', /pv_a.*(may still be up|did not go down)/), sprintf('%J', r));
			for (let n in [ 1, 2, 3 ]) {
				tick();
				eq(l + 'the tick asks again (' + n + ')', [ index(EV, 'ifdown pv_a') >= 0, UP.pv_a, length(keys(PROCD)) ], [ true, true, 1 ]);
			}
			eq(l + 'with one line for all of it', stops(), 1);
			DOWN = true;
			tick();
			let two = filter(EV, (e) => match(e, /^(ifdown|stop)/));
			eq(l + 'and once it goes down the relay goes after it', [ slice(two, 0, 2), UP.pv_a, left() ], [ [ 'ifdown pv_a', 'stop pv_a' ], false, NOTHING ]);
		}
	// The same without the record: the verb leaves what the tick needs, before
	// the configuration is gone.
	for (let v in [ VERBS[0], VERBS[1], VERBS[2], VERBS[4] ])
		for (let silent in [ false, true ]) {
			let l = sprintf('R19 %s without a record%s: ', v[0], silent ? ', procd silent' : '');
			connected();
			let was = pid();
			unlink(REC);
			DOWN = false;
			SILENT = silent;
			v[1]();
			SILENT = false;
			eq(l + 'the relay stays, and is owed', [ UP.pv_a, pid() == was, _relay.state('pv_a') ], [ true, true, 'running' ]);
			DOWN = true;
			tick();
			eq(l + 'and goes with the tunnel', [ slice(filter(EV, (e) => match(e, /^(ifdown|stop)/)), 0, 2), UP.pv_a, left() ],
				[ [ 'ifdown pv_a', 'stop pv_a' ], false, NOTHING ]);
		}
	// A refused change of account without the record: the instance is still on,
	// and has a relay and a record again.
	connected();
	unlink(REC);
	DOWN = 'asked';
	VERBS[3][1]();
	DOWN = true;
	tick(); tick();
	eq('R19: an instance that stays on after that has a relay with a record again', [ tick(), rec().argv != null, rec().pending, length(left()[0]) ], [ 'up', true, null, 1 ]);
	// A router without the package gets no record.
	connected();
	unlink(REC);
	unlink(BIN);
	accounts('');
	DOWN = false;
	_relay.follow('pv_a', '127.0.0.1:28460');
	eq('R19: without the package nothing is recorded', _relay.state('pv_a'), null);
	// One procd does not know either.
	connected();
	unlink(REC);
	PROCD = {};
	DOWN = false;
	_apply.delete_instance(cursor(), 'a');
	DOWN = true;
	tick();
	eq('R19: a process nobody knows is found by where it listens', left(), NOTHING);
	// A tunnel that is being set up is not down.
	connected();
	UP.pv_a = false;
	PENDING.pv_a = true;
	DOWN = false;
	eq('R19: a tunnel that is pending is not down', [ _relay.quit('pv_a', true), _relay.state('pv_a'), length(keys(PROCD)), length(left()[0]) ], [ false, 'running', 1, 1 ]);
	PENDING.pv_a = false;
	eq('R19: and once it is neither, the relay goes', [ _relay.quit('pv_a', true), left() ], [ true, NOTHING ]);
	// The change of account refuses, with nothing changed.
	for (let how in [ false, 'asked' ]) {
		connected();
		let was = pid(), argv = rec().argv, before = sprintf('%J', net());
		DOWN = how;
		let r = VERBS[3][1]();
		eq('R19: a change of account does not go on over a tunnel that is up', [ r, pid() == was, sprintf('%J', rec().argv) == sprintf('%J', argv), sprintf('%J', net()) == before ],
			[ { ok: false, error: 'pv_a did not go down' + (how ? '' : ' (exit 1)') }, true, true, true ]);
		eq('R19: and the instance runs on', [ tick(), EV, rec().pending ], [ 'up', [], null ]);
		DOWN = true;
		eq('R19: until it is asked for again', [ VERBS[3][1]().ok, left() ], [ true, NOTHING ]);
	}
	// The verbs do over a relay what they do over UDP: a clear and a delete
	// go on, a disable is one.
	connected();
	DOWN = false;
	_apply.disconnect(cursor(), 'a');
	eq('R19: a disable is on the disk all the same', global.MOCK_UCI.burrow.a.enabled, '0');
	connected();
	DOWN = false;
	_apply.clear_credentials(cursor(), 'a');
	eq('R19: a clear removes the key and the peer', [ net().pv_a.private_key, peer() ], [ null, null ]);
	connected();
	DOWN = false;
	_apply.delete_instance(cursor(), 'a');
	eq('R19: a delete removes the instance and its interface', [ global.MOCK_UCI.burrow.a, net().pv_a ], [ null, null ]);
	for (let n in [ 1, 2 ]) {
		reset({ transport: null });
		apply();
		DOWN = false;
		eq('R19: over udp a failed ifdown is to ' + VERBS[n][0] + ' what it was', VERBS[n][1]().ok, true);
	}

	// Back to UDP, and another server: the relay that runs is not replaced
	// under a tunnel that is up.
	connected();
	DOWN = false;
	VERBS[5][1]();
	eq('R19: back to udp, the relay stays under the tunnel that uses it', [ UP.pv_a && length(keys(PROCD)) == 0 ], [ false ]);
	DOWN = true;
	for (let n in [ 1, 2, 3 ])
		tick();
	eq('R19: and goes in the end', [ UP.pv_a, left() ], [ true, NOTHING ]);
	connected();
	let was = pid();
	DOWN = false;
	WANS.wan.dev = 'eth1';
	tick();
	eq('R19: another device: neither is the relay replaced', [ UP.pv_a, pid() == was, index(EV, 'start pv_a') ], [ true, true, -1 ]);
	DOWN = true;
	eq('R19: until the tunnel went down', [ tick(), pid() != was, arg('-device') ], [ 'brought up', true, 'eth1' ]);

	// The device it runs on is the right one again before that.
	connected();
	DOWN = false;
	WANS.wan.dev = 'eth1';
	tick();
	ok('R19: a stop that is owed is in the status', match(_relay.status('pv_a').error || '', /its tunnel is still up/), _relay.status('pv_a').error);
	WANS.wan.dev = 'eth0';
	eq('R19: and not any more once the relay is wanted as it is', [ tick(), _relay.status('pv_a').error, rec().pending ], [ 'up', null, null ]);

	// Down is what netifd says it is.
	connected();
	ABSENT.pv_a = true;
	_apply.delete_instance(cursor(), 'a');
	eq('R19: an interface netifd does not know is down, whatever the ifdown says', left(), NOTHING);
	connected();
	NETIFD = false;
	let r = _apply.disconnect(cursor(), 'a');
	eq('R19: netifd that does not answer says nothing', [ r.ok, _relay.state('pv_a'), length(keys(PROCD)) ], [ null, 'running', 1 ]);
	NETIFD = true;
	tick();
	eq('R19: and is asked again', left(), NOTHING);
	connected();
	writefile(REC, '{ broken');
	global.MOCK_UCI.burrow.a.enabled = '0';
	eq('R19: a record that cannot be read says nothing about the tunnel', [ _relay.state('pv_a'), tick(), slice(EV, 0, 2), left() ],
		[ 'running', 'inactive', [ 'ifdown pv_a', 'stop pv_a' ], NOTHING ]);
	// Nor where it listens: the interface does.
	connected();
	writefile(REC, '{ broken');
	PROCD = {};
	global.MOCK_UCI.burrow.a.enabled = '0';
	tick();
	eq('R19: nor does it hide the process', left(), NOTHING);
	// Down once, only the process is left: the tunnel is not asked for again.
	connected();
	STUCK = true;
	_apply.disconnect(cursor(), 'a');
	tick();
	eq('R19: a tunnel that is down is not taken down again', [ index(EV, 'ifdown pv_a'), stops() ], [ -1, 1 ]);
	eq('R19: what is still owed is in the status', _relay.status('pv_a').error, 'it could not be stopped: it is still there');
}

// ════════════════════════════════════════════════════════════════════════
// R20 — what cannot be told
// ════════════════════════════════════════════════════════════════════════
{
	const ARGV = [ '/usr/libexec/burrow-relay', '-mode', 'proton-tls', '-listen', '127.0.0.1:28460', '-remote', '198.51.100.9:443', '-device', 'eth1' ];
	let there = (p) => lstat(PROC + '/' + p) != null;
	let kills = () => length(filter(EV, (e) => match(e, /^kill/)));
	let uids = (p, n) => writefile(PROC + '/' + p + '/status', replace(readfile(PROC + '/' + p + '/status'), /Uid:[^\n]*/, 'Uid:\t' + join('\t', [ n, n, n, n ])));

	// procd does not answer whether a relay runs: the removal waits for it,
	// and does not for ever.
	connected();
	unlink(REC);
	SILENT = true;
	eq('R20: procd that does not answer is not "nothing there"', [ _relay.stop_all(), length(left()[0]) ], [ false, 1 ]);
	ok('R20: which is said', length(filter(LOG, (l) => match(l, /procd did not answer/))) == 1, sprintf('%J', LOG));
	SILENT = false;
	eq('R20: when it answers the relay goes', [ _relay.stop_all(), left() ], [ true, NOTHING ]);
	for (let with_record in [ false, true ]) {
		let l = 'R20 procd stays silent, ' + (with_record ? 'a' : 'no') + ' record: ';
		connected();
		UP.pv_a = false;
		if (!with_record)
			unlink(REC);
		SILENT = true;
		for (let n in [ 1, 2, 3, 4 ])
			eq(l + 'no attempt passes (' + n + ')', _relay.stop_all(), false);
		eq(l + 'and nothing is ended that procd would start again', [ EV, length(left()[0]) ], [ [], 1 ]);
		SILENT = false;
		eq(l + 'the first that is answered does it', [ _relay.stop_all(), left() ], [ true, NOTHING ]);
	}
	reset({ transport: null });
	unlink(BIN);
	accounts('');
	SILENT = true;
	eq('R20: where nothing of a relay is, procd is not asked and holds nothing up', [ _relay.stop_all(), CALLS ], [ true, [] ]);
	// The program and its user went first, the record says that one ran.
	connected();
	UP.pv_a = false;
	unlink(BIN);
	accounts('');
	SILENT = true;
	eq('R20: a record alone is something of a relay', [ _relay.stop_all(), length(left()[0]) ], [ false, 1 ]);
	SILENT = false;
	eq('R20: and is enough to end it', [ _relay.stop_all(), left() ], [ true, NOTHING ]);

	// A process that may be the relay.
	const MAYBE = [
		[ 'its uids are root\'s', (p) => uids(p, 0) ],
		[ 'its status cannot be read', (p) => unlink(PROC + '/' + p + '/status') ],
		[ 'its start cannot be read', (p) => unlink(PROC + '/' + p + '/stat') ],
		[ 'nobody knows its user', (p) => { unlink(REC); accounts(''); } ]
	];
	for (let m in MAYBE) {
		let l = 'R20 ' + m[0] + ': ';
		connected();
		let p = pid();
		m[1](p);
		PROCD = {};
		let at = MONO, r = _apply.disconnect(cursor(), 'a');
		eq(l + 'it is neither killed nor called gone', [ kills(), there(p), _relay.state('pv_a') ], [ 0, true, 'stopping' ]);
		ok(l + 'and that does not take long', MONO - at <= 2000, MONO - at);
		ok(l + 'the reason is said', match(_relay.status('pv_a').error || '', /could not be stopped: .*may be it/), _relay.status('pv_a').error);
		for (let n in [ 1, 2, 3 ]) {
			at = MONO;
			tick(1000);
			ok(l + 'a tick is as short', MONO - at <= 3000, MONO - at);
		}
		eq(l + 'with one line for all of it', [ length(filter(LOG, (x) => match(x, /could not be stopped/))), kills(), there(p) ], [ 1, 0, true ]);
		gone(p);
		tick();
		eq(l + 'and is over when it has gone', left(), NOTHING);
	}
	// One that is known to be another user's is not it.
	connected();
	uids(pid(), 500);
	PROCD = {};
	_apply.disconnect(cursor(), 'a');
	eq('R20: another user\'s is neither touched nor waited for', [ kills(), left()[2], length(left()[0]) ], [ 0, [], 1 ]);
	// Without the package nothing can have run, whatever procd does not say.
	reset({ transport: null }, { burrow_relay_port: '' + PORT });
	unlink(BIN);
	accounts('');
	SILENT = true;
	_apply.disconnect(cursor(), 'a');
	eq('R20: a router without the package owes nothing', [ CALLS, left(), LOG ], [ [], NOTHING, [] ]);
	// In front of a start it is as much in the way, with no record at all.
	reset();
	let p = process(ARGV, { uid: 0, noport: true });
	eq('R20: no relay is started beside one that cannot be told', [ apply().state, index(EV, 'start pv_a'), kills(), there(p) ], [ 'failure', -1, 0, true ]);
	gone(p);
	eq('R20: only when it is gone', tick(), 'brought up');

	// What is not a relay.
	const NOT = [
		[ 'a shell with the address among its arguments', [ '/bin/sh', '-c', 'sleep 1000', 'ignored', '127.0.0.1:28460' ] ],
		[ 'another program with the same options', [ '/usr/bin/other', ...slice(ARGV, 1) ] ],
		[ 'one that is given the program\'s name', [ '/bin/sh', '/usr/libexec/burrow-relay', '-listen', '127.0.0.1:28460' ] ],
		[ 'the program connecting to that address', [ ARGV[0], '-mode', 'udp2tcp', '-listen', '127.0.0.1:28470', '-remote', '127.0.0.1:28460', '-device', 'lo' ] ]
	];
	for (let n in NOT) {
		reset();
		p = process(n[1], { noport: true });
		apply();
		_apply.disconnect(cursor(), 'a');
		eq('R20: ' + n[0] + ' is no relay of this instance', [ kills(), there(p), left()[2] ], [ 0, true, [] ]);
	}

	// Its pid is somebody else's by the time of the signal.
	connected();
	p = pid();
	PROCD = {};
	const E = require('burrow.engine'), scan = E.scan;
	let looks = 0;
	E.scan = function(...a) {
		if (++looks == 2)
			writefile(PROC + '/' + p + '/stat', replace(readfile(PROC + '/' + p + '/stat'), / [0-9]+ 0\n$/, ' 999999 0\n'));
		return scan(...a);
	};
	UP.pv_a = false;
	DIE = /^kill/;
	let died = false;
	try { _relay.stop('pv_a', true); } catch (e) { }
	E.scan = scan;
	died = DEAD;
	DEAD = false;
	ok('R20: a pid that began anew is looked at again before it is signalled', looks == 4 && died, looks);

	// A process procd does not know, at the removal.
	connected();
	unlink(REC);
	p = pid();
	PROCD = {};
	uids(p, 0);
	for (let n in [ 1, 2, 3 ])
		eq('R20: one that cannot be told fails the removal (' + n + ')', [ _relay.stop_all(), there(p) ], [ false, true ]);
	uids(p, RID);
	eq('R20: one that can be is ended by it', [ _relay.stop_all(), left() ], [ true, NOTHING ]);

	// The user in a group as its only member, and with a number that changed.
	reset();
	accounts(null, 'burrowrelay:x:431:\nnet:x:9:burrowrelay\n');
	let r = apply();
	eq('R20: a user who is the first in a second group is not used', [ r.state, keys(PROCD), !!match(r.error || '', /also in net/) ], [ 'failure', [], true ]);
	connected();
	p = pid();
	PROCD = {};
	accounts('burrowrelay:x:432:431:r:/var:/bin/false\n');
	_apply.disconnect(cursor(), 'a');
	eq('R20: a relay is found by the uid it was started with', [ there(p), left() ], [ false, NOTHING ]);
	// The kernel is asked about the relay's own socket.
	connected();
	tick();
	ok('R20: the route question names the server, the device and the uid', length(ASKED) > 0 && !length(filter(ASKED, (a) => a != S1 + ' eth0 431')), sprintf('%J', ASKED));
}

// ════════════════════════════════════════════════════════════════════════
// R21 — a route that cannot be made
// ════════════════════════════════════════════════════════════════════════
{
	let of = () => _status.status(cursor(), 'a').relay;
	let lines = () => length(filter(LOG, (l) => match(l, /route .*could not be made/)));
	let deny = (argv) => index(argv, 'add') >= 0;
	reset();
	NOROUTE = deny;
	eq('R21: a tunnel comes up without it', [ apply().state, UP.pv_a ], [ 'success', true ]);
	ok('R21: the status says what is missing', match(of().error || '', /the route to 198\.51\.100\.1 via 192\.0\.2\.1 could not be made/) && of().running, sprintf('%J', of()));
	for (let n in [ 1, 2, 3 ])
		eq('R21: the tunnel stays up (' + n + ')', [ tick(), UP.pv_a, length(keys(PROCD)) ], [ 'up', true, 1 ]);
	eq('R21: one line', lines(), 1);
	WANS.wan.via = '192.0.2.254';
	tick(); tick();
	eq('R21: another failure is another line', [ lines(), !!match(of().error || '', /192\.0\.2\.254/) ], [ 2, true ]);
	NOROUTE = null;
	tick();
	eq('R21: once it is there nothing is said any more', [ of(), length(TABLE), lines() ], [ { running: true, device: 'eth0', error: null }, 1, 2 ]);
	let file = readfile(REC);
	tick();
	eq('R21: nor written', readfile(REC) == file, true);
	TABLE = [];
	NOROUTE = deny;
	tick();
	eq('R21: a repair that fails is said too', [ lines(), of().error != null ], [ 3, true ]);
	// Where the metric is somebody else's for the same server.
	reset();
	TABLE = [ { ...OWN, dev: 'eth1', gateway: '203.0.113.1', proto: 4 } ];
	let was = TABLE;
	apply();
	tick();
	eq('R21: another\'s route in its place is not replaced', [ TABLE, UP.pv_a, of().error != null, lines() ], [ was, true, true, 1 ]);
	_apply.disconnect(cursor(), 'a');
	eq('R21: nor removed', TABLE, was);
	// The pause after failures is forgotten; the missing route is not.
	reset();
	HOW = () => ({ exit: 2 });
	apply();
	HOW = null;
	NOROUTE = deny;
	tick(31000);
	tick(400000);
	eq('R21: it outlives the failures before it', [ rec().fails, !!match(of().error || '', /could not be made/) ], [ null, true ]);
}

// ════════════════════════════════════════════════════════════════════════
// R22 — the router's own default route
// ════════════════════════════════════════════════════════════════════════
{
	const FILE = RUN + '/burrow/burrow_default_pv_a.json';
	const WAN = [ wan_default() ], MINE = [ { dst: 'default', dev: 'pv_a', metric: 0, proto: 4 } ];
	let same = (a, b) => sprintf('%J', map(a, (r) => [ r.dev, r.gateway, r.metric, r.proto ])) == sprintf('%J', map(b, (r) => [ r.dev, r.gateway, r.metric, r.proto ]));
	let auto = function(inst, more) {
		reset(inst);
		AUTO = true;
		TABLE = [ ...WAN, ...(more || []) ];
		apply();
		LOG = []; LOOKED = 0; SLEPT = 0;
	};
	let said = () => length(filter(LOG, (l) => match(l, /default route/)));

	// Every way burrow takes it down by itself and leaves it down.
	const WAYS = [
		[ 'the package is gone', () => unlink(BIN) ],
		[ 'the relay is refused', () => accounts('') ],
		[ 'a leak', () => { KERNEL.eth0 = 'pv_b'; KINDS.pv_b = 'it is a WireGuard tunnel'; } ],
		[ 'a setting nobody applied', () => { delete global.MOCK_UCI.burrow.a.transport; } ],
		[ 'switched off in the file', () => { global.MOCK_UCI.burrow.a.enabled = '0'; } ]
	];
	for (let w in WAYS) {
		auto();
		ok('R22 ' + w[0] + ': the tunnel had taken its place', same(defaults(), MINE), sprintf('%J', defaults()));
		w[1]();
		SLEPT = 0;
		tick();
		ok('R22 ' + w[0] + ': the router has its default again', !UP.pv_a && same(defaults(), WAN), sprintf('%J', defaults()));
		eq('R22 ' + w[0] + ': nothing slept for it', SLEPT, 0);
		LOOKED = 0;
		tick();
		eq('R22 ' + w[0] + ': and that was it', [ LOOKED, lstat(FILE) == null, length(defaults()) ], [ 0, true, 1 ]);
	}

	// While the tunnel's own is still there nothing is touched.
	auto();
	unlink(BIN);
	LINGER = true;
	tick();
	ok('R22: not beside the tunnel\'s own', same(defaults(), MINE), sprintf('%J', defaults()));
	TABLE = filter(TABLE, (r) => !is_default(r));
	tick();
	ok('R22: but once that is gone', same(defaults(), WAN), sprintf('%J', defaults()));
	// Nor beside anybody else's, which may go as well.
	auto();
	unlink(BIN);
	LINGER = true;
	tick();
	let foreign = { dst: 'default', dev: 'pv_b', metric: 0, proto: 4 };
	TABLE = [ foreign ];
	tick();
	ok('R22: nor beside another tunnel\'s', same(defaults(), [ foreign ]), sprintf('%J', defaults()));
	foreign.metric = 5;
	tick();
	ok('R22: on another metric neither', same(defaults(), [ foreign ]), sprintf('%J', defaults()));
	TABLE = [];
	tick();
	ok('R22: until that one has gone', same(defaults(), WAN), sprintf('%J', defaults()));

	// Only what netifd still claims.
	for (let how in [ [ 'whose uplink is down', (w) => { w.up = false; } ], [ 'with another gateway now', (w) => { w.via = '192.0.2.77'; } ],
			[ 'that was withdrawn', (w) => { w.noroute = true; } ] ]) {
		auto();
		unlink(BIN);
		how[1](WANS.wan);
		tick(); tick();
		eq('R22: not one ' + how[0], [ defaults(), said() ], [ [], 0 ]);
	}
	auto();
	unlink(BIN);
	LINGER = true;
	tick();
	TABLE = [];
	NOROUTE = (argv) => index(argv, 'add') >= 0 && index(argv, 'default') >= 0;
	tick(); tick(); tick();
	eq('R22: one that cannot be made is said once', [ defaults(), said() ], [ [], 1 ]);
	NOROUTE = null;
	tick();
	ok('R22: and tried again', same(defaults(), WAN), sprintf('%J', defaults()));

	// Up and down again: what is known is from before the first ifup.
	auto();
	installed('another version');
	eq('R22: a relay that is replaced', [ tick(), same(defaults(), MINE) ], [ 'brought up', true ]);
	unlink(BIN);
	tick();
	ok('R22: does not make the tunnel\'s own the router\'s', same(defaults(), WAN), sprintf('%J', defaults()));
	installed('back');
	eq('R22: back up it is the tunnel\'s', [ tick(), same(defaults(), MINE) ], [ 'brought up', true ]);
	unlink(BIN);
	tick();
	ok('R22: and the router\'s after it once more', same(defaults(), WAN), sprintf('%J', defaults()));

	// On another metric both are there, and there is nothing to do.
	reset();
	AUTO = true;
	WANS.wan.metric = 10;
	TABLE = [ { ...WAN[0], metric: 10 } ];
	apply();
	eq('R22: on another metric the WAN\'s stays beside it', length(defaults()), 2);
	unlink(BIN);
	EV = [];
	tick();
	eq('R22: and is all there is', [ map(defaults(), (r) => r.metric), filter(EV, (e) => match(e, /default/)), lstat(FILE) == null ], [ [ 10 ], [], true ]);

	// A disabled one: netifd takes the tunnel down for the verb, the tick does this.
	auto();
	_apply.disconnect(cursor(), 'a');
	tick();
	ok('R22: after Disable the next tick brings it back', same(defaults(), WAN), sprintf('%J', defaults()));

	// A tunnel that ran over UDP before, started by netifd at boot: the WAN's
	// default was gone before burrow brought anything up. What netifd states
	// for the uplink the relay leaves by is what is known then.
	let LINE = /default route of the router is not known/;
	let noted = () => length(filter(LOG, (l) => match(l, LINE)));
	let switched = function(wans, net) {
		reset({ transport: null }, net);
		AUTO = true;
		TABLE = [ ...WAN ];
		apply();
		if (wans)
			wans();
		LOG = [];
		global.MOCK_UCI.burrow.a.transport = 'stealth';
		apply();
		LOOKED = 0;
	};
	let lost = function() { unlink(BIN); tick(); };
	let from = (dev, via) => [ { ...WAN[0], dev: dev, gateway: via } ];
	switched();
	ok('R22: switched from udp, the table had only the tunnel\'s', same(defaults(), MINE), sprintf('%J', defaults()));
	lost();
	ok('R22: and the router has its default all the same', !UP.pv_a && same(defaults(), WAN), sprintf('%J', defaults()));
	switched(() => { WANS.wanb = { dev: 'eth1', via: '203.0.113.1' }; WANS.wan.noroute = true; });
	delete WANS.wan.noroute;
	eq('R22: with two uplinks', arg('-device'), 'eth1');
	lost();
	ok('R22: it is the one the relay left by', same(defaults(), from('eth1', '203.0.113.1')), sprintf('%J', defaults()));
	const ADDR = [ { address: '192.0.2.10', mask: 24 } ];
	for (let gw in [ [ '192.0.2.1', false ], [ '192.0.3.1', true ] ]) {
		switched(() => { WANS.wan.via = gw[0]; WANS.wan.addr = ADDR; WANS.wan.more = { source: '192.0.2.10/32', mtu: 1400 }; });
		let argv = null;
		NOROUTE = (a) => { if (index(a, 'add') >= 0 && index(a, 'default') >= 0) argv = a; return false; };
		lost();
		eq('R22: with what netifd says of it' + (gw[1] ? ', and a gateway that is not in its subnet' : ''), argv,
			[ 'route', 'add', 'default', 'via', gw[0], 'dev', 'eth0', 'proto', 'static', 'mtu', '1400', 'src', '192.0.2.10', ...(gw[1] ? [ 'onlink' ] : []) ]);
	}
	switched(() => { WANS = { 'wan': { dev: 'pppoe-wan', via: '0.0.0.0', proto: 'pppoe' } }; });
	lost();
	ok('R22: and without a gateway where there is none', same(defaults(), [ { dst: 'default', dev: 'pppoe-wan', metric: 0, proto: 4 } ]), sprintf('%J', defaults()));

	// Nothing is made up: an uplink without a default of the main table, one
	// whose default is not netifd's own kind, a server the user routes.
	for (let how in [
		[ 'that has only its subnet', () => { WANS.wan.noroute = true; WANS.wan.addr = [ { address: '198.51.100.7', mask: 24 } ]; } ],
		[ 'that has only other routes', () => { WANS.wan.noroute = true; WANS.wan.beside = [ { target: '198.51.100.0', mask: 24, nexthop: '192.0.2.9', source: '0.0.0.0/0' } ]; } ],
		[ 'whose default is in another table', () => { WANS.wan.addr = [ { address: '198.51.100.7', mask: 24 } ]; WANS.wan.more = { table: 77 }; } ],
		[ 'whose default is of another protocol', () => { WANS.wan.more = { proto: 16 }; } ],
		[ 'nobody chose', null, { nohostroute: '1' } ]
	]) {
		switched(how[1], how[2]);
		eq('R22: an uplink ' + how[0] + ': nothing is kept, and that is said', [ UP.pv_a, noted() ], [ true, 1 ]);
		tick(); tick();
		eq('R22: an uplink ' + how[0] + ': once, and asked no more', [ noted(), LOOKED ], [ 1, 0 ]);
		apply();
		eq('R22: an uplink ' + how[0] + ': nor by the next ifup', filter(LOG, (l) => match(l, LINE)), slice(filter(LOG, (l) => match(l, LINE)), 0, 1));
		lost(); tick();
		eq('R22: an uplink ' + how[0] + ': none is made', defaults(), []);
	}

	// The relay moves to another uplink: what is kept goes with it.
	auto();
	WANS.wanb = { dev: 'eth1', via: '203.0.113.1' };
	WANS.wan.up = false;
	eq('R22: another uplink takes over', [ tick(), arg('-device') ], [ 'brought up', 'eth1' ]);
	lost();
	ok('R22: and its default is the one that comes back', same(defaults(), from('eth1', '203.0.113.1')), sprintf('%J', defaults()));
	// One netifd still claims stays, as it was read from the table, though the
	// server is reached another way now.
	auto();
	WANS.wanb = { dev: 'eth1', via: '203.0.113.1', beside: [ { target: S1, mask: 32, nexthop: '203.0.113.1', source: '0.0.0.0/0' } ] };
	installed('another version');
	eq('R22: a better way to the server is taken when the relay starts anew', [ tick(), arg('-device') ], [ 'brought up', 'eth1' ]);
	lost();
	ok('R22: one that is still claimed stays the one', same(defaults(), WAN), sprintf('%J', defaults()));

	// The file went missing under a relay that runs.
	auto();
	unlink(FILE);
	eq('R22: a tick makes it again', [ tick(), LOOKED, lstat(FILE) != null, EV ], [ 'up', 1, true, [] ]);
	tick();
	eq('R22: once', LOOKED, 1);
	lost();
	ok('R22: and it serves', same(defaults(), WAN), sprintf('%J', defaults()));

	// Two instances with automatic routing: the second finds the first one's
	// default in the table, which is not the router's.
	const FILE_B = RUN + '/burrow/burrow_default_pv_b.json';
	let second = function(transport) {
		global.MOCK_UCI.burrow.b.enabled = '1';
		if (transport != null)
			global.MOCK_UCI.burrow.b.transport = transport;
		return apply('b').state;
	};
	for (let first in [ [ 'over a relay', null ], [ 'over udp', { transport: null } ] ]) {
		auto(first[1]);
		eq('R22: a second instance beside one ' + first[0], [ second('stealth'), map(defaults(), (r) => r.dev), noted() ], [ 'success', [ 'pv_b' ], 0 ]);
		eq('R22: ' + first[0] + ': the first is deleted', _apply.delete_instance(cursor(), 'a').ok, true);
		eq('R22: ' + first[0] + ': with what was kept for it, and nobody else\'s', [ lstat(FILE) == null, lstat(FILE_B) != null ], [ true, true ]);
		ok('R22: ' + first[0] + ': the second\'s default stays', same(defaults(), [ { ...MINE[0], dev: 'pv_b' } ]), sprintf('%J', defaults()));
		lost();
		ok('R22: ' + first[0] + ': when the second is lost too, the router has its default', !UP.pv_b && same(defaults(), WAN), sprintf('%J', defaults()));
	}
	// The other way round, and with both there.
	auto();
	second('stealth');
	_apply.delete_instance(cursor(), 'b');
	eq('R22: the second is deleted', [ lstat(FILE) != null, lstat(FILE_B) == null ], [ true, true ]);
	lost();
	ok('R22: and the first serves', same(defaults(), WAN), sprintf('%J', defaults()));
	auto();
	second('stealth');
	lost(); tick();
	ok('R22: both lost at once', same(defaults(), WAN), sprintf('%J', defaults()));
	eq('R22: leave nothing', [ lstat(FILE), lstat(FILE_B) ], [ null, null ]);
	// Where the router's is on another metric it is there beside a tunnel's, and
	// that tunnel's is not taken for a part of it.
	reset();
	AUTO = true;
	WANS.wan.metric = 10;
	TABLE = [ { ...WAN[0], metric: 10 } ];
	apply();
	apply();
	second('stealth');
	eq('R22: no tunnel\'s default is kept as the router\'s', map([ FILE, FILE_B ], (f) => map(json(readfile(f)).routes, (r) => r.dev)), [ [ 'eth0' ], [] ]);
	// One that is nobody's here is the router's, whichever uplink the relay takes.
	reset();
	AUTO = true;
	TABLE = [ ...WAN ];
	WANS.wanb = { dev: 'eth1', via: '203.0.113.1', beside: [ { target: S1, mask: 32, nexthop: '203.0.113.1', source: '0.0.0.0/0' } ] };
	apply();
	eq('R22: a relay by the other uplink', arg('-device'), 'eth1');
	lost();
	ok('R22: does not change which default the router had', same(defaults(), WAN), sprintf('%J', defaults()));

	// Another default arrives while netifd is asked: none is added beside it.
	// A table that cannot be read by then is no empty one.
	const LATE = { dst: 'default', dev: 'eth1', gateway: '203.0.113.1', metric: 10, proto: 4 };
	for (let how in [ [ 'one that arrives meanwhile', () => { TABLE = [ ...TABLE, LATE ]; }, [ LATE ] ],
			[ 'a table that cannot be read', () => { NOROUTE = (argv) => index(argv, 'show') >= 0; }, [] ] ]) {
		auto();
		unlink(BIN);
		LINGER = true;
		tick();
		TABLE = filter(TABLE, (r) => !is_default(r));
		let dump = _routing.netifd_dump;
		_routing.netifd_dump = function() {
			let data = dump();
			how[1]();
			return data;
		};
		_apply.return_wan_default('pv_a');
		_routing.netifd_dump = dump;
		ok('R22: ' + how[0] + ' keeps it from being added', same(defaults(), how[2]), sprintf('%J', defaults()));
		NOROUTE = null;
		TABLE = filter(TABLE, (r) => !is_default(r));
		tick();
		ok('R22: ' + how[0] + ': the next tick does it', same(defaults(), WAN), sprintf('%J', defaults()));
	}

	// What is up costs no question, and over UDP nothing is kept.
	auto();
	tick(); tick();
	eq('R22: a tunnel that is up is asked nothing', LOOKED, 0);
	delete global.MOCK_UCI.burrow.a.transport;
	apply();
	eq('R22: over UDP there is no such record', lstat(FILE), null);
	auto({ transport: null });
	LOOKED = 0;
	tick();
	UP.pv_a = false;
	tick();
	eq('R22: and no such question', [ lstat(FILE), LOOKED ], [ null, 0 ]);
}

// ════════════════════════════════════════════════════════════════════════
// R23 — what may leave the tunnel is settled before it is up
// ════════════════════════════════════════════════════════════════════════
{
	const _source = require('burrow.source');
	const N = loadfile(HERE + '/helpers/source-nft.uc')();
	// `between` is what was asked of nft from a reload to the ifup after it.
	let real = { ..._source.io }, live = {}, takes = true, between = null;
	// Each activation, and whether what the interface has and is to have may
	// leave it then. The reload gives it what is configured.
	let guarded = function(what) {
		let own = N.own('pv_a'), c = net().pv_a;
		let all = [ ...((UP.pv_a && live.pv_a) || []), ...map((c && c.addresses) || [], (a) => split(a, '/')[0]) ];
		event(what + (!length(all) ? '' : (own == null) ? ' OPEN' : length(filter(all, (a) => index(own, a) < 0)) ? ' REFUSING' : ''));
	};
	_source.io.nft = function(args) {
		let had = N.table, r = N.nft(args);
		if (had != null && N.table == null)
			event('source gone');
		return r;
	};
	_source.io.present = (dev) => UP[dev] === true;
	_source.io.addresses = (dev) => live[dev] || [];
	let merged = _cmn.run_merged;
	WATCH = function(argv) {
		if (argv[0] == 'ubus' && argv[-1] == 'reload') {
			guarded('network');
			N.calls = [];
		}
		if (argv[0] == 'ifup') {
			between ??= N.calls;
			guarded('up');
		}
		if (argv[0] == 'ubus' && argv[-1] == 'reload' && !takes)
			return { code: 1, stdout: '' };
		return null;
	};
	_cmn.run_merged = function(argv) {
		if (argv[-1] == 'reload')
			guarded('firewall');
		return merged(argv);
	};
	let zone = function() {
		global.MOCK_UCI.firewall ??= {};
		global.MOCK_UCI.firewall.zv = { '.type': 'zone', '.name': 'zv', name: 'pv_a', network: [ 'pv_a' ], masq: '1' };
		N.table = null;
		live = {};
	};
	let acts = () => filter(EV, (e) => match(e, /^(network|firewall|up|source|ifdown)/));
	let bad = () => filter(EV, (e) => match(e, /(OPEN|REFUSING)$/));
	for (let t in [ 'wrapped', null ]) {
		let over = t ? 'a relay' : 'UDP';
		reset({ transport: t });
		zone();
		between = null;
		eq('R23: over ' + over + ' it connects', apply().state, 'success');
		eq('R23: over ' + over + ' the ifup does not wait after a reload', between, []);
		eq('R23: over ' + over + ' the rules are there before each activation', [ index(acts(), 'network') >= 0, index(acts(), 'up') >= 0, bad() ],
			[ true, true, [] ]);
		eq('R23: over ' + over + ' with its address', N.own('pv_a'), [ '10.64.1.2' ]);
		N.table = null;
		EV = [];
		_apply.bring_up('pv_a', cursor());
		eq('R23: over ' + over + ' before an ifup alone, too', acts(), [ 'up' ]);
		N.table = null;
		tick();
		eq('R23: over ' + over + ' the tick puts them back', N.own('pv_a'), [ '10.64.1.2' ]);
		list([ server('NL#1', S1), server('NL#2', S2) ]);
		N.table = null;
		EV = [];
		between = null;
		_rotate.rotate(cursor(), 'a');
		eq('R23: over ' + over + ' nor in a rotation', between, []);
		eq('R23: over ' + over + ' a rotation has them first, too', [ index(acts(), 'up') >= 0, bad() ], [ true, [] ]);

		// Another registration, another address.
		live.pv_a = [ '10.64.1.2' ];
		_registration.record('a', 'relayed', { public_key: KEY, addresses: [ '10.64.9.9/32' ], id: 'dev-a', expires_at: time() + 86400 },
			KEY, null, null, 'relayed1');
		EV = [];
		apply();
		eq('R23: over ' + over + ' with another address neither is refused', [ net().pv_a.addresses, index(acts(), 'up') >= 0, bad() ],
			[ [ '10.64.9.9/32' ], true, [] ]);
		live.pv_a = [ '10.64.9.9' ];
		tick();
		eq('R23: over ' + over + ' and then the old one is', N.own('pv_a'), [ '10.64.9.9' ]);

		// A table that does not load keeps nothing down.
		reset({ transport: t });
		zone();
		N.fail = (args) => args[0] == '-f';
		eq('R23: over ' + over + ' without them it connects as before', [ apply().state, UP.pv_a, length(filter(LOG, (l) => match(l, /source addresses/))) ],
			[ 'success', true, 1 ]);
		N.fail = () => false;
		tick();
		eq('R23: over ' + over + ' and the tick loads them', N.own('pv_a'), [ '10.64.1.2' ]);
	}

	// Its removal: they stay until the tunnel is down, though the zone burrow
	// made goes first.
	let own = function(t) { reset({ auto_routing: '1', transport: t }); N.table = null; live = {}; apply(); EV = []; };
	own(null);
	eq('R23: a zone of burrow\'s own is guarded', N.own('pv_a'), [ '10.64.1.2' ]);
	_apply.delete_instance(cursor(), 'a', 0);
	eq('R23: a deletion takes them out after the tunnel', filter(acts(), (e) => match(e, /^(source|ifdown)|OPEN/)), [ 'ifdown pv_a', 'source gone' ]);
	for (let t in [ 'wrapped', null ])
		for (let d in [ false, 'asked' ]) {
			own(t);
			DOWN = d;
			_apply.delete_instance(cursor(), 'a', 0);
			eq(sprintf('R23: a tunnel that stays up after its deletion keeps them (%s, %J)', t || 'udp', d), [ UP.pv_a, N.own('pv_a') ],
				[ true, [ '10.64.1.2' ] ]);
			DOWN = true;
			UP = {};
			tick();
			eq(sprintf('R23: until it is gone (%s, %J)', t || 'udp', d), N.own('pv_a'), null);
		}

	// The removal of the package.
	own(null);
	takes = false;
	eq('R23: a removal netifd does not take keeps them', [ _apply.uninstall(cursor()).ok, UP.pv_a, N.own('pv_a') ], [ false, true, [ '10.64.1.2' ] ]);
	takes = true;
	let sleeps = 0;
	_source.io.sleep = () => { sleeps++; };
	eq('R23: one that leaves the tunnel up too, and is no removal', [ _apply.uninstall(cursor()).ok, UP.pv_a, N.own('pv_a'), sleeps > 0 ],
		[ false, true, [ '10.64.1.2' ], true ]);
	_source.io.sleep = () => { UP = {}; };
	eq('R23: with the tunnel they go', [ _apply.uninstall(cursor()).ok, N.table ], [ true, null ]);

	// Routes that move into a tunnel that is up.
	reset({ auto_routing: '0' });
	N.table = null;
	apply();
	EV = [];
	global.MOCK_UCI.burrow.a.auto_routing = '1';
	apply();
	eq('R23: a tunnel that is to take the traffic has them first', [ index(acts(), 'firewall') >= 0, bad() ], [ true, [] ]);
	N.table.sets.left4 = [ '198.51.100.77' ];
	let said = [];
	_source.io.forget = function(a) { push(said, a); return true; };
	tick();
	eq('R23: the tick has flows that were refused begin anew', said, [ '198.51.100.77' ]);
	for (let k in real)
		_source.io[k] = real[k];
	WATCH = null;
	_cmn.run_merged = merged;
}

// Nothing of the last row is left for the next file: the run directory is shared.
reset();
system('rm -rf ' + W + ' ' + CDIR);
printf('\n%s\n', fails ? sprintf('%d RELAY TEST(S) FAILED', fails) : 'ALL RELAY TESTS PASSED');
exit(fails ? 1 : 0);
