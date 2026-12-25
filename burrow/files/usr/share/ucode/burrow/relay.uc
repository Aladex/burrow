// SPDX-License-Identifier: MIT
// The relays of WireGuard instances over a transport other than plain UDP
// (burrow.transport): how the program of the package burrow-relay is run, who
// it runs as, which device it leaves by, and how it is stopped.
//
//   burrow-relay -mode M -listen 127.0.0.1:PORT -remote SERVER:PORT -device DEV
//
// procd supervises them in a service of their own, one instance per interface.
// Only an enabled instance whose tunnel is up or about to come up has one:
// ready() starts it in front of the ifup, and whoever takes the tunnel down
// stops it after the ifdown.
//
// ── The record ───────────────────────────────────────────────────────────
// PRIVATE_DIR/burrow_relay_<iface>.json, on tmpfs. It is written before procd
// is asked to start anything and goes only once the process and its route are
// confirmed gone, so whatever is interrupted in between is found by the next
// tick:
//   argv, uid, bin   what was started, as whom, and from which file
//   started          when (monotonic, ms)
//   route            the host route made for it: { dst, gateway, dev, metric }
//   route_error      why that one could not be made, in words
//   stopping         the tunnel is confirmed down, only the process or the route
//                    is left
//   lost, listen     instead of argv when the record was lost: something may
//                    run, and where it listens
//   pending          why it could not be stopped yet, in words
//   fails, until, error, key   the failures so far, when it may be tried
//                    again, the last one in words, and what they are about
// Without argv it is only the history of the failures. No record, no question:
// a router whose instances all run over UDP never asks procd anything here.
//
// ── The device ───────────────────────────────────────────────────────────
// The relay binds its connection to the device it is given (SO_BINDTODEVICE).
// The kernel then uses only routes through that device, so neither a default
// route of a tunnel in the main table nor another WAN can take the connection.
// With no such route it treats the server as a neighbour on that link, which
// on Ethernet reaches nobody: that is what is left of the WAN's default when a
// tunnel's own replaced it. So the uplink's gateway gets a host route for the
// server, as netifd makes one for a peer over UDP. An uplink without a gateway
// (PPPoE, DS-Lite) gets it on the device alone, as from netifd. The server is
// reached there without it too, but the kernel keeps what it learns of the
// path's MTU with the route it finds, and with none it learns nothing
// (net/ipv4/route.c __ip_rt_update_pmtu): one segment too long for the path
// then holds up the connection for good. Its metric is the relay's
// port, which no other instance has, and leaves netifd's own (metric 0) in
// front of it; whose a route is, a metric does not say. What burrow adds is
// in the record before it is added, and only that is deleted, by all of it
// and by the number burrow gives as its protocol. That number also finds the
// route when the record is lost: the kernel does not interpret numbers above
// 'static' (rtnetlink(7)), neither its list nor iproute2's has this one, and
// netifd makes and deletes its own as 'static'.
//
// CommonJS return, like the other core modules.

'use strict';

import { lstat, lsdir, readfile, readlink, stat, unlink } from 'fs';
const _common = require('burrow.common');
const _routing = require('burrow.routing');
const E = require('burrow.engine');

const BIN = '/usr/libexec/burrow-relay';
const PACKAGE = 'burrow-relay';
const USER = 'burrowrelay';
const SERVICE = 'burrow-relays';
// procd parses respawn as strings: threshold, timeout, retry. A relay that
// ends within the threshold more than `retry` times in a row is given up.
const RESPAWN = [ '60', '5', '3' ];
const TERM_TIMEOUT = 5;
const UBUS_TIMEOUT_S = '5';
// How long a relay gets to be there, and to be gone (procd's TERM, its KILL
// after term_timeout, and a margin), in ms.
const START_WAIT_MS = 5000;
const STOP_WAIT_MS = TERM_TIMEOUT * 1000 + 3000;
const STEP_MS = 100;
const UNSURE_WAIT_MS = 1000;
const LOCK_WAIT_MS = 5000;
// The pause after a failure, doubled by each further one.
const PAUSE_BASE_S = 30, PAUSE_MAX_S = 900;
// A relay that ran this long is a good one: its failures are forgotten.
const SETTLED_MS = 300000;
// The protocol number of the host routes.
const PROTO = 113;
const LOCK = _common.RUN_DIR + '/burrow_relay.lock';
const RECORD_RE = /^burrow_relay_([A-Za-z0-9_]{1,15})\.json$/;

function root() {
	return getenv('BURROW_TEST_ROOT') || '';
}
function proc_root() {
	return getenv('BURROW_PROC_ROOT') || '/proc';
}
function ubus(method, arg) {
	return _common.run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'service', method, sprintf('%J', arg) ]);
}

// What a test may replace.
const io = {
	// procd's instances of the service by name ({ running, pid, command,
	// respawn, exit_code }), empty when there is none, null when procd could
	// not be asked.
	list: function() {
		let r = ubus('list', { name: SERVICE });
		if (r.code != 0)
			return null;
		let v;
		try { v = json(r.stdout || '{}'); } catch (e) { return null; }
		if (type(v) != 'object')
			return null;
		let l = (v[SERVICE] != null) ? v[SERVICE].instances : {};
		return (l == null) ? {} : (type(l) == 'object') ? l : null;
	},
	// Adds instances to the service, the others left alone. Bool.
	add: function(instances) {
		return ubus('add', { name: SERVICE, instances: instances }).code == 0;
	},
	// Removes one instance, or the service for null. Bool.
	del: function(iface) {
		return ubus('delete', (iface != null) ? { name: SERVICE, instance: iface } : { name: SERVICE }).code == 0;
	},
	mono_ms: function() {
		let c = clock(true);
		return c[0] * 1000 + int(c[1] / 1000000);
	},
	sleep: function(ms) { sleep(ms); },
	kill: function(pid, sig) {
		return _common.run([ 'kill', '-s', sig, '' + pid ]).code == 0;
	},
	ifdown: function(iface) {
		return _common.bounded([ 'ifdown', iface ], _common.run).code == 0;
	}
};
const watch = { now: () => io.mono_ms(), sleep: (ms) => io.sleep(ms) };

// ── The record ───────────────────────────────────────────────────────────

function record_path(iface) {
	return _common.PRIVATE_DIR + '/burrow_relay_' + iface + '.json';
}

function read_record(iface) {
	let raw = _common.validate_interface(iface) ? _common.read_own(record_path(iface)) : null;
	try {
		let r = (raw != null) ? json(raw) : null;
		return (type(r) == 'object') ? r : null;
	} catch (e) {
		// What is not readable may stand for a process, and for a tunnel over
		// it: both are taken down.
		return { lost: true };
	}
}

function write_record(iface, rec) {
	return _common.atomic_write(record_path(iface), sprintf('%J', rec));
}

function drop_record(iface) {
	unlink(record_path(iface));
}

// The interfaces that have a record.
function recorded() {
	return map(filter(map(lsdir(_common.PRIVATE_DIR) || [], (n) => match(n, RECORD_RE)), (m) => m != null), (m) => m[1]);
}

// The history of failures in `rec` alone, or null when there is none.
function history(rec) {
	return (rec != null && rec.fails > 0) ? { fails: rec.fails, until: rec.until, error: rec.error, key: rec.key } : null;
}

// What the record of `iface` stands for: null (nothing), 'running' (a process
// may be there), 'stopping' (one that is on its way out, its tunnel down), or
// 'idle' (only the history of failures).
function state(iface) {
	let rec = read_record(iface);
	return (rec == null) ? null : rec.stopping ? 'stopping' : (rec.argv != null || rec.lost) ? 'running' : 'idle';
}

// ── What is run ──────────────────────────────────────────────────────────

function argv_of(ask, dev) {
	return [ BIN, '-mode', ask.mode, '-listen', ask.listen.host + ':' + ask.listen.port,
		'-remote', ask.server.host + ':' + ask.server.port, '-device', dev ];
}

// The value of option `name` in a relay's command line, or null.
function option(argv, name) {
	let i = (type(argv) == 'array') ? index(argv, name) : -1;
	return (i >= 0 && type(argv[i + 1]) == 'string') ? argv[i + 1] : null;
}
function listen_of(argv) {
	return option(argv, '-listen');
}
function port_of(listen) {
	return (listen != null) ? int(split(listen, ':')[1]) : null;
}

function same(a, b) {
	return E.canonical(a) == E.canonical(b);
}

// The groups beside its primary one that list `user` as a member.
function other_groups(user, gid) {
	let out = [];
	for (let line in split(readfile(root() + '/etc/group') || '', '\n')) {
		let f = split(line, ':');
		if (length(f) >= 4 && f[2] != '' + gid && index(split(f[3], ','), user) >= 0)
			push(out, f[0]);
	}
	return out;
}

// Whether the package burrow-relay is on this router, or something of it.
function installed() {
	return E.account(USER) != null || lstat(root() + BIN) != null;
}

// Whether a relay may run on this router at all: { uid, gid, bin }, or { why }.
function may_run() {
	let bin = E.binary_id(root() + BIN);
	if (bin == null)
		return { why: sprintf('the relay is not installed on this router: install the package %s', PACKAGE) };
	let a = E.account(USER);
	if (a == null)
		return { why: sprintf('the user %s the relay runs as does not exist: install the package %s again', USER, PACKAGE) };
	let groups = other_groups(USER, a.gid);
	if (a.uid == 0 || a.gid == 0 || E.group_gid(USER) !== a.gid || length(groups))
		return { why: sprintf('the user %s is not the one the package %s makes (uid %d, gid %d%s), so no relay is started as it',
			USER, PACKAGE, a.uid, a.gid, length(groups) ? ', also in ' + join(', ', groups) : '') };
	return { uid: a.uid, gid: a.gid, bin: bin };
}

// The device the relay of `ask` has to leave by: { dev, via, routed }, `via` the
// uplink's gateway to the server or null, or { why }. `routed` says that a route
// of the uplink's leads there, so that burrow adds the server's: not for a
// server in its own subnet, which has the kernel's. With an uplink it is that
// one's. When the user routes the endpoint it is the one of the kernel's route
// to the server, asked for the relay's user `uid`; while the tunnel is up that
// route may lead into the tunnel itself, or be gone for a moment, and then the
// device the relay in `rec` runs on stays.
function device_of(ask, uid, rec) {
	let dev = null, via = null, routed = false, server = ask.server.host;
	if (ask.uplink != null) {
		let data = ask.data || _routing.netifd_dump();
		if (data == null)
			return { why: 'netifd did not answer' };
		let ifc = filter(data.interface, (i) => i.interface == ask.uplink)[0];
		dev = (ifc && ifc.up) ? _common.validate_device(ifc.l3_device) : null;
		if (dev == null)
			return { why: 'the uplink ' + ask.uplink + ' has no device' };
		let hit = require('burrow.underlay').coverage(ifc, _common.ip_words(server));
		via = hit ? hit.via : null;
		routed = hit != null && !hit.addr;
	} else {
		let r = _routing.route_from(server, null, uid);
		if (r != null && r.dev != ask.interface)
			dev = _common.validate_device(r.dev);
		else if (rec != null)
			dev = option(rec.argv, '-device');
		if (dev == null)
			return { why: (r == null) ? 'the router has no route to ' + server
				: 'the route to ' + server + ' leads into the tunnel itself' };
	}
	let why = (dev == 'lo') ? 'it is the loopback' : _routing.stack_refusal(dev);
	return (why != null) ? { why: sprintf('the relay may not leave by %s: %s', dev, why) } : { dev: dev, via: via, routed: routed };
}

// ── What runs ────────────────────────────────────────────────────────────

// The sockets of /proc/net/udp that hold `port` for the loopback: [ inode ].
// The address is written in the machine's byte order.
function port_inodes(port) {
	let out = [], want = sprintf('%04X', port);
	for (let line in split(readfile(proc_root() + '/net/udp') || '', '\n')) {
		let f = split(trim(line), /[ \t]+/);
		let at = split(f[1] || '', ':');
		if (length(f) > 9 && at[1] == want && index([ '0100007F', '7F000001', '00000000' ], at[0]) >= 0)
			push(out, f[9]);
	}
	return out;
}

function holds_port(pid, port) {
	let d = proc_root() + '/' + pid + '/fd';
	let inodes = map(port_inodes(port), (i) => 'socket:[' + i + ']');
	if (length(inodes))
		for (let n in (lsdir(d) || []))
			if (index(inodes, readlink(d + '/' + n)) >= 0)
				return true;
	return false;
}

// Why process `pid` may not be a relay's, or null: it runs as the relay's user
// `who`, without a capability, and in no group but its own.
function identity_why(pid, who) {
	let why = E.post_start(pid, who);
	if (why != null)
		return why;
	let m = match(readfile(proc_root() + '/' + pid + '/status') || '', /(^|\n)Groups:([ \t0-9]*)(\n|$)/);
	for (let g in split(trim(m ? m[2] : '?'), /[ \t]+/))
		if (g != '' && g != '' + who.gid)
			return 'process ' + pid + ' is in a group (' + g + ') that is not the relay\'s';
	return null;
}

// What procd's instance `i` is to the relay `argv` of `who` that `rec` says
// was started: { state, why }, state one of
//   'ready'       it runs, is what was asked for and holds its port
//   'starting'    it runs and is not there yet
//   'restarting'  it ended and procd starts it again
//   'ended'       it ended and procd does not
//   'gone'        there is none
//   'other'       another one is there than the one asked for
//   'unfit'       it runs as somebody else than it must
function look(i, argv, who, rec) {
	if (i == null)
		return { state: 'gone', why: 'its relay is not running' };
	if (!same(i.command, argv))
		return { state: 'other', why: 'its relay has to run with other parameters now' };
	if (rec == null || !same(rec.bin, who.bin))
		return { state: 'other', why: 'the relay program on this router is not the one its relay was started from' };
	if (i.running !== true)
		return { state: (i.respawn != null) ? 'restarting' : 'ended', why: (i.exit_code == 127)
			? 'the relay program cannot run on this router; the package may be for another architecture'
			: sprintf('the relay ended by itself (exit code %s); the system log says why', i.exit_code ?? 'unknown') };
	let w = E.exec_wait(i.pid, argv, watch);
	if (w.why != null)
		return { state: w.unfinished ? 'starting' : 'other', why: 'the relay did not start in time' };
	let why = identity_why(i.pid, who);
	if (why != null)
		return { state: (lstat(proc_root() + '/' + i.pid) == null) ? 'starting' : 'unfit',
			// Without the pid: the same reason twice is one line in the log.
			why: 'the relay does not run as the user it must: ' + replace(why, 'process ' + i.pid, 'it') };
	let port = port_of(listen_of(argv));
	return holds_port(i.pid, port) ? { state: 'ready' }
		: { state: 'starting', why: 'the relay does not hold its port ' + port };
}

// look(), again while it says one of the states in `wait`, for START_WAIT_MS at
// most. 'unknown' when procd did not answer.
function settle(iface, argv, who, rec, wait) {
	let end = io.mono_ms() + START_WAIT_MS;
	for (;;) {
		let l = io.list();
		let h = (l == null) ? { state: 'unknown', why: 'procd did not answer' } : look(l[iface], argv, who, rec);
		if (index(wait, h.state) < 0 || io.mono_ms() >= end)
			return h;
		io.sleep(STEP_MS);
	}
}

// One change of the service at a time: the last instance takes the service
// with it, which must not take one that was just added. { ok } or what `fn`
// answers.
function with_service(fn) {
	let end = io.mono_ms() + LOCK_WAIT_MS, lock;
	while (!(lock = _common.acquire_owned_lock(LOCK))) {
		if (io.mono_ms() >= end || _common.lock_refused() != null)
			return false;
		io.sleep(STEP_MS);
	}
	let r = false;
	try {
		r = fn();
	} catch (e) {
		_common.log('changing the relays failed: ' + e);
	}
	_common.release_owned_lock(lock);
	return r;
}

// ── The host route ───────────────────────────────────────────────────────

// How the route `r` leads to its server, for a message.
function way(r) {
	return r.dst + ((r.gateway != null) ? ' via ' + r.gateway : ' on ' + r.dev);
}

// Whether `r` and `want` are the same route, whoever made them.
function same_route(r, want) {
	return r != null && want != null && r.dst == want.dst && r.gateway == want.gateway && r.dev == want.dev && r.metric === want.metric;
}

// Remove the route `r` burrow made. True once that very route is not there: gone
// already or somebody else's in its place is as good.
function route_gone(r) {
	_routing.route_delete(r, PROTO);
	let all = _routing.main_routes();
	return all != null && !length(filter(all, (n) => n.proto == PROTO && same_route(n, r)));
}

// Take out the routes in `all` (burrow.routing main_routes) that were made for
// a relay nobody remembers: of burrow's protocol, to one address, with a
// relay's port for the metric, and in no record. A record names its route before
// the route is there, so one that is being made is never among them. True when
// none is left, false also when the routes are not known.
function drop_strays(all) {
	let ports = require('burrow.transport');
	let stray = filter(all || [], (r) => r.proto == PROTO && index(r.dst, '/') < 0 &&
		r.metric >= ports.PORT_FIRST && r.metric <= ports.PORT_LAST);
	let ok = all != null;
	if (!length(stray))
		return ok;
	let named = map(recorded(), (iface) => (read_record(iface) || {}).route);
	for (let r in stray)
		if (!length(filter(named, (n) => same_route(r, n))) && !route_gone(r))
			ok = false;
	return ok;
}

// Give the server of `ask` its route through { dev, via }, in place of the one
// the record names, unless it needs none (device_of). One that is there
// already and is somebody else's is used and not recorded, and another of the
// same metric is neither replaced nor removed. One that cannot be made is no
// reason to take the tunnel down: it is said in the status until it is there.
function put_route(ask, at) {
	let iface = ask.interface, rec = read_record(iface);
	if (rec == null || rec.argv == null)
		return;
	let want = at.routed ? { dst: ask.server.host, gateway: at.via, dev: at.dev, metric: ask.listen.port } : null;
	let now = { ...rec }, disk = rec, why = null;
	delete now.route;
	delete now.route_error;
	if (rec.route != null && !same_route(rec.route, want))
		_routing.route_delete(rec.route, PROTO);
	let all = _routing.main_routes();
	let there = filter(all || [], (r) => same_route(r, want))[0];
	if (want != null && (there == null || there.proto == PROTO))
		now.route = want;
	if (want != null && there == null) {
		if (!write_record(iface, now)) {
			delete now.route;
			why = 'it could not be recorded';
		} else {
			disk = { ...now };
			let argv = [ '-4', 'route', 'add', want.dst + '/32', ...((want.gateway != null) ? [ 'via', want.gateway ] : []), 'dev', want.dev,
				'proto', '' + PROTO, 'metric', '' + want.metric ];
			// A gateway outside the uplink's own subnet has to be said to be on it.
			if (_routing.run_ip(argv).code != 0 && (want.gateway == null || _routing.run_ip([ ...argv, 'onlink' ]).code != 0))
				why = length(filter(all || [], (r) => r.dst == want.dst && r.metric === want.metric))
					? 'another route to it has the same metric' : '`ip` failed';
		}
		if (why != null)
			now.route_error = sprintf('the route to %s could not be made: %s', way(want), why);
	}
	if (now.route_error != null && now.route_error != rec.route_error)
		_common.log(sprintf('%s: %s; it is tried again', ask.instance, now.route_error));
	if (!same(now, disk))
		write_record(iface, now);
	drop_strays(all);
}

// ── Stopping ─────────────────────────────────────────────────────────────

// The relays among the processes, on `listen` or, without it, on any address:
// { found: [ { pid, start } ], unsure }, `unsure` why one that is not in
// `found` may be one, or null; { error } when /proc cannot say. `uid` is the
// user they were started as: another user's is somebody else's, but when it is
// null (no record, no account) anybody's may be one. What counts is the program
// and its option, not that the address is mentioned somewhere.
function relays(uid, listen) {
	let named = 0;
	let r = E.scan(uid ?? -1, function(a, i, argv) {
		let on = (i == 0 && a == BIN) ? listen_of(argv) : null;
		if (on == null || (listen != null && on != listen))
			return false;
		named++;
		return true;
	});
	if (r.error != null)
		return r;
	return { found: r.found, unsure: length(r.unknown)
		? sprintf('process %s may be it and cannot be told', join(', ', r.unknown))
		: (uid == null && named > 0) ? 'a process whose user nobody knows may be it' : null };
}

// What a failure is about: another port or another program is worth a try at
// once.
function key_of(bin, port) {
	return E.canonical([ bin, port ]);
}

// `rec` with one more failure and the pause that follows it.
function failed(rec, why) {
	let key = key_of(rec.bin, port_of(listen_of(rec.argv)));
	let n = ((rec.key == key) ? rec.fails || 0 : 0) + 1;
	let pause = PAUSE_BASE_S * (1 << ((n > 6) ? 6 : n - 1));
	if (pause > PAUSE_MAX_S)
		pause = PAUSE_MAX_S;
	return { ...rec, fails: n, until: io.mono_ms() + pause * 1000, error: why, key: key };
}

// Wait until no relay (relays()) is left and `listed` says that procd has none
// (null when it does not say), and end the ones procd does not know. Null, or
// why it is not over. One that cannot be told is not touched, and not waited
// for as long: that seldom changes by itself.
function reap(uid, listen, listed) {
	let start = io.mono_ms(), sent = {};
	for (;;) {
		let on = listed(), r = relays(uid, listen), spent = io.mono_ms() - start;
		let mine = (on === false && r.error == null);
		if (mine && !length(r.found) && (r.unsure == null || spent >= UNSURE_WAIT_MS))
			return r.unsure;
		if (spent >= STOP_WAIT_MS)
			return r.error ?? ((on == null) ? 'procd did not answer' : 'it is still there');
		let sig = (spent >= TERM_TIMEOUT * 1000) ? 'KILL' : 'TERM';
		for (let p in (mine ? r.found : [])) {
			let id = p.pid + ' ' + p.start;
			if (sent[id] == sig)
				continue;
			// The same process still, as far as this can be asked.
			if (length(filter(relays(uid, listen).found || [], (n) => n.pid == p.pid && n.start == p.start)))
				io.kill(p.pid, sig);
			sent[id] = sig;
		}
		io.sleep(STEP_MS);
	}
}

// Whether netifd has the tunnel of `iface` down, or does not know it (any
// more). An ifdown is only a question; this is the answer.
function is_down(iface) {
	let data = _routing.netifd_dump();
	if (data == null)
		return false;
	let i = filter(data.interface, (x) => x.interface == iface)[0];
	return i == null || !(i.up || i.pending);
}

// What is still to be done about the relay of `iface`, kept in `rec` for the
// next tick, and in the log once for each reason.
function owe(iface, rec, why) {
	why = 'it could not be stopped: ' + why;
	if (rec.pending == why)
		return;
	_common.log(sprintf('the relay of %s: %s; it is tried again', iface, why));
	write_record(iface, { ...rec, pending: why });
}

// End the relay of `iface`, whose tunnel is down: off the service, gone from
// /proc whoever started it, its route and its record removed. `why` is the
// failure it is stopped for, if it is; one procd gave up on is a failure
// anyway. `listen` is the address it listens on, for a caller who knows it where
// neither the record nor procd says. The history of failures stays unless
// `forget`. True when nothing is left; otherwise a record of it stays, and the
// next tick tries again.
function end(iface, forget, why, listen) {
	let rec = read_record(iface);
	// None is recorded and none can have run.
	if (rec == null && !installed())
		return true;
	let l = io.list();
	let i = l ? l[iface] : null;
	if (rec != null && rec.argv != null && !rec.stopping) {
		if (why == null && i != null && i.running !== true && i.respawn == null)
			why = look(i, rec.argv, { bin: rec.bin }, rec).why;
		if (why != null)
			rec = failed(rec, why);
	}
	let keep = forget ? null : history(rec);
	let a = E.account(USER);
	listen = listen_of((rec && rec.argv) || (i ? i.command : null)) || (rec && rec.listen) || listen;
	let uid = (rec && rec.uid) || (a ? a.uid : null);
	let now = { ...(rec || {}), uid: uid, listen: listen, stopping: true };
	if (rec != null && rec.argv != null && !rec.stopping)
		write_record(iface, now);
	let left = 'procd did not answer';
	if (l != null) {
		if (i != null)
			with_service(function() {
				let on = io.list();
				return on != null && on[iface] != null &&
					io.del(length(filter(keys(on), (k) => k != iface)) ? iface : null);
			});
		let listed = function() {
			let on = io.list();
			return (on == null) ? null : on[iface] != null;
		};
		left = (listen != null) ? reap(uid, listen, listed) : (listed() === false) ? null : 'procd still has it';
	}
	if (left == null && now.route != null && !route_gone(now.route))
		left = sprintf('its route to %s could not be removed', way(now.route));
	if (left != null) {
		owe(iface, now, left);
		return false;
	}
	if (keep != null)
		write_record(iface, keep);
	else
		drop_record(iface);
	drop_strays(_routing.main_routes());
	return true;
}

// Its tunnel is not down: the relay stays, and what the next tick needs to ask
// again is recorded, also when the record was lost. By then `listen` may be
// known to nobody else, since the caller goes on to take the configuration away.
// Where only the history of failures is left there is no relay to wait for.
function wait_down(iface, listen) {
	let rec = read_record(iface);
	if ((rec == null) ? !installed() : state(iface) == 'idle')
		return;
	if (rec == null || rec.argv == null)
		rec = { listen: listen, ...(rec || {}), lost: true };
	owe(iface, rec, 'its tunnel is still up');
}

// The same for one whose tunnel was asked to go down: it goes only after the
// tunnel. Under one that is still up the relay stays, as the tunnel does over
// UDP, and the next tick asks both again.
function stop(iface, forget, why, listen) {
	if (state(iface) == 'stopping' || is_down(iface))
		return end(iface, forget, why, listen);
	wait_down(iface, listen);
	return false;
}

// Take the tunnel of `iface` down and then its relay.
function quit(iface, forget, why, listen) {
	if (state(iface) != 'stopping')
		io.ifdown(iface);
	return stop(iface, forget, why, listen);
}

// For a verb that has asked the tunnel of `iface` down: whether it is, and
// then its relay, on `listen`, is ended and forgotten. What is left of that is
// the tick's. A tunnel with only a history of failures runs over no relay, and
// whether it is down is not asked here, as over UDP.
function follow(iface, listen) {
	let down = is_down(iface);
	if (!down && state(iface) == 'idle') {
		drop_record(iface);
		return true;
	}
	down ? end(iface, true, null, listen) : wait_down(iface, listen);
	return down;
}

// For an interface that has something of a relay and needs none. A history of
// failures is only dropped: its relay was confirmed gone. With `on`, an
// instance that runs over UDP, the tunnel is that one's, so a relay is ended
// and the tunnel left alone; while the record says that the tunnel may still
// be the relay's, the instance's own reconcile takes it down, and brings it
// back. Without, both go.
function clear(iface, on, listen) {
	let st = state(iface);
	if (st == 'idle')
		drop_record(iface);
	else if (!on)
		quit(iface, true, null, listen);
	else if (st != 'running')
		end(iface, true, null, listen);
}

// ── Starting ─────────────────────────────────────────────────────────────

// Whether the relay of `ask` carries its instance (burrow.transport
// relay_ready says what is asked): { ready: true } or { ready: false, reason }.
//
// Without `dry` it is started for that, or replaced when another one is wanted
// than the one that runs, the tunnel over it taken down first. With `dry`
// nothing is changed, and the answer is about what would be: with `running`
// whether the relay under a tunnel that is up is there now, without it whether
// one is or could be started.
function ready(ask) {
	let iface = ask.interface, port = ask.listen.port, listen = ask.listen.host + ':' + port;
	let no = (why) => ({ ready: false, reason: why });
	let rec = read_record(iface);
	let who = may_run();
	if (who.why != null)
		return no(who.why);
	let at = device_of(ask, who.uid, rec);
	if (at.why != null)
		return no(at.why);
	let argv = argv_of(ask, at.dev);
	let h = settle(iface, argv, who, rec, ask.dry ? [ 'starting' ] : [ 'starting', 'restarting' ]);
	// procd that does not answer is no reason to end what may well run, and one
	// that ended is procd's to start again until it gives up.
	if (h.state == 'ready' || (ask.dry && h.state == 'restarting') || (ask.running && h.state == 'unknown')) {
		if (!ask.dry)
			put_route(ask, at);
		return { ready: true };
	}
	if (ask.running || h.state == 'unknown')
		return no(h.why);
	// The one asked for was there and is not any more, or never got there.
	let bad = index([ 'ended', 'unfit', 'starting', 'restarting' ], h.state) >= 0;
	let paused = rec != null && rec.fails > 0 && rec.key == key_of(who.bin, port) && rec.until > io.mono_ms();
	if (ask.dry && (bad || paused))
		return no(bad ? h.why : rec.error);
	if (!ask.dry) {
		let left = relays(who.uid, listen);
		if (bad) {
			quit(iface, false, h.why, listen);
			return no(h.why);
		}
		if ((h.state != 'gone' || index([ 'running', 'stopping' ], state(iface)) >= 0 ||
		     length(left.found || []) > 0 || left.unsure != null) && !quit(iface, false, null, listen))
			return no('the relay that ran before could not be stopped');
		if (paused)
			return no(rec.error);
	}
	if (length(port_inodes(port)) && (!ask.dry || h.state == 'gone'))
		return no(sprintf('port %d of this router, which the relay needs, is used by another program', port));
	if (ask.dry)
		return { ready: true };

	rec = { ...(history(read_record(iface)) || {}), argv: argv, uid: who.uid, bin: who.bin, started: io.mono_ms() };
	if (!write_record(iface, rec))
		return no('the relay could not be recorded, so it was not started');
	put_route(ask, at);
	let added = with_service(() => io.add({ [iface]: { command: argv, user: USER, respawn: [ ...RESPAWN ],
		term_timeout: TERM_TIMEOUT, no_new_privs: true, stdout: true, stderr: true } }));
	h = added ? settle(iface, argv, who, rec, [ 'starting', 'unknown', 'gone' ]) : { state: 'gone', why: 'procd did not take the relay' };
	if (h.state == 'ready') {
		_common.log(sprintf('%s: its relay runs, connecting through %s', ask.instance, at.dev));
		return { ready: true };
	}
	// The tunnel is down as a rule, and one that is up has nothing under it.
	is_down(iface) ? end(iface, false, h.why) : quit(iface, false, h.why);
	return no(h.why);
}

// Looked after at every tick while its tunnel is up: the route its connection
// needs is there, and a relay that has run long enough has no failures.
function tend(ask) {
	let rec = read_record(ask.interface), who = may_run();
	if (rec == null || rec.argv == null || rec.stopping || who.why != null)
		return;
	let at = device_of(ask, who.uid, rec);
	if (at.why == null)
		put_route(ask, at);
	rec = read_record(ask.interface);
	let now = { ...rec };
	// The tunnel runs on it after all.
	delete now.pending;
	if (rec.fails > 0 && io.mono_ms() - rec.started >= SETTLED_MS)
		for (let k in [ 'fails', 'until', 'error', 'key' ])
			delete now[k];
	if (length(keys(now)) != length(keys(rec)))
		write_record(ask.interface, now);
}

// ── What others ask ──────────────────────────────────────────────────────

// How the kernel routes the packets of the relay that runs for `iface` to
// `addr`: its connection is bound to a device and belongs to the relay's user,
// so that is what is asked. { dev } or null when no relay runs or nothing
// would leave.
function route(iface, addr) {
	let rec = read_record(iface);
	let dev = rec ? option(rec.argv, '-device') : null;
	return (dev != null) ? _routing.route_from(addr, dev, rec.uid) : null;
}

// For the status of an instance: { running, device, error }, the last being
// why it cannot be stopped, why it does not run, what it lacks or what its last
// failure was, in words, or null.
function status(iface) {
	let rec = read_record(iface), l = io.list();
	let i = l ? l[iface] : null;
	let running = i != null && i.running === true;
	let error = rec ? rec.error : null;
	if (!running && i != null && rec != null && rec.argv != null)
		error = look(i, rec.argv, { bin: rec.bin }, rec).why;
	else if (rec != null && rec.route_error != null)
		error = rec.route_error;
	return { running: running, device: running ? option(i.command, '-device') : null,
		error: (rec ? rec.pending : null) ?? error ?? (running ? null : may_run().why) };
}

// The interfaces that have a record or, with `ask`, a process procd knows of.
function known(ask) {
	let out = {};
	for (let n in [ ...recorded(), ...keys((ask ? io.list() : null) || {}) ])
		out[n] = true;
	return sort(keys(out));
}

// Every relay stopped and forgotten, for the removal of the package, which has
// taken the tunnels away. True when none is left; otherwise the removal fails
// and is run again.
//
// A router without anything of a relay, neither a record nor the program nor its
// user, is asked nothing. One with the package burrow-relay is asked once more
// than its instances need, also when they all run over UDP: a relay whose record
// is lost is known to procd only. No answer is no "none".
function stop_all() {
	if (!installed() && !length(recorded()))
		return true;
	let l = io.list();
	if (l == null) {
		_common.log('procd did not answer whether a relay runs');
		return false;
	}
	let ok = true;
	for (let iface in uniq([ ...recorded(), ...keys(l) ]))
		if (_common.validate_interface(iface) && !end(iface, true))
			ok = false;
	if (ok) {
		let a = E.account(USER), left = reap(a ? a.uid : null, null, () => false);
		if (left != null) {
			// Once for each attempt of the removal: no tick comes here.
			_common.log('a relay could not be stopped: ' + left);
			ok = false;
		}
	}
	if (!drop_strays(_routing.main_routes())) {
		_common.log('the routes of the relays could not be removed');
		ok = false;
	}
	return ok;
}

return { io, BIN, PACKAGE, USER, SERVICE, PROTO, state, ready, stop, quit, follow, clear, tend, route, status, known, stop_all, record_path };
