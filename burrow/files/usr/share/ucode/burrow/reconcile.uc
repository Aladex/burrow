// SPDX-License-Identifier: MIT
// The instance reconcile of a process tunnel: what its engine should be
// doing now, written as its intent, and the publication that carries it
// out. Under the instance lock (burrow.registration with_instance).
//
//   1. Observe: the settings, what the publisher recorded (claims,
//      activation, the engine's identity, backoff), the TUN, the provider.
//   2. Derive the uplink: the device the router reaches the endpoint
//      through (bound_if) and what an engine may send through it besides
//      its own packets (the envelope, burrow.routing uplink_envelope). Here,
//      never in the publisher.
//   3. Decide intent.run. An instance that is not a process instance is
//      not reconciled at all: nothing is written, nothing published. The
//      first rule that fails sets run = false, with its reason:
//        1. disabled or uninstalling;
//        2. a claim refused or not activated (the activation commit,
//           burrow.activation, is tried here);
//        3. the profile invalid;
//        4. the uplink unsupported or unresolved;
//        5. the engine user's preflight failed;
//        6. not ready to attach: the TUN, which the core makes when it is
//           missing (burrow.tun), cannot be made ready, or is not owned by
//           the engine user, up, with its MTU;
//        7. backed off: the intent names the generation it holds out (the
//           one rules 8 and 9 would run), none when they could run none;
//        8. a package that conflicts with the engine installed (it stops a
//           generation that runs, too); the provider or its credentials
//           unavailable: the generation that runs is kept while it runs
//           (render_unavailable), else stop;
//        9. otherwise run = true, with the rendered generation.
//   4. Write the intent, with the generation's configuration written as
//      burrow.engine write_config leaves it (re-written when it is missing,
//      whether or not the generation changed), then publish('update'),
//      unless rule 2's publication already carried an intent that did not
//      change. The publisher stops an old generation before it admits a new
//      one.
//   5. Wait, only when this reconcile caused a start or a restart, for the
//      new generation's engine to be seen running and checked (bounded by
//      `wait_ms`). When nothing changed and the generation is live, the
//      current identity is answered at once.
//
// The daemon's tick runs tick_jobs(): a publication whenever anything of an
// engine is recorded, then this for every enabled process instance, the
// Connect it owes once its guards are confirmed (burrow.process
// finish_connect), the probe of its engine and its recovery; it is
// reachable only with a process provider installed.
//
// CommonJS return, like the other core modules.

'use strict';

import { readfile, lstat } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const _tunnel = require('burrow.tunnel');
const _routing = require('burrow.routing');
const C = require('burrow.contract');
const E = require('burrow.engine');
const A = require('burrow.activation');
const PUB = require('burrow.publish');

const DEFAULT_MTU = 1280;
// Rule 7's reason: the publisher's backoff after procd gave up holds the
// engine out (burrow.recover still takes that give-up).
const BACKED_OFF = 'backed off';

// What a test may replace.
const io = {
	cursor: function() { return cursor(); },
	provider: function(id) { return require('burrow.instance').provider(id); },
	credentials: function(prov, name, uci) {
		let I = require('burrow.instance');
		let r = I.resolve(uci, name);
		return I.call(prov, 'credentials', { uci: uci, instance: name,
			settings: (type(r) == 'object') ? r.s : null }, []);
	},
	binary_id: function(path) { return E.binary_id(path); },
	conflict: function(drv) { return E.conflict_why(drv); },
	// The IPv4 resolver the instance's DNS variant names, or null.
	dns4: function(uci, name) {
		let r = require('burrow.instance').resolve(uci, name);
		let d = (type(r) == 'object' && type(r.s) == 'object') ? r.s.dns_servers : null;
		return (type(d) == 'object' && type(d.v4) == 'array' && type(d.v4[0]) == 'string') ? d.v4[0] : null;
	},
	route_device: function(addr) { return _routing.route_device('-4', addr); },
	netifd_dump: function() { return _routing.netifd_dump(); },
	// The instance's table brought in step with its local destinations
	// (burrow.routing follow_local_routes), committed and loaded when that
	// changed something: { changed, why? }.
	follow_locals: function(uci, s) {
		if (!_routing.follow_local_routes(uci, s))
			return { changed: false };
		if (!uci.commit('network'))
			return { changed: true, why: 'the network configuration could not be committed' };
		return _routing.settle_network() ? { changed: true } : { changed: true, why: 'netifd did not reload' };
	},
	uplink_envelope: function(dev, proto) { return _routing.uplink_envelope(dev, proto); },
	// The TUN of `iface` made ready by the core (burrow.tun ensure), as the
	// configuration says: { ok } or { ok: false, why }.
	ensure_tun: function(uci, iface, uid) {
		let TUN = require('burrow.tun');
		let w = TUN.want_of(uci, iface, uid);
		return (w.why != null) ? { ok: false, why: w.why } : TUN.ensure(iface, w);
	},
	publish: function(caller) { return PUB.publish('update', { caller: caller }); },
	activate: function(name, opts) { return A.activate(name, opts); },
	reset_activation: function(name) { A.reset_backoff(name); },
	// A Connect stopped before its guards were confirmed, finished once
	// they are (burrow.process finish_connect): null when none is owed.
	finish_connect: function(name) { return require('burrow.process').finish_connect(name); },
	probe: function(name) { return require('burrow.probe').tick(name); },
	recover: function(name) { return require('burrow.recover').tick(name); },
	// In the daemon: what a job's recovery answered (burrow.recover note).
	recovered: function(name, res) { require('burrow.recover').note(name, res); },
	// The watchdog's change of server of process instance `name` (burrow.rotate,
	// whose process branch is burrow.process rotate).
	rotate: function(name) { return require('burrow.rotate').rotate(null, name); },
	uninstalling: function() { return _common.uninstall_held(); },
	with_instance: function(name, fn, wait_ms, held) {
		return require('burrow.registration').with_instance(name, fn, wait_ms, held);
	},
	now: time,
	log: function(msg) { _common.log(msg); },
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	sleep: function(ms) { sleep(ms); }
};

function sys_root() {
	return getenv('BURROW_SYS_ROOT') || '/sys';
}

// What the publication holds of instance `name`: its entry, {} when it
// holds none, or null when its state is unknown (burrow.publish
// read_pubstate).
function published(name) {
	let pb = PUB.pub_instance(name);
	if (pb.why != null)
		return null;
	return pb.inst || {};
}

// The engine published for instance `name`, or null: none, or a state that
// is unknown, where no engine is seen (its identity is never confirmed
// from it).
function published_engine(name) {
	let inst = published(name);
	return (inst != null && type(inst.engine) == 'object') ? inst.engine : null;
}

// Why the TUN `iface` is not ready to attach an engine (owned by the
// engine user `uid`, up, with MTU `mtu`), or null when it is.
function attach_why(iface, uid, mtu) {
	let base = sys_root() + '/class/net/' + iface;
	if (lstat(base) == null)
		return 'the TUN ' + iface + ' does not exist';
	let flags = trim(readfile(base + '/tun_flags') || '');
	if (!_common.one_line(flags) || !match(flags, /^0x[0-9a-fA-F]{1,8}$/) || (hex(substr(flags, 2)) & 0x0003) != 0x0001)
		return iface + ' is not a TUN';
	let owner = trim(readfile(base + '/owner') || '');
	if (!_common.one_line(owner) || !match(owner, /^[0-9]+$/) || int(owner) != uid)
		return 'the TUN ' + iface + ' is not the engine user\'s';
	let lf = trim(readfile(base + '/flags') || '');
	if (!_common.one_line(lf) || !match(lf, /^0x[0-9a-fA-F]{1,8}$/) || (hex(substr(lf, 2)) & 0x1) == 0)
		return 'the TUN ' + iface + ' is not up';
	let m = trim(readfile(base + '/mtu') || '');
	if (!_common.one_line(m) || !match(m, /^[0-9]+$/) || int(m) != mtu)
		return 'the TUN ' + iface + ' does not have its MTU (' + mtu + ')';
	return null;
}

// The endpoint section of interface `iface`: { tunnel, mtu } or { why }.
function endpoint_of(uci, iface) {
	let sec = _tunnel.section(uci, iface);
	if (sec == null)
		return { why: 'the interface has no endpoint section' };
	let g = (k) => uci.get('network', sec, k);
	let port = g('endpoint_port');
	let t = { endpoint_host: g('endpoint_host'),
		endpoint_port: (port != null && match('' + port, /^[0-9]+$/)) ? int(port) : port,
		server_name: g('server_name'), options: {} };
	if (g('upstream_protocol') != null)
		t.options.upstream_protocol = g('upstream_protocol');
	if (g('post_quantum') != null)
		t.options.post_quantum = (g('post_quantum') == '1');
	if (g('tls_profile') != null)
		t.options.tls_profile = g('tls_profile');
	let mtu = uci.get('network', iface, 'mtu');
	return { tunnel: t, mtu: (mtu != null && match('' + mtu, /^[0-9]+$/)) ? int(mtu) : DEFAULT_MTU };
}

// The uplink to `addr`: { bound_if, envelope } or { why }. `uci`: the
// configuration that tells burrow's process tunnels apart (a cursor of its
// own when none is given).
function uplink_of(addr, uci) {
	let dev = io.route_device(addr);
	if (dev == null || !_common.validate_device(dev))
		return { why: 'no route to the endpoint ' + addr };
	let proto = null, tunnel = false;
	let data = io.netifd_dump();
	for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : []))
		if (type(ifc) == 'object' && ifc.up === true && ifc.l3_device == dev) {
			proto = ifc.proto;
			if (_tunnel.is_tunnel_ifc(ifc, uci))
				tunnel = true;
		}
	if (proto == null)
		return { why: 'the device ' + dev + ' toward the endpoint is no uplink netifd runs' };
	if (tunnel)
		return { why: 'the endpoint is reached through a tunnel (' + dev + ')' };
	let env = io.uplink_envelope(dev, proto);
	if (type(env) != 'object' || env.why != null || type(env.elements) != 'array')
		return { why: (type(env) == 'object' && env.why) ? env.why : 'the uplink cannot be derived' };
	return { bound_if: dev, envelope: env.elements };
}

function write_intent(iface, intent) {
	let d = E.ensure_dirs(iface);
	if (d.why != null)
		return d.why;
	return _common.atomic_write(d.dir + '/intent.json', sprintf('%J', intent), 0o600) ? null :
		'the intent cannot be written';
}

// Decides and writes the intent: { run, reason, intent, changed, pub? } or
// { why } when it cannot be written. `changed`: the intent differs from the
// one before; `pub`: the publication rule 2 ran, when it ran.
function decide(uci, name) {
	if (!_tunnel.is_process(uci, name))
		return { why: 'not a process instance' };
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { why: 'the instance has no interface' };
	// An intent that is unknown may carry a teardown that must not be lost:
	// nothing is decided until a Connect, a Disable, a Delete or a Clear
	// writes it again.
	let ri = PUB.read_intent(iface);
	if (ri.state == 'unknown')
		return { why: ri.why };
	let prev = (ri.state == 'valid') ? ri.intent : {};
	let pub = null, committed = false;
	let differs = (intent) => sprintf('%J', intent) != sprintf('%J', prev);
	// A teardown asked for (burrow.process: clear, disable, delete) stays
	// on every stop written after it, until an intent to run replaces it:
	// the publisher's stop carries it out whenever it gets to it.
	let teardown = (prev.run === false && index([ 'clear', 'disable', 'delete' ], prev.teardown) >= 0)
		? prev.teardown : null;
	let stop = function(reason, extra) {
		let intent = { run: false, reason: reason, ...(extra || {}) };
		if (teardown != null && intent.teardown == null)
			intent.teardown = teardown;
		let why = write_intent(iface, intent);
		return (why != null) ? { why: why } : { run: false, reason: reason, intent: intent, iface: iface,
			changed: differs(intent), pub: pub, committed: committed };
	};
	// 1.
	if (io.uninstalling())
		return stop('uninstalling');
	if (!s.enabled)
		return stop('disabled');
	// Enabled: the teardown of a disable or a delete is no longer asked for
	// (Connect withdraws it before it publishes; this is any other way back
	// to enabled). Withdrawn on disk before rule 2 publishes, so the
	// publisher does not carry it out on the instance coming up.
	if (teardown == 'disable' || teardown == 'delete') {
		teardown = null;
		let why = write_intent(iface, { run: false, reason: 'enabled' });
		if (why != null)
			return { why: why };
	}
	// 2.
	pub = io.publish(name);
	let inst = published(name);
	if (inst == null)
		return stop(PUB.PUB_UNKNOWN);
	if (type(inst.claim_refused) == 'array' && length(inst.claim_refused))
		return stop('claim refused: ' + inst.claim_refused[0].net + ' ' + inst.claim_refused[0].why);
	if (type(inst.last_safe_claims) != 'array' || !length(inst.last_safe_claims))
		return stop('no network is claimed');
	// The commit publishes, with whatever intent is on disk: the one the
	// last reconcile wrote. Until rules 3 to 9 have run again it must not
	// let an engine in, so an intent to run is withdrawn just before it.
	let act = io.activate(name, { before_commit: function() {
		if (prev.run !== true)
			return null;
		return write_intent(iface, { run: false, reason: 'protection_not_activated: the activation is being committed' });
	} });
	if (act.activated !== true)
		return stop('protection_not_activated: ' + act.why);
	committed = (act.publication != null);
	// The table's routes to the local networks follow them: a network that
	// came up since Connect is reached around the tunnel, as the guard lets
	// it be. Not a condition to run: a table behind its guard only fails
	// closed.
	let fl = io.follow_locals(uci, s);
	if (fl.changed)
		io.log(sprintf('%s: the routes to the local networks follow them%s', name,
			(fl.why != null) ? ': ' + fl.why : ''));
	// 3.
	// Without the provider, what of the profile depends on it (its DNS
	// variants) cannot be checked here: rule 8 decides on the provider.
	let pr = io.provider(s.provider);
	let caps = (pr && pr.ok && pr.provider) ? pr.provider.capabilities : null;
	let problems = _tunnel.validate_profile(uci, _tunnel.force_profile(uci, { ...s }),
		caps || { dns: [ { id: s.vpn_dns } ] });
	if (length(problems))
		return stop('profile invalid: ' + problems[0]);
	// 4.
	let ep = endpoint_of(uci, iface);
	if (ep.why != null)
		return stop('uplink unresolved: ' + ep.why);
	let up = uplink_of(ep.tunnel.endpoint_host, uci);
	if (up.why != null)
		return stop('uplink unsupported: ' + up.why);
	// 5.
	let user = E.preflight(E.ENGINE_USER);
	if (user.why != null)
		return stop('preflight: ' + user.why);
	// 6. The TUN is the core's (burrow.tun): made when it is missing (a
	// boot, a deletion since), its address, rule and route put back, and
	// nothing put on a device of that name that is not ours.
	let tw = io.ensure_tun(uci, iface, user.uid);
	if (type(tw) != 'object' || tw.ok !== true)
		return stop('not ready to attach: ' + ((type(tw) == 'object' && tw.why != null) ? tw.why :
			'the TUN could not be made ready'));
	let why = attach_why(iface, user.uid, ep.mtu);
	if (why != null)
		return stop('not ready to attach: ' + why);
	// 7. Backed off: nothing runs before the backoff ends. Rules 8 and 9
	// still say which generation is held out, so the intent can name it
	// (the recovery takes a give-up only of that one); whatever of them
	// fails, the reason stays "backed off", and nothing is written but the
	// intent.
	let backed = type(inst.backoff_until) == 'int' && inst.backoff_until > io.now();
	let held_out = (why, g) => (why != null && backed) ? stop(BACKED_OFF) : (g != null) ? stop(BACKED_OFF, { gen: g }) :
		stop(why);
	// 8. A package that conflicts with the engine (the feed's own
	// trusttunnel, which opkg lets in after burrow-adguard) stops it
	// outright, a generation that runs included: the claims are published
	// and activated, so the networks stay cut off until it is removed.
	let drv = caps ? E.driver(C.tunnel_kind(caps) == 'process' ? caps.tunnel.engine : null) : null;
	let conflict = io.conflict(drv);
	if (conflict != null)
		return stop('conflicting package: ' + conflict);
	let live = (type(inst.engine) == 'object' && inst.engine.gen == prev.gen && prev.run === true) ? prev : null;
	let unavailable = function(reason) {
		if (backed)
			return stop(BACKED_OFF);
		if (live == null)
			return stop(reason);
		let why = E.config_ready(iface, live.gen, live.config_sha);
		if (why != null)
			return stop(reason);
		if (committed && write_intent(iface, live) != null)
			return stop(reason);
		return { run: true, reason: 'render_unavailable: ' + reason, intent: live, iface: iface, kept: true,
			changed: false, pub: pub, committed: committed };
	};
	if (drv == null)
		return unavailable('the provider is unavailable');
	let cr = io.credentials(pr.provider, name, uci);
	if (type(cr) != 'object' || cr.ok !== true || length(C.validate_credentials(cr.credentials)))
		return unavailable('the credentials are unavailable');
	// 9.
	let host = { device: iface, mtu: ep.mtu, bound_if: up.bound_if, endpoint_v4: ep.tunnel.endpoint_host };
	let r = drv.render(ep.tunnel, cr.credentials, host);
	if (r.problems != null)
		return held_out('the engine cannot be configured: ' + r.problems[0]);
	let text = r.files[drv.CONFIG];
	let bid = io.binary_id(drv.binary);
	if (bid == null)
		return held_out('the engine\'s binary ' + drv.binary + ' is not installed');
	let endpoint = { addr: ep.tunnel.endpoint_host, port: ep.tunnel.endpoint_port };
	let g = E.gen({ toml_text: text, argv: r.argv, env: r.env, user: E.ENGINE_USER, bound_if: up.bound_if,
		endpoint: endpoint, envelope: up.envelope, binary_id: bid });
	if (g == null)
		return held_out('no generation');
	if (backed)
		return held_out(null, g);
	let w = E.write_config(iface, g, text);
	if (w.why != null)
		return stop('the configuration cannot be written: ' + w.why);
	let argv = E.resolve_argv(r.argv, { [drv.CONFIG]: w.path });
	// VPN DNS off: burrow does not touch the networks' DNS (no redirect, no
	// refusal at the router), as on WireGuard; the publisher reads it here.
	let dns_off = _tunnel.dns_off(s);
	let dns = dns_off ? null : io.dns4(uci, name);
	let intent = { run: true, gen: g, revision: cr.credentials.revision, endpoint: endpoint, bound_if: up.bound_if,
		envelope: up.envelope, binary_id: bid, reason: 'ready', argv: argv, env: r.env, config_sha: E.sha256(text) };
	if (dns_off)
		intent.dns = 'off';
	else if (dns != null)
		intent.dns4 = dns;
	why = write_intent(iface, intent);
	return (why != null) ? { why: why } : { run: true, reason: 'ready', intent: intent, iface: iface,
		changed: differs(intent), pub: pub, committed: committed };
}

// Reconciles process instance `name`: { ok, run, reason, gen?, identity?,
// waiting?, engines? } or { ok: false, error }. `engines` is what the
// publication said of the engines, when it said anything. opts: { wait_ms, held, user }; `user`
// says an explicit action of the user (apply, Connect) asked for it: the
// activation's failed attempts are forgotten, so it is tried at once.
function reconcile(name, opts) {
	opts = opts || {};
	let wait_ms = (type(opts.wait_ms) == 'int' && opts.wait_ms > 0) ? opts.wait_ms : 0;
	return io.with_instance(name, function() {
		let uci = io.cursor();
		if (opts.user === true)
			io.reset_activation(name);
		let before = published_engine(name);
		let d = decide(uci, name);
		if (d.why != null)
			return { ok: false, error: d.why };
		// Rule 2's publication already carried an intent that did not
		// change, unless an activation was committed since (its publication
		// saw the intent withdrawn).
		let p = (d.pub != null && !d.changed && !d.committed) ? d.pub : io.publish(name);
		let res = { ok: p.ok === true, run: d.run, reason: d.reason };
		if (p.ok !== true)
			res.error = p.error;
		if (p.engines != null)
			res.engines = p.engines;
		if (!d.run)
			return res;
		res.gen = d.intent.gen;
		let caused = !(type(before) == 'object' && before.gen == d.intent.gen);
		let e = published_engine(name);
		if (type(e) == 'object' && e.gen == d.intent.gen) {
			res.identity = e;
			return res;
		}
		if (!caused || !wait_ms) {
			res.waiting = true;
			return res;
		}
		// The new engine is seen once a publication finds procd running it
		// and its process passes the check after the start.
		let t0 = io.mono_ms(), last = t0, left = wait_ms, still = 0;
		while (true) {
			io.sleep(200);
			io.publish(name);
			e = published_engine(name);
			if (type(e) == 'object' && e.gen == d.intent.gen) {
				res.identity = e;
				return res;
			}
			let t = io.mono_ms();
			if (type(t) != 'int' || type(last) != 'int')
				break;
			if (t > last)
				left -= t - last;
			else
				still++;
			last = t;
			if (left <= 0 || still > int(wait_ms / 200) + 2)
				break;
		}
		res.waiting = true;
		return res;
	}, opts.lock_wait_ms, opts.held);
}

// The process tunnels' share of the daemon's tick: the jobs to run, each in
// a task of its own, as { key, run, done? } (`done` takes what `run`
// returned, in the daemon). A publication whenever anything of an engine
// is recorded (a stop owed, an engine, an ownership record, or one that
// cannot be read), whatever the instances' state, so that an owed stop is
// retried and an engine procd lost is started again; then a reconcile of
// each enabled process instance, followed by the Connect it owes once its
// guards are confirmed (burrow.process finish_connect), the probe of its
// engine through its tunnel (burrow.probe tick) and its recovery
// (burrow.recover tick), whose answer the daemon keeps (burrow.recover
// note). None on a router without process tunnels.
// The longest a job of the tick may run (four ticks): its reconcile, the
// Connect owed (once: its provider calls heed the deadline), the probe of
// the engine (at most 15 s) and the recovery, whose credential ladder
// makes up to two provider calls and two reconciles.
const TICK_JOB_MOST_S = int(_common.TICK_MS * 4 / 1000);

// What the recovery of process instance `name` answered (`rec`): when the
// in-place recovery failed as a whole (burrow.recover server_change), the
// watchdog's change of server, through its gate: the watchdog on and the
// server not pinned (a single location has no other candidate: burrow.process
// rotate answers so). Otherwise nothing, and the recovery starts its next
// cycle in place. What the rotation answered, { skipped, reason }, or null.
function server_change(name, rec) {
	if (type(rec) != 'object' || rec.server_change !== true)
		return null;
	let s = _common.load_settings(io.cursor(), name);
	if (s.watchdog && !_common.exit_pinned(s))
		return io.rotate(name);
	let out = { skipped: true, reason: s.watchdog ? 'the server is pinned' : 'the watchdog is off' };
	io.log(sprintf('%s: no change of server (%s): recovered in place', name, out.reason));
	return out;
}

function tick_jobs(uci) {
	let jobs = [];
	// Or one the claims alone are owed (burrow.process claims_owed: an
	// instance that is not an enabled one still held, or a state that
	// cannot be read).
	if (PUB.engines_recorded() || require('burrow.process').claims_owed(uci))
		push(jobs, { key: 'publish', run: function() { return PUB.publish('update', { caller: 'tick' }); } });
	// A process instance disabled (or deleted) while its engine's stop was
	// owed kept netifd's guards: given back once the publication no longer
	// holds it (burrow.process teardowns_owed, read only; none on a router
	// without process instances).
	let owed = require('burrow.process').teardowns_owed(uci);
	if (length(owed))
		push(jobs, { key: 'guards', run: function() { return require('burrow.process').finish_teardowns(owed); } });
	// A Connect owed to an instance that is no longer an enabled process
	// instance is forgotten (burrow.process stale_owed, read only): no job
	// of the instance's own would ever look at it again.
	let stale = require('burrow.process').stale_owed(uci);
	if (length(stale))
		push(jobs, { key: 'connect owed', run: function() { return require('burrow.process').forget_stale(stale); } });
	// A loop variable is one binding for the whole loop in ucode, and a
	// closure keeps the binding: each job gets its own through a call.
	// Each job ends by TICK_JOB_MOST_S: what heeds the deadline in force
	// (the probe's commands, the recovery's, provider calls) stops there.
	// The job runs in a child of the daemon, one per tick: the private
	// directory's problem it finds is not said there but carried in its
	// answer, and the daemon says it once per cause (burrow.common
	// private_quiet, private_heard).
	let job_of = (n) => ({ key: 'instance ' + n, run: function() {
		_common.private_quiet();
		return _common.with_deadline(_common.clock.now() + TICK_JOB_MOST_S, function() {
			let r = reconcile(n, { wait_ms: 0 });
			let owed = io.finish_connect(n);
			io.probe(n);
			let rec = io.recover(n);
			let change = server_change(n, rec);
			return { reconcile: r, connect: owed, recovery: rec, server_change: change, private: _common.private_found() };
		});
	}, done: function(res) {
		if (type(res) == 'object')
			_common.private_heard(res.private);
		io.recovered(n, (type(res) == 'object') ? res.recovery : null);
	} });
	for (let name in _common.list_instances(uci))
		if (_tunnel.is_process(uci, name) && _common.load_settings(uci, name).enabled)
			push(jobs, job_of(name));
	return jobs;
}

// A job still running this long after its start (three times its bound)
// is said in the log, once.
const JOB_STUCK_S = 3 * TICK_JOB_MOST_S;

// Starts the tick's jobs `jobs` (tick_jobs) through `start(run, done)`
// (the daemon's run_task), none of a key whose job of an earlier tick is
// still running: `busy` holds each key's last job ({ task, since, said }),
// `alive(task)` says whether it still runs. A job that has not ended by
// the next tick is left to end; no second job of its instance runs beside
// it, and one that has run for JOB_STUCK_S is said once (what does not
// heed the deadline can hold it). `now`: the monotonic seconds, the
// common clock's when not given. Returns `busy`.
function start_jobs(jobs, busy, start, alive, now) {
	now = (type(now) == 'int') ? now : _common.clock.now();
	for (let k in keys(busy)) {
		let b = busy[k];
		if (type(b) != 'object' || !alive(b.task)) {
			delete busy[k];
		} else if (!b.said && type(b.since) == 'int' && now - b.since >= JOB_STUCK_S) {
			b.said = true;
			io.log(sprintf('the tick\'s job "%s" has run for %d s, past its %d s: no other job of it starts until it ends',
				k, now - b.since, TICK_JOB_MOST_S));
		}
	}
	for (let j in jobs)
		if (busy[j.key] == null) {
			let task = start(j.run, j.done);
			if (task != null)
				busy[j.key] = { task: task, since: now, said: false };
		}
	return busy;
}

return { io, reconcile, decide, attach_why, uplink_of, endpoint_of, tick_jobs, start_jobs, server_change, TICK_JOB_MOST_S,
	JOB_STUCK_S,
	BACKED_OFF };
