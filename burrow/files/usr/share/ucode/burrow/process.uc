// SPDX-License-Identifier: MIT
// The apply side of a process tunnel: what the user's actions do to a
// process instance (burrow.apply, burrow.rotate, burrow.account and rpcd
// call in here). Each of them goes through the instance reconcile
// (burrow.reconcile) and the publisher (burrow.publish), never around them,
// and each keeps one order: the guards of the instance's networks come
// before anything that could carry their traffic, and stay until what
// carried it is gone.
//
// Connect (apply), under the instance lock:
//   1. claim admission of the networks the instance lists
//      (routing.claim_admission). A refusal stops here: nothing is
//      committed and nothing is published;
//   2. the claims committed (the instance enabled) and published: the
//      guard table holds its networks. When that cannot be
//      published, a draft goes back to disabled;
//   3. the profile (tunnel.validate_profile). Invalid: the instance stays
//      enabled with its guards, its networks blocked, not leaking;
//   4. netifd's guards (the steering rule, the prohibit rules, the
//      floor of its table) committed and loaded;
//   5. the activation: the reconcile, asked as the user's action
//      (`user: true`), publishes, drains offloaded flows when it has to and
//      commits; then the guards are confirmed (guards_why). Not confirmed:
//      the networks stay blocked and the rest of the Connect is owed to the
//      daemon's tick, which retries the activation (below);
//   6. the registration (registration.ensure: the address reserved, the
//      provider asked, the record, the interface);
//   7. the candidates, each: the engine running stopped and its stop
//      confirmed by the publisher (stop_engine), its tunnel written, the
//      gate (the guards confirmed again), `ifup`, ready to attach, the
//      reconcile (the engine started), ready to verify, the probe of that
//      very engine (probe.verify_alive). None answers: the tunnel before
//      is put back the same way, its engine started again.
// Rotate is step 7 with another server, the gate first as always: stop,
// write, gate, `ifup`, reconcile, verify.
//
// From its enforcement on (step 4 done), a Connect is owed (connect_owed)
// until it answers: one stopped at step 5, and one whose process ended
// before it answered (between the enforcement and the tunnel write, say,
// which leaves the steering rule on a table the interface is not on yet),
// is finished by the daemon's tick once the guards are confirmed
// (finish_connect), under the lock and never while another operation of
// the instance holds it. The tick does not enforce: a process that ended
// before its enforcement was done owes nothing, and its networks stay
// blocked until the next Apply. A record of an instance that is no longer
// an enabled process instance is forgotten by the tick (forget_stale).
//
// A stop is written as intent (`run: false` and a teardown: clear,
// disable or delete) and carried out by the publisher's stop protocol.
// Disable and Delete give the guards back (netifd's, and the claims) only
// once the publication confirmed the stop: the instance is no longer in
// what it published. Until then they stay, the failure is said, and the
// daemon's tick finishes the teardown once the stop is paid
// (finish_teardowns). Clear, sign-out and the change of account stop the
// engine and keep every guard.
//
// No secret is written by any of this: the credentials reach the engine's
// configuration file only (burrow.reconcile, burrow.engine write_config);
// UCI and the intent carry endpoints and revisions.
//
// CommonJS return, like the other core modules.

'use strict';

import { stat, unlink, mkdir, chmod, lsdir } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const _tunnel = require('burrow.tunnel');
const _routing = require('burrow.routing');
const C = require('burrow.contract');
const E = require('burrow.engine');
const PUB = require('burrow.publish');
const R = require('burrow.registration');
const I = require('burrow.instance');

// The MTU of a process tunnel's interface when none is set: what the
// engine is rendered with (burrow.reconcile).
const DEFAULT_MTU = 1280;
// How long the TUN may take to be ready to attach after `ifup`, and the
// engine to be seen running after the reconcile started it.
const ATTACH_WAIT_MS = 10000;
const START_WAIT_MS = 15000;
// At most this many candidates per apply, like the WireGuard apply.
const MOST_CANDIDATES = 4;
// The steering rule's priority (routing.enforce).
const LOOKUP_PRIORITY = 20000;
const FLOOR_METRIC = 4096;

// The publication's state (burrow.publish read_pubstate): { instances: {} }
// when nothing was ever published (no state), null when it is unknown
// (there, but unreadable, unparsable or of another shape: what it holds is
// not known, never read as nothing).
function pubstate() {
	let rd = PUB.read_pubstate();
	if (rd.state == 'unknown')
		return null;
	return (rd.state == 'valid') ? rd.ps : { instances: {} };
}

const PUB_UNREADABLE = PUB.PUB_UNKNOWN;

// What the last publication holds of instance `name`: { inst } (null when
// it holds nothing: released, or never published), or { why } when its
// state is unknown.
function pub_of(name) {
	return PUB.pub_instance(name);
}

// The devices every other instance holds in its published claims, for the
// admission's rule 5; null when the publication's state cannot be read.
function published_others(name) {
	let ps = pubstate();
	if (ps == null)
		return null;
	let out = {};
	for (let n, inst in ps.instances)
		if (n != name && type(inst) == 'object' && type(inst.last_safe_claims) == 'array')
			out[n] = map(filter(inst.last_safe_claims, (c) => type(c) == 'object'), (c) => c.dev);
	return out;
}

// What a test may replace.
const io = {
	publish: function(caller) { return PUB.publish('update', { caller: caller }); },
	publish_uninstall: function() { return PUB.publish('uninstall', { caller: 'uninstall' }); },
	// The caller holds the instance lock: `held` says so.
	reconcile: function(name, opts) { return require('burrow.reconcile').reconcile(name, opts); },
	verify: function(name, seconds, tag, uci) { return require('burrow.probe').verify_alive(name, seconds, tag, uci); },
	reset_recovery: function(name) { require('burrow.recover').reset(name); },
	admission: function(uci, name, nets) {
		// What the others hold must be known: unknown is not "none".
		let others = published_others(name);
		if (others == null)
			return { admitted: [], refused: map(nets, (n) => ({ net: n, why: PUB_UNREADABLE })) };
		return _routing.claim_admission(uci, name, nets, { published: others });
	},
	activation_guards: function(claims, tun, epoch) {
		return require('burrow.activation').guards_why(claims, tun, epoch);
	},
	ip_json: function(args) {
		let r = _common.run_ip([ '-j', ...args ]);
		if (r.code != 0)
			return null;
		try { return json(r.stdout || ''); } catch (e) { return null; }
	},
	ifup: function(iface) { return _common.bounded([ 'ifup', iface ], _common.run).code == 0; },
	withdraw_tun_rules: function() { return require('burrow.tun').withdraw_all(); },
	// The TUN of `iface` made ready by the core (burrow.tun ensure), as the
	// configuration says: { ok } or { ok: false, why }.
	ensure_tun: function(uci, iface) {
		let uid = this.engine_uid();
		if (uid == null)
			return { ok: false, why: 'the engine user fails its check' };
		let TUN = require('burrow.tun');
		let w = TUN.want_of(uci, iface, uid);
		return (w.why != null) ? { ok: false, why: w.why } : TUN.ensure(iface, w);
	},
	ifdown: function(iface) { return _common.bounded([ 'ifdown', iface ], _common.run).code == 0; },
	attach_why: function(iface, uid, mtu) { return require('burrow.reconcile').attach_why(iface, uid, mtu); },
	engine_uid: function() { let p = E.preflight(E.ENGINE_USER); return (p.why == null) ? p.uid : null; },
	tunnel: function(res, server) {
		return I.call(res.provider, 'tunnel', { instance: res.s.name, settings: res.s, uci: res.uci },
			[ server, res.s.hop_mode, null ]);
	},
	settle_network: function() { return _routing.settle_network(); },
	commit_network: function(uci) { return uci.commit('network') ? true : false; },
	reload_firewall: function() { return _routing.reload_firewall().code == 0; },
	reload_odhcpd: function() { return _common.run([ _routing.ODHCPD_INIT, 'reload' ]).code == 0; },
	mono_ms: function() {
		let c = global.clock(true);
		return (type(c) == 'array') ? c[0] * 1000 + int(c[1] / 1000000) : null;
	},
	sleep: function(ms) { sleep(ms); },
	log: function(msg) { _common.log(msg); }
};

function failure(error, extra) {
	return { state: 'failure', error: error, ...(extra || {}) };
}

function set_enabled(uci, name, on) {
	uci.set('burrow', name, 'enabled', on ? '1' : '0');
	if (uci.commit('burrow'))
		return true;
	uci.revert('burrow');
	return false;
}

// ── intent of a stop ─────────────────────────────────────────────────────

// Writes instance interface `iface`'s intent as a stop with teardown
// `kind` (clear, disable or delete): what the next publication carries out
// (burrow.publish engines_phase, burrow.engine stop). The reconcile keeps
// the teardown on every stop it writes after it, until an intent to run
// replaces it. Null, or why it could not be written.
function write_intent(iface, intent) {
	let d = E.ensure_dirs(iface);
	if (d.why != null)
		return d.why;
	return _common.atomic_write(d.dir + '/intent.json', sprintf('%J', intent), 0o600) ? null :
		'the intent cannot be written';
}

function write_teardown(iface, kind) {
	return write_intent(iface, { run: false, reason: kind, teardown: kind });
}

// The teardown of a disable or a delete, still on the intent of an instance
// that is being enabled again, withdrawn before anything publishes: the
// publisher would go on carrying it out, the TUN the instance comes up on
// deleted under it. A stop with no teardown takes its place, and that of
// an intent that is unknown too (burrow.publish read_intent): whatever it
// asked for, the instance is being enabled. Null, or why it could not be
// written.
function withdraw_teardown(iface) {
	let ri = PUB.read_intent(iface);
	if (ri.state == 'absent')
		return null;
	if (ri.state == 'valid' && (ri.intent.run !== false ||
	    (ri.intent.teardown != 'disable' && ri.intent.teardown != 'delete')))
		return null;
	return write_intent(iface, { run: false, reason: 'enabled' });
}

// Asks for the stop of instance `name` (interface `iface`) with teardown
// `kind` and publishes: { ok, released, why? }. `released`: the
// publication no longer holds anything of the instance (its engine stopped,
// its files and, for disable and delete, its TUN gone, its claims
// released); only meaningful for a disabled or deleted instance.
function stop_with(name, iface, kind) {
	let why = write_teardown(iface, kind);
	if (why != null)
		return { ok: false, released: false, why: why };
	let p = io.publish(name);
	// Its release is established only from a state that can be read.
	let pb = pub_of(name);
	if (pb.why != null)
		return { ok: false, released: false, why: 'the stop is not confirmed: ' + pb.why +
			((p.engines != null) ? ' (' + p.engines + ')' : '') };
	let inst = pb.inst;
	let debt = (inst != null) ? inst.stop_debt : null;
	if (debt != null)
		return { ok: false, released: false, why: 'the engine could not be stopped: ' + debt };
	if (p.ok !== true)
		return { ok: false, released: false, why: p.error || p.engines || 'the publication failed' };
	if (p.engines != null && inst != null && type(inst.engine) == 'object')
		return { ok: false, released: false, why: p.engines };
	return { ok: true, released: inst == null };
}

// The engine instance `name` runs (interface `iface`) stopped by the
// publisher, its TUN, claims and guards kept: a change of server stops the
// engine of the server before writing the next one. Nothing to do when no
// engine is published. { ok } or { why }.
function stop_engine(name, iface) {
	let pb = pub_of(name);
	if (pb.why != null)
		return { why: pb.why };
	let inst = pb.inst;
	if (inst == null || type(inst.engine) != 'object')
		return { ok: true };
	let why = write_intent(iface, { run: false, reason: 'server_change' });
	if (why != null)
		return { why: why };
	let p = io.publish(name);
	pb = pub_of(name);
	if (pb.why != null)
		return { why: 'the stop is not confirmed: ' + pb.why + ((p.engines != null) ? ' (' + p.engines + ')' : '') };
	inst = pb.inst;
	if (inst != null && inst.stop_debt != null)
		return { why: 'the engine could not be stopped: ' + inst.stop_debt };
	if (p.ok !== true)
		return { why: p.error || p.engines || 'the publication failed' };
	if (inst != null && type(inst.engine) == 'object')
		return { why: 'the engine is still running' };
	return { ok: true };
}

// ── netifd's guards ──────────────────────────────────────────────────────

// Reloads the firewall or odhcpd (`kind`), begun after debt `token` was
// recorded (burrow.routing owe, owed_token): an accepted reload pays that
// debt and no newer one (burrow.routing paid). Bool.
function reload_paid(kind, token) {
	let done = (kind == 'firewall') ? io.reload_firewall() : io.reload_odhcpd();
	return (done && _routing.paid(kind, token)) ? true : false;
}

// Enforces the routing of `s` (routing.enforce: for a process instance the
// steering rule, the prohibit rules and the floor; no resolvers on its
// interface) and commits and loads what changed: { ok, uci, why? }.
function enforce_guards(uci, s) {
	let routing = _routing.enforce(uci, s);
	for (let note in (routing.notes || []))
		io.log('routing: ' + note);
	let failed = [];
	// The reload of the firewall or of odhcpd a change needs is recorded as
	// owed (burrow.routing owe) before the change is committed, and a change
	// whose debt cannot be recorded is not committed: it is left to the next
	// enforcement, which finds it again. A refused reload stays owed and is
	// paid by the next enforcement, which may find nothing to change.
	// The debt and the commit are one step under the debts' lock
	// (burrow.routing owe_committing): no other writer's reload is begun
	// and paid with this debt before this change is committed.
	let reloaded = function(conf, kind, changed) {
		if (changed) {
			let oc = _routing.owe_committing([ kind ], () => uci.commit(conf));
			if (oc.tokens == null) {
				uci.revert(conf);
				push(failed, conf + ' (its reload could not be recorded as owed, so nothing of it is committed)');
			} else if (!oc.done)
				push(failed, conf);
			else if (!reload_paid(kind, oc.tokens[kind]))
				push(failed, kind + ' reload');
			return;
		}
		let owed = _routing.owed_token(kind);
		if (owed != null && !reload_paid(kind, owed))
			push(failed, 'a ' + kind + ' reload owed from before');
	};
	reloaded('firewall', 'firewall', routing.changed_firewall);
	if (routing.changed_network) {
		if (!uci.commit('network'))
			push(failed, 'network');
		else if (!io.settle_network())
			push(failed, 'network reload');
	}
	reloaded('dhcp', 'odhcpd', routing.changed_dhcp);
	if (routing.changed_network || routing.changed_firewall || routing.changed_dhcp)
		uci = cursor();
	return length(failed) ? { ok: false, uci: uci, why: 'could not commit ' + join(', ', failed) } : { ok: true, uci: uci };
}

// Why the guards of process instance `name` (settings `s`) are not
// confirmed, or null: published and activated (activated_epoch), the
// publication's table in the kernel with each claimed device in its guarded
// set and netifd's prohibit rules (burrow.activation guards_why), the
// steering rule of each claimed device into the instance's table and
// the floor of that table, IPv4 and IPv6.
function guards_why(uci, name, s) {
	let ps = pubstate();
	if (ps == null)
		return PUB_UNREADABLE;
	let inst = ps.instances[name];
	if (type(inst) != 'object')
		return 'nothing of the instance is published';
	if (type(inst.claim_refused) == 'array' && length(inst.claim_refused))
		return 'claim refused: ' + inst.claim_refused[0].net + ' (' + inst.claim_refused[0].why + ')';
	let claims = (type(inst.last_safe_claims) == 'array') ? inst.last_safe_claims : [];
	if (!length(claims))
		return 'no network is claimed';
	if (type(inst.activated_epoch) != 'int')
		return 'protection_not_activated';
	let why = io.activation_guards(claims, inst.tun, ps.epoch);
	if (why != null)
		return why;
	let table = s.routing_table;
	if (type(table) != 'string' || table == '')
		return 'the instance has no routing table';
	let id = _tunnel.table_id(table);
	let same_table = (t) => t != null && (t === table || ('' + t) === ('' + id));
	let rules = io.ip_json([ '-4', 'rule' ]);
	if (type(rules) != 'array')
		return 'the routing rules cannot be read';
	for (let c in claims) {
		let found = false;
		for (let r in rules)
			if (type(r) == 'object' && r.iif === c.dev && r.priority === LOOKUP_PRIORITY && same_table(r.table))
				found = true;
		if (!found)
			return 'the steering rule of ' + c.dev + ' is not in the kernel';
	}
	for (let fam in [ '-4', '-6' ]) {
		let routes = io.ip_json([ fam, 'route', 'show', 'table', '' + id ]);
		if (type(routes) != 'array')
			return 'the routes of table ' + table + ' cannot be read';
		let floor = false;
		for (let r in routes)
			if (type(r) == 'object' && r.type == 'blackhole' && r.dst == 'default' && r.metric === FLOOR_METRIC)
				floor = true;
		if (!floor)
			return sprintf('the %s floor of table %s is not in the kernel', (fam == '-4') ? 'IPv4' : 'IPv6', table);
	}
	return null;
}

// ── the tunnel on the interface ──────────────────────────────────────────

const TUNNEL_KEYS = [ 'endpoint_host', 'endpoint_port', 'server_name', 'upstream_protocol', 'post_quantum',
	'tls_profile', 'burrow_gateway' ];
const IFACE_KEYS = [ 'burrow_country_code', 'burrow_city_code' ];

// The tunnel on interface `iface` as it is, for putting it back: null when
// it has none.
function current_tunnel(uci, iface) {
	let sec = _tunnel.section(uci, iface);
	if (!sec)
		return null;
	let out = { sec: {}, iface: {} };
	for (let k in TUNNEL_KEYS)
		out.sec[k] = uci.get('network', sec, k);
	for (let k in IFACE_KEYS)
		out.iface[k] = uci.get('network', iface, k);
	return out;
}

function put_tunnel(uci, iface, vals, ivals) {
	let sec = _tunnel.section(uci, iface);
	if (!sec)
		sec = uci.add('network', _tunnel.section_type('process', iface));
	uci.set('network', sec, 'interface', iface);
	if (uci.get('network', iface, _routing.MARK + '_routing') == '1')
		uci.set('network', sec, 'route_allowed_ips', '1');
	for (let k in TUNNEL_KEYS)
		if (vals[k] != null)
			uci.set('network', sec, k, vals[k]);
		else if (uci.get('network', sec, k) != null)
			uci.delete('network', sec, k);
	for (let k in IFACE_KEYS)
		if (ivals[k] != null)
			uci.set('network', iface, k, ivals[k]);
		else if (uci.get('network', iface, k) != null)
			uci.delete('network', iface, k);
}

// The interface's own options a process tunnel needs: its table (netifd's
// `from <address> lookup <table>` rule, which the router's own probe
// through the TUN depends on under a strict rp_filter) and its MTU.
function put_iface_options(uci, iface, s) {
	if (s.routing_table && s.routing_table != '') {
		uci.set('network', iface, 'ip4table', s.routing_table);
		// The steering rules name the table the TUN's route goes into
		// (burrow.tun ensure reads it from here): they go with it in the
		// same commit, a rotation's included.
		_routing.align_steer_tables(uci, iface);
	}
	if (uci.get('network', iface, 'mtu') == null)
		uci.set('network', iface, 'mtu', '' + (s.mtu || DEFAULT_MTU));
}

// Writes tunnel `t` (contract validate_tunnel) of `server` on interface
// `iface` and commits it. Bool.
function write_tunnel(uci, iface, t, server, s) {
	let o = (type(t.options) == 'object') ? t.options : {};
	put_tunnel(uci, iface, {
		endpoint_host: t.endpoint_host, endpoint_port: '' + t.endpoint_port, server_name: t.server_name,
		upstream_protocol: (o.upstream_protocol != null) ? '' + o.upstream_protocol : null,
		post_quantum: (o.post_quantum != null) ? (o.post_quantum ? '1' : '0') : null,
		tls_profile: (o.tls_profile != null) ? '' + o.tls_profile : null,
		burrow_gateway: server.id
	}, { burrow_country_code: server.country || null, burrow_city_code: server.city_code || null });
	put_iface_options(uci, iface, s);
	return io.commit_network(uci);
}

function restore_tunnel(uci, iface, saved, s) {
	if (saved == null) {
		let sec = _tunnel.section(uci, iface);
		if (sec)
			uci.delete('network', sec);
	} else {
		put_tunnel(uci, iface, saved.sec, saved.iface);
		put_iface_options(uci, iface, s);
	}
	return io.commit_network(uci);
}

// Waits (bounded) until the TUN of `iface` is ready to attach: { ok } or
// { why }.
function wait_attach(iface, mtu) {
	let uid = io.engine_uid();
	if (uid == null)
		return { why: 'the engine user fails its check' };
	let t0 = io.mono_ms(), last = t0, left = ATTACH_WAIT_MS, still = 0;
	for (;;) {
		let why = io.attach_why(iface, uid, mtu);
		if (why == null)
			return { ok: true };
		let t = io.mono_ms();
		if (type(t) != 'int' || type(last) != 'int')
			return { why: why };
		if (t > last)
			left -= t - last;
		else
			still++;
		last = t;
		if (left <= 0 || still > int(ATTACH_WAIT_MS / 200) + 2)
			return { why: why };
		io.sleep(200);
	}
}

// Why reconcile answer `rc` does not show the engine running (seen with
// its generation), or null. `queued`: an intent to run written is enough
// (the publication may still be starting it).
function engine_why(rc, queued) {
	if (type(rc) != 'object' || rc.ok === false && rc.error != null && rc.run == null)
		return 'the reconcile failed: ' + ((type(rc) == 'object') ? rc.error : 'no answer');
	if (rc.run !== true)
		return 'the engine does not run: ' + rc.reason;
	if (queued !== true && type(rc.identity) != 'object')
		return 'the engine was not seen running' + ((rc.error != null) ? ' (' + rc.error + ')' : '');
	return null;
}

// One candidate: write, gate, the TUN, ifup, ready to attach, reconcile,
// verify.
// The engine of the server before is stopped first (try_candidates).
// { ok, identity } or { why }.
function attach(uci, name, s, iface, t, server) {
	if (!write_tunnel(uci, iface, t, server, s))
		return { why: 'the tunnel could not be written to the interface' };
	// The gate: nothing comes up before the guards are confirmed.
	let why = guards_why(uci, name, s);
	if (why != null)
		return { why: 'protection_not_confirmed: ' + why, gate: true };
	if (uci.get('network', iface, 'auto') != '1') {
		uci.set('network', iface, 'auto', '1');
		if (!uci.commit('network'))
			return { why: 'the interface could not be set to come up' };
	}
	// The TUN is the core's (burrow.tun): made before netifd is asked to
	// bring the interface up on it. `ifup` is a reload, then the interface
	// down and up: netifd may clear the device and the link goes down, which
	// takes the address and the route with it. The reconcile below (rule 6)
	// puts them back before an engine is let attach.
	let tw = io.ensure_tun(uci, iface);
	if (type(tw) != 'object' || tw.ok !== true)
		return { why: 'the TUN could not be made ready: ' + ((type(tw) == 'object' && tw.why != null) ? tw.why :
			'no answer') };
	if (!io.ifup(iface))
		return { why: iface + ' did not come up' };
	let mtu = int(uci.get('network', iface, 'mtu') || DEFAULT_MTU);
	let ready = wait_attach(iface, mtu);
	if (!ready.ok)
		return { why: 'not ready to attach: ' + ready.why };
	let rc = io.reconcile(name, { wait_ms: START_WAIT_MS, held: true });
	let ew = engine_why(rc);
	if (ew != null)
		return { why: ew };
	let v = io.verify(name, s.verify_timeout, rc.identity, uci);
	if (type(v) != 'object' || v.ok !== true)
		return { why: 'no answer through the tunnel' + ((type(v) == 'object' && v.why) ? ' (' + v.why + ')' : '') };
	return { ok: true, identity: rc.identity };
}

// The servers to try: the pinned one, or a draw from the selection.
// { list } or { error }.
function candidates(res, exclude) {
	let s = res.s;
	const SEL = require('burrow.select');
	let cache = { path: _common.cache_file_path(s) };
	if (!require('burrow.cache').cache_head(cache.path))
		return { error: 'server list not available; refresh the cache first' };
	if (_common.exit_pinned(s)) {
		if (s.fixed_server == null || s.fixed_server == '')
			return { error: 'the exit is set to a specific server, but no server is pinned' };
		let relay = SEL.by_id(cache, s.fixed_server, s.tier);
		if (!relay)
			return { error: 'configured server not found in cache' };
		return { list: [ relay ], pinned: true };
	}
	let budget = s.max_retries || MOST_CANDIDATES;
	if (budget > MOST_CANDIDATES)
		budget = MOST_CANDIDATES;
	let sel = SEL.sample(cache, s, budget, exclude);
	if (!sel.ok)
		return { error: (cache.error == 'busy') ? 'the server list is being read by other work; try again shortly'
			: 'server list not available; refresh the cache first' };
	if (!length(sel.list))
		return { error: 'no matching server found for the current selection' };
	return { list: sel.list };
}

// Tries `list` on instance `name`; none answers: the tunnel `saved` is put
// back and reconciled. Before each server is written, and before the one
// before is put back, the engine running is stopped and its stop
// confirmed (stop_engine): one that cannot be stopped ends the attempt,
// with nothing more written. The apply's answer.
function try_candidates(uci, res, iface, list, saved, what) {
	let s = res.s, name = s.name;
	let tried = [];
	let stuck = null;
	for (let server in list) {
		let tr = io.tunnel({ ...res, uci: uci }, server);
		let problems = (type(tr) == 'object' && tr.ok === true) ? C.validate_tunnel(tr.tunnel, res.caps)
			: [ (type(tr) == 'object' && type(tr.error) == 'object') ? tr.error.message : 'no tunnel' ];
		if (length(problems)) {
			push(tried, server.id + ': ' + problems[0]);
			continue;
		}
		let sp = stop_engine(name, iface);
		if (!sp.ok) {
			stuck = sp.why;
			break;
		}
		let a = attach(uci, name, s, iface, tr.tunnel, server);
		if (a.ok)
			return { state: 'success', interface: iface, gateway: server.id,
				endpoint: tr.tunnel.endpoint_host + ':' + tr.tunnel.endpoint_port, restarted: true };
		push(tried, server.id + ': ' + a.why);
		io.log(sprintf('%s: %s %s failed: %s', name, what, server.id, a.why));
		// The gate refused: no other server changes that.
		if (a.gate)
			break;
	}
	let restored = false, unrestored = null, gw = null;
	if (stuck == null && saved != null) {
		let sp = stop_engine(name, iface);
		if (!sp.ok)
			stuck = sp.why;
		else if (!restore_tunnel(uci, iface, saved, s))
			unrestored = 'the tunnel before could not be written back';
		else if ((gw = guards_why(uci, name, s)) != null)
			unrestored = 'protection_not_confirmed: ' + gw;
		else if (!io.ifup(iface))
			unrestored = iface + ' did not come up';
		else {
			// Restored once its engine is seen running again.
			let rc = io.reconcile(name, { wait_ms: START_WAIT_MS, held: true });
			unrestored = engine_why(rc);
			restored = (unrestored == null);
		}
	}
	// The engine that could not be stopped keeps its tunnel: the reconcile
	// puts its intent back as it was.
	let back = null;
	if (stuck != null)
		back = engine_why(io.reconcile(name, { wait_ms: 0, held: true }), true);
	// Not restored: the instance stays enabled with what is written, and the
	// tick's reconcile and recovery (burrow.reconcile tick_jobs) take it
	// from there.
	return failure('could not reach any server for the current selection' + (restored ?
		'; restored the previous connection' : '') + ((unrestored != null) ? '; the previous connection was not ' +
		'restored (' + unrestored + '); the daemon tries again' : '') + ((stuck != null) ? '; the engine running ' +
		'could not be stopped (' + stuck + '), nothing more was written' + ((back != null) ? ' (' + back + ')' : '') :
		'') + (length(tried) ? ' (' + join('; ', tried) + ')' : ''), { interface: iface, restored: restored });
}

// ── Connect ──────────────────────────────────────────────────────────────

// A Connect is owed from its enforcement (step 4: netifd's guards committed
// and loaded) until it answers, and after it when it stopped at step 5 (the
// guards not confirmed): the record, in the publisher's run directory, says
// it is to be done (again) once they are. A Connect that ends before its
// enforcement owes nothing.
// Any other answer of a Connect forgets it; so do a Disable, Delete, Clear,
// sign-out or change of account.
function owed_path(name) {
	return PUB.TUNNEL_DIR + '/connect-owed-' + name;
}

// Whether a Connect of process instance `name` is owed.
function connect_owed(name) {
	if (!_common.validate_instance(name))
		return false;
	let st = stat(owed_path(name));
	return st != null && st.type == 'file';
}

// The record, written once the Connect's enforcement is done: the run
// directory is created as the publisher creates it (mode 0710) when this is
// the first thing there since the boot.
function owe_connect(name) {
	if (!stat(PUB.TUNNEL_DIR) && mkdir(PUB.TUNNEL_DIR, 0o710))
		chmod(PUB.TUNNEL_DIR, 0o710);
	return _common.atomic_write(owed_path(name), '{}\n', 0o600) ? true : false;
}

function forget_connect(name) {
	if (_common.validate_instance(name))
		unlink(owed_path(name));
}

// Whether `claims` (published) hold every network of `nets`.
function holds_all(claims, nets) {
	for (let n in nets)
		if (!length(filter(claims || [], (c) => type(c) == 'object' && c.net == n)))
			return false;
	return true;
}

// Connect (apply) of process instance `name`, under its lock (the caller,
// burrow.apply apply, holds it). The order is at the top of this module.
function connect_steps(uci, name) {
	let res = I.resolve(uci, name);
	let s = res.s;
	if (!res.ok)
		return failure(res.error, { runnable: false });
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return failure('invalid interface name');
	// 1. Claim admission, before anything is committed or published.
	let nets = s.source_networks || [];
	if (!length(nets))
		return failure('choose at least one network to protect; nothing was changed');
	let adm = io.admission(uci, name, nets);
	if (type(adm) != 'object' || length(adm.refused || []))
		return failure(sprintf('claim refused: %s (%s); nothing was changed',
			(type(adm) == 'object') ? adm.refused[0].net : nets[0],
			(type(adm) == 'object') ? adm.refused[0].why : 'admission failed'),
			{ claim_refused: (type(adm) == 'object') ? adm.refused : null });
	// 2. The claims committed and published.
	let tw = withdraw_teardown(iface);
	if (tw != null)
		return failure('the intent of its engine cannot be written (' + tw + '); nothing was changed');
	let was_enabled = s.enabled;
	if (!was_enabled && !set_enabled(uci, name, true))
		return failure('the configuration could not be written; nothing was changed');
	s.enabled = true;
	io.reset_recovery(name);
	let p = io.publish(name);
	let pb = pub_of(name);
	let inst = pb.inst;
	if (p.ok !== true || inst == null || !holds_all(inst.last_safe_claims, nets)) {
		let why = (p.ok !== true) ? (p.error || 'the publication failed') : (pb.why != null) ? pb.why
			: 'the publication does not hold ' + join(', ', nets);
		if (!was_enabled) {
			if (!set_enabled(uci, name, false))
				return failure('the guards of its networks could not be published (' + why + '), and it could not ' +
					'be set back to a draft (the configuration could not be written): it stays enabled, and what is ' +
					'published stays');
			// Published again as a draft; one that fails is the tick's to
			// retry: a disabled instance the publication still holds is a
			// publication owed (claims_owed), until one releases it.
			let back = io.publish(name);
			if (back.ok !== true)
				io.log(sprintf('%s: the draft could not be published again (%s); the daemon retries', name,
					back.error || 'the publication failed'));
			return failure('the guards of its networks could not be published (' + why + '); it stays a disabled draft');
		}
		return failure('the guards of its networks could not be published (' + why + '); what was guarded stays guarded');
	}
	// 3. The profile.
	let problems = _tunnel.validate_profile(uci, _tunnel.force({ ...s }), res.caps);
	if (length(problems))
		return failure('profile invalid: ' + problems[0] + '; it stays enabled with its guards: its networks are ' +
			'blocked, not leaking', { protected: true });
	// 4. netifd's guards.
	let en = enforce_guards(uci, s);
	uci = en.uci;
	if (!en.ok)
		return failure('its routing guards could not be loaded (' + en.why + '); what is published stays');
	// Owed from here until it answers (connect): the tick can finish it,
	// since what it waits for (the activation) is the tick's own.
	let owed = owe_connect(name);
	// 5. The activation, as the user's action, then the guards confirmed.
	// Not confirmed: the reason is the activation's own when it was not
	// committed, and the rest is owed to the tick.
	let rc = io.reconcile(name, { user: true, wait_ms: 0, held: true });
	let why = guards_why(uci, name, s);
	if (why != null) {
		const NOT = 'protection_not_activated';
		if (why == NOT)
			why = (type(rc) == 'object' && type(rc.reason) == 'string' && index(rc.reason, NOT + ': ') == 0)
				? substr(rc.reason, length(NOT) + 2) : 'its activation was not committed';
		if (!owed)
			return failure(NOT + ': ' + why + '; its networks stay blocked; connect again once it is activated',
				{ protected: true });
		return failure(NOT + ': ' + why + '; its networks stay blocked, and the router finishes connecting by ' +
			'itself once they are protected', { protected: true, connect_owed: true });
	}
	// 6. The registration.
	res = I.resolve(uci, name);
	if (!res.ok)
		return failure(res.error, { runnable: false });
	let kr = R.ensure(uci, res, true);
	if (!kr.ok)
		return failure(kr.error.message, { code: kr.error.code, protected: true });
	uci = cursor();
	// The interface exists now (the registration wrote it): the routing is
	// enforced on it as well, its stamp included, which the tunnel's route
	// into its table follows (put_tunnel).
	en = enforce_guards(uci, s);
	uci = en.uci;
	if (!en.ok)
		return failure('its routing guards could not be loaded (' + en.why + '); what is published stays',
			{ protected: true });
	// 7. The candidates.
	let cand = candidates(res, null);
	if (cand.error != null)
		return failure(cand.error, { protected: true });
	return try_candidates(uci, res, iface, cand.list, current_tunnel(uci, iface), 'connect to');
}

function connect(uci, name) {
	let r = connect_steps(uci, name);
	if (type(r) != 'object' || r.connect_owed !== true)
		forget_connect(name);
	return r;
}

// The daemon's tick: the Connect owed of process instance `name`
// (connect_owed), done once its guards are confirmed, as the user's Apply
// does it, under the instance's lock and asked again there: a Connect that
// still holds the lock is not done twice (the next tick looks again), and
// one that answered meanwhile settled it. What that answered, or null when
// none is owed, the lock is held, or the guards are not confirmed yet.
function finish_connect(name) {
	if (!connect_owed(name))
		return null;
	let r = R.with_instance(name, function() {
		if (!connect_owed(name))
			return null;
		let uci = cursor();
		let s = _common.load_settings(uci, name);
		if (!s.enabled || !_tunnel.is_process(uci, name)) {
			forget_connect(name);
			return null;
		}
		if (guards_why(uci, name, s) != null)
			return null;
		return connect(uci, name);
	}, 0);
	if (type(r) != 'object' || r.ok === false)
		return null;
	io.log(sprintf('%s: its networks are protected now: the Connect it owed is finished: %s', name,
		(type(r) == 'object' && r.state == 'success') ? 'connected via ' + (r.gateway || '?')
		: (type(r) == 'object' && r.error != null) ? r.error : 'it failed'));
	return r;
}

// ── Rotate ───────────────────────────────────────────────────────────────

// Another server for process instance `name`, under its lock: the
// candidates other than the current one, each through the same gate,
// `ifup`, reconcile and verify; none answers: the current one is put back.
function rotate(uci, name) {
	let res = I.resolve(uci, name);
	let s = res.s;
	if (!res.ok)
		return { skipped: true, reason: res.error, runnable: false };
	if (_common.exit_pinned(s))
		return { skipped: true, reason: 'fixed server configured' };
	if (!s.enabled)
		return { skipped: true, reason: 'the instance is disabled' };
	let iface = _common.validate_interface(s.interface);
	let saved = iface ? current_tunnel(uci, iface) : null;
	if (saved == null)
		return { skipped: true, reason: 'instance has no tunnel yet; apply first' };
	let why = guards_why(uci, name, s);
	if (why != null)
		return { error: 'protection_not_confirmed: ' + why };
	let cand = candidates(res, saved.sec.burrow_gateway);
	if (cand.error != null)
		return { error: cand.error };
	io.reset_recovery(name);
	let r = try_candidates(uci, res, iface, cand.list, saved, 'rotation to');
	if (r.state == 'success')
		return { ok: true, server: r.gateway, interface: iface, endpoint: r.endpoint };
	return { error: r.error, restored: r.restored };
}

// ── Disable, Delete ──────────────────────────────────────────────────────

// netifd's guards of a disabled or deleted process instance (`s`) given
// back, its interface down and kept down: only once its stop is confirmed.
function release_guards(uci, s, iface) {
	s = { ...s, enabled: false };
	let en = enforce_guards(uci, s);
	uci = en.uci;
	let failed = en.ok ? [] : [ en.why ];
	if (_routing.reconcile_endpoint_guard(uci, { interface: iface, enabled: false })) {
		if (!io.commit_network(uci)) {
			uci.revert('network');
			push(failed, 'could not commit the endpoint guard\'s removal');
		} else if (!io.settle_network())
			push(failed, 'netifd did not take the endpoint guard\'s removal');
	}
	if (uci.get('network', iface) != null && uci.get('network', iface, 'auto') != '0') {
		uci.set('network', iface, 'auto', '0');
		if (!io.commit_network(uci)) {
			uci.revert('network');
			push(failed, 'could not keep the interface down');
		}
	}
	// The stop is confirmed (the engine stopped, its TUN deleted): `ifdown`
	// only brings netifd's view along; the interface stays down (auto 0).
	io.ifdown(iface);
	return length(failed) ? { ok: false, uci: uci, why: join('; ', failed) } : { ok: true, uci: uci };
}

// Disable (disconnect) of process instance `name`, under its lock: the
// instance disabled, its engine stopped with teardown `disable` (the TUN
// deleted), and only then its guards given back. { ok, interface } or
// { error, code }.
function disable(uci, name) {
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { error: 'invalid interface name' };
	if (s.enabled && !set_enabled(uci, name, false))
		return { error: 'the configuration could not be written; nothing was changed', code: 'state' };
	io.reset_recovery(name);
	forget_connect(name);
	let st = stop_with(name, iface, 'disable');
	if (!st.ok || !st.released)
		return { error: sprintf('%s is disabled, but %s; its networks stay guarded (blocked) until the stop is ' +
			'confirmed, which the daemon retries', name, st.why || 'its protected networks are not released yet'),
			code: 'provider' };
	let rg = release_guards(uci, s, iface);
	if (!rg.ok)
		return { error: sprintf('%s is stopped, but its routing guards could not be given back (%s)', name, rg.why),
			code: 'provider' };
	return { ok: true, interface: iface };
}

// Drops instance `name`'s keys from its account's store: the account of
// its registration `rec`, or (the record already forgotten by an action
// asked before) the instance's own (`s`). Only that instance's keys: the
// account's session and every other instance's stay. Null, or why not.
function drop_keys(name, rec, s) {
	const CTX = require('burrow.ctx');
	let acct = (rec && _common.validate_account_id(rec.account)) ? rec.account
		: (_common.validate_account_id(s.account) ? s.account : null);
	let scope = (acct != null) ? { kind: 'account', id: acct } : null;
	if (scope && stat(CTX.store_path(scope)) && !CTX.drop_instance_secrets(scope, name))
		return 'its keys could not be removed from the account\'s store';
	return null;
}

// Whether instance `name` has nothing left in the registration store (no
// registration, no address); false also when the store cannot be read.
function store_clean(name) {
	let ld = R.load_all();
	return ld.error == null && type(ld.all) == 'object' && ld.all[name] == null;
}

// Delete of process instance `name`, under its lock: disabled, its engine
// stopped with teardown `delete`; once that is confirmed, its registration
// given up and forgotten and its address released, then its guards given
// back, its interface, tunnel and floor deleted, then its section. A stop
// that is not confirmed deletes nothing and says so; a registration or an
// address the store still holds keeps the instance (disabled, guarded), and
// so do guards that cannot be given back and an interface or tunnel that
// cannot be removed from the network configuration (disabled): its section
// goes last, so the delete can be asked again and leaves nothing behind.
function remove(uci, name, res) {
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { error: 'invalid interface name' };
	if (s.enabled && !set_enabled(uci, name, false))
		return { error: 'the configuration could not be written; nothing was deleted', code: 'state' };
	io.reset_recovery(name);
	forget_connect(name);
	let st = stop_with(name, iface, 'delete');
	if (!st.ok || !st.released)
		return { error: sprintf('%s was not deleted: %s; it is disabled, its networks stay guarded (blocked), and ' +
			'the delete can be asked again once the stop is confirmed', name,
			st.why || 'its protected networks are not released yet'), code: 'provider' };
	// What the store holds must be known: one that cannot be read is not one
	// without a registration.
	let rr = R.read_record(name);
	if (rr.state == 'unknown')
		return { error: sprintf('%s was not deleted: its engine is stopped, but the registration store cannot be read ' +
			'(%s); it is disabled, its networks stay guarded (blocked), and the delete can be asked again', name, rr.why),
			code: 'state' };
	let rec = rr.rec;
	let unreg = R.unregister(uci, (type(res) == 'object' && res.ok) ? res : null, name, function() {
		// The store first: the configuration is what a retry starts from.
		if (!store_clean(name)) {
			require('burrow.alloc').drop(name);
			if (!store_clean(name))
				return { ok: false, kept: true };
		}
		// Its keys in the account's store (the registration's give-up drops
		// them; a drop that failed there is asked again, and checked).
		let kd = drop_keys(name, rec, s);
		if (kd != null)
			return { ok: false, why: kd };
		let off = { ...s, enabled: false, auto_routing: false, killswitch: false, ipv6_mode: 'off', vpn_dns: 'off',
			source_networks: [] };
		// Then the guards and the network: the section goes only once they
		// are gone, so a retry still finds what is left of them.
		let rg = release_guards(uci, off, iface);
		uci = rg.uci;
		if (!rg.ok)
			return { ok: false, why: 'its routing guards could not be given back (' + rg.why + ')' };
		let sec = _tunnel.section(uci, iface);
		for (let n = 0; n < 64 && sec; n++) {
			uci.delete('network', sec);
			sec = _tunnel.section(uci, iface);
		}
		if (uci.get('network', iface) != null && uci.get('network', iface, 'vpn_type') == 'burrow')
			uci.delete('network', iface);
		if (!io.commit_network(uci)) {
			uci.revert('network');
			return { ok: false, why: 'its interface and tunnel could not be removed from the network configuration' };
		}
		// netifd takes the removal now, or it is recorded as owed (the tick
		// pays it); neither: the section stays, for the delete asked again.
		if (!io.settle_network()) {
			if (!_routing.network_pending())
				return { ok: false, why: 'netifd did not take the removal of its interface, and it could not be ' +
					'recorded as owed' };
			io.log(sprintf('%s: netifd did not take the removal of its interface yet; it is owed and retried', name));
		}
		uci.delete('burrow', name);
		if (!uci.commit('burrow')) {
			uci.revert('burrow');
			return { ok: false, why: 'its section could not be removed from the configuration' };
		}
		return { ok: true };
	}, true);
	if (type(unreg.local) != 'object' || unreg.local.kept === true)
		return { error: sprintf('%s was not deleted: it is stopped, but its registration or its tunnel address ' +
			'could not be removed from the registration store; it stays disabled and guarded, and the delete can ' +
			'be asked again', name), code: 'state' };
	if (unreg.local.ok !== true)
		return { error: sprintf('%s was not deleted: it is stopped and given up, but %s; it stays disabled, and ' +
			'the delete can be asked again', name, unreg.local.why || 'its configuration could not be removed'),
			code: 'state' };
	require('burrow.activation').reset_backoff(name);
	return { ok: true, deleted: name, interface: iface };
}

// ── Clear, sign-out ──────────────────────────────────────────────────────

// The engine of process instance `name` stopped with teardown `clear`
// (every configuration of it deleted: no secret outlives the action), the
// instance left enabled with every guard: { ok } or { ok: false, why }.
function stop_keep_guards(uci, name) {
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { ok: false, why: 'invalid interface name' };
	io.reset_recovery(name);
	forget_connect(name);
	let st = stop_with(name, iface, 'clear');
	return st.ok ? { ok: true } : { ok: false, why: st.why };
}

// The sign-out's stop of process instance `name` (stop_keep_guards), under
// its lock, waiting `wait_ms` for it: {} or { error, code }.
function logout_stop(name, wait_ms) {
	let out = R.with_instance(name, function() {
		let st = stop_keep_guards(cursor(), name);
		return st.ok ? {} : { error: st.why, code: 'provider' };
	}, wait_ms);
	if (type(out) == 'object' && out.ok === false && type(out.error) == 'object')
		return { error: out.error.message, code: out.error.code };
	return out;
}

// Clear of process instance `name`, under its lock: its engine stopped and
// its configurations deleted, its registration forgotten, then given up
// with the provider, its tunnel taken off the interface (so nothing
// connects until the next apply). Its guards and its address stay; it
// stays enabled. A store that cannot be read changes nothing. A
// registration the store cannot forget is not given up (a later Connect
// may use it: the user was told it was not cleared), and the clear can be
// asked again; so can one whose interface could not be written.
function clear(uci, name, res) {
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { error: 'invalid interface name' };
	// What the store holds must be known before anything is changed: a
	// store that cannot be read is not one without a registration.
	let ld = R.load_all();
	if (ld.error != null)
		return { error: sprintf('%s was not cleared: the registration store cannot be read (%s); nothing was ' +
			'changed, and the clear can be asked again', name, ld.error), code: 'state' };
	let st = stop_keep_guards(uci, name);
	let rr = R.read_record(name);
	if (rr.state == 'unknown')
		return { error: sprintf('%s was not cleared: the registration store cannot be read (%s); nothing was ' +
			'given up, and the clear can be asked again', name, rr.why), code: 'state' };
	let rec = rr.rec;
	if (rec && !R.forget_registration(name))
		return { error: sprintf('%s was not cleared: its registration could not be removed from the registration ' +
			'store; nothing was given up, and the clear can be asked again', name), code: 'state' };
	if (rec && type(res) == 'object' && res.ok && R.same_owner(rec, res)) {
		let r = I.call(res.provider, 'unregister_key', { instance: name, settings: res.s, uci: uci }, [ rec.registration ]);
		if (!r.ok)
			io.log(sprintf('could not unregister %s: %s', name, r.error.message));
	}
	// Its keys in the account's store go with its registration, whatever
	// the provider answered (and once forgotten, on a clear asked again).
	let kd = drop_keys(name, rec, s);
	if (kd != null)
		return { error: sprintf('%s was not cleared: its registration is forgotten, but %s; the clear can be asked ' +
			'again', name, kd), code: 'state' };
	let sec = _tunnel.section(uci, iface);
	if (sec)
		uci.delete('network', sec);
	if (uci.get('network', iface) != null) {
		if (uci.get('network', iface, R.IFACE_TAG) != null)
			uci.delete('network', iface, R.IFACE_TAG);
		uci.set('network', iface, 'auto', '0');
	}
	if (!io.commit_network(uci)) {
		uci.revert('network');
		return { error: sprintf('%s: its registration is forgotten, but its tunnel could not be taken off the ' +
			'interface; the clear can be asked again', name), code: 'state' };
	}
	io.log('cleared the registration of ' + name);
	if (!st.ok)
		return { error: sprintf('%s is cleared, but its engine could not be stopped yet (%s); the daemon retries, and ' +
			'its networks stay guarded', name, st.why), code: 'provider' };
	return { ok: true, interface: iface };
}

// ── The change of account ────────────────────────────────────────────────

// The first stage of a change of account of process instance `name` (its
// lock held by burrow.account): to another process account, its engine
// stopped with teardown `clear`, its guards and address kept; to a
// WireGuard account, its engine stopped with teardown `disable` (the TUN
// must go: the WireGuard device takes its name), its netifd guards kept
// (the steered networks stay blocked until the new account connects); its
// address goes with its registration at stage 3 (burrow.account). { ok }
// or { ok: false, error }.
function account_stop(uci, name, to_process) {
	let s = _common.load_settings(uci, name);
	let iface = _common.validate_interface(s.interface);
	if (!iface)
		return { ok: false, error: 'invalid interface name' };
	io.reset_recovery(name);
	forget_connect(name);
	if (to_process) {
		let st = stop_with(name, iface, 'clear');
		if (!st.ok)
			return { ok: false, error: st.why };
	} else {
		let st = stop_with(name, iface, 'disable');
		if (!st.ok)
			return { ok: false, error: st.why };
	}
	let sec = _tunnel.section(uci, iface);
	if (sec)
		uci.delete('network', sec);
	if (uci.get('network', iface) != null) {
		let was_process = _tunnel.is_process_iface(uci, iface);
		for (let o in [ 'addresses', R.IFACE_TAG ])
			if (uci.get('network', iface, o) != null)
				uci.delete('network', iface, o);
		uci.set('network', iface, 'auto', '0');
		if (!to_process && was_process) {
			uci.set('network', iface, 'proto', 'wireguard');
			for (let o in [ 'device', 'ipv6', _tunnel.PROCESS_MARK ])
				if (uci.get('network', iface, o) != null)
					uci.delete('network', iface, o);
		}
	}
	if (!uci.commit('network'))
		return { ok: false, error: 'could not commit the network configuration' };
	if (!to_process)
		io.ifdown(iface);
	return { ok: true };
}

// ── The daemon's tick, uninstall ─────────────────────────────────────────

// A disabled process instance whose stop was owed when it was disabled
// keeps netifd's guards until the publisher has released it: given back by
// the tick, once that happened. The instances that owe it, read only: a
// router without process instances has none.
function teardowns_owed(uci) {
	let out = [];
	for (let name in _common.list_instances(uci)) {
		if (!_tunnel.is_process(uci, name))
			continue;
		let s = _common.load_settings(uci, name);
		let iface = _common.validate_interface(s.interface);
		// Released by the publication, known from a state that can be read.
		let pb = pub_of(name);
		if (s.enabled || !iface || pb.why != null || pb.inst != null)
			continue;
		// An intent that is unknown asks for no teardown that is known: its
		// guards stay until a Disable or a Delete writes it again.
		let ri = PUB.read_intent(iface);
		if (ri.state != 'valid' || (ri.intent.teardown != 'disable' && ri.intent.teardown != 'delete'))
			continue;
		// Something of its guards still stamped in the configuration.
		let stamped = false;
		uci.foreach('network', null, function(sec) {
			if (sec[_routing.MARK] == '1' && sec.burrow_iface == iface)
				stamped = true;
		});
		if (stamped)
			push(out, name);
	}
	return out;
}

// Whether a publication is owed for the claims alone: the publication
// holds an instance that is not an enabled one (a draft set back after a
// publication that failed, a deleted one), or its state cannot be read. A
// publication that releases them settles it. Read only.
function claims_owed(uci) {
	let ps = pubstate();
	if (ps == null)
		return true;
	for (let n, inst in ps.instances) {
		if (type(inst) != 'object' || inst.stop_debt != null || type(inst.engine) == 'object')
			continue;
		if (uci.get('burrow', n) != 'instance' || !_common.load_settings(uci, n).enabled)
			return true;
	}
	return false;
}

// The guards of each of `names` given back (teardowns_owed), each under its
// lock, asked again there. The instances whose guards went.
function finish_teardowns(names) {
	let out = [];
	for (let name in names) {
		let n = name;
		let r = R.with_instance(n, function() {
			let u = cursor();
			if (!length(filter(teardowns_owed(u), (x) => x == n)))
				return false;
			let s2 = _common.load_settings(u, n);
			return release_guards(u, s2, _common.validate_interface(s2.interface)).ok;
		}, 0);
		if (r === true) {
			io.log(sprintf('%s: its stop is confirmed; its routing guards are given back', n));
			push(out, n);
		}
	}
	return out;
}

// The instances whose Connect owed can no longer be finished: no enabled
// process instance of that name (disabled, by hand in the configuration
// too, deleted, or another tunnel now). The tick runs jobs for enabled
// process instances only, so it would never look at these records again,
// and one left would be honoured long after, by a later hand-enable. Read
// only.
function stale_owed(uci) {
	let out = [];
	for (let f in (lsdir(PUB.TUNNEL_DIR) || [])) {
		let m = match(f, /^connect-owed-(.+)$/);
		if (!m || !_common.validate_instance(m[1]))
			continue;
		let n = m[1];
		if (uci.get('burrow', n) != 'instance' || !_tunnel.is_process(uci, n) || !_common.load_settings(uci, n).enabled)
			push(out, n);
	}
	return sort(out);
}

// Each of `names` (stale_owed) forgotten under its lock, asked again there
// with the configuration as it is then: an Apply that holds the lock is
// left alone (the next tick looks again). The names forgotten.
function forget_stale(names) {
	let out = [];
	for (let name in names) {
		let n = name;
		let r = R.with_instance(n, function() {
			if (!length(filter(stale_owed(cursor()), (x) => x == n)))
				return false;
			forget_connect(n);
			return true;
		}, 0);
		if (r === true) {
			io.log(sprintf('%s: it is not an enabled instance any more: the Connect it owed is forgotten', n));
			push(out, n);
		}
	}
	return out;
}

// The package's removal: every process instance's intent a stop with
// teardown `delete`, then the publication in uninstall mode (every engine
// stopped, every TUN deleted, every claim released, and with no stop owed
// the table and the engines' service deleted). { ok } or { ok: false,
// error }: a stop owed fails the removal before anything else is taken
// back.
function uninstall(uci) {
	let failed = [];
	for (let name in _common.list_instances(uci)) {
		if (!_tunnel.is_process(uci, name))
			continue;
		let iface = _common.validate_interface(_common.load_settings(uci, name).interface);
		let why = iface ? write_teardown(iface, 'delete') : null;
		if (why != null)
			push(failed, name + ': ' + why);
	}
	if (length(failed))
		return { ok: false, error: 'the stop of the engines could not be asked for: ' + join('; ', failed) };
	let p = io.publish_uninstall();
	let ps = pubstate();
	if (ps == null)
		return { ok: false, error: 'the stop of the engines is not confirmed: ' + PUB_UNREADABLE };
	let owed = [];
	for (let n, inst in ps.instances)
		if (type(inst) == 'object' && inst.stop_debt != null)
			push(owed, n + ' (' + inst.stop_debt + ')');
	if (length(owed))
		return { ok: false, error: 'the engines could not be stopped: ' + join('; ', owed) };
	if (p.ok !== true)
		return { ok: false, error: 'the guard table could not be taken back: ' + (p.error || 'the publication failed') };
	if (p.engines != null)
		return { ok: false, error: 'the engines could not be stopped: ' + p.engines };
	// The TUNs went with the stops; the rules the core made for their
	// addresses with them (burrow.tun remove). Any left (a TUN someone else
	// deleted first) are taken out here. One that stays routes only an
	// address no device has any more: said, not a reason to keep the
	// package.
	if (!io.withdraw_tun_rules())
		io.log('a routing rule of a process tunnel could not be taken out');
	return { ok: true };
}

// The removal's last step, once the package's configuration is taken back
// (burrow-uplink --uninstall): one more publication in uninstall mode, so
// the guard table is gone whatever loaded it since the first. While the
// removal runs, and once it has recorded that it ended well
// (burrow.common end_removal, burrow-uplink), every publication is the
// removal's (burrow.publish), so nothing loads it after this; the hotplug
// hook goes with the package's files. On a router without process tunnels it asks nothing. { ok } or
// { ok: false, error }.
function uninstall_last() {
	let p = io.publish_uninstall();
	if (type(p) != 'object' || p.ok !== true)
		return { ok: false, error: 'the guard table could not be taken back: ' +
			((type(p) == 'object' && p.error) ? p.error : 'the publication failed') };
	return { ok: true };
}

return { io, DEFAULT_MTU, connect, connect_owed, finish_connect, rotate, disable, remove, clear, stop_keep_guards, logout_stop, account_stop,
	teardowns_owed, claims_owed, finish_teardowns, stale_owed, forget_stale, uninstall, uninstall_last, guards_why, write_teardown, current_tunnel, write_tunnel };
