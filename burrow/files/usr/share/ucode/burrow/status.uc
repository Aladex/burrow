// SPDX-License-Identifier: MIT
// Runtime status for the UI/RPC. Combines UCI config, netifd (ubus)
// interface state, the WireGuard handshake age and the credential state
// (the provider's session_status, the key registration's expiry). Never
// returns any secret.

'use strict';

import { connect } from 'ubus';
import { readfile } from 'fs';
const _common = require('burrow.common');
const load_settings = _common.load_settings,
      run = _common.run;
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _routing = require('burrow.routing');
const _tunnel = require('burrow.tunnel');
const _file = require('burrow.cachefile');
const _select = require('burrow.select');
const ipv6_state = _routing.ipv6_state,
      detect_routing = _routing.detect;

// Newest WireGuard handshake age in seconds for device `dev`, or null.
function handshake_age(dev) {
	let res = run([ 'wg', 'show', dev, 'latest-handshakes' ]);
	if (res.code != 0)
		return null;
	let best = 0;
	for (let line in split(trim(res.stdout || ''), '\n')) {
		let parts = split(line, '\t');
		if (length(parts) >= 2) {
			let ts = int(parts[1]);
			if (ts > best)
				best = ts;
		}
	}
	if (best == 0)
		return null;
	let age = time() - best;
	return age < 0 ? 0 : age;
}

const find_peer = _tunnel.section;

// The session of the instance's provider, as the provider reports it
// (session_status is local by contract: the UI polls this). No token is ever
// returned. An instance whose provider cannot be loaded has no session to
// report and says why.
function session_info(uci, res) {
	if (!res.ok)
		return { logged_in: false, action: res.action || 'set_account', error: res.error };
	let st = _instance.call(res.provider, 'session_status', { uci: uci, scope: res.s.scope }, []);
	if (type(st) != 'object' || type(st.logged_in) != 'bool')
		return { logged_in: false, action: 'login', error: 'the provider reported no session state' };
	let out = { logged_in: st.logged_in, action: st.logged_in ? null : (st.action || 'login') };
	if (st.expires_at != null)
		out.expires_at = st.expires_at;
	if (st.account != null)
		out.account = st.account;
	return out;
}

// The instance's key registration, as the core stored it. Its expiry is the
// real deadline: a dead session only blocks API calls, while an expired
// registration means the tunnel cannot come up at all.
function registration_info(instance, now) {
	let rec = _registration.read(instance);
	if (!rec)
		return { present: false, expires_at: 0, expired: false, days_left: null };
	let reg = rec.registration;
	let exp = (type(reg.expires_at) == 'int') ? reg.expires_at : 0;
	let left = exp ? exp - now : null;
	return {
		present: true,
		provider: rec.provider,
		// The account the registration was made under, as its record says —
		// never the instance's configured account, which differs while a
		// change of account is unfinished. Null when the record names none
		// or names something that is no account id: unknown, and treated as
		// possibly anyone's by whoever decides on ownership.
		account: _common.validate_account_id(rec.account),
		id: reg.id || null,
		expires_at: exp,
		renew_at: _registration.renew_at(rec) || 0,
		// An earlier key operation stopped between the store and the
		// interface; the daemon's next tick repairs it.
		repair_pending: rec.pending != null,
		expired: exp > 0 && left <= 0,
		days_left: (left == null) ? null : (left > 0 ? int(left / 86400) : 0)
	};
}

// What the user must do, if anything, ordered by urgency: an instance
// without a usable provider cannot run at all, an expired registration stops
// the tunnel, a missing session only stops API work. The session's action
// ('login', 'second_factor' or a provider's own id) is passed on as it is.
function required_action(session, reg) {
	if (index([ 'set_account', 'account_unavailable', 'account_change' ], session.action) >= 0)
		return session.action;
	if (session.logged_in !== true)
		return session.action || 'login';
	if (reg.present && reg.expired)
		return 'renew_key';
	return null;
}

function uplink_wait(name) {
	let st = require('burrow.underlay').park_state(name);
	return (st && st.reason != null) ? { reason: st.reason, since: st.since || 0 } : null;
}

// Runtime status of one instance. Return shape:
//   { instance, configured, enabled, fixed, interface, provider, runnable, hop_mode,
//     ipv6: { mode, active, gateway_ipv6, reason },
//     state: 'not_configured'|'disconnected'|'connecting'|'connected'|'degraded',
//     location: { country, city }, gateway, entry, endpoint ('host:port' or null),
//     latest_handshake_seconds (null or int),
//     session: {...}, registration: {...}, action_required, uplink_wait,
//     rotation: { enabled, mode, interval, time, next_run: null } }
// State machine: no key -> 'not_configured'; interface down -> 'disconnected';
// no handshake -> 'connecting'; handshake <= 180 s -> 'connected'; else
// 'degraded'. `next_run` is filled in by the caller.
// The plan of the instance's account, for a provider whose plans differ
// (capabilities.tiered): { tier, known, note }, null otherwise. `tier` is
// what the selection offers (the lowest plan while none is known); `note`
// says why the servers offered may be fewer than the plan has: the plan was
// never read, or the shared list was last fetched with a lower one and is
// being completed (burrow.service due_lists).
function plan_info(s) {
	if (s.tier == null)
		return null;
	let note = null;
	if (!s.tier_known) {
		note = 'plan not known yet: free servers only';
	} else if (s.list_key != null) {
		let h = _file.head(_common.cache_file_path(s, s.list_key));
		if (h && (type(h.fetched_tier) != 'int' || h.fetched_tier < s.tier))
			note = 'the server list is being completed for this plan';
	}
	return { tier: s.tier, known: s.tier_known === true, note: note };
}

// The entry of a multi-hop peer, beyond its id: { country, city, basis,
// same_country, zone }. `basis` is how it was chosen (burrow.select
// pick_entry: 'near', 'chosen' or 'anywhere'); `same_country` that it is in
// the exit's own country, which happens only when nothing else was left;
// `zone` the router's time zone it was chosen by, null when that zone named
// no place (or the locations were chosen). All as stamped when the entry was
// picked: a zone set since changes the next choice, not why this one was
// made. Null without an entry.
function entry_detail(uci, peer, iface) {
	let id = peer ? uci.get('network', peer, 'burrow_entry') : null;
	if (!id)
		return null;
	let country = uci.get('network', peer, 'burrow_entry_country');
	return {
		country: country,
		city: uci.get('network', peer, 'burrow_entry_city'),
		basis: uci.get('network', peer, 'burrow_entry_basis'),
		same_country: (country != null && country == uci.get('network', iface, 'burrow_country_code')),
		zone: uci.get('network', peer, 'burrow_entry_zone')
	};
}

// The pinned entry of a mode whose entry the core selects, and whether the
// live peer enters through it: { server, unmet }, null without a pin.
// `unmet` is the reason the last apply or rotation stamped when the pin could
// not be used (burrow.apply entry_pin_refusal), else 'no_peer' without any
// peer, 'not_applied' when the peer enters elsewhere or nowhere, 'unchecked'
// when that cannot be told, null when it enters through the pin.
// The peer is stamped with the server's id; the pin may be an older name of
// it (an alias), so the names are compared as the selection compares them,
// on the server list. A pin equal to the stamp, or a one-hop peer, needs no
// list. Without a readable list an alias cannot be told from another server,
// so the answer is 'unchecked' rather than a guess either way: calling a
// working pinned entry unapplied would send the user to fix what works.
function entry_pin_info(uci, s, iface, peer) {
	let pin = s.entry_fixed_server;
	if (s.mode_entry != 'select' || s.entry_mode != 'server' || pin == null || pin == '')
		return null;
	let out = { server: pin, unmet: uci.get('network', iface, 'burrow_entry_pin_unmet') };
	if (out.unmet)
		return out;
	let live = peer ? uci.get('network', peer, 'burrow_entry') : null;
	if (!peer)
		out.unmet = 'no_peer';
	else if (!live)
		out.unmet = 'not_applied';
	else if (live != pin) {
		// Best effort: no queueing for a reader slot (the watchdog runs this
		// every tick); a list that cannot be read now leaves it unchecked.
		let cache = { path: _common.cache_file_path(s), wait_ms: 0 };
		let relay = _select.by_id(cache, pin);
		out.unmet = relay ? (_select.names(relay, live) ? null : 'not_applied')
			: (cache.error ? 'unchecked' : 'not_applied');
	}
	return out;
}

// ── a process instance ───────────────────────────────────────────────────
// How long the read of the drop counter may take.
const DROPS_MOST_MS = 2000;

// What the process branch reads besides files, for a test to replace.
const process_io = {
	// The packets the engine uid's filter dropped (the counter of the
	// published table), or null; nft gets at most DROPS_MOST_MS.
	drops: function() {
		let r = _common.run_bounded([ 'nft', 'list', 'counter', 'inet', 'burrow', 'burrow_engine_drops' ],
			DROPS_MOST_MS, 4096);
		let m = (r.code == 0) ? match(r.stdout || '', /packets ([0-9]+)/) : null;
		return m ? int(m[1]) : null;
	},
	guards_why: function(claims, tun, epoch) { return require('burrow.activation').guards_why(claims, tun, epoch); },
	identity: function(pid) { return require('burrow.engine').identity(pid); },
	mono_ms: function() { return require('burrow.probe').io.mono_ms(); },
	now: time
};

// A tagged success at most this old (seconds) is connected; older, degraded.
const CONNECTED_S = 90;

// Whether IPv4 address `a` is one no internet route reaches: a private,
// shared, link-local or loopback address, which a resolver on the router's
// own networks has.
function private4(a) {
	let x = iptoarr(a);
	if (type(x) != 'array' || length(x) != 4)
		return false;
	return x[0] == 10 || x[0] == 127 || (x[0] == 172 && x[1] >= 16 && x[1] < 32) || (x[0] == 192 && x[1] == 168) ||
		(x[0] == 100 && x[1] >= 64 && x[1] < 128) || (x[0] == 169 && x[1] == 254);
}

// Whether the destination ports `spec` of a firewall redirect take in port
// 53: unset (every port), or a port or a range (a-b, a:b) that holds it.
function covers_dns(spec) {
	if (spec == null || spec == '')
		return true;
	for (let w in split('' + spec, /[ ,]+/)) {
		let m = match(w, /^([0-9]+)([-:]([0-9]+))?$/);
		if (m && int(m[1]) <= 53 && int((m[3] != null) ? m[3] : m[1]) >= 53)
			return true;
	}
	return false;
}

// The first enabled firewall redirect (fw4 DNAT) that takes the UDP DNS of
// network `net`: its zone's, IPv4, port 53. { rule, target } or null;
// target null means the router itself.
function user_dns_redirect(uci, net) {
	let zones = {};
	uci.foreach('firewall', 'zone', function(z) {
		let nets = (type(z.network) == 'array') ? z.network : split('' + (z.network || ''), /[ ]+/);
		if (z.name != null && index(nets, net) >= 0)
			zones[z.name] = true;
	});
	let found = null;
	uci.foreach('firewall', 'redirect', function(r) {
		if (found != null || r.enabled == '0' || (r.target != null && r.target != 'DNAT') || !zones[r.src] ||
		    r.family == 'ipv6' || !covers_dns(r.src_dport))
			return;
		let proto = lc(join(' ', (type(r.proto) == 'array') ? r.proto : [ r.proto || 'tcp udp' ]));
		if (!match(proto, /(^| )(udp|tcpudp|all)( |$)/))
			return;
		found = { rule: r.name || r['.name'], target: (r.dest_ip != null && r.dest_ip != '') ? r.dest_ip : null };
	});
	return found;
}

// Which way each source network's DNS goes, one entry per network:
// { net, path, line, ... }, path 'provider' (the provider's resolver,
// through the tunnel; with resolver), 'refused' (a variant whose resolver
// is not known yet: refused at the router), 'redirect' (a firewall
// redirect of the user's, which comes first, VPN DNS off or not; with
// rule, target and target_local) or 'off' (burrow does not touch it).
function dns_paths(uci, s, intent) {
	let out = [];
	let off = ((s.vpn_dns || 'off') == 'off');
	for (let net in (s.source_networks || [])) {
		let e = { net: net };
		let red = user_dns_redirect(uci, net);
		if (red != null) {
			e.path = 'redirect';
			e.rule = red.rule;
			e.target = red.target;
			e.target_local = (red.target == null) || private4(red.target);
			let to = (red.target == null) ? 'the router' : red.target;
			e.line = e.target_local
				? sprintf('DNS of %s: your firewall rule "%s" sends it to %s; names it does not know itself go wherever ' +
					'it forwards them, not necessarily through the tunnel', net, red.rule, to)
				: sprintf('DNS of %s: your firewall rule "%s" sends it to %s, through the tunnel', net, red.rule, to);
		} else if (off) {
			e.path = 'off';
			e.line = sprintf('DNS of %s: not touched by burrow (VPN DNS off): lookups go wherever the network\'s own ' +
				'settings send them, not necessarily through the tunnel', net);
		} else if (type(intent.dns4) == 'string') {
			e.path = 'provider';
			e.resolver = intent.dns4;
			e.line = sprintf('DNS of %s: the provider\'s resolver %s, through the tunnel; names only the router knows ' +
				'(its hosts, leases, local domains) do not resolve', net, intent.dns4);
		} else {
			e.path = 'refused';
			e.line = sprintf('DNS of %s: refused at the router until the provider\'s resolver is known', net);
		}
		push(out, e);
	}
	return out;
}

// The state of process instance `s` on top of `result` (the fields every
// instance has): tunnel_kind, protection { confirmed, missing, activation },
// engine { running, pid, since, restarts, gave_up, backoff_until,
// blocked_packets, reason }, liveness { age_seconds, misses }, and the
// state: disconnected (guards not confirmed, the engine not to run, not
// running, given up or backed off; engine.reason says why), connecting
// (running the desired generation, no tagged success yet), connected (a
// tagged success at most 90 s old), degraded (older). One sample of it:
// { result, coherent }, coherent when the published engine and its process
// are, after every read, what they were before them.
function process_sample(uci, s, result) {
	const PUB = require('burrow.publish');
	const E = require('burrow.engine');
	const P = require('burrow.probe');
	const A = require('burrow.activation');
	let now = process_io.now();
	let iface = _common.validate_interface(s.interface);
	// States that are unknown (burrow.publish read_pubstate, read_intent)
	// are said as such: nothing of them is shown as confirmed.
	let rd = PUB.read_pubstate();
	let ps_why = (rd.state == 'unknown') ? rd.why : null;
	let ps = (rd.state == 'valid') ? rd.ps : { instances: {} };
	let inst = (type(ps.instances[s.name]) == 'object') ? ps.instances[s.name] : {};
	let ri = iface ? PUB.read_intent(iface) : { state: 'absent' };
	let intent_why = (ri.state == 'unknown') ? ri.why : null;
	let intent = (ri.state == 'valid') ? ri.intent : {};
	result.tunnel_kind = 'process';

	// The protection of the claimed networks.
	let claims = (type(inst.last_safe_claims) == 'array') ? inst.last_safe_claims : [];
	let missing = [];
	if (ps_why != null)
		push(missing, ps_why);
	for (let c in ((type(inst.claim_refused) == 'array') ? inst.claim_refused : []))
		if (type(c) == 'object')
			push(missing, sprintf('%s is refused: %s', c.net, c.why));
	if (!length(claims)) {
		if (ps_why == null)
			push(missing, 'no network is claimed');
	}
	else {
		let gw = process_io.guards_why(claims, inst.tun, ps.epoch);
		if (gw != null)
			push(missing, gw);
		if (type(inst.activated_epoch) != 'int')
			push(missing, 'the activation is not committed');
	}
	let act = A.pending(s.name);
	let activation = null;
	if (act != null) {
		let mono = process_io.mono_ms();
		activation = { reason: act.why, failures: act.failures, reloads: act.reloads,
			next_attempt: (type(mono) == 'int' && type(act.retry_at) == 'int')
				? now + ((act.retry_at > mono) ? int((act.retry_at - mono + 999) / 1000) : 0) : null,
			next_reload: act.drain_wall };
	}
	result.protection = { confirmed: !length(missing), missing: missing, activation: activation };
	result.dns = dns_paths(uci, s, intent);

	// The engine.
	let tag = P.tag_of(inst.engine);
	let id = (tag != null) ? process_io.identity(tag.pid) : null;
	let running = tag != null && type(id) == 'object' && id.start === tag.start && id.boot === tag.boot;
	let backoff = (type(inst.backoff_until) == 'int' && inst.backoff_until > now) ? inst.backoff_until : null;
	let gave_up = type(inst.gave_up_at) == 'int' && backoff != null;
	let reason = null;
	if (ps_why != null || intent_why != null)
		reason = (ps_why != null) ? ps_why : intent_why;
	else if (ps.own_bad != null)
		reason = ps.own_bad;
	else if (inst.stop_debt != null)
		reason = 'a stop is owed: ' + inst.stop_debt;
	else if (intent.run !== true)
		reason = (type(intent.reason) == 'string') ? intent.reason : 'no intent to run';
	else if (gave_up)
		reason = 'procd gave up on the engine; backed off';
	else if (backoff != null)
		reason = 'backed off';
	else if (type(inst.refused) == 'object' && inst.refused.gen == intent.gen)
		reason = 'refused after its start: ' + inst.refused.why;
	else if (!running && type(inst.unjudged) == 'object' && inst.unjudged.gen == intent.gen)
		reason = 'started, not judged yet: ' + inst.unjudged.why + '; looked at again at the next check';
	else if (!running)
		reason = 'not running yet';
	else if (tag.gen != intent.gen)
		reason = 'an older generation runs; the new one waits for it to stop';
	result.engine = { running: running, pid: running ? tag.pid : null,
		since: (running && type(inst.engine.since) == 'int') ? inst.engine.since : null,
		restarts: (tag != null && type(inst.engine.restarts) == 'int') ? inst.engine.restarts : 0,
		gave_up: gave_up, backoff_until: backoff, blocked_packets: process_io.drops(), reason: reason };

	// Liveness: the probe record of the engine that runs, no other; a
	// success timed after now is no result.
	let rec = (running && iface) ? P.read_record(iface) : null;
	if (rec != null && !P.same_tag(rec.tag, tag))
		rec = null;
	let mono = process_io.mono_ms();
	let age = (rec != null && type(rec.ok_at) == 'int' && type(mono) == 'int' && rec.ok_at <= mono)
		? int((mono - rec.ok_at) / 1000) : null;
	result.liveness = { age_seconds: age, misses: (rec != null) ? rec.misses : 0 };

	// The same engine published, and its process the same, after the reads.
	// Unknown now: no engine is published that is known.
	let pb2 = PUB.pub_instance(s.name);
	let tag2 = (pb2.why == null && pb2.inst != null) ? P.tag_of(pb2.inst.engine) : null;
	let coherent = ((tag == null) ? tag2 == null : P.same_tag(tag, tag2));
	if (coherent && running) {
		let id2 = process_io.identity(tag.pid);
		coherent = type(id2) == 'object' && id2.start === tag.start && id2.boot === tag.boot;
	}

	if (result.configured) {
		if (!result.protection.confirmed || intent.run !== true || !running || backoff != null)
			result.state = 'disconnected';
		else if (tag.gen != intent.gen || age == null)
			result.state = 'connecting';
		else if (age <= CONNECTED_S)
			result.state = 'connected';
		else
			result.state = 'degraded';
	}
	return { result: result, coherent: coherent };
}

// The state of process instance `s` (process_sample): a sample that is not
// coherent is taken once more; when that one is not either, it says no
// liveness (never connected or degraded) and no running process (no pid,
// no since).
function process_state(uci, s, result) {
	let r = process_sample(uci, s, { ...result });
	if (r.coherent)
		return r.result;
	r = process_sample(uci, s, { ...result });
	if (r.coherent)
		return r.result;
	r.result.liveness = { age_seconds: null, misses: 0 };
	if (r.result.state == 'connected' || r.result.state == 'degraded')
		r.result.state = 'connecting';
	// Nor is any process said to run: which one it is could not be read.
	if (type(r.result.engine) == 'object')
		r.result.engine = { ...r.result.engine, running: null, pid: null, since: null,
			reason: 'the engine changed while it was read; asked again, it reads differently' };
	return r.result;
}

function status(uci, instance) {
	let res = _instance.resolve(uci, instance);
	let s = res.s;
	let iface = s.interface;
	let now = time();

	let has_key = _tunnel.configured(uci, iface);
	let peer = find_peer(uci, iface);
	let endpoint_host = peer ? uci.get('network', peer, 'endpoint_host') : null;
	let endpoint_port = peer ? uci.get('network', peer, 'endpoint_port') : null;

	let session = session_info(uci, res);
	let reg = registration_info(s.name, now);
	// Detected once and handed to both ipv6_state() calls below, so asking the
	// same question twice costs nothing extra on a path the watchdog runs on
	// every tick.
	let routing_mode = detect_routing(uci, s, false).mode;

	let result = {
		instance: s.name,
		configured: has_key,
		// Administrative master switch, distinct from the runtime state: a
		// disabled instance is deliberately down, not merely disconnected.
		enabled: s.enabled,
		// A pinned server disables rotation, so the UI hides "Rotate now".
		fixed: _common.exit_pinned(s),
		exit_mode: s.exit_mode,
		state: has_key ? 'disconnected' : 'not_configured',
		interface: iface,
		provider: s.provider,
		account: s.account,
		account_label: s.account ? uci.get('burrow', s.account, 'label') : null,
		account_pending: s.account_pending,
		plan: plan_info(s),
		runnable: res.ok,
		hop_mode: s.hop_mode,
		location: {
			country: uci.get('network', iface, 'burrow_country_code'),
			city: uci.get('network', iface, 'burrow_city_code')
		},
		gateway: peer ? uci.get('network', peer, 'burrow_gateway') : null,
		entry: peer ? uci.get('network', peer, 'burrow_entry') : null,
		entry_detail: entry_detail(uci, peer, iface),
		entry_pin: entry_pin_info(uci, s, iface, peer),
		// A mode whose entry the core selects, on a peer without an entry: the
		// live configuration is still the one-hop one from before.
		entry_missing: (s.mode_entry == 'select' && peer != null && !uci.get('network', peer, 'burrow_entry')) ? true : null,
		// Whether IPv6 goes through the tunnel and, when it does not, why —
		// the answer depends on the gateway, so it cannot be read off the
		// configuration alone. Re-answered below once the state machine has
		// run; nothing is connected yet at this point.
		ipv6: ipv6_state(uci, s, routing_mode, false),
		endpoint: endpoint_host ? (((index(endpoint_host, ':') >= 0) ? '[' + endpoint_host + ']' : endpoint_host) +
			':' + (endpoint_port || '')) : null,
		latest_handshake_seconds: null,
		session: session,
		registration: reg,
		action_required: required_action(session, reg),
		// Parked by the underlay gate: no real uplink covers the endpoint,
		// so the tunnel is kept down rather than resolved through another
		// one. { reason, since } or null.
		uplink_wait: uplink_wait(s.name),
		rotation: {
			enabled: s.rotation_enabled,
			mode: s.rotation_mode,
			interval: s.rotation_interval,
			time: s.rotation_time,
			next_run: null
		}
	};

	if (_tunnel.is_process(uci, s.name))
		return process_state(uci, s, result);

	if (!has_key)
		return result;

	// Interface up? and its L3 device name, via netifd. The connection is closed
	// immediately: status() runs on every daemon tick once the watchdog is on,
	// and one leaked connection per tick exhausts ubusd's descriptors within
	// hours — after which nothing on the router can reach ubus at all. That
	// exact bug has shipped in a router VPN client before; do not repeat it here.
	let ifup = false, l3dev = iface;
	let ub = connect();
	if (ub) {
		let st = ub.call('network.interface.' + iface, 'status', {});
		if (st) {
			ifup = st.up ? true : false;
			if (st.l3_device)
				l3dev = st.l3_device;
		}
		ub.disconnect();
	}

	let hs = handshake_age(l3dev);
	if (hs != null)
		result.latest_handshake_seconds = hs;

	if (!ifup)
		result.state = 'disconnected';
	else if (hs == null)
		result.state = 'connecting';
	else if (hs <= 180)
		result.state = 'connected';
	else
		result.state = 'degraded';

	// Now that the runtime state is known, ask again: the v6 rules can be
	// installed and entirely correct while the tunnel is down, and the card
	// must not report IPv6 as working on a tunnel that is not passing traffic.
	result.ipv6 = ipv6_state(uci, s, routing_mode, result.state == 'connected');

	return result;
}

return { status, session_info, registration_info, required_action, plan_info, process_io, CONNECTED_S };
