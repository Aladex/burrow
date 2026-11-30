// SPDX-License-Identifier: MIT
// Runtime status for the UI/RPC. Combines UCI config, netifd (ubus)
// interface state, the WireGuard handshake age and the credential state
// (the provider's session_status, the key registration's expiry). Never
// returns any secret.

'use strict';

import { connect } from 'ubus';
const _common = require('burrow.common');
const load_settings = _common.load_settings,
      validate_wg_key = _common.validate_wg_key,
      run = _common.run;
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _routing = require('burrow.routing');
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

function find_peer(uci, iface) {
	let found = null;
	uci.foreach('network', null, function(sec) {
		if (sec['.type'] && index(sec['.type'], 'wireguard_') == 0 && sec.interface == iface) {
			found = sec['.name'];
			return false;
		}
	});
	return found;
}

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

function status(uci, instance) {
	let res = _instance.resolve(uci, instance);
	let s = res.s;
	let iface = s.interface;
	let now = time();

	let has_key = validate_wg_key(uci.get('network', iface, 'private_key')) != null;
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
		fixed: (s.fixed_server && s.fixed_server != '') ? true : false,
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

return { status, session_info, registration_info, required_action, plan_info };
