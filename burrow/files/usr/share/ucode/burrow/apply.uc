// SPDX-License-Identifier: MIT
// Transactional WireGuard apply. Shared by the rpcd `apply` method, the
// detached apply worker and the procd reload path.
//
// The key belongs to the instance, not to a server (burrow.registration):
// it is registered once with the instance's provider and renewed in place,
// so apply and rotation only ever change the peer — which the provider's
// peer() builds offline for each candidate server.

'use strict';

import { rand, srand } from 'math';
import { readfile, unlink, chmod, mkdir, stat } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');

// Every operation is on a named instance: there is no default one.
const NO_INSTANCE = 'a valid instance name is required; there is no default instance';
const DEFAULT_KEEPALIVE = _common.DEFAULT_KEEPALIVE,
      APPLY_STATUS_FILE = _common.APPLY_STATUS_FILE,
      APPLY_LOCK_FILE = _common.APPLY_LOCK_FILE,
      APPLY_MAX_RUNTIME = _common.APPLY_MAX_RUNTIME,
      load_settings = _common.load_settings,
      cache_file_path = _common.cache_file_path,
      validate_interface = _common.validate_interface,
      validate_instance = _common.validate_instance,
      validate_wg_key = _common.validate_wg_key,
      iso_ts = _common.iso_ts,
      log = _common.log,
      run = _common.run,
      run_ip = _common.run_ip;
const cache_head = require('burrow.cache').cache_head;
const C = require('burrow.contract');
const _select = require('burrow.select');
const sample = _select.sample,
      by_id = _select.by_id;

// Why a list that is there could not be read for a selection.
function list_unreadable(cache) {
	return (cache.error == 'busy') ? 'the server list is being read by other work; try again shortly'
		: 'server list not available; refresh the cache first';
}
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _routing = require('burrow.routing');
const enforce_routing = _routing.enforce,
      reconcile_ipv6 = _routing.reconcile_ipv6;
const _underlay = require('burrow.underlay');
const _tunnel = require('burrow.tunnel');
const _transport = require('burrow.transport');
const _source = require('burrow.source');

// Defined further down.
let reread;

// Locate the managed far-end section of the interface: the WireGuard peer
// (wireguard_<iface>) or a process tunnel's (burrowtun_<iface>).
const find_peer = _tunnel.section;

// The instance's registration, registering a key first when it has none
// (burrow.registration: register before persisting). `res` is the resolved
// instance (burrow.instance.resolve).
function ensure_registration(uci, res, held) {
	return _registration.ensure(uci, res, held);
}

// How long a connect or rotation waits for the WAN's MTU, in seconds. It is a
// matter of milliseconds; without it the tunnel gets the last one read.
const WAN_MTU_MOST_S = 3;

// The stamps of a multi-hop entry, on the peer (write_relay): burrow_<name>.
const ENTRY_STAMPS = [ 'entry', 'entry_country', 'entry_city', 'entry_basis', 'entry_zone' ];

// Snapshot the current peer { public_key, endpoint_host, endpoint_port,
// preshared_key, gateway, the entry stamps, country, city, ipv6, server,
// transport, relay } for rollback, or null. `server` is where the peer really
// leads and `transport` what carries it there, both null for a peer that
// does not say (burrow.transport server_of); `relay` is what its relay is
// written from, null over plain UDP. The MTU the tunnel ran with and the exit's
// place on the interface go with the peer: a rollback that brought the peer
// back without the place would leave that of the server it failed to reach,
// and compare the entry with that.
function current_peer(uci, iface) {
	let peer = find_peer(uci, iface);
	if (!peer)
		return null;
	let at = _transport.server_of(uci, iface);
	return {
		server: at.host,
		transport: at.transport,
		relay: at.listen ? { transport: at.transport, mode: at.mode, host: at.host, port: at.port,
			listen: at.listen.port } : null,
		public_key: uci.get('network', peer, 'public_key'),
		endpoint_host: uci.get('network', peer, 'endpoint_host'),
		endpoint_port: uci.get('network', peer, 'endpoint_port'),
		preshared_key: uci.get('network', peer, 'preshared_key'),
		allowed_ips: uci.get('network', peer, 'allowed_ips'),
		gateway: uci.get('network', peer, 'burrow_gateway'),
		entry: uci.get('network', peer, 'burrow_entry'),
		entry_country: uci.get('network', peer, 'burrow_entry_country'),
		entry_city: uci.get('network', peer, 'burrow_entry_city'),
		entry_basis: uci.get('network', peer, 'burrow_entry_basis'),
		entry_zone: uci.get('network', peer, 'burrow_entry_zone'),
		country: uci.get('network', iface, 'burrow_country_code'),
		city: uci.get('network', iface, 'burrow_city_code'),
		mtu: uci.get('network', iface, 'mtu'),
		ipv6: uci.get('network', iface, 'burrow_ipv6')
	};
}

// Put a current_peer() snapshot back, over whatever transport it was; what the
// peer in its place needed for another one goes. A snapshot of a peer that did
// not say where its server is cannot be put back.
function restore_peer(uci, iface, saved) {
	if (!saved || (exists(saved, 'transport') && saved.transport == null))
		return;
	let peer = find_peer(uci, iface);
	if (!peer)
		peer = uci.add('network', _tunnel.section_type('wireguard', iface));
	uci.set('network', peer, 'interface', iface);
	for (let k in [ 'public_key', 'endpoint_host', 'endpoint_port', 'preshared_key', 'allowed_ips' ])
		if (saved[k] != null)
			uci.set('network', peer, k, saved[k]);
		else if (k == 'preshared_key')
			uci.delete('network', peer, k);
	if (saved.relay)
		_transport.write(uci, iface, peer, saved.relay);
	else if (_transport.clear(uci, iface, peer))
		// The one start of a plain peer that write_relay did not write.
		uci.set('network', iface, 'auto', '1');
	if (saved.gateway)
		uci.set('network', peer, 'burrow_gateway', saved.gateway);
	for (let k in ENTRY_STAMPS)
		if (saved[k])
			uci.set('network', peer, 'burrow_' + k, saved[k]);
		else
			uci.delete('network', peer, 'burrow_' + k);
	for (let k in [ 'country', 'city' ])
		if (saved[k])
			uci.set('network', iface, 'burrow_' + k + '_code', saved[k]);
		else
			uci.delete('network', iface, 'burrow_' + k + '_code');
	for (let k, o in { mtu: 'mtu', ipv6: 'burrow_ipv6' })
		if (saved[k] != null)
			uci.set('network', iface, o, saved[k]);
		else
			uci.delete('network', iface, o);
}

// Write one server's peer onto the managed interface: the provider's Peer,
// and the core's normalized stamps — burrow_gateway (Server.id),
// burrow_entry (the entry server of a 'select' mode) with its country, city
// code, how it was chosen (`basis`, burrow.select pick_entry) and the
// router's time zone it was chosen by (`zone`: none, for chosen locations or
// a zone that names no place), country and city codes, and burrow_ipv6 ('1' when the server forwards IPv6 in the
// instance's hop mode). Never a provider's raw data. The key and addresses
// are not written here: burrow.registration writes them, under the
// instance's lock, so a renewal in between cannot leave the interface with
// the addresses of one registration and the key of another.
// `via` is what a transport other than plain UDP is written from
// (burrow.transport write), null over plain UDP.
function write_relay(uci, iface, server, peer, s, entry, basis, zone, via) {
	uci.set('network', iface, 'proto', 'wireguard');
	uci.set('network', iface, 'vpn_type', 'burrow');
	uci.set('network', iface, 'auto', '1');
	uci.delete('network', iface, 'burrow_ipv6_unmet');
	uci.delete('network', iface, 'burrow_entry_pin_unmet');

	if (s.routing_table && s.routing_table != '') {
		uci.set('network', iface, 'ip4table', s.routing_table);
		uci.set('network', iface, 'ip6table', s.routing_table);
	} else {
		uci.delete('network', iface, 'ip4table');
		uci.delete('network', iface, 'ip6table');
	}
	// The steering rules name the table the interface's routes are in: they
	// go with it in the same commit. A rotation writes the table from the
	// saved settings and runs no routing enforcement.
	_routing.align_steer_tables(uci, iface);

	// The user's MTU, or the automatic one. The WAN is asked once for an
	// operation, not for each of its candidates, and not waited for.
	let mtu = s.mtu;
	if (mtu == null) {
		if (!exists(s, 'wan_mtu'))
			s.wan_mtu = _routing.wan_l3_mtu(uci, WAN_MTU_MOST_S);
		mtu = _routing.automatic_mtu(uci, iface, s.wan_mtu, s.provider_mtu);
		if (s.wan_mtu != null)
			uci.set('network', iface, _routing.WAN_MTU_STAMP, '' + s.wan_mtu);
	}
	if (mtu != null)
		uci.set('network', iface, 'mtu', '' + mtu);
	else
		uci.delete('network', iface, 'mtu');

	uci.set('network', iface, 'burrow_country_code', server.country || s.country_code);
	uci.set('network', iface, 'burrow_city_code', server.city_code || s.city_code);
	uci.set('network', iface, 'burrow_ipv6', (server.ipv6 === true && s.mode_ipv6 !== false) ? '1' : '0');
	uci.set('network', iface, 'burrow_last_applied', iso_ts());

	let sec = find_peer(uci, iface);
	if (!sec)
		sec = uci.add('network', _tunnel.section_type('wireguard', iface));
	uci.set('network', sec, 'interface', iface);
	if (uci.get('network', iface, 'burrow_managed_routing') == '1')
		uci.set('network', sec, 'route_allowed_ips', '1');
	uci.set('network', sec, 'public_key', peer.public_key);
	if (via) {
		_transport.write(uci, iface, sec, via);
	} else {
		uci.set('network', sec, 'endpoint_host', peer.endpoint_host);
		uci.set('network', sec, 'endpoint_port', '' + peer.endpoint_port);
		_transport.clear(uci, iface, sec);
	}
	// 0 is a valid answer (keepalive off); only an absent one gets the default.
	// Over a relay it is not, which the gate in front of the ifup sees to
	// (burrow.underlay prepare).
	uci.set('network', sec, 'persistent_keepalive',
		'' + ((peer.persistent_keepalive != null) ? peer.persistent_keepalive : DEFAULT_KEEPALIVE));
	uci.set('network', sec, 'allowed_ips', peer.allowed_ips);
	if (peer.preshared_key)
		uci.set('network', sec, 'preshared_key', peer.preshared_key);
	else
		uci.delete('network', sec, 'preshared_key');
	uci.set('network', sec, 'burrow_gateway', server.id);
	let stamps = entry ? { entry: entry.id, entry_country: entry.country, entry_city: entry.city_code,
		entry_basis: basis, entry_zone: zone } : {};
	for (let k in ENTRY_STAMPS)
		if (stamps[k])
			uci.set('network', sec, 'burrow_' + k, stamps[k]);
		else
			uci.delete('network', sec, 'burrow_' + k);
}

// The pinned entry server (`entry_fixed_server`) of a hop mode whose entry
// the core selects, when the entry mode is 'server': { relay }, or { error }
// when it cannot be used, or null in any other mode (a pin stored for a
// switch back is not in effect). It is held to what a pinned exit is held
// to: in the list, in the account's plan, serving the hop mode. Unlike a
// pinned exit it may be in the exit's own country: the user chose it.
function pinned_entry(cache, s) {
	if (s.mode_entry != 'select' || s.entry_mode != 'server')
		return null;
	let pin = s.entry_fixed_server;
	if (pin == null || pin == '')
		return { error: 'the entry is set to a specific server, but no entry server is pinned' };
	let relay = by_id(cache, pin, s.tier);
	if (!relay)
		return { error: cache.error ? list_unreadable(cache)
			: ((s.tier != null && by_id(cache, pin)) ? sprintf('the pinned entry server %s is not in this account\'s plan', pin)
				: sprintf('the pinned entry server %s is not in the server list', pin)) };
	if (index(relay.hop_modes || [], s.hop_mode) < 0)
		return { error: sprintf('the pinned entry server %s does not serve hop mode "%s"', relay.id, s.hop_mode) };
	return { relay: relay };
}

// Why the pinned entry server cannot be used, on the interface for the
// status (burrow_entry_pin_unmet); a peer written clears it (write_relay).
function mark_entry_pin_unmet(uci, s, why) {
	let iface = validate_interface(s.interface);
	if (!iface || uci.get('network', iface) == null)
		return false;
	uci.set('network', iface, 'burrow_entry_pin_unmet', why);
	uci.commit('network');
	return true;
}

// Whether a peer saved for a rollback (current_peer) still enters as the
// instance's entry asks: in a mode whose entry the core selects it has an
// entry (a rollback never puts a one-hop peer up for a multi-hop instance),
// and with a pinned entry it is that server. One that does not is not put
// back: like a pinned exit, the pinned entry is not rolled back away from,
// and the last candidate stays written for the next attempt.
function saved_fits_entry(saved, s, pin_id) {
	if (!saved || s.mode_entry != 'select')
		return true;
	if (!saved.entry)
		return false;
	return pin_id == null || saved.entry == pin_id;
}

// Why a peer saved for a rollback is not what the settings ask for now, in
// words for "the previous connection ...", or null when it is. Over another
// transport it is not put back either: a user who left plain UDP is not
// returned to it because a server did not answer, nor the other way round.
function saved_unfit(saved, s, pin_id) {
	if (!saved)
		return null;
	let over = exists(saved, 'transport') ? saved.transport : _transport.UDP;
	if (over != _transport.wanted(s))
		return 'was not made over the transport the instance is set to';
	return saved_fits_entry(saved, s, pin_id) ? null : 'did not enter as configured';
}

// A pinned entry that cannot be used stops a connect before anything is
// written, as a pinned exit that cannot does: { error } for the caller, the
// reason stamped (not for a list that could not be read, which is no fault
// of the pin); null when there is nothing in the way.
function entry_pin_refusal(uci, cache, s) {
	// Chosen locations with none chosen: there is no entry to pick, and
	// picking anywhere would be an entry nobody asked for.
	if (s.mode_entry == 'select' && s.entry_mode == 'locations' && !length(s.entry_locations || []))
		return { error: 'the entry is set to chosen locations, but none is chosen' };
	let pin = pinned_entry(cache, s);
	if (!pin || !pin.error)
		return null;
	if (!cache.error)
		mark_entry_pin_unmet(uci, s, pin.error);
	return { error: pin.error };
}

// The peer for one candidate server, from the instance's provider. For a hop
// mode whose entry the core selects, an entry server is chosen first
// (burrow.select pick_entry, near the router's time zone unless the instance
// names entry locations); without one there is no way into this exit in that
// mode, and the candidate is skipped rather than connected single-hop. The
// apply, a rotation and the watchdog all come through here, so they all
// choose by the same rule. `env` is { res, cache, reg, uci }. Returns
// { peer, entry, entry_basis, entry_zone } or { error }.
function build_peer(env, server) {
	let s = env.res.s;
	let entry = null, basis = null, zone = null;
	let pin = pinned_entry(env.cache, s);
	if (pin) {
		// The pin is the entry, before the locations and the router's place.
		if (pin.error)
			return { error: pin.error };
		if (pin.relay.id == server.id)
			return { error: sprintf('the pinned entry server %s is this exit', server.id) };
		entry = pin.relay;
		basis = 'pinned';
	} else if (s.mode_entry == 'select') {
		// Chosen locations only in that mode; otherwise near the router (the
		// zone table is loaded only here, by a process that picks an entry
		// near it), whatever locations stay stored.
		let chosen = s.entry_mode == 'locations';
		if (chosen && !length(s.entry_locations || []))
			return { error: 'the entry is set to chosen locations, but none is chosen' };
		let place = chosen ? null : require('burrow.zones').router_place(env.uci || cursor());
		let e = _select.pick_entry(env.cache, chosen ? s : { ...s, entry_locations: [] }, server, place);
		if (!e)
			return { error: sprintf('no entry server for hop mode "%s"', s.hop_mode) };
		entry = e.server;
		basis = e.basis;
		zone = place ? place.zone : null;
	}
	let transport = _transport.wanted(s);
	let args = [ server, s.hop_mode, entry ];
	// Over plain UDP peer() is not told of transports at all.
	if (transport != _transport.UDP)
		push(args, transport);
	let r = _instance.call(env.res.provider, 'peer',
		{ instance: s.name, settings: s, uci: env.uci }, args);
	if (!r.ok)
		return { error: r.error.message };
	let problems = C.validate_peer(r.peer, transport);
	if (length(problems))
		return { error: 'the provider\'s peer is not usable: ' + problems[0] };
	return { peer: r.peer, entry: entry, entry_basis: basis, entry_zone: zone };
}

// How the server a provider's peer leads to is shown: host:port, with an IPv6
// literal in brackets. Over a relay it is where the relay connects to.
function endpoint_text(peer) {
	if (!peer)
		return null;
	let h = '' + (peer.relay ? peer.relay.host : peer.endpoint_host);
	return ((index(h, ':') >= 0) ? '[' + h + ']' : h) + ':' + (peer.relay ? peer.relay.port : peer.endpoint_port);
}

function instance_of(uci, iface) {
	for (let n in _common.list_instances(uci))
		if (load_settings(uci, n).interface == iface)
			return n;
	return null;
}

// Why the last bring_up() did not run ifup, or null when it did (or was not
// gated at all). Read right after a failed connect_one() to tell "parked,
// waiting for an uplink" from "ifup failed" — the first must stop a candidate
// loop, the second moves on to the next server.
let last_park = null;
// What the running apply enforced (apply_inner, under the instance lock):
// { name, gen, failed } — the registration generation whose resolvers it
// wrote, and the configs whose commit failed. apply() hands it to
// finish_activation once the tunnel is up.
let applied = null;
const RELOAD_FAILED = 'netifd has not loaded the endpoint guard (network reload failed); ' +
	'not bringing the tunnel up until it has';
// The park reason of an activation the gate let through but ifup did not
// complete: the reconcile tries it again on every tick until it does.
const ACTIVATION_FAILED = 'ifup did not bring the tunnel up on its new configuration; ' +
	'tried again on every tick';
function parked() {
	return last_park;
}
// Beside wan_default_snapshot() below.
let keep_wan_default, default_path;

// ifup the interface — through the underlay gate (burrow.underlay
// prepare): the endpoint guard and the tunlink are reconciled and committed
// first, and an instance no real uplink covers is not brought up at all.
// EVERY package ifup of an instance goes through here, which is what lets the
// gate promise that netifd never resolves our endpoints by itself.
// iface is whitelist-validated, so the argv is injection-safe (no shell).
function bring_up(iface, uci) {
	uci = uci || cursor();
	last_park = null;
	let name = instance_of(uci, iface), uplink = null;
	// What may leave the tunnel is settled before it can carry anything. Not
	// between a reload below and the ifup: netifd would use the time to bring
	// the tunnel up, and the ifup would take it down once more.
	_source.sync();
	if (name) {
		// Activation is a prerequisite, not a courtesy: an ifup without it
		// would start the tunnel without the guard (or on a pin) that netifd
		// has not loaded. Parked like any other wait; the reconcile retries the
		// reload every tick and brings the instance up once it succeeds.
		// First whatever an earlier commit still owes — asked before the gate,
		// so a reload that keeps failing keeps one reason and one log line.
		if (_routing.network_pending() && !_routing.activate_network()) {
			last_park = RELOAD_FAILED;
			_underlay.park(name, last_park);
			return false;
		}
		let g = _underlay.prepare(uci, load_settings(uci, name));
		uplink = g.tunlink;
		// Then what this gate changed. Loaded now, not by the ifup below: a
		// parked instance gets no ifup at all, and /sbin/ifup does not report
		// whether its own reload worked.
		let ready = true;
		if (g.changed) {
			uci.commit('network');
			ready = _routing.settle_network();
		}
		if (!g.go) {
			last_park = g.reason;
			return false;
		}
		if (!ready) {
			last_park = RELOAD_FAILED;
			_underlay.park(name, last_park);
			return false;
		}
	}
	if (_underlay.relayed(uci, iface) != null)
		keep_wan_default(iface, uplink);
	else
		unlink(default_path(iface));
	// Bounded by the deadline of the operation it is part of (a rotation):
	// killed there, which counts as not coming up.
	return _common.bounded([ 'ifup', iface ], run).code == 0;
}

// Newest WireGuard handshake age (seconds) for the interface. Returns -1 when
// wg cannot be run (off-device), null when it ran but there is no handshake.
function handshake_age(iface) {
	let res = run([ 'wg', 'show', iface, 'latest-handshakes' ]);
	if (res.code != 0)
		return -1;
	let best = 0;
	for (let line in split(trim(res.stdout || ''), '\n')) {
		let parts = split(line, '\t');
		if (length(parts) >= 2) {
			let t = int(parts[1]);
			if (t > best)
				best = t;
		}
	}
	if (best == 0)
		return null;
	let age = time() - best;
	return age < 0 ? 0 : age;
}

// Poll up to `seconds` for a fresh WireGuard handshake. True when connected
// (or when wg is unavailable off-device, so the apply logic is not blocked
// in tests).
function verify_handshake(iface, seconds) {
	for (let i = 0; i < seconds; i++) {
		// Not past the deadline of the operation (after the first look).
		let left = _common.time_left();
		if (i > 0 && left != null && left <= 0)
			break;
		_common.pause(1, run);
		let age = handshake_age(iface);
		if (age == -1)
			return true;
		if (age != null && age < 180)
			return true;
	}
	return false;
}

// Peer + write_relay + commit + bring_up for one candidate. Bool. The peer
// written is left in env.peer for the caller's report; a candidate the
// provider cannot build a peer for is skipped (logged), never written.
function connect_one(uci, iface, server, env) {
	env.uci = uci;
	last_park = null;
	let b = build_peer(env, server);
	env.peer = b.peer || null;
	if (b.error) {
		log(sprintf('%s: %s: %s', env.res.s.name, server.id, b.error));
		return false;
	}
	let via = null;
	if (b.peer.relay) {
		let own = _transport.claim_port(uci, iface);
		if (!own.ok) {
			log(sprintf('%s: %s: %s', env.res.s.name, server.id,
				(type(own.error) == 'object') ? own.error.message : own.error));
			return false;
		}
		via = { transport: env.res.s.transport, mode: env.res.s.relay_mode, host: b.peer.relay.host,
			port: b.peer.relay.port, listen: own.port };
	}
	write_relay(uci, iface, server, b.peer, env.res.s, b.entry, b.entry_basis, b.entry_zone, via);
	if (!uci.commit('network') && via) {
		// What is on disk may still be the peer over plain UDP, and that is
		// what an ifup would start.
		log(sprintf('%s: %s: the connection could not be written', env.res.s.name, server.id));
		reread(uci);
		return false;
	}
	// Something of this attempt is on the interface now (a rollback that
	// declines to restore leaves it, burrow.apply saved_fits_entry).
	env.written = true;
	return bring_up(iface, uci);
}

// The reply to an apply or rotation that the underlay gate parked. Not an
// error in the watchdog's sense (see service.watchdog_result_update): nothing
// was wrong with the server, there was no way to reach it.
const WAITING = 'waiting for an uplink';
const HOLD_FAILED = 'the network configuration could not be written, so nothing was started';

// The error an apply reports when the gate parked it. A leak hold is not
// "waiting for an uplink" — the uplink may be fine — so it says what it is:
// a manual connect during a leak hold is refused exactly like an automatic
// one (the owner's rule is fail closed), and the user is told when it ends.
// Nor is a transport that cannot run (burrow.transport REASON).
function wait_error(reason) {
	if (index(reason || '', _transport.REASON) == 0)
		return 'the tunnel is kept down: ' + substr(reason, length(_transport.REASON));
	return (index(reason || '', 'leak: ') == 0)
		? 'held after a leak (' + substr(reason, 6) + '); the tunnel reconnects by itself ' +
			'once its endpoint no longer routes through a tunnel and the pause has passed'
		: WAITING + ': ' + reason;
}

// The same in the short form a skipped rotation is reported with.
function wait_label(reason) {
	return (index(reason || '', _transport.REASON) == 0) ? 'kept down by its transport' : WAITING;
}

// Have the file on disk say that netifd must not start the tunnel of instance
// `s`, when it must not (burrow.transport inhibit): the first thing every
// operation of an instance does, before any commit of its own, since each of
// them is what a power cut may leave. False when it could not be written.
function hold_on_disk(uci, s) {
	if (!_transport.inhibit(uci, s))
		return true;
	if (uci.commit('network')) {
		_routing.owe_network();
		return true;
	}
	log(s.name + ': ' + HOLD_FAILED);
	reread(uci);
	return false;
}

// Take the tunnel of instance `s` down when the peer on its interface must not
// run (burrow.transport refusal), and keep it down: the gate parks it with the
// reason and leaves netifd nothing to start it with. `running` false when it
// is known to be down already. The reason, or null when the peer is in order
// and nothing was done.
function hold_transport(uci, s, running) {
	let iface = validate_interface(s.interface);
	let why = iface ? _transport.refusal(uci, s) : null;
	if (why == null)
		return null;
	if (running) {
		log(s.name + ': taking the tunnel down — ' + substr(why, length(_transport.REASON)));
		run([ 'ifdown', iface ]);
		if (_transport.has_relay(uci, iface))
			_transport.relay_stop(uci, iface);
	}
	let changed = _underlay.prepare(uci, s).changed;
	if (changed)
		uci.commit('network');
	if (changed || _routing.network_pending())
		_routing.settle_network();
	return why;
}

// Reconcile the IPv6 rules with the gateway that is NOW on the interface, and
// make netifd apply the delta.
//
// Commit what enforce_routing() changed and make it take effect.
//
// Three call sites did this identically — apply, disconnect and delete — and
// the fourth step below is the one that has to reach all three, so they share
// one function rather than three copies to keep in step.
//
// Order matters and is the whole point of the last step. `ubus call network
// reload` returns once netifd has ACCEPTED the configuration, not once the
// interfaces carry it, so the odhcpd reload that used to follow it
// immediately could re-initialise against the old prefix — and the corrected
// advertisement then waited for the next scheduled one, up to ten minutes
// away. ra_refresh() waits (bounded) for netifd to actually report the new
// addressing before asking odhcpd to advertise, in both directions: without
// it on release, clients keep a ULA that no longer routes anywhere.
function commit_routing(uci, routing, iface, status) {
	// A commit that fails is recorded in status.failed when the caller asks
	// (catch_up: resolvers that were never committed are not reconciled).
	let committed = function(conf) {
		if (uci.commit(conf))
			return true;
		_common.log('could not commit ' + conf + ' (routing enforcement)');
		if (type(status) == 'object')
			push(status.failed, conf);
		return false;
	};
	if (routing.steer_dns_failed && type(status) == 'object' && index(status.failed, 'firewall') < 0)
		push(status.failed, 'firewall');
	let firewall_committed = true;
	if (routing.changed_firewall) {
		if (routing.steer_dns_changed) {
			// Close the debt/commit race as well as recording the earlier payload
			// publication: no activation can pay this token before the include is
			// committed. A failed debt write or commit runs no activation.
			let record = _routing.owe_committing([ 'firewall' ], () => uci.commit('firewall'));
			firewall_committed = record.tokens != null && record.done === true;
			if (!firewall_committed) {
				_common.log((record.tokens == null)
					? 'could not record the firewall reload owed for steered DNS; its include was not committed'
					: 'could not commit firewall (routing enforcement)');
				if (type(status) == 'object')
					push(status.failed, 'firewall');
			}
		} else {
			firewall_committed = committed('firewall');
			// Keep the older direct reload for unrelated firewall changes; an
			// owed DNS activation goes through the checked path below.
			if (firewall_committed && !_routing.firewall_owed())
				_routing.reload_firewall();
		}
	}
	if (firewall_committed && _routing.firewall_owed() && !_routing.activate_firewall()) {
		if (type(status) == 'object' && index(status.failed, 'firewall') < 0)
			push(status.failed, 'firewall');
	}
	if (routing.changed_network) {
		committed('network');
		// Steering/prohibit rules are plain netifd config; a reload makes
		// netifd apply the delta (unchanged interfaces are left alone).
		// Recorded first, so a reload that fails is retried by the daemon
		// rather than forgotten (routing.activate_network).
		_routing.settle_network();
	}
	if (routing.changed_dhcp) {
		committed('dhcp');
		// Only odhcpd's router-advertisement options are ever touched here, so
		// reload that rather than restart dnsmasq and drop its DNS cache.
		run([ '/etc/init.d/odhcpd', 'reload' ]);
	}
	if (routing.changed_network || routing.changed_firewall)
		// Committing deletions invalidates the cursor's section iteration
		// state (find_peer silently missed sections) — start fresh.
		uci = cursor();
	// Tell the clients now rather than at odhcpd's next unsolicited round.
	if (_routing.ra_refresh(uci, iface, routing.v6_ra || [], routing.notes))
		uci.commit('network');
	return uci;
}

// Load-bearing ordering: enforce_routing runs at the top of an apply, before
// any peer is written, so it can only check the gateway being left behind.
// Whether IPv6 may be routed at all is a property of the gateway, so applying
// from a bit-16 server onto one without the bit would otherwise return success
// with the priority-20000 lookup still installed — v6 packets into a table
// whose ::/0 route goes nowhere, which is the black hole the adaptive mode
// exists to prevent. Called on every path that has written a peer, success and
// rollback alike, because each of them changes the stamp.
function settle_ipv6(uci, s) {
	if (reconcile_ipv6(uci, s)) {
		uci.commit('network');
		// Plain netifd rules; a reload applies the delta and leaves the interface
		// that was just brought up alone.
		_routing.reload_network();
	}
	// The peer writer has now stamped the final server's IPv6 capability.
	// Refresh the dependent DNS payload on success, teardown and rollback alike.
	let dns = _routing.refresh_steer_dns(uci, s);
	for (let note in dns.notes)
		_common.log('routing: ' + note);
	let ok = !dns.failed;
	if (dns.changed_firewall) {
		let record = _routing.owe_committing([ 'firewall' ], () => uci.commit('firewall'));
		ok = record.tokens != null && record.done === true && _routing.activate_firewall() && ok;
	}
	if (!ok && type(applied) == 'object' && index(applied.failed, 'firewall') < 0)
		push(applied.failed, 'firewall');
}

// The half of the teardown the user does not expect. Taking the tunnel down
// leaves the steered networks' IPv4 on the provider unless the kill switch is
// on: the same posture as any other connection failure, but someone who just
// turned ON a privacy option will not assume they now have less cover, so the
// message says so instead of leaving it to the documentation.
function teardown_note(s) {
	return s.killswitch
		? '. The tunnel was taken down rather than left on a gateway without IPv6; ' +
			'the kill switch is blocking its networks meanwhile'
		: '. The tunnel was taken down rather than left on a gateway without IPv6; ' +
			'its networks now reach the internet through your provider — turn the ' +
			'kill switch on to block them instead';
}

// A note on the `ipv6_required` / `tunnel_down` flags the refusals below
// return: they are the machine-readable outcome for ubus callers (the CLI, a
// script), not the page's source of truth. The page derives what it shows from
// burrow.status, because the reply to an action only reaches whoever was
// watching at that moment while a reload or a background rotation has nothing
// but status — see mark_ipv6_unmet just below.

// Record WHY this instance's IPv6 requirement could not be met, on the managed
// interface so burrow.status can read it back.
//
// This is what makes the refusal survive the click that caused it. The reply
// to an apply is seen only by whoever was watching the page at that moment;
// a reload, the status poll and a background rotation all rebuild the page
// from status alone, and those are the normal case. Without this the user
// comes back to a dead tunnel and a message about a server that is not there.
function mark_ipv6_unmet(uci, s, cause) {
	let iface = validate_interface(s.interface);
	// No interface section means nothing to stamp and nothing to explain.
	if (!iface || uci.get('network', iface) == null)
		return false;
	uci.set('network', iface, 'burrow_ipv6_unmet', cause);
	uci.commit('network');
	return true;
}

// Remove the peer, drop the feature stamp and take the interface down.
//
// Used where the IPv6 requirement cannot be met. It is deliberately more than
// an `ifdown`: leaving the peer section behind means the next netifd reload —
// or a hand-run ifup — silently reconnects to the very gateway the refusal was
// about. The stamp goes with it, so nothing downstream can read a capability
// the interface no longer has.
//
// `auto` is left alone on purpose. disconnect() clears it because a paused
// instance must stay down until the user says otherwise; this is not that. The
// instance stays enabled so the next apply, the rotation clock and the
// watchdog all keep retrying — the fleet and the location set change, and a
// requirement that cannot be met now may be met later.
function tear_down_peer(uci, iface) {
	let peer = find_peer(uci, iface);
	if (peer)
		uci.delete('network', peer);
	uci.delete('network', iface, 'burrow_ipv6');
	_transport.release(uci, iface, true);
	// No peer, no endpoint to guard.
	let guard = _routing.reconcile_endpoint_guard(uci, { interface: iface, enabled: false });
	uci.commit('network');
	// Bounded by the deadline of the operation it is part of (a rotation's
	// IPv6 teardown).
	_common.bounded([ 'ifdown', iface ], run);
	if (_transport.has_relay(uci, iface))
		_transport.relay_stop(uci, iface, true);
	if (guard) {
		_routing.settle_network();
	}
	return peer != null;
}

// Whether a current_peer() snapshot describes a server that forwards IPv6.
// Read off the snapshot rather than the live interface because a rollback
// decides about the peer it is about to restore, not the one that failed —
// and fail-closed the same way, so a snapshot taken before the stamp existed
// counts as "no IPv6".
function saved_ipv6_capable(saved) {
	return type(saved) == 'object' && saved.ipv6 == '1';
}

// The requirement's postcondition: an instance that requires IPv6 is never
// left RUNNING on a gateway that does not forward it.
//
// Refusing to choose such a gateway while continuing to run one is the worst
// of both worlds — the user is told the requirement failed and is carried by a
// gateway that violates it anyway. So when a refusal is reported, the tunnel
// goes with it.
//
// Nothing leaks as a consequence. Under ipv6_mode 'auto' the priority-21000
// prohibit is installed whether the tunnel is up or down, so IPv6 on the
// steered networks still stops at the router. IPv4 falls back to the main
// table unless the kill switch is on — the same posture every other tunnel
// failure already leaves, and the kill switch is the control for it.
//
// A tunnel that DOES satisfy the requirement is left alone: the apply failed,
// but the running state is compliant and tearing it down would be gratuitous.
// Returns true when a peer was actually taken down.
function drop_noncompliant_peer(uci, s) {
	if (!_common.require_ipv6_active(s))
		return false;
	if (!find_peer(uci, s.interface))
		return false;                 // nothing running to take down
	if (_common.iface_ipv6_capable(uci, s.interface))
		return false;                 // the gateway it is on does forward IPv6
	let down = tear_down_peer(uci, s.interface);
	if (down)
		_common.log(s.name + ': took the tunnel down rather than leave it on a ' +
			'gateway that does not forward IPv6');
	return down;
}

// A global netifd reload has been observed (OpenWrt 24.10) to remove the
// kernel's main IPv4 default route while netifd still reports it as
// installed, cutting WAN connectivity. Self-heal: put back what the
// operation's own reload took.
//
// ── Why a snapshot, and not classification ──────────────────────────────
// Several attempts tried to IDENTIFY the uplink from the router's state
// and restore its default: by route shape, then protocol, then the kernel's
// device kind, then the whole device stack. Each one met a configuration
// the identification got wrong — our own WireGuard tunnels (three interfaces
// on the owner's router report an identical gateway-less default), a static
// tun, a VLAN or bridge on a tap, PPPoE over a tap, a DS-Lite tunnel whose
// packets leave through a source-policy tun — and there is no reason to think
// the list ends. So the heal identifies nothing. The route that was in the
// main table before this operation's reload is the right default by
// definition: it is the one that was working. Each caller takes
// wan_default_snapshot() before it reloads anything and hands it here.
//
// A snapshot route is put back only if netifd still claims it: an up
// interface on the same device reporting a main-table default with the same
// gateway (or none) and metric, and only if it was netifd's (`proto static`).
// That intersection is exactly the defect — a route netifd says is installed
// and the kernel no longer has — and it is what keeps out a default the
// operation removed ON PURPOSE (auto routing turned off: netifd no longer
// claims the tunnel's default, so it stays gone). It is also why a changed
// claim (a renewed gateway, another metric or table) restores nothing rather
// than either version: the two sources disagree and neither is guessed at.
//
// The fallback, when there is no snapshot to go by — it could not be read, or
// the main default was already missing before the operation — refuses
// outright and says so. That is safe because refusing never installs a route:
// the worst it leaves is the state this operation found, and an outage this
// operation's reload did not cause is not one it can know the answer to.
// It never falls back to classifying interfaces.
//
// What is put back is what was there — device, gateway, metric, preferred
// source, onlink, route MTU (see wan_default_snapshot for every attribute and
// why each is or is not carried), with netifd's source and MTU where netifd
// now states different ones (see restore_plan) — as `proto static`, so it is
// indistinguishable
// from netifd's own route: netifd deletes its routes with `proto static` and
// their metric and the kernel removes only an exact match (measured in a
// namespace: a `proto boot` copy survives netifd's deletion and then sits in
// the slot netifd's next install needs). Netifd's runtime state, never uci,
// decides the table and metric of a claim: netifd reports a route's own table
// and metric only when the route sets them, and otherwise the interface-level
// ip4table and metric in force.
function main_table(t) {
	return t == null || t == '' || t == 'main' || t == 254 || t == '254';
}

// The main table's IPv4 defaults as the kernel holds them right now, or null
// when they cannot be read. Read as JSON, so a device named like a keyword of
// the route grammar (`dev metric`) is a value and nothing else.
//
// Each entry: { dev, gw, metric, proto, src, onlink, mtu, uncarried }.
// Every attribute `ip -j route` reports for a default is either taken here
// and put back by the heal, or listed in `uncarried` so the heal refuses the
// route instead of putting back a different one under its name:
//   * carried — dev, gateway, metric, protocol (iproute2 leaves out the
//     protocol of a `proto boot` route; that is what a missing one means),
//     prefsrc, the onlink flag, and the route MTU: everything a netifd route
//     can have (netifd sets mtu, source and onlink, and nothing else);
//   * derived, so not carried — `scope`: the kernel gives a gateway route
//     universe scope and a device route link scope, as netifd's own install
//     does; any other scope is uncarried. The state flags are the kernel's
//     and the driver's report on the route, not configuration, and come back
//     on their own: `linkdown` and `dead` with the link, the hardware offload
//     marks (`offload`, `trap`, `rt_offload`, `rt_trap`, `rt_offload_failed`)
//     and `unresolved` with the driver and the neighbour;
//   * not visible, so not carried — a `mtu lock`: JSON does not show the lock
//     (measured), and netifd never locks a route MTU, so a netifd route has
//     none to lose;
//   * uncarried — any other route metric (advmss, hoplimit, window, ...),
//     any other flag, a route type other than unicast (blackhole and the like
//     have no device to put back), and any key not named here.
const SNAPSHOT_KEYS = [ 'dst', 'gateway', 'dev', 'protocol', 'scope', 'metric', 'prefsrc',
	'flags', 'metrics', 'type' ];
const STATE_FLAGS = [ 'linkdown', 'dead', 'unresolved', 'offload', 'trap',
	'rt_offload', 'rt_trap', 'rt_offload_failed' ];

function snapshot_entry(o) {
	let uncarried = [];
	for (let k in o)
		if (index(SNAPSHOT_KEYS, k) < 0)
			push(uncarried, k);
	if (o.type != null && o.type != 'unicast')
		push(uncarried, 'type ' + o.type);
	let gw = (type(o.gateway) == 'string') ? o.gateway : null;
	let scope = (o.scope != null) ? '' + o.scope : (gw ? null : 'universe');
	if (scope != (gw ? null : 'link') && scope != null)
		push(uncarried, 'scope ' + scope);
	let onlink = false;
	for (let f in ((type(o.flags) == 'array') ? o.flags : [])) {
		if (f == 'onlink')
			onlink = true;
		else if (index(STATE_FLAGS, f) < 0)
			push(uncarried, 'flag ' + f);
	}
	let mtu = null;
	for (let m in ((type(o.metrics) == 'array') ? o.metrics : [])) {
		if (type(m) != 'object') {
			push(uncarried, 'metrics');
			continue;
		}
		for (let k in m) {
			if (k == 'mtu')
				mtu = int(m[k]);
			else
				push(uncarried, k);
		}
	}
	return {
		dev: (type(o.dev) == 'string') ? o.dev : null,
		gw: gw,
		metric: int(o.metric || 0),
		proto: (type(o.protocol) == 'string') ? o.protocol : 'boot',
		src: (type(o.prefsrc) == 'string') ? o.prefsrc : null,
		onlink: onlink,
		mtu: mtu,
		uncarried: uncarried
	};
}

function wan_default_snapshot() {
	let r = run_ip([ '-j', '-4', 'route', 'show', 'default' ]);
	if (r.code != 0)
		return null;
	let routes;
	try {
		routes = json(r.stdout);
	} catch (e) {
		return null;
	}
	if (type(routes) != 'array')
		return null;
	let out = [];
	for (let o in routes)
		if (type(o) == 'object' && o.dst == 'default')
			push(out, snapshot_entry(o));
	return out;
}

// What netifd states about the route's preferred source and route MTU. Each
// is one of three things, and they must not be confused:
//   { state: 'value', value }  netifd states this value;
//   { state: 'none' }          netifd states the route has NONE — the
//                              attribute is to be cleared, not inherited;
//   { state: 'unknown' }       netifd does not say — the snapshot stands.
// Read from what netifd's dump means, not what it looks like (netifd
// ubus.c interface_ip_dump_route_list, system-linux.c system_rt):
//   * `source` is always dumped as "addr/len", and netifd installs a
//     preferred source only when len > 0 — so "0.0.0.0/0", or any address
//     with length 0, states none. A missing or unreadable `source` is not
//     something netifd produces: unknown.
//   * `mtu` is dumped exactly when netifd sets a route MTU (DEVROUTE_MTU),
//     and is what it installs — so a missing `mtu` states none, and so does
//     0, which installs no MTU. Only a value that cannot be read is unknown.
function claim_attrs(rt) {
	let src = { state: 'unknown' };
	let m = match('' + (rt.source ?? ''), /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\/([0-9]+)$/);
	if (m)
		src = (int(m[2]) > 0 && m[1] != '0.0.0.0') ? { state: 'value', value: m[1] } : { state: 'none' };
	let mtu;
	if (rt.mtu == null)
		mtu = { state: 'none' };
	else if (type(rt.mtu) == 'int')
		mtu = (rt.mtu > 0) ? { state: 'value', value: rt.mtu } : { state: 'none' };
	else
		mtu = { state: 'unknown' };
	return { src: src, mtu: mtu };
}

// The value to restore for one attribute: netifd's when it states one, none
// when it states none, the snapshot's when it does not say. Pushes a note
// whenever netifd's statement changes what the snapshot had.
function resolve_attr(label, was, claim, notes) {
	if (claim.state == 'unknown')
		return was;
	let want = (claim.state == 'value') ? claim.value : null;
	if (want != was)
		push(notes, (want != null ? label + ' ' + want : 'no ' + label) +
			' as netifd now claims (was ' + (was ?? 'none') + ')');
	return want;
}

// netifd's claim of snapshot route `s`: an up interface on the same device
// with a main-table default of the same gateway (or none) and metric. Returns
// claim_attrs() of that route, or null when netifd does not claim it.
function netifd_claim(data, s) {
	for (let ifc in ((data ? data.interface : null) || [])) {
		if (!ifc.up || ifc.l3_device != s.dev)
			continue;
		for (let rt in (ifc.route || [])) {
			if (rt.target != '0.0.0.0' || rt.mask != 0)
				continue;
			if (!main_table((rt.table != null) ? rt.table : ifc.ip4table))
				continue;
			let gw = (rt.nexthop && rt.nexthop != '0.0.0.0') ? rt.nexthop : null;
			let metric = int((rt.metric != null) ? rt.metric : (ifc.metric || 0));
			if (gw == s.gw && metric == s.metric)
				return claim_attrs(rt);
		}
	}
	return null;
}

// Which snapshot routes to put back, in the order the kernel listed them, and
// what was passed over and why: { routes, passed }.
//
// The device, gateway, metric and table are the route's identity — they are
// what netifd's deletion matches on — so the snapshot and netifd must agree
// on them or nothing is put back (netifd_claim). The preferred source and the
// route MTU are attributes of that same route, and for each netifd either
// states a value, states none, or does not say (claim_attrs). A statement is
// the current truth and the snapshot is stale — a source the uplink no longer
// owns, an MTU the provider has since changed or removed — so netifd's value,
// or the absence netifd states, is what is restored, and the note says so.
// Only where netifd does not say does the snapshot stand. "States none" and
// "does not say" are different answers: collapsing them resurrects a removed
// attribute and reports it restored.
function restore_plan(snap, data) {
	let routes = [], passed = [];
	for (let s in snap) {
		let who = s.dev || 'default';
		let what = who + (s.gw ? ' via ' + s.gw : '') + (s.metric ? ' metric ' + s.metric : '');
		if (length(s.uncarried)) {
			push(passed, who + ': carries ' + join(', ', s.uncarried) +
				', which cannot be put back exactly');
			continue;
		}
		if (s.proto != 'static') {
			push(passed, who + ': not netifd\'s route (proto ' + s.proto + ')');
			continue;
		}
		let claim = netifd_claim(data, s);
		if (claim == null) {
			push(passed, who + ': netifd no longer claims the default ' + what);
			continue;
		}
		let notes = [];
		push(routes, { dev: s.dev, gw: s.gw, metric: s.metric, onlink: s.onlink,
			src: resolve_attr('source', s.src, claim.src, notes),
			mtu: resolve_attr('mtu', s.mtu, claim.mtu, notes),
			notes: notes });
	}
	return { routes: routes, passed: passed };
}

// Whether the main table now holds exactly the default `c` describes: every
// attribute the heal carries, as intended (netifd's where it was preferred),
// as `proto static`, and nothing it does not carry. An `ip route add` that
// exits 0 is not taken as proof — success is only claimed for a route that is
// visibly there as intended.
function default_installed(c) {
	for (let s in (wan_default_snapshot() || []))
		if (s.dev == c.dev && s.proto == 'static' && s.gw == c.gw &&
		    s.metric == c.metric && s.src == c.src && s.onlink == c.onlink &&
		    s.mtu == c.mtu && !length(s.uncarried))
			return true;
	return false;
}

// Add the routes of a restore_plan(). Why one is not there, or null.
function put_defaults(routes) {
	for (let c in routes) {
		let argv = [ 'route', 'add', 'default' ];
		if (c.gw)
			push(argv, 'via', c.gw);
		push(argv, 'dev', c.dev, 'proto', 'static');
		if (c.metric > 0)
			push(argv, 'metric', '' + c.metric);
		if (c.mtu != null)
			push(argv, 'mtu', '' + c.mtu);
		if (c.src)
			push(argv, 'src', c.src);
		if (c.onlink)
			push(argv, 'onlink');
		let what = (c.gw ? 'via ' + c.gw + ' ' : '') + 'on ' + c.dev;
		if (run_ip(argv).code != 0)
			return 'could not restore the missing WAN default route ' + what;
		if (!default_installed(c))
			return 'could not confirm the restored WAN default route ' + what +
				': it is not in the main table as added';
		log('restored missing WAN default route ' + what +
			(length(c.notes) ? ' (' + join('; ', c.notes) + ')' : ''));
	}
	return null;
}

// `snap` is the caller's wan_default_snapshot() from before its reload; null
// or absent when it could not be read or was not taken.
function restore_wan_default(snap) {
	// The reload applies asynchronously; the route can disappear a moment
	// after an immediate check passes, so probe a few times.
	for (let attempt = 0; attempt < 3; attempt++) {
		_common.pause(2, run);
		// The operation's deadline has passed: no further reads or repairs.
		if (_common.expired()) {
			log('out of time before the WAN default route could be checked; restored nothing');
			return false;
		}
		let r = run_ip([ '-4', 'route', 'show', 'default' ]);
		if (r.code != 0)
			return false;
		if (length(trim(r.stdout || '')) > 0)
			continue;
		if (type(snap) != 'array') {
			log('main IPv4 default route is missing, and could not read the main-table ' +
				'default before this operation reloaded netifd, so nothing is known to put ' +
				'back; restored nothing');
			return false;
		}
		if (!length(snap)) {
			log('main IPv4 default route is missing, and was already missing before this ' +
				'operation, so its reload did not take it; restored nothing');
			return false;
		}
		let data = _routing.netifd_dump();
		if (data == null) {
			log('main IPv4 default route was lost during this operation, and could not ask ' +
				'netifd what it still claims; restored nothing');
			return false;
		}
		let plan = restore_plan(snap, data);
		if (!length(plan.routes)) {
			log('main IPv4 default route was lost during this operation; restored nothing: ' +
				join('; ', plan.passed));
			return false;
		}
		if (length(plan.passed))
			log('not restoring part of the lost main IPv4 default: ' + join('; ', plan.passed));
		let why = put_defaults(plan.routes);
		if (why != null) {
			log(why);
			return false;
		}
	}
	return true;
}

// ── The default a relay's tunnel displaced ───────────────────────────────
//
// netifd puts every route in with "create or replace" and does not look at the
// table again. A tunnel with automatic routing on the WAN's metric, 0 for both
// unless somebody set one, so takes the place of the WAN's default, and when
// the tunnel goes down there is none: netifd believes that the WAN's is still
// installed (interface-ip.c interface_ip_set_route_enabled, system-linux.c
// system_rt, the same on 24.10 and 25.12). An operation's own snapshot cannot
// help there, it holds the tunnel's default. Over a relay burrow itself takes
// the tunnel down and leaves it down, when the package is missing for instance,
// and the router may need its default to get that very package. So what was in
// the table before the first ifup is kept beside the relay's record while the
// tunnel is up, and put back by the rules above once the table has no default
// at all: only what netifd still claims, never beside another one.
//
// A tunnel that ran over UDP before, or was started by netifd at boot, has
// displaced it already. Then it is taken from what netifd states for the
// uplink the relay leaves by: that one was not picked out here, it was chosen
// for the server and carries the connection. Its dump says everything a route
// of netifd's can have but `onlink`; the kernel takes a gateway outside the
// uplink's own subnet only with it. Without such an uplink nothing is kept.

default_path = function(iface) {
	return _common.PRIVATE_DIR + '/burrow_default_' + iface + '.json';
};

// { routes, why }: what is kept for `iface`, no route when none is known, and
// the last reason that was logged; or null.
function kept_default(iface) {
	let kept;
	try { kept = json(_common.read_own(default_path(iface)) || 'null'); } catch (e) { }
	return (type(kept) == 'object' && type(kept.routes) == 'array') ? kept : null;
}

// The defaults of the main table netifd states for its interface `uplink`, as
// wan_default_snapshot() entries.
function stated_defaults(data, uplink) {
	let ifc = filter(data.interface, (i) => i.interface == uplink && i.up)[0];
	return map(filter((ifc ? ifc.route : null) || [], (rt) => rt.target == '0.0.0.0' && rt.mask == 0 && rt.type == null &&
		rt.proto == null && main_table((rt.table != null) ? rt.table : ifc.ip4table)), function(rt) {
		let gw = (rt.nexthop && rt.nexthop != '0.0.0.0') ? rt.nexthop : null, at = claim_attrs(rt);
		return { dev: ifc.l3_device, gw: gw, metric: int((rt.metric != null) ? rt.metric : (ifc.metric || 0)), proto: 'static',
			src: at.src.value, onlink: gw != null && !(_underlay.coverage(ifc, _common.ip_words(gw)) || {}).addr,
			mtu: at.mtu.value, uncarried: [] };
	});
}

// Called in front of every ifup over a relay that leaves by `uplink`, null when
// the user routes the server. A table with a default and without a tunnel's is
// what is kept. In any other it was replaced before: what is known stays while
// netifd claims it. The default of another instance is a tunnel's as much as
// this one's own: netifd claims it no longer once that instance is gone.
keep_wan_default = function(iface, uplink) {
	let snap = wan_default_snapshot(), kept = kept_default(iface), why = null;
	if (snap == null)
		return;
	let uci = cursor();
	let tunnels = length(filter(snap, (r) => r.dev == iface || instance_of(uci, r.dev) != null));
	if (tunnels == length(snap)) {
		let data = _routing.netifd_dump();
		if (data == null || (kept != null && length(restore_plan(kept.routes, data).routes)))
			return;
		snap = stated_defaults(data, uplink);
		if (!length(snap))
			why = sprintf('%s: the default route of the router is not known, %s; it cannot be put back should this tunnel have replaced it',
				iface, (uplink != null) ? 'netifd has none for ' + uplink : 'since burrow did not choose the uplink');
	} else if (tunnels) {
		// The router has another one left beside the tunnel's.
		if (kept != null)
			return;
		snap = [];
	}
	if (why != null && (kept == null || kept.why != why))
		_common.log(why);
	_common.atomic_write(default_path(iface), sprintf('%J', { routes: snap, why: why }));
};

// The same for a tunnel that is up, when nothing is kept for it at all.
function refill_wan_default(iface, uplink) {
	if (stat(default_path(iface)) == null)
		keep_wan_default(iface, uplink);
}

// For a tunnel that is down for now: no wait, the next tick or interface event
// looks again until one of the kept routes is there. The table is read once more
// after netifd's answer, which takes a moment in which an uplink may have come
// up. One that comes between that look and the add is still possible, and
// accepted: the kernel cannot be told to add a default only where there is none.
// On the same metric it refuses the add, on another one both are there.
function return_wan_default(iface) {
	let kept = kept_default(iface);
	if (kept == null || !length(kept.routes))
		return;
	let now = wan_default_snapshot();
	if (length(filter(now, (r) => length(filter(kept.routes, (k) => k.dev == r.dev && k.gw == r.gw && k.metric == r.metric))))) {
		unlink(default_path(iface));
		return;
	}
	if (now == null || length(now))
		return;
	let data = _routing.netifd_dump();
	let routes = (data != null) ? restore_plan(kept.routes, data).routes : [];
	if (length(routes)) {
		now = wan_default_snapshot();
		if (now == null || length(now))
			return;
	}
	let why = put_defaults(routes);
	if (why == null && length(routes)) {
		unlink(default_path(iface));
	} else if (why != null && why != kept.why) {
		_common.log(why + '; it is tried again');
		_common.atomic_write(default_path(iface), sprintf('%J', { ...kept, why: why }));
	}
}

// The registration-derived writes, in one place: every path that writes
// them — apply and catch-up — comes through here, under the instance lock
// (burrow.registration with_instance), with `rec` read under it.
//
// registration_routing: the instance's routing enforcement with the
// resolvers of `rec` (a DNS variant bound to the registration has them only
// there), every commit checked. { uci, routing, failed: [config…] }.
function registration_routing(uci, res, iface, rec) {
	let s = res.s;
	s.dns_servers = _instance.dns_addresses(res.caps, s.vpn_dns, rec ? rec.registration : null);
	let routing = enforce_routing(uci, s);
	let committed = { failed: [] };
	uci = commit_routing(uci, routing, iface, committed);
	return { uci: uci, routing: routing, failed: committed.failed };
}

// Whether generation `gen`'s routing enforcement went through, recorded
// under the lock: a failed commit is owed until one goes through, even for
// a generation already active (burrow.registration owe_routing).
function record_routing(name, gen, failed) {
	return length(failed) ? _registration.owe_routing(name, gen) : _registration.routing_done(name, gen);
}

// Whether the instance's DNS variant takes its resolvers from the
// registration (capabilities.dns[].from_registration).
function registration_dns(res) {
	for (let d in ((type(res.caps) == 'object') ? (res.caps.dns || []) : []))
		if (type(d) == 'object' && d.id == res.s.vpn_dns)
			return d.from_registration === true;
	return false;
}

// Whether the interface still owes the record something: its generation was
// never brought up or its resolvers are owed (burrow.registration owed) — or,
// read from the interface's configuration itself so that it holds even when
// that debt could not be recorded, a DNS variant bound to the registration
// whose resolvers are not the ones in force there.
function owes(uci, res, rec) {
	// A record of another account is not this instance's to activate: its
	// resolvers and its device are that account's.
	if (type(rec) != 'object' || rec.pending != null || !_registration.same_owner(rec, res))
		return false;
	if (_registration.owed(rec))
		return true;
	if (!registration_dns(res))
		return false;
	let s = { ...res.s, dns_servers: _instance.dns_addresses(res.caps, res.s.vpn_dns, rec.registration) };
	return !_routing.dns_in_force(uci, s);
}

// The configuration as it is on disk now. A cursor that waited for the
// instance lock may still hold what it loaded before: another operation
// committed meanwhile (an instance deleted or reset, an instance disabled).
// Called first thing under the lock; nothing is staged on the cursor then.
// The tunnel of an instance whose account is being changed goes down, and
// its key, addresses and peer go with it; the interface stays, with auto 0
// (burrow.account set_instance_account, its first stage). Nothing else: no
// routing enforcement runs, so the kill switch, the IPv6 block and the
// steered networks' rules of an enabled instance stay committed and loaded,
// and its clients are blocked, not let out through the WAN, while it has no
// tunnel. (disconnect releases them on purpose; this must not.) The reload
// netifd needs to drop the tunnel is recorded first and its answer checked.
// Under the instance lock. { ok } or { ok: false, error }.
function stop_tunnel_keep_guards(uci, iface) {
	if (!validate_interface(iface))
		return { ok: false, error: 'invalid interface name' };
	if (uci.get('network', iface) == null)
		return { ok: true };
	let down = run([ 'ifdown', iface ]);
	if (down.code != 0)
		return { ok: false, error: sprintf('%s did not go down (exit %d)', iface, down.code) };
	if (_transport.has_relay(uci, iface) && !_transport.relay_follow(uci, iface))
		return { ok: false, error: iface + ' did not go down' };
	for (let n = 0; n < 64; n++) {
		let peer = find_peer(uci, iface);
		if (!peer)
			break;
		uci.delete('network', peer);
	}
	// The MTU too: the next connect writes it again, and one that makes a
	// process tunnel of the interface takes what it finds there.
	for (let o in [ 'private_key', 'addresses', 'mtu' ])
		if (uci.get('network', iface, o) != null)
			uci.delete('network', iface, o);
	_transport.leave(uci, iface);
	uci.set('network', iface, 'auto', '0');
	if (!uci.commit('network'))
		return { ok: false, error: 'could not commit the network configuration' };
	if (!_routing.mark_network_pending() || !_routing.activate_network())
		return { ok: false, error: 'netifd did not accept the reload; it stays owed' };
	return { ok: true };
}

reread = function(uci) {
	if (type(uci.unload) == 'function') {
		uci.unload('burrow');
		uci.unload('network');
	}
};

// What the instance's settings are under the lock: resolved again, after
// reread(). { ok, res } or { error } for an instance deleted meanwhile.
function current(uci, name) {
	reread(uci);
	if (uci.get('burrow', name) == null)
		return { error: 'no such instance' };
	return { ok: true, res: _instance.resolve(uci, name) };
}

function routing_failure(failed, recorded, from_registration) {
	let why = 'the routing enforcement could not be committed (' + join(', ', failed) + ')';
	if (recorded)
		return { code: 'provider', message: why + '; it is tried again on the next tick' };
	// The store could not record the debt either. Said as it is: only for
	// resolvers bound to the registration does anything still notice.
	return { code: 'provider', message: why + ', and that could not be recorded' + (from_registration
		? '; the next tick still finds the registration\'s resolvers missing on the interface and tries again'
		: '; nothing will retry it — apply again once the state directory is writable') };
}

// The interface is up on generation `gen`: marked active, only while `gen`
// is still the record's (mark_active). Its resolvers are owed apart
// (record_routing). Under the lock when the caller does not hold it already
// (`held`).
function finish_activation(name, gen, held) {
	let mark = function() { return { ok: true, caught_up: _registration.mark_active(name, gen) }; };
	return held ? mark() : _registration.with_instance(name, mark, _registration.io.catch_up_wait_ms);
}

// Main transactional apply: settings + provider -> registration -> enforce routing ->
// fixed server or shuffled candidates with handshake verify -> rollback on
// total failure. A fixed server is applied once; an automatic selection
// tries several candidates until one completes a handshake, rolling back to
// the previous working peer if none do. Bounded so the rpc call stays
// within timeout. Returns { state, interface, gateway, endpoint, ... }.
function apply_inner(uci, instance) {
	// The instance's provider first: without one (no option provider, or a
	// provider that is missing or broken) the instance is not runnable, and
	// nothing below may touch the network on its behalf.
	let res = _instance.resolve(uci, instance);
	let s = res.s;
	if (!res.ok)
		return { state: 'failure', runnable: false, error: res.error };
	let iface = validate_interface(s.interface);
	if (!iface)
		return { state: 'failure', error: 'invalid interface name' };

	// The key and its registration on first use — usually an authenticated
	// call, so the error surfaces as the provider's not_logged_in. Called
	// unconditionally: it has its own fast path.
	let kr = ensure_registration(uci, res, true);
	if (!kr.ok)
		return { state: 'failure', error: kr.error.message, code: kr.error.code };
	// The list is walked, never held whole (burrow.cachefile): the pin, the
	// candidates and an entry server each come from one walk.
	let cache = { path: cache_file_path(s) };
	if (!cache_head(cache.path))
		return { state: 'failure', error: 'server list not available; refresh the cache first' };
	let env = { res: res, cache: cache, reg: kr.registration, uci: uci, peer: null };


	// Applying implies the user wants the instance on — undo a disable, both
	// in the config and in the already-loaded settings the enforcement uses.
	if (!s.enabled) {
		uci.set('burrow', s.name, 'enabled', '1');
		uci.commit('burrow');
		s.enabled = true;
	}

	// Reconcile the managed routing/firewall objects with the settings. Only
	// stamped objects are ever touched; a detected manual scheme is left alone.
	// The resolvers are part of it and may be the registration's: written
	// the one way every registration-derived write is (registration_routing),
	// with the record read now, under the instance lock this apply holds.
	let rec = _registration.read(s.name);
	let rr = registration_routing(uci, res, iface, rec);
	uci = rr.uci;
	let routing = rr.routing;
	applied = { name: s.name, gen: rec ? rec.gen : null, failed: rr.failed,
		recorded: rec ? record_routing(s.name, rec.gen, rr.failed) : true, from_registration: registration_dns(res) };
	for (let note in routing.notes)
		_common.log('routing: ' + note);

	srand(time());
	let saved = current_peer(uci, iface);
	let endpoint_of = function() {
		return endpoint_text(env.peer);
	};

	// A pinned entry that cannot be used stops the apply here, as a pinned
	// exit that cannot does just below: nothing is written.
	let entry_refused = entry_pin_refusal(uci, cache, s);
	if (entry_refused)
		return { state: 'failure', error: entry_refused.error };
	// The pinned entry, when there is one in effect: never also an exit.
	let entry_pin = pinned_entry(cache, s);
	let pin_id = (entry_pin && entry_pin.relay) ? entry_pin.relay.id : null;

	// A specific server with none pinned has nothing to connect to, and
	// picking from the locations instead would be a server nobody asked for.
	if (_common.exit_pinned(s) && s.fixed_server == '')
		return { state: 'failure', error: 'the exit is set to a specific server, but no server is pinned' };
	if (s.fixed_server && s.fixed_server != '') {
		let relay = by_id(cache, s.fixed_server, s.tier);
		if (!relay)
			return { state: 'failure', error: cache.error ? list_unreadable(cache)
				: ((s.tier != null && by_id(cache, s.fixed_server)) ? 'the pinned server is not in this account\'s plan'
					: 'configured server not found in cache') };
		// A pin never moves an instance into another fleet: the pinned server
		// has to serve the instance's hop mode.
		if (index(relay.hop_modes || [], s.hop_mode) < 0)
			return { state: 'failure', error: sprintf('the pinned server %s does not serve hop mode "%s"',
				relay.id, s.hop_mode) };
		// Both pins on one server: there is no way through it twice.
		if (pin_id != null && relay.id == pin_id)
			return { state: 'failure', error: sprintf('the entry and the exit are the same server (%s); ' +
				'pin another entry or exit server', relay.id) };
		// Refused, not warned about: an instance that requires IPv6 asked for
		// it explicitly, and a pin is still a connect. Connecting anyway is
		// precisely the silent downgrade the requirement exists to prevent,
		// and a warning that scrolls past is not a choice. The UI never lets
		// this pair be assembled — the picker only offers eligible gateways —
		// so this is the backstop for a hand-edited config or the CLI.
		if (_common.require_ipv6_active(s) && !_select.forwards_ipv6(relay)) {
			// Including a tunnel that is already up on such a gateway: the pin
			// is refused and the instance is not left running the violation.
			let down = drop_noncompliant_peer(uci, s);
			mark_ipv6_unmet(uci, s, 'pinned');
			settle_ipv6(uci, s);
			return { state: 'failure', ipv6_required: true, tunnel_down: down || null,
				error: 'the pinned server does not forward IPv6; unpin it or turn off the IPv6 requirement' +
					(down ? teardown_note(s) : '') };
		}
		let up = connect_one(uci, iface, relay, env);
		if (!up && parked()) {
			// The pin is written and stays: when an uplink covers it, the
			// reconcile brings this very server up (rotate.uplink_reconcile).
			settle_ipv6(uci, s);
			return { state: 'failure', waiting_for_uplink: true, interface: iface,
				gateway: relay.id, endpoint: endpoint_of(), restarted: false,
				error: wait_error(parked()) };
		}
		let ok = up && verify_handshake(iface, s.verify_timeout);
		// Unconditional, unlike the candidate loop below: a pinned server is
		// never rolled back — the user asked for that one and the next attempt
		// retries it — so the peer on the interface is the pinned gateway
		// whether or not it came up, and the rules have to describe it.
		settle_ipv6(uci, s);
		return {
			state: ok ? 'success' : (up ? 'partial_failure' : 'failure'),
			interface: iface, gateway: relay.id,
			endpoint: endpoint_of(),
			restarted: up,
			error: ok ? null : 'the selected server did not respond'
		};
	}

	// Honour max_retries like rotation does, but keep a hard ceiling: apply is
	// called from an rpc handler and each attempt costs verify_timeout seconds,
	// so a large setting must not blow the request timeout. The candidates
	// are a random draw of at most that many from the whole selection.
	let budget = s.max_retries || 4;
	if (budget > 4)
		budget = 4;
	// The pinned entry is no exit: left out before the draw, so it never
	// takes one of the budget's attempts.
	let sel = sample(cache, s, budget, pin_id);
	if (!sel.ok)
		return { state: 'failure', error: list_unreadable(cache) };
	let list = sel.list;
	if (length(list) == 0) {
		// Never fall back to a gateway without IPv6: the user asked for it
		// explicitly, and connecting anyway would look like success while
		// quietly delivering the opposite. Say which of the two empty results
		// this is, because the fix differs — widen the locations, or drop the
		// requirement.
		if (sel.ipv6_filtered && sel.matched > 0) {
			let down = drop_noncompliant_peer(uci, s);
			mark_ipv6_unmet(uci, s, 'no_gateway');
			settle_ipv6(uci, s);
			return { state: 'failure', ipv6_required: true, tunnel_down: down || null,
				error: 'no IPv6 gateways in the selected locations' +
					(down ? teardown_note(s) : '') };
		}
		return { state: 'failure', error: 'no matching server found for the current selection' };
	}
	let tries = length(list);
	for (let i = 0; i < tries; i++) {
		let relay = list[i];
		if (!connect_one(uci, iface, relay, env)) {
			// Parked: no uplink covers this endpoint, and trying the next
			// server would only rewrite the peer once per candidate for the
			// same answer. The candidate stays on the interface — it is what
			// the user's selection asked for, it passed the same filters, and
			// it is what the reconcile brings up once an uplink returns.
			// Nothing is rolled back and nothing is brought up.
			if (parked()) {
				settle_ipv6(uci, s);
				return { state: 'failure', waiting_for_uplink: true, interface: iface,
					gateway: relay.id, endpoint: endpoint_of(), restarted: false,
					error: wait_error(parked()) };
			}
			continue;
		}
		if (verify_handshake(iface, s.verify_timeout)) {
			settle_ipv6(uci, s);
			return {
				state: 'success', interface: iface, gateway: relay.id,
				endpoint: endpoint_of(),
				restarted: true
			};
		}
	}

	// A peer that does not enter as configured (no entry for a multi-hop
	// instance, or another entry than the pinned one) or was made over
	// another transport is not put back: the last candidate, made as
	// configured, stays for the next attempt, as a pinned exit stays when it
	// does not answer.
	let unfit = saved_unfit(saved, s, pin_id);
	if (unfit) {
		settle_ipv6(uci, s);
		// Nothing of the configured entry got written (the provider refused
		// every peer before that): the old peer is still the one up, and is
		// left so rather than taken down. The status says it is not the
		// configured entry; the next attempt tries again.
		if (!env.written && _transport.refusal(uci, s) == null)
			return { state: 'failure', restored: false,
				error: 'could not reach any server for the current selection; nothing was changed, the previous ' +
					'connection was left as it was' };
		return { state: 'failure', restored: false,
			error: 'could not reach any server for the current selection; the previous connection ' + unfit +
				', so it was not restored' };
	}

	// A rollback restores a peer that predates the requirement, so it is not
	// necessarily eligible even though every candidate just tried was. Putting
	// it back — and explicitly bringing it up — would reinstate exactly the
	// violation the refusals above prevent, by a different door.
	let keep_saved = saved != null &&
		(!_common.require_ipv6_active(s) || saved_ipv6_capable(saved));
	if (saved && !keep_saved) {
		tear_down_peer(uci, iface);
		// Every candidate tried here WAS eligible — the list was filtered — so
		// the locations are not the problem and telling the user to widen them
		// would be wrong. They were unreachable, and the next attempt may work.
		mark_ipv6_unmet(uci, s, 'unreachable');
		_common.log(s.name + ': took the tunnel down rather than roll back to a ' +
			'gateway that does not forward IPv6');
		settle_ipv6(uci, s);
		return { state: 'failure', ipv6_required: true, tunnel_down: true,
			error: 'could not reach an IPv6 gateway for the current selection' +
				teardown_note(s) };
	}
	if (saved) {
		restore_peer(uci, iface, saved);
		uci.commit('network');
		bring_up(iface, uci);
	} else {
		// Nothing to roll back to. connect_one writes the peer BEFORE it tries
		// to bring the interface up, so the interface is left stamped with the
		// last candidate it could not reach. Acting on that stamp later would
		// install a lookup for a gateway this router never connected to, so
		// drop it: no stamp means no IPv6, which is the safe side.
		uci.delete('network', iface, 'burrow_ipv6');
		uci.commit('network');
	}
	// Either branch changed the stamp out from under the rules that were
	// reconciled at the top of this apply.
	settle_ipv6(uci, s);
	return { state: 'failure', restored: saved != null,
		error: 'could not reach any server for the current selection; restored the previous connection' };
}

// catch_up's body, under the instance lock.
function catch_up_locked(uci, name) {
	// The settings as they are now, not as the caller saw them before it
	// waited: a disconnect in between turned the instance off, a deletion
	// removed it, and nothing may be brought back for it.
	let cur = current(uci, name);
	if (!cur.ok)
		return { ok: true, caught_up: false };
	let res = cur.res;
	if (!res.ok)
		return { ok: false, caught_up: false, error: { code: 'invalid_input', message: res.error } };
	let s = res.s;
	let iface = validate_interface(s.interface);
	let rec = _registration.read(s.name);
	if (!iface || !s.enabled || !owes(uci, res, rec))
		return { ok: true, caught_up: false };
	// The registration brought up is kept under the policy its provider
	// declares now (burrow.registration keep_marked).
	let marked = _registration.keep_marked(res, rec);
	if (marked)
		return { ok: false, caught_up: false, error: marked.error };
	if (!hold_on_disk(uci, s))
		return { ok: false, caught_up: false, error: { code: 'provider', message: HOLD_FAILED } };
	// Before anything below reloads netifd: what the heal puts back.
	let snap = wan_default_snapshot();
	let out = { ok: true, caught_up: false };
	let rr = registration_routing(uci, res, iface, rec);
	uci = rr.uci;
	let recorded = record_routing(s.name, rec.gen, rr.failed);
	if (length(rr.failed)) {
		// The resolvers are not in force and stay owed; the interface is
		// still brought up on its key and addresses below.
		out.ok = false;
		out.error = routing_failure(rr.failed, recorded, registration_dns(res));
	} else {
		out.dns_applied = true;
	}
	// Brought up only when the generation never was: owed resolvers alone do
	// not restart a tunnel already running on its key.
	if (rec.active_gen !== rec.gen) {
		let up = true;
		// An auto 0 of burrow's own is for netifd (burrow.transport, the hold).
		// Over a relay transport the gate is asked whatever auto says: one with
		// no peer is not brought up, and so not activated either.
		if (uci.get('network', iface, 'auto') != '0' || _transport.held(uci, iface) ||
		    _transport.wanted(s) != _transport.UDP) {
			up = out.restarted = bring_up(iface, uci);
			if (!up && last_park) {
				// Parked by the underlay gate: the interface comes up on the
				// new configuration as soon as an uplink covers it, and the
				// caller says so.
				out.waiting_for_uplink = last_park;
			} else if (!up) {
				_underlay.park(s.name, ACTIVATION_FAILED);
				out.ok = false;
				out.activation_pending = true;
				out.error = out.error ||
					{ code: 'provider', message: 'the registration is stored, but ' + ACTIVATION_FAILED };
			}
		}
		if (up)
			finish_activation(s.name, rec.gen, true);
	}
	out.caught_up = !owes(uci, res, _registration.read(s.name));
	restore_wan_default(snap);
	return out;
}

// Bring the running interface up to its registration's generation
// (burrow.registration owed): the resolvers through the routing enforcement
// (they are part of the DNS override), then the interface up again on its key
// and addresses. Both reload netifd, so both run between a WAN snapshot and
// its heal, as in apply and rotation. The generation is marked active only
// once both went through; until then the reconcile retries it on every tick
// (rotate.uplink_reconcile), whether or not the registration is due and
// whether or not the interface is up on its previous configuration. An
// activation the gate let through but ifup did not complete is reported as a
// failure, and parked so status and the log say why.
// Returns { ok, caught_up, dns_applied?, restarted?, waiting_for_uplink?,
// activation_pending?, error? }; caught_up is false when nothing was owed.
function catch_up(uci, instance, res, held) {
	let name = validate_instance(instance);
	if (!name)
		return { ok: false, caught_up: false, error: { code: 'invalid_input', message: NO_INSTANCE } };
	// Cheap first look without the lock, for a caller that does not hold it.
	if (!held) {
		res = res || _instance.resolve(uci, name);
		if (!res.ok)
			return { ok: false, caught_up: false, error: { code: 'invalid_input', message: res.error } };
		if (!validate_interface(res.s.interface) || !res.s.enabled || !owes(uci, res, _registration.read(name)))
			return { ok: true, caught_up: false };
	}
	// One catch-up of an instance at a time, and none while another
	// operation of it runs: under the instance's lock, with the record and
	// the settings re-read inside it, so a caller that waited works on the
	// generation that is current by then and never writes an older one's
	// resolvers, nor brings back an instance turned off or deleted meanwhile.
	let out = _registration.with_instance(name, function() {
		return catch_up_locked(uci, name);
	}, _registration.io.catch_up_wait_ms, held);
	if (out.caught_up == null)
		out.caught_up = false;
	return out;
}

// Whether the instance owes its interface an activation or its resolvers
// (the reconcile asks every tick). Read only.
function owes_activation(uci, name) {
	let res = _instance.resolve(uci, name);
	return res.ok && owes(uci, res, _registration.read(res.s.name));
}

// Renew one instance's registration in place (the daemon schedules it from
// refresh_at/expires_at; rpcd offers it on demand), and catch the interface
// up when that changed its key, addresses or resolvers — or when an earlier
// change has still not been brought up (catch_up). A tunnel left running on
// the old key would stop working the moment the provider dropped it.
function renew_registration(uci, instance, wait_ms, due_only) {
	let name = validate_instance(instance);
	if (!name)
		return { ok: false, error: { code: 'invalid_input', message: NO_INSTANCE } };
	// The renewal and its catch-up are one operation under the instance lock.
	let out = _registration.with_instance(name, function() {
		let cur = current(uci, name);
		if (!cur.ok)
			return { ok: false, error: { code: 'invalid_input', message: cur.error } };
		let res = cur.res;
		if (!_tunnel.is_process(uci, name) && !hold_on_disk(uci, res.s))
			return { ok: false, error: { code: 'provider', message: HOLD_FAILED } };
		if (!res.ok)
			return { ok: false, error: { code: 'invalid_input', message: res.error } };
		// The daemon's renewal (`due_only`) decided before it had the lock;
		// asked again on the record as it is now. An apply that found the
		// registration expired may have renewed it meanwhile, and a second
		// renewal right after the first would be for nothing.
		if (due_only && !_registration.due(_registration.read(name), time()))
			return { ok: true, skipped: 'not due any more' };
		let r = _registration.renew(uci, res, true);
		if (!r.ok)
			return r;
		// A process tunnel's engine follows its credentials' revision: the
		// reconcile renders it again when that changed (burrow.reconcile).
		if (_registration.is_process_res(res)) {
			let rc = require('burrow.reconcile').reconcile(name, { wait_ms: 0, held: true });
			if (type(rc) == 'object' && rc.ok === false && rc.error != null)
				r.error = rc.error;
			return r;
		}
		let a = catch_up(uci, name, res, true);
		for (let k in [ 'dns_applied', 'restarted', 'waiting_for_uplink', 'activation_pending', 'error' ])
			if (a[k] != null)
				r[k] = a[k];
		if (!a.ok)
			r.ok = false;
		return r;
	}, (wait_ms != null) ? wait_ms : _registration.io.lock_wait_ms);
	return out;
}

function apply(uci, instance, wait_ms) {
	let name = validate_instance(instance);
	if (!name)
		return { state: 'failure', error: NO_INSTANCE, code: 'invalid_input' };
	// The whole apply under the instance lock: no renewal, catch-up,
	// rotation, disconnect or teardown of this instance runs in the middle of
	// it, and it starts from the settings as they are once it has the lock.
	let out = _registration.with_instance(name, function() {
		reread(uci);
		// A process tunnel: its own order (burrow.process connect).
		if (_tunnel.is_process(uci, name))
			return require('burrow.process').connect(uci, name);
		// Before anything here reloads netifd: what the heal puts back.
		let snap = wan_default_snapshot();
		applied = null;
		if (!hold_on_disk(uci, load_settings(uci, name))) {
			hold_transport(uci, load_settings(uci, name), true);
			return { state: 'failure', error: HOLD_FAILED };
		}
		let res = apply_inner(uci, name);
		// Nothing new came up: what is still there runs only if it is what the
		// settings ask for.
		if (type(res) == 'object' && res.state == 'failure')
			hold_transport(uci, load_settings(uci, name), true);
		if (type(res) == 'object' && res.state == 'success' && applied) {
			finish_activation(applied.name, applied.gen, true);
			if (length(applied.failed)) {
				// Connected, but what the registration asks of the routing is
				// not in force: said so, with whether anything will retry it.
				res.state = 'partial_failure';
				res.dns_applied = false;
				res.error = routing_failure(applied.failed, applied.recorded, applied.from_registration).message;
			}
		}
		restore_wan_default(snap);
		return res;
	}, (wait_ms != null) ? wait_ms : _registration.io.lock_wait_ms);
	if (out.ok === false && type(out.error) == 'object')
		return { state: 'failure', error: out.error.message, code: out.error.code };
	return out;
}

// ── Asynchronous apply (worker + status file) ────────────────────────────
// apply() is slow by nature: on a fresh instance it generates a keypair,
// registers a certificate over HTTPS, reads the ~13 MB server cache and then
// waits verify_timeout seconds per candidate for a handshake — tens of
// seconds in total. rpcd serves ubus calls one at a time, so running that
// inside the call starved everything else, including the `uci confirm` the
// browser sends to keep its own changes: the router hit the rollback timer
// and reverted /etc/config/burrow underneath the user. The UI therefore
// spawns /usr/bin/burrow-apply and polls the status file written here,
// exactly like the cache refresh does with burrow.cache's fetch status.
// The synchronous apply() above stays as-is for scripts and the CLI.

// Stamp `updated_at` and atomically write the apply-status file.
function write_apply_status(status) {
	if (type(status) != 'object')
		return false;
	status.updated_at = iso_ts();
	return _common.atomic_write(APPLY_STATUS_FILE, sprintf('%J', status));
}

// Parsed apply-status object or null (only this process's user's own file
// in the private directory: burrow.common read_own).
function read_apply_status() {
	let raw = _common.read_own(APPLY_STATUS_FILE);
	if (!raw)
		return null;
	try {
		return json(raw);
	} catch (e) {
		return null;
	}
}

// Own pid — the first field of /proc/self/stat. Recorded with a 'running'
// record so a dead worker is detectable; null when /proc is unavailable, in
// which case only the runtime ceiling applies.
function self_pid() {
	let raw = readfile('/proc/self/stat');
	if (!raw)
		return null;
	let first = split(trim(raw), ' ')[0];
	return match(first, /^[0-9]+$/) ? int(first) : null;
}

// Is this record a believable 'running' one? A worker can die mid-apply (a
// reboot, the OOM killer, a stray `killall ucode`) and what it left behind
// must not wedge the instance forever: an apply whose process is gone, or one
// past the runtime ceiling, is not running whatever the file says. `now` is
// injectable so the recovery rules stay testable.
function apply_running(st, now) {
	if (type(st) != 'object' || st.state != 'running')
		return false;
	now = now || time();
	let started = (type(st.started_at_epoch) == 'int') ? st.started_at_epoch : 0;
	// No start stamp, or one older than a whole apply could take: abandoned.
	// A stamp in the future is just as implausible — routers have no RTC and
	// the clock jumps the moment NTP lands, which must not freeze the record.
	if (!started || (now - started) > APPLY_MAX_RUNTIME || started > (now + 60))
		return false;
	if (type(st.pid) == 'int' && st.pid > 0 && !stat('/proc/' + st.pid))
		return false;
	return true;
}

// The record the UI polls. A 'running' record whose worker is gone is turned
// into a terminal 'failed' — and rewritten as such — so the page shows an
// error instead of spinning forever and the next start_apply() is allowed.
function apply_status_report(now) {
	let st = read_apply_status();
	if (!st)
		return null;
	if (st.state == 'running' && !apply_running(st, now)) {
		st.state = 'failed';
		st.stale = true;
		st.pid = null;
		st.finished_at = iso_ts(now);
		st.error = 'the apply worker stopped unexpectedly';
		write_apply_status(st);
	}
	return st;
}

// Apply one instance and record the outcome. This is the whole body of the
// detached worker. The lock is what actually prevents two overlapping applies
// (the status file is only what the UI reads); a killed worker's lock goes
// with it (burrow.common: a flock).
function run_apply(instance) {
	let name = validate_instance(instance);
	if (!name)
		return { state: 'failure', error: NO_INSTANCE };
	let lock = _common.acquire_lock(APPLY_LOCK_FILE, APPLY_MAX_RUNTIME);
	// No lock can be had at all (burrow.common lock_refused): said as such.
	let refused = lock ? null : _common.lock_refused();
	if (refused != null)
		return { skipped: true, reason: 'the private directory cannot be used: ' + refused };
	// Held means a worker is alive and applying: leave its status alone.
	if (!lock)
		return { skipped: true, reason: 'apply already running' };

	let started = time();
	let base = { instance: name, started_at: iso_ts(started),
		started_at_epoch: started };
	let res = _common.holding(lock, function() {
		write_apply_status({ ...base, state: 'running', pid: self_pid(),
			finished_at: null, result: null, error: null });
		try {
			return apply(cursor(), name);
		} catch (e) {
			// A throw must not leave the record on 'running' — the UI would wait
			// out the whole ceiling for an apply that is already over.
			return { state: 'failure', error: 'apply error: ' + e };
		}
	});

	let finished = time();
	write_apply_status({ ...base, pid: null,
		state: (res && res.state == 'success') ? 'done' : 'failed',
		finished_at: iso_ts(finished), finished_at_epoch: finished,
		result: res, error: (res && res.error) ? res.error : null });
	return res;
}

// Spawn the detached worker for one instance and pre-record the 'running'
// state, so a poll landing between the spawn and the worker's own first write
// reads 'running' rather than the previous run's result. `echo $!` hands back
// the worker's pid, which makes a worker that dies on the spot recoverable on
// the next poll instead of only after APPLY_MAX_RUNTIME.
function start_apply(instance) {
	let name = validate_instance(instance);
	if (!name)
		return { error: 'invalid instance name' };

	let st = apply_status_report();
	if (apply_running(st))
		return { already_running: true, apply: st };

	// `name` is restricted to [A-Za-z0-9_], so it cannot break out of the
	// sh -c string; quoting it here would only fight the outer sh_quote().
	let r = run([ 'sh', '-c', '/usr/bin/burrow-apply ' + name +
		' >/dev/null 2>&1 & echo $!' ]);
	if (r.code != 0)
		return { error: 'could not start the apply worker' };

	let out = trim(r.stdout || '');
	let started = time();
	let rec = { instance: name, state: 'running',
		pid: match(out, /^[0-9]+$/) ? int(out) : null,
		started_at: iso_ts(started), started_at_epoch: started,
		finished_at: null, result: null, error: null };
	// The worker writes its own 'running' record before it does any work and
	// cannot have finished yet, so this write cannot clobber a real result.
	write_apply_status(rec);
	return { started: true, instance: name, apply: rec };
}

// The answer of a verb that is through with the configuration of `iface`, but
// not with its tunnel over a relay: the relay runs on under it, and the ticks
// of the service take first the tunnel down and then the relay (burrow.relay
// stop).
function still_up(iface, done) {
	return sprintf('%s is %s, but its tunnel may still be up; burrow goes on taking it down', iface, done);
}

// Take the tunnel down and pause rotation: tunnel kept down (auto '0'),
// scheduled rotation stopped, and every managed routing/firewall object
// released, so the steered networks return to exactly the state they were in
// before this instance existed. That includes the IPv6 prohibit, and it has
// to: the same enforcement hands those networks their normal IPv6 addressing
// back, so the clients hold a provider address again and a prohibit above the
// provider's default route would refuse every packet they send — persistently,
// since netifd rules survive a reboot. `ipv6_mode` 'off' is how a user asks
// for no IPv6 guard while the instance keeps running; this is the other thing.
// The next apply re-enables everything.
function disconnect(uci, instance, wait_ms) {
	let name = validate_instance(instance);
	if (!name)
		return { error: NO_INSTANCE, code: 'invalid_input' };
	// The whole disconnect under the instance lock, from the settings as they
	// are once it has it: the DNS override goes with the rest of the
	// enforcement, and a catch-up must not put it back or bring the tunnel up
	// again halfway (it takes the same lock, and then finds the instance off).
	let out = _registration.with_instance(name, function() {
		let cur = current(uci, name);
		if (!cur.ok)
			return { error: cur.error };
		let s = load_settings(uci, name);
		let iface = validate_interface(s.interface);
		if (!iface)
			return { error: 'invalid interface name' };
		// A process tunnel: its guards stay until its stop is confirmed
		// (burrow.process disable).
		if (_tunnel.is_process(uci, name))
			return require('burrow.process').disable(uci, name);
		// Before anything here reloads netifd: what the heal puts back.
		let snap = wan_default_snapshot();
		hold_on_disk(uci, s);
		let relay = _transport.has_relay(uci, iface);
		uci.set('burrow', s.name, 'enabled', '0');
		uci.commit('burrow');

		s.enabled = false;
		let routing = enforce_routing(uci, s);
		// A paused instance sends nothing, so its endpoint needs no guard.
		if (_routing.reconcile_endpoint_guard(uci, s))
			routing.changed_network = true;
		uci = commit_routing(uci, routing, iface);

		if (uci.get('network', iface) != null) {
			_transport.retire(uci, iface);
			uci.set('network', iface, 'auto', '0');
			uci.commit('network');
		}
		let down = run([ 'ifdown', iface ]);
		let up = relay && !_transport.relay_follow(uci, iface);
		restore_wan_default(snap);
		// Disabled in the configuration, but the tunnel may still be up: not
		// a disconnect, and a sign-out must not go ahead on it.
		if (down.code != 0)
			return { error: sprintf('%s is disabled, but ifdown failed (exit %d); its tunnel may still be up',
				iface, down.code), code: 'provider' };
		if (up)
			return { error: still_up(iface, 'disabled'), code: 'provider' };
		return { ok: true, interface: iface };
	}, (wait_ms != null) ? wait_ms : _registration.io.catch_up_wait_ms);
	if (type(out.error) == 'object')
		return { error: out.error.message, code: out.error.code };
	return out;
}

// Forget the instance's WireGuard identity so it goes back to "not
// configured", without deleting it: the location set, rotation schedule and
// routing options stay, so the next apply makes and registers a fresh key
// and reconnects exactly as before.
//
// The private key is only half of the identity: the registration lives on
// the account, and whatever the provider keeps for the instance lives in its
// secret store. Both go too (burrow.registration unregister), or the dropped
// key keeps occupying a device slot.
function clear_credentials(uci, instance, wait_ms) {
	let name = validate_instance(instance);
	if (!name)
		return { error: NO_INSTANCE, code: 'invalid_input' };
	// One operation under the instance lock, from taking the tunnel down to
	// removing the key: a registration cannot land between giving the old one
	// up and removing its key, and a clear that has to wait for another
	// operation changes nothing at all.
	let out = _registration.with_instance(name, function() {
		let cur = current(uci, name);
		if (!cur.ok)
			return { error: cur.error };
		let s = load_settings(uci, name);
		let iface = validate_interface(s.interface);
		if (!iface)
			return { error: 'invalid interface name' };
		// A process tunnel: its engine stopped, its guards kept
		// (burrow.process clear).
		if (_tunnel.is_process(uci, name))
			return require('burrow.process').clear(uci, name, cur.res);
		hold_on_disk(uci, s);

		let res = cur.res;
		// Devices only one instance may use (contract exclusive_devices):
		// the tunnel is taken down and its key, addresses and peer removed and
		// committed, each step checked, before the registration is forgotten.
		// Forgotten first, the device would be free while the configuration
		// still held its key, to come back up at the next boot beside the
		// instance that took it next. Any failure keeps the record.
		// The policy is the record's too: a provider that cannot be loaded now
		// (its package removed or broken) does not make it a shared device.
		let exclusive = _registration.is_exclusive_res(res) || _registration.marked_exclusive(s.name);
		let up = false;
		if (exclusive) {
			let st = stop_tunnel_keep_guards(uci, iface);
			if (!st.ok)
				return { error: st.error + '; the registration is kept: clear again', code: 'provider' };
		} else {
			run([ 'ifdown', iface ]);
			up = _transport.has_relay(uci, iface) && !_transport.relay_follow(uci, iface);
		}

		let unreg = _registration.unregister(uci, res.ok ? res : null, s.name, function() {
			let peer = find_peer(uci, iface);
			if (peer)
				uci.delete('network', peer);
			let guard = _routing.reconcile_endpoint_guard(uci, { interface: iface, enabled: false });
			if (uci.get('network', iface) != null) {
				uci.delete('network', iface, 'private_key');
				uci.delete('network', iface, 'addresses');
				uci.delete('network', iface, _registration.IFACE_TAG);
				_transport.leave(uci, iface);
				// Keep the interface itself: the settings that describe it
				// are kept as well, so leave netifd a section to bring back
				// up — just not on boot.
				uci.set('network', iface, 'auto', '0');
			}
			uci.commit('network');
			return { guard: guard };
		}, true);
		if (exclusive && unreg.kept)
			return { error: unreg.error.message, code: unreg.error.code };
		// The guard has to leave the kernel too, and ifdown reloads nothing.
		if (unreg.local.guard) {
			_routing.settle_network();
		}
		log('cleared the WireGuard identity of ' + s.name);
		if (up)
			return { error: still_up(iface, 'cleared'), code: 'provider' };
		let o = { ok: true, interface: iface };
		if (unreg.retained)
			o.retained = unreg.message || true;
		return o;
	}, (wait_ms != null) ? wait_ms : _registration.io.lock_wait_ms);
	if (type(out.error) == 'object')
		return { error: out.error.message, code: out.error.code };
	return out;
}

// The instance's section, written and committed (under the accounts lock).
// On a process provider's account it is a disabled draft with no claims:
// nothing of it is published until Connect admits the networks it is
// given (burrow.process connect).
function create_locked(uci, name, iface, acct, prov) {
	let process = prov != null && C.tunnel_kind(prov.capabilities) == 'process';
	uci.set('burrow', name, 'instance');
	uci.set('burrow', name, 'interface', iface);
	if (acct)
		uci.set('burrow', name, 'account', acct);
	uci.set('burrow', name, 'enabled', (acct && !process) ? '1' : '0');
	if (process)
		uci.set('burrow', name, 'tunnel', 'process');
	if (!uci.commit('burrow')) {
		uci.revert('burrow');
		return { error: 'the configuration could not be written' };
	}
	let out = { ok: true, instance: name, interface: iface, account: acct, provider: prov ? prov.id : null };
	if (process)
		out.draft = true;
	return out;
}

// Create an additional VPN instance (interface pv_<name>) on `account`.
// Committed atomically here (not via the UI's staged-apply machinery, whose
// rollback window makes programmatic section creation fragile).
//
// Every instance takes one of its account's device slots, so a provider that
// declares a device_limit gets no more instances on one account than it has
// slots: by the provider's count, asked now, plus the instances here that
// will take one, or by the instances here alone when the provider cannot say
// (burrow.account device_room); an unfinished move to the account counts
// toward it too. The refusal carries code 'device_limit' and the numbers,
// which lead the UI to the account's device list. Without an account the instance is created but not runnable until
// one is set. Under the instance's lock, then the accounts lock for the
// check and the commit: an account being removed is never taken.
function create_instance(uci, name, account, wait_ms) {
	let valid = validate_instance(name);
	if (!valid || valid != name)
		return { error: 'invalid instance name' };
	if (name == 'globals' || name == 'accounts')
		return { error: 'this name is reserved' };
	let out = _registration.with_instance(name, function() {
		reread(uci);
		if (uci.get('burrow', name) != null)
			return { error: 'an instance with this name already exists' };
		let acct = null, prov = null;
		if (account != null && account != '') {
			acct = _common.validate_account_id(account);
			let pid = acct ? _common.account_provider(uci, acct) : null;
			if (!pid)
				return { error: 'no such account', code: 'invalid_input' };
			let r = _instance.provider(pid);
			if (!r.ok)
				return { error: join('; ', r.problems), code: 'account_unavailable' };
			prov = r.provider;
		}
		// Online, so before the accounts lock.
		const ACC = require('burrow.account');
		let tries = { left: ACC.COUNT_ATTEMPTS };
		let fresh = prov ? ACC.devices_now(uci, acct, prov, null, tries) : null;

		let iface = validate_interface('pv_' + name);
		if (!iface)
			return { error: 'instance name is too long for an interface name' };
		let taken = false;
		for (let other in _common.list_instances(uci))
			if (load_settings(uci, other).interface == iface)
				taken = true;
		if (taken || uci.get('network', iface) != null)
			return { error: 'interface ' + iface + ' already exists' };

		// A count the router's own changes made stale before the lock was
		// taken is asked again, out of the lock, within the same bound
		// (burrow.account device_room).
		for (;;) {
			let made = _common.with_accounts_lock(function() {
				reread(uci);
				if (acct) {
					if (_common.account_dead(acct) || uci.get('burrow', acct) != 'account')
						return { error: 'the account is being removed', code: 'account_removed' };
					let room = ACC.device_room(uci, null, acct, prov, fresh);
					if (room.stale)
						return room;
					if (room.full)
						return { error: room.full.error, code: 'device_limit', devices: room.devices };
				}
				return create_locked(uci, name, iface, acct, prov);
			});
			if (!(type(made) == 'object' && made.stale))
				return made;
			fresh = ACC.devices_now(uci, acct, prov, null, tries);
		}
	}, (wait_ms != null) ? wait_ms : _registration.io.lock_wait_ms);
	if (type(out.error) == 'object')
		return { error: out.error.message, code: out.error.code };
	return out;
}

// Delete an instance: stamped routing/firewall objects, the netifd
// interface + peer, and the config section. Every instance is deleted the
// same way; the shared options and the schema stamp live in `globals`.
function delete_instance(uci, name, wait_ms) {
	if (!validate_instance(name) || validate_instance(name) != name)
		return { error: 'no such instance' };
	// One operation under the instance lock, from giving the registration up
	// to removing the configuration: nothing can register for the instance,
	// catch it up or bring it back in between, and whatever waited for the
	// lock finds it gone afterwards.
	let out = _registration.with_instance(name, function() {
		let cur = current(uci, name);
		if (!cur.ok)
			return { error: cur.error };
		let s = load_settings(uci, name);
		let iface = validate_interface(s.interface);
		if (!iface)
			return { error: 'invalid interface name' };
		// A process tunnel: nothing is deleted before its stop is confirmed
		// (burrow.process remove).
		if (_tunnel.is_process(uci, name))
			return require('burrow.process').remove(uci, name, cur.res);
		hold_on_disk(uci, s);

		// Before anything here reloads netifd: what the heal puts back.
		let snap = wan_default_snapshot();
		let res = cur.res;
		// Devices only one instance may use (contract exclusive_devices): the
		// tunnel stopped and its key removed, checked, before the
		// registration is forgotten (as clear_credentials does), and the
		// instance's section removed last, after everything else: a delete
		// that dies on the way leaves the instance for the next one to find
		// and finish. Any failure keeps the record and the instance.
		// The policy is the record's too, as for clear_credentials.
		let exclusive = _registration.is_exclusive_res(res) || _registration.marked_exclusive(name);
		let refused = null, up = false;
		if (exclusive) {
			let st = stop_tunnel_keep_guards(uci, iface);
			if (!st.ok)
				refused = { error: st.error + '; the instance and its registration are kept: delete again',
					code: 'provider' };
		}
		let unreg = refused ? null : _registration.unregister(uci, res.ok ? res : null, name, function() {
			// Remove stamped artifacts by enforcing the all-off state.
			s.auto_routing = false;
			s.killswitch = false;
			s.ipv6_mode = 'off';
			s.vpn_dns = 'off';
			s.source_networks = [];
			let routing = enforce_routing(uci, s);
			uci = commit_routing(uci, routing, iface);

			run([ 'ifdown', iface ]);
			up = _transport.has_relay(uci, iface) && !_transport.relay_follow(uci, iface);
			let peer = find_peer(uci, iface);
			if (peer)
				uci.delete('network', peer);
			// The guard is stamped with the interface, not nested in it, so
			// deleting the interface section does not take it along.
			let guard = _routing.reconcile_endpoint_guard(uci, { interface: iface, enabled: false });
			if (uci.get('network', iface) != null && uci.get('network', iface, 'vpn_type') == 'burrow')
				uci.delete('network', iface);
			else
				_transport.leave(uci, iface);
			uci.commit('network');

			// The configuration last.
			uci.delete('burrow', name);
			uci.commit('burrow');
			return { guard: guard };
		}, true);
		if (exclusive && unreg && unreg.kept)
			refused = { error: unreg.error.message + '; the instance is kept: delete again', code: unreg.error.code };
		if (!refused) {
			if (unreg.local.guard) {
				_routing.settle_network();
			}
			_underlay.unpark(name);
			unlink(default_path(iface));
		}
		restore_wan_default(snap);
		if (!refused && up)
			return { error: still_up(iface, 'deleted'), code: 'provider' };
		return refused || { ok: true, deleted: name, interface: iface };
	}, (wait_ms != null) ? wait_ms : _registration.io.lock_wait_ms);
	if (type(out.error) == 'object')
		return { error: out.error.message, code: out.error.code };
	return out;
}

// Take back everything the package wrote into the router's configuration, for
// a real removal: the prerm runs `burrow-uplink --uninstall`, which comes here
// with the service stopped and the reconcile held off (rotate
// hold_for_uninstall, its first step — so that neither a hotplug event nor a
// manual run writes back what this removes). burrow.routing uninstall finds
// every stamped object and nothing else; /etc/config/burrow stays, a conffile
// is the package manager's to keep.
//
// Here that is committed — the firewall first, then the network, then dhcp —
// and loaded once every commit went through: the firewall and netifd are
// reloaded once each, odhcpd when an announcement was given back to the user's
// networks (ra_refresh, after netifd has had time to put the old addressing
// back). Each reload is recorded as owed BEFORE anything is committed — the
// network in routing's pending record, the firewall and odhcpd in their own —
// and a record that cannot be written fails the removal with nothing
// committed: so a change on disk is always owed on disk too, and the retry
// opkg allows once a prerm has failed pays a refused reload while the modules
// are still installed, even when it finds nothing left to take.
//
// The first commit that fails stops the removal: nothing after it is
// committed and nothing at all is reloaded, so the running router stays
// exactly as it was, the tunnels up with the kill switch. The retry takes
// everything from the stamps again; what this run did commit stays owed until
// then, what it did not commit is not owed (those records go), and what was
// owed before this run began stays owed whatever it does. The firewall goes
// first because of what a restart in between finds: with its commit refused,
// nothing on the disk has changed; with it gone through and a later one
// refused, the tunnels come up without their kill switch — the LAN is then
// cut off from the internet or, with an instance that routes all of it,
// leaves through the WAN instead of the tunnel, until the removal is run
// again; the router itself stays reachable, which is the better side of the
// only mixed state there is.
//
// A reload refused after every commit went through is not undone: it stays
// owed and the removal fails on it. odhcpd's readiness wait stays
// best-effort; its reload does not. A netifd reload has been seen to take the
// main default route with it (restore_wan_default), so this takes the same
// snapshot every other reload in this module does, and asks about the route
// only once the commits went through: after a failed one nothing was
// reloaded that could have taken it.
//
// Called with every instance's locks held and the hold set (burrow-uplink
// --uninstall, rotate quiesce_for_uninstall): nothing else of this package
// runs against these instances while this does, nor afterwards.
function uninstall(uci) {
	uci = uci || cursor();
	let snap = wan_default_snapshot();
	let res = _routing.uninstall(uci);
	let failed = [];
	let stopped = -1;
	let r = res.removed;
	// What the walk found; "took back" only once it is on the disk.
	let summary = function(ok) {
		_common.log(sprintf('uninstall: %s %d firewall section(s), %d rule(s)/route(s), ' +
			'interface(s) %s with %d peer(s), %d claimed dhcp section(s)%s%s',
			(stopped >= 0) ? 'found' : 'took back',
			r.firewall, r.network, length(r.interfaces) ? join(', ', r.interfaces) : 'none', r.peers, r.dhcp,
			(res.rt_tables == 'removed') ? ', the rt_tables lines' : '', ok ? '' : '; the removal failed and is retried'));
		return { ok: ok, failed: failed, removed: r, rt_tables: res.rt_tables,
			changed_network: res.changed_network, changed_firewall: res.changed_firewall,
			changed_dhcp: res.changed_dhcp };
	};
	// The routing tables file is written by the walk itself; one it could not
	// rewrite still holds the lines, and the retry takes them.
	if (res.rt_tables == 'failed') {
		_common.log('could not take the routing table lines out of /etc/iproute2/rt_tables; the removal is retried');
		push(failed, 'rt_tables');
	}
	if (res.steer_dns_failed) {
		_common.log('could not remove every steered DNS redirect payload; the removal is retried');
		push(failed, 'steered DNS payloads');
	}

	// Owed before committed: each config's reload record, written before
	// anything is committed. Nothing is committed when a record cannot be
	// written: the objects stay on disk, and the retry takes them then.
	// Each record's token (burrow.routing owe) is what this run withdraws
	// again: never a debt another writer recorded since.
	let commits = [
		{ conf: 'firewall', kind: 'firewall', changed: res.changed_firewall, token: null },
		{ conf: 'network', kind: 'network', changed: res.changed_network, token: null },
		{ conf: 'dhcp', kind: 'odhcpd', changed: res.changed_dhcp, token: null } ];
	// What was owed before this run began is another change's debt, and stays.
	let owed = { firewall: _routing.firewall_owed(), network: _routing.network_pending(),
		dhcp: _routing.odhcpd_owed() };
	// The records from `from` on: the configs this run did not commit, so
	// nothing of theirs is on the disk and nothing is owed — unless it was
	// owed before.
	let unowe = function(from) {
		for (let i = from; i < length(commits); i++)
			if (!owed[commits[i].conf])
				_routing.paid(commits[i].kind, commits[i].token);
	};
	// The records and the commits are one step under the debts' lock
	// (burrow.routing owe_committing): no other writer's reload is begun and
	// paid with one of these debts before its change is committed. The
	// firewall first (the comment above); the first commit that fails stops
	// the rest.
	let kinds = map(filter(commits, (c) => c.changed), (c) => c.kind);
	let oc = !length(kinds) ? { tokens: {}, done: -1 } : _routing.owe_committing(kinds, function() {
		for (let i = 0; i < length(commits); i++)
			if (commits[i].changed && !uci.commit(commits[i].conf))
				return i;
		return -1;
	});
	if (oc.tokens == null) {
		let c = filter(commits, (x) => x.changed && (oc.failed == null || x.kind == oc.failed))[0];
		_common.log('could not record the ' + c.conf + ' reload this removal owes in ' + _common.PRIVATE_DIR +
			'; nothing was committed, the removal is retried');
		push(failed, c.conf + ' (reload record)');
		return summary(false);
	}
	for (let c in commits)
		c.token = oc.tokens[c.kind];
	stopped = oc.done;
	if (stopped >= 0) {
		_common.log('could not commit ' + commits[stopped].conf + ' for the uninstall; nothing after it is committed ' +
			'and nothing is reloaded — the removal is retried');
		push(failed, commits[stopped].conf);
		unowe(stopped);
	}

	let ok = !length(failed);
	// Each daemon is reloaded when its record says so: what this run
	// committed, or what an earlier run could not get loaded — and only once
	// every commit went through.
	if (stopped < 0) {
		if (!_routing.activate_firewall())
			ok = false;
		if (!_routing.activate_network())
			ok = false;
		let odhcpd_token = _routing.owed_token('odhcpd');
		if (odhcpd_token != null) {
			// The fresh advertisement after netifd has had time to put the old
			// addressing back; with no network to announce through (or on a retry),
			// a plain reload. The wait is best-effort, the reload's answer is not.
			let out = { reloaded: false };
			if (res.changed_dhcp && length(res.v6_ra))
				_routing.ra_refresh(uci, null, res.v6_ra, res.notes, out);
			else
				out.reloaded = (run([ _routing.ODHCPD_INIT, 'reload' ]).code == 0);
			if (out.reloaded) {
				_routing.paid('odhcpd', odhcpd_token);
			} else {
				_common.log('odhcpd did not accept the reload; the announcements given back are not loaded yet — ' +
					'the removal is retried');
				ok = false;
			}
		}
		restore_wan_default(snap);
		// The tunnels go with that reload, and what guards them once they are
		// gone; nobody looks after it later.
		if (ok && !_source.gone()) {
			_common.log('a tunnel is still up; the removal is retried');
			push(failed, 'tunnels');
			ok = false;
		}
		// Their relays after them.
		if (ok && !require('burrow.relay').stop_all()) {
			_common.log('a relay is still running; the removal is retried');
			push(failed, 'relays');
			ok = false;
		}
	}
	return summary(ok);
}

return {
	ensure_registration, renew_registration, catch_up, owes_activation, reread, current_peer, restore_peer, write_relay,
	build_peer, endpoint_text, bring_up, parked, WAITING, wait_label,
	hold_transport, hold_on_disk, HOLD_FAILED, ACTIVATION_FAILED,
	instance_of,
	verify_handshake, connect_one, apply, disconnect, clear_credentials,
	tear_down_peer, saved_ipv6_capable, drop_noncompliant_peer, teardown_note,
	mark_ipv6_unmet, pinned_entry, entry_pin_refusal, saved_fits_entry, saved_unfit,
	write_apply_status, read_apply_status, apply_running, apply_status_report,
	run_apply, start_apply,
	create_instance, delete_instance, restore_wan_default, wan_default_snapshot, keep_wan_default, refill_wan_default, return_wan_default, stop_tunnel_keep_guards,
	uninstall,
};
