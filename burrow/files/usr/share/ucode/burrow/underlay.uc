// SPDX-License-Identifier: MIT
// Which uplink a tunnel's endpoint rides on, decided before netifd decides it.
//
// ── What goes wrong without this ─────────────────────────────────────────
// Unless `nohostroute=1`, netifd's WireGuard handler turns every peer endpoint
// into a host dependency (wireguard.sh: proto_add_host_dependency with the
// interface's `tunlink`). With no tunlink, netifd resolves it by walking EVERY
// interface it knows, in name order, and taking the most specific route that
// covers the endpoint (interface-ip.c interface_ip_add_target_route, checked
// against the netifd revision OpenWrt 24.10 pins, 7901e66). Routes an
// interface got its table from `ip4table` are candidates like any other — and
// each of our instances carries exactly such a 0.0.0.0/0. So the moment the
// real uplink is gone, the best route to one instance's endpoint is another
// instance's tunnel, and netifd pins the host route there:
//     79.127.154.1 dev burrow proto static scope link
// Measured on the owner's router during a cable outage: the torrent instance,
// which must never leave through anything but the cable, rode inside the
// guest instance, which itself rode the SIM. And once resolved, netifd keeps
// the dependency on that interface, so the cable coming back changed nothing
// until a manual `ifup`.
//
// ── What this does instead ───────────────────────────────────────────────
// Before every ifup the package makes (bring_up in burrow.apply), the same
// lookup is done here over the interfaces that are NOT overlays, and its
// winner is written as the instance's `tunlink`. netifd then resolves the
// endpoint through that interface and no other: it takes the tunnel down when
// that interface goes down, and resolves it again — through that interface —
// when it comes back. That is netifd's own fail-closed and self-heal, and it
// holds on paths this package never sees: a boot, a reload, a hand-run ifup.
//
// When no such interface covers the endpoint, the instance is parked: no
// ifup, and if it has no pin yet, a tunlink that names no interface at all
// (NO_UPLINK) so that nothing else can start it unpinned either. The watchdog
// and the hotplug hook come back to it when an uplink appears
// (burrow.rotate uplink_reconcile).
//
// Leaving it standing is the owner's call, quoted: an instance that cannot get
// a correct route "should rather stand than leak through the neighbouring
// tunnel".
//
// ── Which interfaces count as an uplink here ─────────────────────────────
// Anything whose device stack is a provider attachment by the kernel's own
// account: routing.stack_refusal, the UPLINK_KINDS rule applied to every link
// of the stack. WireGuard is refused by its kind, and by its protocol before
// any device is read. A tun, a GRE, a VXLAN, another VPN package's tunnel, a
// VLAN or bridge built on one of those — all refused, and so is any device
// whose kind cannot be established.
//
// Deliberately NOT routing.wan_uplinks, which adds two more facts — a
// provider protocol and a WAN firewall zone — for the automatic MTU. Both are
// right there and wrong here. The zone test refuses an uplink in a zone that
// neither masquerades nor is called `wan` — a routed setup behind an upstream
// router is the ordinary case — and a refusal here costs the tunnel, not its
// MTU. The protocol list has no `dhcpv6`, so an IPv6 endpoint could never
// be pinned at all. Neither adds anything to the question asked here, which
// is "is this an overlay", and the device stack is what answers it.
//
// ── Scope ────────────────────────────────────────────────────────────────
// Instances the user gave nohostroute=1 have no host dependency: they ride `main` on
// purpose (the owner's external failover moves them), so they are never pinned
// or parked by the gate. They still get the endpoint guard
// (routing.reconcile_endpoint_guard), and the leak check (leak(), run by the
// reconcile for every enabled instance) still takes one down whose endpoint
// the kernel routes through a tunnel. The nohostroute burrow writes for a
// relay (burrow.transport) is not such a word of the user's: that instance is
// gated and pinned like any other, by the server its relay connects to.
// A tunlink the user set is theirs and is never rewritten, but it is checked
// like a picked one (pin_refusal); this module only writes a tunlink it
// stamps itself (TUNLINK_STAMP holds what it wrote).

'use strict';

import { readfile, unlink } from 'fs';
const _common = require('burrow.common');
const _routing = require('burrow.routing');
const _tunnel = require('burrow.tunnel');
const _transport = require('burrow.transport');

const TUNLINK_STAMP = 'burrow_tunlink';
// A tunlink no netifd interface can carry: section names in UCI cannot hold a
// '-', and dynamic interfaces are named with '_'. netifd looks it up, finds
// nothing, and keeps the interface unavailable — on every path, including a
// reboot — until this package writes a real one.
const NO_UPLINK = 'burrow-no-uplink';
const WG_REFUSAL = 'it is a WireGuard tunnel';
// The same refusal for a process tunnel's interface (burrow.tunnel
// is_process_iface).
const TUN_REFUSAL = 'it is a burrow process tunnel';
// What to tell someone who does route the endpoint by other means.
const ESCAPE = 'set nohostroute=1 on the interface if you route the endpoint yourself';

// ── Park records ─────────────────────────────────────────────────────────
// On tmpfs: they say why an instance is waiting and keep that from being
// logged on every tick. Nothing depends on them surviving a reboot — the
// NO_UPLINK pin in UCI is what keeps a parked instance down across one, and
// the next reconcile writes the record again. In the private directory
// (burrow.common PRIVATE_DIR), read only as this process's user's own file
// (read_own): while that directory cannot be used, no instance reads as
// parked and none is recorded.

function park_path(name) {
	let n = _common.validate_instance(name);
	return n ? _common.PRIVATE_DIR + '/burrow_uplink_' + n + '.json' : null;
}

// { reason, since, leaks, last_leak } or null. `reason` is null once the
// instance is no longer waiting but its leak history is still being kept.
function park_state(name) {
	let path = park_path(name);
	let raw = path ? _common.read_own(path) : null;
	if (!raw)
		return null;
	try {
		let st = json(raw);
		return (type(st) == 'object') ? st : null;
	} catch (e) {
		return null;
	}
}

// Whether `name` is parked right now: the reason it waits, or null.
function waiting(name) {
	let st = park_state(name);
	return (st && st.reason != null) ? st.reason : null;
}

function write_park(name, st) {
	let path = park_path(name);
	return path ? _common.atomic_write(path, sprintf('%J', st)) : false;
}

// Record that `name` waits for an uplink. Logged when the reason changes, not
// per call: the watchdog asks every 30 seconds for as long as an outage lasts.
function park(name, reason) {
	let st = park_state(name) || { leaks: 0, last_leak: 0 };
	if (st.reason == reason)
		return st;
	if (st.reason == null)
		st.since = time();
	st.reason = reason;
	write_park(name, st);
	_common.log(name + ((index(reason, _transport.REASON) == 0)
		? ': kept down — ' + substr(reason, length(_transport.REASON)) : ': waiting for an uplink — ' + reason));
	return st;
}

// A leak (P4): counted, and logged by the caller every time, because every
// one of them is traffic that went where it must not.
function park_leak(name, reason) {
	let st = park_state(name) || { leaks: 0, last_leak: 0 };
	if (st.reason == null)
		st.since = time();
	st.reason = 'leak: ' + reason;
	st.leaks = (st.leaks || 0) + 1;
	st.last_leak = time();
	write_park(name, st);
	return st;
}

// No longer waiting. A leak history outlives this — a pin that did not
// prevent one leak will not prevent the next, and the backoff has to grow
// across them — until forget_leaks() decides the instance has been clean
// for long enough.
function unpark(name, how) {
	let st = park_state(name);
	if (!st || st.reason == null)
		return false;
	if (st.leaks > 0) {
		st.reason = null;
		write_park(name, st);
	} else {
		unlink(park_path(name));
	}
	if (how)
		_common.log(name + ': ' + how);
	return true;
}

function forget_leaks(name) {
	let st = park_state(name);
	if (!st || st.reason != null)
		return false;
	if (st.leaks > 0 && time() - (st.last_leak || 0) < _common.WATCHDOG_COOLDOWN_MAX)
		return false;
	unlink(park_path(name));
	return true;
}

// Seconds a leak-parked instance waits before it is tried again. A leak that
// the pin did not prevent comes from something this module cannot see (a
// policy rule, a hand-made route); retrying it every tick would put it back
// on the wire every 30 seconds.
function leak_backoff(st) {
	let n = (st && st.leaks > 0) ? st.leaks : 0;
	if (n == 0)
		return 0;
	let shift = (n - 1 > 20) ? 20 : n - 1;
	let s = _common.WATCHDOG_COOLDOWN_BASE * (1 << shift);
	return (s > _common.WATCHDOG_COOLDOWN_MAX) ? _common.WATCHDOG_COOLDOWN_MAX : s;
}

// ── The lookup ───────────────────────────────────────────────────────────

// Why netifd interface `ifc` (a dump entry) must not carry an endpoint, or
// null when it may.
function refusal(ifc) {
	if (_tunnel.is_tunnel_ifc(ifc))
		return (ifc.proto == 'wireguard') ? WG_REFUSAL : TUN_REFUSAL;
	if (!ifc.l3_device)
		return 'it has no device';
	return _routing.stack_refusal(ifc.l3_device);
}

// How `ifc` covers address `ep` (ip_words), the way netifd looks: an address
// of the interface whose subnet holds it, or its most specific route —
// enabled routes only, which is what the dump lists, and not the ones that
// carry an explicit `table` (netifd skips DEVROUTE_TABLE; a route that took
// its table from ip4table shows no `table` key and IS a candidate). Returns
// { addr: true } | { mask, metric, has_metric, via } | null, `via` the route's
// gateway or null.
function coverage(ifc, ep) {
	for (let a in (ifc[ep.v6 ? 'ipv6-address' : 'ipv4-address'] || [])) {
		if (type(a) != 'object')
			continue;
		if (!ep.v6 && a.ptpaddress != null &&
		    _common.ip_in_prefix(ep, _common.ip_words(a.ptpaddress), 32))
			return { addr: true };
		if (_common.ip_in_prefix(ep, _common.ip_words(a.address), a.mask))
			return { addr: true };
	}
	let best = null;
	for (let r in (ifc.route || [])) {
		if (type(r) != 'object' || r.table != null)
			continue;
		let net = _common.ip_words(r.target);
		if (!net || !_common.ip_in_prefix(ep, net, r.mask))
			continue;
		let hit = { mask: int(r.mask), has_metric: r.metric != null,
			via: (r.nexthop != null && r.nexthop != '0.0.0.0' && r.nexthop != '::') ? r.nexthop : null,
			metric: (r.metric != null) ? int(r.metric) : int(ifc.metric || 0) };
		if (!best || hit.mask > best.mask ||
		    (hit.mask == best.mask && hit.has_metric && hit.metric < best.metric))
			best = hit;
	}
	return best;
}

// The interface netifd would resolve `addr` through if overlays did not
// exist: { iface, refused: [ { iface, why } ] }, iface null when none.
//
// netifd walks its interfaces in avl order (strcmp of the name); the first
// one with an address covering the endpoint wins outright, otherwise the most
// specific route wins, a later interface displacing an earlier one only with
// a longer mask or, at an equal mask, a lower metric the route states itself.
// Same here, minus every interface refusal() rejects. The instance's own
// interface is one of them: it is WireGuard, like every other instance.
//
// `refuse` is refusal() by default; only covering interfaces are asked, so a
// router with many interfaces pays for the few that matter.
function pick(data, addr, refuse) {
	let ep = _common.ip_words(addr);
	let out = { iface: null, refused: [] };
	if (!ep || type(data) != 'object' || type(data.interface) != 'array')
		return out;
	refuse = refuse || refusal;
	let list = filter(data.interface, (i) => type(i) == 'object' && type(i.interface) == 'string');
	list = sort([ ...list ], (a, b) => (a.interface < b.interface) ? -1 : (a.interface > b.interface ? 1 : 0));
	let best = null;
	for (let ifc in list) {
		if (!ifc.up)
			continue;
		let hit = coverage(ifc, ep);
		if (!hit)
			continue;
		let why = refuse(ifc);
		if (why != null) {
			push(out.refused, { iface: ifc.interface, why: why });
			continue;
		}
		if (hit.addr) {
			out.iface = ifc.interface;
			return out;
		}
		if (!best || hit.mask > best.mask ||
		    (hit.mask == best.mask && hit.has_metric && hit.metric < best.metric))
			best = { ...hit, iface: ifc.interface };
	}
	out.iface = best ? best.iface : null;
	return out;
}

// One line for the log: why nothing was picked. When something other than a
// tunnel was turned away — a device kind the classifier does not know, say —
// the line names it and the way out, because that may be the user's real
// uplink rather than an outage.
function no_uplink_reason(addr, res) {
	let r = 'no uplink covers ' + addr;
	if (length(res.refused)) {
		let parts = map(res.refused, (x) => x.iface + ' (' + x.why + ')');
		r += '; refused: ' + join(', ', parts);
		if (length(filter(res.refused, (x) => x.why != WG_REFUSAL && x.why != TUN_REFUSAL)))
			r += ' — ' + ESCAPE;
	}
	return r;
}

// ── The pin ──────────────────────────────────────────────────────────────

// What the instance's tunlink is: 'none' (unset), 'managed' (one this module
// wrote — real, or NO_UPLINK), or 'user' (anything else: theirs).
function pin_owner(uci, iface) {
	let pin = uci.get('network', iface, 'tunlink');
	if (pin == null || pin == '')
		return 'none';
	return (uci.get('network', iface, TUNLINK_STAMP) == pin) ? 'managed' : 'user';
}

function set_pin(uci, iface, to) {
	if (uci.get('network', iface, 'tunlink') == to &&
	    uci.get('network', iface, TUNLINK_STAMP) == to)
		return false;
	uci.set('network', iface, 'tunlink', to);
	uci.set('network', iface, TUNLINK_STAMP, to);
	return true;
}

function drop_pin(uci, iface) {
	if (pin_owner(uci, iface) != 'managed') {
		// A stamp the user's tunlink no longer matches is ours to clear; the
		// tunlink is theirs to keep.
		if (uci.get('network', iface, TUNLINK_STAMP) == null)
			return false;
		uci.delete('network', iface, TUNLINK_STAMP);
		return true;
	}
	uci.delete('network', iface, 'tunlink');
	uci.delete('network', iface, TUNLINK_STAMP);
	return true;
}

// ── Foreign damage (P4) ──────────────────────────────────────────────────

// Why the kernel's route to `addr` is a leak right now, or null. Asked of the
// kernel rather than of netifd's host route, because the kernel is what
// WireGuard's packets follow, whoever put the route there. No route at all is
// not a leak: the endpoint guard refuses it, and nothing leaves.
//
// `relay` is the interface of an instance over a relay, null over plain UDP.
// Its packets to the server are the relay's, bound to a device: the plain
// route, which with automatic routing leads into the tunnel itself, is not
// theirs, so the question is the one of that socket (burrow.relay route). The
// device it answers with is judged the same way, everything it is built on
// included.
function leak(data, addr, relay) {
	let w = _common.ip_words(addr);
	if (!w)
		return null;
	let dev = (relay == null) ? _routing.route_device(w.v6 ? '-6' : '-4', addr)
		: (_transport.relay_route(relay, addr) || {}).dev;
	if (dev == null)
		return null;
	for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : []))
		if (type(ifc) == 'object' && ifc.l3_device == dev && _tunnel.is_tunnel_ifc(ifc))
			return addr + ' is routed through ' + ((ifc.proto == 'wireguard') ? 'WireGuard' : 'tunnel') +
				' interface ' + ifc.interface;
	let why = _routing.stack_refusal(dev);
	return (why != null) ? addr + ' is routed through ' + dev + ': ' + why : null;
}

// Why an instance taken down for a leak must stay down for now, or null. A
// leak episode lasts from the take-down (park_leak) until the instance is
// unparked; within it nothing may start the instance while the backoff runs,
// nor afterwards while the kernel still routes its endpoint through a tunnel.
// The answer keeps the episode's own reason so asking repeatedly changes and
// logs nothing. `data` may be null: leak() then judges the device alone.
function leak_hold(name, data, addr, relay) {
	let st = park_state(name);
	if (!st || st.reason == null || !(st.leaks > 0))
		return null;
	let reason = (index(st.reason, 'leak: ') == 0) ? st.reason :
		'leak: held after a leak until the route is safe';
	if (time() - (st.last_leak || 0) < leak_backoff(st))
		return reason;
	let why = leak(data, addr, relay);
	return (why != null) ? 'leak: ' + why : null;
}

// A tunlink the user set by hand: never rewritten, but held to the same rule
// as one this module picks. netifd resolves the endpoint through whatever it
// names, so a tunlink naming a tunnel — `burrow`, `wg0`, another VPN
// package's — is exactly the leak this module exists to prevent, with a
// user's signature on it. The owner's rule has no exception for that ("never
// through a wireguard interface"), so it is refused, and the user who really
// routes the endpoint by other means has nohostroute=1 for it. Returns why
// it may not be used right now, or null. The same question about a pin of
// burrow's own is whether pick() could still name it.
function pin_refusal(data, pin, ep) {
	let u = null;
	for (let i in data.interface)
		if (type(i) == 'object' && i.interface == pin)
			u = i;
	if (!u)
		return 'names no interface netifd knows';
	let why = refusal(u);
	if (why != null)
		return 'is not an uplink: ' + why;
	if (!u.up)
		return 'is down';
	if (!coverage(u, _common.ip_words(ep)))
		return 'does not cover ' + ep;
	return null;
}

// The interface of an instance whose peer is reached through a relay, or null:
// what leak() is asked with.
function relayed(uci, iface) {
	let at = _transport.server_of(uci, iface);
	return (at != null && at.transport != _transport.UDP) ? iface : null;
}

// Whether instance `s` may be brought up now, and through what — the pure
// half of the gate, shared by prepare() and the reconcile. Nothing is written.
// `data` is a netifd dump, or null to fetch one when it is needed.
//   { go, mode: 'nohostroute'|'user'|'managed', to, reason }
// 'nohostroute' is the user's; one burrow wrote for a relay is no such word
// of theirs, and that instance is 'managed' like any other. With `shut` the
// peer itself must not run (burrow.transport refusal), whatever the uplinks.
function decide(uci, s, data) {
	let iface = s.interface;
	let nohost = _transport.user_nohostroute(uci, iface);
	let mode = nohost ? 'nohostroute' : (pin_owner(uci, iface) == 'user') ? 'user' : 'managed';
	let ep = _routing.endpoint_literal(uci, iface);
	// The leak hold comes first and binds every starter alike — the gate in
	// front of apply, rotation, the watchdog and the reconcile all ask here —
	// and every mode, nohostroute included: that is the one mode with no other
	// gate, and a dry prepare that answered "go" for it would unpark it.
	let held = ep ? leak_hold(s.name, data, ep.addr, relayed(uci, iface)) : null;
	if (held)
		return { go: false, mode: mode, reason: held, hold: true };
	let shut = _transport.refusal(uci, s);
	if (shut != null)
		return { go: false, mode: mode, reason: shut, shut: true };
	if (nohost)
		return { go: true, mode: mode };
	if (!ep)
		// Endpoints are IP literals by contract; a name here was not written
		// by this package, and what it resolves to cannot be judged.
		return { go: false, mode: mode, reason: 'the endpoint is not an IP address' };
	if (data == null)
		data = _routing.netifd_dump();
	if (type(data) != 'object' || type(data.interface) != 'array')
		// The ifup about to be made goes through the same daemon; there is
		// nothing to gain from making it unpinned.
		return { go: false, mode: mode, reason: 'netifd did not answer' };
	if (mode == 'user') {
		let pin = uci.get('network', iface, 'tunlink');
		let why = pin_refusal(data, pin, ep.addr);
		return (why == null) ? { go: true, mode: mode, to: pin } :
			{ go: false, mode: mode, reason: 'refused: tunlink ' + pin + ' (set by hand) ' + why +
				'; the endpoint is never routed through a tunnel — ' + ESCAPE };
	}
	let res = pick(data, ep.addr);
	return res.iface ? { go: true, mode: mode, to: res.iface } :
		{ go: false, mode: mode, reason: no_uplink_reason(ep.addr, res) };
}

// The question about the relay of instance `s` that decision `d` allows
// (burrow.transport relay_ready), or null when it has none.
function relay_ask(uci, s, d, more) {
	let at = _transport.server_of(uci, s.interface);
	if (!at || at.transport == _transport.UDP)
		return null;
	return { instance: s.name, interface: s.interface, transport: at.transport, mode: at.mode,
		server: { host: at.host, port: int(at.port) }, listen: at.listen, uplink: d.to, dry: false, ...more };
}

// It asked, before an ifup or of a tunnel that is up: the reason to stay down,
// or null when the relay is ready or there is none.
function relay_wait(uci, s, d, more) {
	let ask = relay_ask(uci, s, d, more);
	let r = ask ? _transport.relay_ready(ask) : { ready: true };
	return r.ready ? null : _transport.REASON + r.reason;
}

// The decision a relay under a tunnel that is up is held to: the uplink the
// tunnel is pinned to while that could still be picked for this server, even
// if another one would be now, so one that comes back moves nothing. netifd
// follows no tunlink over a relay (nohostroute), so an uplink that went away is
// a reason to go down as well, and so is one that is up without a route to the
// server: nothing the relay sends gets anywhere. One pass is enough for that.
// A renewed lease does not take the route out of netifd's list in between, and
// a PPPoE session that is made anew takes the interface down with it; whoever
// does withdraw it for a moment gets the tunnel back with the next event.
function running_on(uci, s, data) {
	let d = decide(uci, s, data);
	let pin = (d.mode == 'managed' && !d.hold && pin_owner(uci, s.interface) == 'managed')
		? uci.get('network', s.interface, 'tunlink') : null;
	let ep = (pin != null && !d.shut) ? _routing.endpoint_literal(uci, s.interface) : null;
	if (ep != null && pin_refusal(data, pin, ep.addr) == null)
		d = { go: true, mode: d.mode, to: pin };
	return d;
}

// Why the relay under instance `s`, whose tunnel is up, does not carry it, or
// null when it does or there is none. Only asked, nothing is started.
function relay_lost(uci, s, data) {
	if (relayed(uci, s.interface) == null)
		return null;
	let d = running_on(uci, s, data);
	return d.go ? relay_wait(uci, s, d, { dry: true, running: true, data: data }) : d.reason;
}

// What the relay under a tunnel that stays up needs at every tick.
function relay_tend(uci, s, data) {
	let d = (relayed(uci, s.interface) != null) ? running_on(uci, s, data) : null;
	if (d && d.go)
		_transport.relay_tend(relay_ask(uci, s, d, { data: data }));
}

// The gate in front of every package ifup of instance `s`. Reconciles the
// endpoint guard and the tunlink in UCI (the caller commits, and has netifd
// load it — routing.activate_network) and answers { go, changed, reason }:
// go=false means do not ifup, the instance is parked.
//
// `dry` decides without writing anything to UCI (rotation asks first, so a
// rotation during an outage is skipped before it touches the peer); the park
// record is still kept, so status and the log say why.
function prepare(uci, s, dry) {
	let iface = s.interface;
	let changed = false;
	if (!dry && _routing.reconcile_endpoint_guard(uci, s))
		changed = true;
	// Whatever is answered below, a leak hold included: what must not run is
	// not left for netifd to start.
	if (!dry && _transport.inhibit(uci, s))
		changed = true;
	// Burrow's nohostroute left on a peer that has no relay would keep netifd
	// from routing the server through the uplink picked below. A port reserved
	// for a relay that is not wanted any more goes with it.
	let at = _transport.server_of(uci, iface);
	let plain = _transport.wanted(s) == _transport.UDP;
	if (!dry && at && at.transport == _transport.UDP && _transport.release(uci, iface, !plain))
		changed = true;

	// Over a relay a tunnel without keepalives is lost with its connection.
	let sec = (at && at.transport != _transport.UDP) ? _tunnel.section(uci, iface) : null;
	if (!dry && sec != null && at.problem == null) {
		let was = uci.get('network', sec, 'persistent_keepalive'), ka = _transport.keepalive(was);
		if (was != ka) {
			uci.set('network', sec, 'persistent_keepalive', ka);
			changed = true;
		}
	}

	let d = decide(uci, s);
	if (d.go) {
		let wait = relay_wait(uci, s, d, { dry: !!dry });
		if (wait != null)
			d = { go: false, mode: d.mode, to: d.to, reason: wait };
	}
	// A relay runs only under a tunnel that is up or about to be, and only
	// under one that needs it: anything else is taken down here, tunnel first.
	if (!dry && (!d.go || sec == null) && index([ null, 'idle' ], _transport.relay_state(iface)) < 0)
		_transport.relay_quit(uci, iface, sec == null);
	if (d.hold) {
		// Held after a leak: nothing is written, and the hold's own reason is
		// kept, so the record the backoff is measured on survives every ask.
		park(s.name, d.reason);
		return { go: false, changed: changed, reason: d.reason, hold: true };
	}
	if (d.go && d.mode == 'nohostroute') {
		if (!dry && drop_pin(uci, iface))
			changed = true;
		unpark(s.name);
		return { go: true, changed: changed };
	}
	if (d.go) {
		// A user's tunlink is used as it is; only our own is (re)written.
		if (!dry && d.mode == 'managed' && set_pin(uci, iface, d.to))
			changed = true;
		unpark(s.name, 'uplink ' + d.to + ' covers the endpoint again');
		return { go: true, changed: changed, tunlink: d.to, user: (d.mode == 'user') ? d.to : null };
	}

	// Parked. A real pin already in place stays: netifd keeps the tunnel down
	// while that interface is, and brings it back through it on its own. With
	// none, NO_UPLINK keeps every other path from starting it unpinned — and
	// in place of a real one when the peer must not run at all, or netifd
	// would bring that very peer up. A user's tunlink is left exactly as it
	// is, and one waiting only for its relay is pinned to the uplink the
	// relay will leave by.
	if (!dry && d.mode == 'managed') {
		if (d.to != null ? set_pin(uci, iface, d.to)
			: (d.shut || pin_owner(uci, iface) == 'none') && set_pin(uci, iface, NO_UPLINK))
			changed = true;
	}
	park(s.name, d.reason);
	return { go: false, changed: changed, reason: d.reason };
}

// ── Uninstall ────────────────────────────────────────────────────────────

// What this module leaves in /etc/config/network when the package is removed,
// taken back: every stamped endpoint guard (rule and rule6), every tunlink this
// module wrote — the value its stamp records, or NO_UPLINK, which no
// interface can ever satisfy and nothing would be left to replace —, the
// stamps themselves, and what a relay needed of the interface (burrow.transport
// leave). A tunlink that does not match its stamp is the user's
// and stays.
//
// One step of the removal (burrow.routing uninstall), which adds everything
// else the package wrote, commits the whole delta once and has netifd load
// it; nothing is committed here. Returns true when something was removed.
function uninstall_cleanup(uci) {
	let guards = [], ifaces = [], all = [], relays = false;
	for (let t in [ 'rule', 'rule6' ])
		uci.foreach('network', t, function(sec) {
			if (sec.burrow_managed == '1' && sec.burrow_role == 'endpoint_guard')
				push(guards, sec['.name']);
		});
	uci.foreach('network', 'interface', function(sec) {
		push(all, sec['.name']);
		if (sec[TUNLINK_STAMP] != null || sec.tunlink == NO_UPLINK)
			push(ifaces, { name: sec['.name'], tunlink: sec.tunlink, stamp: sec[TUNLINK_STAMP] });
	});
	for (let g in guards)
		uci.delete('network', g);
	for (let i in all)
		if (_transport.leave(uci, i))
			relays = true;
	for (let i in ifaces) {
		if (i.tunlink != null && (i.tunlink == NO_UPLINK || i.tunlink == i.stamp))
			uci.delete('network', i.name, 'tunlink');
		if (i.stamp != null)
			uci.delete('network', i.name, TUNLINK_STAMP);
	}
	return length(guards) > 0 || length(ifaces) > 0 || relays;
}

return {
	TUNLINK_STAMP, NO_UPLINK, park_path,
	pick, refusal, coverage, decide, prepare, relay_lost, relay_tend, relayed, leak, leak_hold, pin_owner, set_pin, drop_pin,
	uninstall_cleanup,
	park_state, waiting, park, park_leak, unpark, forget_leaks, leak_backoff,
	no_uplink_reason
};
