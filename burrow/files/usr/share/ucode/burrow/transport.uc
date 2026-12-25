// SPDX-License-Identifier: MIT
// What carries a WireGuard instance's packets to its server.
//
// Plain UDP needs nothing: the kernel's peer names the server and this module
// writes nothing. Any other transport the provider offers
// (capabilities.transports) runs through a relay on this router: the kernel's
// peer points at the relay's port on the loopback, and the relay connects to
// the server. The peer section then says 127.0.0.1, which is no server, so
// the server's own address is kept beside it, and server_of() is the one
// place that answers where an instance's server is. The endpoint guard, the
// choice of an uplink, the leak check, a rotation's exclusion and the status
// all ask it; nothing else may read endpoint_host for that.
//
// ── What is written ──────────────────────────────────────────────────────
// On the peer section, replaced with it on every apply and rotation:
//   endpoint_host        127.0.0.1
//   endpoint_port        the interface's relay port
//   burrow_transport     the transport's id, as option transport names it
//   burrow_relay_mode    the relay's mode (contract RELAY_MODES)
//   burrow_server_host   the server, an IPv4 address
//   burrow_server_port
// On the interface:
//   burrow_relay_port    the port, which stays the instance's own
//   nohostroute 1        netifd must make no host route for 127.0.0.1
//   burrow_nohostroute 1 ...and that it was burrow who said so
//   burrow_nohostroute_was  what the user had there, when there was anything
//   auto 0, burrow_hold  the hold (below)
// All of it is in one configuration file, so one commit, a backup and a
// restore each carry the whole or nothing.
//
// ── The port ─────────────────────────────────────────────────────────────
// It is kept on the interface, not on the peer: a peer section is rewritten,
// rolled back and removed, the interface lives as long as the instance. It is
// chosen and committed under the accounts lock from the configuration as it
// is on disk then, so two instances applied at once never get the same one,
// and a disabled instance's port is still its own when it is enabled again.
//
// ── nohostroute ──────────────────────────────────────────────────────────
// `nohostroute 1` set by the user means "I route the endpoint myself":
// burrow neither asks for an uplink nor pins one. Burrow's own means nothing
// of the kind, so whoever wants the user's word asks user_nohostroute().
// A yes of the user's is never rewritten or removed, and it keeps its meaning
// over a relay: the instance follows the router's main table, which is what
// it was set for. Any other value of theirs is kept beside burrow's and put
// back by release(), its absence included.
//
// ── The hold ─────────────────────────────────────────────────────────────
// netifd starts at a boot what the file says, before anything of burrow runs,
// and it knows nothing of a relay or of the instance's setting. So whenever
// the instance is set to a relay transport, or its peer is not what it is set
// to, the file says `auto 0`, whoever owns the tunlink and the nohostroute:
// inhibit() stages it, and every operation of burrow.apply, a rotation and the
// tick commit it before anything else of theirs. `burrow_hold` marks it as
// burrow's and keeps what auto was (HELD_UNSET: nothing); an auto 0 without it
// is somebody else's and is left alone, and so is any other value beside it:
// the user changed it since, and only the stamp goes (disown()). The hold goes
//   * with a peer over plain UDP written by an apply or a rotation (clear());
//   * when the setting is plain UDP and the peer fits it again: the tick
//     brings the tunnel up, and once it is seen up puts auto back as it was
//     (lift()). Until then the interface stays held, so whatever interrupts
//     this, the next tick finds the hold and starts the tunnel again.
//
// ── Half a section ───────────────────────────────────────────────────────
// Anything missing or not fitting is a problem, and then server_of() names no
// server at all: the instance is held down with the reason until the next
// apply writes the section whole (refusal()). The same holds for a peer
// written for another transport than the instance is set to, for a transport
// the provider does not offer (any more, or in this mode), and for a relay
// transport without a peer. Neither transport ever stands in for the other.

'use strict';

import { lstat, lsdir } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const C = require('burrow.contract');
const _tunnel = require('burrow.tunnel');
const P = require('burrow.provider');

const UDP = 'udp';
const LISTEN_HOST = '127.0.0.1';
// Below the ports Linux hands out by itself (32768 and up), so no client
// socket of the router is on one by chance.
const PORT_FIRST = 28460, PORT_LAST = 28715;
const PORT = 'burrow_relay_port';
const HOSTROUTE_STAMP = 'burrow_nohostroute', HOSTROUTE_WAS = 'burrow_nohostroute_was';
const HOLD = 'burrow_hold', HELD_UNSET = 'unset';
const TRANSPORT = 'burrow_transport', MODE = 'burrow_relay_mode',
      SERVER_HOST = 'burrow_server_host', SERVER_PORT = 'burrow_server_port';
const MARKS = [ TRANSPORT, MODE, SERVER_HOST, SERVER_PORT ];
// How every reason of this module starts, for whoever words it for the user
// (burrow.apply wait_error): these are no wait for an uplink.
const REASON = 'transport: ';
const AGAIN = '; apply the settings of the instance again';
// How the refusal of a relay transport without a peer starts: the one a
// rotation cures, as it does over plain UDP (missing_peer).
const NO_PEER = 'there is no connection over ';

// The transport the settings ask for (burrow.common load_settings).
function wanted(s) {
	return s.transport || UDP;
}

function port_of(v) {
	return _common.bounded_int(v, 1, 65535);
}

function on_loopback(host) {
	let w = _common.ip_words(host);
	return w != null && !w.v6 && (w.words[0] >> 8) == 127;
}

// Whether the interface's nohostroute is burrow's own. A stamp beside another
// value than burrow writes is of one the user changed since.
function own_nohostroute(uci, iface) {
	return uci.get('network', iface, HOSTROUTE_STAMP) == '1' && uci.get('network', iface, 'nohostroute') == '1';
}

// Whether netifd makes no host route for the peers of `iface`, whoever
// said so. netifd takes both spellings.
function no_host_route(uci, iface) {
	return index([ '1', 'true' ], uci.get('network', iface, 'nohostroute')) >= 0;
}

// Set option `o` of the interface, or remove it for null. True when it was
// something else.
function put(uci, iface, o, v) {
	if (uci.get('network', iface, o) == v)
		return false;
	if (v == null)
		uci.delete('network', iface, o);
	else
		uci.set('network', iface, o, v);
	return true;
}

// Whether the interface is held by burrow (the hold, above): only while auto
// is what burrow wrote.
function held(uci, iface) {
	return uci.get('network', iface, HOLD) != null && uci.get('network', iface, 'auto') == '0';
}

// Drop the stamp of a hold whose auto somebody changed since; the value is
// theirs. True when there was one.
function disown(uci, iface) {
	return !held(uci, iface) && put(uci, iface, HOLD, null);
}

// Keep netifd from starting the interface. True when something changed; an
// auto 0 that is there already does it, whoever wrote it and in either of the
// spellings netifd takes for no.
function hold(uci, iface) {
	let was = uci.get('network', iface, 'auto');
	if (index([ '0', 'false' ], was) >= 0 || uci.get('network', iface) == null)
		return false;
	uci.set('network', iface, HOLD, was || HELD_UNSET);
	uci.set('network', iface, 'auto', '0');
	return true;
}

// Let go of the hold of a tunnel that is up on what it is set to: auto is what
// it was. True when there was one.
function lift(uci, iface) {
	if (!held(uci, iface))
		return false;
	let was = uci.get('network', iface, HOLD);
	put(uci, iface, 'auto', (was == HELD_UNSET) ? null : was);
	return put(uci, iface, HOLD, null);
}

// Whether the interface carries anything of a relay's.
function has_traces(uci, iface) {
	return uci.get('network', iface, PORT) != null || uci.get('network', iface, HOSTROUTE_STAMP) != null;
}

// The relay ports other interfaces than `iface` have: the ones recorded, and
// those a peer section points at on the loopback, whoever wrote it.
function ports_of_others(uci, iface) {
	let held = {};
	uci.foreach('network', null, function(sec) {
		if (sec['.type'] == 'interface') {
			let p = (sec['.name'] != iface) ? port_of(sec[PORT]) : null;
			if (p != null)
				held[p] = sec['.name'];
		} else if (_tunnel.is_section_type(sec['.type']) && sec.interface != iface && on_loopback(sec.endpoint_host)) {
			let p = port_of(sec.endpoint_port);
			if (p != null)
				held[p] = sec.interface || sec['.name'];
		}
	});
	return held;
}

// The interface's own port when it is a usable one nobody else has, else null.
function settled_port(uci, iface) {
	let p = _common.bounded_int(uci.get('network', iface, PORT), PORT_FIRST, PORT_LAST);
	return (p != null && ports_of_others(uci, iface)[p] == null) ? p : null;
}

// The relay port of `iface`, given to it now when it has none: { ok, port } or
// { ok: false, error }. Committed before the lock is let go; under the
// instance's lock, so nobody else writes this interface meanwhile. The peer
// there is still the old one, so the commit holds the interface as well.
function claim_port(uci, iface) {
	let own = settled_port(uci, iface);
	if (own != null)
		return { ok: true, port: own };
	let r = _common.with_accounts_lock(function() {
		// The caller's cursor may still hold what it read before another
		// instance's claim; a new one reads the file.
		let disk = cursor();
		let p = settled_port(disk, iface);
		if (p != null)
			return { ok: true, port: p };
		let held = ports_of_others(disk, iface);
		for (p = PORT_FIRST; p <= PORT_LAST; p++)
			if (held[p] == null)
				break;
		if (p > PORT_LAST)
			return { ok: false, error: 'every port for a relay is taken' };
		hold(disk, iface);
		if (!disk.set('network', iface, PORT, '' + p) || !disk.commit('network'))
			return { ok: false, error: 'the port for the relay could not be written' };
		return { ok: true, port: p };
	});
	if (r.ok) {
		hold(uci, iface);
		uci.set('network', iface, PORT, '' + r.port);
	}
	return r;
}

// Where the server of `iface` really is, and what the packets reach it by:
//   { host, port, transport, mode, listen, problem }
// or null when the interface has no peer. `host` and `port` are as the
// configuration holds them (text). `mode` and `listen` ({ host, port }: where
// the kernel sends its packets) are null over plain UDP. With a `problem` the
// section is not whole and there is no server to name: host and port are
// null, and nobody may fall back to endpoint_host.
//
// A loopback endpoint with nothing of a relay's on the peer or on the
// interface is one the user configured, a proxy of their own, and is
// answered as any other endpoint is.
function server_of(uci, iface) {
	let sec = _tunnel.section(uci, iface);
	if (!sec)
		return null;
	let get = (o) => uci.get('network', sec, o);
	let host = get('endpoint_host'), port = get('endpoint_port');
	let marked = length(filter(MARKS, (o) => get(o) != null)) > 0;
	if (!marked && !(on_loopback(host) && has_traces(uci, iface)))
		return { host: host, port: port, transport: UDP, mode: null, listen: null, problem: null };

	let id = get(TRANSPORT), mode = get(MODE), to = get(SERVER_HOST), to_port = get(SERVER_PORT);
	let own = _common.bounded_int(uci.get('network', iface, PORT), PORT_FIRST, PORT_LAST);
	let problem = null;
	if (id == null || id == UDP)
		problem = 'the connection does not say which transport it uses';
	else if (index(C.RELAY_MODES, mode) < 0)
		problem = 'the connection names no relay mode this version knows';
	else if (!C.is_relay_host(to) || port_of(to_port) == null)
		problem = 'the connection does not say where its server is';
	else if (host != LISTEN_HOST || own == null || port_of(port) !== own)
		problem = 'the connection does not point at the relay port of its interface';
	else if (ports_of_others(uci, iface)[own] != null)
		problem = 'the relay port of the interface is also used by ' + ports_of_others(uci, iface)[own];
	else if (!no_host_route(uci, iface))
		problem = 'the interface would get a host route for the loopback';
	if (problem != null)
		return { host: null, port: null, transport: null, mode: null, listen: null, problem: problem };
	return { host: to, port: to_port, transport: id, mode: mode, listen: { host: LISTEN_HOST, port: own }, problem: null };
}

// Whether the user routes the endpoint of `iface` themselves. Over a relay both
// spellings netifd takes for yes say so. Over plain UDP only `1` does: burrow
// has never read `true` there, and an interface that carries it is pinned to
// an uplink like any other.
function user_nohostroute(uci, iface) {
	if (own_nohostroute(uci, iface))
		return false;
	if (uci.get('network', iface, 'nohostroute') == '1')
		return true;
	let at = no_host_route(uci, iface) ? server_of(uci, iface) : null;
	return at != null && at.transport != UDP;
}

// Why the provider of instance `s` does not stand behind transport `id` run in
// `mode` (null: not known yet) for the instance's hop mode, or null when it does. Asked of what it
// declares now, not of what it did when the peer was written: a provider that
// is not there offers nothing.
function not_offered(s, id, mode) {
	let r = P.load(s.provider);
	if (!r.ok)
		return sprintf('"%s" cannot be used: %s', id, join('; ', r.problems));
	let t = C.transport(r.provider.capabilities, id);
	if (!t)
		return sprintf('"%s" is not offered by %s', id, r.provider.name);
	let hop = s.hop_mode || r.provider.capabilities.hop_modes[0].id;
	if (!C.carries(t, hop))
		return sprintf('"%s" does not carry hop mode "%s" at %s', id, hop, r.provider.name);
	return (mode == null || t.mode == mode) ? null
		: sprintf('the connection runs "%s" over %s and %s now runs it over %s', id, mode, r.provider.name, t.mode) + AGAIN;
}

// Why the interface of instance `s` must not run, or null: its peer is half a
// relay's or was written for another transport than the settings ask for, or
// they ask for one the provider does not offer or that has no peer yet. Plain
// UDP asks for nothing of the sort: with no peer, or without its provider, it
// is what it always was.
function refusal(uci, s) {
	let want = wanted(s), at = server_of(uci, s.interface), why = null;
	if (want != UDP)
		why = not_offered(s, want, (at && at.transport == want) ? at.mode : null);
	if (why != null)
		return REASON + why;
	if (!at)
		return (want == UDP) ? null : REASON + NO_PEER + sprintf('"%s" yet', want) + AGAIN;
	if (at.problem != null)
		return REASON + at.problem + AGAIN;
	if (at.transport != want)
		return REASON + sprintf('the instance is set to "%s" and its connection was made for "%s"', want,
			at.transport) + AGAIN;
	return null;
}

// Stage the hold on the interface of instance `s` when netifd must not start it
// by itself: a relay transport, or a refusal(). True when something changed.
function inhibit(uci, s) {
	if (s.interface == null)
		return false;
	let changed = disown(uci, s.interface);
	return ((wanted(s) != UDP || refusal(uci, s) != null) && hold(uci, s.interface)) || changed;
}

// Whether instance `s` is set to a relay, or still has a peer that needs one.
function wanted_relay(uci, s) {
	let at = (wanted(s) == UDP && s.interface != null) ? server_of(uci, s.interface) : null;
	return wanted(s) != UDP || (at != null && at.transport != UDP);
}

// Whether `reason`, why an instance waits, is that it has no peer.
function missing_peer(reason) {
	return index(reason || '', REASON + NO_PEER) == 0;
}

// Whether the relay of an instance is ready to carry its packets: asked by the
// gate in front of every ifup (burrow.underlay prepare), once an uplink is
// settled and right before the tunnel would come up. It is the one place that
// decides it. `ask`:
//   { instance, interface, transport, mode, server: { host, port },
//     listen: { host, port }, uplink, dry, running, data }
// `uplink` is the network the relay has to leave by, null when the user
// routes the endpoint; `dry` a question that must change nothing, and with
// `running` one about the relay under a tunnel that is up; `data` netifd's
// dump when the caller has one. Answers { ready: true } or { ready: false,
// reason }. Without `dry` the relay is started for it, or replaced, the tunnel
// taken down first (burrow.relay ready).
function relay_ready(ask) {
	let r = require('burrow.relay').ready(ask);
	return r.ready ? r : { ready: false, reason: sprintf('"%s" cannot connect: %s', ask.transport, r.reason) };
}

// ── The relay's process, for those who take the tunnel down ──────────────
// burrow.relay is loaded only where there is something of a relay: an
// instance over plain UDP costs one look at a file that is not there.

// What is recorded of the relay of `iface`: null, 'running', 'stopping' or
// 'idle' (burrow.relay state).
function relay_state(iface) {
	if (_common.validate_interface(iface) == null ||
	    lstat(_common.PRIVATE_DIR + '/burrow_relay_' + iface + '.json') == null)
		return null;
	return require('burrow.relay').state(iface);
}

// Whether `iface` may have a relay: one is recorded, or it has a port for one.
function has_relay(uci, iface) {
	return relay_state(iface) != null || uci.get('network', iface, PORT) != null;
}

// Where the relay of `iface` listens as far as the configuration knows: what
// finds one whose record is lost. Null when the interface has no port.
function listen_at(uci, iface) {
	let p = port_of(uci.get('network', iface, PORT));
	return (p != null) ? LISTEN_HOST + ':' + p : null;
}

// Stop the relay of `iface`, whose tunnel was just asked down; with `forget`
// its history goes too, for an instance that has none any more. True when
// nothing of it is left. What is left is stopped by the tick, and so is one
// whose tunnel is still up.
function relay_stop(uci, iface, forget) {
	return require('burrow.relay').stop(iface, forget, null, listen_at(uci, iface));
}

// The same for one whose tunnel may be up: that goes first.
function relay_quit(uci, iface, forget) {
	return require('burrow.relay').quit(iface, forget, null, listen_at(uci, iface));
}

// For a verb that has asked the tunnel of `iface` down for good: whether it is
// (burrow.relay follow). Its relay is then ended and forgotten.
function relay_follow(uci, iface) {
	return require('burrow.relay').follow(iface, listen_at(uci, iface));
}

// What is left of a relay on an interface that needs none, `on` when an enabled
// instance runs on it (burrow.relay clear).
function relay_clear(uci, iface, on) {
	require('burrow.relay').clear(iface, on, listen_at(uci, iface));
}

// The kernel's route for the packets of the relay that runs for `iface` to
// `addr`: { dev }, or null when none runs or nothing would leave.
function relay_route(iface, addr) {
	return (relay_state(iface) != null) ? require('burrow.relay').route(iface, addr) : null;
}

// What a relay needs while its tunnel is up; `ask` as for relay_ready().
function relay_tend(ask) {
	if (relay_state(ask.interface) != null)
		require('burrow.relay').tend(ask);
}

// The keepalive of a peer that is reached through a relay. The relay connects
// only when a packet arrives, and after a break only the next one makes it
// connect again: with keepalives off, an idle tunnel could not be reached from
// the other side. So none, or 0, is the default.
function keepalive(v) {
	let n = _common.bounded_int(v, 1, 65535);
	return '' + (n || _common.DEFAULT_KEEPALIVE);
}

// The interfaces that have something of a relay and no enabled instance set to
// a transport that needs one: what a verb that was interrupted left. procd is
// asked only when an instance here has a relay transport or a record is there.
function relay_leftovers(uci) {
	let needed = {};
	uci.foreach('burrow', 'instance', function(sec) {
		let s = _common.load_settings(uci, sec['.name']);
		if (s.enabled && wanted_relay(uci, s))
			needed[s.interface] = true;
	});
	let any = length(keys(needed)) > 0;
	if (!any && !length(filter(lsdir(_common.PRIVATE_DIR) || [], (f) => index(f, 'burrow_relay_') == 0)))
		return [];
	return filter(require('burrow.relay').known(any), (i) => !needed[i]);
}

// Point peer section `sec` of `iface` at the relay. `via` is { transport,
// mode, host, port, listen }: the server's address and port, and the
// interface's relay port (claim_port).
function write(uci, iface, sec, via) {
	uci.set('network', sec, 'endpoint_host', LISTEN_HOST);
	uci.set('network', sec, 'endpoint_port', '' + via.listen);
	uci.set('network', sec, TRANSPORT, via.transport);
	uci.set('network', sec, MODE, via.mode);
	uci.set('network', sec, SERVER_HOST, via.host);
	uci.set('network', sec, SERVER_PORT, '' + via.port);
	uci.set('network', iface, PORT, '' + via.listen);
	if (!no_host_route(uci, iface)) {
		put(uci, iface, HOSTROUTE_WAS, uci.get('network', iface, 'nohostroute'));
		uci.set('network', iface, 'nohostroute', '1');
		uci.set('network', iface, HOSTROUTE_STAMP, '1');
	}
	hold(uci, iface);
}

// Take back what write() put on the interface for the relay's sake, the
// user's nohostroute back as it was; the port only without `keep_port`. The
// hold is not touched: the instance may be on. True when something was there.
function release(uci, iface, keep_port) {
	let changed = own_nohostroute(uci, iface) &&
		put(uci, iface, 'nohostroute', uci.get('network', iface, HOSTROUTE_WAS));
	for (let o in [ HOSTROUTE_STAMP, HOSTROUTE_WAS, ...(keep_port ? [] : [ PORT ]) ])
		if (put(uci, iface, o, null))
			changed = true;
	return changed;
}

// The same for an interface whose instance is off or gone: the hold is
// burrow's no more. auto stays as it is, for the caller to say.
function leave(uci, iface, keep_port) {
	let changed = release(uci, iface, keep_port);
	return put(uci, iface, HOLD, null) || changed;
}

// The same for peer section `sec` and its interface, for a peer that was just
// given a server to send to directly. True when it was a relay's before, or
// held; auto is the caller's to write.
function clear(uci, iface, sec) {
	let changed = leave(uci, iface);
	for (let o in MARKS)
		if (uci.get('network', sec, o) != null) {
			uci.delete('network', sec, o);
			changed = true;
		}
	return changed;
}

// A disabled instance runs no relay, and nothing may start its tunnel into
// one: the peer goes, and what it needed of the interface. The port stays the
// instance's, and the next apply writes the peer again. A peer over plain UDP
// is left as it is.
function retire(uci, iface) {
	let at = server_of(uci, iface);
	let relayed = at != null && at.transport != UDP;
	if (relayed)
		uci.delete('network', _tunnel.section(uci, iface));
	leave(uci, iface, relayed || !at);
}

return {
	UDP, REASON, PORT_FIRST, PORT_LAST,
	wanted, user_nohostroute, claim_port, server_of, refusal, relay_ready, write, clear, release, leave, retire,
	held, inhibit, lift, missing_peer, wanted_relay,
	relay_state, has_relay, relay_stop, relay_quit, relay_follow, relay_clear, relay_route, relay_tend, relay_leftovers, keepalive
};
