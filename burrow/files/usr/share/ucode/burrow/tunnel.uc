// SPDX-License-Identifier: MIT
// The one place that knows both kinds of tunnel an instance can be.
//
//   * wireguard: a netifd interface `proto wireguard` and its peer, a
//     `wireguard_<iface>` section;
//   * process: a userspace engine on a TUN the core makes and keeps
//     (burrow.tun), a netifd interface `proto none` on that device, marked
//     `burrow_tunnel process`, and its `burrowtun_<iface>` section (the
//     endpoint, the stamps), which mirrors the WireGuard peer section.
//     netifd has `none` built in: nothing has to be loaded into a netifd
//     that was running when the package was installed. Interfaces older
//     builds wrote are `proto burrowtun` (a protocol handler of the
//     package's own); they are still recognised until they are migrated.
//
// Everything else in the core asks these helpers instead of matching a
// protocol name or a section prefix of its own, so that a second kind is a
// change here and not a hunt through every module.
//
// CommonJS return, like the other core modules.

'use strict';

import { cursor } from 'uci';

const C = require('burrow.contract');
const _common = require('burrow.common');

// The netifd protocol of each kind.
const PROTO = { wireguard: 'wireguard', process: 'none' };
// The option that marks a `proto none` interface as a process tunnel's,
// and its value.
const PROCESS_MARK = 'burrow_tunnel';
const PROCESS_MARK_VALUE = 'process';
// The protocol older builds wrote for a process tunnel's interface, before
// the core made the TUN itself.
const LEGACY_PROCESS_PROTO = 'burrowtun';
// The type prefix of the section that describes the far end of each kind:
// the WireGuard peer, or the process tunnel's endpoint.
const SECTION_PREFIX = { wireguard: 'wireguard_', process: 'burrowtun_' };

// 'wireguard' or 'process', from a provider's capabilities (contract
// tunnel_kind: absent means WireGuard).
function kind(caps) {
	return C.tunnel_kind(caps);
}

function proto_of(k) {
	return PROTO[k] || PROTO.wireguard;
}

// Whether a netifd protocol is, by itself, one of the tunnels burrow makes:
// WireGuard, or the protocol older builds wrote for a process tunnel. A
// process tunnel's interface is `proto none` now, which only the interface
// can tell apart (is_tunnel_net).
function is_tunnel_proto(proto) {
	return proto == PROTO.wireguard || proto == LEGACY_PROCESS_PROTO;
}

// Whether interface `iface` of the committed configuration is a process
// tunnel's: `proto none` marked as one, or the protocol older builds wrote.
function is_process_iface(uci, iface) {
	if (type(iface) != 'string' || iface == '' || uci.get('network', iface) != 'interface')
		return false;
	let proto = uci.get('network', iface, 'proto');
	if (proto == LEGACY_PROCESS_PROTO)
		return true;
	return proto == PROTO.process && uci.get('network', iface, PROCESS_MARK) == PROCESS_MARK_VALUE;
}

// Whether network `net` (protocol `proto`, as netifd reports it or the
// configuration says) is a tunnel burrow makes, of either kind.
function is_tunnel_net(uci, net, proto) {
	return is_tunnel_proto(proto) || is_process_iface(uci, net);
}

// The same for an interface of netifd's dump (`ifc`), the configuration
// read through `uci` (a cursor of its own when none is given).
function is_tunnel_ifc(ifc, uci) {
	if (type(ifc) != 'object')
		return false;
	if (is_tunnel_proto(ifc.proto))
		return true;
	if (ifc.proto != PROTO.process || type(ifc.interface) != 'string')
		return false;
	return is_process_iface(uci || cursor(), ifc.interface);
}

// The type of the far-end section of interface `iface` for kind `k`.
function section_type(k, iface) {
	return (SECTION_PREFIX[k] || SECTION_PREFIX.wireguard) + iface;
}

// Whether a section type is a far-end section of either kind.
function is_section_type(t) {
	if (type(t) != 'string')
		return false;
	for (let k, p in SECTION_PREFIX)
		if (index(t, p) == 0)
			return true;
	return false;
}

// Whether a section type is the far-end section of interface `iface`, of
// either kind.
function is_own_section(t, iface) {
	if (type(t) != 'string')
		return false;
	for (let k, p in SECTION_PREFIX)
		if (t == p + iface)
			return true;
	return false;
}

// The far-end section of interface `iface` (the first one, in UCI order),
// or null.
function section(uci, iface) {
	let found = null;
	uci.foreach('network', null, function(sec) {
		if (is_section_type(sec['.type']) && sec.interface == iface) {
			found = sec['.name'];
			return false;
		}
	});
	return found;
}

// Whether the interface carries what its kind needs to be brought up: a
// WireGuard interface its private key, a process interface its address.
function configured(uci, iface) {
	if (is_process_iface(uci, iface)) {
		let a = uci.get('network', iface, 'addresses');
		return (type(a) == 'array') ? length(a) > 0 : (a != null && a != '');
	}
	return _common.validate_wg_key(uci.get('network', iface, 'private_key')) != null;
}

// The tunnel addresses a registration record stands for, as 'a.b.c.d/len'
// strings: what the provider registered (a WireGuard registration's
// addresses) and what the core allocated for a process tunnel (`alloc`, a
// /32 of its own, reserved or active).
function alloc_of(rec) {
	let out = [];
	if (type(rec) != 'object')
		return out;
	let reg = rec.registration;
	if (type(reg) == 'object' && type(reg.addresses) == 'array')
		for (let a in reg.addresses)
			push(out, a);
	if (type(rec.alloc) == 'object' && type(rec.alloc.v4) == 'string' && rec.alloc.v4 != '')
		push(out, rec.alloc.v4 + '/32');
	return out;
}

// Whether instance `name` is a process tunnel's, from the committed
// configuration alone (the publisher decides this at boot, without loading
// any provider): its interface is a process tunnel's (is_process_iface), or, before that
// interface is written (claims are committed and published first), the
// instance says `option tunnel 'process'`.
function is_process(uci, name) {
	if (uci.get('burrow', name) != 'instance')
		return false;
	if (uci.get('burrow', name, 'tunnel') == 'process')
		return true;
	let iface = _common.load_settings(uci, name).interface;
	return iface != null && is_process_iface(uci, iface);
}

// ── The protected profile of a process instance ──────────────────────────

// The values a process instance runs with whatever its configuration says:
// the kill switch on, IPv6 blocked. Sets them on settings `s`; returns `s`.
function force(s) {
	s.killswitch = true;
	s.ipv6_mode = 'block';
	return s;
}

// The same, for settings just loaded: forced when the instance's interface
// is a process tunnel's. Returns `s`.
function force_profile(uci, s) {
	if (type(s) == 'object' && s.interface && is_process_iface(uci, s.interface))
		force(s);
	return s;
}

// The kernel's own tables, by name, and their numbers. They exist whether or
// not rt_tables lists them.
const SYSTEM_TABLES = { unspec: 0, default: 253, main: 254, local: 255 };
const SYSTEM_TABLE_IDS = [ 0, 253, 254, 255 ];

// What routing table `t` (a name or a number) is: its number when it has
// one (a number, a kernel table, or a name rt_tables lists), else the name
// itself. A name and its number are then one identity.
function table_id(t) {
	if (match(t, /^[0-9]+$/))
		return int(t);
	if (SYSTEM_TABLES[t] != null)
		return SYSTEM_TABLES[t];
	let data = require('fs').readfile(require('burrow.routing').RT_TABLES) || '';
	for (let line in split(data, '\n')) {
		let m = match(line, /^[ \t]*([0-9]+)[ \t]+([^ \t#]+)/);
		if (m && m[2] == t)
			return int(m[1]);
	}
	return t;
}

// Why settings `s` are not the one shape a process instance is supported
// in, as a list of sentences (empty when they are): managed steered routing
// of at least one source network through a routing table of its own, with
// the kill switch on, IPv6 blocked, the VPN DNS off or one of the
// provider's DNS variants (`caps`, its capabilities), and nothing of the
// user's own on the interface. Off means what it means on WireGuard:
// burrow does not touch the networks' DNS. Whether each source network
// may be claimed is claim admission's to say (burrow.routing
// claim_admission), not this.
// Whether VPN DNS is off for settings `s`: off, unset or empty. The one
// reading of the setting, for the intent, the publisher, the profile check
// and the status alike.
function dns_off(s) {
	let v = (type(s) == 'object') ? s.vpn_dns : null;
	return v == null || v == '' || v == 'off';
}

function validate_profile(uci, s, caps) {
	let out = [];
	if (s.auto_routing)
		push(out, 'automatic routing is not supported for a process tunnel: choose steered routing');
	if (!length(s.source_networks || []))
		push(out, 'at least one source network to steer is needed');
	if (!s.routing_table) {
		push(out, 'a routing table of its own is needed');
	} else if (index(SYSTEM_TABLE_IDS, table_id(s.routing_table)) >= 0) {
		push(out, 'routing table ' + s.routing_table + ' is one of the router\'s own tables ' +
			'(main, local, default, unspec): a table of its own is needed');
	} else {
		let mine = table_id(s.routing_table);
		for (let name in _common.list_instances(uci)) {
			if (name == s.name)
				continue;
			let t = _common.load_settings(uci, name).routing_table;
			if (t && table_id(t) === mine) {
				push(out, 'routing table ' + s.routing_table + ' is also used by instance ' + name +
					((t != s.routing_table) ? ' (as ' + t + ')' : ''));
				break;
			}
		}
	}
	// The user's, that is: burrow's own on a WireGuard instance's interface
	// goes with its peer before this tunnel is written (burrow.transport).
	if (s.interface && require('burrow.transport').user_nohostroute(uci, s.interface))
		push(out, 'nohostroute is not supported for a process tunnel: its endpoint is always routed by burrow');
	if (s.interface && require('burrow.routing').count_user_routes(uci, s.interface, '') > 0)
		push(out, 'routes or rules of your own on interface ' + s.interface +
			' (manual routing) are not supported for a process tunnel');
	if (s.killswitch !== true)
		push(out, 'the kill switch must be on');
	if (s.ipv6_mode != 'block')
		push(out, 'IPv6 must be blocked');
	let known = false;
	for (let d in ((type(caps) == 'object' && type(caps.dns) == 'array') ? caps.dns : []))
		if (type(d) == 'object' && d.id == s.vpn_dns)
			known = true;
	if (!dns_off(s) && !known)
		push(out, 'the VPN DNS "' + s.vpn_dns + '" is not one of the provider\'s: choose one of its variants, or off');
	return out;
}

return {
	PROTO, SECTION_PREFIX,
	PROCESS_MARK, PROCESS_MARK_VALUE, LEGACY_PROCESS_PROTO, is_process_iface, is_tunnel_net, is_tunnel_ifc,
	kind, proto_of, is_tunnel_proto, section_type, is_section_type, is_own_section, section, configured,
	alloc_of,
	force, force_profile, validate_profile, table_id, is_process, dns_off
};
