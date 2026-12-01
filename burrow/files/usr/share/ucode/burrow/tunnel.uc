// SPDX-License-Identifier: MIT
// The one place that knows both kinds of tunnel an instance can be.
//
//   * wireguard: a netifd interface `proto wireguard` and its peer, a
//     `wireguard_<iface>` section;
//   * process: a userspace engine on a TUN the core owns, a netifd interface
//     `proto burrowtun` and its `burrowtun_<iface>` section (the endpoint, the
//     stamps), which mirrors the WireGuard peer section.
//
// Everything else in the core asks these helpers instead of matching a
// protocol name or a section prefix of its own, so that a second kind is a
// change here and not a hunt through every module.
//
// CommonJS return, like the other core modules.

'use strict';

const C = require('burrow.contract');
const _common = require('burrow.common');

// The netifd protocol of each kind.
const PROTO = { wireguard: 'wireguard', process: 'burrowtun' };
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

// Whether a netifd protocol is one of the tunnels burrow makes.
function is_tunnel_proto(proto) {
	return proto == PROTO.wireguard || proto == PROTO.process;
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
	if (uci.get('network', iface, 'proto') == PROTO.process) {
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

return {
	PROTO, SECTION_PREFIX,
	kind, proto_of, is_tunnel_proto, section_type, is_section_type, is_own_section, section, configured,
	alloc_of
};
