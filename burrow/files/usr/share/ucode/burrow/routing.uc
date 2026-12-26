// SPDX-License-Identifier: MIT
// Traffic-routing detection and enforcement. Detects whether the user
// manages routing themselves (custom routing table or static routes/rules
// referencing the VPN interface) and, only when automatic routing is enabled
// AND no manual scheme is detected, maintains the firewall zone, the
// kill-switch and IPv6 rules, the DNS override and the steered DNS redirect.
// Every object this module
// creates is stamped with `burrow_managed`/`burrow_role`, and only
// stamped objects are ever modified or removed — user configuration is
// never touched. A removal of the package takes every stamped object back
// (uninstall, at the end of this module), and nothing else with it.
//
// The one exception is the ULA addressing of a steered network under
// `ipv6_mode=auto` (see reconcile_v6_lan): those sections belong to the user,
// so the previous values are recorded next to the stamp and put back.

'use strict';

import { readfile, unlink, mkdir, rmdir, rename, stat, lstat, realpath, lsdir, error as fs_error } from 'fs';
const _common = require('burrow.common');
const _tunnel = require('burrow.tunnel');
const _transport = require('burrow.transport');

// Seconds given to any `ubus` call. ubus bounds itself with -t, which is the
// only bound available here: stock OpenWrt has no `timeout` binary, no busybox
// timeout applet, and this package declares no coreutils-timeout — a previous
// attempt wrapped the probe in `timeout` and was inert on the router while the
// suite, running on a machine that has GNU timeout, stayed green.
//
// Every call, not just the readiness probe: a wedged ubusd otherwise hangs an
// apply, the rpcd request behind it and the page in front of that, with no
// bound anywhere on the path.
const UBUS_TIMEOUT_S = '5';
const run = _common.run,
      run_ip = _common.run_ip,
      atomic_write = _common.atomic_write,
      iface_ipv6_capable = _common.iface_ipv6_capable;

const MARK = 'burrow_managed';
const ROLE = 'burrow_role';
// The resolvers an instance pushes come from its provider: the DNS variant
// it chose (`vpn_dns`), declared in capabilities.dns or carried by the key
// registration. burrow.instance resolves them into s.dns_servers
// ({ v4: [..], v6: [..] }, or null for 'off'); the routing layer only writes
// what it is given.
// Addressing written onto a steered network while IPv6 goes through the
// tunnel, with the section's previous values recorded under V6_SAVED + option
// and the owning interface under V6_MARK.
const V6_LAN_OPTS = { ip6assign: '64', ip6class: 'local', delegate: '0' };

// A steered network must not draw the SAME /64 out of the router's ULA as
// another network already holds. netifd allocates sub-prefixes sequentially
// from 0, so a guest network and `lan` both end up on <ula>::/64 — and then the
// return route for a reply to a NAT6'd client resolves to whichever interface
// carries the lower metric, which is the LAN's kernel route. Measured on a live
// router: the tunnel round trip was symmetric and complete, conntrack reversed
// the translation, and the reply still left through br-lan.1 because both
// bridges claimed the same prefix; the client never saw it.
//
// So pin a sub-prefix per steered network. Derived from the network name so it
// is stable across applies — a hint that moved would re-address every client on
// every save — and different per network, in a range above what netifd's own
// sequential allocation reaches, so it cannot collide with a network that has
// no hint of its own.
function v6_hint(net) {
	let h = 0;
	for (let i = 0; i < length(net); i++)
		h = (h * 131 + ord(net, i)) % 0xf000;
	return sprintf('%04x', 0x1000 + h);
}

// V6_LAN_OPTS plus the per-network sub-prefix hint. Claim and release must be
// given the same map, or release would not recognise its own value.
function v6_lan_opts(net) {
	return { ...V6_LAN_OPTS, ip6hint: v6_hint(net) };
}
// What odhcpd needs before a client on that network sees the prefix at all.
// Allocating a prefix (V6_LAN_OPTS) does not announce one, and a network where
// IPv6 was never used ships `ra 'disabled'` — which is exactly what the old
// block-IPv6 policy encouraged, so this is the common case, not the corner.
//
//   ra 'server'     without it there is no router advertisement, so no prefix
//                   information option and no address.
//   ra_slaac '1'    sets the A flag on that option, which is what makes the
//                   client build an address for itself. Default in odhcpd,
//                   set explicitly so a network where it was turned off works.
//   ra_default '1'  without it the advertised router lifetime is 0 and the
//                   client gets an address it cannot route with. odhcpd counts
//                   a ULA as a usable prefix only when this is set
//                   (router.c: `!IN6_IS_ADDR_ULA(...) || iface->default_router`),
//                   and our prefix is always a ULA — there is no global one.
//
//   ra_flags 'none'  clears the M and O flags. Measured on a network that had
//                   been served by an ISP relay: it kept `ra_flags
//                   'managed-config' 'other-config'` while the two networks
//                   that worked had neither. M tells a client to go and ask
//                   DHCPv6 for its address — but the advertisement it arrives
//                   in already carries that address, so the round trip is
//                   pure delay on exactly the switch this addressing exists
//                   to make, and a client with no DHCPv6 implementation at
//                   all (Android) waits for something that will never come.
//                   Under this takeover the router is a SLAAC-only router for
//                   the network, and the advertisement should say so.
//   ndp 'disabled'  stops odhcpd proxying neighbour discovery toward the
//                   uplink. Same network, same leftover. This is the one that
//                   works AGAINST the takeover rather than merely alongside
//                   it: relaying keeps the path between the client and the
//                   ISP router alive at the neighbour level, for precisely
//                   the clients this is trying to move off it.
//
// dhcpv6 is deliberately left alone, and now in BOTH directions. We do not
// turn it on: SLAAC supplies the address and the RA supplies the route, so
// stateful assignment adds nothing. We do not turn it off either, for the
// mirror of the same reason — a service the user enabled is not ours to stop,
// and with the M flag cleared it is simply inert for address configuration
// while still answering anything they set it up to answer.
const V6_DHCP_OPTS = { ra: 'server', ra_slaac: '1', ra_default: '1',
	ra_flags: 'none', ndp: 'disabled' };
// odhcpd's init script. Absolute on a router, so PATH cannot shadow it the way
// it shadows ifup/ifdown; relocated for the offline suite the same way the
// table registry and the state dir are.
const ODHCPD_INIT = getenv('BURROW_ODHCPD_INIT') || '/etc/init.d/odhcpd';
// The firewall's init script, for the reload every enforcement and a removal
// ask for; relocated for the offline suite the same way.
const FIREWALL_INIT = getenv('BURROW_FIREWALL_INIT') || '/etc/init.d/firewall';
// How long to wait for netifd to put the new addressing on a bridge before
// nudging odhcpd anyway, and how often to look.
//
// Measured against the MONOTONIC clock, not counted in iterations. Every probe
// launches a process, so an iteration count times a sleep is not a bound at
// all: on a slow or busy router twenty probes of a second each is twenty-five
// seconds of "five second" wait. Monotonic rather than wall so that an NTP
// step mid-apply cannot turn the bound into either zero or forever.
//
// Five seconds because the assignment is computed locally out of the router's
// own ULA — it is either quick or it is not coming. Overridable so a slow
// router can be given more without a code change; the log line on timeout
// names the variable.
const RA_SETTLE_MS = 5000;
const RA_POLL_MS = 250;
// How long after that nudge the page may tell the user their clients are
// moving over. Long enough to cover a device that was asleep when the
// advertisement went out, short enough that it is news rather than furniture.
const RA_SETTLE_WINDOW = 300;
// And before any of that can take effect, the kernel has to accept an IPv6
// address on the bridge at all. `option ipv6 '0'` on a network's `config
// device` section becomes disable_ipv6=1 on the device, and then netifd
// computes the prefix assignment, fails to add the address, and reports the
// assignment with an empty `local-address` — every option above set correctly
// and the client still without an address. It is the device-level twin of
// `ra 'disabled'`, and a network where IPv6 was never used carries both.
//
// Measured on a live guest bridge: with ipv6='0' there is no global address on
// the bridge however the rest is configured; setting it to '1' and bringing
// that one interface up produces fd…::1/64 and a populated local-address, and
// putting it back removes them again. No wider reload is involved.
const V6_DEV_OPTS = { ipv6: '1' };
const V6_MARK = MARK + '_v6';
const V6_SAVED = 'burrow_saved_';
// BURROW_RT_TABLES relocates the table registry for the offline suite,
// which must not touch the host's /etc (same convention as the state dir).
const RT_TABLES = getenv('BURROW_RT_TABLES') || '/etc/iproute2/rt_tables';

// ── Small uci helpers ────────────────────────────────────────────────

// Normalize a zone/forwarding 'network' option (string or list) to an array.
function as_list(v) {
	if (v == null)
		return [];
	if (type(v) == 'array')
		return v;
	return split('' + v, ' ');
}

// The managed far-end section of an interface, of either tunnel kind.
const find_peer = _tunnel.section;

// Zone whose network list contains the interface: { name, section, managed }.
function find_zone_of(uci, iface) {
	let found = null;
	uci.foreach('firewall', 'zone', function(sec) {
		for (let n in as_list(sec.network)) {
			if (n == iface) {
				found = { name: sec.name, section: sec['.name'], managed: sec[MARK] == '1' };
				return false;
			}
		}
	});
	return found;
}

// Masquerading firewall zone (preferred) or the zone named 'wan'.
function find_wan_zone(uci) {
	let masq = null, named = null;
	uci.foreach('firewall', 'zone', function(sec) {
		if (sec[MARK] == '1')
			return;
		if (sec.masq == '1' && !masq)
			masq = sec.name;
		if (sec.name == 'wan' && !named)
			named = sec.name;
	});
	return masq || named;
}

// Zone named 'lan', else the zone containing network 'lan'.
function find_lan_zone(uci) {
	let named = null, holding = null;
	uci.foreach('firewall', 'zone', function(sec) {
		if (sec[MARK] == '1')
			return;
		if (sec.name == 'lan' && !named)
			named = sec.name;
		for (let n in as_list(sec.network))
			if (n == 'lan' && !holding)
				holding = sec.name;
	});
	return named || holding;
}

// Count of unstamped route/route6/rule/rule6 sections referencing the
// interface or its routing table.
function count_user_routes(uci, iface, table) {
	let n = 0;
	let check = function(sec) {
		if (sec[MARK] == '1')
			return;
		if (sec.interface == iface)
			n++;
		else if (table && table != '' && sec.table == table)
			n++;
	};
	for (let t in [ 'route', 'route6', 'rule', 'rule6' ])
		uci.foreach('network', t, check);
	return n;
}

// Stamped firewall section (rule/forwarding/zone) of instance `iface` with
// the given role, or null. Every managed object names the instance it belongs
// to, the kill switch and IPv6 leak block of automatic routing included.
function find_managed(uci, sectype, role, iface) {
	let found = null;
	uci.foreach('firewall', sectype, function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == role && sec.burrow_iface == iface) {
			found = sec['.name'];
			return false;
		}
	});
	return found;
}

// The kill switch and the IPv6 leak block of automatic routing: one REJECT
// rule each from the LAN zone to the WAN zone. Versions before these were
// stamped with their instance wrote them with no burrow_iface, as a single
// global rule that every instance's enforcement judged by its own settings —
// so a steered instance took away the kill switch an automatic one had just
// put in, and the next enforcement of the automatic one put it back. Those
// unstamped rules are taken over in place by the instance they protect (see
// reconcile_auto_rule), never removed and recreated.
const AUTO_RULES = [ 'killswitch', 'ipv6block' ];

// Rules of `role` that name no instance: written before the stamp existed.
function unowned_rules(uci, role) {
	let out = [];
	uci.foreach('firewall', 'rule', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == role && (sec.burrow_iface == null || sec.burrow_iface == ''))
			push(out, sec['.name']);
	});
	return out;
}

// ── Local subnets (steering bypass) ──────────────────────────────────
// A steered table's default swallows traffic to OTHER local subnets too, so
// LAN↔VLAN and LAN↔tunnel-services connectivity would silently die. Steering
// therefore maintains stamped bypass routes for every local IPv4 subnet.

function ip4_to_int(a) {
	let m = match(a, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m)
		return null;
	let o1 = int(m[1]), o2 = int(m[2]), o3 = int(m[3]), o4 = int(m[4]);
	if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255)
		return null;
	return ((o1 * 256 + o2) * 256 + o3) * 256 + o4;
}

function int_to_ip4(n) {
	return sprintf('%d.%d.%d.%d',
		(n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}

function mask_len(netmask) {
	let n = ip4_to_int(netmask);
	if (n == null)
		return null;
	let len = 0;
	while (len < 32 && (n & 0x80000000)) {
		len++;
		n = (n << 1) & 0xffffffff;
	}
	return (n & 0xffffffff) == 0 ? len : null;
}

// Normalized 'a.b.c.d/len' network of a uci route section, accepting both the
// CIDR target form and the separate target+netmask form. Null when unparsable.
function route_cidr(sec) {
	let t = '' + (sec.target || '');
	let addr = null, len = null;
	let m = match(t, /^([0-9.]+)\/([0-9]+)$/);
	if (m) {
		addr = m[1];
		len = int(m[2]);
	} else if (sec.netmask) {
		addr = t;
		len = mask_len('' + sec.netmask);
	} else {
		return null;
	}
	if (len == null || len < 0 || len > 32)
		return null;
	let ip = ip4_to_int(addr);
	if (ip == null)
		return null;
	let mask = (len == 0) ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff);
	return sprintf('%s/%d', int_to_ip4(ip & mask), len);
}

// The IPv4 networks of every instance's registered tunnel addresses
// (Registration.addresses, as burrow.registration stored them), as a set of
// 'a.b.c.d/len' targets: a provider that hands out 10.5.0.2/16 puts
// 10.5.0.0/16 here. Derived, never a provider's range written into the core.
function tunnel_networks() {
	let out = {};
	let all = require('burrow.registration').all();
	for (let n, rec in all) {
		for (let a in _tunnel.alloc_of(rec)) {
			let m = match('' + a, /^([0-9.]+)\/([0-9]+)$/);
			if (!m)
				continue;
			let len = int(m[2]), ip = ip4_to_int(m[1]);
			if (ip == null || len < 0 || len > 32)
				continue;
			let mask = (len == 0) ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff);
			out[sprintf('%s/%d', int_to_ip4(ip & mask), len)] = true;
		}
	}
	return out;
}

// Every local IPv4 subnet as { target: 'a.b.c.d/len', iface: <logical name> },
// from the static config plus (when available) netifd's runtime state, which
// also covers DHCP-assigned networks and tunnels like a user WireGuard link.
// `skip` maps interface names to ignore (the burrow instances themselves),
// and `own` maps the networks of every instance's registered tunnel
// addresses (tunnel_networks()) — those are the tunnels' own space wherever
// netifd reports them, never a local destination to route around them.
// local_subnets_from works from netifd's dump `data` (null: netifd did not
// answer) and the main table's static, boot and kernel routes `pin_lines`;
// local_subnets asks for both. An entry from an interface's own address is
// marked connected; one from a peer's allowed_ips is marked peer; one from a
// route of the main table carries its device.
function local_subnets_from(uci, skip, own, data, pin_lines) {
	let out = [];
	let seen = {};
	let add = function(name, addr, len, connected, peer, gateway) {
		if (name == 'loopback' || skip[name] || addr == null || len == null || len < 1 || len > 30)
			return;
		let ip = ip4_to_int(addr);
		if (ip == null)
			return;
		let mask = (0xffffffff << (32 - len)) & 0xffffffff;
		let target = sprintf('%s/%d', int_to_ip4(ip & mask), len);
		if ((own && own[target]) || seen[target])
			return;
		seen[target] = 1;
		let e = { target: target, iface: name };
		if (connected)
			e.connected = true;
		if (peer)
			e.peer = true;
		if (gateway != null)
			e.gateway = gateway;
		push(out, e);
	};

	uci.foreach('network', 'interface', function(sec) {
		if (sec.proto != 'static')
			return;
		let addrs = sec.ipaddr;
		if (type(addrs) != 'array')
			addrs = (addrs != null) ? [ addrs ] : [];
		for (let a in addrs) {
			let m = match('' + a, /^([0-9.]+)\/([0-9]+)$/);
			if (m)
				add(sec['.name'], m[1], int(m[2]), true);
			else if (sec.netmask)
				add(sec['.name'], '' + a, mask_len(sec.netmask), true);
		}
	});

	// User static routes in the main table (e.g. a subnet behind their own
	// WireGuard link, where the interface address is a /32, or a network
	// behind a router on the LAN) are local destinations too — mirror them,
	// through the same gateway: without it the mirrored route would hold
	// the network as on-link, where nothing answers for it.
	uci.foreach('network', 'route', function(sec) {
		if (sec[MARK] == '1' || (sec.table != null && sec.table != ''))
			return;
		let c = route_cidr(sec);
		if (c) {
			let m = match(c, /^([0-9.]+)\/([0-9]+)$/);
			let gw = (type(sec.gateway) == 'string' && ip4_to_int(sec.gateway) != null && sec.gateway != '0.0.0.0')
				? sec.gateway : null;
			add(sec.interface, m[1], int(m[2]), false, false, gw);
		}
	});

	// Subnets routed through the user's OWN WireGuard links (peer allowed_ips
	// with route_allowed_ips) — e.g. services behind a personal wg tunnel.
	uci.foreach('network', null, function(sec) {
		if (!sec['.type'] || index(sec['.type'], 'wireguard_') != 0)
			return;
		if (sec.route_allowed_ips != '1' || sec.interface == null || skip[sec.interface])
			return;
		let ips = sec.allowed_ips;
		if (type(ips) != 'array')
			ips = (ips != null) ? [ ips ] : [];
		for (let a in ips) {
			let m = match('' + a, /^([0-9.]+)\/([0-9]+)$/);
			if (m)
				add(sec.interface, m[1], int(m[2]), false, true);
		}
	});

	if (data != null) {
		let dev2iface = {};
		for (let ifc in ((type(data) == 'object' && type(data.interface) == 'array') ? data.interface : [])) {
			if (type(ifc) != 'object')
				continue;
			if (ifc.l3_device)
				dev2iface[ifc.l3_device] = ifc.interface;
			for (let a in (ifc['ipv4-address'] || []))
				add(ifc.interface, a.address, a.mask, true);
		}

		// Pinned exception routes and foreign connected subnets in the main
		// table, any prefix length. netifd/scripted routes carry proto static,
		// hand-added `ip route add` ones proto boot, and connected subnets of
		// interfaces netifd does not manage itself (docker bridges etc.) carry
		// proto kernel — mirror all three so steered clients keep every local
		// or pinned destination. Only on-device (needs ubus for the mapping).
		{
			for (let line in (pin_lines || [])) {
				let m = match(line, /^([0-9.]+(\/[0-9]+)?) +via +([0-9.]+) +dev +([^ ]+)/);
				let target = null, gw = null, dev = null;
				if (m) {
					target = m[1];
					gw = m[3];
					dev = m[4];
				} else {
					m = match(line, /^([0-9.]+(\/[0-9]+)?) +dev +([^ ]+)/);
					if (m) {
						target = m[1];
						dev = m[3];
					}
				}
				if (!target || target == 'default' || !dev2iface[dev] || skip[dev2iface[dev]])
					continue;
				if (index(target, '/') < 0)
					target += '/32';
				if (seen[target])
					continue;
				seen[target] = 1;
				// A kernel route with no gateway is a device's own link network
				// (the kernel adds one for each address).
				let e = { target: target, iface: dev2iface[dev], gateway: gw, dev: dev };
				if (gw == null && match(line, / proto kernel( |$)/))
					e.connected = true;
				push(out, e);
			}
		}
	}
	return out;
}

function local_subnets(uci, skip, own) {
	let d = _common.expired() ? { code: -1 } :
		run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network.interface', 'dump' ]);
	let data = null;
	if (d.code == 0) {
		try {
			data = json(d.stdout);
		} catch (e) {
			data = null;
		}
		if (data == null)
			data = {};
	}
	let pin_lines = [];
	if (data != null)
		for (let proto in [ 'static', 'boot', 'kernel' ]) {
			let rt = run_ip([ '-4', 'route', 'show', 'table', 'main', 'proto', proto ]);
			if (rt.code == 0)
				for (let l in split(trim(rt.stdout || ''), '\n'))
					push(pin_lines, l);
		}
	return local_subnets_from(uci, skip, own, data, pin_lines);
}

// Reconcile the stamped bypass routes of one instance with the desired subnet
// list. Subnets already covered by an unstamped user route in the same table
// are left to the user's route. A stamped route is kept only when its target,
// table and gateway are the desired ones: one written without the gateway
// the owner's route has (as earlier versions wrote a subnet behind a gateway
// on the LAN), or with one the owner has changed since, is written anew.
// Returns true on change.
function reconcile_local_routes(uci, iface, table, desired) {
	let gw_of = (v) => (type(v) == 'string' && v != '') ? v : null;
	let changed = false;
	let have = [];
	let covered = {};
	uci.foreach('network', 'route', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == 'steer_local' && sec.burrow_iface == iface) {
			push(have, { section: sec['.name'], target: sec.target, table: sec.table, gateway: gw_of(sec.gateway) });
		} else if (sec[MARK] != '1' && sec.table == table) {
			let c = route_cidr(sec);
			if (c)
				covered[c] = true;
		}
	});
	for (let h in have) {
		// A user route for the same subnet wins over ours.
		let keep = (h.table == table) && !covered[h.target];
		if (keep) {
			keep = false;
			for (let d in desired)
				if (d.target == h.target && gw_of(d.gateway) == h.gateway)
					keep = true;
		}
		if (!keep) {
			uci.delete('network', h.section);
			changed = true;
		}
	}
	for (let d in desired) {
		let present = false;
		for (let h in have)
			if (h.target == d.target && h.table == table && !covered[h.target] && h.gateway == gw_of(d.gateway))
				present = true;
		if (covered[d.target] || present)
			continue;
		let sec = uci.add('network', 'route');
		uci.set('network', sec, 'interface', d.iface);
		uci.set('network', sec, 'target', d.target);
		if (d.gateway)
			uci.set('network', sec, 'gateway', d.gateway);
		uci.set('network', sec, 'table', table);
		uci.set('network', sec, MARK, '1');
		uci.set('network', sec, ROLE, 'steer_local');
		uci.set('network', sec, 'burrow_iface', iface);
		changed = true;
	}
	return changed;
}

// netifd resolves named routing tables through /etc/iproute2/rt_tables; an
// unregistered name makes ip4table and lookup rules silently inert. Register
// the instance's table with a stamped line (best effort). Numeric tables and
// already-registered names need nothing.
function ensure_rt_table(name) {
	// The sink's own guard, asking the same validator the entry point asks.
	// Nothing in the product can reach here with a name validate_routing_table
	// refuses — load_settings runs the option through it — but this is the
	// last step before a line-oriented file that cannot express a multiline
	// name, and "the caller already checked" is how the value got here
	// unchecked in the first place. One definition, applied at both ends.
	if (_common.validate_routing_table(name) == null || name == '')
		return false;
	if (match(name, /^[0-9]+$/))
		return true;
	let data = readfile(RT_TABLES) || '';
	let used = {};
	for (let line in split(data, '\n')) {
		let m = match(line, /^[ \t]*([0-9]+)[ \t]+([^ \t#]+)/);
		if (!m)
			continue;
		if (m[2] == name)
			return true;
		used[m[1]] = true;
	}
	for (let n = 100; n <= 252; n++) {
		if (used['' + n])
			continue;
		return atomic_write(RT_TABLES,
			data + (length(data) && substr(data, -1) != '\n' ? '\n' : '') +
			sprintf('%d\t%s # %s\n', n, name, MARK));
	}
	return false;
}

// The table name of a line this package registered (ensure_rt_table), or
// null for any other line of the file.
function rt_table_ours(line) {
	let m = match(line, /^[ \t]*[0-9]+[ \t]+([^ \t#]+)[ \t]*#[ ]*burrow_managed/);
	return m ? m[1] : null;
}

// Remove ONLY the stamped rt_tables line for `name`; user entries are kept.
function drop_rt_table(name) {
	// A name this module could not have written is not one it goes looking
	// for: the same validator, so teardown and setup agree on what a name is.
	if (_common.validate_routing_table(name) == null || name == '' ||
	    match(name, /^[0-9]+$/))
		return;
	let data = readfile(RT_TABLES);
	if (!data || index(data, MARK) < 0)
		return;
	let kept = [];
	let changed = false;
	for (let line in split(data, '\n')) {
		if (rt_table_ours(line) == name) {
			changed = true;
			continue;
		}
		push(kept, line);
	}
	if (changed)
		atomic_write(RT_TABLES, join('\n', kept));
}

// Remove every line this package registered, for a removal: no instance is
// left to name a table, and the stamped line is what says whose it is.
// 'none' when there was nothing of ours (no file, or no stamped line),
// 'removed' when the lines are gone, 'failed' when the file is there but could
// not be read or written back — a removal that has to fail and be retried,
// with the lines still in place: "could not tell" is not "nothing owned".
function drop_all_rt_tables() {
	if (!stat(RT_TABLES))
		return 'none';
	let data = readfile(RT_TABLES);
	if (data == null)
		return 'failed';
	if (index(data, MARK) < 0)
		return 'none';
	let kept = [];
	let changed = false;
	for (let line in split(data, '\n')) {
		if (rt_table_ours(line) != null) {
			changed = true;
			continue;
		}
		push(kept, line);
	}
	if (!changed)
		return 'none';
	// Looked up at call time, so the suite can refuse this one write.
	return _common.atomic_write(RT_TABLES, join('\n', kept)) ? 'removed' : 'failed';
}

// True when the WAN has a default IPv6 route (potential leak path).
function wan_has_ipv6() {
	let r = run_ip([ '-6', 'route', 'show', 'default' ]);
	return r.code == 0 && length(trim(r.stdout || '')) > 0;
}

// `ubus call network.interface dump`, parsed; null when netifd cannot be asked.
function netifd_dump() {
	// Past the deadline of the operation it serves: not asked, as if netifd
	// did not answer.
	if (_common.expired())
		return null;
	let d = run([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network.interface', 'dump' ]);
	if (d.code != 0)
		return null;
	try {
		return json(d.stdout);
	} catch (e) {
		return null;
	}
}

// Protocols that attach this router to a provider: netifd's handlers for
// access lines (DHCP, a static gateway, PPP in its forms), for mobile modems,
// and for the IPv4-over-IPv6 transitions a provider hands out (DS-Lite, MAP,
// 464XLAT). What they have in common, and what makes an interface an uplink,
// is that the protocol itself obtains the way to the internet from the
// provider — the default route is the provider's answer, not something laid
// on top of another way out.
//
// Deliberately a list of what an uplink IS. Every overlay — our WireGuard
// tunnels, a user's OpenVPN, a tun started outside netifd (`proto none`), GRE
// — rides on an uplink, so its default, if it has one, is carried by the very
// route being restored; and each of them can sit in a masquerading zone, so
// the zone cannot tell them apart. A protocol missing here fails safe: the
// interface is not treated as an uplink, and the automatic MTU does without it.
//
// Necessary, not sufficient: `static` and `dhcp` describe how an interface is
// addressed, not what it runs on, and an overlay can be configured with
// either. See UPLINK_KINDS for the second fact.
const UPLINK_PROTOS = [
	'dhcp', 'static',
	'pppoe', 'pppoa', 'ppp', 'l2tp', 'pptp',
	'3g', 'qmi', 'mbim', 'ncm', 'wwan', 'modemmanager', 'directip',
	'dslite', 'map', '464xlat'
];

// Kernel link kinds a provider attachment runs on, as `ip -d link` reports
// them (`linkinfo.info_kind`). The protocol says "this is a provider
// attachment"; the kind says "and the device is not a VPN overlay". A `proto
// static` tun passes the first and fails this one, which is the case that
// made the protocol alone unsafe: at equal metric and with a name sorting
// before `dslite`, it replaced the lost DS-Lite default and the heal reported
// success.
//
//   ''               a device with no kind: a hardware driver (Ethernet,
//                    Wi-Fi, a USB modem's network function). No overlay
//                    driver lacks one — tun/tap, wireguard, gre/gretap, vti,
//                    vxlan all register a kind.
//   vlan bridge macvlan bond dsa
//                    access media built on hardware ports.
//   ppp              PPPoE/PPPoA/3G sessions.
//   ip6tnl sit ipip  the provider's own transition tunnels: DS-Lite and MAP-E
//                    (ip6tnl — the owner's ds-dslite reports `ip6tnl ipip6`),
//                    6rd (sit). Tunnels are NOT excluded as a class; these are
//                    provider attachments.
//   wwan rmnet       LTE/5G modems: the kernel's WWAN framework (MHI, t7xx,
//                    iosm) and Qualcomm data channels.
//
// Again a list of what an uplink IS, for the reason UPLINK_PROTOS gives: a
// kind missing here is not restored through and says so in the log, while a
// list of overlay kinds would admit the next overlay driver nobody listed.
// netifd's own `network.device status` was measured and rejected as the
// source: it calls ds-dslite a "tunnel" and the WireGuard tunnel an ordinary
// "Network device", the opposite of what is needed.
//
// The kind of the TOP device is not enough, and every kind here that is not
// hardware is the reason: a vlan, a bridge, a bond or a tunnel says nothing
// about what it is built on. A VLAN on a tap and a bridge with a tap port
// both passed a top-level check and displaced the lost DS-Lite default (the
// gate reproduced both on real devices). So the rule is applied to the whole
// stack — see stack_refusal().
//
// 'wlan' is not a kernel kind: it is what link_info() reports for a wireless
// device, which has none. Which Wi-Fi devices a claim may stand on is decided
// by their mode (claim_admission).
const UPLINK_KINDS = [ '', 'vlan', 'bridge', 'macvlan', 'bond', 'dsa', 'ppp',
	'ip6tnl', 'sit', 'ipip', 'wwan', 'rmnet', 'wlan' ];

// Kinds that carry traffic through every one of their ports, so every port
// is part of the stack.
const PORT_KINDS = [ 'bridge', 'bond' ];
// Kinds that are always built on a parent device; one the kernel does not
// report a parent for cannot be judged.
const PARENT_KINDS = [ 'vlan', 'macvlan', 'rmnet' ];
// Tunnel kinds, and the address family of their remote endpoint. Bound to a
// device (DS-Lite's `tunlink`, the owner's `dev eth1`) the device is the
// parent; unbound, the packets go wherever the route to the endpoint goes,
// and that device is.
const TUNNEL_KINDS = { ip6tnl: '-6', sit: '-4', ipip: '-4' };
// No real uplink is stacked deeper than a few levels (a VLAN on a DSA port on
// its conduit); a deeper stack is not one this rule can vouch for.
const MAX_STACK = 8;

// Reported once per process: an ip that cannot answer in JSON makes every
// device unidentifiable, and saying so per device would bury the cause.
let nojson_reported = false;

// Where the kernel's network devices are in sysfs; BURROW_TEST_ROOT
// relocates it for the offline suite.
const NET_SYSFS = (getenv('BURROW_TEST_ROOT') || '') + '/sys/class/net/';
// OpenWrt's names for Wi-Fi interfaces (wlan0, wlan0-1, phy0-ap0,
// phy1-sta0, phy0-ap3.sta1): the fallback when sysfs cannot be read.
const WIFI_NAME = /^(wlan[0-9]|phy[0-9]+-(ap|sta)[0-9])/;

// Whether the kernel's sysfs reports `dev` as a wireless device (mac80211's
// phy80211 link, or cfg80211's wireless directory): true or false, or null
// when sysfs has no entry for it to ask.
function wireless(dev) {
	if (stat(NET_SYSFS + dev) == null)
		return null;
	return stat(NET_SYSFS + dev + '/phy80211') != null || stat(NET_SYSFS + dev + '/wireless') != null;
}

// The kernel's interface types (NL80211_IFTYPE_*) a claimed stack may hold:
// an access point, and the per-station interface of a WDS (four-address)
// access point. The names of the others, for the refusal.
const WIFI_STATION_TYPES = [ 2, 8 ];
const WIFI_TYPE_NAMES = { '1': 'ad-hoc', '5': 'WDS', '6': 'monitor', '7': 'mesh point', '9': 'P2P group owner',
	'10': 'P2P device', '11': 'OCB', '12': 'NAN' };

// Why Wi-Fi device `dev` may not be part of a claimed stack, as a predicate
// ("is a Wi-Fi station ..."), or null when the kernel reports it as an access
// point. Its mode is the kernel's answer through nl80211 (ucode-mod-nl80211,
// which OpenWrt's Wi-Fi scripts already use, so it is there wherever Wi-Fi
// is): not the configuration's, which a WDS access point's per-station
// interfaces are not in. Loaded when first needed, so that routing.uc still
// loads where it is missing; then no Wi-Fi device is admitted.
function wifi_refusal(dev) {
	// A module that cannot be loaded throws; one whose loading failed before
	// may also come back from require()'s cache as null.
	let nl = null;
	try {
		nl = require('nl80211');
	} catch (e) {
		nl = null;
	}
	if (type(nl) != 'object' || type(nl.request) != 'function')
		return 'is a Wi-Fi device whose mode cannot be read: the ucode nl80211 module (ucode-mod-nl80211) ' +
			'is not installed';
	let r = nl.request(nl.const.NL80211_CMD_GET_INTERFACE, 0, { dev: dev });
	if (type(r) != 'object' || type(r.iftype) != 'int') {
		let e = nl.error();
		return 'is a Wi-Fi device whose mode the kernel did not report' + (e ? ' (' + e + ')' : '');
	}
	if (r.iftype == nl.const.NL80211_IFTYPE_AP || r.iftype == nl.const.NL80211_IFTYPE_AP_VLAN)
		return null;
	if (index(WIFI_STATION_TYPES, r.iftype) >= 0)
		return 'is a Wi-Fi station (a client of another access point): it joins another network, ' +
			'which may be the router\'s way out';
	return 'is a Wi-Fi device in ' + (WIFI_TYPE_NAMES['' + r.iftype] || 'type ' + r.iftype) +
		' mode, not an access point';
}

// `ip` as a reading of the WAN's MTU asks it: plainly, or, while the reading
// has a time limit (`ip_limit`, set by wan_l3_mtu), killed at the end of it.
// `cut` is then set for an answer that did not come.
const IP_MOST_BYTES = 1048576;
let ip_limit = null;
function ask_ip(argv) {
	if (ip_limit == null)
		return run_ip(argv);
	let r = _common.run_bounded([ 'ip', ...argv ], ip_limit.ms, IP_MOST_BYTES);
	if (!r.ran || r.killed)
		ip_limit.cut = true;
	return { code: r.ran ? r.code : -1, stdout: r.stdout };
}

// What the kernel says about `dev`: { kind, link, foreign, remote }, or null
// when it cannot be established (no such device, `ip` failing or printing
// something unreadable). `kind` is '' for a device without one; `link` is the
// parent device's name; `foreign` is true when the parent lives in another
// network namespace; `remote` is a tunnel's endpoint. Null is never treated
// as an answer: callers fail closed on it.
//
// Read as JSON, never as text: values come back as values, so no device name
// can be mistaken for part of the output's syntax.
//
// Not given a time bound, but for a reading of the WAN's MTU that has one
// (ask_ip): OpenWrt has no `timeout` (see test_target_commands.uc), and
// unlike the ubus calls, which go through a daemon that can wedge, `ip` here
// makes netlink requests the kernel itself answers.
function ip_json(argv) {
	let r = ask_ip(argv);
	if (r.code != 0)
		return null;
	try {
		return json(r.stdout);
	} catch (e) {
		if (!nojson_reported && length(trim(r.stdout || '')) > 0) {
			nojson_reported = true;
			_common.log('`ip` did not answer in JSON (`ip -j`), so the WAN uplink cannot be ' +
				'identified and no MTU can be made for it; the default-route self-heal ' +
				'cannot read the routing table either. Install ip-full (a current iproute2).');
		}
		return null;
	}
}

//
// A device with no kind of its own (a physical port, a Wi-Fi interface) has
// no linkinfo at all, or, when it is a port of a bridge or bond, linkinfo
// with only the port's data (info_slave_kind). Wireless devices are told
// apart by sysfs (see wireless()) and reported with kind 'wlan'. A port with
// no kind that sysfs cannot vouch for is not established: it may be a Wi-Fi
// station, and only the name would be left to go by.
function link_info(dev) {
	let j = ip_json([ '-d', '-j', 'link', 'show', 'dev', dev ]);
	if (type(j) != 'array' || type(j[0]) != 'object')
		return null;
	let o = j[0], li = o.linkinfo;
	let kind = '';
	if (li != null) {
		if (type(li) != 'object')
			return null;
		if (li.info_kind != null) {
			if (type(li.info_kind) != 'string')
				return null;
			kind = li.info_kind;
		} else if (type(li.info_slave_kind) != 'string') {
			return null;
		}
	}
	if (li == null || li.info_kind == null) {
		let w = wireless(dev);
		if (w == null)
			w = (match(dev, WIFI_NAME) != null) ? true : (li == null) ? false : null;
		if (w == null)
			return null;
		if (w)
			kind = 'wlan';
	}
	let data = (type(li) == 'object' && type(li.info_data) == 'object') ? li.info_data : {};
	return {
		kind: kind,
		link: (type(o.link) == 'string' && o.link != '') ? o.link : null,
		foreign: o.link_netnsid != null || o.link_index != null,
		remote: (type(data.remote) == 'string' && data.remote != '') ? data.remote : null,
		// A tunnel's mode (ip6tnl: ipip6, ip6ip6, any) and its own address.
		proto: (type(data.proto) == 'string' && data.proto != '') ? data.proto : null,
		local: (type(data.local) == 'string' && data.local != '') ? data.local : null
	};
}

// Names of the ports enslaved to `dev`, or null when they cannot be listed.
function port_names(dev) {
	let j = ip_json([ '-j', 'link', 'show', 'master', dev ]);
	if (type(j) != 'array')
		return null;
	let out = [];
	for (let o in j) {
		if (type(o) != 'object' || type(o.ifname) != 'string')
			return null;
		push(out, o.ifname);
	}
	return out;
}

// The device the kernel routes `addr` through, or null.
function route_device(family, addr) {
	let j = ip_json([ '-j', family, 'route', 'get', addr ]);
	return (type(j) == 'array' && type(j[0]) == 'object' && type(j[0].dev) == 'string')
		? j[0].dev : null;
}

// How the kernel routes packets to the IPv4 address `addr` that user `uid`
// sends from a socket bound to device `dev` (null: one that is not bound):
// { dev, gateway }, `gateway` null for a server on the link, or null for no
// route.
function route_from(addr, dev, uid) {
	let j = ip_json([ '-j', '-4', 'route', 'get', addr, ...((dev != null) ? [ 'oif', dev ] : []), 'uid', '' + uid ]);
	let r = (type(j) == 'array') ? j[0] : null;
	return (type(r) == 'object' && type(r.dev) == 'string') ? { dev: r.dev, gateway: r.gateway } : null;
}

// The IPv4 routes of the main table: [ { dst, dev, gateway, metric, proto } ],
// `proto` the number of the protocol that made it (-N: its name is whatever
// /etc/iproute2 says), or null when `ip` did not answer.
function main_routes() {
	let j = ip_json([ '-N', '-j', '-4', 'route', 'show', 'table', 'main' ]);
	return (type(j) != 'array') ? null : map(filter(j, (r) => type(r) == 'object'),
		(r) => ({ dst: r.dst, dev: r.dev, gateway: r.gateway, metric: r.metric, proto: int(r.protocol) }));
}

// Remove the route `r` that protocol number `proto` made, and no other: the
// kernel compares everything that is said.
function route_delete(r, proto) {
	return run_ip([ '-4', 'route', 'del', r.dst, ...((r.gateway != null) ? [ 'via', r.gateway ] : []), 'dev', r.dev, 'proto', '' + proto,
		'metric', '' + r.metric ]).code == 0;
}

// Why the device stack under `dev` is not a provider attachment, or null when
// every device in it is. The same UPLINK_KINDS rule is applied to every link:
// the parent of anything built on one, every port of a bridge or bond, the
// device a tunnel's packets actually leave through. Whatever cannot be
// established — a device the kernel does not know, ports that cannot be
// listed, a parent in another namespace, an unbound tunnel with no route to
// its endpoint, a loop, a stack deeper than MAX_STACK — refuses, for the same
// reason an unreadable kind does: the advice uses only what has been
// established.
// `path` holds the devices above `dev`, for loop detection and the message.
// One device of the stack, then what lies under it, depth first; `layers`
// collects the devices that passed, in that order. Returns why the stack is
// refused, or null.
function walk_stack(dev, path, layers) {
	let chain = [ ...(path || []), dev ];
	let where = (length(chain) > 1) ? join(' > ', chain) + ': ' : '';
	if (index(path || [], dev) >= 0)
		return where + 'device stack loops';
	if (length(chain) > MAX_STACK)
		return where + 'device stack is deeper than ' + MAX_STACK;
	let li = link_info(dev);
	if (li == null)
		return where + 'device kind could not be determined';
	if (index(UPLINK_KINDS, li.kind) < 0)
		return where + 'device kind ' + li.kind + ' is not a provider attachment';
	if (li.foreign)
		return where + 'parent device is in another network namespace';
	push(layers, { dev: dev, kind: li.kind, link: li.link, remote: li.remote, proto: li.proto, local: li.local });
	let under;
	if (index(PORT_KINDS, li.kind) >= 0) {
		under = port_names(dev);
		if (under == null)
			return where + 'ports could not be listed';
		if (!length(under))
			return where + li.kind + ' has no ports';
	} else if (li.link != null) {
		under = [ li.link ];
	} else if (exists(TUNNEL_KINDS, li.kind)) {
		if (li.remote == null)
			return where + 'tunnel reports no remote endpoint';
		let d = route_device(TUNNEL_KINDS[li.kind], li.remote);
		if (d == null)
			return where + 'no route to tunnel endpoint ' + li.remote;
		under = [ d ];
	} else if (index(PARENT_KINDS, li.kind) >= 0) {
		return where + li.kind + ' reports no parent device';
	} else {
		under = [];
	}
	for (let u in under) {
		let why = walk_stack(u, chain, layers);
		if (why != null)
			return why;
	}
	return null;
}

// The device stack under an uplink's L3 device: { layers: [ { dev, kind,
// link, remote, proto, local } ] }, the device itself first and then what it
// is built on, depth first; or { why } when the stack is no provider
// attachment, with stack_refusal()'s reason. What a process tunnel's engine
// may send through the uplink is derived from these layers (a tunnel layer's
// remote and mode).
function uplink_stack(dev) {
	let layers = [];
	let why = walk_stack(dev, [], layers);
	return (why == null) ? { layers: layers } : { why: why };
}

// netifd protocols whose uplink a process tunnel's engine cannot use, and
// why: the outer packet carries the wrong family, or whether it still
// carries the engine's socket (which the egress filter matches on) is
// unverified.
const ENVELOPE_REFUSED = {
	'6in4': 'carries IPv6 in IPv4 (sit), and the endpoint is IPv4',
	'6rd': 'carries IPv6 in IPv4 (sit), and the endpoint is IPv4',
	'464xlat': 'translates rather than encapsulates',
	l2tp: 'wraps PPP in UDP, and whether that packet keeps the engine\'s socket is unverified',
	pptp: 'wraps PPP in GRE, and whether that packet keeps the engine\'s socket is unverified'
};

// What a process tunnel's engine may send through the uplink on `bound_if`
// (netifd protocol `proto`) besides its packets to the endpoint: the outer
// packets of an encapsulating layer, which the kernel sends with the
// engine's socket still attached (measured on DS-Lite). One element per
// such layer: { dev, family, addr, proto }, the device the outer packet
// leaves through, its family, the remote, and protocol 4 (IPv4 inside).
// Layers that only frame (VLAN, bridge, bond, DSA, macvlan, PPP, a modem's
// data device) add nothing. Returns { elements } or { why } for a shape that
// is not supported.
function uplink_envelope(bound_if, proto) {
	if (bound_if == null || bound_if == '')
		return { why: 'no bound device' };
	if (ENVELOPE_REFUSED[proto] != null)
		return { why: 'the uplink (' + proto + ', device ' + bound_if + ') ' + ENVELOPE_REFUSED[proto] };
	let st = uplink_stack(bound_if);
	if (st.why != null)
		return { why: 'the uplink (' + proto + ', device ' + bound_if + ') is not supported: ' + st.why };
	let out = [];
	for (let l in st.layers) {
		if (l.kind == 'sit')
			return { why: 'the uplink (' + proto + ', device ' + l.dev + ', kind sit) carries IPv6 in IPv4, ' +
				'and the endpoint is IPv4' };
		if (l.kind != 'ip6tnl' && l.kind != 'ipip')
			continue;
		if (l.kind == 'ip6tnl' && l.proto != 'ipip6')
			return { why: 'the uplink (' + proto + ', device ' + l.dev + ', ip6tnl mode ' + (l.proto || 'unknown') +
				') is not IPv4 in IPv6' };
		let family = (l.kind == 'ip6tnl') ? 'ipv6' : 'ipv4';
		let under = l.link || route_device((family == 'ipv6') ? '-6' : '-4', l.remote);
		if (under == null)
			return { why: 'the uplink (' + proto + ', device ' + l.dev + '): no route to its remote ' + l.remote };
		push(out, { dev: under, family: family, addr: l.remote, proto: 4 });
	}
	return { elements: out };
}

// Why the device stack under `dev` is not a provider attachment, or null.
function stack_refusal(dev, path) {
	return walk_stack(dev, path, []);
}

// The firewall zones that masquerade or are named 'wan' (not ours), and the
// networks they list: { zones: { name: 1 }, nets: { name: 1 } }.
function wan_zone_sets(uci) {
	let wannets = {}, wanzones = {};
	uci.foreach('firewall', 'zone', function(sec) {
		if (sec[MARK] == '1')
			return;
		if (sec.masq == '1' || sec.name == 'wan') {
			if (sec.name)
				wanzones[sec.name] = 1;
			for (let n in as_list(sec.network))
				wannets[n] = 1;
		}
	});
	return { zones: wanzones, nets: wannets };
}

// For every up interface of a netifd dump (`data`, from netifd_dump()) with
// an L3 device: { ifc, why }, where `why` is null for a WAN uplink and
// otherwise says why it is not one. It feeds the automatic MTU, where a wrong
// answer costs a tunnel its best MTU. The default-route self-heal deliberately
// does NOT ask here (see restore_wan_default in apply.uc): each attempt at it met an
// uplink shape this classification got wrong — the cases kept below are those
// shapes — and there a wrong answer cost the WAN. All three facts must hold:
//
//   * the protocol is a provider attachment (UPLINK_PROTOS);
//   * netifd's interface is in a firewall zone that is not ours and
//     masquerades or is named 'wan' — listed in the zone's `network` option,
//     or placed there at runtime through the interface's `data.zone`, which is
//     how DS-Lite and the modem protocols' dynamic children join a zone and
//     which fw4 honours just the same; this keeps out, for example, a DHCP
//     client on a management network that happens to learn a gateway;
//   * no device in its stack is an overlay (UPLINK_KINDS, applied to every
//     link by stack_refusal()), established from the kernel; anything that
//     cannot be established counts as not established.
//
// Found through netifd, the zones and the kernel's device rather than through
// the routing table because the routing table is exactly what cannot be
// trusted: on the owner's router three interfaces report an identical
// gateway-less default (see restore_wan_default). WireGuard fails the first
// and the third fact, so a tunnel is never the uplink even when the user
// listed it in the wan zone by hand: it is the path WireGuard's UDP rides ON.
// Counting it creates a feedback loop in the automatic MTU: the tunnel given
// one is the smallest "WAN" device, and the next connect takes 80 off that.
function wan_verdicts(uci, data) {
	let wz = wan_zone_sets(uci);
	let wannets = wz.nets, wanzones = wz.zones;
	let out = [];
	for (let ifc in ((data ? data.interface : null) || [])) {
		if (!ifc.up || !ifc.l3_device)
			continue;
		let why = null;
		let zone = (type(ifc.data) == 'object') ? ifc.data.zone : null;
		if (index(UPLINK_PROTOS, ifc.proto) < 0)
			why = 'protocol ' + ifc.proto + ' is not a provider attachment';
		else if (!wannets[ifc.interface] && !(zone && wanzones[zone]))
			why = 'not in a WAN firewall zone';
		else
			why = stack_refusal(ifc.l3_device);
		push(out, { ifc: ifc, why: why });
	}
	return out;
}

// The WAN uplinks of a netifd dump: the interfaces wan_verdicts() admits.
function wan_uplinks(uci, data) {
	let out = [];
	for (let v in wan_verdicts(uci, data))
		if (v.why == null)
			push(out, v.ifc);
	return out;
}

function read_wan_mtu(uci) {
	let data = netifd_dump();
	if (data == null)
		return null;
	let best = null;
	for (let ifc in wan_uplinks(uci, data)) {
		let l = ask_ip([ 'link', 'show', 'dev', ifc.l3_device ]);
		if (l.code != 0)
			continue;
		let m = match(l.stdout || '', /mtu ([0-9]+)/);
		if (m) {
			let v = int(m[1]);
			if (best == null || v < best)
				best = v;
		}
	}
	return best;
}

// L3-device MTU of the WAN uplink (the path WireGuard's UDP actually takes to
// the endpoint — NOT the tunnel; see wan_uplinks). Returns the smallest MTU
// across WAN devices, or null when it cannot be determined. `secs`: how long
// all of the reading may take. Out of time it is null as well, whatever was
// read by then: an uplink that did not answer may be the smaller one.
function wan_l3_mtu(uci, secs) {
	if (secs == null)
		return read_wan_mtu(uci);
	let mine = { ms: secs * 1000, cut: false }, best = null;
	ip_limit = mine;
	try {
		best = _common.with_deadline(_common.clock.now() + secs, function() { return read_wan_mtu(uci); });
	} catch (e) {
		ip_limit = null;
		die((type(e) == 'object') ? e.message : e);
	}
	ip_limit = null;
	return mine.cut ? null : best;
}

// The WireGuard MTU for a WAN MTU: 80 less (60 bytes of real WG/UDP/IPv4
// overhead + 20 safety, matching the vendor's 1420 on a 1500 path and 1412
// on 1492 PPPoE), at most what the provider's service expects (`expected`,
// capabilities.mtu) or else 1420 (vendor maximum), at least 1280 (IPv6
// minimum). Null when the WAN MTU is unknown.
function recommend_mtu(wanmtu, expected) {
	if (type(wanmtu) != 'int' || wanmtu <= 0)
		return null;
	return max(min(wanmtu - 80, expected || 1420), 1280);
}

// On the interface: the WAN's MTU as a connect or rotation last read it.
const WAN_MTU_STAMP = 'burrow_wan_mtu';

// What an empty `mtu` of the instance on `iface` comes to, the WAN's being
// `wanmtu`. While that cannot be read, the last one read stands in. It need
// not give the value the interface has: a failed connect puts `mtu` back and
// keeps the reading, which is the newer word on the WAN, and what the provider
// expects may have changed. It is kept apart from the interface's `mtu` so
// that nobody has to tell whether that one is the user's. Null: neither is
// known, netifd's default (1420).
function automatic_mtu(uci, iface, wanmtu, expected) {
	return recommend_mtu(wanmtu || int(uci.get('network', iface, WAN_MTU_STAMP)), expected) || expected;
}

// Logical networks a user could steer through an instance: every interface
// section except loopback and burrow's tunnels.
function available_networks(uci) {
	let out = [];
	uci.foreach('network', 'interface', function(sec) {
		if (sec['.name'] == 'loopback' || _tunnel.is_tunnel_net(uci, sec['.name'], sec.proto))
			return;
		push(out, sec['.name']);
	});
	return out;
}

// Stamped netifd rule sections (rule/rule6) of one instance and role.
function find_managed_rules(uci, sectype, role, iface) {
	let out = [];
	uci.foreach('network', sectype, function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == role && sec.burrow_iface == iface)
			push(out, { section: sec['.name'], net: sec['in'] });
	});
	return out;
}

// The options of a netifd rule that say what it matches and does; a stamped
// rule carries no other kind but burrow's own stamps.
const RULE_KEYS = [ 'in', 'out', 'src', 'dest', 'tos', 'mark', 'uidrange', 'suppress_prefixlength', 'invert',
	'priority', 'lookup', 'goto', 'action', 'disabled' ];

// A steered network's lookup rule names the table its tunnel's routes are in,
// and those are in the interface's ip4table (ip6table for IPv6): a rule that
// names any other table sends the network past the tunnel. Bring every
// stamped lookup rule of `iface` to the interface's table, and its stamped
// bypass routes with it, registering a named table netifd has to resolve.
// Nothing else is touched, and an interface without a table of its own is
// left alone. Called where the interface's table is written without the
// routing enforcement (a connect, a rotation), so the two are committed
// together, and by the daemon's reconcile pass, which repairs a router an
// earlier version left with them apart. Returns true on change.
function align_steer_tables(uci, iface) {
	let changed = false;
	for (let x in [ [ 'rule', 'steer_lookup', 'ip4table' ], [ 'rule6', 'steer_v6_lookup', 'ip6table' ] ]) {
		let t = uci.get('network', iface, x[2]);
		if (t == null)
			continue;
		let rs = find_managed_rules(uci, x[0], x[1], iface);
		if (length(rs))
			ensure_rt_table(t);
		for (let r in rs)
			if (uci.get('network', r.section, 'lookup') != t) {
				uci.set('network', r.section, 'lookup', t);
				changed = true;
			}
	}
	let t4 = uci.get('network', iface, 'ip4table');
	if (t4 != null) {
		let stale = [];
		uci.foreach('network', 'route', function(sec) {
			if (sec[MARK] == '1' && sec[ROLE] == 'steer_local' && sec.burrow_iface == iface && sec.table != t4)
				push(stale, sec['.name']);
		});
		for (let n in stale) {
			uci.set('network', n, 'table', t4);
			changed = true;
		}
	}
	return changed;
}

// Reconcile stamped netifd rules with the desired source-network list:
// delete stamped rules for nets no longer wanted (and a second stamped rule
// of one network), create missing ones, and bring a kept one to what
// `mkopts(net)` wants now, over every option a rule has (RULE_KEYS): one
// that differs is set, one `mkopts` does not give is taken off. Returns true
// on change.
//
// Its lookup names the instance's table, which is where the tunnel's routes
// are: a rule left on an old table sends its network into an empty one, and
// from there to the main table and the WAN while the tunnel is up. netifd
// keys rules by their content, so at the reload it adds the corrected rule
// before it deletes the stale one, at the same priority.
function reconcile_rules(uci, sectype, role, iface, want_nets, mkopts) {
	let changed = false;
	let have = find_managed_rules(uci, sectype, role, iface);
	let kept = {};
	for (let r in have) {
		if (index(want_nets, r.net) < 0 || kept[r.net]) {
			uci.delete('network', r.section);
			changed = true;
			continue;
		}
		kept[r.net] = true;
		let opts = mkopts(r.net);
		for (let k in RULE_KEYS) {
			let want = (opts[k] != null) ? '' + opts[k] : null;
			let is = uci.get('network', r.section, k);
			if (want == null && is != null) {
				uci.delete('network', r.section, k);
				changed = true;
			} else if (want != null && is !== want) {
				uci.set('network', r.section, k, want);
				changed = true;
			}
		}
	}
	for (let net in want_nets) {
		let present = false;
		for (let r in have)
			if (r.net == net)
				present = true;
		if (!present) {
			let sec = uci.add('network', sectype);
			let opts = mkopts(net);
			for (let k in opts)
				uci.set('network', sec, k, opts[k]);
			uci.set('network', sec, MARK, '1');
			uci.set('network', sec, ROLE, role);
			uci.set('network', sec, 'burrow_iface', iface);
			changed = true;
		}
	}
	return changed;
}

// Reconcile the two stamped rule6 objects of one instance against the IPv6
// mode and the gateway that is on the interface right now.
//
// Under 'auto' the pair is
//     rule6 in <net> lookup <table> priority 20000   (only with the bit)
//     rule6 in <net> prohibit       priority 21000   (unless the mode is 'off')
// and the order is the whole point. The lookup sends v6 into the instance's
// table, where netifd has already installed a ::/0 route from the peer's
// allowed_ips; the prohibit below it catches everything that table cannot
// serve — a down tunnel, a gateway without IPv6 — before the kernel ever
// reaches `main`, where the ISP default route lives. That ordering IS the v6
// kill switch, there is no separate option for it, and the prohibit therefore
// outlives the tunnel: it is the half that has to be standing exactly when
// there is nothing to route into.
//
// A provider may forward IPv6 only on some of its servers; the provider says
// which (Server.ipv6, stamped as burrow_ipv6). Measured on one such fleet, 12
// servers across 11 countries, by probing 2606:4700:4700::1111 through the
// tunnel: all six that forward it answered in 0.02-1.07 s, all six that do
// not timed out at 8-12 s on every attempt while the WireGuard TX counter
// kept climbing — the packets leave and nothing comes back. Routing v6 into such a gateway does not enable IPv6, it
// swallows it, and a black hole is worse than a block: clients wait out Happy
// Eyeballs on every connection and anything that is not a browser simply
// hangs. So 'auto' adds the lookup only when the bit is really there, and a
// missing stamp (an interface written by an older version) counts as no IPv6.
//
// `steering` is is_steering(): set up for steering AND switched on. BOTH
// halves hang off it, and that single condition is the fix for a real outage.
// The prohibit used to hang off configured-steering alone, so switching an
// instance off in LuCI left it behind — a persistent `rule6 in lan prohibit
// priority 21000` naming an interface that no longer existed, which a reboot
// did not clear. Meanwhile the ADDRESSING of the same networks follows
// is_steering (see reconcile_v6_lan, reached through v6_wants_net), so the
// clients had already been handed their ISP GUA and the router as default
// gateway. Happy Eyeballs then preferred IPv6 and every connection died at the
// rule, with `ip -6 route get` answering "Permission denied" and nothing in
// the UI saying why. The two are one decision: once this module gives the GUA
// back it has decided IPv6 goes to the provider, and a prohibit after that
// guards nothing while breaking everything.
//
// What this does NOT relax is the leak guard. "Switched off by the user" and
// "the tunnel is not up right now" are different states, and only the first
// reaches here as !steering. An ENABLED instance whose tunnel is down, or
// whose server does not forward IPv6, still holds its clients' ULA addressing, so the
// prohibit stays — that is exactly the leak it exists to stop. `ipv6_mode`
// 'off' remains the way to ask for no guard at all while the instance runs.
function reconcile_ipv6_rules(uci, s, iface, steering, table, nets) {
	let changed = false;
	let mode = s.ipv6_mode || 'block';
	// Steered routing only: with auto_routing the whole LAN goes through the
	// tunnel and there is no per-network rule to hang a lookup on, so 'auto'
	// behaves exactly like 'block' there.
	let want = steering ? (nets || []) : [];
	// The lookup additionally needs this gateway to forward IPv6; anything
	// else would route v6 into a table that drops it.
	let tunnel = mode == 'auto' && iface_ipv6_capable(uci, iface);
	if (reconcile_rules(uci, 'rule6', 'steer_v6_lookup', iface,
		tunnel ? want : [], function(net) {
			return { 'in': net, lookup: table, priority: '20000' };
		}))
		changed = true;
	if (reconcile_rules(uci, 'rule6', 'steer_v6', iface,
		(mode != 'off') ? want : [], function(net) {
			return { 'in': net, action: 'prohibit', priority: '21000' };
		}))
		changed = true;
	return changed;
}

// ── The endpoint guard ───────────────────────────────────────────────
//
// netifd gives every interface with an ip4table/ip6table a rule
//     from all iif lo lookup <table>     priority 90000 + ifindex
// (interface-ip.c set_ip_lo_policy) so that the router's own traffic can
// reach that table. Our instances all have one, and each of those tables
// holds the tunnel's 0.0.0.0/0. So a packet the ROUTER sends to an instance's
// endpoint — WireGuard's own UDP — that finds no route in `main` (and none in
// `default`) does not fail: it falls through to the first tunnel table by
// ifindex and leaves inside another tunnel of this package, or inside its
// own. That is exactly the moment it matters: the uplink is gone, netifd has
// removed the main default with it, and nothing else is left to catch it.
//
// One rule per enabled instance closes that path:
//     to <endpoint>/32 unreachable     priority 89999
// Below `main` (32766) and `default` (32767), so it changes nothing while
// either of them has a route — the cable, or the default route an external
// failover script puts into `main` — and above netifd's 90000 block, so it
// is consulted before any tunnel table can be. Next to 90000 rather than
// next to 32767 so a rule the user placed in between still sees the packet
// first.
//
// For every enabled instance, nohostroute or not: an instance that rides
// `main` on purpose (nohostroute=1) is just as exposed when `main` is empty.
// The rule follows the endpoint: bring_up reconciles it before every package
// ifup and has netifd load it (activate_network below) whether or not the ifup
// follows; the daemon's uplink reconcile covers an instance no package ifup has
// touched since an upgrade. A disabled instance carries none (disconnect,
// delete, clear_credentials, tear_down_peer).
//
// It catches what `main` and `default` both miss, and nothing else: a bad
// route already in `main` wins before this rule is reached. That case is the
// reconcile's leak check (burrow.underlay leak), not this rule's.
//
// Deliberately NOT part of enforce(). That is the managed routing, which a
// manual scheme switches off byte for byte, and the guard is not routing for
// the clients: it is about the tunnel's own UDP, and an instance whose user
// routes everything by hand sends that UDP all the same.
const GUARD_PRIORITY = '89999';

// ── Activation ───────────────────────────────────────────────────────
//
// A rule in /etc/config/network is not a rule in the kernel: netifd loads
// it on the next `network reload`, and only then. The paths that commit a
// guard (or a tunlink) and then bring the tunnel up get that reload from
// /sbin/ifup; a parked instance, a removed peer, a disabled instance and the
// daemon's own reconcile do not run ifup, and a guard that sits in UCI
// without a reload protects nothing. Nor can the next run tell from UCI that
// a reload is owed: the section it would write is already there.
//
// So whoever commits such a delta also records that netifd still owes it a
// reload, and activate_network() pays it — checking the exit code and
// keeping the record when it fails, so the daemon's next tick tries again.
// A tick with nothing recorded reloads nothing: steady state is quiet.
//
// The record holds a token, and the reload clears only the token it read
// before it started. A reload that was already running when someone else
// committed may have read the configuration before that commit, so it must
// not take the newer record down with it.
//
// The records (this one, the firewall's and odhcpd's below) are in the
// private directory (burrow.common PRIVATE_DIR), where no other user can
// make one: a record there is a reload somebody may order. While that
// directory cannot be used none can be written, and a debt is paid on the
// spot or the removal fails (as for any record that cannot be written), and
// none there is read as owed (0.2.0's own record still is: legacy_owed).
const PENDING_FILE = _common.PRIVATE_DIR + '/burrow_network_pending';
// The firewall's and odhcpd's records (their sections below).
const FIREWALL_PENDING = _common.PRIVATE_DIR + '/burrow_firewall_pending';
const ODHCPD_PENDING = _common.PRIVATE_DIR + '/burrow_odhcpd_pending';

// A record an earlier version (0.2.0) left at the run directory's top, for a
// debt it could not pay before the upgrade. Only that version's own file
// counts (burrow.common own_plain); anything else there is left alone, never
// opened, and owes nothing.
function old_record(path) {
	return _common.RUN_DIR + '/' + replace(path, /^.*\//, '');
}

// The file at a name, as far as its metadata tells: device, inode, size and
// the times in whole seconds. Not enough on its own: a file written again
// within the same second at the same size, or a new file that gets a freed
// inode back, can show the same; the debt it holds (its token) tells those
// apart.
function file_identity(path) {
	let s = lstat(path);
	return s ? [ s.dev.major, s.dev.minor, s.inode, s.size, s.mtime, s.ctime ] : null;
}

// The debt a record holds, read through the checked reader (burrow.common
// read_own): the token its writer put there (seconds and nanoseconds), or
// null when it cannot be read or is not one.
function record_token(path) {
	let t = _common.read_own(path);
	return (type(t) == 'string' && match(t, /^[0-9]+\.[0-9]+\n?$/)) ? t : null;
}

// The record, in the private directory, that 0.2.0's own record of `path`
// was paid by a reload but could not be removed (its unlink refused): the
// identity of that very file and the debt it held then. While the file there
// shows both still, it owes nothing more; anything else is owed again,
// a token that cannot be read included.
function retired_path(path) {
	return path + '.retired';
}

function retired(path, old) {
	let raw = _common.read_own(retired_path(path));
	let rec = null;
	try {
		rec = (raw != null) ? json(raw) : null;
	} catch (e) {
		rec = null;
	}
	if (type(rec) != 'object' || type(rec.token) != 'string')
		return false;
	let id = file_identity(old), token = record_token(old);
	return id != null && token != null && sprintf('%J', rec.id) === sprintf('%J', id) && rec.token === token;
}

// What has been said, in this process, of a paid record that could not be
// retired at all (so it is paid again): once per file.
let retire_said = {};

// Whether 0.2.0's own record of `path` still owes a reload. It is taken over
// into the private directory when it can be, and then removed; while it
// cannot be (the private directory refused, a write that failed: a full
// tmpfs) it stays where it is and is owed from there. A debt is never
// forgotten because it could not be moved. Once paid but not removable it
// owes nothing more (retired); a record of that kind with no file left is
// dropped.
function legacy_owed(path) {
	let old = old_record(path);
	if (!_common.own_plain(old)) {
		if (lstat(retired_path(path)) != null && _common.dir_usable(path))
			unlink(retired_path(path));
		return false;
	}
	if (retired(path, old))
		return false;
	if (_common.dir_usable(path)) {
		let rec = _common.read_own(old);
		if (rec != null && (lstat(path) != null || _common.atomic_write(path, rec, 0o600)) && unlink(old))
			return false;
	}
	return true;
}

// A reload accepted pays 0.2.0's own record of `path` too, if one is still
// there: it is removed, or, when its unlink is refused, retired (its
// identity recorded, said once with the reason). A record that can be
// neither stays owed: never forgotten wins over never repeated, and that is
// said once too.
function legacy_paid(path) {
	let old = old_record(path);
	if (!_common.own_plain(old) || retired(path, old))
		return;
	// The debt paid, read before it is removed: what the retirement holds.
	let token = record_token(old);
	if (unlink(old))
		return;
	let why = fs_error() || 'unknown error';
	let id = file_identity(old);
	if (id != null && token != null &&
	    _common.atomic_write(retired_path(path), sprintf('%J\n', { id: id, token: token }), 0o600)) {
		_common.log(sprintf('%s is paid, but could not be removed (%s); that file is not owed again', old, why));
		return;
	}
	let key = sprintf('%s %J', old, id);
	if (!retire_said[key]) {
		retire_said[key] = true;
		_common.log(sprintf('%s is paid, but could neither be removed (%s) nor marked paid; it stays owed', old, why));
	}
}

// ── One protocol for the reload debts ───────────────────────────────────
//
// netifd's, the firewall's and odhcpd's records are written and cleared the
// same way, under one lock (DEBT_LOCK) for all three:
//   owe(kind): a new token, written in the record before the change it
//     covers is committed, and returned; null when it could not be written
//     (or the lock could not be had), and then nothing it would cover may be
//     committed unless the reload succeeds on the spot.
//   owed_token(kind): what the record holds now: null (nothing owed),
//     'legacy' (0.2.0's own record, legacy_owed), 'unreadable' (something
//     there that is not a readable record of ours: owed), or the token.
//   paid(kind, token): after a reload that was accepted and was begun after
//     debt `token` (owe's, or owed_token's read before the reload) was
//     recorded: the record is cleared only while it still holds that token.
//     A newer writer's debt, recorded since, stays for its own reload.
//   owe_committing(kinds, commit): the debts of `kinds` recorded and
//     commit() run with the lock held throughout, so that no read of a
//     record (owed_token) and no payment falls between a debt and the commit
//     of the change it covers: a reload begun after a token was read, or
//     paid with it, then always loads that change.
const DEBT_LOCK = _common.RUN_DIR + '/burrow_reload_debts.lock';
const DEBT_LOCK_WAIT_MS = 3000;

function debt_path(kind) {
	return (kind == 'firewall') ? FIREWALL_PENDING : ((kind == 'odhcpd') ? ODHCPD_PENDING : PENDING_FILE);
}

// fn() under the debts' lock; `none` when the lock cannot be had. Not
// reentrant: within one holding of it (owe_committing's commit) it is not
// had again, at once.
function under_debt_lock(fn, none) {
	if (index(_common.held_lock_paths(), DEBT_LOCK) >= 0)
		return none;
	let l = null;
	for (let waited = 0; !l; waited += 20) {
		l = _common.acquire_owned_lock(DEBT_LOCK);
		if (l || waited >= DEBT_LOCK_WAIT_MS || _common.lock_refused() != null)
			break;
		sleep(20);
	}
	return l ? _common.holding(l, fn) : none;
}

// A new token written in `path`, the lock held; null when it cannot be.
function owe_held(path) {
	let t = clock();
	let token = sprintf('%d.%d\n', t[0], t[1]);
	// Never the token the record holds already: a payment of that one must
	// not clear this.
	if (_common.read_own(path) === token)
		token = sprintf('%d.%d\n', t[0], t[1] + 1);
	return _common.atomic_write(path, token, 0o600) ? token : null;
}

function owed_token_held(path) {
	let legacy = legacy_owed(path) ? 'legacy' : null;
	if (!_common.dir_usable(path))
		return legacy;
	if (lstat(path) == null)
		return legacy;
	// Read as every state file is (burrow.common read_own): only a regular
	// file of ours with one link, opened without blocking.
	let t = _common.read_own(path);
	return (t != null) ? t : 'unreadable';
}

function owe(kind) {
	let path = debt_path(kind);
	return under_debt_lock(() => owe_held(path), null);
}

// { tokens: { kind: token }, done: what commit() answered }. When a debt
// cannot be recorded (or the lock cannot be had), commit() is not run, and
// of the records this call wrote, those of kinds owed nothing before it are
// cleared again (a reload owed from before stays owed, under this call's
// token): { tokens: null, done: null, failed: the kind whose debt could not
// be recorded, null for the lock }.
function owe_committing(kinds, commit) {
	return under_debt_lock(function() {
		let tokens = {}, owed_before = {};
		for (let k in kinds) {
			let path = debt_path(k);
			owed_before[k] = (owed_token_held(path) != null);
			let t = owe_held(path);
			if (t == null) {
				for (let o, ot in tokens)
					if (!owed_before[o] && _common.read_own(debt_path(o)) === ot)
						unlink(debt_path(o));
				return { tokens: null, done: null, failed: k };
			}
			tokens[k] = t;
		}
		return { tokens: tokens, done: commit() };
	}, { tokens: null, done: null, failed: null });
}

// Read under the debts' lock: never a token whose change a writer has not
// committed yet (owe_committing). Without it when there is no record (a
// writer inside owe_committing has written its own by then), or when the
// lock cannot be had.
function owed_token(kind) {
	let path = debt_path(kind);
	if (lstat(path) == null)
		return owed_token_held(path);
	let none = {};
	let t = under_debt_lock(() => owed_token_held(path), none);
	return (t === none) ? owed_token_held(path) : t;
}

// Declared here, defined below with the record it clears.
let repair_record;

// False only when a record that was 'unreadable' could not be cleared
// (repair_record): every later reload would be owed again. With no token,
// only 0.2.0's own record is paid: a record of this version is never
// cleared without the token it holds.
function paid(kind, token) {
	let path = debt_path(kind);
	legacy_paid(path);
	if (token == null)
		return true;
	return under_debt_lock(function() {
		if (token == 'unreadable')
			return repair_record(path);
		if (token != 'legacy' && _common.read_own(path) === token)
			unlink(path);
		return true;
	}, token != 'unreadable');
}

// Kind's record cleared whatever token it holds, and 0.2.0's paid, under the
// debts' lock: for a caller that holds no token.
function whole_paid(kind) {
	let path = debt_path(kind);
	return under_debt_lock(function() {
		unlink(path);
		legacy_paid(path);
		return true;
	}, false);
}

// Record the debt. False when it could not be written — which must never be
// read as "nothing owed": see owe_network().
function mark_network_pending() {
	return owe('network') != null;
}

// Have netifd load what is committed. What may leave the tunnels comes first
// (burrow.source): the reload can bring one up, or give it another address.
function reload_network() {
	require('burrow.source').sync();
	return _common.bounded([ 'ubus', '-t', _common.ubus_timeout(UBUS_TIMEOUT_S), 'call', 'network', 'reload' ],
		_common.run);
}

// Record that netifd owes a reload; when the record cannot be written, pay
// the debt on the spot instead, with the same checked reload. True when the
// debt is either recorded (for activate_network to pay) or already paid.
function owe_network() {
	if (mark_network_pending())
		return true;
	_common.log('could not record a pending network reload in ' + _common.PRIVATE_DIR +
		'; reloading now instead');
	let r = reload_network();
	if (r.code != 0) {
		_common.log('netifd did not accept the reload (exit ' + r.code + ') and it could ' +
			'not be recorded for a retry; nothing will be brought up until a reload succeeds');
		return false;
	}
	return true;
}


// The record's token, or null when nothing is owed. Anything at the record's
// path that is not a readable record of ours counts as owed: "cannot tell"
// must not read as "nothing to do".
function pending_token() {
	return owed_token('network');
}

function network_pending() {
	return pending_token() != null;
}

// A reload has just succeeded while the record's path held something that is
// not a record of ours (pending_token: 'unreadable'). Left there it would be
// read as owed again, and every tick would reload netifd for nothing. So it
// is cleared: a directory removed, or renamed aside when it is not empty
// (its contents are not ours to delete), anything else unlinked. Only while it
// is still not a regular file: a regular record at the path now is a newer
// writer's debt and stays. When it cannot be cleared, say so and report the
// activation as unsettled rather than reload forever while claiming success.
repair_record = function(path) {
	let st = lstat(path);
	if (!st || _common.own_plain(path))
		return true;
	let done = (st.type == 'directory')
		? (rmdir(path) || rename(path, path + '.malformed.' + time()))
		: unlink(path);
	if (done) {
		_common.log('removed a malformed pending-reload record at ' + path);
		return true;
	}
	_common.log('cannot clear the malformed pending-reload record at ' + path +
		'; every activation will reload until it is removed by hand');
	return false;
};

// True when netifd has everything committed so far (or nothing was owed).
// Called through the module so the suite can stand in for netifd's reload.
function activate_network() {
	let token = pending_token();
	if (token == null)
		return true;
	let r = reload_network();
	if (r.code != 0) {
		_common.log('netifd did not accept the reload (exit ' + r.code + '); the endpoint ' +
			'guards and pins committed so far are not loaded yet — retrying on the next tick');
		return false;
	}
	// The record is read again the way pending_token read it: a directory
	// refused meanwhile, or anything but our own record there now, matches
	// nothing, and the debt stays owed.
	return paid('network', token);
}


// Commit-side helper: record what was just committed and have netifd load it
// now. True only when netifd has everything committed so far.
function settle_network() {
	return owe_network() && activate_network();
}

// ── The firewall's reload debt ─────────────────────────────────────────
//
// The same shape as the netifd record, for a firewall reload that has to be
// retried by a LATER run: a removal and the steered DNS payload/include. Their
// reconcilers record the debt before publishing or committing. A following run
// activates an owed reload even when the desired bytes no longer change.
// Without that record a refused removal could leave its old rules running, and
// a refused DNS activation could be forgotten by every later quiet apply.
//
// Anything at the record's path counts as owed, like pending_token: "cannot
// tell" must not read as "nothing to do". Cleared only by a reload the
// firewall accepted; one it refused leaves it, and the caller reports the
// unsettled activation so it is tried again.
// Bool, for the callers that keep no token (the removal keeps owe's).
function owe_firewall() {
	return owe('firewall') != null;
}

function firewall_owed() {
	return owed_token('firewall') != null;
}

// Reload the firewall: { code, stdout }. fw4 prints a warning for every option
// it does not know on each reload, burrow's own markers (burrow_role,
// burrow_iface: how it finds its sections again) and whatever the owner's
// configuration carries, so what it says is kept from the terminal and the
// log while the reload succeeds, and logged with the failure when it does not.
function reload_firewall() {
	// It can let a network into a tunnel that is up (burrow.source).
	require('burrow.source').sync();
	let r = _common.run_merged([ FIREWALL_INIT, 'reload' ]);
	if (r.code != 0)
		_common.log(sprintf('the firewall did not accept the reload (exit %d): %s', r.code,
			trim(replace(r.stdout, /\n+/g, ' | ')) || 'it said nothing'));
	return r;
}

// The firewall's debt `token` paid (paid): a reload it accepted, begun
// after that debt was recorded. No token: the whole record cleared, as a
// caller that holds none has always done (a reload begun after every debt
// recorded so far); the process and removal paths always pass theirs.
function firewall_paid(token) {
	return (token != null) ? paid('firewall', token) : whole_paid('firewall');
}

// Reload the firewall when the record says one is owed, and keep the record
// while it is refused. The removal and steered DNS paths write the record
// before they commit anything, so a retry that finds nothing left to change
// still pays it. True when the firewall has everything committed so far (or
// nothing was owed).
function activate_firewall() {
	let token = owed_token('firewall');
	if (token == null)
		return true;
	let r = reload_firewall();
	if (r.code != 0) {
		_common.log('the committed firewall changes are not loaded yet; the reload is retried');
		return false;
	}
	return paid('firewall', token);
}

// odhcpd's reload after a removal gave claimed networks back, recorded like
// the firewall's: written before the dhcp change is committed, cleared only by
// a reload odhcpd accepted, so a refused one is retried by the next run.
function owe_odhcpd() {
	return owe('odhcpd') != null;
}

function odhcpd_owed() {
	return owed_token('odhcpd') != null;
}

// odhcpd's debt `token` paid (paid). No token: the whole record cleared
// (whole_paid), as for the firewall.
function odhcpd_paid(token) {
	return (token != null) ? paid('odhcpd', token) : whole_paid('odhcpd');
}

// The current server of `iface` as { addr, v6 }: the server itself, also when
// the peer points at a relay on this router (burrow.transport server_of).
// Null when there is no peer, when it does not say where its server is, or
// when that is not an IP literal (a name cannot be a rule).
function endpoint_literal(uci, iface) {
	let at = _transport.server_of(uci, iface);
	let w = at ? _common.ip_words(at.host) : null;
	return w ? { addr: at.host, v6: w.v6 } : null;
}

function reconcile_endpoint_guard(uci, s) {
	let iface = s.interface;
	let want = null;
	let ep = endpoint_literal(uci, iface);
	// is_active(), which is declared further down: a missing `enabled`
	// (test fixtures) counts as on.
	if (ep && ((s.enabled == null) ? true : !!s.enabled))
		want = { type: ep.v6 ? 'rule6' : 'rule', dest: ep.addr + (ep.v6 ? '/128' : '/32') };
	let changed = false, kept = false;
	for (let t in [ 'rule', 'rule6' ]) {
		let stale = [];
		uci.foreach('network', t, function(sec) {
			if (sec[MARK] != '1' || sec[ROLE] != 'endpoint_guard' || sec.burrow_iface != iface)
				return;
			if (want && !kept && t == want.type && sec.dest == want.dest &&
			    sec.action == 'unreachable' && sec.priority == GUARD_PRIORITY)
				kept = true;
			else
				push(stale, sec['.name']);
		});
		for (let n in stale) {
			uci.delete('network', n);
			changed = true;
		}
	}
	if (want && !kept) {
		let sec = uci.add('network', want.type);
		uci.set('network', sec, 'dest', want.dest);
		uci.set('network', sec, 'action', 'unreachable');
		uci.set('network', sec, 'priority', GUARD_PRIORITY);
		uci.set('network', sec, MARK, '1');
		uci.set('network', sec, ROLE, 'endpoint_guard');
		uci.set('network', sec, 'burrow_iface', iface);
		changed = true;
	}
	return changed;
}

// ── Making the switch prompt ─────────────────────────────────────────
//
// Changing the addressing is not the same as the clients using it. Measured
// on a live router: steering a network DID work and the advertisement content
// was right — our ULA announced, the ISP prefix deprecated with a preferred
// lifetime of 0 — but unsolicited advertisements were ten minutes apart, and
// four of five clients were still holding ISP addresses because they had
// missed the one that carried the switch.
//
// There is no "advertise now" method on odhcpd: no ubus call, no signal. What
// it does guarantee is that when it starts advertising on an interface it
// sends the RFC 4861 §6.2.4 initial burst — several advertisements, seconds
// apart, rather than one — which is exactly the property a client that missed
// one needs. On OpenWrt the supported way to make that happen is the init
// script's reload, and the code already ran it.
//
// So the defect was never WHETHER but WHEN. `ubus call network reload` returns
// once netifd has accepted the new configuration, not once the interfaces have
// been reconfigured, and the odhcpd reload that immediately followed it could
// therefore re-initialise against the OLD prefix. The corrected advertisement
// then waited for the next scheduled one.
//
// Hence: wait for netifd to actually report the new addressing, then nudge
// odhcpd. Bounded, because a wait that can hang is worse than a slow switch,
// and it nudges on the way out regardless — a late burst still beats the next
// ten-minute tick.
//
// NOTE for whoever revisits this: the ordering above is inferred from netifd's
// and odhcpd's documented behaviour, not measured. What WAS measured is at the
// top of this comment. If the switch is still slow on a router, that ordering
// is the first thing to doubt.

// The leading hextets of the router's own ULA, which is where `ip6class local`
// draws every steered network's prefix from. Null when there is none to
// compare against, or when it is not on a hextet boundary — /48 is what
// OpenWrt writes, and guessing at anything else would be worse than not
// looking.
function ula_groups(uci) {
	let ula = uci.get('network', 'globals', 'ula_prefix') || '';
	let m = match(ula, /^([0-9a-fA-F:]+)\/([0-9]+)$/);
	if (!m)
		return null;
	let bits = int(m[2]);
	if (bits <= 0 || bits % 16 != 0)
		return null;
	let want = bits / 16;
	let parts = [];
	for (let g in split(lc(m[1]), ':'))
		if (length(g))
			push(parts, g);
	if (length(parts) != want)
		return null;
	return parts;
}

// The readiness budget in milliseconds. Read at CALL time, not folded into a
// constant at load time, so it is answerable — a knob nobody can observe is a
// claim, not a setting. A slow router can be given more without a code change
// and without a rebuild; the log line on timeout names the variable.
function ra_budget_ms() {
	let v = int(getenv('BURROW_RA_SETTLE_MS') || '0');
	return (v > 0) ? v : RA_SETTLE_MS;
}

// The `notes` argument is kept in the signature for the callers that pass it,
// and deliberately not written to: see finish_ra for why this function logs
// instead.
function void_notes(notes) {
	return notes;
}

// Milliseconds on the monotonic clock.
function ms_now() {
	let c = clock(true);
	return c[0] * 1000 + int(c[1] / 1000000);
}

// One hextet as a number, or -1 for anything that is not one.
//
// Deliberately strict: a field this cannot read must not compare equal to
// another it also cannot read. A mutation run shows that strictness is not
// currently observable — the prefix being looked FOR is built here and is
// always well-formed and non-zero (a ULA starts fd.., v6_hint() never returns
// below 0x1000), so unreadable input on the other side can only fail to match
// whatever it decays to. That makes returning 0 instead an equivalent mutant
// rather than a caught bug, and this comment rather than a test is the honest
// record of it. It stays because the guarantee is about this function, not
// about its one caller: the day something asks it to compare a prefix with a
// zero hextet in it, -1 is the answer that does not quietly agree.
function hex16(g) {
	if (!length(g) || length(g) > 4)
		return -1;
	let v = 0;
	for (let i = 0; i < length(g); i++) {
		let c = ord(lc(g), i), d = -1;
		if (c >= 48 && c <= 57)
			d = c - 48;
		else if (c >= 97 && c <= 102)
			d = c - 87;
		else
			return -1;
		v = v * 16 + d;
	}
	return v;
}

// The first four hextets of an address, with `::` expanded — or null when
// they cannot be known.
//
// `::` stands for a run of zero groups, so the four leading hextets are only
// ambiguous when the run starts inside them. The length of the run is
// recoverable: an IPv6 address has eight groups, so the omitted ones are eight
// minus the ones written. That makes `fd7a::1abc:0:0:0:1` and
// `fd7a:0:0:1abc::1` the same first four groups, which a textual compare calls
// different.
//
// Null only for an address that is not one — too many groups, or more than one
// `::`. Everything netifd writes expands cleanly; this exists so that the
// comparison does not depend on that remaining true.
function expand4(addr) {
	let parts = split(lc(addr), ':');
	// A leading or trailing '::' produces an empty first or last field on top
	// of the empty one marking the run; drop those before counting.
	if (length(parts) > 1 && !length(parts[0]))
		parts = slice(parts, 1);
	if (length(parts) > 1 && !length(parts[length(parts) - 1]))
		parts = slice(parts, 0, length(parts) - 1);
	let out = [], gap = -1;
	for (let i = 0; i < length(parts); i++) {
		if (!length(parts[i])) {
			if (gap >= 0)
				return null;           // two '::' is not an address
			gap = length(out);
			continue;
		}
		push(out, parts[i]);
	}
	if (length(out) > 8 || (gap < 0 && length(out) != 8))
		return null;
	if (gap >= 0) {
		let zeros = [];
		for (let i = 0; i < 8 - length(out); i++)
			push(zeros, '0');
		out = [ ...slice(out, 0, gap), ...zeros, ...slice(out, gap) ];
	}
	return slice(out, 0, 4);
}

// Whether `addr` falls under the /64 named by the first four hextets of
// `want`, compared as NUMBERS rather than as text.
//
// The same prefix has several spellings — `fd7a:1b2c:3d4e:1abc`, `FD7A:...`,
// `fd7a:1b2c:3d4e:1abc:0:0:0:1` — and a textual match calls two of those
// different. netifd writes the canonical form, so this has never actually
// bitten; comparing the numbers costs a dozen lines and removes the question.
//
// `::` is expanded before comparing (see expand4), so an address that
// abbreviates a zero run inside its first four groups is matched too — that
// was the last spelling this could not see.
function addr_under_prefix(addr, want) {
	if (type(addr) != 'string')
		return false;
	let a = expand4(addr), w = split(want, ':');
	if (a == null)
		return false;
	for (let i = 0; i < 4; i++) {
		if (i >= length(w) || !length(w[i]))
			return false;
		if (hex16(a[i]) != hex16(w[i]))
			return false;
	}
	return true;
}

// The /64 this module asked netifd to give THIS network, as the leading text
// of any address out of it: the router's ULA with the network's own ip6hint
// as the fourth hextet.
//
// "Some address out of the ULA /48" is a different question, and wrong in both
// directions. On a claim it is answered yes by a sibling steered network's
// prefix, so the wait ends before ours exists, odhcpd is nudged against the
// old addressing and the ten-minute wait is straight back. On a release it is
// answered yes by that same sibling, so the wait times out every time while
// nothing is actually wrong. The hint is ours and computed per network
// (v6_hint), so the expected prefix is knowable rather than guessable.
//
// Null when it cannot be worked out: no ULA, or one that is not a /48 and so
// does not put the hint in the fourth hextet.
function v6_expect_prefix(groups, net) {
	// A /48 is what OpenWrt writes, and it is the only length that puts the
	// 16-bit hint in the fourth hextet. Anything else cannot be turned into an
	// expected prefix, and guessing would be worse than saying so: the wait
	// would time out on every apply while nothing was actually wrong.
	if (groups == null || length(groups) != 3)
		return null;
	return join(':', groups) + ':' + v6_hint(net) + ':';
}

// Whether netifd currently reports an address under `want` on this network.
//
// Returns { has: true|false|null, wedged: bool }. `has` is null when the
// question cannot be answered at all — no ubus, nothing that parses, or a
// probe that did not come back — which is a reason to stop waiting rather
// than to keep asking. `wedged` separates the last of those, because a ubus
// that does not answer is a different thing to tell the user about than one
// that is not there.
//
// THE PROBE IS BOUNDED, not just the loop around it. `run()` is synchronous
// and has no timeout of its own, so a busy or wedged ubus blocks here for as
// long as it likes — outside both of the loop's clock checks, and so straight
// through the budget that the log and the page both advertise.
//
// The bound is ubus's own `-t`, and that choice is the whole lesson of this
// round. The first attempt wrapped the call in `timeout`, which does not
// exist on stock OpenWrt — no binary, no busybox applet, no declared
// dependency — so on the router the probe failed to start, the wait was
// skipped, and the ten-minute switchover came back while the suite stayed
// green on a machine that has GNU timeout. `ubus -t` needs nothing installed
// and bounds the thing actually being waited on rather than the process
// around it. test_target_commands.uc now fails if anything here reaches for a
// command the target does not have.
//
// Whole seconds because that is what -t takes, rounded up and never below one
// — so the probe cap can overshoot a sub-second budget. That is exactly why
// the caller reports the time it MEASURED rather than the budget it intended:
// see finish_ra.
function net_has_prefix(net, want, secs) {
	let t0 = ms_now();
	let d = run([ 'ubus', '-t', '' + secs, 'call', 'network.interface.' + net, 'status' ]);
	if (d.code != 0) {
		// "Wedged" is decided from the CLOCK, not from an exit status.
		//
		// This is now a measured fact rather than a judgement call. On the
		// router this package was written for, `ubus -t 1 call
		// network.interface.<nonexistent> status` exits 4 — so on that build
		// 4 means "no such object", NOT a timeout. Keying on an exit code
		// would have picked the wrong branch whichever number was chosen:
		// 124 is GNU timeout's convention for a tool that is not even on the
		// target, and 4 is taken. (The documented enum puts
		// UBUS_STATUS_TIMEOUT at 7, which is corroboration, not evidence.)
		//
		// How long the call took is observable right here and means the same
		// thing on every build: if it used up the time it was given, it was
		// wedged; if it came back at once, ubus is missing or refusing, which
		// is a different thing to tell the user.
		let spent = ms_now() - t0;
		return { has: null, wedged: spent >= (secs * 1000 * 9) / 10 };
	}
	let data;
	try {
		data = json(d.stdout);
	} catch (e) {
		return { has: null, wedged: false };
	}
	if (type(data) != 'object')
		return { has: null, wedged: false };
	for (let a in (data['ipv6-prefix-assignment'] || [])) {
		let addr = (a['local-address'] || {}).address;
		if (addr_under_prefix(addr, want))
			return { has: true, wedged: false };
	}
	return { has: false, wedged: false };
}

// The tail every exit of ra_refresh takes: say what did not settle, ask odhcpd
// for a fresh advertisement, and stamp when that happened. Declared ahead of
// its caller because ucode resolves names at parse time.
function finish_ra(uci, iface, plan, pending, spent, unchecked, out) {
	// Logged directly rather than pushed into `notes`: only apply() ever logs
	// that array, so on both release paths — disconnect and delete_instance —
	// a timeout used to pass in complete silence, and a silent timeout is
	// indistinguishable from success. This is the one moment where the fix
	// can be known to have fallen back to the old behaviour, so it has to
	// reach the log wherever it happens.
	//
	// The line says what was DONE as well as what went wrong: "it timed out"
	// alone leaves the reader not knowing whether the clients were told at
	// all. They were, which is why the ten-minute wait is usually still
	// avoided even on this path.
	// The number reported is the one the CALLER waited, not the budget that
	// was intended. A probe capped at whole seconds can overshoot a sub-second
	// budget, and a log that rounds in its own favour is how a bound stops
	// meaning anything — the time here and the time the user sat through are
	// the same number by construction.
	for (let p in (pending || []))
		_common.log('routing: network ' + p.net + ': its IPv6 addressing did not ' +
			'settle within ' + (spent || 0) + 'ms (budget ' + ra_budget_ms() +
			'ms), advertised anyway — clients may take a few minutes to move. ' +
			'Raise BURROW_RA_SETTLE_MS if this router is simply slow.');
	// A ubus that does not answer is a different thing to tell the user than
	// one that answers "not yet": nothing is wrong with the addressing, the
	// question could not be put.
	for (let p in (unchecked || []))
		_common.log('routing: network ' + p.net + ': readiness could not be checked ' +
			'— the ubus probe did not answer within ' + (spent || 0) + 'ms, ' +
			'advertised anyway. Something is holding up ubus on this router.');
	let reload = run([ ODHCPD_INIT, 'reload' ]);
	// Whether odhcpd took it, for the caller that has to know (the removal):
	// the readiness wait above is best-effort, the reload is not.
	if (type(out) == 'object')
		out.reloaded = (reload.code == 0);
	// Stamped only when something was CLAIMED. The stamp exists for one
	// reader — the page saying "clients are moving to the tunnel address" —
	// and that line is only ever shown while IPv6 is active on the tunnel, so
	// after a pure release there is nothing it could say. Writing it anyway
	// would mean a disconnect edited the configuration for no reader at all.
	let claimed = false;
	for (let p in (plan || []))
		if (p.want)
			claimed = true;
	if (claimed && iface != null && uci.get('network', iface) != null)
		uci.set('network', iface, 'burrow_v6_ra_at', '' + time());
	return true;
}

// Make the clients of the networks in `plan` move now rather than at the next
// scheduled advertisement. Each entry is { net, want }: want=true after a
// claim (wait for the ULA to appear), false after a release (wait for it to
// go). `iface` is stamped with the moment the nudge went out, so the page can
// say the clients are moving over while that is still true.
function ra_refresh(uci, iface, plan, notes, out) {
	if (!length(plan))
		return false;
	// `notes` is accepted for the callers that still pass it; what this
	// function has to say goes to the log, because that is the only channel
	// every caller actually reads. See finish_ra.
	void_notes(notes);
	let groups = ula_groups(uci);
	let budget = ra_budget_ms();
	let deadline = ms_now() + budget;
	let pending = [], blind = [];
	for (let p in plan) {
		let want = v6_expect_prefix(groups, p.net);
		if (want == null)
			push(blind, p);
		else
			push(pending, { net: p.net, want: p.want, prefix: want });
	}

	// Nothing to watch for. Two different reasons, and only one is worth
	// waiting through:
	//
	//   * no usable ula_prefix at all — then there IS no ULA addressing, the
	//     clients were never going to get an address (reconcile_v6_lan says so
	//     separately), and a wait would be five seconds of sleep before
	//     announcing nothing;
	//   * a ULA that is not a /48 — the addressing exists but the hint is not
	//     in the fourth hextet, so the prefix cannot be named. Here the safe
	//     side is to wait the whole budget anyway: what is being guarded
	//     against is nudging odhcpd before netifd is done, and an unverifiable
	//     wait still gives netifd the time.
	//
	// Either way the log says readiness was not verified, because a wait that
	// proved nothing must not read as one that did.
	if (length(blind)) {
		let t0 = ms_now();
		if (groups != null)
			sleep(budget);
		void_notes(ms_now() - t0);
		let ula = uci.get('network', 'globals', 'ula_prefix') || '';
		for (let p in blind)
			_common.log('routing: network ' + p.net + ': could not work out which ' +
				'IPv6 prefix to expect (network.globals.ula_prefix is ' +
				(length(ula) ? ula : 'unset') + '), so readiness was not ' +
				'verified; advertised anyway');
	}

	let started = ms_now();
	while (length(pending)) {
		let still = [];
		for (let p in pending) {
			// Each probe gets what is left of the budget, rounded up to the
			// whole seconds `timeout` takes and never below one. Without this
			// the probe sits outside every clock check and one wedged ubus
			// call overruns the whole bound.
			let left = deadline - ms_now();
			let r = net_has_prefix(p.net, p.prefix,
				(left > 1000) ? int((left + 999) / 1000) : 1);
			// Unanswerable — no ubus, nothing that parses, or a probe that
			// never came back. Waiting cannot turn that into an answer, so
			// stop rather than spend the budget on identical failures, and
			// claim nothing about readiness.
			if (r.has == null)
				return finish_ra(uci, iface, plan, [], ms_now() - started,
					r.wedged ? [ p ] : [], out);
			// `want` is the direction: a claim waits for our prefix to
			// appear, a release for it to go. Testing only for presence makes
			// every release time out.
			if (r.has != p.want)
				push(still, p);
		}
		pending = still;
		// Against the clock before AND after the sleep.
		//
		// The SECOND check is what bounds the loop: without it there is no
		// deadline test on the path at all and a network that never settles
		// spins forever — a mutation that removes it does not fail the suite,
		// it hangs, and that hang is the proof.
		//
		// The FIRST check is deliberately not redundant, and a mutation run
		// found it survives, so it is worth saying why it stays. It only
		// stops the loop sleeping 250ms it has already run out of time for,
		// which is a quarter second nobody waits at the end of an apply. That
		// is below what any reasonable test can measure against a five-second
		// budget, so it is an equivalent mutant rather than a gap — not dead
		// code to delete on the grounds that nothing caught its removal.
		if (!length(pending) || ms_now() >= deadline)
			break;
		sleep(RA_POLL_MS);
		if (ms_now() >= deadline)
			break;
	}
	return finish_ra(uci, iface, plan, pending, ms_now() - started, [], out);
}

// Reconcile the ULA addressing this module writes onto the steered networks
// while IPv6 goes through the tunnel. Returns true on change.
//
// A provider hands the tunnel at most one IPv6 address (a /128, the same one
// for every client with some providers) and no delegable prefix, so LAN
// clients can only reach IPv6 behind NAT6 — which means they must not hold an ISP GUA at the same
// time, or Happy Eyeballs prefers it and IPv6 leaves through the WAN while the
// tunnel sits unused. `ip6class local` takes the prefix from the router's own
// ULA instead of the delegation and `delegate 0` stops the ISP prefix from
// reaching the network, so the client sees a ULA and nothing else.
//
// The addressing follows the MODE, not the gateway: re-addressing every client
// each time a rotation lands on a gateway without the bit would be churn for
// nothing, and a ULA with the v6 prohibit in force is simply an address that
// goes nowhere.
//
// These are sections the module does not own, so the previous values are
// recorded next to the stamp and put back on teardown — and an option whose
// value is no longer the one we wrote was changed by the user afterwards and
// is left exactly as it is.
// ── Which device a network sits on ───────────────────────────────────
// Everything below that touches a device — the sections claimed for the ULA
// addressing, the eligibility judgement and the neighbour-discovery opening —
// asks this, so it lives here, ahead of the first caller: ucode declares
// functions in order and does not hoist them.

// How many `@` hops to follow before giving up. The walk already terminates on
// its own — it records every interface it has stood on and refuses to enter
// one twice, so a self-reference or a cycle stops at the step that closes it,
// and an acyclic chain is bounded by the number of interface sections. This
// limit is the second, independent bound: it holds whatever the visited set
// does, so no edit to the cycle check can ever turn this walk into a spin. A
// device reached through more than a handful of references is not a
// configuration anyone wrote, so refusing it costs nothing.
const DEV_REF_DEPTH = 8;

// Phrase a failure found at `hop` so it reads after "network <net> ". When the
// failure is on the steered network itself the hop is invisible; further along
// the chain it has to be named, or the user is told about a problem with a
// network they did not configure and cannot see the link to.
function hop_note(hop, net, tail) {
	return (hop == net) ? tail
		: ('reaches its device through network ' + hop + ', which ' + tail);
}

// Follow `net`'s device to the end and report where it lands:
//   { device, nets, why }
// `device` is the L3 device name, or null when the chain cannot be resolved —
// `why` then says what stopped it. `nets` is every interface stood on, the
// steered one first.
//
// netifd accepts a device REFERENCE where a device name goes: `option device
// '@edge'` means "whatever L3 device interface `edge` ends up using", not a
// device literally called `@edge` (netifd device.c hands a leading `@` to
// device_alias_get(), and interface.c points that alias at the referenced
// interface's l3_dev when it comes up). Read literally, the reference named a
// device no other network appeared to share — so an alias pointing through an
// uplink was admitted — and the opening written for it said `iifname "@edge"`,
// which matches no packet: IPv6 was advertised on a network whose neighbour
// discovery could never work. `@` is the only such prefix in netifd; a name
// containing a dot is a VLAN device it creates on demand, and that IS a real
// device name.
//
// The reference may point at another reference, so this is a walk rather than
// a lookup, and the alias table is keyed by INTERFACE name — a `config device`
// section of that name is not one.
//
// `option type 'bridge'` is the pre-DSA spelling: the interface lists its
// MEMBERS in `ifname`, and netifd builds a bridge named after the interface
// over them. Binding to a member would match nothing useful — the members
// carry no address, and on a non-bridge interface two of them are not one
// device to bind to either.
function device_path(uci, net, data) {
	let runtime = {};
	if (type(data) == 'object')
		for (let ifc in (type(data.interface) == 'array' ? data.interface : []))
			if (type(ifc) == 'object' && ifc.up === true && type(ifc.interface) == 'string')
				runtime[ifc.interface] = (type(ifc.l3_device) == 'string') ? ifc.l3_device : '';
	let nets = [], seen = {}, hop = net;
	for (let depth = 0; depth < DEV_REF_DEPTH; depth++) {
		push(nets, hop);
		seen[hop] = true;
		// Netifd knows devices attached by wireless configuration, which never
		// appears in the network section. An up interface uses its actual L3
		// device; only a down or unanswered one falls back to configuration.
		if (runtime[hop] != null)
			return { device: runtime[hop], nets: nets };
		if (uci.get('network', hop, 'type') == 'bridge')
			return { device: 'br-' + hop, nets: nets };
		let d = uci.get('network', hop, 'device') || uci.get('network', hop, 'ifname');
		if (d == null || d == '')
			return { device: null, nets: nets,
				why: hop_note(hop, net, 'names no device to scope the opening to') };
		let parts = split(trim('' + d), /[ \t]+/);
		if (length(parts) != 1 || parts[0] == '')
			return { device: null, nets: nets,
				why: hop_note(hop, net, 'names no single device to scope the opening to') };
		let tok = parts[0];
		if (substr(tok, 0, 1) != '@')
			return { device: tok, nets: nets };
		let ref = substr(tok, 1);
		if (ref == '' || uci.get('network', ref) != 'interface')
			return { device: null, nets: nets,
				why: hop_note(hop, net, 'is bound to ' + tok +
					', which names no interface') };
		if (seen[ref])
			return { device: null, nets: nets,
				why: hop_note(hop, net, 'is bound to ' + tok +
					', a device reference that leads back round') };
		hop = ref;
	}
	return { device: null, nets: nets,
		why: hop_note(hop, net, 'is behind more than ' + DEV_REF_DEPTH +
			' device references') };
}

// The single L3 device the network sits on — the one an address lives on and
// the one a packet from a client arrives on. Null when the configuration does
// not name one unambiguously, in which case there is nothing to scope the
// opening to and the network is left alone entirely.
function net_device(uci, net) {
	return device_path(uci, net).device;
}

// The `dhcp` section serving a network, found by its `interface` option — it
// is usually named after the network, but it need not be. Null when the
// network has none.
function find_dhcp(uci, net) {
	let found = null;
	uci.foreach('dhcp', 'dhcp', function(sec) {
		if (sec.interface == net) {
			found = sec['.name'];
			return false;
		}
	});
	return found;
}

// The `config device` section of the bridge a network sits on, looked up by
// the device the network RESOLVES to: a `config device` section is named after
// the real device, so a network reaching it through `@edge` — or a pre-DSA
// bridge, whose section is named after the L3 device and not after the members
// in `ifname` — would otherwise find nothing and leave the bridge with the
// `ipv6 0` that stops the kernel accepting an address on it at all.
// Null when the network resolves to no device, or when that device has no
// section of its own — netifd leaves IPv6 enabled by default then, so there is
// nothing to switch on and nothing to say.
function find_device(uci, net) {
	let dev = net_device(uci, net);
	if (dev == null || dev == '')
		return null;
	let found = null;
	uci.foreach('network', 'device', function(sec) {
		if (sec.name == dev) {
			found = sec['.name'];
			return false;
		}
	});
	return found;
}

// Write `opts` onto a section this module does not own, recording whatever was
// there so it can be given back, and stamp it with the owning interface.
// Returns true on change.
function claim_section(uci, config, section, opts, iface) {
	let changed = false;
	let fresh = (uci.get(config, section, V6_MARK) != iface);
	for (let opt in opts) {
		let cur = uci.get(config, section, opt);
		if (fresh && cur != null && cur != '')
			uci.set(config, section, V6_SAVED + opt, cur);
		if (cur != opts[opt]) {
			uci.set(config, section, opt, opts[opt]);
			changed = true;
		}
	}
	if (fresh) {
		uci.set(config, section, V6_MARK, iface);
		changed = true;
	}
	return changed;
}

// Put a claimed section back the way it was found. An option whose value is no
// longer the one we wrote was changed by the user afterwards and is left
// exactly as it is — we only ever undo our own edit.
function release_section(uci, config, section, opts) {
	for (let opt in opts) {
		let saved = uci.get(config, section, V6_SAVED + opt);
		if (uci.get(config, section, opt) == opts[opt]) {
			if (saved != null && saved != '')
				uci.set(config, section, opt, saved);
			else
				uci.delete(config, section, opt);
		}
		if (saved != null)
			uci.delete(config, section, V6_SAVED + opt);
	}
	uci.delete(config, section, V6_MARK);
}

// Reconcile stamped firewall forwardings (into the instance zone) with the
// desired source-zone list. Returns true on change.
function reconcile_forwardings(uci, iface, dest_zone, want_srcs) {
	let changed = false;
	let have = [];
	uci.foreach('firewall', 'forwarding', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == 'forwarding' && sec.burrow_iface == iface)
			push(have, { section: sec['.name'], src: sec.src });
	});
	for (let f in have) {
		if (index(want_srcs, f.src) < 0) {
			uci.delete('firewall', f.section);
			changed = true;
		}
	}
	for (let src in want_srcs) {
		let present = false;
		for (let f in have)
			if (f.src == src)
				present = true;
		if (!present) {
			let sec = uci.add('firewall', 'forwarding');
			uci.set('firewall', sec, 'src', src);
			uci.set('firewall', sec, 'dest', dest_zone);
			uci.set('firewall', sec, MARK, '1');
			uci.set('firewall', sec, ROLE, 'forwarding');
			uci.set('firewall', sec, 'burrow_iface', iface);
			changed = true;
		}
	}
	return changed;
}

// The ICMPv6 types a client must be able to send TO the router for IPv6 to
// work on its network at all: router solicitation to ask for the prefix, and
// neighbour solicitation/advertisement so the router can resolve the client
// and actually deliver a packet to it.
//
// This is not theoretical. Measured on a live guest network: the zone's input
// chain allowed DHCP and DNS and then jumped to reject, so the client's
// neighbour advertisement never reached the router, the neighbour entry sat at
// FAILED, and every reply coming back through the tunnel was dropped on the
// last hop — with the tunnel round trip itself complete and conntrack already
// reversing the translation. A guest-style zone rejects what it does not name,
// and nobody names neighbour discovery.
//
// Kept to those three types and to the source zones of the steered networks:
// echo, MLD and everything else stay shut. fw4 evaluates traffic rules before
// the zone's input policy, so this is enough on a zone whose policy is REJECT
// and changes nothing on one that already accepts.
const ICMPV6_ND = [ 'router-solicitation', 'neighbour-solicitation',
	'neighbour-advertisement' ];

// True when `net` is a LAN-side network this instance may open neighbour
// discovery on. Disqualified two independent ways, so neither has to be right
// on its own: it does not run a router-side protocol, or it sits in the WAN
// firewall zone. Neighbour discovery belongs on the networks behind the
// router; an ACCEPT on the uplink zone faces the internet.
// The neighbour-discovery ACCEPT is bound to ONE DEVICE, not to a zone.
//
// It was written on a zone for four rounds, and a zone holds arbitrary
// networks, so admitting a network meant proving that nothing else in its zone
// was an uplink — a proof that was correct each time and complete none of
// them: a second masquerading zone, a default route in its own section, a
// WireGuard peer carrying `route_allowed_ips`. fw4 accepts `option device` on
// a `config rule` and renders it as an `iifname` match (verified on the
// router: `iifname "br-guest" icmpv6 type nd-router-solicit ... accept`,
// surviving reloads, with neighbour discovery still working), so the opening
// now covers exactly the steered network's own interface. What else shares the
// zone cannot reach it, and that entire class of hole is closed by
// construction rather than by a list that keeps needing another entry.
//
// The network itself still has to be judged — binding to a device does not
// help if the device IS the uplink — and that judgement stays positive:
// admitted on recognised evidence, refused otherwise.

// The one protocol that positively says "this router addresses this network
// itself". `none` is deliberately absent: it means the router does NOT
// configure the interface, which is absence of information, and an unmanaged
// uplink whose default route is installed at runtime looks exactly like it.
const LAN_PROTOS = [ 'static' ];

// True when `target` (with an optional separate `netmask`) is a default route.
// Both spellings netifd accepts are covered, and an ambiguous bare 0.0.0.0 or
// :: is read as a default — on this path, uncertainty resolves to "uplink".
function is_default_target(target, netmask) {
	let t = trim('' + (target || ''));
	if (t == '')
		return false;
	if (t == '0.0.0.0/0' || t == '::/0' || t == 'default')
		return true;
	if (t != '0.0.0.0' && t != '::')
		return false;
	let m = trim('' + (netmask || ''));
	return (m == '' || m == '0.0.0.0' || m == '0' || m == '::');
}

// True when the configuration declares a default route through `net`: inline
// on the interface, or in a `config route` / `route6` section naming it. The
// table is not consulted on purpose — a default route is a way out whichever
// table it lives in.
function has_default_route(uci, net) {
	let gw = uci.get('network', net, 'gateway');
	if (gw != null && gw != '')
		return true;
	let found = false;
	for (let t in [ 'route', 'route6' ])
		uci.foreach('network', t, function(sec) {
			if (sec.interface == net && is_default_target(sec.target, sec.netmask)) {
				found = true;
				return false;
			}
		});
	return found;
}

// EVERY firewall zone listing `net`, by section name. A network can be in more
// than one, and stopping at the first let a network that was also in the WAN
// zone pass as LAN-side on the strength of its other membership.
function zones_of(uci, net) {
	let out = [];
	uci.foreach('firewall', 'zone', function(sec) {
		for (let n in as_list(sec.network))
			if (n == net) {
				push(out, sec['.name']);
				return;
			}
	});
	return out;
}

// True when a zone is one this router sends traffic out through: it NATs, or
// it carries a conventional uplink name.
function zone_is_uplink(uci, zsec) {
	if (uci.get('firewall', zsec, 'masq') == '1' ||
	    uci.get('firewall', zsec, 'masq6') == '1')
		return true;
	let name = uci.get('firewall', zsec, 'name');
	return (name == 'wan' || name == 'wan6');
}

// Every logical network bound to `dev`, by section name.
function networks_on_device(uci, dev) {
	let out = [];
	uci.foreach('network', 'interface', function(sec) {
		if (net_device(uci, sec['.name']) == dev)
			push(out, sec['.name']);
	});
	return out;
}

// Why traffic could leave the router through this network, or null when it
// could not: it speaks a protocol that dials out, it declares a default route,
// or it sits in a zone this router NATs through. A phrase rather than a flag,
// so the user is told which of the three applied instead of a bare verdict.
function way_out_reason(uci, net) {
	let proto = uci.get('network', net, 'proto');
	if (proto == null || proto == '')
		return 'names no protocol, so there is nothing to tell from';
	if (index(LAN_PROTOS, '' + proto) < 0)
		return 'uses proto ' + proto + ', which is one a router goes out through';
	if (has_default_route(uci, net))
		return 'declares a default route of its own';
	for (let z in zones_of(uci, net))
		if (zone_is_uplink(uci, z))
			return 'is in ' + uci.get('firewall', z, 'name') + ', an uplink zone';
	return null;
}

function net_is_way_out(uci, net) {
	return way_out_reason(uci, net) != null;
}

// Why anything on this device is a way out, or null when nothing is.
//
// Scoping the opening to a device rather than a zone closed the question of
// what else is in the zone, but not of what else is on the device: a second
// logical network — an alias, a second subnet — can be bound to the same
// bridge and carry a gateway of its own, and a rule matching the device covers
// that network too. So the question is asked of the device, not of the one
// network being steered.
function device_way_out_reason(uci, dev) {
	let nets = networks_on_device(uci, dev);
	if (!length(nets))
		return 'is on device ' + dev + ', which no network declares';
	for (let n in nets) {
		let why = way_out_reason(uci, n);
		if (why != null)
			return 'shares device ' + dev + ' with network ' + n + ', which ' + why;
	}
	return null;
}

function device_is_lan_side(uci, dev) {
	return device_way_out_reason(uci, dev) == null;
}

// Why this instance may NOT give `net` IPv6, or null when it may: the network
// must not itself be a way out, must be in a firewall zone (one is needed to
// select the chain), must resolve to a single L3 device, and nothing else on
// that device may be a way out either.
function v6_decline_reason(uci, net) {
	let why = way_out_reason(uci, net);
	if (why != null)
		return why;
	if (!length(zones_of(uci, net)))
		return 'is in no firewall zone';
	let path = device_path(uci, net);
	// Every interface the chain stood on, judged as well: a reference must not
	// launder the uplink it points through. They all resolve to the same
	// device — a walk started half way along is a suffix of this one — so the
	// device check below would refuse them anyway; asking here names the hop
	// that is the way out and the reason it is one, which the co-tenant
	// wording cannot, and it still answers for a chain that then failed to
	// resolve, where there is no device left to ask about at all.
	//
	// It also settles whether the resolved NAME is the one netifd will use. A
	// reference resolves at runtime to the referenced interface's l3_dev,
	// which for a dialled protocol is a device invented then (`pppoe-wan`, not
	// the `dsl0` written in the config) — but every such hop is refused right
	// here, so the only chains that survive are ones whose every interface is
	// `proto static`, where the l3_dev is exactly the device the configuration
	// names. Only then is that name written into a rule.
	for (let hop in path.nets) {
		// `net` is the first of them and was cleared above.
		if (hop == net)
			continue;
		let hwhy = way_out_reason(uci, hop);
		if (hwhy != null)
			return 'reaches its device through network ' + hop + ', which ' + hwhy;
	}
	if (path.device == null)
		return path.why;
	// `net` itself is on this device and has already been cleared, so it
	// cannot be the one reported.
	return device_way_out_reason(uci, path.device);
}

function is_lan_side(uci, net) {
	return v6_decline_reason(uci, net) == null;
}

// Reconcile the stamped neighbour-discovery rules with the desired source-zone
// list. Returns true on change.
// `want` is a list of { src, device }: one rule per steered network, bound to
// that network's own interface.
function reconcile_icmpv6(uci, iface, want) {
	let changed = false;
	let have = [];
	uci.foreach('firewall', 'rule', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == 'icmpv6_nd' && sec.burrow_iface == iface)
			push(have, { section: sec['.name'], src: sec.src, device: sec.device });
	});
	for (let r in have) {
		let keep = false;
		for (let w in want)
			if (w.src == r.src && w.device == r.device)
				keep = true;
		if (!keep) {
			uci.delete('firewall', r.section);
			changed = true;
		}
	}
	for (let w in want) {
		let present = false;
		for (let r in have)
			if (r.src == w.src && r.device == w.device)
				present = true;
		if (present)
			continue;
		let sec = uci.add('firewall', 'rule');
		uci.set('firewall', sec, 'name', 'burrow IPv6 neighbour discovery');
		uci.set('firewall', sec, 'src', w.src);
		uci.set('firewall', sec, 'device', w.device);
		uci.set('firewall', sec, 'proto', 'icmp');
		uci.set('firewall', sec, 'family', 'ipv6');
		uci.set('firewall', sec, 'icmp_type', ICMPV6_ND);
		uci.set('firewall', sec, 'target', 'ACCEPT');
		uci.set('firewall', sec, MARK, '1');
		uci.set('firewall', sec, ROLE, 'icmpv6_nd');
		uci.set('firewall', sec, 'burrow_iface', iface);
		changed = true;
	}
	return changed;
}

// ── DNS of steered WireGuard networks ────────────────────────────────
//
// A client that asks the router makes dnsmasq's upstream query the router's
// own traffic, which follows the main table rather than the network's steering
// rule. Redirect the client's new DNS flow instead. The destination is changed
// in prerouting, before the routing decision, so the subsequent policy lookup
// still sees the steered ingress device and sends it into the instance's table.
// This is an include inside table inet fw4, not an extension of table inet
// burrow: the latter's load gate and invariants belong to process tunnels.
// dstnat + 5 puts this base chain after every redirect fw4 renders, including
// one added after this include. A flow already DNATed by the user is NATed once
// and does not reach this chain, whether its destination became remote or the
// router itself. The same ordering protects a user's redirect from the IPv6
// refusal below.
// NAT base chains see new flows only. The input chain therefore refuses an
// older router-bound flow that has neither been DNATed nor marked when its
// first packet passed the guard. A user's DNAT to the router, or a new flow
// their earlier rule handled without changing its destination, stays accepted.
const STEER_DNS_CT_MARK = '0x00004000';
const STEER_DNS_STATE = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const STEER_DNS_DIR = STEER_DNS_STATE + '/steer-dns';

function steer_dns_path(iface) {
	return STEER_DNS_DIR + '/' + iface + '.nft';
}

// The first resolver of one family, canonicalized and validated before it is
// written into nft syntax. Null when the provider supplied none usable.
function steer_dns_server(list, bytes) {
	if (type(list) != 'array' || !length(list) || type(list[0]) != 'string')
		return null;
	let a = iptoarr(list[0]);
	return (type(a) == 'array' && length(a) == bytes) ? arrtoip(a) : null;
}

function steer_dns_lines(uci, s, notes) {
	let dns4 = steer_dns_server(s.dns_servers != null ? s.dns_servers.v4 : null, 4);
	let dns6 = steer_dns_server(s.dns_servers != null ? s.dns_servers.v6 : null, 16);
	let out = { nat: [], input: [] };
	// No resolver at all is not a reason to interfere with either family.
	if (dns4 == null && dns6 == null)
		return out;
	let tunnel6 = dns6 != null && s.ipv6_mode == 'auto' && iface_ipv6_capable(uci, s.interface);
	let data = netifd_dump();
	for (let net in (s.source_networks || [])) {
		let path = device_path(uci, net, data);
		let dev = path.device;
		if (dev == null || !_common.validate_device(dev)) {
			push(notes, 'network ' + net + ' has no single usable device; its DNS redirect was not installed' +
				(path.why ? ' (' + path.why + ')' : ''));
			continue;
		}
		if (dns4 != null)
			push(out.nat, 'iifname "' + dev + '" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 ' +
				'dnat ip to ' + dns4);
		if (tunnel6) {
			// A router's link-local destination selects a link-local source,
			// which cannot be routed to the remote resolver. Refuse only this
			// local-destination case before our DNAT; earlier user DNAT still wins.
			push(out.nat, 'iifname "' + dev + '" meta nfproto ipv6 ip6 saddr fe80::/10 fib daddr type local ' +
				'meta l4proto { tcp, udp } th dport 53 reject with icmpx type admin-prohibited');
			push(out.nat, 'iifname "' + dev + '" meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 ' +
				'dnat ip6 to ' + dns6);
		} else
			// Only the router's own addresses: DNS to another IPv6 resolver is
			// ordinary routed traffic and follows the instance's IPv6 policy.
			push(out.nat, 'iifname "' + dev + '" meta nfproto ipv6 fib daddr type local ' +
				'meta l4proto { tcp, udp } th dport 53 reject with icmpx type admin-prohibited');
		push(out.input, 'iifname "' + dev + '" meta l4proto { tcp, udp } th dport 53 ct status dnat accept');
		push(out.input, 'iifname "' + dev + '" meta l4proto { tcp, udp } th dport 53 ct mark & ' +
			STEER_DNS_CT_MARK + ' == ' + STEER_DNS_CT_MARK + ' accept');
		push(out.input, 'iifname "' + dev + '" meta l4proto { tcp, udp } th dport 53 ct state new ' +
			'ct mark set ct mark | ' + STEER_DNS_CT_MARK + ' accept');
		push(out.input, 'iifname "' + dev + '" tcp dport 53 reject with tcp reset');
		push(out.input, 'iifname "' + dev + '" udp dport 53 reject with icmpx type admin-prohibited');
	}
	return out;
}

function steer_dns_payload(iface, lines) {
	if (!length(lines.nat) || _common.validate_interface(iface) == null)
		return null;
	return 'chain burrow_steer_dns_' + iface + ' {\n' +
		'\ttype nat hook prerouting priority dstnat + 5; policy accept;\n' +
		join('', map(lines.nat, (l) => '\t' + l + '\n')) + '}\n' +
		'chain burrow_steer_dns_in_' + iface + ' {\n' +
		'\ttype filter hook input priority filter - 5; policy accept;\n' +
		join('', map(lines.input, (l) => '\t' + l + '\n')) + '}\n';
}

function ensure_steer_dns_dir() {
	for (let path in [ STEER_DNS_STATE, STEER_DNS_DIR ]) {
		let st = stat(path);
		if (st == null && !mkdir(path, 0o700))
			return false;
		st = stat(path);
		if (st == null || st.type != 'directory')
			return false;
	}
	return true;
}

function drop_steer_dns_payload(iface, notes) {
	let path = steer_dns_path(iface);
	if (lstat(path) != null && !unlink(path)) {
		push(notes, 'could not remove the old DNS redirect payload ' + path + '; it is no longer included by fw4');
		return false;
	}
	// Empty only when no other instance owns a payload here.
	rmdir(STEER_DNS_DIR);
	return true;
}

// Reconcile one instance's include and payload. A failed update leaves both
// the previous complete payload and its include in place; a failed first write
// creates no include pointing at an absent file. The reload debt is recorded
// before either the payload or its include is changed. Returns
// { changed, failed }: preparation failure is explicit and never means quiet.
function reconcile_steer_dns(uci, s, on, notes) {
	let iface = s.interface;
	let path = steer_dns_path(iface);
	let have = [];
	uci.foreach('firewall', 'include', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == 'steer_dns' && sec.burrow_iface == iface)
			push(have, sec['.name']);
	});

	let want = null;
	if (on && s.vpn_dns && s.vpn_dns != 'off')
		want = steer_dns_payload(iface, steer_dns_lines(uci, s, notes));
	let changed = false, failed = false, write_failed = false, owed = false, debt_failed = false;
	let prepare = function() {
		if (owed)
			return true;
		if (debt_failed)
			return false;
		if (!owe_firewall()) {
			push(notes, 'could not record the firewall reload owed for the DNS redirect; its update was not published');
			debt_failed = true;
			failed = true;
			return false;
		}
		owed = true;
		return true;
	};
	if (want != null && readfile(path) !== want) {
		if (!prepare())
			return { changed: false, failed: true };
		if (!ensure_steer_dns_dir() || !_common.atomic_write(path, want, 0o600)) {
			push(notes, 'could not write the DNS redirect payload ' + path +
				'; the previous complete payload, if any, was kept');
			write_failed = true;
			failed = true;
		} else {
			changed = true;
		}
	}

	if (want != null && !write_failed) {
		let opts = { path: path, type: 'nftables', position: 'table-append' };
		let kept = false;
		for (let sec in have) {
			if (kept) {
				if (!prepare())
					return { changed: changed, failed: true };
				uci.delete('firewall', sec);
				changed = true;
				continue;
			}
			kept = true;
			for (let opt in opts)
				if (uci.get('firewall', sec, opt) != opts[opt]) {
					if (!prepare())
						return { changed: changed, failed: true };
					uci.set('firewall', sec, opt, opts[opt]);
					changed = true;
				}
		}
		if (!kept) {
			if (!prepare())
				return { changed: changed, failed: true };
			let sec = uci.add('firewall', 'include');
			for (let opt in opts)
				uci.set('firewall', sec, opt, opts[opt]);
			uci.set('firewall', sec, MARK, '1');
			uci.set('firewall', sec, ROLE, 'steer_dns');
			uci.set('firewall', sec, 'burrow_iface', iface);
			changed = true;
		}
		return { changed: changed, failed: failed };
	}

	// A failed update keeps the old include with the old complete payload.
	// An actual withdrawal removes the include even if unlinking the now
	// unreachable payload fails; the next pass or package removal retries it.
	if (write_failed)
		return { changed: changed, failed: true };
	for (let sec in have) {
		if (!prepare())
			return { changed: changed, failed: true };
		uci.delete('firewall', sec);
		changed = true;
	}
	drop_steer_dns_payload(iface, notes);
	return { changed: changed, failed: failed };
}

// Every generated payload, including one whose include disappeared by hand.
// The directory is dedicated to these files and root-only. False leaves the
// removal failed and retryable rather than silently discarding the remainder.
function drop_all_steer_dns_payloads() {
	if (lstat(STEER_DNS_DIR) == null)
		return true;
	let files = lsdir(STEER_DNS_DIR);
	if (files == null)
		return false;
	let ok = true;
	for (let f in files)
		if (!unlink(STEER_DNS_DIR + '/' + f))
			ok = false;
	return rmdir(STEER_DNS_DIR) && ok;
}

// ── Detection (read-only) ────────────────────────────────────────────

// Classify the routing situation (read-only). `runtime` enables external-
// command checks. Modes: 'manual'  — unstamped user routes/rules reference
//                    the interface or its table, or a table is set without
//                    steering: never touch;
//        'auto'    — route everything (auto_routing);
//        'steered' — route the configured source networks via the instance
//                    table;
//        'none'    — tunnel only, no managed routing.
function detect(uci, s, runtime) {
	let iface = s.interface;
	let zone = find_zone_of(uci, iface);
	let peer = find_peer(uci, iface);
	let steering = length(s.source_networks || []) > 0;
	// With steering active, extra user routes INSIDE the instance's table are
	// legitimate companions (e.g. a media→LAN route); only routes referencing
	// the interface itself signal a hand-built scheme. Without steering, a
	// table reference is the manual-mode signal it always was.
	let user_routes = count_user_routes(uci, iface, steering ? '' : s.routing_table);
	// A bare routing_table is NOT manual on its own — only actual user routes or
	// rules (referencing the interface, or living in the instance's table when
	// not steering) are. A hand-built policy scheme always has such routes, so
	// this still detects it; but merely naming a table no longer collapses the
	// panel into the hands-off view, so the table can be used for steered mode.
	let manual = user_routes > 0;
	let auto_mode = !manual && !!s.auto_routing;

	let wanmtu = runtime ? wan_l3_mtu(uci) : null;
	return {
		mode: manual ? 'manual' : (s.auto_routing ? 'auto' : (steering ? 'steered' : 'none')),
		zone: zone ? zone.name : null,
		zone_managed: zone ? zone.managed : false,
		user_routes: user_routes,
		source_networks: s.source_networks || [],
		route_allowed_ips: peer ? (uci.get('network', peer, 'route_allowed_ips') == '1') : false,
		// This instance's own kill switch and IPv6 block. In automatic mode an
		// unstamped one counts too: it is the one this instance's next
		// enforcement takes over.
		killswitch: find_managed(uci, 'rule', 'killswitch', iface) != null ||
			(auto_mode && length(unowned_rules(uci, 'killswitch')) > 0) ||
			length(find_managed_rules(uci, 'rule', 'steer_ks', iface)) > 0,
		ipv6_block: find_managed(uci, 'rule', 'ipv6block', iface) != null ||
			(auto_mode && length(unowned_rules(uci, 'ipv6block')) > 0) ||
			length(find_managed_rules(uci, 'rule6', 'steer_v6', iface)) > 0,
		ipv6_mode: s.ipv6_mode || 'block',
		// Whether the gateway on the interface right now forwards IPv6, and
		// whether the lookup rule that uses it is actually installed.
		ipv6_gateway: iface_ipv6_capable(uci, iface),
		ipv6_tunnel: length(find_managed_rules(uci, 'rule6', 'steer_v6_lookup', iface)) > 0,
		wan_zone: find_wan_zone(uci),
		lan_zone: find_lan_zone(uci),
		networks: available_networks(uci),
		ipv6_wan: runtime ? wan_has_ipv6() : null,
		wan_mtu: wanmtu,
		recommended_mtu: recommend_mtu(wanmtu)
	};
}

// ── Enforcement ──────────────────────────────────────────────────────

// Missing `enabled` (test fixtures) counts as on, like enforce().
function is_active(s) {
	return (s.enabled == null) ? true : !!s.enabled;
}

// Whether instance `s`, in automatic mode, wants the rule of `role`. 'auto'
// IPv6 is treated as 'block' here: routing everything through the tunnel
// leaves no per-network rule to hang an adaptive lookup on.
function auto_wants(s, role) {
	return (role == 'killswitch') ? !!s.killswitch : ((s.ipv6_mode || 'block') != 'off');
}

// Whether instance `s`, enforced now, owns the rule of `role`: it is on, its
// routing is effectively automatic — not merely `auto_routing` set, since a
// user route of its own makes it manual (see detect) — and it wants the
// rule. The one test both the enforcement and the takeover of rules nobody
// owns decide by. `det` is the instance's detect() result when the caller has
// it.
function owns_auto_rule(uci, s, role, det) {
	if (!is_active(s) || !auto_wants(s, role))
		return false;
	return (det || detect(uci, s, false)).mode == 'auto';
}

// The interfaces of the configured instances, or null when the configuration
// does not show the instance being enforced (`iface`). Deleting another
// instance's rule on the grounds that nobody owns it is only safe against the
// configuration that instance itself was loaded from: "the instance list could
// not be read" and "no instance has this interface" must never be the same
// answer.
function configured_instances(uci, iface) {
	let out = {}, seen = false;
	for (let n in _common.list_instances(uci)) {
		let o = _common.load_settings(uci, n);
		if (!o.interface)
			continue;
		out[o.interface] = o;
		if (o.interface == iface)
			seen = true;
	}
	return seen ? out : null;
}

// Reconcile instance `iface`'s kill switch or IPv6 leak block (`role`) and
// the rules of that role nobody owns.
//
//   - Its own rule (burrow_iface = iface) exists exactly while it wants one.
//   - An unstamped rule from before the stamp is taken over in place by an
//     instance that wants one and has none: stamped, not replaced, so there is
//     no moment without it.
//   - Unstamped rules no configured instance would take over, and stamped
//     rules of an interface no instance has any more, are removed — what the
//     global rule's enforcement by any instance used to do. Never when the
//     configuration could not be read (configured_instances).
//
// Other instances' rules are left alone: each instance has its own, so a
// steered instance no longer removes the kill switch of an automatic one.
function reconcile_auto_rule(uci, iface, role, want, det, notes) {
	let changed = false;
	let own = find_managed(uci, 'rule', role, iface);
	let loose = unowned_rules(uci, role);
	if (want && !own && length(loose)) {
		own = shift(loose);
		uci.set('firewall', own, 'burrow_iface', iface);
		changed = true;
	}
	if (want && !own) {
		if (det.lan_zone && det.wan_zone) {
			let r = uci.add('firewall', 'rule');
			if (role == 'killswitch') {
				uci.set('firewall', r, 'name', 'burrow kill switch');
			} else {
				uci.set('firewall', r, 'name', 'burrow IPv6 leak block');
				uci.set('firewall', r, 'family', 'ipv6');
			}
			uci.set('firewall', r, 'src', det.lan_zone);
			uci.set('firewall', r, 'dest', det.wan_zone);
			uci.set('firewall', r, 'proto', 'all');
			uci.set('firewall', r, 'target', 'REJECT');
			uci.set('firewall', r, MARK, '1');
			uci.set('firewall', r, ROLE, role);
			uci.set('firewall', r, 'burrow_iface', iface);
			changed = true;
		} else {
			push(notes, (role == 'killswitch') ?
				'could not determine the LAN/WAN zones; kill switch not installed' :
				'could not determine the LAN/WAN zones; IPv6 block not installed');
		}
	} else if (!want && own) {
		uci.delete('firewall', own);
		changed = true;
	}

	let live = configured_instances(uci, iface);
	if (live == null)
		return changed;
	// Would another configured instance take an unstamped rule over?
	let heir = false;
	for (let other, o in live)
		if (other != iface && owns_auto_rule(uci, o, role))
			heir = true;
	let gone = [];
	if (!heir)
		gone = loose;
	uci.foreach('firewall', 'rule', function(sec) {
		if (sec[MARK] == '1' && sec[ROLE] == role && sec.burrow_iface != null && sec.burrow_iface != '' &&
		    live[sec.burrow_iface] == null)
			push(gone, sec['.name']);
	});
	for (let r in gone) {
		uci.delete('firewall', r);
		changed = true;
	}
	return changed;
}

// True when the instance is SET UP for steering: the detected mode is
// 'steered' and it has the routing table steering needs. Says nothing about
// the instance being switched on, which is why nothing that WRITES an object
// may key off it on its own: an artifact created on this condition outlives
// an explicit Disable, and the v6 prohibit doing exactly that is what broke a
// LAN's IPv6 (see reconcile_ipv6_rules). It survives only to tell a user who
// selected steered mode without a routing table why nothing happened.
function steering_configured(s, mode) {
	return (mode == 'steered') &&
		(s.routing_table != null && s.routing_table != '');
}

// True when this instance is steering right now: set up for it and on.
function is_steering(uci, s, mode) {
	return steering_configured(s, mode) && is_active(s);
}

// Whether instance `s` gives IPv6 to its steered networks at all: it is on and
// steering as configured, the user asked for auto, and there really is a
// WireGuard interface for the clients to reach — all of this serves clients
// reaching that tunnel, and with no tunnel there is nothing to reach. `mode`
// is the DETECTED mode, not just the options: an instance with auto_routing
// on, or one whose routing the user has taken over by hand, steers nothing
// however its source_network list reads.
//
// The tunnel is judged by its `proto`, which is what makes the section a
// WireGuard interface and is written by both places that create one. Asking
// instead whether a section of that name EXISTS answered a different
// question, and answered it with a trace of our own previous run: step 1
// stamps the interface with the routing mark, and where that stamp brings a
// bare section into being the next reconcile reads it back as proof of a
// tunnel and configures a ULA, a router advertisement and an opening for an
// interface that is not there. A self-confirming condition cannot be placed
// safely — moving the sampling before the stamp, and a later reordering,
// each reintroduced it from the other side — so it is not a question of
// when to ask any more. The same weakness also admitted a leftover static
// interface, or a `config device`, that happened to carry the name.
//
// The other places that ask about a section by presence alone — the `d.net`
// guard and the claim loop below, both meaning "this steered network is still
// a network" — cannot be fooled the same way: everything they go on to read
// is an OPTION, and way_out_reason refuses a section with no `proto` before
// any of it is used. Tightening them to the section type changes no reachable
// outcome, which is the only reason they are left as they are.
function v6_configures(uci, s, mode) {
	return s.ipv6_mode == 'auto' && is_steering(uci, s, mode) &&
		_tunnel.is_tunnel_net(uci, s.interface, uci.get('network', s.interface, 'proto'));
}

// ...and whether it would configure IPv6 on THIS network: the same test, plus
// the network being one of its own and being eligible for the opening.
//
// This is the only place those conditions live. enforce() builds the list of
// networks to configure from it and the successor search below asks it of a
// candidate heir, so an heir passes exactly the test an owner passed. It used
// to pass a weaker one — on, auto, steering — and nothing about eligibility,
// so a network that had just become ineligible was not given back but handed
// to a peer that would have refused to configure it itself, with the stamp
// claiming that peer was looking after it. The addressing and the
// announcement stayed up on a network whose opening had gone: the
// half-configured state the decide-before-writing order exists to prevent,
// re-entering through inheritance. Two copies of these conditions is how that
// happened, so there is one.
function v6_wants_net(uci, s, net, mode) {
	return v6_configures(uci, s, mode) &&
		index(s.source_networks || [], net) >= 0 &&
		v6_decline_reason(uci, net) == null;
}

// The interface of another instance that would configure `net` itself — or
// null. Nothing stops two instances from listing the same source network and
// the stamp records a single owner, so releasing ours has to check whether
// anyone else is still standing on it, and whether it still may.
function v6_lan_successor(uci, net, iface) {
	let found = null;
	for (let n in _common.list_instances(uci)) {
		let o = _common.load_settings(uci, n);
		if (o.interface == iface)
			continue;
		if (v6_wants_net(uci, o, net, detect(uci, o, false).mode)) {
			found = o.interface;
			break;
		}
	}
	return found;
}

function reconcile_v6_lan(uci, iface, want_nets, notes) {
	let cn = false, cd = false;
	// Networks whose ANNOUNCEMENT changed on this run, so their clients can be
	// told now instead of at the next scheduled advertisement (see
	// ra_refresh). Keyed on the dhcp section rather than on the network's
	// addressing, deliberately: odhcpd is what gets nudged, so a network with
	// no dhcp section to announce through is a nudge for nobody, and every
	// network that does announce has that section claimed or released in the
	// same run as its prefix.
	//
	// A hand-over to another instance is NOT one of these: the addressing and
	// the announcement both stay exactly as they are, only the record of who
	// owns them moves, and re-advertising would be noise.
	let touched = [], seen = {};
	let touch = function(net) {
		if (net == null || seen[net])
			return;
		seen[net] = true;
		push(touched, net);
	};

	// Sections this instance currently holds, in both config files.
	let have = [];
	uci.foreach('network', 'interface', function(sec) {
		if (sec[V6_MARK] == iface)
			push(have, sec['.name']);
	});
	let have_dhcp = [];
	uci.foreach('dhcp', 'dhcp', function(sec) {
		if (sec[V6_MARK] == iface)
			push(have_dhcp, { section: sec['.name'], net: sec.interface });
	});
	let have_dev = [];
	uci.foreach('network', 'device', function(sec) {
		if (sec[V6_MARK] == iface)
			push(have_dev, { section: sec['.name'], name: sec.name });
	});

	// Someone else still steering a network keeps its addressing: hand the
	// record over rather than restore it, or disabling one instance would
	// re-address the clients of another that is very much still running. The
	// saved values travel with the stamp, so the survivor gives back the
	// user's original configuration when it lets go.
	for (let net in have) {
		if (index(want_nets, net) >= 0)
			continue;
		let heir = v6_lan_successor(uci, net, iface);
		if (heir)
			uci.set('network', net, V6_MARK, heir);
		else
			release_section(uci, 'network', net, v6_lan_opts(net));
		cn = true;
	}
	for (let d in have_dhcp) {
		// Held only while this instance still steers that network AND the
		// network section it serves still exists: the prefix is allocated
		// there, so an announcement outliving it promises an address nothing
		// can hand out, and the stamp left behind would mean nobody ever gives
		// the user's own settings back. A section that can no longer be
		// addressed is released outright rather than handed on — no instance
		// could do anything with it either.
		let addressable = (d.net != null) && (uci.get('network', d.net) != null);
		if (addressable && index(want_nets, d.net) >= 0)
			continue;
		let heir = addressable ? v6_lan_successor(uci, d.net, iface) : null;
		if (heir) {
			uci.set('dhcp', d.section, V6_MARK, heir);
		} else {
			release_section(uci, 'dhcp', d.section, V6_DHCP_OPTS);
			touch(d.net);
		}
		cd = true;
	}

	// Same rule for the device section, asked of EVERY network on the device.
	// This is the one section here not keyed by a network — a `config device`
	// records none of its own — so it had to be matched back by asking which
	// network sat on the device, and that was answered with the first one
	// found. A bridge carries as many logical networks as the user puts on it
	// and no instance steers most of them, so the first was routinely the
	// wrong one to ask about: the hand-over looked for an instance still
	// steering a network nobody steers, found none, and gave the bridge back
	// under the clients of an instance that was still running. Turning one
	// instance off stopped IPv6 on another the user never touched.
	//
	// Both questions are therefore asked of the whole list: the section stays
	// while ANY network on it is one this instance still steers, and goes to
	// the first co-tenant that has a successor rather than to the first
	// co-tenant there is. An empty list is a device no network declares any
	// more — nothing to hand on, so it is released.
	for (let dv in have_dev) {
		let nets = (dv.name != null) ? networks_on_device(uci, dv.name) : [];
		let mine = false;
		for (let n in nets)
			if (index(want_nets, n) >= 0)
				mine = true;
		if (mine)
			continue;
		let heir = null;
		for (let n in nets) {
			heir = v6_lan_successor(uci, n, iface);
			if (heir != null)
				break;
		}
		if (heir)
			uci.set('network', dv.section, V6_MARK, heir);
		else
			release_section(uci, 'network', dv.section, V6_DEV_OPTS);
		cn = true;
	}

	for (let net in want_nets) {
		if (uci.get('network', net) == null)
			continue;                 // a steered network that no longer exists
		// Another instance got here first: the addressing it wrote is the same
		// as ours, so leave its record alone rather than overwrite the values
		// it has to give back.
		let owner = uci.get('network', net, V6_MARK);
		if (owner == null || owner == iface)
			if (claim_section(uci, 'network', net, v6_lan_opts(net), iface))
				cn = true;

		// Let the kernel accept an address on the bridge in the first place.
		// Judged on its own stamp for the same reason as the dhcp section
		// below; absent, there is nothing to do.
		let dv = find_device(uci, net);
		if (dv != null) {
			let vowner = uci.get('network', dv, V6_MARK);
			if (vowner == null || vowner == iface)
				if (claim_section(uci, 'network', dv, V6_DEV_OPTS, iface))
					cn = true;
		}

		// The announcement that turns that prefix into an address on a client.
		// Judged on its OWN stamp, deliberately not on the network section's:
		// the two are separate objects the user can add and remove separately,
		// so a dhcp section created after the other instance sharing this
		// network last ran would otherwise never be claimed by anyone.
		let d = find_dhcp(uci, net);
		if (d == null) {
			// Nothing to announce through, and fabricating a dhcp section is
			// not an option: one governs IPv4 as well, so inventing it could
			// start handing out v4 leases on a network the user deliberately
			// left without a server. Say so instead of doing nothing quietly.
			push(notes, 'network ' + net + ' has no dhcp section; IPv6 cannot be ' +
				'announced to its clients');
			continue;
		}
		let downer = uci.get('dhcp', d, V6_MARK);
		if (downer != null && downer != iface)
			continue;
		if (claim_section(uci, 'dhcp', d, V6_DHCP_OPTS, iface)) {
			cd = true;
			touch(net);
		}
	}

	// ip6class 'local' draws the prefix from the router's own ULA. Without one
	// there is nothing to allocate, so the clients get no address however the
	// announcement is configured — the silent no-op this whole path exists to
	// avoid.
	if (length(want_nets) &&
	    (uci.get('network', 'globals', 'ula_prefix') || '') == '')
		push(notes, 'the router has no ULA prefix (network.globals.ula_prefix); ' +
			'steered clients cannot be given an IPv6 address');

	let plan = [];
	for (let net in touched)
		push(plan, { net: net, want: index(want_nets, net) >= 0 });
	return { network: cn, dhcp: cd, ra: plan };
}

// Redo ONLY the IPv6 rule decision for one instance, against whatever gateway
// sits on the interface right now. Rotation writes the peer itself and never
// runs the full enforcement, so without this a rotation from a bit-16 gateway
// onto one without the bit would leave the lookup rule pointing into a table
// whose ::/0 route goes nowhere — a black hole for every steered client, and
// the other way round IPv6 would stay blocked on a gateway that does forward
// it. Never commits: the caller owns the transaction.
function reconcile_ipv6(uci, s) {
	let mode = detect(uci, s, false).mode;
	return reconcile_ipv6_rules(uci, s, s.interface,
		is_steering(uci, s, mode), s.routing_table, s.source_networks);
}

// Whether IPv6 currently goes through the tunnel for this instance and, when
// it does not, why — for the status card, which has to be able to say "the
// gateway has no IPv6" rather than leave the user guessing. `mode` is the
// detected routing mode; pass null to have it detected here. `connected` is
// the runtime view: the rules can be installed and perfectly correct while the
// tunnel is down, and nothing is going through it then, so a caller that knows
// passes false and the card stops claiming otherwise. Callers with no runtime
// view (enforce, rotation) leave it out and get the configuration's answer.
function ipv6_state(uci, s, mode, connected) {
	let m = (mode != null) ? mode : detect(uci, s, false).mode;
	let capable = iface_ipv6_capable(uci, s.interface);
	let out = { mode: s.ipv6_mode || 'block', gateway_ipv6: capable,
		active: false, reason: null,
		// What the instance asked for, and whether that ask currently binds
		// server selection. They differ in a hop mode without IPv6 or a non-'auto'
		// mode, where the option is kept but cannot apply — reporting only one
		// of the two would either hide the setting or overstate it.
		require_ipv6: (s.require_ipv6 ? true : false),
		require_ipv6_active: _common.require_ipv6_active(s),
		// Which of the ways the requirement can go unmet this was, so the page
		// can word it for what actually happened instead of guessing. Only
		// meaningful with the reason below; null when nothing was recorded.
		required_cause: null,
		// True for a few minutes after this module asked odhcpd for a fresh
		// advertisement, and only while IPv6 really is on the tunnel. The page
		// says the clients are moving over exactly while that is the case: the
		// whole reported defect was a page claiming IPv6 was active while four
		// of five clients were still on their old address, and a permanent
		// line saying so would be furniture on a card that was cut from 748px
		// to 248 for good reason.
		clients_settling: false };
	if (out.mode == 'off')
		out.reason = 'mode_off';
	else if (out.mode == 'block')
		out.reason = 'mode_block';
	else if (s.enabled != null && !s.enabled)
		out.reason = 'disabled';
	else if (m == 'auto')
		out.reason = 'auto_routing';
	else if (!is_steering(uci, s, m))
		out.reason = 'not_steered';
	else if (!capable)
		// Under an active requirement the backend never connects to a gateway
		// without the bit, so "this gateway does not forward IPv6" cannot be
		// the explanation — it would describe a server that is not there. The
		// true one is that no eligible gateway was reachable and the tunnel
		// was taken down for it. The click path says this in the apply error;
		// this is what a page RELOAD has to say, which is the only thing the
		// user sees if they come back later.
		if (_common.require_ipv6_active(s)) {
			out.reason = 'ipv6_required_unavailable';
			out.required_cause = _common.iface_ipv6_unmet(uci, s.interface);
		} else {
			out.reason = 'gateway_no_ipv6';
		}
	else if (connected === false)
		out.reason = 'tunnel_down';
	else
		out.active = true;
	if (out.active) {
		let at = int(uci.get('network', s.interface, 'burrow_v6_ra_at') || '0');
		out.clients_settling = (at > 0) && ((time() - at) < RA_SETTLE_WINDOW);
	}
	return out;
}

// Reconcile all stamped objects with the settings (peer route_allowed_ips,
// steering/prohibit rules, local bypass routes, per-instance firewall zone,
// forwardings, kill-switch rule, IPv6 leak-block rule, IPv6 client addressing
// and its router advertisement, DNS override and steered DNS include). Creates objects only in
// automatic mode; removes ONLY stamped objects when their toggle (or automatic
// mode itself) is off. Never commits — the caller owns the transaction.
// Returns { changed_network, changed_firewall, changed_dhcp, notes }.
// ── The floor of a process instance's table (G4) ─────────────────────────

// A blackhole default route, IPv4 and IPv6, at metric 4096 in the routing
// table of process instance `iface`, as netifd route/route6 sections on the
// loopback interface, stamped as the package's with role `floor`. The
// tunnel's own default route sits above it; when that one is gone, what is
// steered into the table is dropped here instead of reaching main. `on`
// false (or no table) takes it back. Returns true when anything changed.
function reconcile_floor(uci, iface, table, on) {
	let want = (on && type(table) == 'string' && table != '') ? table : null;
	let changed = false;
	let have = {};
	for (let t in [ 'route', 'route6' ])
		uci.foreach('network', t, function(sec) {
			if (sec[MARK] != '1' || sec[ROLE] != 'floor' || sec.burrow_iface != iface)
				return;
			let target = (t == 'route') ? '0.0.0.0/0' : '::/0';
			if (want != null && have[t] == null && sec.table == want && sec.target == target &&
			    sec.type == 'blackhole' && sec.interface == 'loopback' && sec.metric == '4096') {
				have[t] = sec['.name'];
				return;
			}
			uci.delete('network', sec['.name']);
			changed = true;
		});
	if (want == null)
		return changed;
	for (let t in [ 'route', 'route6' ]) {
		if (have[t] != null)
			continue;
		let sec = uci.add('network', t);
		uci.set('network', sec, 'interface', 'loopback');
		uci.set('network', sec, 'type', 'blackhole');
		uci.set('network', sec, 'target', (t == 'route') ? '0.0.0.0/0' : '::/0');
		uci.set('network', sec, 'table', want);
		uci.set('network', sec, 'metric', '4096');
		uci.set('network', sec, MARK, '1');
		uci.set('network', sec, ROLE, 'floor');
		uci.set('network', sec, 'burrow_iface', iface);
		changed = true;
	}
	return changed;
}

// The DNS override for `s` when its routing is managed: its resolvers in
// order, or [].
function dns_list(s, managed) {
	return (managed && s.vpn_dns && s.vpn_dns != 'off' && type(s.dns_servers) == 'object')
		? [ ...(s.dns_servers.v4 || []), ...(s.dns_servers.v6 || []) ] : [];
}

// Whether the interface's configuration carries the DNS override enforce()
// would write for `s` — read from its stamp, so from what was committed, not
// from any record of what should have been.
function dns_in_force(uci, s) {
	let det = detect(uci, s, false);
	let active = is_active(s);
	let managed = ((det.mode == 'auto') && active) || (steering_configured(s, det.mode) && active);
	// None on a process tunnel's interface (enforce, step 5).
	let want = _tunnel.is_process(uci, s.name) ? '' : join(' ', dns_list(s, managed));
	let stamped = uci.get('network', s.interface, MARK + '_dns');
	return (want == '') ? (stamped == null || stamped == '') : stamped == want;
}

// Whether the IPv4 network `addr`/`len` lies wholly in private address
// space (RFC 1918: 10/8, 172.16/12, 192.168/16). The shared space of
// carrier-grade NAT (100.64/10) is not private here: it is the provider's.
const PRIVATE4 = [ [ 0x0a000000, 8 ], [ 0xac100000, 12 ], [ 0xc0a80000, 16 ] ];
function private4(addr, len) {
	let ip = ip4_to_int(addr);
	if (ip == null || type(len) != 'int' || len < 0 || len > 32)
		return false;
	for (let p in PRIVATE4) {
		let mask = (0xffffffff << (32 - p[1])) & 0xffffffff;
		if (len >= p[1] && (ip & mask) == p[0])
			return true;
	}
	return false;
}

// The widest network that counts as local: anything wider is the internet's
// space, whatever it is routed through.
const LOCAL_MIN_LEN = 8;

// What forward_locals needs of the kernel, from `ip -4 route show table
// main`, `ip -6 route show table main` and the main table's routes of each
// pinned protocol, `by_proto` ({ static, boot, kernel }, each as `ip -4
// route show table main proto X` prints it): { pins, uplinks }. ip leaves
// the protocol asked for out of what it prints, so the kernel's routes are
// told by the query they came from and marked `proto kernel` here, as an
// unfiltered listing shows them (local_subnets_from reads that mark).
function forward_kernel_from(v4, v6, by_proto) {
	let uplinks = {};
	for (let line in [ ...(v4 || []), ...(v6 || []) ]) {
		if (!match(line, /^default( |$)/))
			continue;
		let m = match(line, / dev ([^ ]+)/);
		if (m && _common.validate_device(m[1]))
			uplinks[m[1]] = true;
	}
	let pins = [];
	by_proto = (type(by_proto) == 'object') ? by_proto : {};
	for (let proto in [ 'static', 'boot', 'kernel' ])
		for (let line in ((type(by_proto[proto]) == 'array') ? by_proto[proto] : [])) {
			line = rtrim(line);
			if (proto == 'kernel' && !match(line, / proto kernel( |$)/))
				line += ' proto kernel';
			push(pins, line);
		}
	return { pins: pins, uplinks: uplinks };
}

// forward_kernel_from, read from the kernel, with the Ethernet test of
// sysfs (type 1, ARPHRD_ETHER). `extra` names more uplink devices (the
// engines' bound devices).
function forward_kernel(extra) {
	let lines = function(fam, more) {
		let r = run_ip([ fam, 'route', 'show', 'table', 'main', ...(more || []) ]);
		return (r.code == 0) ? split(trim(r.stdout || ''), '\n') : [];
	};
	let by_proto = {};
	for (let proto in [ 'static', 'boot', 'kernel' ])
		by_proto[proto] = lines('-4', [ 'proto', proto ]);
	let k = forward_kernel_from(lines('-4'), lines('-6'), by_proto);
	for (let d in (extra || []))
		if (_common.validate_device(d))
			k.uplinks[d] = true;
	k.ether = (dev) => trim(readfile(NET_SYSFS + dev + '/type') || '') == '1';
	return k;
}

// The local networks a network protected by a process tunnel may forward to
// and from (burrow.guards protect_local4), as a list of { dev, net }: the
// router's own LAN-side networks, each with the device it is reached
// through. Read from what a WireGuard instance's table routes locally
// (local_subnets_from, with the same skips: burrow's own tunnels and their
// address space), and bounded, since a route is not a reason to call
// address space local (a second VPN client's 0.0.0.0/1, a provider's range
// through a split tunnel):
//   - never wider than /8;
//   - on an uplink (a device a default route of the main table leaves
//     through, k.uplinks, or an engine's bound or envelope device), only its
//     own link network (connected), on an Ethernet link (k.ether), and only
//     in private address space: the modem's management network on the WAN
//     port is local, a provider's public or shared (100.64/10) access
//     segment is not (one in private space cannot be told from the modem's,
//     nor from an upstream router's LAN, and counts as local);
//   - the connected network of an interface of a LAN-side zone (a firewall
//     zone that is no uplink zone) as it is: the owner's LAN, a WireGuard
//     server's own network (wg0), a public block on the LAN;
//   - anything else (a route through a gateway on the LAN, a network of an
//     interface in no zone or in an uplink zone) only in private address
//     space;
//   - never a peer's allowed_ips: of a user's WireGuard, its own network
//     only.
// `data` is netifd's dump (null: netifd has not answered, and nothing is
// local); `k` is what forward_kernel() read: { pins, uplinks, ether }.
// The networks a user's WireGuard peer routes (its allowed_ips), by the
// interface they are routed through: { iface: { target: true } }. The
// interface is the peer section's `interface` option or, as OpenWrt and
// LuCI write it, the one its type names (wireguard_<iface>). Targets as
// local_subnets_from normalises them (the network's own address).
function peer_targets(uci) {
	let out = {};
	uci.foreach('network', null, function(sec) {
		let t = sec['.type'];
		if (type(t) != 'string' || index(t, 'wireguard_') != 0)
			return;
		let iface = (type(sec.interface) == 'string' && sec.interface != '') ? sec.interface : substr(t, 10);
		let ips = sec.allowed_ips;
		if (type(ips) != 'array')
			ips = (ips != null) ? [ ips ] : [];
		for (let a in ips) {
			let m = match('' + a, /^([0-9.]+)(\/([0-9]+))?$/);
			let ip = m ? ip4_to_int(m[1]) : null;
			let len = m ? ((m[3] != null) ? int(m[3]) : 32) : null;
			if (ip == null || len < 0 || len > 32)
				continue;
			let mask = (len == 0) ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff);
			out[iface] = out[iface] || {};
			out[iface][sprintf('%s/%d', int_to_ip4(ip & mask), len)] = true;
		}
	});
	return out;
}

function forward_locals(uci, data, k) {
	if (type(data) != 'object')
		return [];
	// A peer's allowed_ips are the peer's networks, not the router's: never
	// local, whichever way they come in (the peer section, or the routes
	// netifd puts in the main table for them with route_allowed_ips).
	let peers = peer_targets(uci);
	k = k || {};
	let uplinks = (type(k.uplinks) == 'object') ? k.uplinks : {};
	let ether = (type(k.ether) == 'function') ? k.ether : () => false;
	let skip = {};
	for (let n in _common.list_instances(uci))
		skip[_common.load_settings(uci, n).interface] = true;
	let dev_of = {};
	for (let ifc in ((type(data.interface) == 'array') ? data.interface : []))
		if (type(ifc) == 'object' && type(ifc.interface) == 'string' && type(ifc.l3_device) == 'string')
			dev_of[ifc.interface] = ifc.l3_device;
	let lan_side = {};
	let is_lan_side = function(iface) {
		if (type(iface) != 'string')
			return false;
		if (lan_side[iface] == null) {
			let zs = zones_of(uci, iface);
			lan_side[iface] = length(zs) > 0 && !length(filter(zs, (z) => zone_is_uplink(uci, z)));
		}
		return lan_side[iface];
	};
	let out = [];
	for (let l in local_subnets_from(uci, skip, tunnel_networks(), data, k.pins || [])) {
		let dev = (l.dev != null) ? l.dev : dev_of[l.iface];
		if (type(dev) != 'string' || !_common.validate_device(dev) || l.peer === true ||
		    (peers[l.iface] && peers[l.iface][l.target]))
			continue;
		let m = match(l.target, /^([0-9.]+)\/([0-9]+)$/);
		if (!m || int(m[2]) < LOCAL_MIN_LEN)
			continue;
		let priv = private4(m[1], int(m[2]));
		// Connected is a link network: only an address's own, never a route
		// through a gateway.
		if (uplinks[dev]) {
			if (!(l.connected === true && ether(dev) === true && priv))
				continue;
		} else if (!priv && !(l.connected === true && is_lan_side(l.iface))) {
			continue;
		}
		let e = { dev: dev, net: l.target, iface: l.iface };
		if (l.gateway != null)
			e.gateway = l.gateway;
		push(out, e);
	}
	return out;
}

// The local destinations instance `s` routes around its tunnel (the bypass
// routes of its table), as local_subnets gives them ({ target, iface,
// gateway? }): a WireGuard instance's from local_subnets; a process
// tunnel's from forward_locals, so that its table routes no more and no
// less than its guard lets through (a route the guard refuses would only
// blackhole what the tunnel should carry). Null for a process tunnel while
// netifd does not answer: nothing can be said, and nothing is changed.
// `k`: what forward_kernel() read, read here when not given.
function instance_locals(uci, s, k, data) {
	let skip = {};
	for (let n in _common.list_instances(uci))
		skip[_common.load_settings(uci, n).interface] = true;
	if (!_tunnel.is_process(uci, s.name))
		return local_subnets(uci, skip, tunnel_networks());
	if (data == null)
		data = netifd_dump();
	if (type(data) != 'object')
		return null;
	let out = [];
	for (let l in forward_locals(uci, data, k || forward_kernel()))
		push(out, (l.gateway != null) ? { target: l.net, iface: l.iface, gateway: l.gateway }
			: { target: l.net, iface: l.iface });
	return out;
}

// Keeps a steered instance's bypass routes (enforce, step 1c) in step with
// its local destinations as they are now: a network that came up after
// Connect gets its route, one that went loses it. Writes to `uci` only, and
// only the instance's own stamped routes; true when something changed (the
// caller commits and has netifd load it). An instance that is not steering
// now is enforce's to release.
function follow_local_routes(uci, s, k, data) {
	let det = detect(uci, s, false);
	if (!(steering_configured(s, det.mode) && is_active(s)))
		return false;
	let locals = instance_locals(uci, s, k, data);
	if (locals == null)
		return false;
	return reconcile_local_routes(uci, s.interface, s.routing_table || '', locals);
}

function enforce(uci, s) {
	let notes = [];
	let cn = false, cf = false, cd = false;
	let iface = s.interface;
	let det = detect(uci, s, false);
	// A disabled instance releases EVERY managed object it put on the steered
	// networks: an explicit Disable means "give me normal networking back",
	// and the next apply recreates them. That includes the IPv6 prohibit,
	// because it includes the IPv6 addressing — the two are one decision, and
	// letting them follow different triggers is what left a LAN refusing its
	// own IPv6 after a Disable (see reconcile_ipv6_rules).
	let active = is_active(s);
	let auto = (det.mode == 'auto') && active;
	// Steering right now: set up for it and switched on. Everything written
	// below keys off this one flag; `steer_ready` only picks the note.
	let steer_ready = steering_configured(s, det.mode);
	let steer = steer_ready && active;
	if ((det.mode == 'steered') && active && !steer_ready)
		push(notes, 'steering needs a routing table; set one for this instance');
	let managed = auto || steer;
	let peer = find_peer(uci, iface);

	// 0. Which of the steered networks may be given IPv6 at all. Decided here,
	//    before anything is written, because the addressing, the announcement
	//    and the neighbour-discovery opening are one thing: a client that is
	//    handed a ULA and told this router is its default gateway, on a network
	//    whose neighbour discovery was then declined, has an address it cannot
	//    use and no way to tell. Configuring first and declining afterwards
	//    produced exactly that. The list feeds both reconcilers, so the three
	//    move together or not at all.
	//
	//    It is also why this comes before step 1 rather than after: v6_wants_net
	//    asks whether the tunnel's own interface section exists, and step 1
	//    stamps that section, creating it as a side effect — asked afterwards
	//    the answer would always be yes.
	let v6_nets = [], nd_want = [];
	for (let net in (s.source_networks || [])) {
		if (!v6_wants_net(uci, s, net, det.mode)) {
			// Only the network's own reason is worth reporting. The rest of
			// the test is the user's own settings for this instance, which
			// they can already see; a `block`-mode instance saying why each of
			// its networks would have been declined is noise.
			let why = v6_configures(uci, s, det.mode) ? v6_decline_reason(uci, net) : null;
			if (why != null)
				push(notes, 'network ' + net + ' ' + why + '; IPv6 was not ' +
					'configured on it');
			continue;
		}
		push(v6_nets, net);
		// Any of its zones will do to select the chain — the device match is
		// what scopes the rule.
		let src = uci.get('firewall', zones_of(uci, net)[0], 'name');
		let dev = net_device(uci, net);
		let present = false;
		for (let w in nd_want)
			if (w.src == src && w.device == dev)
				present = true;
		if (!present)
			push(nd_want, { src: src, device: dev });
	}

	// 1. Routes via the tunnel (netifd routes for allowed_ips; they land in the
	//    instance's ip4table when a routing table is set). Stamped on the
	//    interface so a user-set route_allowed_ips is never removed.
	if (managed) {
		// Stamp the interface even before the first peer exists — write_relay
		// propagates the stamp to route_allowed_ips when it creates the peer.
		if (uci.get('network', iface, MARK + '_routing') != '1') {
			uci.set('network', iface, MARK + '_routing', '1');
			cn = true;
		}
		if (peer && uci.get('network', peer, 'route_allowed_ips') != '1') {
			uci.set('network', peer, 'route_allowed_ips', '1');
			cn = true;
		}
	} else if (uci.get('network', iface, MARK + '_routing') == '1') {
		if (peer)
			uci.delete('network', peer, 'route_allowed_ips');
		uci.delete('network', iface, MARK + '_routing');
		cn = true;
		if (det.mode == 'manual')
			push(notes, 'manual routing detected; automatic default route removed');
	}

	// 1b. Steering rules: per source network, a lookup rule into the instance
	//     table, plus prohibit rules that act as kill switch (IPv4, only with
	//     the option) and IPv6 stop (unless ipv6_mode is 'off'). Prohibit
	//     sits between the lookup and the main table, so it only fires when
	//     the tunnel's table cannot serve the traffic.
	//
	//     IPv6 is not symmetric with IPv4 by default: whether it may be routed
	//     at all depends on the gateway, so the lookup half is decided per
	//     gateway in reconcile_ipv6_rules — which is also the only piece
	//     rotation and apply have to redo when they move the peer. Both halves
	//     are given the live steering flag, the same one the v6 addressing
	//     follows, so a Disable releases the guard and the addressing together
	//     or not at all.
	let steer_nets = steer ? s.source_networks : [];
	let table = s.routing_table;
	if (steer) {
		if (!ensure_rt_table(table))
			push(notes, 'could not register routing table ' + table + ' in ' + RT_TABLES);
	} else {
		drop_rt_table(s.routing_table);
	}
	// The interface's own tables in the same commit as the rules that name
	// them. netifd takes a table change of an interface as a reload of its IP
	// settings, not a restart: one reload moves the tunnel's routes and the
	// rules together, and an Apply that ends before its connect, or a
	// catch-up that has none, cannot leave them apart. An interface without
	// a table has not been connected yet; its first connect writes it.
	// Not on a process tunnel's interface: its tunnel's route is not
	// netifd's but the core's (burrow.tun ensure, into the table it reads
	// from ip4table), and the interface's table is written with its tunnel
	// (burrow.process put_iface_options), which brings the rules along
	// (align_steer_tables). Until then a moved rule looks into the new
	// table, where only the instance's floor is: cut off, never the WAN.
	if (steer && table && !_tunnel.is_process(uci, s.name))
		for (let k in [ 'ip4table', 'ip6table' ]) {
			let cur = uci.get('network', iface, k);
			if (cur != null && cur != table) {
				uci.set('network', iface, k, table);
				cn = true;
			}
		}
	if (reconcile_rules(uci, 'rule', 'steer_lookup', iface, steer_nets, function(net) {
		return { 'in': net, lookup: table, priority: '20000' };
	}))
		cn = true;
	if (reconcile_rules(uci, 'rule', 'steer_ks', iface, (steer && s.killswitch) ? steer_nets : [], function(net) {
		return { 'in': net, action: 'prohibit', priority: '21000' };
	}))
		cn = true;
	if (reconcile_ipv6_rules(uci, s, iface, steer, table, s.source_networks))
		cn = true;
	// The ULA addressing on the eligible networks, and the router advertisement
	// that carries it to the clients.
	let v6lan = reconcile_v6_lan(uci, iface, v6_nets, notes);
	if (v6lan.network)
		cn = true;
	if (v6lan.dhcp)
		cd = true;
	let v6ra = v6lan.ra;

	// 1c. Bypass routes for local subnets, so the steered default does not
	//     swallow LAN↔VLAN or LAN↔local-tunnel traffic. The burrow
	//     instances' own interfaces are excluded, and so is the address space
	//     their registrations put on them, wherever it shows up.
	//     A process tunnel's table routes exactly what its guard lets the
	//     protected networks reach (instance_locals); while netifd does not
	//     answer, what is there is left as it is.
	let locals = steer ? instance_locals(uci, s) : [];
	if (locals != null && reconcile_local_routes(uci, iface, table || '', locals))
		cn = true;

	// 2. Firewall zone (named after the interface, one per instance) and
	//    forwardings into it from the source zones: the LAN zone in auto mode,
	//    the zones holding the steered networks in steered mode. Sources
	//    already covered by an unstamped user forwarding are skipped.
	if (managed) {
		if (!det.zone) {
			let clash = false;
			uci.foreach('firewall', 'zone', function(sec) {
				if (sec.name == iface) {
					clash = true;
					return false;
				}
			});
			if (clash) {
				push(notes, 'a firewall zone named ' + iface + ' already exists; add the interface to a zone manually');
			} else {
				let z = uci.add('firewall', 'zone');
				uci.set('firewall', z, 'name', iface);
				uci.set('firewall', z, 'input', 'REJECT');
				uci.set('firewall', z, 'output', 'ACCEPT');
				uci.set('firewall', z, 'forward', 'REJECT');
				uci.set('firewall', z, 'masq', '1');
				uci.set('firewall', z, 'mtu_fix', '1');
				uci.set('firewall', z, 'network', [ iface ]);
				uci.set('firewall', z, MARK, '1');
				uci.set('firewall', z, ROLE, 'zone');
				uci.set('firewall', z, 'burrow_iface', iface);
				cf = true;
				det.zone = iface;
			}
		}
		// NAT6 on our own zone, for the ULA the steered networks get under
		// ipv6_mode=auto: the tunnel's address is a single /128 (with some
		// providers shared by every client), so masquerading is the only way a
		// LAN client can use it. Set unconditionally — it is inert while nothing routes IPv6 into
		// the zone, and doing it here rather than at creation also repairs a
		// zone stamped by a version that predates it.
		let ourzone = find_managed(uci, 'zone', 'zone', iface);
		if (ourzone && uci.get('firewall', ourzone, 'masq6') != '1') {
			uci.set('firewall', ourzone, 'masq6', '1');
			cf = true;
		}
		if (det.zone) {
			let want_srcs = [];
			if (auto) {
				if (det.lan_zone)
					push(want_srcs, det.lan_zone);
				else
					push(notes, 'could not determine the LAN zone; add a forwarding to the VPN zone manually');
			} else {
				for (let net in steer_nets) {
					let z = find_zone_of(uci, net);
					if (!z)
						push(notes, 'network ' + net + ' is in no firewall zone; add a forwarding to the VPN zone manually');
					else if (index(want_srcs, z.name) < 0)
						push(want_srcs, z.name);
				}
			}
			let filtered = [];
			for (let src in want_srcs) {
				let covered = false;
				uci.foreach('firewall', 'forwarding', function(sec) {
					if (sec[MARK] != '1' && sec.dest == det.zone && sec.src == src) {
						covered = true;
						return false;
					}
				});
				if (!covered)
					push(filtered, src);
			}
			if (reconcile_forwardings(uci, iface, det.zone, filtered))
				cf = true;
		}
	} else {
		if (reconcile_forwardings(uci, iface, det.zone || '', []))
			cf = true;
		let z = find_managed(uci, 'zone', 'zone', iface);
		if (z) {
			uci.delete('firewall', z);
			cf = true;
		}
	}

	// 2b. Neighbour discovery for the steered networks, without which a client
	//     on them cannot be reached at all (see ICMPV6_ND).
	//
	//     Deliberately outside the managed-zone branch above, and not filtered
	//     against user rules. Releasing an ACCEPT must never depend on the
	//     rest of the managed routing still being in one piece: an instance
	//     whose interface had been taken out of its zone used to skip the
	//     whole branch, so switching the mode to 'block' left the opening
	//     installed while the user believed IPv6 was shut. Same reasoning as
	//     the v6 prohibit, which also does not key off `managed`.
	//
	//     `nd_want` was decided in step 0 alongside the addressing, so that a
	//     network cannot end up with one and not the other.
	if (reconcile_icmpv6(uci, iface, nd_want))
		cf = true;

	// 3. Kill switch: this instance's own REJECT rule LAN->WAN. fw4 evaluates
	//    traffic rules before zone forwardings, so the user's forwardings stay
	//    untouched.
	if (reconcile_auto_rule(uci, iface, 'killswitch', owns_auto_rule(uci, s, 'killswitch', det), det, notes))
		cf = true;

	// 4. IPv6 leak block: same shape, family ipv6 only ('auto' counts as
	//    'block', see auto_wants).
	if (reconcile_auto_rule(uci, iface, 'ipv6block', owns_auto_rule(uci, s, 'ipv6block', det), det, notes))
		cf = true;

	// 5. DNS override on the interface (stamped, netifd-managed lifecycle). The
	// stamp records the addresses, not just the variant id, so a change of
	// resolvers under the same id — or another provider's variant of the same
	// name — re-applies instead of being skipped as "already set".
	//
	// Never on a process tunnel's interface: its networks' DNS goes to the
	// resolver through the tunnel by the guard table (burrow.guards), and
	// netifd's resolvers would become the router's own. One left from before
	// (an instance that was WireGuard's) is taken off. Its table gets its
	// floor instead, while it steers; any other instance's floor (one
	// that was a process tunnel's) is taken back.
	let process = _tunnel.is_process(uci, s.name);
	// A process tunnel has its own DNS guards in table inet burrow; this
	// include is only for a WireGuard instance actively steering networks.
	let steer_dns = reconcile_steer_dns(uci, s, steer && !process, notes);
	let steer_dns_changed = steer_dns.changed;
	if (steer_dns_changed)
		cf = true;
	if (reconcile_floor(uci, iface, s.routing_table, process && steer))
		cn = true;
	let dns = process ? [] : dns_list(s, managed);
	let stamped = uci.get('network', iface, MARK + '_dns');
	if (length(dns)) {
		let want = join(' ', dns);
		if (stamped != want) {
			uci.set('network', iface, 'dns', dns);
			uci.set('network', iface, MARK + '_dns', want);
			cn = true;
		}
	} else if (stamped != null && stamped != '') {
		uci.delete('network', iface, 'dns');
		uci.delete('network', iface, MARK + '_dns');
		cn = true;
	}

	return { changed_network: cn, changed_firewall: cf, changed_dhcp: cd,
		steer_dns_changed: steer_dns_changed, steer_dns_failed: steer_dns.failed,
		// Which networks' clients have to be moved, and in which direction.
		// The caller runs it after the reloads, because the advertisement
		// has to describe addressing netifd has already put in place.
		v6_ra: v6ra, notes: notes };
}

// Re-read the peer capability and runtime network devices after the initial
// enforcement. Apply, rotation and the interface-event pass use this without
// rerunning unrelated routing changes. The caller commits firewall and pays
// the reload debt recorded by the reconciler.
function refresh_steer_dns(uci, s) {
	let notes = [];
	let det = detect(uci, s, false);
	let on = steering_configured(s, det.mode) && is_active(s) && !_tunnel.is_process(uci, s.name);
	let dns = reconcile_steer_dns(uci, s, on, notes);
	return { changed_firewall: dns.changed, failed: dns.failed, notes: notes };
}

// ── Removal ────────────────────────────────────────────────────────────
//
// Take back everything the package wrote into the router's configuration, for
// a real removal (the prerm, through burrow-uplink --uninstall). Ownership is
// the stamp and nothing else — the same test every enforcement above makes —
// so what the user made by hand stays byte for byte: a rule, a zone, a route
// or an interface of their own, a tunlink they set, a table they registered.
//
//   firewall   every stamped section, whatever its role: the zone, the
//              forwardings into it, the kill switch, the IPv6 leak block, the
//              neighbour-discovery opening and the steered DNS include. The kill switch and the block
//              written before the instance stamp existed carry no interface
//              and go the same way — the stamp is what says whose they are.
//   network    every stamped rule, rule6 and route (steering lookups and
//              prohibits, the bypass routes, the endpoint guards); the
//              WireGuard interfaces the package made (vpn_type 'burrow', as
//              delete_instance judges it) with their peers, keys included —
//              a key must not outlive the package, any more than the secret
//              store the postrm takes; and on an interface that stays, the
//              options written on it: the routing stamp with the peer's
//              route_allowed_ips it brought, the DNS override (a `dns` the
//              user changed since is theirs and stays), and the ULA addressing
//              claimed on it.
//   dhcp       the router-advertisement options claimed on the user's
//              networks, put back as they were found (release_section).
//   rt_tables  every line the package registered.
//   underlay   the endpoint guards and the tunlinks it wrote
//              (burrow.underlay uninstall_cleanup).
//
// The claimed sections are released, not handed on: there is no other
// instance to succeed them once the package is gone, and the saved values
// next to the stamp are the user's own configuration, back exactly as it was.
//
// Everything is collected first and deleted after: a deletion during a foreach
// hides the section that follows it from the walk, and a commit of deletions
// leaves a cursor's iteration state unreliable (commit_routing starts a fresh
// one for that reason). Nothing is committed here — the caller owns the
// transaction (burrow.apply uninstall): it checks each commit, has the daemons
// load the result, and fails the removal on anything they refuse.
//
// Returns { changed_network, changed_firewall, changed_dhcp, rt_tables,
// v6_ra, notes, removed }: the change flags say which config has to be
// committed and which daemon reloaded; v6_ra is the ra_refresh plan for the
// networks whose announcement was given back.
function uninstall(uci) {
	let out = { changed_network: false, changed_firewall: false, changed_dhcp: false,
		rt_tables: false, steer_dns_failed: false, v6_ra: [], notes: [],
		removed: { interfaces: [], peers: 0, network: 0, firewall: 0, dhcp: 0 } };

	// The underlay's own: the endpoint guards and the pins it wrote, on every
	// interface, the package's included.
	if (require('burrow.underlay').uninstall_cleanup(uci))
		out.changed_network = true;

	let ifaces = [], peers = [], stamped = [], claimed = [], strip = [];
	uci.foreach('network', null, function(sec) {
		let t = sec['.type'];
		if (t == 'interface') {
			if (sec.vpn_type == 'burrow') {
				push(ifaces, sec['.name']);
				return;
			}
			// A section that stays: the options this package wrote on it go.
			let opts = [];
			if (sec[MARK + '_routing'] == '1')
				push(opts, MARK + '_routing');
			if (sec[MARK + '_dns'] != null)
				push(opts, MARK + '_dns');
			if (length(opts))
				push(strip, { section: sec['.name'], opts: opts,
					peer: (index(opts, MARK + '_routing') >= 0) ? find_peer(uci, sec['.name']) : null,
					dns: uci.get('network', sec['.name'], 'dns'), stamp: sec[MARK + '_dns'] });
			if (sec[V6_MARK] != null)
				push(claimed, { section: sec['.name'], net: sec['.name'] });
			return;
		}
		if (t == 'device') {
			if (sec[V6_MARK] != null)
				push(claimed, { section: sec['.name'], device: true });
			return;
		}
		if (_tunnel.is_section_type(t))
			return;
		if (sec[MARK] == '1')
			push(stamped, sec['.name']);
	});
	// The peers of the interfaces that go. Resolved apart from the walk
	// above: a peer section can be listed before its interface. A peer that
	// carries the core's own stamps but names no interface any more is an
	// orphan of this package and goes too.
	uci.foreach('network', null, function(sec) {
		let t = sec['.type'];
		if (!_tunnel.is_section_type(t))
			return;
		if (index(ifaces, sec.interface) >= 0 || sec.burrow_gateway != null || sec.burrow_entry != null)
			push(peers, sec['.name']);
	});
	for (let p in peers)
		uci.delete('network', p);
	for (let i in ifaces)
		uci.delete('network', i);
	for (let s in stamped)
		uci.delete('network', s);
	for (let st in strip) {
		for (let o in st.opts)
			uci.delete('network', st.section, o);
		// route_allowed_ips went onto the peer along with the routing stamp;
		// it goes with it, as the enforcement's own teardown takes it.
		if (st.peer != null && uci.get('network', st.peer, 'route_allowed_ips') != null)
			uci.delete('network', st.peer, 'route_allowed_ips');
		// The resolvers are the user's if they changed them since; the stamp
		// records what was written, so the comparison is exact.
		if (st.stamp != null && join(' ', as_list(st.dns)) == st.stamp)
			uci.delete('network', st.section, 'dns');
	}
	// The ULA addressing on the steered networks and the IPv6 switched on for
	// it on their bridge.
	for (let c in claimed) {
		if (c.device)
			release_section(uci, 'network', c.section, V6_DEV_OPTS);
		else
			release_section(uci, 'network', c.section, v6_lan_opts(c.net));
	}
	let held_dhcp = [];
	uci.foreach('dhcp', 'dhcp', function(sec) {
		if (sec[V6_MARK] != null)
			push(held_dhcp, { section: sec['.name'], net: sec.interface });
	});
	for (let d in held_dhcp) {
		release_section(uci, 'dhcp', d.section, V6_DHCP_OPTS);
		// The clients of that network are told now rather than at the next
		// scheduled advertisement (ra_refresh, run by the caller after the
		// reloads), exactly as a release on a disconnect does.
		if (d.net != null && uci.get('network', d.net) != null)
			push(out.v6_ra, { net: d.net, want: false });
	}
	if (length(peers) || length(ifaces) || length(stamped) || length(strip) || length(claimed))
		out.changed_network = true;
	if (length(held_dhcp))
		out.changed_dhcp = true;

	let fw = [];
	uci.foreach('firewall', null, function(sec) {
		if (sec[MARK] == '1')
			push(fw, sec['.name']);
	});
	for (let s in fw)
		uci.delete('firewall', s);
	out.changed_firewall = length(fw) > 0;
	out.steer_dns_failed = !drop_all_steer_dns_payloads();

	out.rt_tables = drop_all_rt_tables();
	out.removed = { interfaces: ifaces, peers: length(peers), network: length(stamped),
		firewall: length(fw), dhcp: length(held_dhcp) };
	return out;
}

// ── Claim admission (process tunnels) ────────────────────────────────────

// BURROW_TEST_ROOT relocates /sys for the offline suite, as it does for the
// netifd protocol handler; nothing on a router sets it.
const SYS_ROOT = getenv('BURROW_TEST_ROOT') || '';

// The modem protocols whose data path is a network interface of the modem
// (the rest, 3g and the other serial PPP protocols, dial PPP over the tty:
// their only data device is the PPP device netifd reports while they are up).
const MODEM_ETHERNET_PROTOS = [ 'qmi', 'mbim', 'ncm', 'directip', 'modemmanager' ];

// The names in `dir`/net, sorted; empty when there are none.
function net_names(dir) {
	return sort(filter(lsdir(dir + '/net') || [], (n) => substr(n, 0, 1) != '.'));
}

// The net/ names of the USB interfaces under `dir`: all of them, or (first)
// only those of the first interface, in name order, that has any.
function nets_under(dir, first) {
	let out = [];
	for (let e in sort(lsdir(dir) || [])) {
		let n = net_names(dir + '/' + e);
		if (!length(n))
			continue;
		for (let x in n)
			if (index(out, x) < 0)
				push(out, x);
		if (first)
			break;
	}
	return out;
}

function parent_dir(p) {
	return replace(p, /\/[^\/]+$/, '');
}

// The data interfaces of the modem behind network `net` (protocol `proto`,
// control device `path`), found the way that protocol's OpenWrt handler
// finds them:
//
//   qmi, mbim  /sys/class/usbmisc/<name>/device/net
//   ncm        `ifname` when set; else, by the control device, ttyACM* ->
//              the first interface beside the tty's with a net/, other
//              tty* -> the same one level further up, anything else ->
//              usbmisc, as qmi
//   directip   every net/ of the interfaces beside the tty's interface
//   modemmanager the net/ of the interfaces under its sysfs device path
//
// <name> is the base name of the control device. qmi, ncm and directip
// follow its symlinks first, as their handlers' `readlink -f` does, so an
// alias (/dev/modem, /dev/serial/by-id/...) names the same modem; mbim's
// handler takes the name as written, and so does this.
//
// Returns null for a protocol that has no such interface (serial PPP), else
// the names, empty when sysfs does not resolve them.
function modem_netdevs(uci, net, proto, path) {
	if (index(MODEM_ETHERNET_PROTOS, proto) < 0)
		return null;
	if (proto == 'modemmanager') {
		if (!match(path, /^\/sys\/devices\/[^.]/) || index(path, '/..') >= 0)
			return [];
		let base = realpath(SYS_ROOT + path);
		return base ? nets_under(base, false) : [];
	}
	if (proto == 'ncm') {
		// A kernel device name (wwan0, usb0, or one with a hyphen or a dot),
		// not a netifd interface name.
		let ifn = uci.get('network', net, 'ifname');
		if (type(ifn) == 'string' && _common.validate_device(ifn))
			return [ ifn ];
	}
	if (!match(path, /^\/dev\/[^.]/) || index(path, '/..') >= 0)
		return [];
	if (proto != 'mbim') {
		let real = realpath(SYS_ROOT + path);
		if (real && substr(real, 0, length(SYS_ROOT)) == SYS_ROOT)
			path = substr(real, length(SYS_ROOT));
	}
	let name = replace(path, /^.*\//, '');
	if (!match(name, /^[A-Za-z0-9._-]+$/))
		return [];
	let tty = substr(name, 0, 3) == 'tty';
	if (proto == 'directip' || (proto == 'ncm' && tty)) {
		let dp = realpath(SYS_ROOT + '/sys/class/tty/' + name + '/device');
		if (!dp)
			return [];
		if (proto == 'ncm' && substr(name, 0, 6) == 'ttyACM')
			return nets_under(parent_dir(dp), true);
		return nets_under(parent_dir(parent_dir(dp)), proto == 'ncm');
	}
	let dp = realpath(SYS_ROOT + '/sys/class/usbmisc/' + name + '/device');
	return dp ? net_names(dp) : [];
}

// Whether a device of a stack looks like a modem's data interface, for when
// a modem's control device could not be resolved: kind wwan or rmnet, or a
// name the modem drivers give (wwan*, usb*, rmnet*).
function modem_like(layer) {
	return index([ 'wwan', 'rmnet' ], layer.kind) >= 0 || match(layer.dev, /^(wwan|usb|rmnet)/) != null;
}

// Overlay kinds that have no lower device in the kernel: their packets are
// handed to the routing table, so the device itself is the whole stack.
const LEAF_OVERLAY_KINDS = [ 'tun', 'wireguard' ];

// Whether the kernel positively reports `dev` as such an overlay: its kind is
// known and one of LEAF_OVERLAY_KINDS, and it is not tied to another network
// namespace (a WireGuard device moved between namespaces reports one, and
// what lies there cannot be seen). A device that cannot be read is not one.
function leaf_overlay(dev) {
	let li = link_info(dev);
	return li != null && !li.foreign && index(LEAF_OVERLAY_KINDS, li.kind) >= 0;
}

// The data devices of the modem a native `proto wwan` network finds on USB
// bus `bus` (its handler looks there for a known modem and hands it to the
// matching protocol): the net/ of the interfaces of that USB device. Empty
// when no bus is named (the handler then scans every USB device) or sysfs
// does not have it.
function wwan_netdevs(bus) {
	if (type(bus) != 'string' || !match(bus, /^[0-9]+-[0-9.]+$/))
		return [];
	let base = realpath(SYS_ROOT + '/sys/bus/usb/devices/' + bus);
	return base ? nets_under(base, false) : [];
}

// ── Does a network send traffic out of the router? ───────────────────────
//
// One answer, classify_net(), for admitting process-tunnel claims: admission
// refuses on `uplink` and on `unknown`. It never withdraws a claim already
// safe; only the kernel's own routing does (kernel_way_out).

// Protocols that bring a default route with them unless told not to.
const DEFAULT_ROUTE_PROTOS = [ 'dhcp', 'dhcpv6', 'pppoe', 'pppoa', 'ppp', '3g', 'qmi', 'mbim', 'ncm', 'wwan',
	'directip', 'modemmanager', 'dslite', 'map', '464xlat', 'l2tp', 'pptp', '6in4', '6rd', '6to4' ];
// Modem protocols, whose data device is found at runtime.
const MODEM_PROTOS = [ 'wwan', 'qmi', 'mbim', 'ncm', 'directip', 'modemmanager', '3g' ];
// Tunnels carried by another network, named in their `tunlink`.
const TUNLINK_PROTOS = [ 'dslite', 'map', 'ipip', 'gre', 'gretap', 'grev6', 'grev6tap', '6in4', '6rd', '6to4',
	'464xlat', 'vti', 'vtiv6', 'xfrm' ];
// Layer-2 protocols: they join or relay links, they route nothing out.
const L2_PROTOS = [ 'batadv', 'batadv_hardif', 'batadv_vlan', 'relay' ];

// The rule selectors this module evaluates; a rule with any other selector
// (src, dest, out, mark, tos, uidrange, ports, ipproto,
// suppress_prefixlength, goto, an action other than a lookup) narrows what
// it matches in a way not followed here, so it proves nothing.
const RULE_UNEVALUATED = [ 'src', 'dest', 'out', 'mark', 'tos', 'uidrange', 'sport', 'dport', 'ipproto',
	'suppress_prefixlength', 'goto' ];
// The priority of the kernel's rule for the main table. A rule at or past it
// is consulted only for what main does not route.
const MAIN_RULE_PRIORITY = 32766;

// Whether routing table `table` is shown to be looked up, before main, for
// traffic other than network `net`'s own, in the family of `rules` ('rule'
// for IPv4, 'rule6' for IPv6): 'yes', 'no', or 'unknown'.
//
// Main and local are always 'yes' (consulted at priorities 32766 and 0).
// Another table, the kernel's `default` among them (consulted after main, at
// 32767), is 'yes' only through an enabled rule of that family that looks it
// up, whose ingress is not only `net`'s (no `in`, another `in`, or `invert`),
// that carries no selector this module does not evaluate, and whose priority
// comes before main's: none (netifd then numbers its rules from 1) or a
// number below 32766. A rule that matches the table but fails one of the
// rest makes it 'unknown': selection is not established, and not disproved.
function table_selected(uci, table, net, rules) {
	if (table == null || table == '')
		return 'yes';
	let tid = _tunnel.table_id('' + table);
	if (tid === 254 || tid === 255)
		return 'yes';
	// A name rt_tables does not resolve: netifd installs no route into it,
	// so nothing is shown either way.
	if (type(tid) != 'int')
		return 'unknown';
	// The kernel's `default` table is consulted after main (32767): what it
	// routes is reached only when main routes nothing, which is not shown.
	let res = (tid === 253) ? 'unknown' : 'no';
	uci.foreach('network', rules, function(sec) {
		if (sec.disabled == '1' || sec.lookup == null || _tunnel.table_id('' + sec.lookup) !== tid)
			return;
		if (sec.invert != '1' && sec.in != null && sec.in != '' && sec.in == net)
			return;
		let unsure = (sec.action != null && sec.action != '' && sec.action != 'lookup');
		for (let q in RULE_UNEVALUATED)
			if (sec[q] != null && sec[q] != '')
				unsure = true;
		if (sec.priority != null && sec.priority != '' &&
		    (!match('' + sec.priority, /^[0-9]+$/) || int(sec.priority) >= MAIN_RULE_PRIORITY))
			unsure = true;
		if (!unsure) {
			res = 'yes';
			return false;
		}
		res = 'unknown';
	});
	return res;
}

// Whether a source prefix is the whole address space (or none is given).
function any_source(src) {
	return src == null || src == '' || src == '0.0.0.0/0' || src == '::/0';
}

// A default route that leads somewhere, as evidence: { state, why } with
// state 'yes' (shown to be in effect) or 'unknown' (present, not shown), or
// null. It must be enabled (netifd never installs a disabled one), of type
// unicast (no type, `unicast`, or numeric 1), for every source, in a table
// shown to be used for other traffic (table_selected). Configured on `net`
// (route/route6 sections), or live in its netifd interface `ifc` while it is
// up; netifd lists both families in its `route` array, so a live route's
// family is read from its own addresses.
function egress_default(uci, net, ifc) {
	let best = null;
	let take = function(sel, why) {
		if (sel == 'yes')
			best = { state: 'yes', why: why };
		else if (sel == 'unknown' && best == null)
			best = { state: 'unknown', why: why + ', in a table not shown to be used for other traffic' };
		else if (sel == 'source' && best == null)
			best = { state: 'unknown', why: why + ', which is not shown to carry other traffic' };
	};
	for (let t in [ 'route', 'route6' ])
		uci.foreach('network', t, function(sec) {
			if (sec.interface != net || sec.disabled == '1' || !is_default_target(sec.target, sec.netmask))
				return;
			if (sec.type != null && sec.type != '' && sec.type != 'unicast')
				return;
			if (!any_source(sec.source)) {
				take('source', 'routes a default for one source prefix');
				return;
			}
			take(table_selected(uci, sec.table, net, (t == 'route') ? 'rule' : 'rule6'),
				'routes a default out through it');
			if (best && best.state == 'yes')
				return false;
		});
	if ((best && best.state == 'yes') || type(ifc) != 'object' || !ifc.up)
		return best;
	for (let key in [ 'route', 'route6' ])
		for (let r in ((type(ifc[key]) == 'array') ? ifc[key] : [])) {
			if (type(r) != 'object' || (r.target != '0.0.0.0' && r.target != '::') || r.mask != 0)
				continue;
			if (r.type != null && r.type != 1)
				continue;
			let v6 = index('' + r.target, ':') >= 0 || index('' + (r.nexthop || ''), ':') >= 0;
			if (!any_source(r.source)) {
				take('source', 'routes a default for one source prefix (netifd)');
				continue;
			}
			take(table_selected(uci, r.table, net, v6 ? 'rule6' : 'rule'), 'routes a default out through it (netifd)');
			if (best && best.state == 'yes')
				return best;
		}
	return best;
}

// The devices network `net` (protocol `proto`) carries traffic on, from the
// configuration: { devs, unresolved }. A tunnel is carried by its tunlink's
// device; a native wwan modem by the data devices on its USB bus; a modem
// that names a control device by the data devices its handler finds. An
// enabled modem whose data device cannot be found is unresolved; a serial
// PPP modem has no data device and nothing unresolved.
function carried_on(uci, net, proto, has) {
	if (index(TUNLINK_PROTOS, proto) >= 0) {
		let tl = has ? uci.get('network', net, 'tunlink') : null;
		let d = (tl && uci.get('network', tl) == 'interface') ? net_device(uci, tl) : null;
		return { devs: (d && substr(d, 0, 1) != '/') ? [ d ] : [], unresolved: null };
	}
	let d = has ? net_device(uci, net) : null;
	if (d == null) {
		if (proto == 'wwan') {
			let bus = uci.get('network', net, 'bus');
			let devs = wwan_netdevs(bus);
			return { devs: devs, unresolved: length(devs) ? null : 'on USB bus ' + (bus || '(any)') };
		}
		if (index(MODEM_PROTOS, proto) >= 0 && proto != '3g')
			return { devs: [], unresolved: 'naming no device (proto ' + proto + ')' };
		return { devs: [], unresolved: null };
	}
	if (substr(d, 0, 1) == '/') {
		let devs = modem_netdevs(uci, net, proto, d);
		if (devs == null)
			return { devs: [], unresolved: null };
		return { devs: devs, unresolved: length(devs) ? null : d };
	}
	return { devs: [ d ], unresolved: null };
}

// Whether network `net` sends traffic out of the router: { state, why, devs,
// unresolved }, state 'uplink' (positive evidence), 'not_uplink' (positively
// not) or 'unknown'. `ifc` is its netifd interface when netifd answered (a
// child netifd made, like DS-Lite's wan_4, has no section of its own).
//
//   uplink      an uplink zone (masq, masq6, or named wan/wan6; listed or
//               given by netifd's data.zone), a gateway or ip6gw, a default
//               route that leads somewhere (egress_default), or a protocol
//               that brings a default route and is not told otherwise;
//   not_uplink  disabled (netifd skips it; auto 0 still starts by hand), a
//               tunnel burrow runs on top of the uplinks, static with none
//               of the above, a layer-2 protocol, a DHCPv6 client that takes
//               a prefix only with no default route, unmanaged without a
//               device;
//   unknown     everything else: a DHCP client told not to take a default
//               route, an unmanaged network on a device, a protocol not
//               known here.
function classify_net(uci, net, ifc) {
	let has = uci.get('network', net) == 'interface';
	let g = function(o) {
		return has ? uci.get('network', net, o) : null;
	};
	let proto = g('proto') || ((type(ifc) == 'object') ? ifc.proto : null);
	if (has && g('disabled') == '1')
		return { state: 'not_uplink', why: 'is disabled', devs: [], unresolved: null };
	if (_tunnel.is_tunnel_net(uci, net, proto))
		return { state: 'not_uplink', why: 'is a tunnel run on top of the uplinks', devs: [], unresolved: null };
	let dv = carried_on(uci, net, proto, has);
	let r = function(state, why) {
		return { state: state, why: why, devs: dv.devs, unresolved: dv.unresolved };
	};
	for (let z in (has ? zones_of(uci, net) : []))
		if (zone_is_uplink(uci, z))
			return r('uplink', 'is in ' + uci.get('firewall', z, 'name') + ', an uplink zone');
	let dz = (type(ifc) == 'object' && type(ifc.data) == 'object') ? ifc.data.zone : null;
	if (dz) {
		let up = false;
		uci.foreach('firewall', 'zone', function(sec) {
			if (sec.name == dz && zone_is_uplink(uci, sec['.name']))
				up = true;
		});
		if (up)
			return r('uplink', 'is in ' + dz + ', an uplink zone');
	}
	for (let o in [ 'gateway', 'ip6gw' ]) {
		let gw = g(o);
		if (gw != null && gw != '')
			return r('uplink', 'has a gateway (' + o + ')');
	}
	let def = egress_default(uci, net, ifc);
	if (def && def.state == 'yes')
		return r('uplink', def.why);
	if (index(DEFAULT_ROUTE_PROTOS, proto) >= 0) {
		if (proto == 'dhcpv6' && g('reqaddress') == 'none' && g('defaultroute') == '0')
			return r('not_uplink', 'is a DHCPv6 client that takes a prefix only, with no default route');
		if (g('defaultroute') == '0')
			return r('unknown', 'uses proto ' + proto + ' without a default route of its own');
		return r('uplink', 'uses proto ' + proto + ', which brings a default route');
	}
	// A default route that may lead out, without proof: not known either way.
	if (def)
		return r('unknown', def.why);
	if (proto == 'static')
		return r('not_uplink', 'is static, with no gateway, uplink zone or default route out');
	if (index(L2_PROTOS, proto) >= 0)
		return r('not_uplink', 'is a layer-2 protocol (' + proto + ')');
	if (proto == 'none')
		return length(dv.devs) ? r('unknown', 'is unmanaged (proto none): what runs on it is not known')
			: r('not_uplink', 'is unmanaged and has no device');
	return r('unknown', (proto == null || proto == '') ? 'names no protocol'
		: 'uses proto ' + proto + ', which is not known here');
}

// Every interface of a netifd dump not classified not_uplink, with its
// device stack walked once: up, with an L3 device. An interface whose stack
// cannot be walked is kept, with why: for admission an unknown uplink is a
// reason to refuse, never to forget it. Returns [ { iface, dev, layers, why } ]
// where `layers` are the devices the walk established before it stopped.
function possible_uplinks(uci, data) {
	let out = [];
	for (let ifc in ((data ? data.interface : null) || [])) {
		if (type(ifc) != 'object' || !ifc.up || !ifc.l3_device || _tunnel.is_tunnel_ifc(ifc, uci))
			continue;
		if (classify_net(uci, ifc.interface, ifc).state == 'not_uplink')
			continue;
		let layers = [];
		let why = walk_stack(ifc.l3_device, [], layers);
		// A device the kernel reports as an overlay with no lower device of
		// its own (a user's userspace VPN on a TUN, a WireGuard device) is a
		// stack of one known layer: what carries its packets is another
		// uplink, checked on its own.
		if (why != null && leaf_overlay(ifc.l3_device)) {
			layers = [ { dev: ifc.l3_device } ];
			why = null;
		}
		push(out, { iface: ifc.interface, dev: ifc.l3_device, layers: map(layers, (l) => l.dev), why: why });
	}
	return out;
}

// The devices of the configured networks classified uplink or unknown:
// their carriers, up or not. { carriers:
// { dev: { net, why } }, unresolved: [ { net, control } ] }. A PPPoE WAN
// dials over one that is in no kernel stack of its (pppoe-wan has no
// parent), so the stacks alone do not show it.
function way_out_carriers(uci) {
	let carriers = {}, unresolved = [];
	uci.foreach('network', 'interface', function(sec) {
		let c = classify_net(uci, sec['.name'], null);
		if (c.state == 'not_uplink')
			return;
		if (c.unresolved != null)
			push(unresolved, { net: sec['.name'], control: c.unresolved });
		for (let x in c.devs)
			if (carriers[x] == null)
				carriers[x] = { net: sec['.name'], why: c.why };
	});
	return { carriers: carriers, unresolved: unresolved };
}

// The device stack of `dev` as the configuration alone says it, for when the
// kernel cannot be asked (boot, before netifd): the device, the ports of a
// bridge `config device` of that name, and the parent of a VLAN (a 8021q or
// 8021ad `config device`, or netifd's dotted name eth1.7). Layers carry no
// kind: the configuration does not say. Depth first, bounded.
function config_layers(uci, dev) {
	let out = [];
	let walk;
	walk = function(d, depth) {
		if (d == null || depth > MAX_STACK || index(map(out, (l) => l.dev), d) >= 0)
			return;
		push(out, { dev: d, kind: null });
		let under = [];
		uci.foreach('network', 'device', function(sec) {
			if (sec.name != d)
				return;
			if (sec.type == 'bridge')
				for (let p in as_list(sec.ports))
					push(under, p);
			if (sec.type == '8021q' || sec.type == '8021ad')
				push(under, sec.ifname);
		});
		let m = match(d, /^([^.]+)\.[0-9]+$/);
		if (m)
			push(under, m[1]);
		for (let u in under)
			walk(u, depth + 1);
	};
	walk(dev, 0);
	return out;
}

// The destinations the kernel is asked about: one public IPv4 and one public
// IPv6 address. Any public address serves: what is asked is where the
// router's traffic to the internet leaves, which the default route decides,
// and a public address reaches the default route of whatever table a rule
// selects. A policy that sends only some destinations elsewhere is
// deliberately not looked for: what matters is the way out of everything
// else.
const WAY_OUT_PROBES = [ [ '-4', '1.1.1.1' ], [ '-6', '2606:4700:4700::1111' ] ];

// The device the kernel routes the router's own traffic to `dst` through.
// Null unless the answer is a unicast route through a named device: a lookup
// that fails or errors, or a prohibit, unreachable, blackhole or throw,
// sends nothing out.
function route_lookup(family, dst) {
	let j = ip_json([ '-j', family, 'route', 'get', dst ]);
	if (type(j) != 'array' || type(j[0]) != 'object')
		return null;
	let r = j[0];
	if (r.type != null && r.type != 'unicast')
		return null;
	return (type(r.dev) == 'string' && r.dev != '') ? r.dev : null;
}

// Kernel evidence that claimed device `dev` is now the way out: why, or null
// when there is none. The kernel is asked where the router's own traffic to
// one public IPv4 and one public IPv6 destination goes; evidence is an
// answer through a device of `dev`'s stack: `dev`, a port of it, a device it
// is built on, as far as the stack can be walked.
//
// Only the router's own lookups are asked: they have no input made up here.
// A lookup for traffic arriving on a household network would need a source
// address and an ingress chosen here, and would answer for that made-up
// packet (a source policy of one host, or a network another claim already
// confines), not for the household.
//
// Nothing from the configuration counts here: which route the kernel picks
// (tables, rule order, priorities, metrics, routes not yet applied, networks
// that are down) is the kernel's to say, and every wrong answer would remove
// a guard that works. The configuration still refuses new claims (see
// claim_admission); it never withdraws one.
function kernel_way_out(dev) {
	if (dev == null)
		return null;
	let layers = [];
	walk_stack(dev, [], layers);
	let stack = map(layers, (l) => l.dev);
	if (index(stack, dev) < 0)
		push(stack, dev);
	for (let p in WAY_OUT_PROBES) {
		let out = route_lookup(p[0], p[1]);
		if (out != null && index(stack, out) >= 0)
			return sprintf('the kernel routes the router\'s own traffic to %s through %s%s', p[1], out,
				(out == dev) ? '' : ', under ' + dev);
	}
	return null;
}

// Which of `nets` a process-tunnel instance `instance` may claim as source
// networks. Every burrow chain that can drop is entered only by the engine's
// uid or by a device admitted here, so this is what keeps the guards off
// household traffic that neither enters nor leaves a protected network. A
// network is admitted only when
//
//   1. it is LAN-side (is_lan_side; the reason otherwise is
//      v6_decline_reason's);
//   2. it resolves to exactly one device;
//   3. that device is no layer of any WAN uplink's device stack (the uplink
//      itself, its bridge, the parent of its VLAN), and no uplink's own
//      device is a layer of the claimed device's stack (a bridge that also
//      carries it). A device both stacks merely share below them, such as a
//      DSA conduit under the LAN ports and the WAN port, is neither;
//   4. no other logical network declares the device;
//   5. no other enabled instance claims the device, in its configuration or
//      in the claims it has published (`opts.published`: { instance:
//      [ devices ] }).
//
// Whatever cannot be established refuses: a device stack that cannot be
// walked, or no netifd answer at all (`opts.data` null; absent, netifd is
// asked). With `opts.config_only` (boot, before netifd) the stacks are the
// configuration's (config_layers) and nothing of the kernel or netifd is
// asked. Returns { admitted: [ { net, device } ], refused: [ { net, why } ] }.
function claim_admission(uci, instance, nets, opts) {
	opts = opts || {};
	let out = { admitted: [], refused: [] };
	let data = exists(opts, 'data') ? opts.data : netifd_dump();

	// Every interface that may carry traffic out of the router, with its
	// stack walked once: what could be walked, and why the rest could not.
	let uplinks = (data != null) ? possible_uplinks(uci, data) : [];
	let unknown = filter(uplinks, (u) => u.why != null);

	// The device each way-out network has configured: its carrier, whether
	// or not the network is up. A PPPoE WAN dials over one that is in no
	// kernel stack of its (pppoe-wan has no parent), so the stacks alone do
	// not show it. A network netifd runs as an uplink is a way out by its
	// protocol, its zone or its default route, so it is among these.
	// A modem's network names its control device; its data interfaces are
	// the carriers then, and one that cannot be resolved is remembered.
	let wc = way_out_carriers(uci);
	let carriers = wc.carriers, unresolved = wc.unresolved;

	// The devices other enabled instances claim.
	let others = {};
	for (let name in _common.list_instances(uci)) {
		if (name == instance)
			continue;
		let o = _common.load_settings(uci, name);
		if (!o.enabled)
			continue;
		for (let n in o.source_networks) {
			let d = net_device(uci, n);
			if (d != null && others[d] == null)
				others[d] = name;
		}
	}
	for (let name, devs in (opts.published || {})) {
		if (name == instance)
			continue;
		for (let d in ((type(devs) == 'array') ? devs : []))
			if (type(d) == 'string' && others[d] == null)
				others[d] = name;
	}

	let seen = {};
	for (let net in (nets || [])) {
		if (seen[net])
			continue;
		seen[net] = true;
		let refuse = function(why) {
			push(out.refused, { net: net, why: why });
		};
		if (!_common.validate_interface(net) || uci.get('network', net) != 'interface') {
			refuse('is not a network of this router');
			continue;
		}
		let why = v6_decline_reason(uci, net);
		if (why != null) {
			refuse(why);
			continue;
		}
		let own = classify_net(uci, net, filter((data ? data.interface : null) || [],
			(x) => type(x) == 'object' && x.interface == net)[0]);
		if (own.state != 'not_uplink') {
			refuse((own.state == 'uplink') ? own.why : 'is not known to stay inside the router: ' + own.why);
			continue;
		}
		let dev = net_device(uci, net);
		if (dev == null) {
			refuse('resolves to no single device');
			continue;
		}
		let mine;
		if (opts.config_only) {
			// Before netifd: the stack the configuration gives the device,
			// and no device a configured way out stands on may be under it,
			// or stand on it.
			mine = { layers: config_layers(uci, dev) };
			for (let c, cw in carriers)
				if (c != dev && index(map(config_layers(uci, c), (l) => l.dev), dev) >= 0) {
					why = 'device ' + dev + ' is under ' + c + ', the device of network ' + cw.net + ', which ' + cw.why;
					break;
				}
			if (why != null) {
				refuse(why);
				continue;
			}
		} else {
			if (data == null) {
				refuse('the uplinks could not be read from netifd, so device ' + dev +
					' cannot be told apart from them');
				continue;
			}
			mine = uplink_stack(dev);
			if (mine.why != null) {
				refuse('the device stack of ' + dev + ' cannot be established: ' + mine.why);
				continue;
			}
		}
		let mine_devs = map(mine.layers, (l) => l.dev);
		for (let u in uplinks) {
			// What the walk established before it stopped is still known.
			if (index(u.layers, dev) >= 0) {
				why = 'device ' + dev + ' carries uplink ' + u.iface + ' (' + join(' > ', u.layers) + ')';
				break;
			}
			if (index(mine_devs, u.dev) >= 0) {
				why = 'device ' + dev + ' is built on ' + u.dev + ', the device of uplink ' + u.iface;
				break;
			}
		}
		// The claimed device, or a layer below it, that is the configured
		// device of a way out (or a modem's data interface): the claim would
		// carry that network's traffic.
		if (why == null)
			for (let l in mine_devs) {
				let c = carriers[l];
				if (c != null) {
					why = 'device ' + dev + ((l == dev) ? '' : ' is built on ' + l + ', which') +
						' is the device of network ' + c.net + ', which ' + c.why;
					break;
				}
			}
		// A Wi-Fi device in the claimed stack must be an access point of the
		// router's own. A station is a client of someone else's network: it
		// may be the router's way out whether or not netifd shows it as one
		// now (a wwan network that is down names no device), so it refuses
		// on its own, as does a mode that is neither or cannot be read.
		if (why == null)
			for (let l in mine.layers)
				if (l.kind == 'wlan') {
					let w = wifi_refusal(l.dev);
					if (w != null) {
						why = 'device ' + dev + ((l.dev == dev) ? ' ' : ' is built on ' + l.dev + ', which ') + w;
						break;
					}
				}
		// A modem whose data interfaces are unknown: no device that looks
		// like one may be claimed, or claimed through.
		if (why == null && length(unresolved))
			for (let l in mine.layers)
				if (modem_like(l)) {
					why = 'device ' + dev + ((l.dev == dev) ? '' : ' is built on ' + l.dev + ', which') +
						' may be the data interface of modem network ' + unresolved[0].net +
						', whose control device ' + unresolved[0].control + ' could not be resolved';
					break;
				}
		// An uplink whose stack is partly unknown may be built on anything:
		// nothing can be told apart from it.
		if (why == null && length(unknown))
			why = 'device ' + dev + ' cannot be told apart from uplink ' + unknown[0].iface + ' (' +
				unknown[0].dev + '), whose device stack cannot be established: ' + unknown[0].why;
		if (why != null) {
			refuse(why);
			continue;
		}
		let on_dev = networks_on_device(uci, dev);
		if (length(on_dev) != 1 || on_dev[0] != net) {
			refuse('device ' + dev + ' is also declared by network ' +
				join(', ', filter(on_dev, (n) => n != net)));
			continue;
		}
		if (others[dev] != null) {
			refuse('device ' + dev + ' is claimed by instance ' + others[dev]);
			continue;
		}
		push(out.admitted, { net: net, device: dev });
	}
	return out;
}

return { forward_locals, forward_kernel, forward_kernel_from, local_subnets_from, private4, instance_locals,
	follow_local_routes,
	MARK, V6_MARK, RT_TABLES, rt_table_ours, detect, enforce, refresh_steer_dns, dns_in_force, reconcile_ipv6, ipv6_state, v6_hint, ra_refresh,
	ra_budget_ms,
	is_lan_side, v6_decline_reason, net_is_way_out, way_out_reason,
	device_is_lan_side, device_way_out_reason, networks_on_device,
	has_default_route, zones_of, zone_is_uplink, net_device, device_path,
	find_wan_zone, find_lan_zone, count_user_routes, recommend_mtu, automatic_mtu, wan_l3_mtu, WAN_MTU_STAMP,
	ensure_rt_table, drop_rt_table, drop_all_rt_tables, netifd_dump, wan_verdicts, wan_uplinks,
	stack_refusal, uplink_stack, uplink_envelope, route_device, route_from, main_routes, route_delete, run_ip, claim_admission, reconcile_floor,
	kernel_way_out, config_layers, classify_net, reconcile_endpoint_guard, align_steer_tables, endpoint_literal,
	GUARD_PRIORITY, PENDING_FILE, mark_network_pending, network_pending, activate_network,
	owe_network, settle_network, reload_network, local_subnets, tunnel_networks,
	FIREWALL_INIT, FIREWALL_PENDING, reload_firewall, owe_firewall, firewall_owed, firewall_paid, activate_firewall, ODHCPD_INIT, ODHCPD_PENDING, owe_odhcpd,
	odhcpd_owed, odhcpd_paid, owe, owed_token, paid, owe_committing, uninstall };
