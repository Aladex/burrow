#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// burrow.tunnel, the one module that knows both tunnel kinds (a WireGuard
// interface and peer, or a process tunnel: proto none on its TUN, marked
// burrow_tunnel process, and its burrowtun_<iface> section), and routing.uplink_stack(), the device stack
// under an uplink that stack_refusal() is built on. Run via tests/run.sh.

'use strict';

import { writefile, mkdir, popen, chmod, readfile } from 'fs';
import { cursor } from 'uci';

const T = require('burrow.tunnel');
const R = require('burrow.routing');

let fails = 0;
function ok(l, cond, extra) {
	if (cond)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s%s\n', l, (extra != null) ? sprintf(' %J', extra) : '');
	}
}
function eq(l, got, want) { ok(l, sprintf('%J', got) == sprintf('%J', want), [ got, want ]); }

const KEY = 'ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGk=';

// ── kinds and names ──────────────────────────────────────────────────────
eq('a provider without a tunnel capability is WireGuard', T.kind({ login: 'token' }), 'wireguard');
eq('a process capability is a process tunnel', T.kind({ tunnel: { kind: 'process', engine: 'trusttunnel' } }), 'process');
eq('the WireGuard interface protocol', T.proto_of('wireguard'), 'wireguard');
eq('the process interface protocol: one netifd has built in', T.proto_of('process'), 'none');
ok('wireguard is a tunnel protocol', T.is_tunnel_proto('wireguard'));
ok('burrowtun (an interface an older build wrote) is a tunnel protocol', T.is_tunnel_proto('burrowtun'));
for (let p in [ 'static', 'dhcp', 'pppoe', 'dslite', 'none', '', null ])
	ok(sprintf('%J is not a tunnel protocol', p), !T.is_tunnel_proto(p));
eq('the WireGuard peer section type', T.section_type('wireguard', 'pv_main'), 'wireguard_pv_main');
eq('the process tunnel section type', T.section_type('process', 'pv_main'), 'burrowtun_pv_main');
ok('a WireGuard peer section is a tunnel section', T.is_section_type('wireguard_pv_main'));
ok('a process tunnel section is one', T.is_section_type('burrowtun_pv_main'));
for (let t in [ 'interface', 'wireguard', 'rule', 'route6', 'my_wireguard_x', null ])
	ok(sprintf('%J is not a tunnel section', t), !T.is_section_type(t));
ok('an interface owns its WireGuard peer section', T.is_own_section('wireguard_pv_main', 'pv_main'));
ok('and its process tunnel section', T.is_own_section('burrowtun_pv_main', 'pv_main'));
ok('but not another interface\'s', !T.is_own_section('wireguard_pv_other', 'pv_main') &&
	!T.is_own_section('wireguard_pv_main2', 'pv_main'));

// ── lookups over UCI ─────────────────────────────────────────────────────
global.MOCK_UCI = { network: {
	pv_main: { '.type': 'interface', proto: 'wireguard', private_key: KEY },
	peer_a: { '.type': 'wireguard_pv_main', interface: 'pv_main', public_key: KEY },
	pv_proc: { '.type': 'interface', proto: 'none', device: 'pv_proc', burrow_tunnel: 'process',
		addresses: [ '172.16.219.2/32' ] },
	tun_b: { '.type': 'burrowtun_pv_proc', interface: 'pv_proc', endpoint_host: '192.0.2.10' },
	pv_old: { '.type': 'interface', proto: 'burrowtun', addresses: [ '172.16.219.3/32' ] },
	pv_bare: { '.type': 'interface', proto: 'wireguard' },
	pv_noaddr: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' },
	lan_none: { '.type': 'interface', proto: 'none', device: 'eth0' },
	lan_marked: { '.type': 'interface', proto: 'static', burrow_tunnel: 'process' },
	odd_mark: { '.type': 'interface', proto: 'none', burrow_tunnel: 'yes' },
	not_iface: { '.type': 'route', proto: 'none', burrow_tunnel: 'process' },
	stray: { '.type': 'wireguard_pv_main', interface: 'pv_other' }
} };
{
	let uci = cursor();
	eq('the WireGuard peer section of an interface', T.section(uci, 'pv_main'), 'peer_a');
	eq('the process tunnel section of an interface', T.section(uci, 'pv_proc'), 'tun_b');
	eq('an interface without one has none', T.section(uci, 'pv_bare'), null);
	ok('a WireGuard interface with its key is configured', T.configured(uci, 'pv_main'));
	ok('one without a key is not', !T.configured(uci, 'pv_bare'));
	ok('a process interface with its address is configured', T.configured(uci, 'pv_proc'));
	ok('one without an address is not', !T.configured(uci, 'pv_noaddr'));
	ok('an interface that does not exist is not', !T.configured(uci, 'pv_nothere'));
	ok('an interface an older build wrote (proto burrowtun) with its address is configured', T.configured(uci, 'pv_old'));

	ok('proto none marked burrow_tunnel process is a process interface', T.is_process_iface(uci, 'pv_proc'));
	ok('proto burrowtun (not migrated yet) is one', T.is_process_iface(uci, 'pv_old'));
	for (let n in [ 'lan_none', 'lan_marked', 'odd_mark', 'not_iface', 'pv_main', 'pv_nothere', '', null ])
		ok(sprintf('%J is not a process interface', n), !T.is_process_iface(uci, n));
	ok('is_tunnel_net: a process interface, whatever protocol is reported', T.is_tunnel_net(uci, 'pv_proc', 'none') &&
		T.is_tunnel_net(uci, 'pv_proc', null));
	ok('is_tunnel_net: a WireGuard one by its protocol', T.is_tunnel_net(uci, 'pv_main', 'wireguard') &&
		T.is_tunnel_net(uci, 'wg_any', 'wireguard'));
	ok('is_tunnel_net: proto none that is not burrow\'s is no tunnel', !T.is_tunnel_net(uci, 'lan_none', 'none'));
	ok('is_tunnel_ifc: a netifd entry of a process interface', T.is_tunnel_ifc({ interface: 'pv_proc', proto: 'none' }, uci));
	ok('is_tunnel_ifc: of a WireGuard one, or one an older build wrote', T.is_tunnel_ifc({ interface: 'x', proto: 'wireguard' }, uci) &&
		T.is_tunnel_ifc({ interface: 'pv_old', proto: 'burrowtun' }, uci));
	ok('is_tunnel_ifc: proto none that is not burrow\'s, or with no name, is not',
		!T.is_tunnel_ifc({ interface: 'lan_none', proto: 'none' }, uci) && !T.is_tunnel_ifc({ proto: 'none' }, uci) &&
		!T.is_tunnel_ifc(null, uci));
	ok('is_tunnel_ifc: a process interface reported up under another protocol is still the configuration\'s',
		!T.is_tunnel_ifc({ interface: 'pv_proc', proto: 'static' }, uci));
	ok('is_tunnel_ifc: with no cursor given it reads the configuration itself',
		T.is_tunnel_ifc({ interface: 'pv_proc', proto: 'none' }));
}

// Two far-end sections for one interface (a hand edit, a half-finished
// migration): the first one in UCI order is the one, everywhere. Every
// consumer that used to have its own copy of the lookup stopped at the first
// match, and so does the shared one.
global.MOCK_UCI = { network: {
	pv_main: { '.type': 'interface', proto: 'wireguard', private_key: KEY },
	peer_first: { '.type': 'wireguard_pv_main', interface: 'pv_main', public_key: KEY,
		endpoint_host: '192.0.2.1', endpoint_port: '51820' },
	peer_second: { '.type': 'wireguard_pv_main', interface: 'pv_main', public_key: KEY,
		endpoint_host: '192.0.2.2', endpoint_port: '51820' }
} };
{
	let uci = cursor();
	eq('with two peer sections the first in UCI order is found', T.section(uci, 'pv_main'), 'peer_first');
	let cur = require('burrow.apply').current_peer(uci, 'pv_main');
	eq('and apply snapshots that one (its endpoint, not the second\'s)', cur ? cur.endpoint_host : null, '192.0.2.1');
	eq('and the endpoint guard keys on it', R.endpoint_literal(uci, 'pv_main'), { addr: '192.0.2.1', v6: false });
}

// ── addresses of a registration record ───────────────────────────────────
eq('a WireGuard registration\'s addresses', T.alloc_of({ registration: { addresses: [ '10.2.0.2/32', 'fd00::2/128' ] } }),
	[ '10.2.0.2/32', 'fd00::2/128' ]);
eq('a process allocation', T.alloc_of({ registration: { id: 'x' }, alloc: { v4: '172.16.219.3', state: 'active' } }),
	[ '172.16.219.3/32' ]);
eq('a reservation alone', T.alloc_of({ registration: null, alloc: { v4: '172.16.219.4', state: 'reserved' } }),
	[ '172.16.219.4/32' ]);
eq('nothing', T.alloc_of({ registration: {} }), []);
eq('not a record', T.alloc_of(null), []);

// ── the device stack under an uplink ─────────────────────────────────────
// A child process runs with a fake `ip` first on PATH, answering from files:
// link-<dev>.json for `ip -d -j link show dev <dev>`, members-<dev>.json for
// `ip -j link show master <dev>`, route-<addr>.json for `ip -j -4|-6 route get`.
const RUN = getenv('BURROW_RUN_DIR');
const BIN = RUN + '/tunnel-helpers-bin';
mkdir(BIN);
writefile(BIN + '/ip', '#!/bin/sh\n' +
	'd="' + BIN + '"\n' +
	'case "$*" in\n' +
	'  "-d -j link show dev "*) f="$d/link-${6}.json" ;;\n' +
	'  "-j link show master "*) f="$d/members-${5}.json"; [ -f "$f" ] || { echo "[]"; exit 0; } ;;\n' +
	'  "-j -4 route get "*|"-j -6 route get "*) f="$d/route-${5}.json" ;;\n' +
	'  *) exit 1 ;;\n' +
	'esac\n' +
	'[ -f "$f" ] && cat "$f" || exit 1\n');
chmod(BIN + '/ip', 0o755);
function dev(name, o) {
	writefile(BIN + '/link-' + name + '.json', sprintf('%J', [ { ifname: name, ...o } ]));
}
function stack(name) {
	let child = RUN + '/tunnel-helpers-child.uc';
	writefile(child, "print(sprintf('%J', require('burrow.routing').uplink_stack('" + name + "')));\n" +
		"print('\\n');\nprint(sprintf('%J', require('burrow.routing').stack_refusal('" + name + "')));\n");
	// An empty sysfs of its own, so that no device of the machine running
	// the suite is asked about: Wi-Fi devices are known by name then.
	let p = popen('BURROW_TEST_ROOT=' + RUN + '/tunnel-helpers-root PATH=' + BIN + ':' + getenv('PATH') + ' ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + child, 'r');
	let out = split(trim(p.read('all') || ''), '\n');
	p.close();
	return { stack: json(out[0] || 'null'), refusal: json(out[1] || 'null') };
}

dev('eth1', {});
dev('ds-wan', { link: 'eth1', linkinfo: { info_kind: 'ip6tnl',
	info_data: { proto: 'ipip6', remote: '2001:db8::aftr', local: '2001:db8::1' } } });
writefile(BIN + '/route-2001:db8::aftr.json', sprintf('%J', [ { dst: '2001:db8::aftr', dev: 'eth1' } ]));
dev('br-lan', { linkinfo: { info_kind: 'bridge' } });
writefile(BIN + '/members-br-lan.json', sprintf('%J', [ { ifname: 'lan1' }, { ifname: 'lan2' } ]));
dev('lan1', {});
dev('lan2', {});
dev('eth1.7', { link: 'eth1', linkinfo: { info_kind: 'vlan' } });
dev('wg0', { linkinfo: { info_kind: 'wireguard' } });
dev('loopy', { link: 'loopy', linkinfo: { info_kind: 'vlan' } });
// Wi-Fi: a station that is the uplink itself, and a bridge with an access
// point among its ports (which has no kind, only the port's data).
dev('phy0-sta0', {});
dev('br-wl', { linkinfo: { info_kind: 'bridge' } });
writefile(BIN + '/members-br-wl.json', sprintf('%J', [ { ifname: 'lan1' }, { ifname: 'phy1-ap0' } ]));
dev('phy1-ap0', { linkinfo: { info_slave_kind: 'bridge', info_slave_data: { state: 'forwarding' } } });
dev('br-odd', { linkinfo: { info_kind: 'bridge' } });
writefile(BIN + '/members-br-odd.json', sprintf('%J', [ { ifname: 'port9' } ]));
dev('port9', { linkinfo: { info_slave_kind: 'bridge' } });
// A WAN VLAN whose parent NIC is also a port of a bridge (a single-NIC
// virtual router): the parent's linkinfo holds only the port's data, and
// sysfs says it is a wired device.
dev('eth5', { linkinfo: { info_slave_kind: 'bridge', info_slave_data: { state: 'forwarding' } } });
dev('eth5.2', { link: 'eth5', linkinfo: { info_kind: 'vlan' } });
mkdir(RUN + '/tunnel-helpers-root');
mkdir(RUN + '/tunnel-helpers-root/sys');
mkdir(RUN + '/tunnel-helpers-root/sys/class');
mkdir(RUN + '/tunnel-helpers-root/sys/class/net');
mkdir(RUN + '/tunnel-helpers-root/sys/class/net/eth5');

{
	let s = stack('eth1');
	eq('plain hardware is one layer', s.stack, { layers: [ { dev: 'eth1', kind: '', link: null, remote: null,
		proto: null, local: null } ] });
	eq('and is not refused', s.refusal, null);
	s = stack('ds-wan');
	eq('DS-Lite: the ip6tnl with its mode, remote and local, then the port under it', s.stack, { layers: [
		{ dev: 'ds-wan', kind: 'ip6tnl', link: 'eth1', remote: '2001:db8::aftr', proto: 'ipip6', local: '2001:db8::1' },
		{ dev: 'eth1', kind: '', link: null, remote: null, proto: null, local: null } ] });
	eq('and is not refused', s.refusal, null);
	s = stack('br-lan');
	eq('a bridge lists its ports, in order', map(s.stack.layers, (l) => l.dev), [ 'br-lan', 'lan1', 'lan2' ]);
	s = stack('eth1.7');
	eq('a VLAN, then its parent', map(s.stack.layers, (l) => l.dev), [ 'eth1.7', 'eth1' ]);
	s = stack('wg0');
	eq('a WireGuard device is no uplink: the stack says why', s.stack,
		{ why: 'device kind wireguard is not a provider attachment' });
	eq('and stack_refusal says the same', s.refusal, 'device kind wireguard is not a provider attachment');
	s = stack('loopy');
	eq('a device that is its own parent: the loop is named', s.stack, { why: 'loopy > loopy: device stack loops' });
	eq('and stack_refusal says the same', s.refusal, 'loopy > loopy: device stack loops');
	s = stack('nosuch');
	eq('an unknown device', s.stack, { why: 'device kind could not be determined' });
	s = stack('phy0-sta0');
	eq('a Wi-Fi station uplink is one layer, of kind wlan', s.stack, { layers: [ { dev: 'phy0-sta0', kind: 'wlan',
		link: null, remote: null, proto: null, local: null } ] });
	eq('and is not refused', s.refusal, null);
	s = stack('br-wl');
	eq('a bridge over an access point: the access point is a wlan leaf', map(s.stack.layers, (l) => [ l.dev, l.kind ]),
		[ [ 'br-wl', 'bridge' ], [ 'lan1', '' ], [ 'phy1-ap0', 'wlan' ] ]);
	s = stack('br-odd');
	eq('a bridged port with no kind that neither sysfs nor its name says is Wi-Fi: not established', s.stack,
		{ why: 'br-odd > port9: device kind could not be determined' });
	s = stack('eth5.2');
	eq('a VLAN over a wired bridge port: the port is plain hardware', map(s.stack.layers, (l) => [ l.dev, l.kind ]),
		[ [ 'eth5.2', 'vlan' ], [ 'eth5', '' ] ]);
	eq('and is not refused', s.refusal, null);
}

// ── the sites that use the helpers ───────────────────────────────────────

// A rollback that finds no peer section any more creates one, of the
// WireGuard type, for the interface (apply.restore_peer).
{
	global.MOCK_UCI = { network: { pv_main: { '.type': 'interface', proto: 'wireguard' } } };
	let uci = cursor();
	require('burrow.apply').restore_peer(uci, 'pv_main', { public_key: KEY, endpoint_host: '192.0.2.1',
		endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0' ] });
	let made = [];
	uci.foreach('network', null, function(sec) {
		if (sec.interface == 'pv_main')
			push(made, sec['.type']);
	});
	eq('a rollback recreates the peer as a wireguard_<iface> section', made, [ 'wireguard_pv_main' ]);
}

// Removal: a far-end section is removed with its interface, never as a loose
// stamped object. One that carries a stamp but belongs to an interface that
// stays (and names no burrow server) is left alone.
{
	global.MOCK_UCI = { network: {
		wg0: { '.type': 'interface', proto: 'wireguard' },
		keep_peer: { '.type': 'wireguard_wg0', interface: 'wg0', burrow_managed: '1' },
		pv_proc: { '.type': 'interface', proto: 'none', device: 'pv_proc', burrow_tunnel: 'process', vpn_type: 'burrow' },
		proc_end: { '.type': 'burrowtun_pv_proc', interface: 'pv_proc', endpoint_host: '192.0.2.10' }
	}, firewall: {}, dhcp: {} };
	let uci = cursor();
	R.uninstall(uci);
	ok('removal leaves a stamped peer of an interface that stays',
		uci.get('network', 'keep_peer') == 'wireguard_wg0');
	ok('and removes a process tunnel\'s section with its interface',
		uci.get('network', 'proc_end') == null && uci.get('network', 'pv_proc') == null);
}

// The underlay refuses a process tunnel's interface as an uplink, as it does a
// WireGuard one: a tunnel, not a device kind it does not know, so the log
// does not send the user to nohostroute for it.
{
	const UL = require('burrow.underlay');
	global.MOCK_UCI = { network: {
		pv_proc: { '.type': 'interface', proto: 'none', device: 'pv_proc', burrow_tunnel: 'process' },
		pv_old: { '.type': 'interface', proto: 'burrowtun' },
		lan_none: { '.type': 'interface', proto: 'none', device: 'eth0' } } };
	let why = UL.refusal({ interface: 'pv_proc', proto: 'none', l3_device: 'pv_proc' });
	eq('an interface an older build wrote is refused the same way',
		UL.refusal({ interface: 'pv_old', proto: 'burrowtun', l3_device: 'pv_old' }), 'it is a burrow process tunnel');
	ok('proto none that is not burrow\'s is not refused as a process tunnel',
		UL.refusal({ interface: 'lan_none', proto: 'none', l3_device: 'eth0' }) != 'it is a burrow process tunnel');
	eq('a process tunnel is refused as an uplink', why, 'it is a burrow process tunnel');
	let reason = UL.no_uplink_reason('192.0.2.10', { refused: [ { iface: 'pv_proc', why: why } ] });
	ok('and is not reported as an uplink the user may route by hand', index(reason, 'nohostroute') < 0, reason);
	let wg = UL.refusal({ interface: 'pv_main', proto: 'wireguard', l3_device: 'pv_main' });
	eq('a WireGuard tunnel keeps its refusal', wg, 'it is a WireGuard tunnel');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL TUNNEL HELPER TESTS PASSED');
exit(fails ? 1 : 0);
