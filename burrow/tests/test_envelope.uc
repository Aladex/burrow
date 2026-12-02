#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What a process tunnel's engine may send besides its own packets to the
// endpoint: the outer packets of the uplink's own tunnel, derived from the
// device stack under its bound device (routing.uplink_envelope). When an
// uplink encapsulates (DS-Lite and MAP-E: IPv4-in-IPv6; IPIP), the kernel's
// outer packet still carries the engine's socket and re-enters OUTPUT on
// the device below, so the filter must admit exactly that device, that
// remote and protocol 4. Plain layers (Ethernet, VLAN, bridge, bond, DSA,
// macvlan, PPP, a modem's data device) add nothing. Shapes whose outer
// packet is unverified or carries the wrong family are refused, naming the
// uplink's protocol and the device kind.
//
// The kernel's view comes from a fake `ip` answering from files, so the test
// runs in a child process with it first on PATH. Run via tests/run.sh; the
// same shapes are built from real devices in tests/netns/run.sh.

'use strict';

import { writefile, mkdir, popen, chmod } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const BIN = RUN + '/envelope-bin';

if (getenv('PVT_ENVELOPE_CHILD') != '1') {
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
	let p = popen('PVT_ENVELOPE_CHILD=1 PATH=' + BIN + ':' + getenv('PATH') + ' ' + getenv('UCODE') + ' ' +
		getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const RT = require('burrow.routing');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), { got: got, want: want });
}
function dev(name, o) {
	writefile(BIN + '/link-' + name + '.json', sprintf('%J', [ { ifname: name, ...(o || {}) } ]));
}
function ports(name, list) {
	writefile(BIN + '/members-' + name + '.json', sprintf('%J', map(list, (p) => ({ ifname: p }))));
}
function route(addr, d) {
	writefile(BIN + '/route-' + addr + '.json', sprintf('%J', [ { dst: addr, dev: d } ]));
}

const AFTR = '2001:db8::af7';
const BR = '2001:db8::b4';
dev('eth0');
dev('eth1');
dev('wan', { link: 'eth0', linkinfo: { info_kind: 'dsa' } });
dev('eth1.7', { link: 'eth1', linkinfo: { info_kind: 'vlan' } });
dev('br-wan', { linkinfo: { info_kind: 'bridge' } });
ports('br-wan', [ 'eth1' ]);
dev('bond0', { linkinfo: { info_kind: 'bond' } });
ports('bond0', [ 'eth0', 'eth1' ]);
dev('mv0', { link: 'eth1', linkinfo: { info_kind: 'macvlan' } });
dev('pppoe-wan', { linkinfo: { info_kind: 'ppp' } });
dev('wwan0');
dev('rmnet_ipa0');
dev('rmnet_data0', { link: 'rmnet_ipa0', linkinfo: { info_kind: 'rmnet' } });
dev('ds-wan', { link: 'eth1', linkinfo: { info_kind: 'ip6tnl', info_data: { proto: 'ipip6', remote: AFTR,
	local: '2001:db8::2' } } });
dev('ds-free', { linkinfo: { info_kind: 'ip6tnl', info_data: { proto: 'ipip6', remote: AFTR, local: '2001:db8::2' } } });
route(AFTR, 'eth1.7');
dev('map-wan', { link: 'eth1', linkinfo: { info_kind: 'ip6tnl', info_data: { proto: 'ipip6', remote: BR,
	local: '2001:db8::3' } } });
dev('ipip-wan', { linkinfo: { info_kind: 'ipip', info_data: { remote: '198.51.100.9', local: '203.0.113.5' } } });
route('198.51.100.9', 'eth1');
dev('ip6ip6', { link: 'eth1', linkinfo: { info_kind: 'ip6tnl', info_data: { proto: 'ip6ip6', remote: AFTR } } });
dev('6in4-wan', { linkinfo: { info_kind: 'sit', info_data: { remote: '198.51.100.8' } } });
route('198.51.100.8', 'eth1');
dev('wg0', { linkinfo: { info_kind: 'wireguard' } });
dev('clat', { linkinfo: { info_kind: 'nat46' } });

// ── plain layers add nothing ─────────────────────────────────────────────
for (let c in [
	[ 'Ethernet', 'eth1', 'dhcp' ], [ 'VLAN', 'eth1.7', 'dhcp' ], [ 'bridge', 'br-wan', 'static' ],
	[ 'bond', 'bond0', 'dhcp' ], [ 'DSA port', 'wan', 'dhcp' ], [ 'macvlan', 'mv0', 'dhcp' ],
	[ 'PPPoE', 'pppoe-wan', 'pppoe' ], [ 'PPPoA', 'pppoe-wan', 'pppoa' ], [ 'LTE (QMI)', 'wwan0', 'qmi' ],
	[ 'LTE (rmnet)', 'rmnet_data0', 'qmi' ], [ 'serial 3G', 'pppoe-wan', '3g' ]
])
	eq(c[0] + ': no envelope', RT.uplink_envelope(c[1], c[2]), { elements: [] });

// ── encapsulating uplinks ────────────────────────────────────────────────
eq('DS-Lite bound to its port: the port, the AFTR, protocol 4', RT.uplink_envelope('ds-wan', 'dslite'),
	{ elements: [ { dev: 'eth1', family: 'ipv6', addr: AFTR, proto: 4 } ] });
eq('DS-Lite unbound: the device the AFTR is routed through', RT.uplink_envelope('ds-free', 'dslite'),
	{ elements: [ { dev: 'eth1.7', family: 'ipv6', addr: AFTR, proto: 4 } ] });
eq('MAP-E: the port, the border relay, protocol 4', RT.uplink_envelope('map-wan', 'map'),
	{ elements: [ { dev: 'eth1', family: 'ipv6', addr: BR, proto: 4 } ] });
eq('IPIP: the device the remote is routed through, the remote, protocol 4', RT.uplink_envelope('ipip-wan', 'ipip'),
	{ elements: [ { dev: 'eth1', family: 'ipv4', addr: '198.51.100.9', proto: 4 } ] });

// ── refused ──────────────────────────────────────────────────────────────
function refused(label, r, words) {
	let all = true;
	for (let w in words)
		if (index(r.why || '', w) < 0)
			all = false;
	ok(label + ': refused, saying ' + join(', ', words), r.elements == null && all, r);
}
refused('6in4 (sit carries IPv6, the endpoint is IPv4)', RT.uplink_envelope('6in4-wan', '6in4'), [ '6in4', 'sit' ]);
refused('6rd', RT.uplink_envelope('6in4-wan', '6rd'), [ '6rd' ]);
refused('464XLAT', RT.uplink_envelope('clat', '464xlat'), [ '464xlat' ]);
refused('L2TP (the outer packet\'s owner is unverified)', RT.uplink_envelope('pppoe-wan', 'l2tp'), [ 'l2tp' ]);
refused('PPTP', RT.uplink_envelope('pppoe-wan', 'pptp'), [ 'pptp' ]);
refused('an ip6tnl in another mode than ipip6', RT.uplink_envelope('ip6ip6', 'dslite'), [ 'ip6ip6' ]);
refused('WireGuard as the underlay', RT.uplink_envelope('wg0', 'wireguard'), [ 'wireguard' ]);
refused('a device kind that is no uplink', RT.uplink_envelope('clat', 'dhcp'), [ 'nat46' ]);
refused('a device that cannot be read', RT.uplink_envelope('nosuch', 'dhcp'), [ 'nosuch' ]);
refused('no bound device', RT.uplink_envelope(null, 'dhcp'), [ 'no bound device' ]);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ENVELOPE TESTS PASSED');
exit(fails ? 1 : 0);
