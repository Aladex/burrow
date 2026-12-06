#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Claim admission: which source networks a process-tunnel instance may
// protect. Every chain burrow loads that can drop is entered only by the
// engine's uid or by a device admitted here, so a wrong admission is how a
// guard would reach household traffic it has no business with. A network is
// admitted only when
//
//   1. it is LAN-side (routing.is_lan_side: not an uplink protocol, no
//      default route, not in an uplink zone, not reached through a way out,
//      not sharing its device with one);
//   2. it has exactly one device;
//   3. that device is in no uplink's device stack, and no uplink's device is
//      a port or parent of it (a DSA conduit shared below both is neither);
//   4. no other logical network declares that device;
//   5. no other enabled instance claims that device, in its configuration or
//      in the claims it has published.
//
// Anything that cannot be established refuses. The kernel's view comes from
// a fake `ip` answering from files, so the whole test runs in a child process
// with it first on PATH. Run via tests/run.sh.

'use strict';

import { writefile, readfile, mkdir, popen, chmod, unlink, symlink } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const BIN = RUN + '/claims-bin';

if (getenv('PVT_CLAIMS_CHILD') != '1') {
	mkdir(BIN);
	// The answers come from the directory named in BIN/current (a test
	// topology), or BIN itself. A file ok-<dev> holding n lets the link of
	// <dev> be read n more times; after that its query fails, as a device
	// query that stops answering between two walks.
	writefile(BIN + '/ip', '#!/bin/sh\n' +
		'd="' + BIN + '"\n' +
		'[ -f "$d/current" ] && d=$(cat "$d/current")\n' +
		'case "$*" in\n' +
		'  "-d -j link show dev "*) f="$d/link-${6}.json"\n' +
		'    if [ -f "$d/ok-${6}" ]; then n=$(cat "$d/ok-${6}"); [ "$n" -gt 0 ] || exit 1; ' +
		'echo $((n - 1)) > "$d/ok-${6}"; fi ;;\n' +
		'  "-j link show master "*) f="$d/members-${5}.json"; [ -f "$f" ] || { echo "[]"; exit 0; } ;;\n' +
		'  "-j -4 route get "*|"-j -6 route get "*) echo "$*" >> "' + BIN + '/route-get.log"; dst=$5; shift 5; ' +
		'f="$d/route-$dst.json"; ' +
		'[ "$1" = from ] && f="$d/route-$dst-$4-$2.json" ;;\n' +
		'  *) exit 1 ;;\n' +
		'esac\n' +
		'[ -f "$f" ] && cat "$f" || exit 1\n');
	chmod(BIN + '/ip', 0o755);
	let p = popen('PVT_CLAIMS_CHILD=1 BURROW_TEST_ROOT=' + RUN + '/claims-root PATH=' + BIN + ':' + getenv('PATH') +
		' ' + getenv('UCODE') + ' ' +
		getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

import { cursor } from 'uci';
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

function dev(name, o) {
	writefile(BIN + '/link-' + name + '.json', sprintf('%J', [ { ifname: name, ...(o || {}) } ]));
}
function ports(name, list) {
	writefile(BIN + '/members-' + name + '.json', sprintf('%J', map(list, (p) => ({ ifname: p }))));
}

// The kernel: a DSA switch whose conduit eth0 carries the LAN ports and the
// WAN port; a second port eth1 with the ISP's VLAN 7 on it; LAN bridges.
dev('eth0');
for (let p in [ 'lan1', 'lan2', 'lan3', 'lan4', 'wan' ])
	dev(p, { link: 'eth0', linkinfo: { info_kind: 'dsa' } });
dev('eth1');
dev('eth1.7', { link: 'eth1', linkinfo: { info_kind: 'vlan' } });
dev('br-lan', { linkinfo: { info_kind: 'bridge' } });
ports('br-lan', [ 'lan1', 'lan2' ]);
dev('br-guest', { linkinfo: { info_kind: 'bridge' } });
ports('br-guest', [ 'lan3' ]);
dev('br-mgmt', { linkinfo: { info_kind: 'bridge' } });
ports('br-mgmt', [ 'lan4', 'eth1.7' ]);
dev('wg0', { linkinfo: { info_kind: 'wireguard' } });
dev('br-odd', { linkinfo: { info_kind: 'bridge' } });
ports('br-odd', [ 'ghost' ]);

// netifd: two uplinks, the DHCP one on the ISP VLAN and a second on the DSA
// WAN port.
const DUMP = { interface: [
	{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1.7', device: 'eth1.7' },
	{ interface: 'wanb', up: true, proto: 'dhcp', l3_device: 'wan', device: 'wan' },
	{ interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan' }
] };

function network(extra) {
	let n = {
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan', ipaddr: '192.168.1.1/24' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest', ipaddr: '192.168.3.1/24' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1.7' },
		wanb: { '.type': 'interface', proto: 'dhcp', device: 'wan' },
		modem: { '.type': 'interface', proto: 'static', device: 'eth1', ipaddr: '192.168.100.2/24' },
		mgmt: { '.type': 'interface', proto: 'static', device: 'br-mgmt', ipaddr: '10.10.0.1/24' },
		odd: { '.type': 'interface', proto: 'static', device: 'br-odd', ipaddr: '10.11.0.1/24' },
		vpn: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow' },
		nodev: { '.type': 'interface', proto: 'static', ipaddr: '10.12.0.1/24' }
	};
	for (let k, v in (extra || {}))
		n[k] = v;
	return n;
}
function config(net, burrow) {
	global.MOCK_UCI = {
		network: net || network(),
		firewall: {
			zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'modem', 'mgmt', 'odd', 'nodev' ] },
			zg: { '.type': 'zone', name: 'guest', network: [ 'guest', 'guest2' ] },
			zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan', 'wanb' ] }
		},
		burrow: burrow || { main: { '.type': 'instance', interface: 'pv_main', enabled: '1' } },
		dhcp: {}
	};
	return cursor();
}
function admit(uci, nets, opts) {
	return RT.claim_admission(uci, 'main', nets, { data: DUMP, ...(opts || {}) });
}
function refused(res, net) {
	for (let r in res.refused)
		if (r.net == net)
			return r.why;
	return null;
}
function admitted(res, net) {
	for (let a in res.admitted)
		if (a.net == net)
			return a.device;
	return null;
}

// ── admitted ─────────────────────────────────────────────────────────────
{
	let res = admit(config(), [ 'guest', 'lan' ]);
	ok('a LAN-side bridge of its own is admitted, with its device', admitted(res, 'guest') == 'br-guest', res);
	ok('so is the LAN on ports whose DSA conduit also carries the WAN port', admitted(res, 'lan') == 'br-lan', res);
	ok('nothing is refused', length(res.refused) == 0, res);
}

// ── refused, each for its own reason ─────────────────────────────────────
{
	let res = admit(config(), [ 'wan', 'vpn', 'nodev', 'modem', 'mgmt', 'odd' ]);
	ok('a WAN network: refused, as an uplink', refused(res, 'wan') != null &&
		index(refused(res, 'wan'), 'dhcp') >= 0, res);
	ok('a tunnel interface: refused', refused(res, 'vpn') != null, res);
	ok('a network with no device: refused', refused(res, 'nodev') != null, res);
	ok('the VLAN parent of an uplink: refused, naming the uplink', refused(res, 'modem') != null &&
		index(refused(res, 'modem'), 'wan') >= 0, res);
	ok('a bridge that also carries the uplink\'s device: refused', refused(res, 'mgmt') != null &&
		index(refused(res, 'mgmt'), 'eth1.7') >= 0, res);
	ok('a device whose stack cannot be established: refused, saying so', refused(res, 'odd') != null &&
		index(refused(res, 'odd'), 'cannot be established') >= 0, res);
	ok('and none of them admitted', length(res.admitted) == 0, res);
}
{
	let uci = config(network({ guest2: { '.type': 'interface', proto: 'static', device: 'br-guest',
		ipaddr: '192.168.4.1/24' } }));
	let res = admit(uci, [ 'guest' ]);
	ok('two logical networks on one bridge: refused, naming the other', refused(res, 'guest') != null &&
		index(refused(res, 'guest'), 'guest2') >= 0, res);
}
{
	let uci = config(null, {
		main: { '.type': 'instance', interface: 'pv_main', enabled: '1' },
		other: { '.type': 'instance', interface: 'pv_other', enabled: '1', source_network: [ 'guest' ] },
		off: { '.type': 'instance', interface: 'pv_off', enabled: '0', source_network: [ 'lan' ] }
	});
	let res = admit(uci, [ 'guest', 'lan' ]);
	ok('a device another enabled instance claims: refused, naming it', refused(res, 'guest') != null &&
		index(refused(res, 'guest'), 'other') >= 0, res);
	ok('a disabled instance\'s configured claim does not count', admitted(res, 'lan') == 'br-lan', res);
	res = admit(uci, [ 'lan' ], { published: { off: [ 'br-lan' ] } });
	ok('but a claim another instance has published does', refused(res, 'lan') != null &&
		index(refused(res, 'lan'), 'off') >= 0, res);
	res = admit(uci, [ 'lan' ], { published: { main: [ 'br-lan' ] } });
	ok('the instance\'s own published claim is no conflict', admitted(res, 'lan') == 'br-lan', res);
}
// A device removed from the configuration after admission: no longer
// admitted (keeping the last safe claim published is the publisher's).
{
	let net = network();
	delete net.guest.device;
	let res = admit(config(net), [ 'guest' ]);
	ok('a network whose device was removed: refused', refused(res, 'guest') != null, res);
}
// Without the uplinks no device stack can be told apart from theirs.
{
	let res = RT.claim_admission(config(), 'main', [ 'guest' ], { data: null });
	ok('when netifd cannot be asked, nothing is admitted', length(res.admitted) == 0 &&
		refused(res, 'guest') != null, res);
}
// A network named twice, or not a network name at all.
{
	let res = admit(config(), [ 'guest', 'guest', 'bad name' ]);
	ok('a network named twice is admitted once', length(res.admitted) == 1, res);
	ok('a name that is no network name is refused', refused(res, 'bad name') != null, res);
}

// ── an uplink whose device stack cannot be read ─────────────────────────
// The WAN is up on eth1.7, whose parent is eth1; a static management network
// sits on eth1 itself. While eth1.7 can be read, eth1 is refused as part of
// the uplink. When it cannot, the uplink's stack is unknown, and nothing can
// be told apart from it: no claim is admitted, and the reason says which
// uplink and why. Neither when it fails at once, nor when a first walk of it
// succeeds and a later one fails.
{
	let res = admit(config(), [ 'modem' ]);
	ok('eth1.7 readable: eth1 is refused as the uplink\'s parent', refused(res, 'modem') != null &&
		index(refused(res, 'modem'), 'carries uplink wan') >= 0, res);
	writefile(BIN + '/ok-eth1.7', '0');
	res = admit(config(), [ 'modem', 'guest' ]);
	ok('eth1.7 unreadable: eth1 is not admitted', admitted(res, 'modem') == null && refused(res, 'modem') != null,
		res);
	ok('eth1.7 unreadable: nor is anything else, naming the uplink', length(res.admitted) == 0 &&
		index(refused(res, 'guest') || '', 'uplink wan') >= 0 &&
		index(refused(res, 'guest') || '', 'cannot be established') >= 0, res);
	// The uplink's own walk reads eth1.7 once; the claimed bridge over it
	// reads it again, and that second read fails.
	writefile(BIN + '/ok-eth1.7', '1');
	res = admit(config(), [ 'modem', 'mgmt', 'guest' ]);
	ok('eth1.7 read once, then unreadable: eth1 still refused as the uplink\'s parent',
		index(refused(res, 'modem') || '', 'carries uplink wan') >= 0, res);
	ok('and the bridge whose walk then fails is not admitted', admitted(res, 'mgmt') == null &&
		index(refused(res, 'mgmt') || '', 'cannot be established') >= 0, res);
	ok('a bridge apart from it still is', admitted(res, 'guest') == 'br-guest', res);
	unlink(BIN + '/ok-eth1.7');
}
// The other direction: a claimed bridge carrying eth1.7 as a port. With the
// uplink unreadable, it is not admitted either.
{
	writefile(BIN + '/ok-eth1.7', '0');
	let res = admit(config(), [ 'mgmt' ]);
	ok('a bridge over eth1.7 with eth1.7 unreadable: not admitted', length(res.admitted) == 0 &&
		refused(res, 'mgmt') != null, res);
	unlink(BIN + '/ok-eth1.7');
}
// An up interface that is not in a WAN zone but holds a default route may
// carry traffic out too: it is an uplink for admission.
{
	let dump = { interface: [ ...DUMP.interface,
		{ interface: 'modem', up: true, proto: 'static', l3_device: 'eth1', device: 'eth1',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.100.1' } ] } ] };
	let res = RT.claim_admission(config(), 'main', [ 'lan' ], { data: dump });
	ok('a default route outside the WAN zones does not hide an uplink: the LAN is still admitted',
		admitted(res, 'lan') == 'br-lan', res);
	let dump2 = { interface: [ ...DUMP.interface,
		{ interface: 'lanup', up: true, proto: 'dhcp', l3_device: 'br-guest', device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254' } ] } ] };
	res = RT.claim_admission(config(), 'main', [ 'guest' ], { data: dump2 });
	ok('a device that holds a default route is an uplink: refused', refused(res, 'guest') != null &&
		index(refused(res, 'guest'), 'lanup') >= 0, res);
}

// ── an uplink's carrier bridged into a claim ─────────────────────────────
// The guest bridge br-g2 has the DSA port `wan` among its ports. That port is
// the configured device of the WAN network: a DHCP WAN on it is in the
// uplink's own stack, but a PPPoE WAN dials over it from pppoe-wanb, which
// has no kernel parent. Either way the bridge carries the WAN's carrier and
// is refused, naming the network. The LAN on ports whose DSA conduit also
// carries `wan` stays admitted: the conduit is no network's device.
dev('lan4', { link: 'eth0', linkinfo: { info_kind: 'dsa' } });
dev('br-g2', { linkinfo: { info_kind: 'bridge' } });
ports('br-g2', [ 'lan4', 'wan' ]);
dev('pppoe-wanb', { linkinfo: { info_kind: 'ppp' } });
for (let c in [
	[ 'a DHCP WAN', 'dhcp', 'wan' ],
	[ 'a PPPoE WAN', 'pppoe', 'pppoe-wanb' ]
]) {
	let uci = config(network({ wanb: { '.type': 'interface', proto: c[1], device: 'wan' },
		g2: { '.type': 'interface', proto: 'static', device: 'br-g2', ipaddr: '192.168.5.1/24' } }));
	global.MOCK_UCI.firewall.zg.network = [ 'guest', 'g2' ];
	let dump = { interface: [ DUMP.interface[0],
		{ interface: 'wanb', up: true, proto: c[1], l3_device: c[2], device: c[2] }, DUMP.interface[2] ] };
	let res = RT.claim_admission(uci, 'main', [ 'g2', 'lan', 'guest' ], { data: dump });
	ok(c[0] + ' on the DSA port wan, that port bridged into a guest bridge: refused, naming the WAN',
		refused(res, 'g2') != null && index(refused(res, 'g2'), 'wanb') >= 0, res);
	ok(c[0] + ': the LAN on the same conduit and a separate guest are admitted',
		admitted(res, 'lan') == 'br-lan' && admitted(res, 'guest') == 'br-guest', res);
	// Down, the WAN is in no stack netifd reports: its configuration still
	// says which port it dials over.
	let down = { interface: [ DUMP.interface[0], DUMP.interface[2] ] };
	res = RT.claim_admission(uci, 'main', [ 'g2', 'lan' ], { data: down });
	ok(c[0] + ' that is down: the bridge over its port is still refused, naming it',
		index(refused(res, 'g2') || '', 'network wanb') >= 0 && admitted(res, 'lan') == 'br-lan', res);
}

// A port of the claimed bridge that a LAN-side network names as its device
// is no carrier of a way out: the bridge is admitted.
{
	let net = network({ p4: { '.type': 'interface', proto: 'static', device: 'lan4', ipaddr: '10.44.0.1/24' },
		g2: { '.type': 'interface', proto: 'static', device: 'br-g2', ipaddr: '192.168.5.1/24' } });
	delete net.wanb;
	let uci = config(net);
	global.MOCK_UCI.firewall.zg.network = [ 'guest', 'g2' ];
	global.MOCK_UCI.firewall.zl.network = [ 'lan', 'p4' ];
	let dump = { interface: [ DUMP.interface[0], DUMP.interface[2] ] };
	let res = RT.claim_admission(uci, 'main', [ 'g2' ], { data: dump });
	ok('a bridge whose port is the device of a LAN-side network: admitted', admitted(res, 'g2') == 'br-g2', res);
}

// A DHCPv6 WAN that is down still names its port: a bridge over eth1 is
// refused, naming it; the LAN and a separate guest are admitted.
{
	let uci = config(network({ wan6: { '.type': 'interface', proto: 'dhcpv6', device: 'eth1' },
		risk: { '.type': 'interface', proto: 'static', device: 'br-risk', ipaddr: '10.66.0.1/24' } }));
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'wan6' ];
	global.MOCK_UCI.firewall.zl.network = [ 'lan', 'risk' ];
	dev('br-risk', { linkinfo: { info_kind: 'bridge' } });
	ports('br-risk', [ 'eth1' ]);
	let dump = { interface: [ DUMP.interface[2], { interface: 'wan6', up: false, proto: 'dhcpv6' } ] };
	let res = RT.claim_admission(uci, 'main', [ 'risk', 'lan', 'guest' ], { data: dump });
	ok('a DHCPv6 WAN that is down: the bridge over its port is refused, naming it',
		index(refused(res, 'risk') || '', 'network wan6') >= 0, res);
	ok('and the LAN and a separate guest are admitted', admitted(res, 'lan') == 'br-lan' &&
		admitted(res, 'guest') == 'br-guest', res);
}

// ── a modem WAN, configured by its control device ────────────────────────
// Each modem protocol finds its data interface its own way, and the carrier
// is what it finds, as OpenWrt's handlers do:
//
//   * qmi, mbim: /sys/class/usbmisc/<cdc-wdm>/device/net;
//   * ncm: its `ifname` if set; else, by the control device, ttyACM* -> the
//     first sibling USB interface with a net/, tty* -> the same one level
//     further up, anything else -> usbmisc as qmi;
//
// qmi, ncm and directip follow a control device's symlinks first (their
// handlers' `readlink -f`), so /dev/modem or a /dev/serial/by-id/ alias of
// it is the same modem; mbim takes the name as it is written.
//   * directip: every net/ one level above the tty's interface;
//   * modemmanager: the net/ of the interfaces under its sysfs device path;
//   * 3g and other serial PPP: none. PPP runs over the tty; the 3g-<iface>
//     device is the live uplink's while it is up.
//
// A bridge over the data interface, and a claim on the data interface
// itself, are refused whether the WAN is up, down or absent from netifd. A
// control device of an Ethernet-data protocol that cannot be resolved
// refuses only what looks like a modem's data interface; one of a serial
// PPP protocol refuses nothing.
{
	const ROOT = RUN + '/claims-root';
	let mk = function(path) {
		let acc = '';
		for (let part in split(path, '/')) {
			if (part == '')
				continue;
			acc += '/' + part;
			mkdir(acc);
		}
	};
	let link = function(target, name) {
		mk(replace(name, /\/[^\/]+$/, ''));
		symlink(target, name);
	};
	// cdc-wdm0 on USB interface 1-1:1.4, wwan0 in its net/.
	mk(ROOT + '/sys/devices/usb1/1-1/1-1:1.4/usbmisc/cdc-wdm0');
	mk(ROOT + '/sys/devices/usb1/1-1/1-1:1.4/net/wwan0');
	link(ROOT + '/sys/devices/usb1/1-1/1-1:1.4', ROOT + '/sys/class/usbmisc/cdc-wdm0/device');
	// A composite USB device: ttyUSB2 on interface 2-1:1.2, an Ethernet
	// function usb0 on interface 2-1:1.0.
	mk(ROOT + '/sys/devices/usb2/2-1/2-1:1.2/ttyUSB2');
	mk(ROOT + '/sys/devices/usb2/2-1/2-1:1.0/net/usb0');
	link(ROOT + '/sys/devices/usb2/2-1/2-1:1.2/ttyUSB2', ROOT + '/sys/class/tty/ttyUSB2/device');
	// ttyACM0 (cdc_acm: the tty's device is the interface 4-1:1.0), its
	// data interface wwan4 on 4-1:1.1.
	mk(ROOT + '/sys/devices/usb4/4-1/4-1:1.0/tty/ttyACM0');
	mk(ROOT + '/sys/devices/usb4/4-1/4-1:1.1/net/wwan4');
	link(ROOT + '/sys/devices/usb4/4-1/4-1:1.0', ROOT + '/sys/class/tty/ttyACM0/device');
	// A serial PPP modem with no Ethernet function at all.
	mk(ROOT + '/sys/devices/usb5/5-1/5-1:1.0/ttyUSB7');
	link(ROOT + '/sys/devices/usb5/5-1/5-1:1.0/ttyUSB7', ROOT + '/sys/class/tty/ttyUSB7/device');
	// ModemManager: the USB device itself.
	mk(ROOT + '/sys/devices/usb3/3-1/3-1:1.4/net/wwan3');
	for (let d in [ 'wwan0', 'usb0', 'wwan3', 'wwan1', 'wwan4', 'wwan5', 'wwan-5.1' ])
		dev(d, {});
	dev('3g-wwan', { linkinfo: { info_kind: 'ppp' } });
	for (let b in [ 'br-q', 'br-s', 'br-a', 'br-m', 'br-u', 'br-n', 'br-d' ])
		dev(b, { linkinfo: { info_kind: 'bridge' } });
	ports('br-q', [ 'wwan0' ]);
	ports('br-s', [ 'usb0' ]);
	ports('br-a', [ 'wwan4' ]);
	ports('br-m', [ 'wwan3' ]);
	ports('br-u', [ 'wwan1' ]);
	ports('br-n', [ 'wwan5' ]);
	ports('br-d', [ 'wwan-5.1' ]);
	let modem = function(wwan, risk) {
		let uci = config(network({ wwan: { '.type': 'interface', ...wwan },
			risk: { '.type': 'interface', proto: 'static', device: risk, ipaddr: '10.67.0.1/24' } }));
		global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'wwan' ];
		global.MOCK_UCI.firewall.zl.network = [ 'lan', 'risk' ];
		return uci;
	};
	for (let c in [
		[ 'a QMI WAN on /dev/cdc-wdm0', { proto: 'qmi', device: '/dev/cdc-wdm0' }, 'br-q', 'wwan0' ],
		[ 'an MBIM WAN on /dev/cdc-wdm0', { proto: 'mbim', device: '/dev/cdc-wdm0' }, 'br-q', 'wwan0' ],
		[ 'an NCM WAN on /dev/ttyUSB2', { proto: 'ncm', device: '/dev/ttyUSB2' }, 'br-s', 'usb0' ],
		[ 'an NCM WAN on /dev/ttyACM0', { proto: 'ncm', device: '/dev/ttyACM0' }, 'br-a', 'wwan4' ],
		[ 'an NCM WAN with its ifname set', { proto: 'ncm', device: '/dev/ttyUSB9', ifname: 'wwan5' }, 'br-n', 'wwan5' ],
		// A kernel device name, not a netifd interface name: hyphens and dots.
		[ 'an NCM WAN with its ifname set to a name with a hyphen and a dot',
			{ proto: 'ncm', device: '/dev/ttyUSB9', ifname: 'wwan-5.1' }, 'br-d', 'wwan-5.1' ],
		[ 'a DirectIP WAN on /dev/ttyUSB2', { proto: 'directip', device: '/dev/ttyUSB2' }, 'br-s', 'usb0' ],
		[ 'a ModemManager WAN on its sysfs path', { proto: 'modemmanager', device: '/sys/devices/usb3/3-1' }, 'br-m',
			'wwan3' ]
	]) {
		for (let claim in [ [ 'a bridge over', c[2] ], [ 'a claim on', c[3] ] ]) {
			let uci = modem(c[1], claim[1]);
			for (let st in [
				[ 'absent from netifd', [ DUMP.interface[2] ] ],
				[ 'down', [ DUMP.interface[2], { interface: 'wwan', up: false, proto: c[1].proto, l3_device: c[3] } ] ],
				[ 'up', [ DUMP.interface[2], { interface: 'wwan', up: true, proto: c[1].proto, l3_device: c[3],
					device: c[3] } ] ]
			]) {
				let res = RT.claim_admission(uci, 'main', [ 'risk', 'guest' ], { data: { interface: st[1] } });
				// Refused for the resolved data interface itself, not by the
				// fallback for a modem that could not be resolved.
				let want = (claim[1] == c[3] && st[0] != 'up') ? c[3] + ' is the device of network wwan'
					: (st[0] == 'up') ? c[3] + ', the device of uplink wwan' : 'built on ' + c[3] +
						', which is the device of network wwan';
				if (claim[1] == c[3] && st[0] == 'up')
					want = 'carries uplink wwan';
				ok(sprintf('%s, %s: %s its data interface %s is refused, naming it', c[0], st[0], claim[0], c[3]),
					index(refused(res, 'risk') || '', want) >= 0, res);
				ok(sprintf('%s, %s, %s it: a plain guest is admitted', c[0], st[0], claim[0]),
					admitted(res, 'guest') == 'br-guest', res);
			}
		}
	}
	// A resolved QMI modem leaves an unrelated USB Ethernet LAN alone.
	{
		let res = RT.claim_admission(modem({ proto: 'qmi', device: '/dev/cdc-wdm0' }, 'br-s'), 'main', [ 'risk' ],
			{ data: { interface: [ DUMP.interface[2] ] } });
		ok('a resolved QMI modem: a bridge over an unrelated usb0 is admitted', admitted(res, 'risk') == 'br-s', res);
	}
	// Serial PPP: no Ethernet carrier, and nothing unresolved, whether the
	// device has a sibling Ethernet function or none, down or dialled up.
	for (let c in [
		[ 'a 3G WAN on a composite device with an Ethernet function', { proto: '3g', device: '/dev/ttyUSB2' } ],
		[ 'a serial PPP modem with no Ethernet function', { proto: '3g', device: '/dev/ttyUSB7' } ],
		[ 'a PPP WAN on a tty', { proto: 'ppp', device: '/dev/ttyUSB7' } ]
	]) {
		for (let st in [
			[ 'down', [ DUMP.interface[2] ] ],
			[ 'up', [ DUMP.interface[2], { interface: 'wwan', up: true, proto: c[1].proto, l3_device: '3g-wwan',
				device: '3g-wwan' } ] ]
		]) {
			for (let claim in [ 'br-s', 'usb0' ]) {
				let res = RT.claim_admission(modem(c[1], claim), 'main', [ 'risk', 'guest' ],
					{ data: { interface: st[1] } });
				ok(sprintf('%s, %s: a LAN on %s (usb0 is no PPP carrier) is admitted', c[0], st[0], claim),
					admitted(res, 'risk') == claim && admitted(res, 'guest') == 'br-guest', res);
			}
		}
	}
	// Aliases of a control device: /dev/modem, and a /dev/serial/by-id/
	// name two levels down, both symlinks to the native node. The modem's
	// data interface is refused as for the native name, and an unrelated USB
	// Ethernet LAN (usb9) is admitted, as a bridge and directly.
	mk(ROOT + '/dev/serial/by-id');
	writefile(ROOT + '/dev/cdc-wdm0', '');
	writefile(ROOT + '/dev/ttyUSB2', '');
	symlink(ROOT + '/dev/cdc-wdm0', ROOT + '/dev/modem');
	symlink('../../cdc-wdm0', ROOT + '/dev/serial/by-id/usb-Vendor_Modem-if04');
	symlink(ROOT + '/dev/ttyUSB2', ROOT + '/dev/modem-tty');
	symlink('../../ttyUSB2', ROOT + '/dev/serial/by-id/usb-Vendor_Modem-if02-port0');
	dev('usb9', {});
	dev('br-x', { linkinfo: { info_kind: 'bridge' } });
	ports('br-x', [ 'usb9' ]);
	for (let c in [
		[ 'qmi', '/dev/cdc-wdm0', 'br-q', 'wwan0' ],
		[ 'qmi', '/dev/modem', 'br-q', 'wwan0' ],
		[ 'qmi', '/dev/serial/by-id/usb-Vendor_Modem-if04', 'br-q', 'wwan0' ],
		[ 'ncm', '/dev/ttyUSB2', 'br-s', 'usb0' ],
		[ 'ncm', '/dev/modem-tty', 'br-s', 'usb0' ],
		[ 'ncm', '/dev/serial/by-id/usb-Vendor_Modem-if02-port0', 'br-s', 'usb0' ],
		[ 'directip', '/dev/ttyUSB2', 'br-s', 'usb0' ],
		[ 'directip', '/dev/modem-tty', 'br-s', 'usb0' ],
		[ 'directip', '/dev/serial/by-id/usb-Vendor_Modem-if02-port0', 'br-s', 'usb0' ]
	]) {
		let name = sprintf('%s on %s', c[0], c[1]);
		let res = RT.claim_admission(modem({ proto: c[0], device: c[1] }, c[2]), 'main', [ 'risk', 'guest' ],
			{ data: { interface: [ DUMP.interface[2] ] } });
		ok(name + ', down: the bridge over its data interface ' + c[3] + ' is refused as its carrier',
			index(refused(res, 'risk') || '', 'built on ' + c[3] + ', which is the device of network wwan') >= 0, res);
		for (let lan in [ 'br-x', 'usb9' ]) {
			res = RT.claim_admission(modem({ proto: c[0], device: c[1] }, lan), 'main', [ 'risk' ],
				{ data: { interface: [ DUMP.interface[2] ] } });
			ok(name + ': an unrelated USB LAN on ' + lan + ' is admitted', admitted(res, 'risk') == lan, res);
		}
	}
	// mbim's handler does not follow the alias: under /dev/modem it finds no
	// usbmisc device, and neither does this. The modem counts as
	// unresolved: what looks like its data interface is refused, the guest
	// is admitted.
	{
		let res = RT.claim_admission(modem({ proto: 'mbim', device: '/dev/modem' }, 'br-q'), 'main', [ 'risk', 'guest' ],
			{ data: { interface: [ DUMP.interface[2] ] } });
		ok('mbim on /dev/modem: unresolved, as for its handler; the bridge over wwan0 is refused saying so',
			index(refused(res, 'risk') || '', 'control device /dev/modem could not be resolved') >= 0, res);
		ok('mbim on /dev/modem: the guest is admitted', admitted(res, 'guest') == 'br-guest', res);
		// Its handler does take the base name of whatever path is written:
		// a nested path ending in cdc-wdm0 is that modem.
		res = RT.claim_admission(modem({ proto: 'mbim', device: '/dev/usb/cdc-wdm0' }, 'br-q'), 'main', [ 'risk' ],
			{ data: { interface: [ DUMP.interface[2] ] } });
		ok('mbim on /dev/usb/cdc-wdm0: its base name is the modem; the bridge over wwan0 is refused as its carrier',
			index(refused(res, 'risk') || '', 'built on wwan0, which is the device of network wwan') >= 0, res);
	}
	// NCM on a USB device with two network functions: the handler takes the
	// first interface's net/ (eth6); a LAN on the second (usb6) is not its.
	mk(ROOT + '/sys/devices/usb6/6-1/6-1:1.2/ttyUSB8');
	mk(ROOT + '/sys/devices/usb6/6-1/6-1:1.0/net/eth6');
	mk(ROOT + '/sys/devices/usb6/6-1/6-1:1.1/net/usb6');
	link(ROOT + '/sys/devices/usb6/6-1/6-1:1.2/ttyUSB8', ROOT + '/sys/class/tty/ttyUSB8/device');
	for (let d in [ 'eth6', 'usb6' ])
		dev(d, {});
	for (let b in [ 'br-e6', 'br-u6' ])
		dev(b, { linkinfo: { info_kind: 'bridge' } });
	ports('br-e6', [ 'eth6' ]);
	ports('br-u6', [ 'usb6' ]);
	{
		let res = RT.claim_admission(modem({ proto: 'ncm', device: '/dev/ttyUSB8' }, 'br-e6'), 'main', [ 'risk' ],
			{ data: { interface: [ DUMP.interface[2] ] } });
		ok('NCM with two network functions: the bridge over the first (eth6) is refused',
			index(refused(res, 'risk') || '', 'built on eth6, which is the device of network wwan') >= 0, res);
		for (let lan in [ 'br-u6', 'usb6' ]) {
			res = RT.claim_admission(modem({ proto: 'ncm', device: '/dev/ttyUSB8' }, lan), 'main', [ 'risk' ],
				{ data: { interface: [ DUMP.interface[2] ] } });
			ok('NCM with two network functions: a LAN on the second (' + lan + ') is admitted',
				admitted(res, 'risk') == lan, res);
		}
	}

	// A control device that sysfs does not resolve, of a protocol whose data
	// interface is Ethernet: a bridge over a modem-like device, and a claim
	// on one, are refused; the guest and the LAN are admitted.
	for (let claim in [ [ 'a bridge over a modem-like device', 'br-u' ], [ 'a claim on a modem-like device', 'wwan1' ] ]) {
		let uci = modem({ proto: 'qmi', device: '/dev/cdc-wdm1' }, claim[1]);
		let res = RT.claim_admission(uci, 'main', [ 'risk', 'guest', 'lan' ], { data: { interface: [ DUMP.interface[2] ] } });
		ok('an unresolvable QMI control device: ' + claim[0] + ' is refused, saying why',
			index(refused(res, 'risk') || '', 'cdc-wdm1') >= 0, res);
		ok('an unresolvable QMI control device, ' + claim[0] + ': the guest and the LAN are admitted',
			admitted(res, 'guest') == 'br-guest' && admitted(res, 'lan') == 'br-lan', res);
	}
}

// ── every spelling of a WAN-side zone ────────────────────────────────────
// An IPv6-only WAN in a zone named wan6 that masquerades IPv6 (masq6), with
// no default route in netifd's answer yet: it is an uplink all the same,
// whether netifd lists it in the zone or the zone comes from its data.
function v6_zone_config(listed, zone) {
	global.MOCK_UCI = {
		network: network({ wan: { '.type': 'interface', proto: 'dhcpv6', device: 'eth1.7' } }),
		firewall: {
			zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'modem', 'mgmt', 'odd', 'nodev' ] },
			zg: { '.type': 'zone', name: 'guest', network: [ 'guest' ] },
			zw: { '.type': 'zone', ...zone, network: listed ? [ 'wan' ] : [] }
		},
		burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1' } },
		dhcp: {}
	};
	return cursor();
}
for (let zc in [ [ 'wan6/masq6', { name: 'wan6', masq6: '1' } ], [ 'masq6', { name: 'isp', masq6: '1' } ],
	[ 'wan6', { name: 'wan6' } ] ])
for (let listed in [ true, false ]) {
	let how = (listed ? 'listed in a ' : 'placed by its data in a ') + zc[0] + ' zone';
	let wan = { interface: 'wan', up: true, proto: 'dhcpv6', l3_device: 'eth1.7', device: 'eth1.7' };
	if (!listed)
		wan.data = { zone: zc[1].name };
	let dump = { interface: [ wan, DUMP.interface[2] ] };
	let res = RT.claim_admission(v6_zone_config(listed, zc[1]), 'main', [ 'modem', 'guest' ], { data: dump });
	ok('an IPv6 WAN ' + how + ', readable: its VLAN parent is refused', index(refused(res, 'modem') || '',
		'carries uplink wan') >= 0, res);
	ok('an IPv6 WAN ' + how + ', readable: a separate guest is admitted', admitted(res, 'guest') == 'br-guest', res);
	writefile(BIN + '/ok-eth1.7', '0');
	res = RT.claim_admission(v6_zone_config(listed, zc[1]), 'main', [ 'modem', 'guest' ], { data: dump });
	unlink(BIN + '/ok-eth1.7');
	ok('an IPv6 WAN ' + how + ', unreadable: nothing is admitted, naming it', length(res.admitted) == 0 &&
		index(refused(res, 'modem') || '', 'uplink wan') >= 0, res);
}

// ── a VPN of the user's own beside the WAN ───────────────────────────────
// A userspace VPN on tun0, or a WireGuard device netifd does not manage
// (proto none), in the WAN zone and holding a default route. The kernel
// reports such a device positively: an overlay with no lower device. It is
// an uplink of one known layer, not an unknown one, so a separate guest is
// still admitted; its own network, and a network on the device itself, are
// not.
dev('tun0', { linkinfo: { info_kind: 'tun' } });
dev('wg9', { linkinfo: { info_kind: 'wireguard' } });
dev('gre9', { linkinfo: { info_kind: 'gre', info_data: { remote: '198.51.100.7' } } });
for (let c in [ [ 'tun0', 'a userspace VPN on tun0' ], [ 'wg9', 'a WireGuard device of the user\'s' ] ]) {
	let vpn = { interface: 'myvpn', up: true, proto: 'none', l3_device: c[0], device: c[0], data: { zone: 'wan' },
		route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0' } ] };
	let dump = { interface: [ ...DUMP.interface, vpn ] };
	let uci = config(network({ myvpn: { '.type': 'interface', proto: 'none', device: c[0] },
		onvpn: { '.type': 'interface', proto: 'static', device: c[0], ipaddr: '10.8.0.2/24' } }));
	let res = RT.claim_admission(uci, 'main', [ 'guest', 'myvpn', 'onvpn' ], { data: dump });
	ok(c[1] + ' beside the WAN: a separate guest is admitted', admitted(res, 'guest') == 'br-guest', res);
	ok(c[1] + ': its own network is refused', refused(res, 'myvpn') != null, res);
	ok(c[1] + ': a network on the device itself is refused', refused(res, 'onvpn') != null, res);
}
// A WireGuard device tied to another network namespace: what carries it
// there cannot be seen, so it stays unknown.
{
	dev('wg8', { link_netnsid: 0, linkinfo: { info_kind: 'wireguard' } });
	let vpn = { interface: 'nsvpn', up: true, proto: 'none', l3_device: 'wg8', device: 'wg8', data: { zone: 'wan' } };
	let res = RT.claim_admission(config(), 'main', [ 'guest' ], { data: { interface: [ ...DUMP.interface, vpn ] } });
	ok('an uplink on a WireGuard device of another namespace: nothing admitted', length(res.admitted) == 0 &&
		index(refused(res, 'guest') || '', 'uplink nsvpn') >= 0, res);
}
// A tunnel kind whose lower device the kernel does not report and burrow
// cannot derive (GRE without a bound device) stays unknown: nothing admitted.
{
	let vpn = { interface: 'gre', up: true, proto: 'gre', l3_device: 'gre9', device: 'gre9', data: { zone: 'wan' } };
	let res = RT.claim_admission(config(), 'main', [ 'guest' ], { data: { interface: [ ...DUMP.interface, vpn ] } });
	ok('an uplink on GRE, whose lower device is unknown: nothing admitted', length(res.admitted) == 0 &&
		index(refused(res, 'guest') || '', 'uplink gre') >= 0, res);
}

// ── every kind of uplink ─────────────────────────────────────────────────
// For each shape a WAN takes, a LAN bridge on DSA ports and a guest bridge
// are admitted, and the uplink's own network is refused. Each topology is a
// directory of its own.
function topology(name, devs, ports_of, routes) {
	let d = BIN + '/topo-' + name;
	mkdir(d);
	for (let n, o in devs)
		writefile(d + '/link-' + n + '.json', sprintf('%J', [ { ifname: n, ...o } ]));
	for (let n, list in (ports_of || {}))
		writefile(d + '/members-' + n + '.json', sprintf('%J', map(list, (p) => ({ ifname: p }))));
	for (let a, dv in (routes || {}))
		writefile(d + '/route-' + a + '.json', sprintf('%J', [ { dst: a, dev: dv } ]));
	writefile(BIN + '/current', d);
}
const LANSIDE = {
	eth0: {},
	lan1: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
	lan2: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
	lan3: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
	'br-lan': { linkinfo: { info_kind: 'bridge' } },
	'br-guest': { linkinfo: { info_kind: 'bridge' } }
};
const LANPORTS = { 'br-lan': [ 'lan1', 'lan2' ], 'br-guest': [ 'lan3' ] };
const AFTR = '2001:db8::aftr';
for (let c in [
	{ name: 'ethernet', devs: { eth1: {} }, up: [ [ 'wan', 'dhcp', 'eth1' ] ],
		uci: { wan: { proto: 'dhcp', device: 'eth1' } }, own: [ 'wan' ] },
	{ name: 'vlan', devs: { eth1: {}, 'eth1.7': { link: 'eth1', linkinfo: { info_kind: 'vlan' } } },
		up: [ [ 'wan', 'dhcp', 'eth1.7' ] ], uci: { wan: { proto: 'dhcp', device: 'eth1.7' } }, own: [ 'wan' ] },
	{ name: 'bridge member', devs: { eth1: {}, 'br-wan': { linkinfo: { info_kind: 'bridge' } } },
		ports: { 'br-wan': [ 'eth1' ] },
		up: [ [ 'wan', 'dhcp', 'br-wan' ] ], uci: { wan: { proto: 'dhcp', device: 'br-wan' } }, own: [ 'wan' ] },
	{ name: 'bond', devs: { eth1: {}, eth2: {}, bond0: { linkinfo: { info_kind: 'bond' } } },
		ports: { bond0: [ 'eth1', 'eth2' ] },
		up: [ [ 'wan', 'dhcp', 'bond0' ] ], uci: { wan: { proto: 'dhcp', device: 'bond0' } }, own: [ 'wan' ] },
	{ name: 'DSA port', devs: { wan: { link: 'eth0', linkinfo: { info_kind: 'dsa' } } },
		up: [ [ 'wan', 'dhcp', 'wan' ] ], uci: { wan: { proto: 'dhcp', device: 'wan' } }, own: [ 'wan' ] },
	{ name: 'PPPoE', devs: { wan: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
		'pppoe-wan': { linkinfo: { info_kind: 'ppp' } } },
		up: [ [ 'wan', 'pppoe', 'pppoe-wan' ] ], uci: { wan: { proto: 'pppoe', device: 'wan' } }, own: [ 'wan' ] },
	{ name: 'LTE wwan0', devs: { wwan0: {} },
		up: [ [ 'wwan', 'qmi', 'wwan0' ] ], uci: { wwan: { proto: 'qmi', device: '/dev/cdc-wdm0' } },
		own: [ 'wwan' ] },
	{ name: 'LTE rmnet', devs: { rmnet_ipa0: {}, rmnet_data0: { link: 'rmnet_ipa0',
		linkinfo: { info_kind: 'rmnet' } } },
		up: [ [ 'wwan', 'qmi', 'rmnet_data0' ] ], uci: { wwan: { proto: 'qmi', device: '/dev/cdc-wdm0' } },
		own: [ 'wwan' ] },
	{ name: 'DS-Lite with tunlink', devs: { eth1: {}, 'ds-wan_4': { link: 'eth1', linkinfo: { info_kind: 'ip6tnl',
		info_data: { proto: 'ipip6', remote: AFTR, local: '2001:db8::2' } } } },
		up: [ [ 'wan6', 'dhcpv6', 'eth1' ], [ 'wan_4', 'dslite', 'ds-wan_4', 'wan' ] ],
		uci: { wan6: { proto: 'dhcpv6', device: 'eth1' }, wan: { proto: 'dslite', tunlink: 'wan6',
			peeraddr: AFTR } }, own: [ 'wan6', 'wan' ] },
	{ name: 'DS-Lite without tunlink', devs: { eth1: {}, 'ds-wan_4': { linkinfo: { info_kind: 'ip6tnl',
		info_data: { proto: 'ipip6', remote: AFTR, local: '2001:db8::2' } } } }, routes: { [AFTR]: 'eth1' },
		up: [ [ 'wan6', 'dhcpv6', 'eth1' ], [ 'wan_4', 'dslite', 'ds-wan_4', 'wan' ] ],
		uci: { wan6: { proto: 'dhcpv6', device: 'eth1' }, wan: { proto: 'dslite', peeraddr: AFTR } },
		own: [ 'wan6', 'wan' ] },
	{ name: 'MAP-E', devs: { eth1: {}, 'map-wan': { link: 'eth1', linkinfo: { info_kind: 'ip6tnl',
		info_data: { proto: 'ipip6', remote: '2001:db8::br', local: '2001:db8::3' } } } },
		up: [ [ 'wan6', 'dhcpv6', 'eth1' ], [ 'wan_', 'map', 'map-wan', 'wan' ] ],
		uci: { wan6: { proto: 'dhcpv6', device: 'eth1' }, wan: { proto: 'map', tunlink: 'wan6' } },
		own: [ 'wan6', 'wan' ] },
	{ name: 'IPIP', devs: { eth1: {}, 'ipip-wan': { linkinfo: { info_kind: 'ipip',
		info_data: { remote: '198.51.100.9', local: '203.0.113.5' } } } }, routes: { '198.51.100.9': 'eth1' },
		up: [ [ 'wanb', 'dhcp', 'eth1' ], [ 'wan', 'ipip', 'ipip-wan' ] ],
		uci: { wanb: { proto: 'dhcp', device: 'eth1' }, wan: { proto: 'ipip', peeraddr: '198.51.100.9' } },
		own: [ 'wanb', 'wan' ] },
	{ name: 'DSA conduit and DS-Lite on eth1', devs: { eth1: {}, wan: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
		'ds-wan_4': { link: 'eth1', linkinfo: { info_kind: 'ip6tnl',
			info_data: { proto: 'ipip6', remote: AFTR, local: '2001:db8::2' } } } },
		up: [ [ 'wan6', 'dhcpv6', 'eth1' ], [ 'wan_4', 'dslite', 'ds-wan_4', 'wan' ], [ 'wanb', 'dhcp', 'wan' ] ],
		uci: { wan6: { proto: 'dhcpv6', device: 'eth1' }, wan: { proto: 'dslite', tunlink: 'wan6', peeraddr: AFTR },
			wanb: { proto: 'dhcp', device: 'wan' } }, own: [ 'wan6', 'wan', 'wanb' ] }
]) {
	// The probe: a LAN-side bridge of its own, nothing about it a way out as
	// far as the configuration can tell, but built on the first uplink's
	// device. Only the uplink check can refuse it.
	let devs = { ...LANSIDE, ...c.devs, 'br-probe': { linkinfo: { info_kind: 'bridge' } } };
	let pts = { ...LANPORTS, ...(c.ports || {}), 'br-probe': [ c.up[0][2] ] };
	topology(replace(c.name, /[^a-zA-Z0-9]/g, '_'), devs, pts, c.routes);
	let dump = { interface: [ { interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan' },
		{ interface: 'guest', up: true, proto: 'static', l3_device: 'br-guest', device: 'br-guest' } ] };
	let wannets = [];
	for (let u in c.up) {
		let ifc = { interface: u[0], up: true, proto: u[1], l3_device: u[2], device: u[2] };
		if (u[3])
			ifc.data = { zone: u[3] };
		else
			push(wannets, u[0]);
		push(dump.interface, ifc);
	}
	let net = {
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan', ipaddr: '192.168.1.1/24' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest', ipaddr: '192.168.3.1/24' },
		probe: { '.type': 'interface', proto: 'static', device: 'br-probe', ipaddr: '10.99.0.1/24' }
	};
	for (let n, o in c.uci)
		net[n] = { '.type': 'interface', ...o };
	global.MOCK_UCI = { network: net, burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1' } },
		firewall: {
			zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'probe' ] },
			zg: { '.type': 'zone', name: 'guest', network: [ 'guest' ] },
			zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ ...wannets, ...keys(c.uci) ] }
		}, dhcp: {} };
	let res = RT.claim_admission(cursor(), 'main', [ 'lan', 'guest', 'probe', ...c.own ], { data: dump });
	ok(c.name + ': a bridge built on the uplink\'s device is refused by the uplink check',
		index(refused(res, 'probe') || '', 'the device of uplink ' + c.up[0][0]) >= 0, res);
	ok(c.name + ': the LAN and the guest bridge are admitted',
		admitted(res, 'lan') == 'br-lan' && admitted(res, 'guest') == 'br-guest', res);
	let all_own = true;
	for (let n in c.own)
		if (refused(res, n) == null)
			all_own = false;
	ok(c.name + ': the uplink\'s own network is refused', all_own && length(res.admitted) == 2, res);
}
unlink(BIN + '/current');

// ── before netifd: admission from the configuration alone ────────────────
// At boot the guards load before netifd has brought anything up: no answer
// from it, and the bridges may not exist yet. Admission then judges only
// what the configuration says: the network is LAN-side, has one device,
// shares it with no other network or instance, and neither that device nor
// a port the configuration gives it is the configured device of a way out.
{
	let net = network({
		g3: { '.type': 'interface', proto: 'static', device: 'br-g3', ipaddr: '192.168.7.1/24' },
		g4: { '.type': 'interface', proto: 'static', device: 'br-g4', ipaddr: '192.168.8.1/24' },
		pw: { '.type': 'interface', proto: 'pppoe', device: 'wan' },
		d3: { '.type': 'device', name: 'br-g3', type: 'bridge', ports: [ 'lan9' ] },
		d4: { '.type': 'device', name: 'br-g4', type: 'bridge', ports: [ 'lan8', 'wan' ] }
	});
	let uci = config(net);
	global.MOCK_UCI.firewall.zg.network = [ 'guest', 'g3', 'g4' ];
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'pw' ];
	let res = RT.claim_admission(uci, 'main', [ 'g3', 'g4', 'wan', 'modem' ],
		{ data: null, config_only: true });
	ok('before netifd: a LAN-side bridge that does not exist yet is admitted from the configuration',
		admitted(res, 'g3') == 'br-g3', res);
	ok('before netifd: a bridge configured with a WAN\'s port is refused, naming the port\'s network',
		index(refused(res, 'g4') || '', 'is built on wan, which is the device of network') >= 0, res);
	ok('before netifd: a WAN network is refused', refused(res, 'wan') != null, res);
	ok('before netifd: the parent of the WAN\'s VLAN (eth1 under eth1.7) is refused, naming the WAN',
		index(refused(res, 'modem') || '', 'network wan') >= 0, res);
}

// ── kernel evidence that a claimed device has become a way out ───────────
// Only the kernel's own route lookups for the router's own traffic are
// evidence; the configuration never is, whatever it says, and no lookup is
// made for a packet with a source or an ingress chosen here.
{
	let route = function(key, answer) {
		let f = BIN + '/route-' + key + '.json';
		if (answer == null)
			unlink(f);
		else
			writefile(f, sprintf('%J', [ answer ]));
	};
	let net = network({ guest: { '.type': 'interface', proto: 'dhcp', device: 'br-guest' } });
	config(net);
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'guest' ];
	ok('a guest turned into a DHCP WAN in the WAN zone, the kernel answering nothing: no evidence',
		RT.kernel_way_out('br-guest') == null);
	route('1.1.1.1', { dst: '1.1.1.1', dev: 'eth1.7' });
	ok('the router\'s own lookup through the WAN: no evidence', RT.kernel_way_out('br-guest') == null);
	route('1.1.1.1', { dst: '1.1.1.1', dev: 'br-guest' });
	let ev = RT.kernel_way_out('br-guest');
	ok('the router\'s own lookup through the guest\'s bridge: evidence that names the lookup',
		index(ev || '', '1.1.1.1 through br-guest') >= 0, ev);
	route('1.1.1.1', { dst: '1.1.1.1', dev: 'eth1.7' });
	for (let src in [ '192.168.1.2', '192.168.1.100' ])
		route('1.1.1.1-br-lan-' + src, { dst: '1.1.1.1', from: src, iif: 'br-lan', dev: 'br-guest' });
	unlink(BIN + '/route-get.log');
	ok('the LAN\'s traffic routed through the guest\'s bridge, the router\'s own through the WAN: no evidence',
		RT.kernel_way_out('br-guest') == null);
	let asked = readfile(BIN + '/route-get.log') || '';
	ok('and only the router\'s own lookups are made (no source, no ingress)',
		asked != '' && index(asked, ' from ') < 0 && index(asked, ' iif ') < 0, asked);
	for (let src in [ '192.168.1.2', '192.168.1.100' ])
		route('1.1.1.1-br-lan-' + src, null);
	route('1.1.1.1', null);
	// A claimed device whose stack cannot be walked: what the walk did
	// establish, and the device itself, are still its stack; a lookup
	// through anything else is no evidence.
	writefile(BIN + '/link-br-odd2.json', sprintf('%J', [ { ifname: 'br-odd2', linkinfo: { info_kind: 'frobnicator' } } ]));
	route('1.1.1.1', { dst: '1.1.1.1', dev: 'eth1.7' });
	ok('a device of an unknown kind, the router\'s lookup through the WAN: no evidence',
		RT.kernel_way_out('br-odd2') == null);
	ok('a device the kernel does not describe, the router\'s lookup through the WAN: no evidence',
		RT.kernel_way_out('br-missing') == null);
	route('1.1.1.1', { dst: '1.1.1.1', dev: 'br-missing' });
	ok('a device the kernel does not describe, the router\'s lookup through it: evidence',
		RT.kernel_way_out('br-missing') != null);
	unlink(BIN + '/link-br-odd2.json');
	route('1.1.1.1', null);
	config(network({ g2: { '.type': 'interface', proto: 'pppoe', device: 'br-g2' } }));
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'g2' ];
	ok('the configured device of a way-out network, the kernel answering nothing: no evidence',
		RT.kernel_way_out('br-g2') == null);
	config();
	ok('a device in an up uplink\'s stack, the kernel answering nothing: no evidence', RT.kernel_way_out('eth1') == null);
	ok('no device: no evidence', RT.kernel_way_out(null) == null);
}

// ── a WAN that names no device ───────────────────────────────────────────
// Native `proto wwan` names a USB bus, not a device: its handler finds the
// modem there and its data device at runtime. Before netifd, the bus is
// resolved through sysfs to the data devices; when it cannot be, the WAN is
// an unresolved modem and nothing that looks like a modem's data device is
// admitted. No way-out network is ever left out.
{
	const ROOT = RUN + '/claims-root';
	popen('mkdir -p ' + ROOT + '/sys/bus/usb/devices').close();
	symlink(ROOT + '/sys/devices/usb1/1-1', ROOT + '/sys/bus/usb/devices/1-1');
	for (let c in [ [ '1-1', 'resolvable', 'is the device of network wan' ],
	                [ '9-9', 'not resolvable', 'could not be resolved' ] ]) {
		let net = network({
			wan: { '.type': 'interface', proto: 'wwan', bus: c[0] },
			admin: { '.type': 'interface', proto: 'static', device: 'wwan0', ipaddr: '192.168.100.2/24' }
		});
		let uci = config(net);
		global.MOCK_UCI.firewall.zl.network = [ 'lan', 'admin' ];
		let res = RT.claim_admission(uci, 'main', [ 'admin', 'guest' ], { data: null, config_only: true });
		ok('before netifd, a native wwan WAN on bus ' + c[0] + ' (' + c[1] + '): its data device is not admitted',
			admitted(res, 'admin') == null && index(refused(res, 'admin') || '', c[2]) >= 0, res);
		ok('before netifd, a native wwan WAN (' + c[1] + '): a separate guest is admitted',
			admitted(res, 'guest') == 'br-guest', res);
		res = RT.claim_admission(uci, 'main', [ 'admin' ], { data: { interface: [ DUMP.interface[2] ] } });
		ok('with netifd, the wwan WAN down (' + c[1] + '): its data device is not admitted either',
			admitted(res, 'admin') == null, res);
	}
}

// An 802.1ad VLAN carries a WAN: its parent is not admitted before netifd.
{
	let net = network({
		qwan: { '.type': 'interface', proto: 'dhcp', device: 'qinq0' },
		qdev: { '.type': 'device', type: '8021ad', name: 'qinq0', ifname: 'eth3', vid: '100' },
		e3: { '.type': 'interface', proto: 'static', device: 'eth3', ipaddr: '10.33.0.1/24' }
	});
	let uci = config(net);
	global.MOCK_UCI.firewall.zl.network = [ 'lan', 'e3' ];
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'qwan' ];
	let res = RT.claim_admission(uci, 'main', [ 'e3' ], { data: null, config_only: true });
	ok('before netifd: the parent of an 802.1ad WAN VLAN is refused, naming it',
		index(refused(res, 'e3') || '', 'under qinq0') >= 0, res);
}

// Only a route that sends traffic somewhere makes a network an uplink for
// admission. A blackhole, unreachable, prohibit or throw default drops or
// hands back; a unicast default in a table that nothing selects for other
// traffic sends nothing of anyone else's.
for (let c in [
	[ 'a blackhole default in table 1234', { type: 'blackhole', table: '1234' }, null, false ],
	[ 'an unreachable default', { type: 'unreachable' }, null, false ],
	[ 'a prohibit default', { type: 'prohibit' }, null, false ],
	[ 'a throw default in table 1234', { type: 'throw', table: '1234' }, null, false ],
	[ 'a unicast default in table 1234 that no rule selects', { table: '1234', gateway: '192.168.3.254' }, null, false ],
	[ 'a unicast default in table 1234 that a rule selects for the LAN', { table: '1234', gateway: '192.168.3.254' },
		{ '.type': 'rule', in: 'lan', lookup: '1234' }, true ],
	[ 'a unicast default in table 1234 that a rule selects only for the guest\'s own traffic',
		{ table: '1234', gateway: '192.168.3.254' }, { '.type': 'rule', in: 'guest', lookup: '1234' }, false ],
	[ 'a unicast default in main', { gateway: '192.168.3.254' }, null, true ]
]) {
	let extra = { gr: { '.type': 'route', interface: 'guest', target: '0.0.0.0/0', ...c[1] } };
	if (c[2])
		extra.rl = c[2];
	let uci = config(network(extra));
	let st = RT.classify_net(uci, 'guest', null).state;
	ok(c[0] + ' on the guest: ' + (c[3] ? 'an uplink' : 'not an uplink') + ' for admission', (st == 'uplink') == c[3], st);
	ok(c[0] + ' on the guest: no withdrawal evidence by itself', RT.kernel_way_out('br-guest') == null);
}
{
	let uci = config(network({ guest: { '.type': 'interface', proto: 'static', device: 'br-guest',
		gateway: '192.168.3.254' } }));
	ok('a gateway on the guest itself: an uplink for admission', RT.classify_net(uci, 'guest', null).state == 'uplink');
	ok('a gateway on the guest itself: no withdrawal evidence by itself', RT.kernel_way_out('br-guest') == null);
}

// ── the classifier's consequences for admission ──────────────────────────
// A static network with an IPv6 gateway, in a zone that neither masquerades
// nor is named wan, is the household's IPv6 uplink: neither it nor anything
// on its device is admitted, before netifd or after.
{
	let net = network({
		uplink6: { '.type': 'interface', proto: 'static', device: 'eth1', ip6addr: '2001:db8:1::5/64',
			ip6gw: '2001:db8:1::1' },
		over6: { '.type': 'interface', proto: 'static', device: 'br-o6', ipaddr: '10.66.6.1/24' },
		do6: { '.type': 'device', type: 'bridge', name: 'br-o6', ports: [ 'eth1' ] }
	});
	let uci = config(net);
	global.MOCK_UCI.firewall.zi = { '.type': 'zone', name: 'inside', network: [ 'uplink6', 'over6' ] };
	let res = RT.claim_admission(uci, 'main', [ 'uplink6', 'over6', 'guest' ], { data: null, config_only: true });
	ok('before netifd: a static IPv6 uplink (ip6gw, zone inside) is refused', index(refused(res, 'uplink6') || '',
		'gateway') >= 0, res);
	ok('before netifd: a bridge over its device is refused', refused(res, 'over6') != null, res);
	ok('before netifd: the guest is admitted beside it', admitted(res, 'guest') == 'br-guest', res);
	res = RT.claim_admission(uci, 'main', [ 'uplink6' ], { data: DUMP });
	ok('with netifd: the static IPv6 uplink is refused too', index(refused(res, 'uplink6') || '', 'gateway') >= 0, res);
}
// What is not known to stay inside the router is refused, from netifd's
// answer and from the configuration alike: an interface of a protocol not
// known here on the WAN VLAN, and a configured one on the DSA port.
{
	let net = network();
	delete net.wan;
	delete net.wanb;
	let uci = config(net);
	let dump = { interface: [ DUMP.interface[2], { interface: 'dyn', up: true, proto: 'frobnicate',
		l3_device: 'eth1.7', device: 'eth1.7' } ] };
	let res = RT.claim_admission(uci, 'main', [ 'modem', 'guest' ], { data: dump });
	ok('a netifd interface of an unknown protocol on eth1.7: its VLAN parent is refused',
		index(refused(res, 'modem') || '', 'uplink dyn') >= 0, res);
	ok('and a separate guest is admitted', admitted(res, 'guest') == 'br-guest', res);
	net = network({ mystery: { '.type': 'interface', proto: 'frobnicate', device: 'wan' },
		g2: { '.type': 'interface', proto: 'static', device: 'br-g2', ipaddr: '192.168.5.1/24' },
		dg2: { '.type': 'device', type: 'bridge', name: 'br-g2', ports: [ 'lan4', 'wan' ] } });
	delete net.wanb;
	uci = config(net);
	global.MOCK_UCI.firewall.zg.network = [ 'guest', 'g2' ];
	res = RT.claim_admission(uci, 'main', [ 'g2', 'guest' ], { data: null, config_only: true });
	ok('before netifd: a bridge over the device of a configured network of an unknown protocol is refused',
		index(refused(res, 'g2') || '', 'network mystery') >= 0, res);
}
// A plain USB Ethernet LAN beside networks that are no unresolved modem.
for (let c in [
	[ 'a disabled native wwan modem', { wwanx: { '.type': 'interface', proto: 'wwan', bus: '9-9', disabled: '1' } } ],
	[ 'DS-Lite over a DHCPv6 underlay', { dsl: { '.type': 'interface', proto: 'dslite', tunlink: 'wan6',
		peeraddr: '2001:db8::af7' }, wan6: { '.type': 'interface', proto: 'dhcpv6', device: 'eth1' } } ],
	[ 'batman-adv', { bat0: { '.type': 'interface', proto: 'batadv', gw_mode: 'off' } } ],
	[ 'a relay of the LAN and the Wi-Fi', { rep: { '.type': 'interface', proto: 'relay', network: [ 'lan', 'wifi' ] } } ]
]) {
	let net = network({ usbnet: { '.type': 'interface', proto: 'static', device: 'usb0', ipaddr: '10.44.4.1/24' },
		...c[1] });
	let uci = config(net);
	global.MOCK_UCI.firewall.zl.network = [ 'lan', 'usbnet' ];
	global.MOCK_UCI.firewall.zw.network = [ 'wan', 'wanb', 'dsl', 'wan6' ];
	let res = RT.claim_admission(uci, 'main', [ 'usbnet' ], { data: null, config_only: true });
	ok('before netifd, a USB Ethernet LAN beside ' + c[0] + ': admitted', admitted(res, 'usbnet') == 'usb0', res);
}
{
	let net = network({ usbnet: { '.type': 'interface', proto: 'static', device: 'usb0', ipaddr: '10.44.4.1/24' },
		wwanx: { '.type': 'interface', proto: 'wwan', bus: '9-9' } });
	let uci = config(net);
	global.MOCK_UCI.firewall.zl.network = [ 'lan', 'usbnet' ];
	let res = RT.claim_admission(uci, 'main', [ 'usbnet' ], { data: null, config_only: true });
	ok('before netifd, the same USB LAN beside an enabled wwan modem that does not resolve: refused',
		index(refused(res, 'usbnet') || '', 'could not be resolved') >= 0, res);
}

// ── Wi-Fi in the device stack ────────────────────────────────────────────
// A GL-MT6000 on ImmortalWrt 24.10.3, as `ip -d -j link` and sysfs show it.
// br-lan is a VLAN-filtering bridge over the DSA ports lan1..lan4 and three
// access points; its VLANs 1, 30 and 40 are the LAN and the uplinks of the
// guest and media bridges, each of which also bridges an access point of
// each radio. The uplinks are eth1 (static IPv4 WAN, DHCPv6, DS-Lite over
// it) and the DSA port lan5 (a second DHCP WAN). None of them is in these
// bridges.
//
// An access point has no kind: the kernel reports only its bridge port data,
// and /sys/class/net/<dev>/phy80211 says it is wireless. Admission walks the
// claimed bridge down to it, and reads its mode from the kernel (nl80211):
// an access point, or one of its per-station WDS interfaces, is a leaf of
// the household's own; a station is a client of another network and is
// refused, whether or not netifd shows it as the router's way out now.
//
// Under a VLAN sub-interface of a VLAN-filtering bridge the walk takes every
// port of the bridge, not only the VLAN's members: more of the stack than
// carries the VLAN, so it can only find more to refuse.
{
	const NETSYS = RUN + '/claims-root/sys/class/net';
	let mkp = function(path) {
		let acc = '';
		for (let part in split(path, '/')) {
			if (part == '')
				continue;
			acc += '/' + part;
			mkdir(acc);
		}
	};
	// sysfs entries for devices: a directory each, and phy80211 for the
	// wireless ones.
	// `wext`: wireless by cfg80211's wireless directory alone.
	let sysfs = function(devs, wireless, plain, wext) {
		for (let d in keys(devs)) {
			mkp(NETSYS + '/' + d);
			if (index(wext || [], d) >= 0)
				mkp(NETSYS + '/' + d + '/wireless');
			else if ((match(d, /^phy[0-9]+-/) || index(wireless || [], d) >= 0) && index(plain || [], d) < 0)
				mkp(NETSYS + '/' + d + '/phy80211');
		}
	};
	let drop_sysfs = function() {
		system('rm -rf ' + NETSYS);
	};
	const PORT = { info_slave_kind: 'bridge', info_slave_data: { state: 'forwarding', hairpin: true } };
	const VLAN = (id) => ({ info_kind: 'vlan', info_data: { protocol: '802.1Q', id: id } });
	let base_devs = function() {
		let d = {
			eth0: {},
			eth1: {},
			lan5: { link: 'eth0', linkinfo: { info_kind: 'dsa' } },
			'ds-dslite': { link: 'eth1', linkinfo: { info_kind: 'ip6tnl',
				info_data: { proto: 'ipip6', remote: '2001:db8::aftr', local: '2001:db8::1a9' } } },
			'br-lan': { linkinfo: { info_kind: 'bridge', info_data: { vlan_filtering: 1 } } },
			'br-lan.1': { link: 'br-lan', linkinfo: VLAN(1) },
			'br-lan.30': { link: 'br-lan', linkinfo: { ...VLAN(30), ...PORT } },
			'br-lan.40': { link: 'br-lan', linkinfo: { ...VLAN(40), ...PORT } },
			'br-guest': { linkinfo: { info_kind: 'bridge', info_data: { vlan_filtering: 0 } } },
			'br-media': { linkinfo: { info_kind: 'bridge', info_data: { vlan_filtering: 0 } } }
		};
		for (let p in [ 'lan1', 'lan2', 'lan3', 'lan4' ])
			d[p] = { link: 'eth0', linkinfo: { info_kind: 'dsa', ...PORT } };
		for (let p in [ 'phy0-ap0', 'phy0-ap1', 'phy0-ap2', 'phy0-ap3', 'phy1-ap0', 'phy1-ap1', 'phy1-ap2' ])
			d[p] = { linkinfo: PORT };
		return d;
	};
	const BASE_PORTS = {
		'br-lan': [ 'lan1', 'lan2', 'lan3', 'lan4', 'phy0-ap0', 'phy0-ap3', 'phy1-ap0' ],
		'br-guest': [ 'br-lan.40', 'phy0-ap1', 'phy1-ap1' ],
		'br-media': [ 'br-lan.30', 'phy0-ap2', 'phy1-ap2' ]
	};
	const AP_MODES = { 'phy0-ap0': 3, 'phy0-ap1': 3, 'phy0-ap2': 3, 'phy0-ap3': 3, 'phy1-ap0': 3, 'phy1-ap1': 3,
		'phy1-ap2': 3 };
	let base_net = function() {
		let n = {
			lan: { proto: 'static', device: 'br-lan.1', ipaddr: '192.168.1.1/24' },
			wan: { proto: 'static', device: 'eth1', ipaddr: '203.0.113.5/24', gateway: '203.0.113.1' },
			wan6: { proto: 'dhcpv6', device: 'eth1' },
			dslite: { proto: 'dslite', tunlink: 'wan6', peeraddr: '2001:db8::aftr' },
			wan2: { proto: 'dhcp', device: 'lan5' },
			sim_mgmt: { proto: 'static', device: 'lan5', ipaddr: '192.168.8.2/24' },
			guest: { proto: 'static', device: 'br-guest', ipaddr: '192.168.40.1/24' },
			media: { proto: 'static', device: 'br-media', ipaddr: '192.168.30.1/24' },
			camwifi: { proto: 'static', ipaddr: '192.168.50.1/24' }
		};
		for (let k, v in n)
			n[k] = { '.type': 'interface', ...v };
		return n;
	};
	let base_dump = function() {
		return [
			{ interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan.1', device: 'br-lan.1' },
			{ interface: 'wan', up: true, proto: 'static', l3_device: 'eth1', device: 'eth1',
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] },
			{ interface: 'wan6', up: true, proto: 'dhcpv6', l3_device: 'eth1', device: 'eth1' },
			{ interface: 'dslite', up: true, proto: 'dslite', l3_device: 'ds-dslite', device: 'ds-dslite' },
			{ interface: 'wan2', up: true, proto: 'dhcp', l3_device: 'lan5', device: 'lan5' },
			{ interface: 'guest', up: true, proto: 'static', l3_device: 'br-guest', device: 'br-guest' },
			{ interface: 'media', up: true, proto: 'static', l3_device: 'br-media', device: 'br-media' }
		];
	};
	// One scenario: devices and ports over the base, networks over the base,
	// netifd's interfaces, Wi-Fi modes; the result of admitting `nets`.
	let wifi = function(name, o) {
		let devs = { ...base_devs(), ...(o.devs || {}) };
		let pts = { ...BASE_PORTS, ...(o.ports || {}) };
		topology('wifi_' + name, devs, pts, { '2001:db8::aftr': 'eth1' });
		drop_sysfs();
		if (!o.no_sysfs)
			sysfs(devs, o.wireless, o.plain, o.wext);
		delete global.modules.nl80211;
		global.MOCK_NL80211 = o.no_nl80211 ? null : { ...AP_MODES, ...(o.modes || {}) };
		// What require() answers for a module whose loading failed before,
		// on some ucode releases: the cached null.
		if (o.nl_null)
			global.modules.nl80211 = null;
		let net = { ...base_net(), ...(o.net || {}) };
		let zw = [ 'wan', 'wan6', 'dslite', 'wan2', ...(o.wan_nets || []) ];
		global.MOCK_UCI = { network: net,
			burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1' } },
			firewall: {
				zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'sim_mgmt', ...(o.lan_nets || []) ] },
				zg: { '.type': 'zone', name: 'guest', network: [ 'guest' ] },
				zm: { '.type': 'zone', name: 'media', network: [ 'media' ] },
				zw: { '.type': 'zone', name: 'wan', masq: '1', network: zw }
			}, dhcp: {} };
		let dump = { interface: [ ...filter(base_dump(), (x) => index(o.down || [], x.interface) < 0),
			...(o.up || []) ] };
		return RT.claim_admission(cursor(), 'main', o.nets, { data: dump });
	};

	// The router as it is.
	let res = wifi('house', { nets: [ 'guest', 'media', 'lan', 'wan', 'wan6', 'dslite', 'wan2', 'sim_mgmt' ] });
	ok('Wi-Fi: the guest bridge (br-lan.40 and two access points) is admitted',
		admitted(res, 'guest') == 'br-guest', res);
	ok('Wi-Fi: so is the media bridge (br-lan.30 and two access points)', admitted(res, 'media') == 'br-media', res);
	ok('Wi-Fi: so is the LAN on br-lan.1, over the ports and access points of br-lan',
		admitted(res, 'lan') == 'br-lan.1', res);
	let uplinks_refused = true;
	for (let n in [ 'wan', 'wan6', 'dslite', 'wan2', 'sim_mgmt' ])
		if (refused(res, n) == null)
			uplinks_refused = false;
	ok('Wi-Fi: wan, wan6, dslite, wan2 and sim_mgmt are still refused', uplinks_refused && length(res.admitted) == 3,
		res);
	ok('Wi-Fi: sim_mgmt is refused as the port of wan2',
		index(refused(res, 'sim_mgmt') || '', 'lan5') >= 0 && index(refused(res, 'sim_mgmt') || '', 'wan2') >= 0,
		res);

	// A WDS access point's per-station interface (AP_VLAN), bridged into
	// br-lan when the remote station associates: still the household's own.
	res = wifi('wds', { devs: { 'phy0-ap3.sta1': { linkinfo: PORT } },
		ports: { 'br-lan': [ ...BASE_PORTS['br-lan'], 'phy0-ap3.sta1' ] }, modes: { 'phy0-ap3.sta1': 4 },
		nets: [ 'guest', 'lan' ] });
	ok('Wi-Fi: with a WDS station associated (phy0-ap3.sta1, AP_VLAN) the guest and the LAN are admitted',
		admitted(res, 'guest') == 'br-guest' && admitted(res, 'lan') == 'br-lan.1', res);

	// A travel setup: the way out is a Wi-Fi station, phy0-sta0, the
	// device of the wwan network (its device comes from the wireless
	// configuration, so the network names none). A relay bridge carries the
	// station as a port (4-address mode).
	let sta = {
		devs: { 'phy0-sta0': { linkinfo: PORT }, 'br-relay': { linkinfo: { info_kind: 'bridge' } } },
		ports: { 'br-relay': [ 'phy0-sta0', 'phy1-ap2' ] },
		modes: { 'phy0-sta0': 2 },
		net: { wwan: { '.type': 'interface', proto: 'dhcp' },
			relay: { '.type': 'interface', proto: 'static', device: 'br-relay', ipaddr: '10.60.0.1/24' } },
		wan_nets: [ 'wwan' ], lan_nets: [ 'relay' ]
	};
	res = wifi('sta_up', { ...sta, nets: [ 'relay', 'wwan', 'guest' ],
		up: [ { interface: 'wwan', up: true, proto: 'dhcp', l3_device: 'phy0-sta0', device: 'phy0-sta0' } ] });
	ok('Wi-Fi station uplink up: a bridge over the station is refused, naming the uplink',
		index(refused(res, 'relay') || '', 'the device of uplink wwan') >= 0, res);
	ok('Wi-Fi station uplink up: the station\'s own network is refused', refused(res, 'wwan') != null, res);
	ok('Wi-Fi station uplink up: the guest is still admitted', admitted(res, 'guest') == 'br-guest', res);
	res = wifi('sta_down', { ...sta, nets: [ 'relay', 'guest' ] });
	ok('Wi-Fi station whose network is down: a bridge over it is still refused, as a station',
		index(refused(res, 'relay') || '', 'phy0-sta0') >= 0 &&
		index(refused(res, 'relay') || '', 'Wi-Fi station') >= 0, res);
	ok('Wi-Fi station whose network is down: the guest is admitted', admitted(res, 'guest') == 'br-guest', res);
	// Claimed directly by a static network of its own: refused as a station.
	res = wifi('sta_own', { ...sta, net: { ...sta.net,
		stanet: { '.type': 'interface', proto: 'static', device: 'phy0-sta0', ipaddr: '10.61.0.1/24' } },
		lan_nets: [ 'relay', 'stanet' ], nets: [ 'stanet' ] });
	ok('Wi-Fi: a station claimed as the network\'s own device is refused, as a station',
		index(refused(res, 'stanet') || '', 'phy0-sta0 is a Wi-Fi station') >= 0, res);

	// Other modes, and modes that cannot be read.
	for (let c in [
		[ 'a mesh point', { 'phy1-ap1': 7 }, 'mesh point' ],
		[ 'an ad-hoc device', { 'phy1-ap1': 1 }, 'ad-hoc' ],
		[ 'a P2P client', { 'phy1-ap1': 8 }, 'Wi-Fi station' ],
		// Only an access point and its WDS per-station interface are
		// admitted: every other type the kernel has is refused, by name.
		[ 'a P2P group owner', { 'phy1-ap1': 9 }, 'P2P group owner' ],
		[ 'a monitor interface', { 'phy1-ap1': 6 }, 'monitor' ],
		[ 'an interface of no type (0)', { 'phy1-ap1': 0 }, 'type 0' ],
		[ 'an interface of the old WDS type', { 'phy1-ap1': 5 }, 'WDS' ],
		[ 'a P2P device', { 'phy1-ap1': 10 }, 'P2P device' ],
		[ 'an OCB interface', { 'phy1-ap1': 11 }, 'OCB' ],
		[ 'a NAN interface', { 'phy1-ap1': 12 }, 'NAN' ],
		[ 'a type the kernel may add later', { 'phy1-ap1': 13 }, 'type 13' ],
		[ 'a device the kernel reports no mode for', { 'phy1-ap1': null }, 'mode' ]
	]) {
		res = wifi('mode', { modes: c[1], nets: [ 'guest', 'media' ] });
		ok('Wi-Fi: a guest bridge over ' + c[0] + ' is refused, saying so',
			index(refused(res, 'guest') || '', 'phy1-ap1') >= 0 && index(refused(res, 'guest') || '', c[2]) >= 0,
			res);
		ok('Wi-Fi: beside ' + c[0] + ' the media bridge is admitted', admitted(res, 'media') == 'br-media', res);
	}
	res = wifi('nonl', { no_nl80211: true, nets: [ 'guest' ] });
	ok('Wi-Fi: without the nl80211 module no bridge over an access point is admitted, naming the package',
		index(refused(res, 'guest') || '', 'ucode-mod-nl80211') >= 0, res);
	res = wifi('nlnull', { nl_null: true, nets: [ 'guest' ] });
	ok('Wi-Fi: a module require() answers as null is none: the bridge is refused, naming the package',
		index(refused(res, 'guest') || '', 'ucode-mod-nl80211') >= 0, res);
	global.MOCK_NL80211 = { ...AP_MODES };
	delete global.modules.nl80211;

	// sysfs that cannot be read: OpenWrt's names are the fallback; a bridged
	// device that has no kind and no such name is still not established.
	res = wifi('nosysfs', { no_sysfs: true, nets: [ 'guest', 'media', 'lan' ] });
	ok('Wi-Fi without sysfs: phyN-apM are recognised by name, and the bridges admitted',
		length(res.admitted) == 3, res);
	res = wifi('nosysfs_odd', { no_sysfs: true, devs: { 'guestwifi': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'guestwifi' ] }, nets: [ 'guest', 'media' ] });
	ok('Wi-Fi without sysfs: a bridged port with no kind and no Wi-Fi name refuses the bridge',
		index(refused(res, 'guest') || '', 'guestwifi: device kind could not be determined') >= 0 &&
		admitted(res, 'media') == 'br-media', res);
	// The older name form, wlanN, is one of OpenWrt's too: asked of the
	// kernel like phyN-apM, an access point admitted and a station refused.
	res = wifi('nosysfs_wlan', { no_sysfs: true, devs: { 'wlan1': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'wlan1' ] }, modes: { wlan1: 3 }, nets: [ 'guest' ] });
	ok('Wi-Fi without sysfs: an access point named wlan1 is recognised by name, the bridge admitted',
		admitted(res, 'guest') == 'br-guest', res);
	res = wifi('nosysfs_wlan_sta', { no_sysfs: true, devs: { 'wlan1': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'wlan1' ] }, modes: { wlan1: 2 }, nets: [ 'guest' ] });
	ok('Wi-Fi without sysfs: a station named wlan1 refuses the bridge, as a station',
		index(refused(res, 'guest') || '', 'wlan1, which is a Wi-Fi station') >= 0, res);
	// linkinfo the kernel would not give: no kind and no port kind, or a kind
	// that is not a string. Not established: the bridge is refused.
	for (let c in [ [ 'neither a kind nor a port kind', {} ], [ 'a kind that is not a string', { info_kind: 5 } ],
		[ 'a port kind that is not a string', { info_slave_kind: 5 } ], [ 'a linkinfo that is a list', [ 'bridge' ] ] ]) {
		res = wifi('oddli', { devs: { 'eth2': { linkinfo: c[1] } },
			ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'eth2' ] }, nets: [ 'guest', 'media' ] });
		ok('a bridged port whose linkinfo has ' + c[0] + ': the bridge is refused, the port not established',
			index(refused(res, 'guest') || '', 'eth2: device kind could not be determined') >= 0 &&
			admitted(res, 'media') == 'br-media', res);
	}
	// With sysfs, a Wi-Fi device under any name is one, and a bridged port
	// with no kind that sysfs reports not wireless is a plain device.
	res = wifi('named', { devs: { 'guestwifi': { linkinfo: PORT }, 'eth2': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'guestwifi', 'eth2' ] }, modes: { guestwifi: 2 },
		wireless: [ 'guestwifi' ], nets: [ 'guest' ] });
	ok('Wi-Fi: sysfs, not the name, finds a station called guestwifi',
		index(refused(res, 'guest') || '', 'guestwifi, which is a Wi-Fi station') >= 0, res);
	res = wifi('plain', { devs: { 'eth2': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'eth2' ] }, nets: [ 'guest' ] });
	ok('a bridged Ethernet port with no kind, not wireless by sysfs: a plain device, the bridge admitted',
		admitted(res, 'guest') == 'br-guest', res);
	res = wifi('wext', { devs: { 'guestwifi': { linkinfo: PORT } },
		ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'guestwifi' ] }, modes: { guestwifi: 2 },
		wext: [ 'guestwifi' ], nets: [ 'guest' ] });
	ok('Wi-Fi: a device sysfs shows only a wireless directory for is Wi-Fi too',
		index(refused(res, 'guest') || '', 'guestwifi, which is a Wi-Fi station') >= 0, res);
	res = wifi('phyplain', { plain: [ 'phy0-ap1' ], modes: { 'phy0-ap1': null }, nets: [ 'guest' ] });
	ok('sysfs wins over the name: phy0-ap1 without phy80211 is a plain device',
		admitted(res, 'guest') == 'br-guest', res);

	// An uplink among the ports. eth1 bridged into the guest bridge; lan5,
	// wan2's port, among br-lan's ports (more than VLAN 40 may carry, so
	// refused).
	res = wifi('wanport', { ports: { 'br-guest': [ ...BASE_PORTS['br-guest'], 'eth1' ] }, nets: [ 'guest', 'media' ] });
	ok('a guest bridge with the WAN port eth1 among its ports is refused, naming the uplink',
		index(refused(res, 'guest') || '', 'eth1, the device of uplink wan') >= 0, res);
	ok('beside it the media bridge is admitted', admitted(res, 'media') == 'br-media', res);
	res = wifi('lan5port', { ports: { 'br-lan': [ ...BASE_PORTS['br-lan'], 'lan5' ] }, nets: [ 'guest', 'media', 'lan' ] });
	ok('lan5 (wan2) among br-lan\'s ports: every network on a VLAN of br-lan is refused, naming wan2',
		index(refused(res, 'guest') || '', 'uplink wan2') >= 0 && index(refused(res, 'media') || '', 'uplink wan2') >= 0 &&
		index(refused(res, 'lan') || '', 'uplink wan2') >= 0 && length(res.admitted) == 0, res);

	// The WAN on a VLAN of the same bridge (br-lan.2): the uplink's own
	// stack takes br-lan, its ports and access points, and the guest on VLAN
	// 40 merely shares them below, as the LAN shares a DSA conduit.
	res = wifi('wanvlan', { devs: { 'br-lan.2': { link: 'br-lan', linkinfo: VLAN(2) } },
		net: { wan: { '.type': 'interface', proto: 'dhcp', device: 'br-lan.2' } },
		down: [ 'wan' ], up: [ { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'br-lan.2', device: 'br-lan.2' } ],
		nets: [ 'guest', 'wan' ] });
	ok('a WAN on br-lan.2 over the same ports and access points: its stack is walked, the guest admitted',
		admitted(res, 'guest') == 'br-guest' && refused(res, 'wan') != null, res);

	drop_sysfs();
	unlink(BIN + '/current');
	global.MOCK_NL80211 = null;
	delete global.modules.nl80211;
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CLAIM ADMISSION TESTS PASSED');
exit(fails ? 1 : 0);
