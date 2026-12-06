#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Removing the package leaves the router as it was before burrow.
//
// The prerm's `burrow-uplink --uninstall` used to take back only the endpoint
// guards and the tunlinks. Everything else the package had written stayed: the
// firewall zone and its forwardings, the kill switch and the IPv6 block (REJECT
// rules LAN→WAN — with the tunnel gone, a whole-LAN kill switch with nothing
// left to put traffic into), the steering rules and bypass routes, the
// WireGuard interfaces with their private keys, the DNS override, the rt_tables
// lines and the ULA addressing claimed on the steered networks.
//
// A populated router is built here with the real enforcement code — an
// automatic instance with the kill switch and the IPv6 block, a steered one
// with IPv6 through the tunnel, one on a custom table, an orphaned interface,
// and the hand-made objects beside them, look-alikes included — then removed
// and compared with what it was before burrow touched it. Only the hand-made
// objects may remain; a second run changes nothing; a reload either daemon
// refuses, or a commit that fails, fails the removal — nothing after that
// commit is committed and nothing is reloaded — and a retry pays it. The
// maintainer script runs here too, with the real program behind it: whatever
// stops a removal has to reach the user through it, and a success says
// nothing. The script's own guards (never on upgrade, never into a staging
// root) are test_underlay.uc's.
//
// Run: part of tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, stat, popen, chmod } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const C = require('burrow.common');
const RT = require('burrow.routing');
const A = require('burrow.apply');
const U = require('burrow.underlay');
const ROT = require('burrow.rotate');

const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const RT_TABLES = getenv('BURROW_RT_TABLES');
const FW_LOG = STATE + '/firewall.log';
const RA_LOG = STATE + '/odhcpd.log';
const FW_FAILS = STATE + '/firewall-reload-fails';
const UBUS_OK = STATE + '/ubus-reload-ok';
const PENDING = RUN + '/burrow/burrow_network_pending';

let fails = 0;
function ok(l, c, extra) {
	if (c) printf('ok   %s\n', l);
	else { fails++; printf('FAIL %s%s\n', l, extra ? ' (' + extra + ')' : ''); }
}
function eq(l, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(l, g == w, 'got ' + g + ', want ' + w);
}

let LOG = [];
C.log = function(m) { push(LOG, '' + m); };

// ── What the router reports ───────────────────────────────────────────────
// netifd's `network reload`, modelled as in test_underlay: reached through
// burrow.common's run(), which activate_network looks up at call time. The
// firewall's reload goes to the stub at BURROW_FIREWALL_INIT and is counted in
// its log; it refuses while firewall-reload-fails exists. The WAN-default heal
// asks netifd what it still claims before putting a route back, and there is
// nothing to ask off-device, so nothing is ever put back.
let RELOADS = 0, RELOAD_FAIL = 0;
const real_run = C.run;
C.run = function(argv) {
	if (argv[0] == 'ubus' && join(' ', slice(argv, -3)) == 'call network reload') {
		RELOADS++;
		if (RELOAD_FAIL > 0) {
			RELOAD_FAIL--;
			return { code: 4, stdout: '' };
		}
		return { code: 0, stdout: '' };
	}
	return real_run(argv);
};
RT.netifd_dump = function() { return null; };

// ── Fixtures ──────────────────────────────────────────────────────────────

// The router as its owner set it up, before burrow: LAN, WAN, a guest network
// and an IoT network whose IPv6 was never used (the state the old block-IPv6
// policy left behind: no announcement, IPv6 off on the bridge), the owner's
// own WireGuard tunnels wg0 — with its peer, a route into it, a tunlink and
// resolvers set by hand — and wg1, a routing table registered by hand and a
// route in a table burrow will use, and in the firewall a hand-made rule that
// looks exactly like the kill switch (LAN→WAN REJECT), one named like it, a
// zone named like an instance's interface, and the ordinary LAN→WAN
// forwarding.
function pristine() {
	return { network: {
		globals: { '.type': 'globals', ula_prefix: 'fd7a:1b2c:3d4e::/48' },
		lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24', device: 'br-lan' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
		guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24', device: 'br-guest' },
		iot: { '.type': 'interface', proto: 'static', ipaddr: '10.9.3.1/24', device: 'br-iot' },
		dev_guest: { '.type': 'device', name: 'br-guest', type: 'bridge', ipv6: '0' },
		wg0: { '.type': 'interface', proto: 'wireguard', private_key: KEY, addresses: [ '10.28.0.2/32' ],
			tunlink: 'wan', dns: [ '192.168.1.1' ] },
		wg1: { '.type': 'interface', proto: 'wireguard', private_key: KEY, addresses: [ '10.29.0.2/32' ] },
		peer_wg0: { '.type': 'wireguard_wg0', interface: 'wg0', public_key: KEY,
			endpoint_host: '192.0.2.9', endpoint_port: '51820', allowed_ips: [ '10.28.0.0/24' ] },
		usr_route: { '.type': 'route', interface: 'wg0', target: '10.50.0.0/16' },
		usr_tb: { '.type': 'route', interface: 'wg0', target: '10.60.0.0/16', table: 'tb' }
	}, firewall: {
		zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
		zwan: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
		zguest: { '.type': 'zone', name: 'guest', network: [ 'guest' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
		ziot: { '.type': 'zone', name: 'iot', network: [ 'iot' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
		zlook: { '.type': 'zone', name: 'pv_table', network: [ 'wg0' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'REJECT' },
		ssh: { '.type': 'rule', name: 'Allow-SSH', src: 'lan', dest_port: '22', proto: 'tcp', target: 'ACCEPT' },
		lookalike: { '.type': 'rule', name: 'burrow kill switch', src: 'lan', dest: 'wan', proto: 'all', target: 'REJECT' },
		l2w: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
	}, dhcp: {
		lan: { '.type': 'dhcp', interface: 'lan', start: '100', limit: '150', leasetime: '12h' },
		guest: { '.type': 'dhcp', interface: 'guest', ra: 'disabled', dhcpv6: 'disabled' },
		iot: { '.type': 'dhcp', interface: 'iot', ra: 'disabled', dhcpv6: 'disabled' }
	} };
}

// /etc/config/burrow, which stays: a conffile is the package manager's. The
// automatic instance with the kill switch and the IPv6 block, a steered one
// with IPv6 through the tunnel on the owner's table, and one steered through
// a table of its own.
function instances() {
	return { globals: { '.type': 'globals' },
		main: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'burrow',
			auto_routing: '1', killswitch: '1', ipv6_mode: 'block' },
		media: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'pv_media',
			routing_table: 'tb', source_network: [ 'guest' ], ipv6_mode: 'auto', killswitch: '1' },
		table: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'pv_table',
			routing_table: 'tcustom', source_network: [ 'iot' ], ipv6_mode: 'block', killswitch: '1' } };
}

// The instances' tunnels: interface and table, whether the gateway forwards
// IPv6 (burrow_ipv6, as write_relay stamps it), and the endpoint.
const TUNNELS = [
	{ iface: 'burrow', table: '', v6: '0', ep: '192.0.2.1' },
	{ iface: 'pv_media', table: 'tb', v6: '1', ep: '192.0.2.2' },
	{ iface: 'pv_table', table: 'tcustom', v6: '0', ep: '192.0.2.3' }
];

// The owner's router after burrow ran on it for a while: everything the
// package writes, written by the code that writes it. `extra` changes the
// configuration last — an instance deleted by hand, say.
function populate(extra) {
	let base = pristine();
	global.MOCK_UCI = { burrow: instances(), network: base.network, firewall: base.firewall, dhcp: base.dhcp };
	let uci = cursor();
	for (let t in TUNNELS) {
		let s = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: KEY,
			addresses: [ '10.64.0.2/32' ], auto: '1', burrow_registration: 'tag-' + t.iface,
			burrow_ipv6: t.v6, burrow_country_code: 'nl', burrow_last_applied: 'then' };
		if (t.table != '') {
			s.ip4table = t.table;
			s.ip6table = t.table;
		}
		global.MOCK_UCI.network[t.iface] = s;
		global.MOCK_UCI.network['peer_' + t.iface] = { '.type': 'wireguard_' + t.iface, interface: t.iface,
			public_key: KEY, endpoint_host: t.ep, endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ],
			burrow_gateway: 'NL#1' };
	}
	// An instance deleted from the configuration by hand, its tunnel left
	// behind: an orphan no enforcement reaches any more.
	global.MOCK_UCI.network.pv_old = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow',
		private_key: KEY, addresses: [ '10.64.0.3/32' ], auto: '0' };
	global.MOCK_UCI.network.peer_pv_old = { '.type': 'wireguard_pv_old', interface: 'pv_old', public_key: KEY,
		endpoint_host: '192.0.2.4', endpoint_port: '51820', burrow_gateway: 'DE#1' };
	// A peer whose interface section was deleted by hand: nothing names its
	// interface any more, only the core's stamps say whose it is.
	global.MOCK_UCI.network.peer_ghost = { '.type': 'wireguard_ghost', interface: 'ghost', public_key: KEY,
		endpoint_host: '192.0.2.5', endpoint_port: '51820', burrow_gateway: 'SE#1' };
	// The owner's second tunnel, an instance's while the uplink was gone: the
	// sentinel the gate parks with stayed on it, and would keep it down for
	// good with nothing left to replace it.
	global.MOCK_UCI.network.wg1.tunlink = U.NO_UPLINK;
	global.MOCK_UCI.network.wg1.burrow_tunlink = U.NO_UPLINK;
	// The owner's own interface, once an instance's: the routing stamp and the
	// DNS override on it; the DNS was edited back since, so that value is theirs.
	global.MOCK_UCI.network.wg0.burrow_managed_routing = '1';
	global.MOCK_UCI.network.wg0.burrow_managed_dns = '10.64.0.1';
	global.MOCK_UCI.network.peer_wg0.route_allowed_ips = '1';
	// The owner's table, registered by hand; burrow's lines go beside it.
	writefile(RT_TABLES, '100\tmytable\n');
	for (let t in [ 'tb', 'tcustom' ])
		RT.ensure_rt_table(t);
	let s = C.load_settings(uci, 'main');
	s.vpn_dns = 'standard';
	s.dns_servers = { v4: [ '10.64.0.1' ], v6: [ 'fd64::1' ] };
	RT.enforce(uci, s);
	RT.enforce(uci, C.load_settings(uci, 'media'));
	RT.enforce(uci, C.load_settings(uci, 'table'));
	for (let t in TUNNELS) {
		RT.reconcile_endpoint_guard(uci, { interface: t.iface, enabled: true });
		U.set_pin(uci, t.iface, 'wan');
	}
	// The IPv6 block as a version before the instance stamp wrote it: stamped
	// as the package's, naming no instance.
	for (let k, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_role == 'ipv6block')
			delete sec.burrow_iface;
	if (type(extra) == 'function')
		extra();
	RELOADS = 0;
	RELOAD_FAIL = 0;
	LOG = [];
	for (let f in [ FW_LOG, RA_LOG, FW_FAILS, UBUS_OK, RT.FIREWALL_PENDING, PENDING, ROT.UNINSTALL_MARK ])
		unlink(f);
}

// The whole configuration with the auto-generated names of ANONYMOUS sections
// dropped (as test_ipv6's shape): uci hands out a fresh cfgNNNN per section,
// so what is compared is every section by name and content.
function shape(cfg) {
	let out = [];
	for (let c in [ 'network', 'firewall', 'dhcp' ])
		for (let k in cfg[c]) {
			let sec = {};
			for (let o in cfg[c][k])
				if (o != '.name')
					sec[o] = cfg[c][k][o];
			push(out, c + '/' + k + ' ' + sprintf('%J', sec));
		}
	return sort(out);
}
function router_shape() {
	return shape({ network: global.MOCK_UCI.network, firewall: global.MOCK_UCI.firewall, dhcp: global.MOCK_UCI.dhcp });
}
// Whether the router's configuration is, section for section, what it was
// before burrow (arrays compare by reference in ucode, so through %J).
function as_pristine() {
	return sprintf('%J', router_shape()) == sprintf('%J', shape(pristine()));
}
// The first stamp of the package left anywhere: a burrow_* option, or an
// interface still marked as the package's own.
function any_stamp() {
	for (let c in [ 'network', 'firewall', 'dhcp' ])
		for (let k, sec in global.MOCK_UCI[c])
			for (let o in sec)
				if (index(o, 'burrow_') == 0 || (o == 'vpn_type' && sec[o] == 'burrow'))
					return c + '.' + k + '.' + o;
	return null;
}
function stamped(cfg, sectype) {
	let out = [];
	for (let k, sec in cfg)
		if (sec.burrow_managed == '1' && (sectype == null || sec['.type'] == sectype))
			push(out, (sec.burrow_role || '-') + (sec.burrow_iface ? '@' + sec.burrow_iface : ''));
	return sort(out);
}
function lines(file) {
	return filter(split(readfile(file) || '', '\n'), (l) => l != '');
}
function rt_ours() {
	let out = [];
	for (let l in split(readfile(RT_TABLES) || '', '\n'))
		if (index(l, 'burrow_managed') >= 0)
			push(out, l);
	return out;
}
function private_keys() {
	let out = [];
	for (let k, sec in global.MOCK_UCI.network)
		if (sec.private_key != null)
			push(out, k);
	return sort(out);
}
function section(cfg, name) {
	for (let k in cfg)
		if (k == name)
			return cfg[k];
	return null;
}
// A cursor that records which configs were asked to commit, in order: the uci
// mock applies a staged change at once, so "committed" is the only thing that
// tells a change that reached the disk from one that only ever existed on the
// cursor. `refuse` names a config whose commit is refused, as a flash that is
// full refuses one. The cursor also keeps what was last committed, and
// `reboot` drops whatever was only staged, so "nothing was committed" can be
// seen at all — and a retry starts from the disk, as it does in a new process.
let COMMITS = [];
let DURABLE = null;
function durable_cursor(refuse) {
	DURABLE = json(sprintf('%J', { network: global.MOCK_UCI.network, firewall: global.MOCK_UCI.firewall,
		dhcp: global.MOCK_UCI.dhcp }));
	let uci = cursor();
	let commit = uci.commit;
	COMMITS = [];
	uci.commit = function(conf) {
		push(COMMITS, conf);
		if (conf == refuse)
			return null;
		let r = commit(conf);
		if (r && DURABLE[conf] != null)
			DURABLE[conf] = json(sprintf('%J', global.MOCK_UCI[conf]));
		return r;
	};
	return uci;
}
function recording_cursor() {
	return durable_cursor();
}
function reboot() {
	for (let c in [ 'network', 'firewall', 'dhcp' ])
		global.MOCK_UCI[c] = json(sprintf('%J', DURABLE[c]));
}
function nothing_owed() {
	return !RT.network_pending() && stat(RT.FIREWALL_PENDING) == null && !RT.odhcpd_owed();
}

// ── 1. a populated router: only the hand-made objects remain ──────────────
{
	populate();
	// /etc/config/burrow as it stands before the removal (its instances given
	// their accounts by the first cursor: MOCK_UCI_ADOPT).
	let burrow_before = sprintf('%J', global.MOCK_UCI.burrow);
	// What is there to take: the whole of it, so that the comparison below
	// cannot pass on a router that never held the objects.
	let net = global.MOCK_UCI.network, fw = global.MOCK_UCI.firewall, dhcp = global.MOCK_UCI.dhcp;
	eq('setup: the firewall holds the zones, forwardings, the kill switch and the IPv6 block',
		stamped(fw, null), [ 'forwarding@burrow', 'forwarding@pv_media', 'icmpv6_nd@pv_media', 'ipv6block',
			'killswitch@burrow', 'zone@burrow', 'zone@pv_media' ]);
	ok('setup: the LAN is cut off from the WAN outside the tunnel',
		length(filter(stamped(fw, 'rule'), (r) => r == 'killswitch@burrow')) == 1);
	// Both steered instances mirror every local subnet (LAN, guest, IoT, the
	// owner's route and the user tunnel's allowed IPs) as bypass routes.
	eq('setup: the network holds the guards, the steering rules and the bypass routes',
		stamped(net, null), [ 'endpoint_guard@burrow', 'endpoint_guard@pv_media', 'endpoint_guard@pv_table',
			'steer_ks@pv_media', 'steer_ks@pv_table',
			'steer_local@pv_media', 'steer_local@pv_media', 'steer_local@pv_media', 'steer_local@pv_media', 'steer_local@pv_media',
			'steer_local@pv_table', 'steer_local@pv_table', 'steer_local@pv_table', 'steer_local@pv_table', 'steer_local@pv_table',
			'steer_lookup@pv_media', 'steer_lookup@pv_table', 'steer_v6@pv_media', 'steer_v6@pv_table',
			'steer_v6_lookup@pv_media' ]);
	eq('setup: the instances\' tunnels with their keys, the orphan and the owner\'s',
		private_keys(), [ 'burrow', 'pv_media', 'pv_old', 'pv_table', 'wg0', 'wg1' ]);
	eq('setup: the DNS override on the automatic instance', net.burrow.dns, [ '10.64.0.1', 'fd64::1' ]);
	ok('setup: route_allowed_ips on the peers', net.peer_burrow.route_allowed_ips == '1' && net.peer_wg0.route_allowed_ips == '1');
	eq('setup: the guest network carries the ULA addressing', [ net.guest.ip6assign, net.guest.ip6class, net.guest.burrow_managed_v6 ],
		[ '64', 'local', 'pv_media' ]);
	eq('setup: its bridge has IPv6 switched on', net.dev_guest.ipv6, '1');
	eq('setup: and its announcement says so', [ dhcp.guest.ra, dhcp.guest.ra_slaac, dhcp.guest.burrow_saved_ra ], [ 'server', '1', 'disabled' ]);
	eq('setup: the pins', [ net.burrow.tunlink, net.burrow.burrow_tunlink ], [ 'wan', 'wan' ]);
	eq('setup: the sentinel the gate left on the owner\'s second tunnel', [ net.wg1.tunlink, net.wg1.burrow_tunlink ],
		[ U.NO_UPLINK, U.NO_UPLINK ]);
	ok('setup: the peer orphaned by hand', net.peer_ghost != null && net.ghost == null);
	eq('setup: the routing tables', length(rt_ours()), 2);
	eq('setup: the user\'s zone named like an instance kept burrow\'s own zone off that instance',
		[ fw.zlook.network, fw.zlook.burrow_managed, stamped(fw, 'zone') ],
		[ [ 'wg0' ], null, [ 'zone@burrow', 'zone@pv_media' ] ]);

	let res = A.uninstall(recording_cursor());
	ok('the removal succeeds', res.ok === true, sprintf('%J', res));
	eq('and commits each changed config, once', sort(COMMITS), [ 'dhcp', 'firewall', 'network' ]);
	eq('and the router is as it was before burrow', router_shape(), shape(pristine()));
	ok('no stamp of the package is left anywhere', any_stamp() == null, any_stamp());
	eq('every tunnel and its key went, the orphan included', private_keys(), [ 'wg0', 'wg1' ]);
	eq('the sentinel on the owner\'s second tunnel went with them',
		[ global.MOCK_UCI.network.wg1.tunlink, global.MOCK_UCI.network.wg1.burrow_tunlink ], [ null, null ]);
	ok('and the peer orphaned by hand', section(global.MOCK_UCI.network, 'peer_ghost') == null);
	eq('the routing tables file holds the owner\'s line only', readfile(RT_TABLES), '100\tmytable\n');
	// The look-alikes, by name.
	ok('the hand-made LAN→WAN REJECT stays', section(global.MOCK_UCI.firewall, 'lookalike') != null);
	ok('and the hand-made zone named like an instance', section(global.MOCK_UCI.firewall, 'zlook') != null);
	ok('and the user\'s route in a table burrow used', section(global.MOCK_UCI.network, 'usr_tb') != null);
	// The user's interface: its tunlink, its edited DNS; not the package's options.
	let w = global.MOCK_UCI.network;
	eq('the user\'s tunlink and DNS stay on wg0', [ w.wg0.tunlink, w.wg0.dns ], [ 'wan', [ '192.168.1.1' ] ]);
	ok('while the package\'s options on it go', w.wg0.burrow_managed_routing == null && w.wg0.burrow_managed_dns == null);
	ok('and route_allowed_ips on its peer', w.peer_wg0.route_allowed_ips == null);
	// Given back as found.
	eq('the guest network\'s own addressing is back with nothing added', section(global.MOCK_UCI.network, 'guest'),
		pristine().network.guest);
	eq('its bridge has IPv6 off again', global.MOCK_UCI.network.dev_guest.ipv6, '0');
	eq('and its announcement is the owner\'s again', section(global.MOCK_UCI.dhcp, 'guest'), pristine().dhcp.guest);
	// /etc/config/burrow is a conffile: untouched.
	eq('/etc/config/burrow is left alone', sprintf('%J', global.MOCK_UCI.burrow), burrow_before);
	// Loaded once each.
	eq('netifd was asked to reload once', RELOADS, 1);
	eq('the firewall was asked to reload once', lines(FW_LOG), [ 'reload' ]);
	eq('and odhcpd once, for the announcement given back', lines(RA_LOG), [ 'reload' ]);
	ok('nothing is left owed', !RT.network_pending() && stat(RT.FIREWALL_PENDING) == null);
	eq('and the removal names what it took', [ sort(res.removed.interfaces), res.removed.peers, res.removed.firewall ],
		[ [ 'burrow', 'pv_media', 'pv_old', 'pv_table' ], 5, 7 ]);
	ok('and its log says it took it back', length(filter(LOG, (l) => match(l, /^uninstall: took back 7 firewall section/))) == 1,
		join('; ', LOG));
}

// ── 2. a second run changes nothing ───────────────────────────────────────
{
	let res = A.uninstall(cursor());
	ok('a second run succeeds', res.ok === true, sprintf('%J', res));
	ok('and finds nothing to take', !res.changed_network && !res.changed_firewall && !res.changed_dhcp && res.rt_tables == 'none');
	eq('netifd is not asked again', RELOADS, 1);
	eq('nor the firewall', lines(FW_LOG), [ 'reload' ]);
	eq('nor odhcpd', lines(RA_LOG), [ 'reload' ]);
	eq('and the router is as it was', router_shape(), shape(pristine()));
	eq('the routing tables file too', readfile(RT_TABLES), '100\tmytable\n');
}

// ── 3. a reload refused fails the removal, and a retry pays it ────────────
{
	// netifd.
	populate();
	RELOAD_FAIL = 1;
	let res = A.uninstall(cursor());
	ok('a reload netifd refuses fails the removal', res.ok === false, sprintf('%J', res));
	ok('and stays owed', RT.network_pending());
	ok('and says so', length(filter(LOG, (l) => match(l, /removal failed and is retried/))) == 1, join('; ', LOG));
	eq('the firewall was reloaded all the same', lines(FW_LOG), [ 'reload' ]);
	eq('the configuration is taken back regardless', router_shape(), shape(pristine()));
	// The retry, as opkg runs the prerm again: nothing left to take, the debt
	// is what is paid.
	res = A.uninstall(cursor());
	ok('the retry pays it and succeeds', res.ok === true && !RT.network_pending(), sprintf('%J', res));
	ok('with nothing to take', !res.changed_network && !res.changed_firewall && !res.changed_dhcp);
	eq('by one more reload', RELOADS, 2);
	eq('and no second firewall reload', lines(FW_LOG), [ 'reload' ]);
	eq('the router is still as it was', router_shape(), shape(pristine()));

	// The firewall.
	populate();
	writefile(FW_FAILS, '1');
	res = A.uninstall(cursor());
	ok('a reload the firewall refuses fails the removal', res.ok === false, sprintf('%J', res));
	ok('and stays owed', stat(RT.FIREWALL_PENDING) != null);
	ok('and says so', length(filter(LOG, (l) => match(l, /firewall did not accept/))) == 1, join('; ', LOG));
	eq('netifd was reloaded all the same', RELOADS, 1);
	ok('the network debt is paid', !RT.network_pending());
	unlink(FW_FAILS);
	res = A.uninstall(cursor());
	ok('the retry pays it and succeeds', res.ok === true && stat(RT.FIREWALL_PENDING) == null, sprintf('%J', res));
	eq('by one more firewall reload', lines(FW_LOG), [ 'reload', 'reload' ]);
	eq('and no second netifd reload', RELOADS, 1);
	eq('the router is still as it was', router_shape(), shape(pristine()));

	// A commit that fails stops the removal there: nothing after it is asked
	// for and nothing is reloaded, so the running router is exactly as it was,
	// the tunnels up with the kill switch, and the hold stays for the retry,
	// which takes everything from the stamps again. The firewall goes first.
	// Its commit refused, nothing on the disk has changed. The network's
	// refused after it, the disk holds the one mixed state there is — the kill
	// switch gone, the tunnels not — which is what a restart finds before the
	// retry. What did reach the disk is owed until then; nothing else is.
	let real_pause = C.pause;
	for (let c in [ [ 'firewall', [ 'firewall' ] ], [ 'network', [ 'firewall', 'network' ] ], [ 'dhcp', [ 'firewall', 'network', 'dhcp' ] ] ]) {
		let what = c[0];
		populate();
		unlink(FW_LOG);
		unlink(RA_LOG);
		let before = router_shape();
		C.hold_for_uninstall();
		let pauses = 0;
		C.pause = function(secs, runner) { pauses++; return real_pause(secs, runner); };
		let res = A.uninstall(durable_cursor(what));
		C.pause = real_pause;
		ok(sprintf('%s: a commit that fails fails the removal', what), res.ok === false, sprintf('%J', res));
		eq(sprintf('%s: naming the config', what), res.failed, [ what ]);
		eq(sprintf('%s: nothing after it is asked for', what), COMMITS, c[1]);
		eq(sprintf('%s: and nothing is reloaded', what), [ RELOADS, lines(FW_LOG), lines(RA_LOG) ], [ 0, [], [] ]);
		eq(sprintf('%s: nor is the WAN default route probed, as nothing was reloaded that could take it', what), pauses, 0);
		ok(sprintf('%s: the hold is not lifted', what), C.uninstall_held());
		eq(sprintf('%s: only a change that reached the disk is owed', what),
			[ stat(RT.FIREWALL_PENDING) != null, RT.network_pending(), RT.odhcpd_owed() ],
			[ what != 'firewall', what == 'dhcp', false ]);
		ok(sprintf('%s: and it says so', what),
			length(filter(LOG, (l) => index(l, 'could not commit ' + what + ' for the uninstall; nothing after it is committed and nothing is reloaded') >= 0)) == 1 &&
			length(filter(LOG, (l) => match(l, /^uninstall: found \d+ firewall section/) && index(l, 'the removal failed and is retried') >= 0)) == 1,
			join('; ', LOG));
		reboot();
		if (what == 'firewall') {
			eq('firewall: a restart finds the router as it was, the kill switch with its tunnels', router_shape(), before);
		} else {
			eq(what + ': a restart finds the kill switch gone from the disk', stamped(global.MOCK_UCI.firewall, null), []);
			if (what == 'network') {
				eq('network: and the tunnels still on it', private_keys(), [ 'burrow', 'pv_media', 'pv_old', 'pv_table', 'wg0', 'wg1' ]);
				eq('network: with their guards and the pins',
					[ length(filter(stamped(global.MOCK_UCI.network, null), (r) => index(r, 'endpoint_guard') == 0)),
						global.MOCK_UCI.network.burrow.tunlink ], [ 3, 'wan' ]);
			} else {
				eq('dhcp: and the tunnels gone from it', private_keys(), [ 'wg0', 'wg1' ]);
			}
			eq(what + ': and the claimed announcement still there', global.MOCK_UCI.dhcp.guest.burrow_managed_v6, 'pv_media');
		}
		// The retry, as opkg runs the prerm again: a new process, reading the
		// disk. It commits what is left and loads each daemon once — the
		// firewall and the network for what the failed run committed.
		res = A.uninstall(recording_cursor());
		ok(sprintf('%s: the retry takes everything back from the stamps', what),
			res.ok === true && as_pristine() && any_stamp() == null, sprintf('%J', res));
		eq(sprintf('%s: committing what is left', what), sort(COMMITS),
			(what == 'firewall') ? [ 'dhcp', 'firewall', 'network' ] : (what == 'network') ? [ 'dhcp', 'network' ] : [ 'dhcp' ]);
		eq(sprintf('%s: and loading each daemon once', what), [ RELOADS, lines(FW_LOG), lines(RA_LOG) ], [ 1, [ 'reload' ], [ 'reload' ] ]);
		ok(sprintf('%s: with nothing left owed', what), nothing_owed());
		eq(sprintf('%s: and the routing tables file', what), readfile(RT_TABLES), '100\tmytable\n');
		unlink(ROT.UNINSTALL_MARK);
	}
	// A reload owed before the removal began is another change's debt: a
	// commit that fails does not take it back, and the retry pays it.
	populate();
	unlink(FW_LOG);
	RT.mark_network_pending();
	res = A.uninstall(durable_cursor('firewall'));
	ok('a commit that fails leaves a reload owed before it owed', res.ok === false && RT.network_pending() &&
		stat(RT.FIREWALL_PENDING) == null, sprintf('%J', [ res, RT.network_pending() ]));
	reboot();
	res = A.uninstall(recording_cursor());
	ok('and the retry pays it', res.ok === true && RELOADS == 1 && nothing_owed() && as_pristine(), sprintf('%J', res));
}

// ── 4. ownership is the stamp, whatever the configuration says ────────────
{
	// The instance deleted from /etc/config/burrow by hand: its objects are
	// still the package's, and still go.
	populate(function() { delete global.MOCK_UCI.burrow.media; });
	eq('setup: the steered instance\'s objects are still there',
		length(filter(stamped(global.MOCK_UCI.network, null), (r) => index(r, 'pv_media') >= 0)), 10);
	let res = A.uninstall(cursor());
	ok('they go with the package', res.ok === true && as_pristine() && any_stamp() == null, sprintf('%J', res));

	// Nothing of the package's at all: installed, never applied — only the
	// configuration exists. Nothing changes and nothing is reloaded, and the
	// look-alikes are not mistaken for the package's.
	let base = pristine();
	global.MOCK_UCI = { burrow: instances(), network: base.network, firewall: base.firewall, dhcp: base.dhcp };
	writefile(RT_TABLES, '100\tmytable\n');
	RELOADS = 0;
	unlink(FW_LOG);
	unlink(RA_LOG);
	res = A.uninstall(cursor());
	ok('a router with nothing of the package\'s is left alone',
		res.ok === true && !res.changed_network && !res.changed_firewall && !res.changed_dhcp, sprintf('%J', res));
	eq('nothing reloaded', [ RELOADS, lines(FW_LOG), lines(RA_LOG) ], [ 0, [], [] ]);
	eq('and nothing changed', router_shape(), shape(pristine()));
	eq('the routing tables file too', readfile(RT_TABLES), '100\tmytable\n');
}

// ── 5. each step's findings reach the disk and the daemons on their own ────
// On the populated router every step finds something, so a step whose
// findings were dropped from the report would still see the others commit and
// reload. On a router where one step alone has something, its flag is the
// only thing that gets its change committed and loaded.
{
	// The router with nothing of the package's, plus the gate's sentinel on
	// the owner's second tunnel: the underlay's alone.
	let base = pristine();
	global.MOCK_UCI = { burrow: instances(), network: base.network, firewall: base.firewall, dhcp: base.dhcp };
	global.MOCK_UCI.network.wg1.tunlink = U.NO_UPLINK;
	global.MOCK_UCI.network.wg1.burrow_tunlink = U.NO_UPLINK;
	writefile(RT_TABLES, '100\tmytable\n');
	RELOADS = 0;
	unlink(FW_LOG);
	unlink(RA_LOG);
	let res = A.uninstall(recording_cursor());
	ok('the gate\'s sentinel alone is taken back', res.ok === true &&
		global.MOCK_UCI.network.wg1.tunlink == null && global.MOCK_UCI.network.wg1.burrow_tunlink == null, sprintf('%J', res));
	ok('and counts as a network change', res.changed_network === true && !res.changed_firewall && !res.changed_dhcp);
	eq('committed, and netifd told once', [ sort(COMMITS), RELOADS, lines(FW_LOG), lines(RA_LOG) ], [ [ 'network' ], 1, [], [] ]);
	eq('and the router is as it was', router_shape(), shape(pristine()));

	// An orphaned tunnel alone — no guard, no pin, nothing but the interface
	// the package made and its key.
	base = pristine();
	global.MOCK_UCI = { burrow: instances(), network: base.network, firewall: base.firewall, dhcp: base.dhcp };
	global.MOCK_UCI.network.pv_old = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow',
		private_key: KEY, addresses: [ '10.64.0.3/32' ], auto: '0' };
	writefile(RT_TABLES, '100\tmytable\n');
	RELOADS = 0;
	res = A.uninstall(recording_cursor());
	ok('an orphaned tunnel alone is taken back with its key', res.ok === true && global.MOCK_UCI.network.pv_old == null, sprintf('%J', res));
	ok('and counts as a network change', res.changed_network === true && !res.changed_firewall && !res.changed_dhcp);
	eq('committed, and netifd told once', [ sort(COMMITS), RELOADS ], [ [ 'network' ], 1 ]);
	eq('and the router is as it was', router_shape(), shape(pristine()));

	// The DHCP release alone: a claimed announcement on a network whose
	// instance left nothing else behind.
	base = pristine();
	global.MOCK_UCI = { burrow: instances(), network: base.network, firewall: base.firewall, dhcp: base.dhcp };
	global.MOCK_UCI.dhcp.guest.ra = 'server';
	global.MOCK_UCI.dhcp.guest.ra_slaac = '1';
	global.MOCK_UCI.dhcp.guest.burrow_saved_ra = 'disabled';
	global.MOCK_UCI.dhcp.guest.burrow_managed_v6 = 'pv_media';
	writefile(RT_TABLES, '100\tmytable\n');
	RELOADS = 0;
	unlink(RA_LOG);
	LOG = [];
	res = A.uninstall(recording_cursor());
	ok('a claimed announcement alone is given back', res.ok === true && section(global.MOCK_UCI.dhcp, 'guest') != null &&
		global.MOCK_UCI.dhcp.guest.ra == 'disabled' && global.MOCK_UCI.dhcp.guest.ra_slaac == null, sprintf('%J', res));
	ok('and counts as a dhcp change', res.changed_dhcp === true && !res.changed_network && !res.changed_firewall);
	eq('committed, and odhcpd told once', [ sort(COMMITS), RELOADS, lines(RA_LOG) ], [ [ 'dhcp' ], 0, [ 'reload' ] ]);
	eq('and the router is as it was', router_shape(), shape(pristine()));
}

// ── 6. the release waits for netifd before it asks odhcpd ──────────────────
// The ULA claimed on a steered network is netifd's to take back; odhcpd asked
// before that re-initialises against the old prefix and the corrected
// advertisement waits for its next scheduled one (routing.ra_refresh). With
// netifd still reporting the ULA, the removal waits out its budget, says so,
// and asks anyway — as a disconnect does.
{
	populate();
	// What netifd says about the guest bridge: the hinted ULA, still there.
	writefile(STATE + '/ubus-netifd.json', sprintf('{"guest": ["fd7a:1b2c:3d4e:%s::1"]}', RT.v6_hint('guest')));
	let res = A.uninstall(cursor());
	ok('the removal succeeds all the same', res.ok === true, sprintf('%J', res));
	eq('and the router is as it was', router_shape(), shape(pristine()));
	ok('the wait for the ULA to go is reported', length(filter(LOG, (l) => match(l, /network guest: its IPv6 addressing did not settle within/))) == 1,
		join('; ', LOG));
	eq('and the advertisement is still asked for', lines(RA_LOG), [ 'reload' ]);
	unlink(STATE + '/ubus-netifd.json');
}

// ── 7. the program the prerm runs ─────────────────────────────────────────
{
	populate();
	writefile(UBUS_OK, '');
	let cfgfile = STATE + '/uninstall-uci.json';
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	let p = popen('BURROW_MOCK_UCI=' + cfgfile + ' ' + (getenv('UCODE') || 'ucode') + ' ' +
		(getenv('PVT_UCODE_L') || '') + ' -- ' + getenv('PVT_TESTS') +
		'/../files/usr/bin/burrow-uplink --uninstall 2>/dev/null; echo "rc=$?"', 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	unlink(cfgfile);
	ok('`burrow-uplink --uninstall` takes everything back and reloads',
		match(out, /"uninstalled": true/) && match(out, /"reloaded": true/) && match(out, /rc=0$/), out);
	ok('naming the interfaces', match(out, /"pv_old"/) && match(out, /"pv_media"/), out);
	eq('the routing tables file, in its own process', readfile(RT_TABLES), '100\tmytable\n');
	ok('the reconcile is held off meanwhile', ROT.uplink_reconcile(cursor()).skipped == 'the package is being removed');
	eq('the firewall was asked once, in its own process', lines(FW_LOG), [ 'reload' ]);
	unlink(UBUS_OK);
	unlink(ROT.UNINSTALL_MARK);
}

// ── 7a. its last step: the guard table once more ─────────────────────────
// After the configuration is taken back the program publishes once more in
// uninstall mode (burrow.process uninstall_last), and a failure there fails
// the removal. burrow.process is a stand-in here that records what it is
// asked, ahead of the real module on the search path.
{
	let fake = STATE + '/fakemods';
	let rec = STATE + '/process-calls';
	system('mkdir -p ' + fake + '/burrow');
	// Each step notes how many of the package's stamped network sections it
	// finds: the last publication must come after the configuration is
	// taken back (then it finds none), not before it.
	writefile(fake + '/burrow/process.uc', "'use strict';\nimport { readfile, writefile, unlink } from 'fs';\n" +
		"import { cursor } from 'uci';\n" +
		"const REC = '" + rec + "';\n" +
		"function stamped() { let n = 0; cursor().foreach('network', null, (s) => { if (s." + RT.MARK + " == '1') n++; });" +
		" return n; }\n" +
		"function note(w) { writefile(REC, (readfile(REC) || '') + w + ':' + (stamped() ? 'configured' : 'clean') + '\\n'); }\n" +
		"return { io: {}, uninstall: function() { note('uninstall'); return { ok: true }; },\n" +
		"\tuninstall_last: function() { note('last');\n" +
		"\t\tif (getenv('FAKE_MARK_GONE') == '1') unlink('" + ROT.UNINSTALL_MARK + "');\n" +
		"\t\treturn (getenv('FAKE_LAST_FAILS') == '1') ?\n" +
		"\t\t{ ok: false, error: 'the guard table could not be taken back: nft refused' } : { ok: true }; } };\n");
	// opts: no_reload, netifd refuses the reload that takes the configuration
	// back; over_ended, the removal starts over the mark of one that ended;
	// mark_gone, the mark is gone by the removal's last step.
	let run = function(fails, opts) {
		opts = opts || {};
		populate();
		if (!opts.no_reload)
			writefile(UBUS_OK, '');
		if (opts.over_ended)
			writefile(ROT.UNINSTALL_MARK, sprintf('%J\n', { at: time() - 60, owner: 'gone', ended: time() - 30 }));
		unlink(rec);
		let cfgfile = STATE + '/uninstall-uci.json';
		writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
		let p = popen('FAKE_LAST_FAILS=' + (fails ? '1' : '0') + ' FAKE_MARK_GONE=' + (opts.mark_gone ? '1' : '0') +
			' BURROW_MOCK_UCI=' + cfgfile + ' ' +
			(getenv('UCODE') || 'ucode') + " -L '" + fake + "/*.uc' " + (getenv('PVT_UCODE_L') || '') + ' -- ' +
			getenv('PVT_TESTS') + '/../files/usr/bin/burrow-uplink --uninstall 2>/dev/null; echo "rc=$?"', 'r');
		let out = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		let mark = readfile(ROT.UNINSTALL_MARK);
		let state = C.removal_state();
		unlink(cfgfile);
		unlink(UBUS_OK);
		unlink(ROT.UNINSTALL_MARK);
		return { out: out, calls: split(trim(readfile(rec) || ''), '\n'), mark: mark, state: state };
	};
	let r = run(false);
	ok('a removal that went through records its end on the mark: what publishes after it is the removal\'s',
		r.state == 'ended', r);
	ok('the removal publishes once more last, after the process tunnels and the configuration',
		join(' ', r.calls) == 'uninstall:configured last:clean' && match(r.out, /"uninstalled": true/) &&
		match(r.out, /rc=0$/), r);
	r = run(true);
	ok('a last publication that fails fails the removal, saying why', match(r.out, /"uninstalled": false/) &&
		index(r.out, 'nft refused') >= 0 && match(r.out, /rc=1$/), r);
	ok('a removal that failed records no end: pending once its process is gone', r.state == 'pending', r);
	r = run(false, { no_reload: true });
	ok('netifd refuses the reload that takes the configuration back: the removal fails, its last step run all the same',
		match(r.out, /rc=1$/) && join(' ', r.calls) == 'uninstall:configured last:clean', r);
	ok('and it records no end: pending, so that what the configuration still names stays guarded', r.state == 'pending',
		r);
	r = run(true, { over_ended: true });
	ok('a removal started over the mark of one that ended, and failing: pending, not ended', r.state == 'pending' &&
		match(r.out, /rc=1$/), r);
	r = run(false, { mark_gone: true });
	ok('a mark that cannot take the end fails the removal, saying so', match(r.out, /"uninstalled": false/) &&
		index(r.out, 'the end of the removal could not be recorded') >= 0 && match(r.out, /rc=1$/), r);
	system('rm -rf ' + fake + ' ' + rec);
}

// ── 7b. the program with no instance, and with only `main` ────────────────
// No instance is special and none ships, so the removal may meet a config
// with none at all (the objects of instances deleted by hand still out
// there), or with a single kept `main`. Both take everything back, like the
// populated router above.
{
	let run_removal = function(burrow) {
		populate();
		global.MOCK_UCI.burrow = burrow;
		writefile(UBUS_OK, '');
		let cfgfile = STATE + '/uninstall-uci.json';
		writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
		let p = popen('BURROW_MOCK_UCI=' + cfgfile + ' ' + (getenv('UCODE') || 'ucode') + ' ' +
			(getenv('PVT_UCODE_L') || '') + ' -- ' + getenv('PVT_TESTS') +
			'/../files/usr/bin/burrow-uplink --uninstall 2>/dev/null; echo "rc=$?"', 'r');
		let out = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		unlink(cfgfile);
		unlink(UBUS_OK);
		unlink(ROT.UNINSTALL_MARK);
		return out;
	};
	let out = run_removal({ globals: { '.type': 'globals' } });
	ok('with no instance the removal takes everything back and reloads',
		match(out, /"uninstalled": true/) && match(out, /"reloaded": true/) && match(out, /rc=0$/), out);
	ok('every tunnel it finds is an orphan, and goes',
		match(out, /"burrow"/) && match(out, /"pv_media"/) && match(out, /"pv_old"/), out);
	eq('its routing tables go too', readfile(RT_TABLES), '100\tmytable\n');

	out = run_removal({ globals: { '.type': 'globals' }, main: instances().main });
	ok('with only main the removal takes everything back and reloads',
		match(out, /"uninstalled": true/) && match(out, /"reloaded": true/) && match(out, /rc=0$/), out);
	ok('main\'s tunnel among them', match(out, /"burrow"/) && match(out, /"pv_old"/), out);
	eq('and the routing tables', readfile(RT_TABLES), '100\tmytable\n');
}

// ── 9. a debt that cannot be recorded, a file that cannot be rewritten ────
// What a removal is about to owe is recorded before anything is committed, so
// a reload that fails is never forgotten: a record that cannot be written
// fails the removal with nothing committed, and the retry does it all again.
// The rt_tables lines and odhcpd's reload are held to the same rule. The
// durable cursor and `reboot` are the ones above the first section.
const ODHCPD_FAILS = STATE + '/odhcpd-reload-fails';
function refusing_writes(path, fn) {
	let real = C.atomic_write;
	C.atomic_write = function(p, data, perm) { return (p == path) ? false : real(p, data, perm); };
	let r = fn();
	C.atomic_write = real;
	return r;
}
for (let c in [ [ 'firewall', RT.FIREWALL_PENDING, function(on) { on ? writefile(FW_FAILS, '1') : unlink(FW_FAILS); },
                  function() { return length(lines(FW_LOG)); } ],
                [ 'network', PENDING, function(on) { RELOAD_FAIL = on ? 1 : 0; }, function() { return RELOADS; } ] ]) {
	let what = c[0];
	populate();
	unlink(FW_LOG);
	RELOADS = 0;
	let before = router_shape();
	c[2](true);
	let res = refusing_writes(c[1], function() { return A.uninstall(durable_cursor()); });
	ok(sprintf('%s: a reload record that cannot be written fails the removal', what), res.ok === false &&
		index(join(' ', res.failed), what + ' (reload record)') >= 0, sprintf('%J', res));
	reboot();
	eq(sprintf('%s: and nothing was committed: the objects are all still there', what), router_shape(), before);
	eq(sprintf('%s: and no reload was asked for', what), c[3](), 0);
	ok(sprintf('%s: nor is one owed: the records this run wrote went with the commits it never made', what), nothing_owed(),
		sprintf('%J', [ RT.network_pending(), stat(RT.FIREWALL_PENDING) != null, RT.odhcpd_owed() ]));
	// The retry, with the record writable and the reload refused.
	res = A.uninstall(cursor());
	ok(sprintf('%s: the retry takes everything back, and its refused reload fails it', what), res.ok === false &&
		res['changed_' + what] === true, sprintf('%J', res));
	ok(sprintf('%s: and stays owed', what), stat(c[1]) != null);
	eq(sprintf('%s: the configuration is taken back', what), router_shape(), shape(pristine()));
	c[2](false);
	let n = c[3]();
	res = A.uninstall(cursor());
	ok(sprintf('%s: the next retry finds nothing to take and still pays the reload', what), res.ok === true &&
		!res['changed_' + what] && c[3]() == n + 1 && stat(c[1]) == null, sprintf('%J', [ res, n, c[3]() ]));
}
{
	// rt_tables: a rewrite that fails is a failed removal, the lines kept.
	populate();
	unlink(FW_LOG);
	unlink(RA_LOG);
	let res = refusing_writes(RT_TABLES, function() { return A.uninstall(recording_cursor()); });
	ok('rt_tables that cannot be rewritten fail the removal, naming it', res.ok === false &&
		index(res.failed, 'rt_tables') >= 0 && res.rt_tables == 'failed', sprintf('%J', res));
	ok('with the stamped lines still in place', length(rt_ours()) > 0);
	// The lines harm nothing; the rest is taken back and loaded all the same.
	eq('while everything else is committed and loaded', [ sort(COMMITS), RELOADS, lines(FW_LOG), lines(RA_LOG) ],
		[ [ 'dhcp', 'firewall', 'network' ], 1, [ 'reload' ], [ 'reload' ] ]);
	res = A.uninstall(cursor());
	ok('the retry takes them out', res.ok === true && res.rt_tables == 'removed' && length(rt_ours()) == 0,
		sprintf('%J', res));
	res = A.uninstall(cursor());
	eq('and after that there is nothing of ours: none, not a failure', [ res.ok, res.rt_tables ], [ true, 'none' ]);
	// A file that is there but cannot be read is no "nothing owned".
	let saved = readfile(RT_TABLES);
	unlink(RT_TABLES);
	system([ 'mkdir', RT_TABLES ]);
	res = A.uninstall(cursor());
	ok('rt_tables that cannot be read fail the removal too', res.ok === false && res.rt_tables == 'failed',
		sprintf('%J', res));
	system([ 'rmdir', RT_TABLES ]);
	writefile(RT_TABLES, saved);
	unlink(RT_TABLES);
	res = A.uninstall(cursor());
	eq('while no rt_tables at all is nothing owned', [ res.ok, res.rt_tables ], [ true, 'none' ]);
	writefile(RT_TABLES, saved);
}
{
	// odhcpd: a refused reload fails the removal and is retried, even when
	// the retry has nothing left to take.
	populate();
	unlink(RA_LOG);
	writefile(ODHCPD_FAILS, '1');
	let res = A.uninstall(cursor());
	ok('a reload odhcpd refuses fails the removal', res.ok === false && res.changed_dhcp === true, sprintf('%J', res));
	ok('and says so', length(filter(LOG, (l) => match(l, /odhcpd did not accept the reload/))) >= 1);
	ok('and stays owed', RT.odhcpd_owed());
	res = A.uninstall(cursor());
	ok('a retry while odhcpd still refuses fails again, still owed', res.ok === false && !res.changed_dhcp &&
		RT.odhcpd_owed(), sprintf('%J', res));
	unlink(ODHCPD_FAILS);
	let n = length(lines(RA_LOG));
	res = A.uninstall(cursor());
	ok('the retry has nothing to take and still asks odhcpd again', res.ok === true && !res.changed_dhcp &&
		length(lines(RA_LOG)) == n + 1 && !RT.odhcpd_owed(), sprintf('%J', [ res, lines(RA_LOG) ]));
	// A record odhcpd's reload cannot be written for: nothing committed.
	populate();
	let before = router_shape();
	res = refusing_writes(RT.ODHCPD_PENDING, function() { return A.uninstall(durable_cursor()); });
	ok('a reload record odhcpd cannot be given fails the removal before anything is committed', res.ok === false &&
		index(join(' ', res.failed), 'dhcp (reload record)') >= 0, sprintf('%J', res));
	reboot();
	eq('the objects are all still there', router_shape(), before);
	ok('and the retry takes them', A.uninstall(cursor()).ok === true);
	eq('the router is as it was', router_shape(), shape(pristine()));
}

// ── 8. the removal is a barrier ───────────────────────────────────────────
// Stopping the service does not stop an apply the page started a moment
// earlier, nor a detached burrow-apply. The removal sets its hold first, so
// nothing new starts, and then waits for every instance's locks, so what was
// already running finishes before anything is taken back; nothing starts
// after it either. Here a registration is paused inside the provider with
// main's real lock held, and the removal runs as the prerm runs it, in its own
// process.
const I = require('burrow.instance');
const R = require('burrow.registration');
// `--` ends ucode's own options. Without it, a glibc build of ucode before
// upstream aebdb2c (the one OpenWrt 24.10 ships) moves `--uninstall` ahead
// of the script and refuses it as an option of its own; musl, which the
// router runs, never reordered them.
function removal(cfgfile, wait_s) {
	return sprintf('BURROW_MOCK_UCI=%s BURROW_UNINSTALL_WAIT_S=%d %s %s -- %s/../files/usr/bin/burrow-uplink --uninstall',
		cfgfile, wait_s, getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', getenv('PVT_TESTS'));
}
{
	populate();
	unlink(R.STORE);
	unlink(FW_LOG);
	writefile(UBUS_OK, '');
	let cfgfile = STATE + '/barrier-uci.json';
	let out = STATE + '/barrier-out';
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	unlink(out);
	let P = I.provider('local').provider;
	let real = P.register_key;
	let during = {};
	P.register_key = function(ctx, key, prev) {
		system([ 'sh', '-c', '(' + removal(cfgfile, 600) + '; echo "rc=$?") > ' + out + ' 2>&1 &' ]);
		// The removal sets its hold and reaches main's lock, held here.
		for (let i = 0; i < 100 && !C.uninstall_held(); i++)
			sleep(100);
		sleep(800);
		during = { held: C.uninstall_held(), reloads: lines(FW_LOG), out: readfile(out) || '' };
		return real(ctx, key, prev);
	};
	let uci = cursor();
	let reg = R.ensure(uci, I.resolve(uci, 'main'), false);
	P.register_key = real;
	for (let i = 0; i < 600 && index(readfile(out) || '', 'rc=') < 0; i++)
		sleep(100);
	let o = readfile(out) || '';
	ok('a registration already under way when the removal starts completes', reg.ok === true, sprintf('%J', reg));
	ok('the removal set its hold at once', during.held === true);
	ok('and took nothing back while that work held the lock', length(during.reloads) == 0 && index(during.out, 'rc=') < 0,
		sprintf('%J', during));
	ok('it finished once the lock was let go: everything taken back and reloaded', match(o, /"uninstalled": true/) &&
		match(o, /"reloaded": true/) && match(o, /rc=0/), o);
	eq('the firewall was reloaded once, after the registration', lines(FW_LOG), [ 'reload' ]);

	// From then on nothing starts again, whoever asks.
	uci = cursor();
	let again = R.ensure(uci, I.resolve(uci, 'main'), false);
	ok('a registration is refused', again.ok === false && index(again.error.message, 'being removed') >= 0,
		sprintf('%J', again));
	let ap = A.apply(cursor(), 'main');
	ok('so is an apply', ap.state == 'failure' && index('' + ap.error, 'being removed') >= 0, sprintf('%J', ap));
	let rot = ROT.rotate(cursor(), 'main');
	ok('and a rotation', rot.skipped === true && index('' + rot.reason, 'being removed') >= 0, sprintf('%J', rot));
	let rpc = loadfile(RPCD)().burrow;
	let w = rpc.apply_start.call({ args: { instance: 'main' } });
	let c = rpc.create_instance.call({ args: { instance: 'late', provider: 'local' } });
	ok('the rpc writes refuse it', w.code == 'busy' && index(w.error, 'being removed') >= 0 && c.code == 'busy' &&
		global.MOCK_UCI.burrow.late == null, sprintf('%J', [ w, c ]));
	ok('while the reads still answer', rpc.status.call({ args: { instance: 'main' } }).instance == 'main');
	ok('and the reconcile does nothing', ROT.uplink_reconcile(cursor()).skipped == 'the package is being removed');
	unlink(cfgfile);
	unlink(out);
	unlink(UBUS_OK);
	unlink(ROT.UNINSTALL_MARK);
	unlink(R.STORE);
}
{
	// Work that does not finish within the removal's wait fails the removal,
	// with nothing taken back; the hold stays for the retry.
	populate();
	unlink(FW_LOG);
	writefile(UBUS_OK, '');
	let cfgfile = STATE + '/barrier-uci.json';
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	let o = R.with_instance('media', function() {
		let p = popen(removal(cfgfile, 1) + ' 2>/dev/null; echo "rc=$?"', 'r');
		let text = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		return text;
	});
	ok('work that outlasts the wait fails the removal, naming the instance', match(o, /"uninstalled": false/) &&
		match(o, /media is still busy/) && match(o, /rc=1$/), o);
	eq('and nothing was taken back or reloaded', lines(FW_LOG), []);
	ok('the hold stays for the retry', C.uninstall_held());
	unlink(cfgfile);
	unlink(UBUS_OK);
	unlink(ROT.UNINSTALL_MARK);
}

// ── 10. a write through the page that is already running ─────────────────
// A provider's own rpc write (an import, a sign-in) holds no instance lock.
// It holds the rpc write lock for its whole run instead, and the removal
// waits for that too: an import paused inside the provider when the removal
// starts finishes first, and nothing is written after the cleanup.
push(REQUIRE_SEARCH_PATH, HERE + '/../../providers/wireguard/files/usr/share/ucode/*.uc');
const WGC = loadfile(HERE + '/../../providers/wireguard/tests/fixtures/wg_confs.uc')();
{
	populate();
	// The WireGuard account the import goes into.
	global.MOCK_UCI.burrow.wireguard1 = { '.type': 'account', provider: 'wireguard', label: 'Home', n: '1' };
	unlink(FW_LOG);
	writefile(UBUS_OK, '');
	let cfgfile = STATE + '/barrier-uci.json';
	let out = STATE + '/barrier-out';
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	unlink(out);
	let wg = I.provider('wireguard');
	ok('the WireGuard provider loads', wg.ok === true, sprintf('%J', wg.problems));
	let imp = wg.provider.rpc['import'];
	let real = imp.call;
	let during = {};
	imp.call = function(ctx, args) {
		system([ 'sh', '-c', '(' + removal(cfgfile, 600) + '; echo "rc=$?") > ' + out + ' 2>&1 &' ]);
		for (let i = 0; i < 100 && !C.uninstall_held(); i++)
			sleep(100);
		sleep(800);
		during = { held: C.uninstall_held(), reloads: lines(FW_LOG), out: readfile(out) || '' };
		return real(ctx, args);
	};
	let rpc = loadfile(RPCD)().burrow;
	let w = rpc.provider_rpc_write.call({ args: { provider: 'wireguard', method: 'import',
		args: { name: 'home', country: 'de', text: WGC.HOME } } });
	imp.call = real;
	for (let i = 0; i < 600 && index(readfile(out) || '', 'rc=') < 0; i++)
		sleep(100);
	let o = readfile(out) || '';
	ok('an import already under way when the removal starts completes', w.ok === true, sprintf('%J', w));
	ok('the removal held at once and took nothing back while the import ran', during.held === true &&
		length(during.reloads) == 0 && index(during.out, 'rc=') < 0, sprintf('%J', during));
	ok('it finished once the import was done', match(o, /"uninstalled": true/) && match(o, /rc=0/), o);
	ok('and let the rpc write lock go', C.lock_busy(C.RPC_WRITE_LOCK) === false);
	let again = rpc.provider_rpc_write.call({ args: { provider: 'wireguard', method: 'import',
		args: { name: 'late', country: 'nl', text: WGC.HOME } } });
	ok('a later import is refused', again.code == 'busy' && index(again.error, 'being removed') >= 0,
		sprintf('%J', again));
	let list = rpc.provider_rpc.call({ args: { provider: 'wireguard', method: 'list', args: {} } });
	ok('while the provider\'s reads still answer', list.code != 'busy' && list.error == null, sprintf('%J', list));
	// A write that holds the lock when the removal's wait runs out fails it.
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	unlink(ROT.UNINSTALL_MARK);
	let l = C.acquire_owned_lock(C.RPC_WRITE_LOCK);
	let p = popen(removal(cfgfile, 1) + ' 2>/dev/null; echo "rc=$?"', 'r');
	o = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	C.release_owned_lock(l);
	ok('a write that outlasts the wait fails the removal', match(o, /"uninstalled": false/) &&
		match(o, /web interface is still running/) && match(o, /rc=1$/), o);
	// A write that got past the first look before the hold, and then did
	// not get to the lock until the whole removal was over: once it has the
	// lock it finds the hold, and writes nothing.
	unlink(ROT.UNINSTALL_MARK);
	populate();
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	let real_acquire = C.acquire_owned_lock;
	let removed = '';
	C.acquire_owned_lock = function(path) {
		if (path == C.RPC_WRITE_LOCK && removed == '') {
			let q = popen(removal(cfgfile, 5) + ' 2>/dev/null; echo "rc=$?"', 'r');
			removed = q ? trim(q.read('all') || '') : 'none';
			if (q)
				q.close();
		}
		return real_acquire(path);
	};
	// An import: nothing in the provider looks at the hold.
	let late = rpc.provider_rpc_write.call({ args: { provider: 'wireguard', method: 'import',
		args: { name: 'stalled', country: 'nl', text: WGC.HOME } } });
	C.acquire_owned_lock = real_acquire;
	ok('the removal ran in between, to the end', match(removed, /"uninstalled": true/), removed);
	ok('a write that reaches the lock after the removal finds the hold and writes nothing', late.code == 'busy' &&
		index(late.error, 'being removed') >= 0 && index(readfile(STATE + '/accounts/wireguard1.json') || '', 'stalled') < 0,
		sprintf('%J', late));
	ok('and lets the lock go', C.lock_busy(C.RPC_WRITE_LOCK) === false);
	unlink(cfgfile);
	unlink(out);
	unlink(UBUS_OK);
	unlink(ROT.UNINSTALL_MARK);
	unlink(STATE + '/accounts/wireguard1.json');
}

// ── 11. a reboot before the retry ─────────────────────────────────────────
// A removal that failed leaves the package installed, and the hold with its
// state, not on tmpfs: a reboot does not end it. At boot the service is not
// started while it is there; a configuration reload does not lift it
// either. Starting the service by hand, or a reinstall (whose postinst
// enables and starts it), does.
{
	populate();
	writefile(FW_FAILS, '1');
	writefile(UBUS_OK, '');
	let cfgfile = STATE + '/barrier-uci.json';
	writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
	let p = popen(removal(cfgfile, 5) + ' 2>/dev/null; echo "rc=$?"', 'r');
	let o = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	unlink(FW_FAILS);
	ok('a removal whose firewall reload is refused fails', match(o, /rc=1$/), o);
	// The reboot: tmpfs is empty again.
	system([ 'sh', '-c', 'rm -rf "$BURROW_RUN_DIR"/* "$BURROW_RUN_DIR"/.[!.]*' ]);
	ok('after a reboot the removal is still held', C.uninstall_held());
	let rpc = loadfile(RPCD)().burrow;
	let w = rpc.apply_start.call({ args: { instance: 'main' } });
	let c = rpc.create_instance.call({ args: { instance: 'late', provider: 'local' } });
	ok('and the page\'s writes are still refused', w.code == 'busy' && c.code == 'busy' &&
		global.MOCK_UCI.burrow.late == null, sprintf('%J', [ w, c ]));
	ok('so is a registration', R.ensure(cursor(), I.resolve(cursor(), 'main'), false).ok === false);

	// The init script under a stand-in for /etc/rc.common, in the order the
	// real one uses: its own defaults, then the script, then procd's start,
	// stop and reload; procd's calls are recorded.
	let log = STATE + '/init.log';
	let rc = STATE + '/rc.common';
	writefile(rc, `#!/bin/sh
initscript=$1; action=$2; shift 2
start() { return 0; }
stop() { return 0; }
restart() { stop "$@"; start "$@"; }
boot() { start "$@"; }
enable() { echo enable >> "$LOG"; }
. "$initscript"
procd_open_instance() { echo "instance $1" >> "$LOG"; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
start() { start_service "$@"; }
stop() { echo stop >> "$LOG"; }
reload() { if type reload_service >/dev/null 2>&1; then reload_service "$@"; else start "$@"; fi; }
$action "$@"
`);
	let init = function(...actions) {
		unlink(log);
		for (let a in actions)
			system([ 'sh', '-c', 'LOG=' + log + ' sh ' + rc + ' ' + getenv('PVT_TESTS') +
				'/../files/etc/init.d/burrow ' + a + ' 2>/dev/null' ]);
		return split(trim(readfile(log) || ''), '\n');
	};
	eq('at boot the service is not started while the removal is held', init('boot'), [ '' ]);
	ok('and the hold stays', C.uninstall_held());
	let said = function() {
		let p = popen('LOG=' + log + ' sh ' + rc + ' ' + getenv('PVT_TESTS') + '/../files/etc/init.d/burrow boot 2>&1 >/dev/null',
			'r');
		let out = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		return out;
	};
	let pending_said = said();
	C.end_removal();
	let ended_said = said();
	ok('the boot says a removal that has not ended is pending', index(pending_said, 'a removal is pending') >= 0,
		pending_said);
	ok('and one that ended as done, not pending', index(ended_said, 'the package was removed') >= 0 &&
		index(ended_said, 'pending') < 0 && C.uninstall_held(), ended_said);
	C.hold_for_uninstall();
	eq('a configuration reload does not start it either', init('reload'), [ '' ]);
	ok('nor lift the hold', C.uninstall_held());
	eq('starting it by hand starts it', init('start'), [ 'instance burrow' ]);
	ok('and lifts the hold', !C.uninstall_held());
	eq('with no hold, the boot starts it', init('boot'), [ 'instance burrow' ]);
	C.hold_for_uninstall();
	eq('a reinstall (the postinst enables, then starts) starts it', init('enable', 'start'),
		[ 'enable', 'instance burrow' ]);
	ok('and lifts the hold', !C.uninstall_held());
	unlink(rc);
	unlink(log);
	unlink(cfgfile);
	unlink(UBUS_OK);
	unlink(RT.FIREWALL_PENDING);
	unlink(ROT.UNINSTALL_MARK);
}

// ── 12. the wait is on the monotonic clock ────────────────────────────────
// NTP stepping the wall clock back while the removal waits does not add the
// step to the wait. The clock, the wall time and sleep are simulated: a
// lock held by a live owner, a 2 s wait, and the wall clock stepped back a
// minute on the third poll.
{
	populate();
	let l = C.acquire_owned_lock(R.instance_lock_path('main'));
	let mono = 1000.0, wall = time(), polls = 0;
	let real = { clock: global.clock, time: global.time, sleep: global.sleep };
	global.clock = function(m) {
		let v = m ? mono : wall;
		return [ int(v), int((v - int(v)) * 1e9) ];
	};
	global.time = function() { return int(wall); };
	global.sleep = function(ms) {
		polls++;
		// A runaway wait ends here rather than hanging the suite.
		if (polls > 400)
			die('the removal kept waiting');
		mono += ms / 1000.0;
		wall += ms / 1000.0;
		if (polls == 3)
			wall -= 60;
		return true;
	};
	let q;
	try {
		q = ROT.quiesce_for_uninstall(cursor(), 2);
	} catch (e) {
		q = { ok: null, error: e.message };
	}
	global.clock = real.clock;
	global.time = real.time;
	global.sleep = real.sleep;
	C.release_owned_lock(l);
	ok('a live owner past the wait fails the removal', q.ok === false && index(q.error, 'main is still busy') >= 0,
		sprintf('%J', q));
	ok('after its bound, not the bound plus the step', mono - 1000 <= 2.5 && polls <= 12,
		sprintf('waited %.1f s in %d polls', mono - 1000, polls));
}

// ── 13. the maintainer script says why ────────────────────────────────────
// The prerm keeps the program's stderr and prints it, and nothing else, when
// the removal fails — so every reason has to be on stderr, whichever stream
// the program chose: the two it answers with itself (a change through the
// page still running, a hold that could not be written), and the ones
// apply.uninstall logs (a commit refused). Each runs here through the
// Makefile's real script text with the real program behind it, in its own
// process; only the service stop is replaced, by a recorder. A success says
// nothing.
{
	let mk = readfile(getenv('PVT_TESTS') + '/../Makefile') || '';
	let head = 'define Package/burrow/prerm\n';
	let at = index(mk, head);
	ok('the package has a prerm', at >= 0);
	let body = (at >= 0) ? substr(mk, at + length(head)) : '';
	body = substr(body, 0, index(body, '\nendef'));
	body = replace(body, '$$', '$$');
	let rec = STATE + '/prerm.log';
	let script = STATE + '/prerm.sh';
	let cfgfile = RUN + '/prerm-uci.json';
	let uplink = (getenv('UCODE') || 'ucode') + ' ' + (getenv('PVT_UCODE_L') || '') + ' -- ' +
		getenv('PVT_TESTS') + '/../files/usr/bin/burrow-uplink';
	// rpcd-refresh, asked for once the cleanup went through, records that.
	let refresh = STATE + '/prerm-refresh';
	writefile(refresh, '#!/bin/sh\necho refresh >> ' + rec + '\n');
	chmod(refresh, 0o755);
	body = replace(body, '/usr/libexec/burrow-rpcd-refresh', refresh);
	body = replace(body, '/var/run/burrow-rpcd', STATE + '/prerm-pending');
	body = replace(body, '/etc/init.d/rpcd', STATE + '/no-such-rpcd');
	writefile(script, replace(replace(body, '/usr/bin/burrow-uplink', uplink),
		'/etc/init.d/burrow', 'echo init >> ' + rec + ' #'));
	// As opkg runs it, with the configuration on disk as `populate` left it:
	// what the script said (stderr is its only output) and its exit status.
	let prerm = function(env) {
		unlink(rec);
		writefile(cfgfile, sprintf('%J', global.MOCK_UCI));
		let p = popen('BURROW_MOCK_UCI=' + cfgfile + ' ' + env + ' sh ' + script + ' remove 2>&1; echo "rc=$?"', 'r');
		let out = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		return out;
	};

	// A removal that goes through: the script says nothing at all, though the
	// program itself logs what it took back.
	populate();
	writefile(UBUS_OK, '');
	let out = prerm('');
	eq('a removal that succeeds says nothing', out, 'rc=0');
	eq('having stopped the service first, and then asked for rpcd to be refreshed', lines(rec), [ 'init', 'refresh' ]);
	eq('and taken everything back, in its own process', readfile(RT_TABLES), '100\tmytable\n');
	ok('the hold stays for the package manager to go on with', C.uninstall_held());

	// A change through the page still running when the wait runs out: the
	// program's reason is in its JSON; the script says it anyway.
	populate();
	unlink(FW_LOG);
	let l = C.acquire_owned_lock(C.RPC_WRITE_LOCK);
	out = prerm('BURROW_UNINSTALL_WAIT_S=1');
	C.release_owned_lock(l);
	ok('a change through the page still running fails the removal, and the script says so',
		match(out, /rc=1$/) && index(out, 'a change made through the web interface is still running after 1 s') >= 0, out);
	eq('with nothing taken back or reloaded', lines(FW_LOG), []);
	eq('and no refresh of rpcd asked for', lines(rec), [ 'init' ]);
	ok('and the hold stays for the retry', C.uninstall_held());

	// A hold that cannot be written: its state directory is a file.
	populate();
	unlink(FW_LOG);
	let blocked = STATE + '/prerm-state';
	writefile(blocked, '');
	out = prerm('BURROW_STATE_DIR=' + blocked);
	unlink(blocked);
	ok('a hold that cannot be written fails the removal, and the script names the path',
		match(out, /rc=1$/) && index(out, 'the removal could not be marked in ' + blocked + '/uninstalling') >= 0, out);
	eq('with nothing taken back or reloaded', lines(FW_LOG), []);
	ok('and no hold in the real state directory', !C.uninstall_held());

	// A commit refused: always on stderr, through the real script text.
	populate();
	unlink(FW_LOG);
	out = prerm('BURROW_MOCK_UCI_REFUSE_COMMIT=firewall');
	ok('a refused commit fails the removal, and the script says which config',
		match(out, /rc=1$/) && index(out, 'could not commit firewall for the uninstall') >= 0, out);
	eq('with nothing reloaded', lines(FW_LOG), []);
	ok('nothing left owed', nothing_owed());
	ok('and the hold stays for the retry', C.uninstall_held());

	unlink(rec);
	unlink(script);
	unlink(refresh);
	unlink(cfgfile);
	unlink(UBUS_OK);
	unlink(ROT.UNINSTALL_MARK);
}

// ── a reload owed before the removal, and a debt it cannot record ────────
// A reload is owed from before this removal (the firewall's, or netifd's).
// The removal changes the firewall, the network and dhcp, and cannot record
// odhcpd's debt: nothing is committed, and what was owed before stays owed.
for (let each in [ 'firewall', 'network' ]) {
	let which = each;
	populate();
	unlink(FW_LOG);
	let recorded = (which == 'firewall') ? RT.owe_firewall() : RT.mark_network_pending();
	let is_owed = () => (which == 'firewall') ? RT.firewall_owed() : RT.network_pending();
	let before = is_owed();
	let res = refusing_writes(RT.ODHCPD_PENDING, function() { return A.uninstall(durable_cursor()); });
	ok(sprintf('a %s reload owed before the removal is still owed once the removal fails to record odhcpd\'s debt',
		which), recorded && before && res.ok === false &&
		index(join(' ', res.failed), 'dhcp (reload record)') >= 0 && is_owed(), sprintf('%J', res));
	reboot();
	unlink(RT.FIREWALL_PENDING);
	unlink(RT.PENDING_FILE);
	unlink(RT.ODHCPD_PENDING);
}

// The removal hold names its removal: one that still runs is told from
// one that failed or that a reboot cut short.
{
	ok('the hold set by this process: the removal is held and running', C.hold_for_uninstall() &&
		C.uninstall_held() && C.removal_running(), readfile(ROT.UNINSTALL_MARK));
	let m = json(readfile(ROT.UNINSTALL_MARK));
	writefile(ROT.UNINSTALL_MARK, sprintf('%J\n', { at: m.at, owner: { ...m.owner, starttime: m.owner.starttime + 1 } }));
	ok('a hold whose process is gone (its pid now another process\'s): held, not running',
		C.uninstall_held() && !C.removal_running(), readfile(ROT.UNINSTALL_MARK));
	writefile(ROT.UNINSTALL_MARK, sprintf('%J\n', { at: m.at, owner: { ...m.owner, boot_id: 'another-boot' } }));
	ok('a hold of an earlier boot: held, not running', C.uninstall_held() && !C.removal_running());
	writefile(ROT.UNINSTALL_MARK, sprintf('%d\n', m.at));
	ok('a hold of an older version (a bare time): held, not running', C.uninstall_held() && !C.removal_running());
	writefile(ROT.UNINSTALL_MARK, '{ broken');
	ok('a hold that cannot be read: held, not running', C.uninstall_held() && !C.removal_running());
	unlink(ROT.UNINSTALL_MARK);
	ok('no hold: neither', !C.uninstall_held() && !C.removal_running() && C.removal_state() == null);
	// The removal's last step records that it went through: from then on
	// the mark reads as ended, its process gone or not.
	C.hold_for_uninstall();
	ok('a hold set by this process reads as running', C.removal_state() == 'running');
	ok('the end recorded', C.end_removal() === true && C.removal_state() == 'ended', readfile(ROT.UNINSTALL_MARK));
	let e = json(readfile(ROT.UNINSTALL_MARK));
	writefile(ROT.UNINSTALL_MARK, sprintf('%J\n', { ...e, owner: { ...e.owner, boot_id: 'another-boot' } }));
	ok('an ended removal whose process is gone (a reboot even) reads as ended, not pending',
		C.removal_state() == 'ended' && !C.removal_running());
	writefile(ROT.UNINSTALL_MARK, sprintf('%J\n', { at: e.at, owner: { ...e.owner, boot_id: 'another-boot' } }));
	ok('with no end recorded and its process gone: pending', C.removal_state() == 'pending');
	unlink(ROT.UNINSTALL_MARK);
	ok('no mark: no end can be recorded', C.end_removal() === false && !C.uninstall_held());
}

unlink(FW_LOG);
unlink(RA_LOG);
unlink(FW_FAILS);
unlink(ODHCPD_FAILS);
unlink(RT.ODHCPD_PENDING);
unlink(UBUS_OK);
unlink(RT.FIREWALL_PENDING);
unlink(PENDING);
unlink(ROT.UNINSTALL_MARK);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL UNINSTALL TESTS PASSED');
exit(fails ? 1 : 0);
