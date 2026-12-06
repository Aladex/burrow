// SPDX-License-Identifier: MIT
// The driver of tests/netns/e2e.sh: a process tunnel driven as the page
// drives it (rpcd's methods) and as the daemon keeps it (its tick's jobs),
// in this namespace's kernel. netifd is the model below; everything else of
// the core is the real thing.

'use strict';

import { readfile, writefile, popen, stat, lsdir } from 'fs';
import { cursor } from 'uci';

const E2E = getenv('E2E');
const TESTS = getenv('E2E_TESTS');
const GUEST = getenv('E2E_GUEST');
const TD = getenv('BURROW_TUNNEL_DIR');
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');

let fails = 0, passes = 0;
function ok(label, cond, detail) {
	if (cond) {
		passes++;
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
function q(cmd) {
	return system(cmd + ' >/dev/null 2>&1') == 0;
}

// ── the provider, installed as its package would be ─────────────────────
let fixture = readfile(TESTS + '/fixtures/fake_process_provider.uc');
fixture = replace(fixture, "engine: 'fake'", "engine: 'trusttunnel'");
fixture = replace(fixture, 'options: { mode: ctx.options.speed }', "options: { upstream_protocol: 'http2' }");
writefile(E2E + '/plib/burrow/provider/fakeproc.uc', fixture);
push(REQUIRE_SEARCH_PATH, E2E + '/plib/*.uc');

// ── the configuration ───────────────────────────────────────────────────
global.MOCK_UCI = {
	burrow: {
		acc1: { '.type': 'account', provider: 'fakeproc', label: 'Process', n: '1' }
	},
	network: {
		loopback: { '.type': 'interface', proto: 'static', device: 'lo' },
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' }
	},
	firewall: {
		lz: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
		gz: { '.type': 'zone', name: 'guest', network: [ 'guest' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
		wz: { '.type': 'zone', name: 'wan', network: [ 'wan' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT',
			masq: '1' }
	},
	dhcp: {}
};

const COM = require('burrow.common');
const RT = require('burrow.routing');
const P = require('burrow.process');
const RC = require('burrow.reconcile');
const I = require('burrow.instance');
const TUN = require('burrow.tunnel');
const RPC = loadfile(global.RPCD)().burrow;

// ── the provider's API (the curl stub) ──────────────────────────────────
function api(name, status, body) {
	sh('mkdir -p ' + RUN + '/curl-responses');
	writefile(RUN + '/curl-responses/' + name, status + '\n' + sprintf('%J', body) + '\n');
}
api('locations', 200, { locations: [
	{ id: 'de1', cc: 'DE', city: 'Berlin', ip: '192.0.2.10', host: 'de1.example.net' },
	{ id: 'de2', cc: 'DE', city: 'Hamburg', ip: '192.0.2.11', host: 'de2.example.net' },
	{ id: 'nl1', cc: 'NL', city: 'Amsterdam', ip: '192.0.2.12', host: 'nl1.example.net' }
] });
api('credentials', 200, { credentials: 'pw-e2e-31c7a0', expires_in: 30 * 86400 });
{
	let pr = I.provider('fakeproc');
	if (!pr.ok)
		die('the fake process provider does not load: ' + join('; ', pr.problems));
	let ctx = I.context(pr.provider, { scope: { kind: 'account', id: 'acc1' } });
	ctx.secrets.set('session', { token: 'tok-e2e-9a41f2', epoch: 1, expires_at: time() + 30 * 86400 });
	let cr = require('burrow.cache').refresh(cursor(), 'fakeproc');
	if (cr.error != null)
		die('the location list cannot be fetched: ' + cr.error);
}

// ── the kernel, read ─────────────────────────────────────────────────────
function table_loaded() {
	return q('nft list table inet burrow');
}
function guarded_in_kernel() {
	return table_loaded() && index(sh('nft list table inet burrow'), '"br-guest"') >= 0;
}
function steer_in_kernel() {
	return index(sh('ip -4 rule show'), 'iif br-guest lookup') >= 0;
}
function tun_exists(dev) {
	return stat('/sys/class/net/' + dev) != null;
}
function guest_ping(dst) {
	return q(sprintf('nsenter -t %s -n -- ping -c 1 -W 2 %s', GUEST, dst));
}
function engine_pids() {
	let raw = readfile(getenv('EMU_STATE'));
	let st = raw ? json(raw) : {};
	let out = [];
	for (let k, v in st)
		if (stat('/proc/' + v.pid) != null && index(readfile('/proc/' + v.pid + '/stat') || '', ') Z ') < 0)
			push(out, v.pid);
	return out;
}
function uid_of_pid(pid) {
	let m = match(readfile('/proc/' + pid + '/status') || '', /\nUid:\t([0-9]+)/);
	return m ? int(m[1]) : null;
}
// ── netifd (the model) ──────────────────────────────────────────────────
// netifd as the core meets it on OpenWrt 24.10 (netifd 7901e66), with the
// real kernel underneath:
//
//   * it knows its built-in protocols and the handlers it found when it
//     started. It started before burrow was installed and is never
//     restarted here (NM.restarts): no protocol of burrow's. An interface of
//     a protocol it does not know never comes up;
//   * a reload re-reads the configuration: what it put from it (the stamped
//     rules and routes) is taken back and put again;
//   * it makes its object for a device when the configuration first names
//     it; a device that exists then is cleared (link down, its IPv4
//     addresses and routes removed, IPv6 back on);
//   * `ifup` is a reload, then the interface down and up (/sbin/ifup);
//   * an interface asked up (ifup, or `auto` when the configuration first
//     names it) whose device is present has that device claimed: the
//     interface's device options applied (`mtu`, `ipv6`), the link up. It
//     comes up (its hotplug event) only once the device has a carrier
//     (interface.c interface_check_state; `none` is PROTO_FLAG_IMMEDIATE
//     alone): a persistent TUN has one only while a process holds it, so
//     the interface is down until the engine attaches, and it goes down
//     (its ifdown event) whenever the engine lets go of the TUN (a stop, a
//     rotation, a crash). After a boot or a restart of netifd with no
//     engine there is no ifup event: the TUN's address, rule and route come
//     back by the tick, not by the event. Released (ifdown, its device gone,
//     a change of its configuration): the link down, IPv6 as it was found;
//   * the hotplug event of an interface runs the hook's two parts for the
//     core (the hook itself is tests/test_hotplug_publish.uc's): the
//     publication (burrow-publish update) at ifup and ifdown, detached
//     there, so it runs here once the event's caller is done (settle); and
//     at ifup, for a process tunnel's interface, the core's TUN
//     (burrow.tun ensure_iface).
//
// It puts no address, rule or route on a `proto none` interface's device.
const BASE_IFS = { loopback: true, lan: true, guest: true, wan: true };
const KNOWN = { static: true, dhcp: true, none: true };
const TUNC = require('burrow.tun');
// What the kernel showed whenever netifd was asked to bring an interface up.
let at_ifup = [];
let NM = { rules: [], routes: [], up: {}, claimed: {}, asked: {}, devs: {}, conf: {}, orig_v6: {}, ifindex: {},
	restarts: 0, cleared: [], hotplug: [], pub_owed: false, pubs: [] };
const PUBM = require('burrow.publish');
function dev_of(c, net) {
	return c.get('network', net, 'device');
}
function first_v4(c, iface) {
	let a = c.get('network', iface, 'addresses');
	a = (type(a) == 'array') ? a[0] : a;
	return (type(a) == 'string') ? replace(a, /\/32$/, '') : null;
}
function v6_file(dev) {
	return '/proc/sys/net/ipv6/conf/' + dev + '/disable_ipv6';
}
function ifindex_of(dev) {
	return trim(readfile('/sys/class/net/' + dev + '/ifindex') || '');
}
function own_ifaces(c) {
	let out = [];
	c.foreach('network', 'interface', function(s) {
		if (!BASE_IFS[s['.name']])
			push(out, s['.name']);
	});
	return out;
}
function write_dump() {
	let c = cursor();
	let ifs = [
		{ interface: 'loopback', up: true, proto: 'static', l3_device: 'lo', device: 'lo' },
		{ interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan',
			'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{ interface: 'guest', up: true, proto: 'static', l3_device: 'br-guest', device: 'br-guest',
			'ipv4-address': [ { address: '192.168.2.1', mask: 24 } ] },
		{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1',
			'ipv4-address': [ { address: '203.0.113.5', mask: 24 } ],
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] }
	];
	for (let iface in own_ifaces(c))
		push(ifs, NM.up[iface] ? { interface: iface, up: true, proto: c.get('network', iface, 'proto'),
			l3_device: iface, device: iface } : { interface: iface, up: false, proto: c.get('network', iface, 'proto') });
	writefile(E2E + '/dump.json', sprintf('%J', { interface: ifs }));
}
// A table as netifd holds it: its number, resolved when the rule or the
// route is put (a name the core later takes out of rt_tables still
// names the same table for what netifd put).
function table_id(t) {
	if (t == null || match(t, /^[0-9]+$/))
		return t;
	for (let line in split(readfile('/etc/iproute2/rt_tables') || '', '\n')) {
		let m = match(line, /^([0-9]+)[ \t]+([^ \t#]+)/);
		if (m && m[2] == t)
			return m[1];
	}
	return t;
}
// The hotplug event of an interface.
function hotplug(action, iface) {
	push(NM.hotplug, [ action, iface ]);
	NM.pub_owed = true;
	if (action == 'ifup' && cursor().get('network', iface, 'burrow_tunnel') == 'process')
		push(NM.hotplug, [ 'ensure', iface, TUNC.ensure_iface(iface, () => cursor(), 0) ]);
}
// system_if_clear_state: the device it makes its object for, cleared.
function nm_clear(dev) {
	push(NM.cleared, dev);
	q('ip link set dev ' + dev + ' down');
	q('ip -4 addr flush dev ' + dev);
	q('ip -4 route flush dev ' + dev + ' table all');
	writefile(v6_file(dev), '0');
}
// Whether the device has a carrier (a TUN: a process holds it).
function carrier(dev) {
	return trim(readfile('/sys/class/net/' + dev + '/carrier') || '') == '1';
}
// The device claimed: its options from the interface, the link up.
function nm_claim(c, iface) {
	NM.orig_v6[iface] = trim(readfile(v6_file(iface)) || '');
	let mtu = c.get('network', iface, 'mtu');
	if (mtu != null)
		q('ip link set dev ' + iface + ' mtu ' + mtu);
	let v6 = c.get('network', iface, 'ipv6');
	if (v6 != null)
		writefile(v6_file(iface), (v6 == '0') ? '1' : '0');
	q('ip link set dev ' + iface + ' up');
	NM.claimed[iface] = true;
	NM.ifindex[iface] = ifindex_of(iface);
}
// The interface down (its carrier lost), the device still claimed.
function nm_down(iface) {
	delete NM.up[iface];
	hotplug('ifdown', iface);
}
// Released: the link down, IPv6 as it was found. A device that is gone has
// nothing to release.
function nm_release(iface) {
	if (stat('/sys/class/net/' + iface) != null && ifindex_of(iface) == NM.ifindex[iface]) {
		q('ip link set dev ' + iface + ' down');
		if (NM.orig_v6[iface] != null && NM.orig_v6[iface] != '')
			writefile(v6_file(iface), NM.orig_v6[iface]);
	}
	delete NM.claimed[iface];
	delete NM.ifindex[iface];
	if (NM.up[iface])
		nm_down(iface);
}
function nm_try_up(c, iface) {
	if (NM.up[iface] || !NM.asked[iface] || !KNOWN[c.get('network', iface, 'proto')])
		return;
	let dev = dev_of(c, iface);
	if (dev == null || dev != iface || !NM.devs[dev] || stat('/sys/class/net/' + dev) == null)
		return;
	if (!NM.claimed[iface])
		nm_claim(c, iface);
	if (carrier(dev)) {
		NM.up[iface] = true;
		hotplug('ifup', iface);
	}
}
// Devices that appeared, went away or were replaced, carriers gained or
// lost (netlink, here read).
function netifd_events() {
	let c = cursor();
	for (let iface in keys(NM.claimed))
		if (stat('/sys/class/net/' + iface) == null || ifindex_of(iface) != NM.ifindex[iface])
			nm_release(iface);
		else if (NM.up[iface] && !carrier(iface))
			nm_down(iface);
	for (let iface in own_ifaces(c))
		nm_try_up(c, iface);
	write_dump();
}
function netifd_reload() {
	for (let r in NM.rules)
		q('ip ' + r[0] + ' rule del ' + r[1]);
	for (let r in NM.routes)
		q('ip ' + r[0] + ' route del ' + r[1]);
	NM.rules = [];
	NM.routes = [];
	let c = cursor();
	for (let t in [ 'rule', 'rule6' ])
		c.foreach('network', t, function(s) {
			if (s[RT.MARK] != '1')
				return;
			let spec = '';
			if (s['in'] != null)
				spec += ' iif ' + dev_of(c, s['in']);
			if (s.src != null)
				spec += ' from ' + s.src;
			if (s.priority != null)
				spec += ' priority ' + s.priority;
			if (s.lookup != null)
				spec += ' lookup ' + table_id(s.lookup);
			else if (s.action != null)
				spec += ' ' + s.action;
			push(NM.rules, [ (t == 'rule') ? '-4' : '-6', spec ]);
		});
	for (let t in [ 'route', 'route6' ])
		c.foreach('network', t, function(s) {
			if (s[RT.MARK] != '1' || s.burrow_role != 'floor')
				return;
			push(NM.routes, [ (t == 'route') ? '-4' : '-6', sprintf('%s default table %s metric %s', s.type,
				table_id(s.table), s.metric) ]);
		});
	for (let r in NM.rules)
		q('ip ' + r[0] + ' rule add ' + r[1]);
	for (let r in NM.routes)
		q('ip ' + r[0] + ' route add ' + r[1]);
	// The interfaces: gone, changed, new.
	let named = {};
	let now = own_ifaces(c);
	for (let iface in keys(NM.conf))
		if (index(now, iface) < 0) {
			if (NM.claimed[iface])
				nm_release(iface);
			delete NM.conf[iface];
			delete NM.asked[iface];
		}
	for (let iface in now) {
		let conf = sprintf('%J', c.get_all('network', iface));
		let dev = dev_of(c, iface);
		if (dev != null) {
			named[dev] = true;
			if (!NM.devs[dev]) {
				NM.devs[dev] = true;
				if (stat('/sys/class/net/' + dev) != null)
					nm_clear(dev);
			}
		}
		if (NM.conf[iface] == null)
			NM.asked[iface] = (c.get('network', iface, 'auto') != '0');
		else if (NM.conf[iface] != conf && NM.claimed[iface])
			nm_release(iface);
		NM.conf[iface] = conf;
	}
	for (let dev in keys(NM.devs))
		if (!named[dev])
			delete NM.devs[dev];
	for (let iface in now)
		nm_try_up(c, iface);
	write_dump();
}
// A restart of netifd (by hand: /etc/init.d/network restart), which
// nothing here asks for. Its start flushes every policy rule.
function netifd_restart() {
	NM.restarts++;
	for (let iface in keys(NM.claimed))
		nm_release(iface);
	for (let f in [ '-4', '-6' ]) {
		q('ip ' + f + ' rule flush');
		q('ip ' + f + ' rule add priority 32766 lookup main');
	}
	q('ip -4 rule add priority 32767 lookup default');
	NM.rules = [];
	NM.routes = [];
	NM.devs = {};
	NM.conf = {};
	NM.asked = {};
	netifd_reload();
}
// `ifup` as OpenWrt's /sbin/ifup runs it: a reload, then the interface
// down and up.
function netifd_ifup(iface) {
	netifd_reload();
	push(at_ifup, { iface: iface, guarded: guarded_in_kernel(), rules: steer_in_kernel(), engines: engine_pids() });
	if (NM.claimed[iface])
		nm_release(iface);
	NM.asked[iface] = true;
	nm_try_up(cursor(), iface);
	write_dump();
	return true;
}
function netifd_ifdown(iface) {
	NM.asked[iface] = false;
	if (NM.claimed[iface])
		nm_release(iface);
	write_dump();
	return true;
}
// A claimed device with no carrier while an engine runs: the engine is
// still attaching (it runs on its own, as under procd).
function attaching() {
	if (!length(engine_pids()))
		return false;
	for (let iface in keys(NM.claimed))
		if (!NM.up[iface] && !carrier(iface))
			return true;
	return false;
}
// A reload some module asked of netifd through ubus (the stub records it),
// the events since, then what the hook's detached publications did.
function settle_asked() {
	if (stat(E2E + '/reload-asked') != null) {
		sh('rm -f ' + E2E + '/reload-asked');
		netifd_reload();
	}
	netifd_events();
	for (let i = 0; i < 20 && attaching(); i++) {
		sleep(100);
		netifd_events();
	}
	for (let i = 0; i < 5 && NM.pub_owed; i++) {
		NM.pub_owed = false;
		push(NM.pubs, PUBM.publish('update'));
		netifd_events();
	}
}
// A method of rpcd, called as the page calls it.
function rpc(method, args) {
	let r = RPC[method].call({ args: args || {} });
	settle_asked();
	return r;
}
P.io.settle_network = function() {
	netifd_reload();
	return true;
};
P.io.ifup = netifd_ifup;
P.io.ifdown = netifd_ifdown;
write_dump();

function tick() {
	for (let j in RC.tick_jobs(cursor())) {
		let r = j.run();
		if (j.done)
			j.done(r);
	}
	settle_asked();
}
function gw(iface) {
	let sec = TUN.section(cursor(), iface);
	return sec ? cursor().get('network', sec, 'burrow_gateway') : null;
}

// ── a network the admission refuses ─────────────────────────────────────
{
	let r = rpc('create_instance', { instance: 'wanx', account: 'acc1' });
	let c = cursor();
	c.set('burrow', 'wanx', 'source_network', [ 'wan' ]);
	c.set('burrow', 'wanx', 'routing_table', 'pv_wanx');
	c.set('burrow', 'wanx', 'routing_mode', 'steered');
	c.set('burrow', 'wanx', 'vpn_dns', 'plain');
	c.commit('burrow');
	r = rpc('apply', { instance: 'wanx' });
	ok('a draft claiming the WAN: Connect is refused by the admission, and says why',
		r.state == 'failure' && index(r.error || '', 'claim refused: wan') == 0, r);
	ok('nothing of it reached the kernel: no table, no rule, no TUN', !table_loaded() &&
		index(sh('ip -4 rule show'), 'pv_wanx') < 0 && !tun_exists(cursor().get('burrow', 'wanx', 'interface')));
	ok('the WAN still reaches its default route', index(sh('ip -4 route show default'), 'dev eth1') >= 0);
	rpc('delete_instance', { instance: 'wanx' });
}

// ── draft → Connect ─────────────────────────────────────────────────────
let iface = null;
{
	let r = rpc('create_instance', { instance: 'main', account: 'acc1' });
	ok('a new instance on the process account is a draft', r.ok === true && r.draft === true, r);
	iface = cursor().get('burrow', 'main', 'interface');
	let c = cursor();
	c.set('burrow', 'main', 'source_network', [ 'guest' ]);
	c.set('burrow', 'main', 'routing_table', 'pv_main');
	c.set('burrow', 'main', 'routing_mode', 'steered');
	c.set('burrow', 'main', 'vpn_dns', 'plain');
	c.commit('burrow');
	ok('a draft has nothing in the kernel', !table_loaded() && !tun_exists(iface));
	ok('before Connect the guest reaches nothing through the router', !guest_ping('198.51.100.7'));
	// The engine is not installed: the TUN comes up, no engine ever runs on
	// it. Disable deletes it all the same (it is the core's, made for the
	// engine user), and the guards go with it.
	const BIN = '/opt/trusttunnel_client/trusttunnel_client';
	q('mv ' + BIN + ' ' + BIN + '.away');
	r = rpc('apply', { instance: 'main' });
	ok('no engine installed: Connect fails, says so, and its TUN is up with no engine', r.state == 'failure' &&
		index(r.error || '', 'is not installed') >= 0 && tun_exists(iface) && !length(engine_pids()), r);
	r = rpc('disconnect', { instance: 'main' });
	ok('Disable of it deletes the TUN no engine ran on, and gives the guards back', r.ok === true && !tun_exists(iface) &&
		!steer_in_kernel() && !guarded_in_kernel(), [ r, tun_exists(iface) ]);
	q('mv ' + BIN + '.away ' + BIN);
	at_ifup = [];
	r = rpc('apply', { instance: 'main' });
	ok('Connect succeeds', r.state == 'success', r);
	ok('when the TUN first came up, the guest was already guarded in the kernel and steered',
		length(at_ifup) > 0 && at_ifup[0].guarded && at_ifup[0].rules, at_ifup);
	ok('the TUN is the engine user\'s', tun_exists(iface) &&
		trim(readfile('/sys/class/net/' + iface + '/owner') || '') == '427');
	let pids = engine_pids();
	ok('the engine runs, as the engine user', length(pids) == 1 && uid_of_pid(pids[0]) == 427, pids);
	ok('connected: the guest\'s traffic goes through the tunnel and back', guest_ping('198.51.100.7'));
	ok('no resolvers on the process tunnel\'s interface', cursor().get('network', iface, 'dns') == null);
	ok('the floor of its table is in the kernel', index(sh('ip -4 route show table pv_main'), 'blackhole default') >= 0,
		sh('ip -4 route show table pv_main'));
	// The router's own probe, under the strict reverse-path filter: the
	// replies come in on the TUN, which only the rule of its address into
	// its table (ip4table) makes the way back to their source.
	writefile('/proc/sys/net/ipv4/conf/all/rp_filter', '1');
	let pr = require('burrow.probe').once(iface, require('burrow.probe').io.mono_ms() + 4000, [ '198.51.100.9' ]);
	writefile('/proc/sys/net/ipv4/conf/all/rp_filter', '2');
	ok('the router\'s own probe through the TUN is answered under strict rp_filter', pr.ok === true, pr);
	// The daemon's tick keeps it.
	tick();
	ok('the daemon\'s tick keeps it connected, the same engine', guest_ping('198.51.100.7') &&
		sprintf('%J', engine_pids()) == sprintf('%J', pids), [ engine_pids(), pids ]);
}

// ── installed into a netifd that was already running ────────────────────
// netifd knows only its own protocols here and was never restarted; the
// interface is one of those, and everything of the tunnel on the TUN is the
// core's.
function tun_l3(dev, table) {
	let a = sh('ip -4 addr show dev ' + dev);
	return { addr: match(a, /inet ([0-9.]+)\/32/) ? match(a, /inet ([0-9.]+)\/32/)[1] : null,
		route: index(sh('ip -4 route show table ' + table), 'default dev ' + dev) >= 0,
		rule: index(sh('ip -4 rule show'), 'lookup ' + table + ' proto 211') >= 0 ||
			index(sh('ip -4 rule show'), 'lookup ' + table_id(table) + ' proto 211') >= 0,
		v6_off: trim(readfile(v6_file(dev)) || '') == '1',
		up: index(sh('ip link show dev ' + dev), ',UP') >= 0,
		mtu: match(sh('ip link show dev ' + dev), / mtu ([0-9]+)/) };
}
{
	let c = cursor();
	let l3 = tun_l3(iface, 'pv_main');
	ok('connected on a netifd that was running before the install: never restarted, nothing asked to restart it',
		NM.restarts == 0 && index(readfile(E2E + '/ubus.log') || '', 'restart') < 0, NM.restarts);
	ok('its interface is proto none on the TUN, a protocol netifd has built in, marked as a process tunnel\'s',
		c.get('network', iface, 'proto') == 'none' && c.get('network', iface, 'device') == iface &&
		c.get('network', iface, 'burrow_tunnel') == 'process' && NM.up[iface] === true, c.get_all('network', iface));
	ok('the core put its address, the rule from it into its table and the default route there; IPv6 is off on it',
		l3.addr == first_v4(c, iface) && l3.rule && l3.route && l3.v6_off && l3.up, l3);
	ok('no IPv6 address on the TUN', index(sh('ip -6 addr show dev ' + iface), 'inet6') < 0, sh('ip -6 addr show dev ' + iface));
}

// ── an interface an older build wrote ───────────────────────────────────
// `proto burrowtun` is a protocol this netifd does not know: the interface
// never comes up, which is why an install needed a restart of netifd
// before. Nothing leaves through the TUN meanwhile; Connect writes it again
// as proto none, and it comes up without a restart.
{
	let c = cursor();
	c.set('network', iface, 'proto', 'burrowtun');
	for (let o in [ 'device', 'burrow_tunnel', 'ipv6' ])
		c.delete('network', iface, o);
	c.commit('network');
	netifd_reload();
	ok('the protocol of an older build: the interface does not come up on this netifd', NM.up[iface] !== true, NM.up);
	ok('and the guest is not sent anywhere meanwhile', !guest_ping('198.51.100.7') &&
		index(sh('ip -4 route show table pv_main'), 'default dev ' + iface) < 0, sh('ip -4 route show table pv_main'));
	NM.hotplug = [];
	let r = rpc('apply', { instance: 'main' });
	c = cursor();
	let seen = { up: NM.up[iface], restarts: NM.restarts, ping: guest_ping('198.51.100.7'), l3: tun_l3(iface, 'pv_main'),
		hotplug: NM.hotplug, engines: engine_pids() };
	ok('Connect writes it again as proto none and it is connected, with no restart of netifd', r.state == 'success' &&
		c.get('network', iface, 'proto') == 'none' && seen.up === true && seen.restarts == 0 && seen.ping,
		[ r, seen ]);
}

// ── netifd takes the TUN over ───────────────────────────────────────────
// A restart of netifd (by hand): its start flushes the policy rules and
// clears the TUN it makes its object for (link down, address and routes
// gone, IPv6 on). The interface's hotplug event has the core put it all
// back at once: no tick needed, the same engine.
{
	let pids = engine_pids();
	NM.hotplug = [];
	NM.cleared = [];
	netifd_restart();
	let l3 = tun_l3(iface, 'pv_main');
	ok('netifd cleared the TUN when it took it over', index(NM.cleared, iface) >= 0, NM.cleared);
	ok('its ifup event had the core put the address, the rule and the route back; IPv6 off again by netifd',
		l3.addr != null && l3.rule && l3.route && l3.v6_off && l3.up &&
		length(filter(NM.hotplug, (h) => h[0] == 'ensure' && h[1] == iface && h[2].ok === true)) >= 1,
		[ l3, NM.hotplug ]);
	ok('connected again at once, the same engine', guest_ping('198.51.100.7') &&
		sprintf('%J', engine_pids()) == sprintf('%J', pids), [ engine_pids(), pids ]);
	NM.restarts = 0;
}

// ── a TUN replaced by someone else's device ─────────────────────────────
// Deleted, and a device of the same name made that is not the engine
// user's TUN. netifd adopts it and brings the interface up on it, as netifd
// does; the core puts nothing on it, so the instance's table holds only its
// floor and the guest's traffic does not leave through that device. The
// reconcile stops the engine; once the device is gone the core makes its
// TUN again and the tunnel comes back.
{
	q('ip link del dev ' + iface);
	q('ip tuntap add dev ' + iface + ' mode tun user 0');
	q('ip link set dev ' + iface + ' up');
	netifd_events();
	// What was sent into the device, delivered or dropped (nothing reads
	// someone else's TUN here, so the kernel drops what it is given).
	let tx = function() {
		let n = 0;
		for (let f in [ 'tx_packets', 'tx_dropped' ]) {
			let m = match(readfile('/sys/class/net/' + iface + '/statistics/' + f) || '', /([0-9]+)/);
			if (!m)
				return -1;
			n += int(m[1]);
		}
		return n;
	};
	// Where the kernel sends the guest's packet now.
	let guest_route = () => sh('ip -4 route get 198.51.100.7 from 192.168.2.2 iif br-guest');
	let before = tx();
	let l3 = tun_l3(iface, 'pv_main');
	ok('someone else\'s device by that name, which no process holds: netifd claims it, the interface stays down ' +
		'(no carrier), and the core puts nothing on it', NM.claimed[iface] === true && NM.up[iface] !== true &&
		l3.addr == null && !l3.route, [ l3, NM.up, NM.claimed ]);
	// What the hook's ensure answers for it, were the interface to come up
	// on it (a process of root's holding it).
	let fe = TUNC.ensure_iface(iface, () => cursor(), 0);
	ok('and the hook\'s ensure on it refuses it as foreign, nothing put', fe.ok === false && fe.code == 'FOREIGN_DEVICE' &&
		tun_l3(iface, 'pv_main').addr == null, fe);
	ok('and the guest\'s traffic does not leave through it: only the floor of its table',
		!guest_ping('198.51.100.7') && tx() == before && index(guest_route(), 'dev ' + iface) < 0 &&
		index(sh('ip -4 route show table pv_main'), 'blackhole default') >= 0,
		[ before, tx(), guest_route(), sh('ip -4 route show table pv_main') ]);
	tick();
	ok('the reconcile stops the engine: not ready to attach', !length(engine_pids()) &&
		index(json(readfile(TD + '/' + iface + '/intent.json') || '{}').reason || '', 'not ready to attach') == 0,
		[ engine_pids(), readfile(TD + '/' + iface + '/intent.json') ]);
	ok('nothing put on the foreign device by the reconcile either', tun_l3(iface, 'pv_main').addr == null &&
		!tun_l3(iface, 'pv_main').route && tx() == before);
	q('ip link del dev ' + iface);
	for (let i = 0; i < 20 && !(length(engine_pids()) == 1 && guest_ping('198.51.100.7')); i++)
		tick();
	ok('once it is gone the core makes its TUN again, the engine runs on it, the guest is connected',
		tun_exists(iface) && trim(readfile('/sys/class/net/' + iface + '/owner') || '') == '427' &&
		length(engine_pids()) == 1 && guest_ping('198.51.100.7'), [ engine_pids(), tun_l3(iface, 'pv_main') ]);
}

// ── rotate ──────────────────────────────────────────────────────────────
// The far side of the tunnel stops answering, or answers again.
const SILENT = '/tmp/tunecho-silent';
function silent(on) {
	if (on)
		writefile(SILENT, '');
	else
		q('rm -f ' + SILENT);
}
// One server per attempt, so a tunnel that does not answer fails at once.
function one_candidate(on) {
	let c = cursor();
	if (on)
		c.set('burrow', 'main', 'max_retries', '1');
	else
		c.delete('burrow', 'main', 'max_retries');
	c.commit('burrow');
}
{
	let was = gw(iface);
	let before = engine_pids();
	at_ifup = [];
	let r = rpc('rotate_now', { instance: 'main' });
	ok('rotate moves it to another server', r.ok === true && gw(iface) != was && gw(iface) != null, [ r, was ]);
	let now = engine_pids();
	ok('a new engine runs for the new server', length(now) == 1 && now[0] != before[0], [ before, now ]);
	ok('rotation confirms the old engine stop before ifup', length(at_ifup) > 0 && length(at_ifup[0].engines) == 0,
		{ before: before, at_ifup: at_ifup, after: now });
	ok('and the guest is connected through it', guest_ping('198.51.100.7'));
	// A server whose tunnel does not answer: the rotation fails and the one
	// before is put back, its engine started again.
	was = gw(iface);
	one_candidate(true);
	silent(true);
	r = rpc('rotate_now', { instance: 'main' });
	silent(false);
	ok('a tunnel that does not answer: rotate fails, says so, and puts the server before back',
		r.ok !== true && index(r.error || '', 'no answer through the tunnel') >= 0 && gw(iface) == was &&
		length(engine_pids()) == 1, [ r, gw(iface), was ]);
	ok('and the guest is connected through it again', guest_ping('198.51.100.7'));
	one_candidate(false);
}

// ── a publication state that cannot be read, netifd silent ──────────────
// Connected and guarded. The publication's state cannot be read and, for
// one publication, netifd does not answer its dump: the repair stops the
// engine and rebuilds the state, and the guest stays guarded from the table
// in the kernel it replaces, so DNS the guest sends to the router itself
// does not reach the router's input (a counter at the input hook, after the
// guards). Connect brings it back.
{
	const PUBP = require('burrow.publish');
	q('nft add table inet e2e_input');
	q("nft 'add chain inet e2e_input in { type filter hook input priority 100; policy accept; }'");
	q('nft add rule inet e2e_input in iifname br-guest udp dport 53 counter');
	writefile(E2E + '/dns.py', "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n" +
		"for i in range(3):\n    s.sendto(b'x', ('192.168.2.1', 53))\n");
	let guest_dns = function() {
		q(sprintf('nsenter -t %s -n -- python3 %s/dns.py', GUEST, E2E));
		let m = match(sh('nft list table inet e2e_input'), /packets ([0-9]+)/);
		return m ? int(m[1]) : null;
	};
	let before = { guarded: guarded_in_kernel(), dns: guest_dns() };
	writefile(TD + '/pubstate.json', '{');
	q('mv ' + E2E + '/dump.json ' + E2E + '/dump.json.away');
	let r = PUBP.publish('update');
	let after = { result: r, table: table_loaded(), guarded: guarded_in_kernel(), dns: guest_dns(),
		engines: length(engine_pids()), set_aside: stat(TD + '/pubstate.json.bad') != null };
	q('mv ' + E2E + '/dump.json.away ' + E2E + '/dump.json');
	q('nft delete table inet e2e_input');
	ok('connected: the guest is guarded, and its DNS to the router itself does not reach the router\'s input',
		before.guarded && before.dns == 0, before);
	ok('a publication over a state that cannot be read while netifd is silent: the state is set aside and rebuilt, ' +
		'the engine stopped, and the guest stays guarded: its DNS still does not reach the router\'s input',
		after.set_aside && after.engines == 0 && after.table && after.guarded && after.dns == 0, after);
	q('rm -f ' + TD + '/pubstate.json.bad');
	r = rpc('apply', { instance: 'main' });
	ok('Connect brings it back: one engine, the guest connected', r.state == 'success' && length(engine_pids()) == 1 &&
		guest_ping('198.51.100.7'), r);
}

// ── Disable ─────────────────────────────────────────────────────────────
{
	let pids = engine_pids();
	let r = rpc('disconnect', { instance: 'main' });
	ok('Disable succeeds', r.ok === true, r);
	ok('the engine is stopped', !length(engine_pids()) && (!length(pids) || stat('/proc/' + pids[0]) == null ||
		index(readfile('/proc/' + pids[0] + '/stat') || '', ') Z ') >= 0), pids);
	ok('the TUN is deleted', !tun_exists(iface));
	ok('and the rule the core made for its address with it', index(sh('ip -4 rule show'), 'proto 211') < 0,
		sh('ip -4 rule show'));
	ok('its guards are given back: no steering rule, no floor', !steer_in_kernel() &&
		index(sh('ip -4 route show table pv_main'), 'blackhole') < 0);
	ok('nothing of it is published: the guest is no longer claimed', !guarded_in_kernel());
	ok('the guest is not sent into a tunnel that is gone', !guest_ping('198.51.100.7'));
	tick();
	ok('the tick starts nothing for a disabled instance', !length(engine_pids()) && !tun_exists(iface));
}

// ── Connect again, then Delete ──────────────────────────────────────────
{
	// A tunnel that does not answer: Connect fails.
	one_candidate(true);
	silent(true);
	let r = rpc('apply', { instance: 'main' });
	silent(false);
	one_candidate(false);
	ok('a tunnel that does not answer: Connect fails and says so', r.state == 'failure' &&
		index(r.error || '', 'no answer through the tunnel') >= 0, r);
	r = rpc('apply', { instance: 'main' });
	ok('Connect again after Disable', r.state == 'success' && guest_ping('198.51.100.7'), r);
	r = rpc('delete_instance', { instance: 'main' });
	ok('Delete succeeds', r.ok === true, r);
	ok('the engine is stopped and the TUN deleted', !length(engine_pids()) && !tun_exists(iface));
	ok('no rule, no floor, no claim of it left', !steer_in_kernel() && !guarded_in_kernel() &&
		index(sh('ip -4 route show table pv_main'), 'blackhole') < 0);
	ok('its configuration is gone: the instance, its interface, its tunnel',
		cursor().get('burrow', 'main') == null && cursor().get('network', iface) == null &&
		TUN.section(cursor(), iface) == null);
	ok('no file of it in the run directory', stat(TD + '/' + iface) == null ||
		!length(filter(lsdir(TD + '/' + iface) || [], (f) => match(f, /^engine-/))), lsdir(TD + '/' + iface));
}

// ── the package's removal ───────────────────────────────────────────────
{
	let r = rpc('create_instance', { instance: 'last', account: 'acc1' });
	let li = cursor().get('burrow', 'last', 'interface');
	let c = cursor();
	c.set('burrow', 'last', 'source_network', [ 'guest' ]);
	c.set('burrow', 'last', 'routing_table', 'pv_last');
	c.set('burrow', 'last', 'routing_mode', 'steered');
	c.set('burrow', 'last', 'vpn_dns', 'plain');
	c.commit('burrow');
	r = rpc('apply', { instance: 'last' });
	ok('one more connected, for the removal', r.state == 'success' && guest_ping('198.51.100.7'), r);
	// What burrow-uplink --uninstall does: the removal hold set, the daemon
	// quiesced, the process tunnels first, then the rest of the package's
	// configuration.
	COM.hold_for_uninstall();
	NM.pubs = [];
	let pu = P.uninstall(cursor());
	ok('the removal of the process tunnels succeeds', pu.ok === true, pu);
	// The engine let go of the TUN: netifd's ifdown event, and the hook's
	// publication behind the removal's (its lock). Under the hold it
	// publishes the removal's: nothing is claimed again, no table loaded.
	settle_asked();
	ok('the engine gone, netifd sent ifdown, and the hook\'s publication ran',
		!length(engine_pids()) && length(filter(NM.hotplug, (h) => h[0] == 'ifdown' && h[1] == li)) >= 1 &&
		length(NM.pubs) >= 1, [ NM.hotplug, NM.pubs ]);
	ok('the hook\'s publication during the removal loads no guard table', !table_loaded(),
		[ NM.pubs, sh('nft list table inet burrow') ]);
	// Until the configuration is taken back, the guest's steering rule
	// still sends it into the instance's table, where only the floor is:
	// nothing of it reaches the WAN. Counted exactly: the guest's own
	// packets leaving by eth1, after every filter (the interface's tx
	// counter also moves with the router's own IPv6 router solicitations,
	// which the kernel keeps sending on eth1 with a growing interval).
	// Nothing runs on its own between the steps here: the engine is gone,
	// the netifd model and the hook's publication run only when settled.
	let w = sh('nft add table inet e2ewatch && nft add chain inet e2ewatch post ' +
		"'{ type filter hook postrouting priority 300; policy accept; }' && " +
		"nft add rule inet e2ewatch post iifname br-guest oifname eth1 counter && echo watched");
	let guest_wan = function() {
		let m = match(sh('nft list chain inet e2ewatch post'), /counter packets ([0-9]+)/);
		return m ? int(m[1]) : -1;
	};
	let gw0 = guest_wan();
	let pings = [ guest_ping('198.51.100.7'), guest_ping('198.51.100.7') ];
	let gw1 = guest_wan();
	ok('between the engine\'s stop and the configuration taken back the guest reaches nothing, nothing of it on the WAN',
		index(w, 'watched') >= 0 && gw0 == 0 && !pings[0] && !pings[1] && gw1 == 0,
		[ w, gw0, gw1, pings, sh('ip -4 rule show'), sh('ip -4 route show table pv_last') ]);
	let au = require('burrow.apply').uninstall(cursor());
	settle_asked();
	netifd_reload();
	settle_asked();
	ok('and the package\'s configuration is taken back', au.ok === true, au);
	let ul = P.uninstall_last();
	ok('the removal\'s last step, one more publication, goes through', ul.ok === true, ul);
	ok('the removal leaves no engine, no TUN', !length(engine_pids()) && !tun_exists(li));
	ok('no guard table, after every event of the removal', !table_loaded(), sh('nft list tables'));
	// What burrow-uplink does last: the end recorded on the mark. Then its
	// process is gone (the mark names another boot here) while the package's
	// files and /etc/config/burrow are still there: an interface event's
	// publication and a boot's load nothing.
	let ended = COM.end_removal();
	let mk = json(readfile(COM.UNINSTALL_MARK));
	writefile(COM.UNINSTALL_MARK, sprintf('%J\n', { ...mk, owner: { ...mk.owner, boot_id: 'an-earlier-boot' } }));
	let after = [ PUBM.publish('update'), PUBM.publish('boot') ];
	ok('after the removal ended well, its process gone: an update and a boot load no guard table',
		ended && COM.removal_state() == 'ended' && !table_loaded() &&
		!length(filter(after, (p) => p.ok !== true || p.mode != 'uninstall')), [ after, sh('nft list tables') ]);
	let rules = sh('ip -4 rule show') + sh('ip -6 rule show');
	ok('no rule of the package', index(rules, 'br-guest') < 0 && index(rules, 'pv_') < 0, rules);
	ok('no route of the package', index(sh('ip -4 route show table all'), 'pv_') < 0 &&
		index(sh('ip -4 route show table all'), 'blackhole') < 0, sh('ip -4 route show table all'));
	let left = [];
	for (let t in [ 'network', 'firewall', 'dhcp' ])
		cursor().foreach(t, null, function(s) {
			if (s[RT.MARK] == '1' || s['.type'] == 'burrowtun_' + li || index(s['.name'], li) == 0)
				push(left, t + '.' + s['.name']);
		});
	ok('nothing of the package in the configuration', !length(left), left);
	// What the engines ran on (their configurations, the credentials in
	// them) is gone; the core's own state files in the run directory (a
	// tmpfs) are the package's removal's to delete, after this.
	let files = filter(split(trim(sh('find ' + TD + ' -type f 2>/dev/null')), '\n'), (f) => f != '');
	ok('no engine configuration left in the run directory, nothing secret',
		!length(filter(files, (f) => match(f, /\/engine-[^\/]*$/))) &&
		index(sh('grep -rl pw-e2e-31c7a0 ' + TD + ' 2>/dev/null'), TD) < 0, files);
	printf('       (left in the run directory: %s)\n', join(' ', map(files, (f) => replace(f, TD + '/', ''))));
	ok('the WAN still reaches its default route', index(sh('ip -4 route show default'), 'dev eth1') >= 0);
	// The counter above sees a leak: with the package gone the guest goes
	// by main to the WAN (the dummy answers nothing), and it is counted.
	guest_ping('198.51.100.7');
	ok('once the package is gone the guest is back on the WAN, and the counter of the window above sees it',
		guest_wan() >= 1, [ guest_wan(), sh('nft list chain inet e2ewatch post') ]);
	sh('nft delete table inet e2ewatch');
	sh('rm -f ' + COM.UNINSTALL_MARK);
}

printf('\n%d passed, %d failed\n', passes, fails);
if (fails) {
	printf('FAILURES: %d\n', fails);
	exit(1);
}
print('ALL PROCESS TUNNEL E2E TESTS PASSED\n');
exit(0);
