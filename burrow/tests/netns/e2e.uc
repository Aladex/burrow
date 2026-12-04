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
// What it put in the kernel from the configuration (policy rules, routes)
// and which interfaces are up; each reload takes back what the last one
// put and puts what the configuration says now, as netifd's reload does
// for its own.
let NM = { rules: [], routes: [], up: {} };
function dev_of(c, net) {
	return c.get('network', net, 'device');
}
function first_v4(c, iface) {
	let a = c.get('network', iface, 'addresses');
	a = (type(a) == 'array') ? a[0] : a;
	return (type(a) == 'string') ? replace(a, /\/32$/, '') : null;
}
function far_end(c, iface) {
	let sec = TUN.section(c, iface);
	return sec ? c.get_all('network', sec) : null;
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
	for (let iface in keys(NM.up)) {
		let v4 = first_v4(c, iface);
		push(ifs, { interface: iface, up: true, proto: 'burrowtun', l3_device: iface, device: iface,
			'ipv4-address': v4 ? [ { address: v4, mask: 32 } ] : [] });
	}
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
	// An interface that is up: its address's rule into its table
	// (ip4table) and the default route the far end asks for.
	for (let iface in keys(NM.up)) {
		let v4 = first_v4(c, iface);
		let table = table_id(c.get('network', iface, 'ip4table'));
		let fe = far_end(c, iface);
		if (v4 && table)
			push(NM.rules, [ '-4', sprintf(' from %s/32 priority 10000 lookup %s', v4, table) ]);
		if (fe && fe.route_allowed_ips == '1')
			push(NM.routes, [ '-4', sprintf('default dev %s table %s', iface, table || 'main') ]);
	}
	for (let r in NM.rules)
		q('ip ' + r[0] + ' rule add ' + r[1]);
	for (let r in NM.routes)
		q('ip ' + r[0] + ' route add ' + r[1]);
	write_dump();
}
// The steps of the burrowtun protocol handler, with the real ip.
let at_ifup = [];
function netifd_ifup(iface) {
	let c = cursor();
	push(at_ifup, { iface: iface, guarded: guarded_in_kernel(), rules: steer_in_kernel(), engines: engine_pids() });
	if (c.get('network', iface, 'proto') != 'burrowtun' || c.get('network', iface, 'auto') == '0')
		return true;
	if (stat('/sys/class/net/' + iface) == null) {
		if (!q('ip tuntap add dev ' + iface + ' mode tun user burrowtun'))
			return false;
	} else if (trim(readfile('/sys/class/net/' + iface + '/owner') || '') != '427') {
		return false;
	}
	writefile('/proc/sys/net/ipv6/conf/' + iface + '/disable_ipv6', '1');
	let mtu = c.get('network', iface, 'mtu');
	if (mtu != null)
		q('ip link set dev ' + iface + ' mtu ' + mtu);
	q('ip link set dev ' + iface + ' up');
	let v4 = first_v4(c, iface);
	if (v4 == null || far_end(c, iface) == null)
		return false;
	q('ip addr replace ' + v4 + '/32 dev ' + iface);
	NM.up[iface] = true;
	netifd_reload();
	return true;
}
function netifd_ifdown(iface) {
	delete NM.up[iface];
	q('ip addr flush dev ' + iface);
	netifd_reload();
	return true;
}
// A reload some module asked of netifd through ubus (the stub records it).
function settle_asked() {
	if (stat(E2E + '/reload-asked') != null) {
		sh('rm -f ' + E2E + '/reload-asked');
		netifd_reload();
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
	// What burrow-uplink --uninstall does after it quiesced the daemon: the
	// process tunnels first, then the rest of the package's configuration.
	let pu = P.uninstall(cursor());
	ok('the removal of the process tunnels succeeds', pu.ok === true, pu);
	let au = require('burrow.apply').uninstall(cursor());
	settle_asked();
	netifd_reload();
	ok('and the package\'s configuration is taken back', au.ok === true, au);
	ok('the removal leaves no engine, no TUN', !length(engine_pids()) && !tun_exists(li));
	ok('no guard table', !table_loaded(), sh('nft list tables'));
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
}

printf('\n%d passed, %d failed\n', passes, fails);
if (fails) {
	printf('FAILURES: %d\n', fails);
	exit(1);
}
print('ALL PROCESS TUNNEL E2E TESTS PASSED\n');
exit(0);
