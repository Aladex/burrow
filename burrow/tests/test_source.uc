#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What may leave a WireGuard tunnel (burrow.source): which tunnels are guarded
// and with which addresses, when the table is loaded, and how a flow from
// before the tunnel begins anew. That the rules do in a kernel what they say is
// measured by tests/netns/source.sh; that they are loaded before an ifup, by
// tests/test_relay.uc (R23).
//
// Run: part of tests/run.sh.

'use strict';

import { readfile, writefile, unlink, lstat, popen, chmod, mkdir } from 'fs';
import { cursor } from 'uci';

const _common = require('burrow.common');
const S = require('burrow.source');
const N = loadfile(replace(sourcepath(), /\/[^\/]+$/, '') + '/helpers/source-nft.uc')();

// A child that only writes one address where the kernel would take it.
if (getenv('PVT_SOURCE_CHILD') == '1')
	exit(S.io.forget('198.51.100.7') ? 0 : 1);
// One that is at the flows of an interface, until it is told to go on.
if (getenv('PVT_SOURCE_CHILD') == 'worker') {
	S.io.nft = (args) => N.nft(args);
	S.io.sleep = function() {
		if (lstat(_common.RUN_DIR + '/source-go') == null)
			writefile(_common.RUN_DIR + '/source-at', '');
		for (let i = 0; i < 200 && lstat(_common.RUN_DIR + '/source-go') == null; i++)
			sleep(50);
		S.io.sleep = function() { print('.'); };
	};
	S.settle();
	exit(0);
}
// The readers, with `ip` and `nft` from PATH.
if (getenv('PVT_SOURCE_CHILD') == 'read') {
	let said = null, t = clock(true)[0];
	try { said = S.io.addresses('pv_a'); } catch (e) { said = 'unreadable'; }
	printf('%J\n', [ said, S.io.nft([ 'list' ]).code == 0, clock(true)[0] - t < 9 ]);
	exit(0);
}

let fails = 0;
function eq(l, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	if (g == w) {
		printf('ok   %s\n', l);
	} else {
		fails++;
		printf('FAIL %s (got %s, want %s)\n', l, g, w);
	}
}
function ok(l, c, extra) { eq(l + (c ? '' : ': ' + extra), !!c, true); }

let LOG = [];
_common.log = (m) => push(LOG, m);
S.io.sleep = () => null;
let OPEN = {};
S.io.open = (uci, name) => OPEN[name] === true;

// One instance `a` on pv_a, in a zone as burrow makes it.
function config(zone, more, addresses) {
	global.MOCK_UCI = {
		burrow: { a: { '.type': 'instance', '.name': 'a', account: 'x', interface: 'pv_a', enabled: '1' } },
		network: {
			pv_a: { '.type': 'interface', '.name': 'pv_a', proto: 'wireguard', vpn_type: 'burrow',
				addresses: addresses || [ '10.2.0.2/32', '2a07:b944::2:2/128' ] },
			wan: { '.type': 'interface', '.name': 'wan', proto: 'dhcp' }
		},
		firewall: { z: { '.type': 'zone', '.name': 'z', name: 'pv_a', network: [ 'pv_a' ], masq: '1', masq6: '1', ...(zone || {}) },
			...(more || {}) }
	};
	return cursor();
}
const tunnels = (uci) => S.model(uci).tunnels;
const BOTH = [ { dev: 'pv_a', open: false, own4: [ '10.2.0.2' ], own6: [ '2a07:b944::2:2' ] } ];
const SIX = [ { ...BOTH[0], own4: null } ], FOUR = [ { ...BOTH[0], own6: null } ];

// ── which tunnels ────────────────────────────────────────────────────────
eq('a zone that masquerades both families: both are guarded, by the interface\'s addresses', tunnels(config()), BOTH);
eq('a zone listed as one word, by the user', tunnels(config({ name: 'vpn', network: 'lan2 pv_a' })), BOTH);
eq('without IPv6 masquerading that family is left alone', tunnels(config({ masq6: null })), FOUR);
eq('without the IPv4 one, that one', tunnels(config({ masq: '0' })), SIX);
eq('a routed tunnel is left alone', tunnels(config({ masq: null, masq6: null })), []);
eq('and one in no zone', tunnels(config({ network: [ 'other' ] })), []);
for (let o in [ 'masq_src', 'masq_dest' ])
	eq('one masqueraded in part (' + o + ') is not in that family', tunnels(config({ [o]: [ '!192.168.7.0/24' ] })), SIX);
let nat = (v) => ({ n: { '.type': 'nat', '.name': 'n', src: 'pv_a', target: 'ACCEPT', ...v } });
eq('a nat section that spares some of it, which without a family is IPv4', tunnels(config(null, nat({}))), SIX);
eq('or gives it another address', tunnels(config(null, nat({ target: 'SNAT', snat_ip: '10.9.9.9' }))), SIX);
eq('for every zone', tunnels(config(null, nat({ src: '*' }))), SIX);
eq('for one family', tunnels(config(null, nat({ family: 'ipv4' }))), SIX);
for (let v in [ { enabled: '0' }, { src: 'wan' }, { target: 'MASQUERADE' } ])
	eq('but not one that is ' + sprintf('%J', v), tunnels(config(null, nat(v))), BOTH);
let redirect = (v) => ({ r: { '.type': 'redirect', '.name': 'r', src: 'lan', dest: 'pv_a', target: 'SNAT', ...v } });
eq('a redirect with a source address of its own', tunnels(config(null, redirect({ src_dip: '10.9.9.9' }))), SIX);
eq('one that does not say of which family may be of both', tunnels(config(null, redirect({}))), []);
eq('but not a port forward', tunnels(config(null, redirect({ target: 'DNAT' }))), BOTH);
{
	let u = config();
	global.MOCK_UCI.network.pv_a.proto = 'none';
	eq('a process tunnel is not here', tunnels(cursor()), []);
	global.MOCK_UCI.network.pv_a.proto = 'wireguard';
	delete global.MOCK_UCI.network.pv_a.vpn_type;
	eq('nor is an interface that is not burrow\'s', tunnels(cursor()), []);
}
eq('a tunnel without an IPv6 address has nothing of that family to send', tunnels(config(null, null, [ '10.2.0.2/32' ])),
	[ { ...BOTH[0], own6: [] } ]);
OPEN.a = true;
eq('the user\'s own configuration may be answered from the LAN\'s addresses', tunnels(config())[0].open, true);
OPEN = {};

// As firewall4 reads them (its parse_bool, parse_family, parse_enum).
for (let v in [ 'on', 'true', 'yes' ])
	eq('masquerading is on with ' + v, tunnels(config({ masq: v, masq6: v })), BOTH);
for (let v in [ 'off', 'false', 'no', 'maybe', [ '1' ] ])
	eq('and not with ' + v, tunnels(config({ masq: v })), (type(v) == 'array' || v == 'maybe') ? [] : SIX);
for (let c in [ [ '4', SIX ], [ 'ipv4', SIX ], [ 'inet', SIX ], [ '6', FOUR ], [ 'ipv6', FOUR ], [ 'any', [] ], [ 'all', [] ], [ '*', [] ],
                [ 'other', [] ], [ [ 'ipv4' ], [] ] ]) {
	eq(sprintf('an exception of family %J', c[0]), tunnels(config(null, nat({ family: c[0] }))), c[1]);
	eq(sprintf('and a redirect of family %J', c[0]), tunnels(config(null, redirect({ family: c[0] }))), c[1]);
}
eq('without a family it is that of its addresses', tunnels(config(null, nat({ src_ip: '2001:db8::/64' }))), FOUR);
eq('of all of them', tunnels(config(null, nat({ src_ip: '2001:db8::/64', dest_ip: '192.168.7.0/24' }))), []);
eq('a network\'s name may be both', tunnels(config(null, nat({ src_ip: 'lan' }))), []);
for (let v in [ 'off', 'no', 'false' ])
	eq('an exception that is ' + v + ' is none', tunnels(config(null, nat({ enabled: v }))), BOTH);
eq('one that may be on counts', tunnels(config(null, nat({ enabled: 'maybe' }))), SIX);
eq('a target may be shortened and in capitals', [ tunnels(config(null, nat({ target: 'Acc' }))), tunnels(config(null, nat({ target: 'MASQ' }))) ], [ SIX, BOTH ]);
eq('one that is not known counts', tunnels(config(null, nat({ target: 'FULLCONE' }))), SIX);
eq('unless the zone is of one: then that may be meant', tunnels(config({ family: 'ipv6' }, nat({}))), []);
for (let d in [ 'pv_*', 'pv_?', '*', '!wan', [ 'pv_a' ], '' ])
	eq(sprintf('an exception for a device that is no plain name may be for this one: %J', d), tunnels(config(null, nat({ device: d }))), SIX);
eq('an exception for another device does not', tunnels(config(null, nat({ src: null, device: 'ds-wan' }))), BOTH);
eq('one for this device does', tunnels(config(null, nat({ src: null, device: 'pv_a' }))), SIX);
eq('a zone that has the device', tunnels(config({ network: null, device: [ 'pv_a' ] })), BOTH);
eq('by the start of its name', tunnels(config({ network: null, device: 'pv_+' })), BOTH);
eq('but not another\'s', tunnels(config({ network: null, device: 'wg_+' })), []);
for (let z in [ { network: null, device: 'pv_*' }, { network: null, device: '+' }, { network: [ '!lan' ] }, { subnet: '10.0.0.0/8' }, { network: null, device: [ '!eth0' ] } ])
	eq(sprintf('a zone that may have it in part is left alone: %J', z), tunnels(config(z)), []);
for (let v in [ '0', 'off', 'maybe' ])
	eq('a zone firewall4 does not take (' + v + ') is none', S.model(config({ enabled: v })), { tunnels: [], free: { wan: true } });
eq('a zone of one family masquerades that', [ tunnels(config({ family: 'ipv4' })), tunnels(config({ family: '6' })) ], [ FOUR, SIX ]);
for (let v in [ 'any', 'all', '*' ])
	eq('and one of ' + v + ' both', tunnels(config({ family: v })), BOTH);
eq('nor is it guarded when another zone may have it in part', tunnels(config(null, { y: { '.type': 'zone', '.name': 'y', name: 'y', network: '!lan', masq: '1', masq6: '1' } })), []);
eq('of two zones that have it the first has to', tunnels(config({ masq6: null }, { y: { '.type': 'zone', '.name': 'y', name: 'y', network: 'pv_a', masq: '1', masq6: '1' } })), FOUR);
eq('and the second', tunnels(config(null, { y: { '.type': 'zone', '.name': 'y', name: 'y', network: 'pv_a', masq: '1' } })), FOUR);
eq('all addresses of a family are its own', tunnels(config(null, null, [ '10.2.0.2/32', '10.2.0.3/32', '2001:db8::2/128', '2001:db8::3/128' ])),
	[ { ...BOTH[0], own4: [ '10.2.0.2', '10.2.0.3' ], own6: [ '2001:db8::2', '2001:db8::3' ] } ]);

// ── the table ────────────────────────────────────────────────────────────
eq('nothing to guard is no table', S.render([]), 'table inet burrow_source {\n}\ndelete table inet burrow_source\n');
let T = S.render(tunnels(config()));
let has = (l, text, re) => ok(l, match(text, re), text);
has('the addresses are the interface\'s own', T, /set own4 \{\n\t\ttype ifname \. ipv4_addr\n\t\telements = \{ "pv_a" \. 10\.2\.0\.2 \}/);
has('of both families', T, /set own6 \{\n\t\ttype ifname \. ipv6_addr\n\t\telements = \{ "pv_a" \. 2a07:b944::2:2 \}/);
has('it is replaced in one step', T, /^table inet burrow_source \{\n\}\ndelete table inet burrow_source\ntable inet burrow_source \{/);
has('as many far addresses are kept as are said', T, /set left4 \{\n\t\ttype ipv4_addr\n\t\tsize 1024\n/);
has('a flow is looked at before fw4 offloads it', T, /hook forward priority filter - 5;/);
has('and everything after NAT', T, /hook postrouting priority srcnat \+ 10;/);
ok('another address is another table', S.render(tunnels(config(null, null, [ '10.2.0.3/32' ]))) != T, '');
has('a family that is not guarded has no tunnel in it', S.render(FOUR), /set tun6 \{\n\t\ttype ifname\n\t\}/);

// ── when it is loaded ────────────────────────────────────────────────────
let PRESENT = {}, LIVE = {};
S.io.nft = (args) => N.nft(args);
S.io.present = (dev) => PRESENT[dev] === true;
S.io.addresses = (dev) => LIVE[dev] || [];
let calls = function() { let c = N.calls; N.calls = []; return c; };
let asks = (c) => filter(c, (x) => index(x, '-j ') != 0);
let sync = function(...c) { config(...c); return S.sync(); };
const OFF = { masq: null, masq6: null };
eq('without a tunnel to guard there is none', [ sync(OFF), N.table, asks(calls()) ], [ 'none', null, [ '-f' ] ]);
eq('nor forgotten', [ S.release(), asks(calls()) ], [ 0, [] ]);
eq('the table is loaded', [ sync(), N.own('pv_a'), N.own('pv_a', true) ], [ true, [ '10.2.0.2' ], [ '2a07:b944::2:2' ] ]);
eq('as it is rendered', N.text, T);
calls();
eq('and once', [ sync(), asks(calls()) ], [ true, [] ]);
sync(null, null, [ '10.2.0.3/32' ]);
eq('again when an address changes', N.own('pv_a'), [ '10.2.0.3' ]);
N.table = null;
sync();
ok('and when something took it out of the kernel', N.table != null, '');
calls();
eq('it goes with the last tunnel', [ sync(OFF), N.table, asks(calls()) ], [ 'none', null, [ '-f' ] ]);

// An interface that is up has the addresses it has until it gets the new ones.
sync();
PRESENT.pv_a = true;
LIVE.pv_a = [ '10.2.0.2', '2A07:B944:0::2:2', '192.0.2.77' ];
sync(null, null, [ '10.2.0.3/32', '2a07:b944::2:2/128' ]);
eq('while it is up neither its addresses nor the ones to come are refused', [ N.own('pv_a'), length(N.own('pv_a', true)) ],
	[ [ '10.2.0.2', '10.2.0.3', '192.0.2.77' ], 1 ]);
LIVE.pv_a = [ '10.2.0.3', '2a07:b944::2:2' ];
S.sync();
eq('once it has them the old ones are', N.own('pv_a'), [ '10.2.0.3' ]);

// Nothing is withdrawn while the device is there.
LIVE = {};
sync();
let guard = (l, want) => eq(l, N.own('pv_a'), want);
sync({ network: [ 'other' ] });
guard('an interface that lost its zone stays guarded while it is up', [ '10.2.0.2' ]);
config();
delete global.MOCK_UCI.network.pv_a;
S.sync();
guard('one that is not configured any more too', [ '10.2.0.2' ]);
calls();
S.sync();
eq('and is not loaded again for it', asks(calls()), []);
global.MOCK_UCI.network.pv_b = { '.type': 'interface', '.name': 'pv_b', proto: 'wireguard', vpn_type: 'burrow', addresses: [ '10.3.0.2/32' ] };
global.MOCK_UCI.firewall.z.network = [ 'pv_b' ];
S.sync();
eq('beside another', [ N.own('pv_a'), N.own('pv_b') ], [ [ '10.2.0.2' ], [ '10.3.0.2' ] ]);
PRESENT = {};
S.sync();
eq('it goes with the device', [ N.own('pv_a'), N.own('pv_b') ], [ null, [ '10.3.0.2' ] ]);
PRESENT.pv_a = true;
sync();
sync(OFF);
guard('a zone that does not masquerade is followed at once', null);
sync();
config();
delete global.MOCK_UCI.network.pv_a.vpn_type;
S.sync();
guard('as is an interface that is the user\'s now', null);
let held = _common.uninstall_held;
_common.uninstall_held = () => true;
sync();
guard('while the package is being removed what is configured is guarded', [ '10.2.0.2' ]);
delete global.MOCK_UCI.network.pv_a;
S.sync();
guard('and what is still up', [ '10.2.0.2' ]);
S.io.sleep = () => { delete PRESENT.pv_a; };
eq('the removal waits for the device', [ S.gone(), N.table ], [ true, null ]);
PRESENT.pv_a = true;
sync();
delete global.MOCK_UCI.network.pv_a;
S.io.sleep = () => null;
eq('and says when it does not go', [ S.gone(), N.own('pv_a') ], [ false, [ '10.2.0.2' ] ]);
_common.uninstall_held = held;
PRESENT = {};

// One that does not load.
let refuses = (args, text) => text != null && index(text, 'counter v_') >= 0;
sync(OFF);
LOG = [];
N.fail = refuses;
eq('a table that does not load is an answer', sync(), false);
S.sync();
eq('and said once', length(LOG), 1);
N.fail = () => false;
eq('the next look loads it', [ S.sync(), N.own('pv_a') ], [ true, [ '10.2.0.2' ] ]);
S.sync();
N.fail = refuses;
eq('one that would refuse a new address does not stay', [ sync(null, null, [ '10.2.0.3/32' ]), N.table ], [ false, null ]);
eq('it is said again', length(LOG), 2);
N.fail = () => false;
sync();
S.sync();
N.fail = (args, text) => args[0] == '-j' || (text != null && index(text, 'counter v_') >= 0);
eq('nor does one that could not even be read', [ sync(null, null, [ '10.2.0.4/32' ]), N.table ], [ false, null ]);
N.fail = () => false;

// What cannot be read is not taken for nothing there: no rules then, and that is
// no success.
let blind = (args) => args[0] == '-j';
sync();
S.sync();
LOG = [];
N.fail = blind;
eq('a table that cannot be read goes', [ S.sync(), N.table ], [ false, null ]);
N.fail = () => false;
sync();
N.fail = blind;
eq('also when nothing is to be guarded', [ sync(OFF), N.table ], [ false, null ]);
N.fail = () => false;
eq('it is said once, however often it is so', length(LOG), 1);
// Each tick is a process of its own.
let other = loadfile(replace(sourcepath(), /\/tests\/[^\/]+$/, '') + '/files/usr/share/ucode/burrow/source.uc')();
for (let k in S.io)
	other.io[k] = S.io[k];
N.fail = blind;
eq('nor by the next process', [ other.sync(), length(LOG) ], [ false, 1 ]);
N.fail = () => false;
eq('and is loaded when it can be', [ sync(), N.own('pv_a') ], [ true, [ '10.2.0.2' ] ]);
S.sync();
N.fail = blind;
S.sync();
eq('then it is said anew', length(LOG), 2);
N.fail = () => false;
sync();
N.fail = (args) => args[0] == '-f';
eq('one that cannot be taken out is no success either', [ sync(OFF), N.table != null ], [ false, true ]);
delete global.MOCK_UCI.network.pv_a;
eq('nor gone', S.gone(), false);
N.fail = (args) => args[0] == '-j' || args[0] == '-f';
eq('nor is one that cannot be looked at', [ S.gone(), N.table != null ], [ false, true ]);
N.fail = () => false;
eq('when it can, it is', [ S.gone(), N.table ], [ true, null ]);

// The addresses of an interface that is up.
sync();
PRESENT.pv_a = true;
let addresses = S.io.addresses;
S.io.addresses = () => die('no answer');
LOG = [];
eq('addresses that cannot be read are not none: no rules', [ S.sync(), S.sync(), N.table, length(LOG) ], [ false, false, null, 1 ]);
S.io.addresses = addresses;
eq('until they can', [ S.sync(), N.own('pv_a') ], [ true, [ '10.2.0.2' ] ]);
PRESENT = {};

// Whatever goes wrong, the lock is let go.
{
	let nft = S.io.nft;
	S.io.nft = () => die('no such thing');
	eq('an nft that cannot be run is an answer', S.sync(), false);
	S.io.nft = nft;
	eq('and keeps nobody from the next look', sync(), true);
}

// Whoever waited for the lock loads what is committed when it has it.
{
	let lock = _common.acquire_owned_lock(_common.RUN_DIR + '/burrow_source.lock');
	config();
	S.io.sleep = function() {
		if (lock) {
			config(null, null, [ '10.2.0.3/32' ]);
			_common.release_owned_lock(lock);
			lock = null;
		}
	};
	eq('a writer that had to wait brings no older configuration', [ S.sync(), lock, N.own('pv_a') ], [ true, null, [ '10.2.0.3' ] ]);
	S.io.sleep = () => null;
	lock = _common.acquire_owned_lock(_common.RUN_DIR + '/burrow_source.lock');
	config();
	eq('and one that does not get the lock does nothing', [ S.sync(), N.own('pv_a') ], [ false, [ '10.2.0.3' ] ]);
	_common.release_owned_lock(lock);
}

// The commands themselves.
{
	let d = _common.RUN_DIR + '/source-bin', sys = _common.RUN_DIR + '/source-sys';
	for (let p in [ d, sys, sys + '/class', sys + '/class/net', sys + '/class/net/pv_a' ])
		mkdir(p);
	let tool = function(name, body) { writefile(d + '/' + name, '#!/bin/sh\n' + body + '\n'); chmod(d + '/' + name, 0o755); };
	tool('nft', 'exit 0');
	let read = function(body) {
		tool('ip', body);
		let p = popen('PVT_SOURCE_CHILD=read BURROW_SYS_ROOT=' + sys + ' PATH=' + d + ':"$PATH" ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') +
			' -S ' + sourcepath() + ' 2>&1', 'r');
		let out = p.read('all');
		p.close();
		return trim(out);
	};
	let four = '{"family":"inet","local":"10.2.0.2","prefixlen":32}', six = '{"family":"inet6","local":"2001:db8::77","prefixlen":128}';
	let says = 'case "$*" in "-j addr show dev pv_a") echo \'[{"ifname":"pv_a","addr_info":[' + four + ',' + six + ']}]\';; ' +
		'*) echo \'[{"ifname":"pv_a","addr_info":[' + four + ']}]\';; esac';
	eq('ip is asked for the addresses of both families', read(says), '[ [ "10.2.0.2", "2001:db8::77" ], true, true ]');
	eq('one that has none has none', read('echo \'[{"ifname":"pv_a","addr_info":[]}]\''), '[ [ ], true, true ]');
	for (let b in [ 'exit 1', 'echo "[{"', 'echo "[]"', 'echo \'[{"ifname":"pv_a"}]\'', 'echo \'[{"addr_info":[{"family":"inet"}]}]\'', ': > /dev/null' ])
		eq('what it does not say is not none: ' + b, read(b), '[ "unreadable", true, true ]');
	eq('it is not waited for without end', read('exec /bin/sleep 30'), '[ "unreadable", true, true ]');
	eq('a device that went meanwhile has none', read('/bin/rmdir ' + sys + '/class/net/pv_a; exit 1'), '[ [ ], true, true ]');
	mkdir(sys + '/class/net/pv_a');
	tool('nft', 'exec /bin/sleep 30');
	eq('nor is nft', read(says), '[ [ "10.2.0.2", "2001:db8::77" ], false, true ]');
}

// Its wait for the devices is by the clock, whatever the time goes to.
{
	let now = _common.clock.now, at = now();
	_common.clock.now = () => at;
	S.io.sleep = (ms) => { at += ms / 1000.0; };
	sync();
	PRESENT.pv_a = true;
	delete global.MOCK_UCI.network.pv_a;
	let t = at;
	eq('the removal does not wait longer than it says', [ S.gone(), at - t >= 9 && at - t <= 10.5 ], [ false, true ]);
	let lock = _common.acquire_owned_lock(_common.RUN_DIR + '/burrow_source.lock');
	t = at;
	eq('not for the lock either', [ S.gone(), at - t >= 9 && at - t <= 10.5 ], [ false, true ]);
	_common.release_owned_lock(lock);
	_common.clock.now = now;
	S.io.sleep = () => null;
	PRESENT = {};
	S.sync();
}

// ── flows of before ──────────────────────────────────────────────────────
let CT = [], TAKES = true;
let forget = S.io.forget;
S.io.forget = function(a) { push(CT, a); return TAKES; };
sync();
let elem = (a) => ({ elem: { val: a, timeout: 120, expires: 100 } });
let left = function(four, six) { N.table.sets.left4 = four; N.table.sets.left6 = six || []; CT = []; calls(); };
left([]);
eq('with nothing refused nothing is forgotten', [ S.release(), CT ], [ 0, [] ]);
left([ elem('198.51.100.7'), '198.51.100.8' ], [ elem('2001:db8::7') ]);
eq('the far addresses of what was refused are, and no other', [ S.release(), CT ], [ 3, [ '198.51.100.7', '198.51.100.8', '2001:db8::7' ] ]);
eq('once', [ S.release(), length(CT) ], [ 0, 3 ]);
left([ 'f', elem('198.51.100.7') ]);
S.release();
eq('what is no address is never written: it could mean all of them', CT, [ '198.51.100.7' ]);
left([ elem('198.51.100.7') ]);
S.io.forget = function(a) { push(CT, a); N.table.sets.left4 = [ elem(a), elem('198.51.100.9') ]; return true; };
S.release();
eq('refused once more before it was forgotten, it is not forgotten twice', N.table.sets.left4, [ elem('198.51.100.9') ]);
S.io.forget = function(a) { push(CT, a); return TAKES; };

LOG = [];
left([ elem('198.51.100.7') ]);
N.fail = (args) => args[1] == 'element';
eq('one that cannot be taken out is not forgotten, now or each time', [ S.release(), S.release(), CT, length(LOG) ], [ null, null, [], 1 ]);
N.fail = () => false;
eq('and not lost', [ S.release(), CT ], [ 1, [ '198.51.100.7' ] ]);
LOG = [];
TAKES = false;
left([ elem('198.51.100.7') ]);
eq('a kernel that takes none is said', [ S.release(), S.release(), length(CT), length(LOG) ], [ null, 0, 1, 1 ]);
TAKES = true;
left([ elem('198.51.100.7') ]);
eq('the flow is refused again, and found again', [ S.release(), CT ], [ 1, [ '198.51.100.7' ] ]);

let many = map([ ...split(sprintf('%40s', ''), '') ], (x, i) => '203.0.113.' + (i + 1));
left(many, [ '2001:db8::7' ]);
eq('one look forgets no more than so many', [ S.release(), length(N.table.sets.left4) + length(N.table.sets.left6) ], [ S.LOOK_MOST, 41 - S.LOOK_MOST ]);
S.release();
S.release();
eq('and none is left out', sort(uniq(CT)), sort([ ...many, '2001:db8::7' ]));

// The looks after an interface came up, by one process at a time.
let looks = 0, at = {};
S.io.sleep = function() { looks++; if (at[looks]) at[looks](); };
let settle = function(when) { looks = 0; at = when; S.settle(); return looks; };
left([]);
eq('after an interface came up it is looked for again and again', [ settle({ '3': () => { N.table.sets.left4 = [ '198.51.100.9' ]; } }), CT ], [ 14, [ '198.51.100.9' ] ]);
let endless = {};
for (let i = 1; i < 1000; i++)
	endless[i] = () => { N.table.sets.left4 = [ '198.51.100.9' ]; };
eq('but not for ever', settle(endless), S.SETTLE_MOST);
left([]);
let inner = null;
eq('a second one leaves it to the first, which goes on for it', [ settle({ '9': function() { let n = looks; S.settle(); S.release(); inner = looks - n; } }), inner ], [ 20, 0 ]);
S.io.sleep = () => null;

left([]);
let beside = null;
S.io.sleep = function() {
	if (beside == null) {
		N.table.sets.left4 = [ '198.51.100.9' ];
		beside = [ S.release(), length(CT) ];
	}
};
S.settle();
eq('nor does the tick look beside one', [ beside, CT ], [ [ 0, 0 ], [ '198.51.100.9' ] ]);
S.io.sleep = () => null;
N.fail = (args) => args[0] == '-j';
eq('a table that cannot be read ends a look', [ S.release(), S.settle() ], [ null, null ]);
N.fail = () => false;

// Nor in two processes.
{
	let at = _common.RUN_DIR + '/source-at', go = _common.RUN_DIR + '/source-go';
	unlink(at);
	unlink(go);
	let p = popen('PVT_SOURCE_CHILD=worker ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1', 'r');
	for (let i = 0; i < 200 && lstat(at) == null; i++)
		sleep(50);
	sync();
	left([ '198.51.100.9' ]);
	let n = 0;
	S.io.sleep = () => { n++; };
	eq('nor do two processes', [ lstat(at) != null, S.release(), S.settle(), n, CT ], [ true, 0, null, 0, [] ]);
	writefile(go, '');
	let out = p.read('all');
	p.close();
	eq('and the one that is at it goes on for the other', length(trim(out)), 19);
	eq('after it the next one is', [ S.release(), CT ], [ 1, [ '198.51.100.9' ] ]);
	unlink(at);
	unlink(go);
	S.io.sleep = () => null;
}

// The kernel's own file.
{
	let f = _common.RUN_DIR + '/source-conntrack';
	writefile(f, '');
	let p = popen('PVT_SOURCE_CHILD=1 BURROW_CONNTRACK=' + f + ' ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo $?', 'r');
	let out = p.read('all');
	p.close();
	eq('an address is written to the kernel on a line of its own', [ trim(out), readfile(f) ], [ '0', '198.51.100.7\n' ]);
	unlink(f);
}

// The command says it where it is read, whoever runs it.
{
	let d = _common.RUN_DIR + '/source-bin', to = _common.RUN_DIR + '/source-logged';
	for (let t in [ [ 'nft', 'exit 1' ], [ 'logger', 'echo "$*" >> ' + to ] ]) {
		writefile(d + '/' + t[0], '#!/bin/sh\n' + t[1] + '\n');
		chmod(d + '/' + t[0], 0o755);
	}
	unlink(to);
	let run = () => system('PATH=' + d + ':"$PATH" ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' +
		replace(sourcepath(), /\/tests\/[^\/]+$/, '') + '/files/usr/libexec/burrow-source boot >/dev/null 2>&1');
	S.io.nft = (args) => ({ code: 0, stdout: '{"nftables":[]}' });
	sync(OFF);
	eq('the command fails when nft does', [ run(), run() ], [ 1, 1 ]);
	let l = filter(split(readfile(to) || '', '\n'), length);
	eq('and says it once in the system log', [ length(l), match(l[0] || '', /^-t burrow the rules/) != null ], [ 1, true ]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL SOURCE TESTS PASSED');
exit(fails ? 1 : 0);
