#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider driven by the core, as it runs on a router: the production
// context (burrow.ctx; curl through the suite's stub, answering as the
// service from the fixture's device list, server sample and generated
// configurations; wg through the stub, deriving public keys from a table),
// sign-in through rpcd, the core's cache refresh, an apply that binds the
// instance to the device it chose, rotation, a renewal, changing the device
// (clear, then a full apply), deleting an instance (its device stays on the
// account), a registration refused at record time, two processes registering
// one device at once, and where the secrets are after each of it, a reload
// and a simulated reboot. Nothing here is provider code in the core: the
// device, its preshared key and the entry choice are reached through the
// provider alone.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, stat, lsdir, rmdir, popen, chmod } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');
const ROT = require('burrow.rotate');
const CTX = require('burrow.ctx');
const Cm = require('burrow.common');
const SERVERS = require('burrow.provider.airvpn.servers');
const RPC = loadfile(global.RPCD)().burrow;

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';
const WORK = RUN + '/airvpn-core';
const LOG = WORK + '/core.log';
const ACCOUNT = STATE + '/accounts/airvpn1.json';
// The account's devices as the fixture lists them; the first keypair is
// Default's, the third and fourth the two devices the router binds.
const DEVICES = W.make().devices;
const D1 = W.KEYPAIRS[2], D2 = W.KEYPAIRS[3];
const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
// The device's keys after the user renewed them on the website: another
// keypair and other addresses, the same preshared key.
const RENEWED = { private_key: 'qAxycHlNRzLwtuYdoNijLEiJrxIDqUifURzyVpqqVFo=',
	public_key: 'AuaerfC0iu9+grn/nOiIi/PeclAZd8bDh/jjFMOTxR4=',
	addresses: [ '10.128.9.2/32', 'fd7d:76ee:e68f:a993::9:2/128' ] };
const WEEK = 7 * 86400;
// What the core logs when an instance which held the first device is deleted.
const RETAINED = 'second: The device burrow-a1b2c3 stays on your AirVPN account; remove it in the Client Area or ' +
	'with Remove below if you no longer need it.';
const SECRETS = [ W.KEY, W.OTHER_KEY, RENEWED.private_key ];
const WG_TABLE = [ RENEWED.private_key + ' ' + RENEWED.public_key ];
for (let k in W.KEYPAIRS) {
	push(SECRETS, k.private_key);
	push(SECRETS, k.psk);
	push(WG_TABLE, k.private_key + ' ' + k.public_key);
}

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
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function quoted(text, secrets) {
	for (let s in secrets)
		if (index(text, s) >= 0)
			return true;
	return false;
}
function js(v) {
	return sprintf('%J', v);
}
// Wait (really) until `cond()` holds, at most `ms`.
function until(cond, ms) {
	for (let t = 0; t < ms; t += 50) {
		if (cond())
			return true;
		sleep(50);
	}
	return cond();
}
// How many calls the curl stub has had so far.
function curl_calls() {
	return length(filter(split(readfile(RUN + '/curl-calls') || '', '\n'), (l) => length(l)));
}
function crashes(fn) {
	try {
		fn();
	} catch (e) {
		return true;
	}
	return false;
}

// The service as the curl stub answers it: one file per distinctive piece
// of the URL, the status on the first line and the body after it.
function answer(key, status, body) {
	writefile(RESPONSES + '/' + key, status + '\n' + ((type(body) == 'string') ? body : sprintf('%J', body)) + '\n');
}
function api() {
	mkdir(RESPONSES);
	answer('userinfo', 200, { result: 'ok', user: { login: 'fixture-user', premium: true,
		expiration_unix: time() + 30 * 86400 }, sessions: [] });
	answer('status', 200, SAMPLE);
	answer('devices', 200, { result: 'ok', devices: DEVICES });
	answer('device=burrow-a1b2c3', 200, W.make().conf('burrow-a1b2c3'));
	answer('device=burrow-d4e5f6', 200, W.make().conf('burrow-d4e5f6'));
	answer('device=phone', 200, W.make().conf('phone'));
}
// A configuration text with another private key, address or preshared key
// in place of the ones of keypair `from`.
function conf_like(text, from, key, address, psk) {
	let out = text;
	if (key != null)
		out = replace(out, from.private_key, key);
	if (address != null)
		out = replace(out, from.ipv4 + '/32,' + from.ipv6 + '/128', address);
	if (psk != null)
		out = replace(out, from.psk, psk);
	return out;
}
// The device list with some devices changed and, perhaps, more added.
function device_list(changes, extra) {
	let devices = json(js(DEVICES));
	for (let id, change in (changes || {}))
		for (let d in devices)
			if (d.id == id)
				for (let k, v in change)
					d[k] = v;
	for (let d in (extra || []))
		push(devices, d);
	answer('devices', 200, { result: 'ok', devices: devices });
}

function config(extra) {
	let main = { '.type': 'instance', provider: 'airvpn', interface: 'burrow', enabled: '1', hop_mode: 'standard',
		locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'D1' };
	for (let k, v in (extra || {}))
		main[k] = v;
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: main },
		network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } }, firewall: {}, dhcp: {} };
	return cursor();
}
function set(uci, section, extra) {
	for (let k, v in extra)
		uci.set('burrow', section, k, v);
	uci.commit('burrow');
}
function peer_of(uci, iface) {
	let p = null;
	uci.foreach('network', 'wireguard_' + iface, function(s) { p = s; });
	return p;
}
function server_of(id) {
	for (let s in SAMPLE.servers)
		if (s.public_name == id)
			return s;
	return null;
}
function account_doc() {
	try {
		return json(readfile(ACCOUNT) || 'null');
	} catch (e) {
		return null;
	}
}
// Fields of what may be missing, so that a run on code which answers
// otherwise reports failures instead of stopping.
function reg_field(name, k) {
	let rec = R.read(name);
	return (rec != null && type(rec.registration) == 'object') ? rec.registration[k] : null;
}
function rec_field(name, k) {
	let rec = R.read(name);
	return (rec != null) ? rec[k] : null;
}
function field_of(c, iface, k) {
	let peer = peer_of(c, iface);
	return (peer != null) ? peer[k] : null;
}
// What the provider's store holds for one instance, and one key of it.
function scope_of(inst) {
	let doc = account_doc();
	return (doc != null && type(doc.instances) == 'object') ? doc.instances[inst] : null;
}
function scope_key(inst, key) {
	let scope = scope_of(inst);
	return (scope != null) ? scope[key] : null;
}
// The preshared keys an instance's store keeps, by device id, and one of them.
function psks_of(inst) {
	let keys = scope_key(inst, 'psks');
	return (type(keys) == 'object') ? keys : {};
}
function psk_of(inst, id) {
	let key = psks_of(inst)[id];
	return (type(key) == 'string') ? key : null;
}
// The renewal backoff an instance's store keeps: { wait, after, handed }.
function backoff_of(inst) {
	let state = scope_key(inst, 'renewal');
	return (type(state) == 'object') ? state : {};
}
// An instance's record made due for a renewal at once, as the core marks one
// a repair put back (burrow.registration due); its registration is untouched.
function make_due(name) {
	let seed = R.read(name);
	seed.renew_owed = true;
	R.restore(name, seed);
}
// The provider's clock, where a test drives renewals: with the clock in use
// every context the core makes answers ctx.now() with it.
let clock = time(), real_context = CTX.make;
function use_clock(on, dry) {
	CTX.make = (on !== true) ? real_context : function(opts) {
		opts.now = function() { return clock; };
		let ctx = real_context(opts);
		// A store which can be read and not written, as one on a full or
		// read-only disk: every set and delete of the instance's scope fails.
		if (dry === true && ctx.instance_secrets != null) {
			let st = ctx.instance_secrets;
			ctx.instance_secrets = { get: function(k) { return st.get(k); }, set: function() { return false; },
				delete: function() { return false; } };
		}
		return ctx;
	};
}
function log_lines() {
	return filter(split(readfile(LOG) || '', '\n'), (l) => length(l));
}
// The files of a directory tree, some left out.
function files_under(dir, skip) {
	let out = [];
	for (let n in lsdir(dir) || []) {
		let path = dir + '/' + n, st = stat(path);
		if (index(skip || [], path) >= 0)
			continue;
		if (st.type == 'directory')
			for (let f in files_under(path, skip))
				push(out, f);
		else
			push(out, path);
	}
	return out;
}
// The helper in a second process, answering into `out`.
function child(args, out) {
	let lib = '-L \'' + HERE + '/../files/usr/share/ucode/*.uc\'';
	let cmd = sprintf('BURROW_MOCK_UCI=%s %s %s %s -D out=%s %s -S %s/register-process.uc', WORK + '/uci.json',
		getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', lib, out, args, HERE + '/helpers');
	system([ '/bin/sh', '-c', cmd + ' >>' + WORK + '/child.log 2>&1 &' ]);
}
function answer_of(out, ms) {
	until(() => length(readfile(out)) > 0, ms || 20000);
	let raw = readfile(out);
	try {
		return json(raw);
	} catch (e) {
		return raw;
	}
}
function share() {
	writefile(WORK + '/uci.json', sprintf('%J', global.MOCK_UCI));
}

// run.sh shares one state directory and one run directory between its
// tests. What the later scans look at is what this test added to them.
let RUN_BEFORE = {}, STATE_BEFORE = {};
for (let f in files_under(RUN, []))
	RUN_BEFORE[f] = true;
for (let f in files_under(STATE, []))
	STATE_BEFORE[f] = true;
// Start from an empty registration store, no session and none of the
// provider's instance data.
system([ 'rm', '-rf', RESPONSES, WORK ]);
mkdir(WORK);
unlink(R.STORE);
unlink(ACCOUNT);
for (let f in lsdir(STATE) || [])
	if (match(f, /airvpn/))
		unlink(STATE + '/' + f);
unlink(RUN + '/burrow_rotate_state_main.json');
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
writefile(STATE + '/wg-pubkeys', join('\n', WG_TABLE) + '\n');
unlink(STATE + '/wg-calls');
let real_dump = RT.netifd_dump;
// netifd as the core-driven tests have it: one uplink with a default route,
// so the underlay gate lets every tunnel up.
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth0', metric: 0,
		route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
RT.stack_refusal = function(dev) { return null; };
Cm.log_to(LOG);
api();

// ── sign-in through rpcd: the API key stays root-only ─────────────────────
let uci = config();
let res = I.resolve(uci, 'main');
ok('an instance with option provider airvpn resolves to the provider', res.ok === true && res.provider.id == 'airvpn',
	sprintf('%J', res.error));
let lr = RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
ok('signing in with the API key works through rpcd and the production context', lr.ok === true, sprintf('%J', lr));
ok('the key is in the provider\'s root-only secret file', index(readfile(ACCOUNT) || '', W.KEY) >= 0 &&
	(stat(ACCOUNT).mode & 0o777) == 0o600);
ok('it never reached curl\'s command line', index(readfile(RUN + '/curl-argv') || '', W.KEY) < 0);
ok('nor any UCI package', !quoted(js(global.MOCK_UCI), [ W.KEY ]));
ok('the session shows as signed in', RPC.session_state.call({ args: { account: 'airvpn1' } }).logged_in === true);

// ── the server list, refreshed by the core ────────────────────────────────
let rf = CACHE.refresh(uci, 'airvpn');
ok('the core refreshes the public list into its own cache',
	rf.ok === true && rf.path == RUN + '/burrow_servers_airvpn.json', sprintf('%J', rf));

// ── apply: the device the instance chose, bound ──────────────────────────
let calls = curl_calls();
let ap = A.apply(uci, 'main');
ok('apply connects the instance', ap.state == 'success' && server_of(ap.gateway) != null, sprintf('%J', ap));
uci = cursor();
let rec = R.read('main');
let srv = server_of(ap.gateway) || {};
let made = curl_calls() - calls;
eq('it asked the service three times: the device list, the server list, the generator', made, 3);
ok('the registration names the device and its name', rec != null && rec.registration.id == 'D1' &&
	rec.registration.name == 'burrow-a1b2c3', sprintf('%J', rec));
eq('the interface holds the device\'s private key and addresses', [ uci.get('network', 'burrow', 'private_key'),
	uci.get('network', 'burrow', 'addresses') ], [ D1.private_key, [ D1.ipv4 + '/32', D1.ipv6 + '/128' ] ]);
eq('with the MTU the service expects', uci.get('network', 'burrow', 'mtu'), '1320');
ok('and the resolvers of the registration', index(uci.get('network', 'burrow', 'dns') || [], '10.4.0.1') >= 0,
	uci.get('network', 'burrow', 'dns'));
let p = peer_of(uci, 'burrow') || {};
eq('the peer is the server\'s first entry on port 1637 with the server\'s key',
	[ p.endpoint_host, p.endpoint_port, p.public_key ], [ srv.ip_v4_in1, '1637', SERVER_KEY ]);
eq('and carries the device\'s preshared key and a 15-second keepalive', [ p.preshared_key, p.persistent_keepalive,
	p.allowed_ips ], [ D1.psk, '15', [ '0.0.0.0/0', '::/0' ] ]);
eq('the device\'s preshared key is in the provider\'s store for this instance, by its id, and nothing else is',
	scope_of('main'), { psks: { D1: D1.psk } });
ok('the core\'s registration store holds neither key', !quoted(readfile(R.STORE) || '', [ D1.private_key, D1.psk ]));
let wg_calls = split(readfile(STATE + '/wg-calls') || '', '\n');
ok('wg pubkey was asked once, and its command line names no key', length(filter(wg_calls, (c) => c == 'pubkey')) == 1 &&
	!quoted(join('\n', wg_calls), SECRETS), wg_calls);
ok('the staged stdin of that call is gone',
	!length(filter(lsdir(RUN + '/burrow') || [], (f) => index(f, 'exec_stdin') >= 0)));

// ── entry 3 on port 47107 ────────────────────────────────────────────────
set(uci, 'main', { airvpn_entry: '3', airvpn_port: '47107' });
ap = A.apply(cursor(), 'main');
p = peer_of(cursor(), 'burrow') || {};
eq('entry 3 on port 47107 is the server\'s third entry address', [ ap.state, p.endpoint_host, p.endpoint_port ],
	[ 'success', (server_of(ap.gateway) || {}).ip_v4_in3, '47107' ]);
eq('the same device, key and preshared key', [ reg_field('main', 'id'),
	cursor().get('network', 'burrow', 'private_key'), p.preshared_key ], [ 'D1', D1.private_key, D1.psk ]);
set(uci, 'main', { airvpn_entry: '1', airvpn_port: '1637' });

// ── rotation: another server, the same device ────────────────────────────
unlink(RUN + '/burrow_rotate_main.lock');
let before = peer_of(cursor(), 'burrow') || {};
let rot = ROT.rotate(cursor(), 'main');
p = peer_of(cursor(), 'burrow') || {};
ok('a rotation moves the peer to another server of the location', rot.error == null && rot.skipped == null &&
	p != null && before != null && p.burrow_gateway != before.burrow_gateway &&
	p.endpoint_host == (server_of(p.burrow_gateway) || {}).ip_v4_in1,
	sprintf('%J', rot));
let kept = [ cursor().get('network', 'burrow', 'private_key'), cursor().get('network', 'burrow', 'addresses'),
	field_of(cursor(), 'burrow', 'preshared_key'), reg_field('main', 'id') ];
eq('and keeps the key, the addresses and the device\'s preshared key', kept,
	[ D1.private_key, [ D1.ipv4 + '/32', D1.ipv6 + '/128' ], D1.psk, 'D1' ]);

// ── renewal: the same device, the same key ───────────────────────────────
calls = curl_calls();
let rn = A.renew_registration(cursor(), 'main');
ok('a renewal of the device succeeds and changes nothing', rn.ok === true && rn.key_changed === false &&
	rn.registration.id == 'D1', sprintf('%J', rn));
eq('asking the service three times again', curl_calls() - calls, 3);
eq('the peer keeps the device\'s preshared key', field_of(cursor(), 'burrow', 'preshared_key'), D1.psk);

// ── another device's configuration never reaches the network ────────────
{
	// The generator answers Default's configuration for D2's name.
	let good = W.make().conf('burrow-d4e5f6');
	answer('device=burrow-d4e5f6', 200, W.make().conf('Default'));
	let ci = A.create_instance(cursor(), 'other', 'airvpn1');
	ok('(setup) a second instance can be created', ci.ok === true, sprintf('%J', ci));
	set(cursor(), 'other', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'D2' });
	let trap = A.apply(cursor(), 'other');
	ok('an instance whose device gets another device\'s configuration does not connect', trap.state == 'failure' &&
		trap.code == 'busy' && index(trap.error || '', 'AirVPN sent another device\'s configuration') >= 0,
		sprintf('%J', trap));
	let u = cursor();
	ok('nothing of it reaches the interface or the stores', u.get('network', 'pv_other', 'private_key') == null &&
		peer_of(u, 'pv_other') == null && R.read('other') == null && scope_of('other') == null,
		sprintf('%J', u.get('network', 'pv_other')));
	answer('device=burrow-d4e5f6', 200, good);
	let del = A.delete_instance(cursor(), 'other');
	ok('(cleanup) the instance is deleted', del.ok === true || del.reset === true, sprintf('%J', del));
}

// ── changing the device: clear, then a full apply ────────────────────────
set(uci, 'main', { airvpn_device: 'D2' });
let cl = RPC.clear_credentials.call({ args: { instance: 'main' } });
ok('clearing the credentials goes through and says the device stays on the account', cl.ok === true &&
	index(cl.retained || '', 'The device burrow-a1b2c3 stays on your AirVPN account') == 0, sprintf('%J', cl));
let u = cursor();
ok('the tunnel is down: its key, addresses and peer are gone, and it does not come up on boot',
	u.get('network', 'burrow', 'private_key') == null && u.get('network', 'burrow', 'addresses') == null &&
	peer_of(u, 'burrow') == null && u.get('network', 'burrow', 'auto') == '0' && R.read('main') == null,
	sprintf('%J', u.get('network', 'burrow')));
ok('and the provider\'s store for the instance went with it', scope_of('main') == null, account_doc());
let ap2 = RPC.apply.call({ args: { instance: 'main' } });
u = cursor();
p = peer_of(u, 'burrow') || {};
ok('the next apply binds the device chosen meanwhile', ap2.state == 'success' && reg_field('main', 'id') == 'D2' &&
	reg_field('main', 'name') == 'burrow-d4e5f6', sprintf('%J', ap2));
eq('the interface holds D2\'s private key and addresses', [ u.get('network', 'burrow', 'private_key'),
	u.get('network', 'burrow', 'addresses') ],
	[ D2.private_key, [ D2.ipv4 + '/32', D2.ipv6 + '/128' ] ]);
eq('and the peer D2\'s preshared key', field_of(u, 'burrow', 'preshared_key'), D2.psk);
eq('the store holds D2\'s key for the instance now, and nothing of D1', scope_of('main'), { psks: { D2: D2.psk } });

// ── the device stays on the account, for another instance ────────────────
let ci = RPC.create_instance.call({ args: { instance: 'second', account: 'airvpn1' } });
ok('(setup) another instance is created', ci.ok === true, sprintf('%J', ci));
set(cursor(), 'second', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'D1' });
let ap3 = A.apply(cursor(), 'second');
u = cursor();
ok('the device given up is bound by another instance', ap3.state == 'success' && reg_field('second', 'id') == 'D1',
	sprintf('%J', ap3));
eq('with its key, addresses and preshared key', [ u.get('network', 'pv_second', 'private_key'),
	u.get('network', 'pv_second', 'addresses'), field_of(u, 'pv_second', 'preshared_key') ],
	[ D1.private_key, [ D1.ipv4 + '/32', D1.ipv6 + '/128' ], D1.psk ]);
eq('the two instances hold different devices', [ reg_field('main', 'id'), reg_field('second', 'id') ], [ 'D2', 'D1' ]);
calls = curl_calls();
A.create_instance(cursor(), 'third', 'airvpn1');
set(cursor(), 'third', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'D1' });
let ap4 = A.apply(cursor(), 'third');
ok('a third instance choosing a device another instance holds is refused before any request', ap4.state == 'failure' &&
	ap4.code == 'invalid_input' && index(ap4.error || '', 'device D1 is used by instance second; choose another') >= 0,
	sprintf('%J', ap4));
eq('with no request at all', curl_calls(), calls);
ok('and nothing written', R.read('third') == null && cursor().get('network', 'pv_third', 'private_key') == null &&
	scope_of('third') == null);
let del3 = A.delete_instance(cursor(), 'third');
ok('(cleanup) it is deleted', del3.ok === true || del3.reset === true, sprintf('%J', del3));

// ── deleting an instance: its device stays on the account ────────────────
calls = curl_calls();
let del = RPC.delete_instance.call({ args: { instance: 'second' } });
ok('deleting the instance works', del.ok === true && del.deleted == 'second', sprintf('%J', del));
ok('the core logs that the device stays on the account', length(filter(log_lines(), (l) =>
	index(l, RETAINED) >= 0)) == 1,
	filter(log_lines(), (l) => index(l, 'stays on your AirVPN account') >= 0));
eq('no request is made for it', curl_calls(), calls);
ok('the account still lists the device, and nothing of the instance is left', R.read('second') == null &&
	scope_of('second') == null && cursor().get('burrow', 'second') == null, account_doc());

// ── a registration refused when it is recorded ───────────────────────────
// An instance whose key is gone while its registration is still recorded (a
// clear that did not finish) asks for the device its option names now, and
// the service answers; the core refuses the other device and gives it up.
let made2 = A.create_instance(cursor(), 'alpha', 'airvpn1');
set(cursor(), 'alpha', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'D1' });
ok('(setup) an instance binds the first device', made2.ok === true && A.apply(cursor(), 'alpha').state == 'success' &&
	reg_field('alpha', 'id') == 'D1', R.read('alpha'));
u = cursor();
u.delete('network', 'pv_alpha', 'private_key');
u.commit('network');
set(u, 'alpha', { airvpn_device: 'F1' });
calls = curl_calls();
let half = A.apply(cursor(), 'alpha');
ok('a first registration of another device, while the record of the first stays, is refused', half.state == 'failure' &&
	half.code == 'busy' && index(half.error || '', 'finish clearing this instance first') >= 0 &&
	index(half.error || '', 'device D1') >= 0, sprintf('%J', half));
ok('the service was asked for it first, and the registration given up again', curl_calls() - calls == 3 &&
	length(filter(log_lines(), (l) => index(l, 'alpha: it still holds the registration of device D1 (burrow-a1b2c3); ' +
		'the new registration was given up again') >= 0)) == 1, curl_calls() - calls);
ok('the working device is left alone: its record and its preshared key', reg_field('alpha', 'id') == 'D1' &&
	psk_of('alpha', 'D1') == D1.psk && field_of(cursor(), 'pv_alpha', 'preshared_key') == D1.psk,
	psks_of('alpha'));
ok('the key of the device it does not hold is kept apart from the first one',
	psk_of('alpha', 'F1') == W.KEYPAIRS[1].psk && psk_of('alpha', 'D1') == D1.psk, psks_of('alpha'));
eq('nothing of the other device reached the interface', [ cursor().get('network', 'pv_alpha', 'private_key'),
	cursor().get('network', 'pv_alpha', 'addresses') ], [ null, [ D1.ipv4 + '/32', D1.ipv6 + '/128' ] ]);
let again = RPC.clear_credentials.call({ args: { instance: 'alpha' } });
set(cursor(), 'alpha', { airvpn_device: 'D1' });
ok('(cleanup) clearing again completes the clear, and the device binds again', again.ok === true &&
	A.apply(cursor(), 'alpha').state == 'success' && reg_field('alpha', 'id') == 'D1', sprintf('%J', again));

// The same refusal from the core's own check: another instance's record of
// the device lands after the provider has looked, before this one records.
A.create_instance(cursor(), 'gamma', 'airvpn1');
set(cursor(), 'gamma', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'F1' });
R.forget('beta');
let real_make = CTX.make;
CTX.make = function(opts) {
	let c = real_make(opts);
	let real_http = c.http;
	c.http = function(req) {
		if (index(req.url, '/generator/') >= 0)
			R.record('beta', 'airvpn', { id: 'F1', addresses: [ W.KEYPAIRS[1].ipv4 + '/32' ] }, null, null, 1, 'airvpn1');
		return real_http(req);
	};
	return c;
};
calls = curl_calls();
let late = A.apply(cursor(), 'gamma');
CTX.make = real_make;
ok('a registration whose device another instance recorded meanwhile is refused by the core', late.state == 'failure' &&
	late.code == 'invalid_input' && index(late.error || '', 'is already used by instance beta') >= 0, sprintf('%J', late));
ok('given up again without a request, and nothing written', curl_calls() - calls == 3 && R.read('gamma') == null &&
	cursor().get('network', 'pv_gamma', 'private_key') == null && reg_field('beta', 'id') == 'F1', R.read('beta'));
let gamma = I.resolve(cursor(), 'gamma');
let pg = I.call(gamma.provider, 'peer', { instance: 'gamma', settings: gamma.s, uci: cursor() },
	[ SERVERS.normalize(SAMPLE).servers[0], 'standard', null ]);
ok('the key stored for the device it does not hold builds no peer', pg.ok === false && pg.error.code == 'invalid_input',
	sprintf('%J', pg));
R.forget('beta');
let delg = A.delete_instance(cursor(), 'gamma');
ok('(cleanup) it is deleted', delg.ok === true || delg.reset === true, sprintf('%J', delg));

// ── a renewal of the device whose keys changed on the website ────────────
// The same preshared key, another private key and other addresses.
let renewed = conf_like(W.make().conf('burrow-a1b2c3'), D1, RENEWED.private_key,
	RENEWED.addresses[0] + ',' + RENEWED.addresses[1], null);
function renewed_answers(psk) {
	device_list({ D1: { wireguard_public_key: RENEWED.public_key, wireguard_ipv4: '10.128.9.2',
		wireguard_ipv6: 'fd7d:76ee:e68f:a993::9:2' } });
	answer('device=burrow-a1b2c3', 200, (psk == null) ? renewed : conf_like(renewed, D1, null, null, psk));
}
// Each renewal a moment after the last: the provider postpones the next one
// until the core confirms the last, and the daemon waits that long.
function renew_alpha() {
	clock += 4000;
	return A.renew_registration(cursor(), 'alpha');
}
// Whether the instance still runs its device on the key and the preshared
// key it had, `marked` saying whether a repair mark is expected.
function alpha_untouched(label, marked) {
	let c = cursor();
	ok(label, c.get('network', 'pv_alpha', 'private_key') == D1.private_key &&
		js(c.get('network', 'pv_alpha', 'addresses')) == js([ D1.ipv4 + '/32', D1.ipv6 + '/128' ]) &&
		field_of(c, 'pv_alpha', 'preshared_key') == D1.psk && reg_field('alpha', 'id') == 'D1' &&
		(marked ? rec_field('alpha', 'pending') != null : rec_field('alpha', 'pending') == null) &&
		psk_of('alpha', 'D1') == D1.psk, sprintf('%J', R.read('alpha')));
}
use_clock(true);
clock = time();
renewed_answers(null);
let write = R.io.write_store;
R.io.write_store = function() { return false; };
rn = renew_alpha();
R.io.write_store = write;
ok('a renewal the store cannot record fails, and the previous registration stays', rn.ok === false &&
	index(rn.error.message, 'could not be stored') >= 0, sprintf('%J', rn));
alpha_untouched('the device, its key and its preshared key are as they were');
let commit = R.io.commit_network;
R.io.commit_network = function() { return false; };
rn = renew_alpha();
R.io.commit_network = commit;
ok('a renewed key the interface cannot be given fails the same way', rn.ok === false &&
	index(rn.error.message, 'could not be written to the interface') >= 0, sprintf('%J', rn));
alpha_untouched('with the record put back and nothing marked');
// With the configuration staged as libuci stages it, so that what the
// dying call set is not what a later reader sees.
global.MOCK_UCI_STAGED = true;
global.MOCK_UCI_DURABLE = json(js(global.MOCK_UCI));
R.io.commit_network = function() { die('simulated crash'); };
let died = crashes(renew_alpha);
R.io.commit_network = commit;
u = cursor();
u.revert('network');
global.MOCK_UCI_STAGED = false;
global.MOCK_UCI_DURABLE = null;
let mark = rec_field('alpha', 'pending');
ok('a process dying between the record and the interface leaves the renewal marked', died && mark != null &&
	mark.stage == 'renew', R.read('alpha'));
alpha_untouched('the interface still runs the device on its old key and preshared key, under the mark', true);
rn = renew_alpha();
ok('the next renewal repairs it and goes through: the same device, the new key', rn.ok === true &&
	rn.registration.id == 'D1', sprintf('%J', rn));
u = cursor();
eq('the interface holds the renewed key and addresses, and the peer the same preshared key',
	[ u.get('network', 'pv_alpha', 'private_key'), u.get('network', 'pv_alpha', 'addresses'),
		field_of(u, 'pv_alpha', 'preshared_key') ],
	[ RENEWED.private_key, RENEWED.addresses, D1.psk ]);
eq('the record follows the device\'s new public key', rec_field('alpha', 'public_key'), RENEWED.public_key);
// A provider may name no public key in a renewal: the record keeps the one
// it has. The provider's answer is replaced for this one call.
let alpha_res = I.resolve(cursor(), 'alpha'), real_register = alpha_res.provider.register_key;
alpha_res.provider.register_key = function(ctx, key, prev) {
	return { ok: true, registration: { private_key: RENEWED.private_key, addresses: RENEWED.addresses,
		dns: { v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] }, id: prev.id, name: prev.name,
		refresh_at: time() + WEEK } };
};
rn = renew_alpha();
alpha_res.provider.register_key = real_register;
ok('a renewal whose registration names no public key keeps the one the record has', rn.ok === true &&
	rec_field('alpha', 'public_key') == RENEWED.public_key, sprintf('%J / %J', rn, R.read('alpha')));
ok('and nothing is marked any more', rec_field('alpha', 'pending') == null && rec_field('alpha', 'renew_owed') == null,
	R.read('alpha'));
renewed_answers(D2.psk);
calls = curl_calls();
rn = renew_alpha();
ok('a renewal whose configuration carries another preshared key is refused', rn.ok === false &&
	index(rn.error.message, 'AirVPN changed this device\'s preshared key; use Change device to set it up again') >= 0,
	sprintf('%J', rn));
u = cursor();
let keeps = u.get('network', 'pv_alpha', 'private_key') == RENEWED.private_key &&
	field_of(u, 'pv_alpha', 'preshared_key') == D1.psk && psk_of('alpha', 'D1') == D1.psk;
ok('the device keeps its key and its preshared key', keeps,
	u.get('network', 'pv_alpha', 'private_key'));
rn = A.renew_registration(cursor(), 'alpha');
ok('the daemon\'s next try is refused without a request', rn.ok === false && rn.error.code == 'busy' &&
	index(rn.error.message, 'the last renewal of this device failed') >= 0 && curl_calls() == calls + 3,
	sprintf('%J', rn));
use_clock(false);
api();

// ── two processes registering one device at once: one record ─────────────
A.create_instance(cursor(), 'pa', 'airvpn1');
A.create_instance(cursor(), 'pb', 'airvpn1');
for (let n in [ 'pa', 'pb' ])
	set(cursor(), n, { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'F1' });
share();
for (let f in [ 'pa', 'pb', 'writing' ])
	unlink(WORK + '/' + f);
child('-D mode=register -D name=pa -D slow=' + WORK + '/writing', WORK + '/pa');
ok('(setup) the first process is writing its record', until(() => readfile(WORK + '/writing') != null, 10000));
child('-D mode=register -D name=pb', WORK + '/pb');
let ra = answer_of(WORK + '/pa'), rb = answer_of(WORK + '/pb');
ok('the first process records the device', type(ra) == 'object' && ra.ok === true, sprintf('%J', ra));
ok('the second is refused by the core, after the provider let both through', type(rb) == 'object' && rb.ok === false &&
	rb.error.code == 'invalid_input' && index(rb.error.message, 'is already used by instance pa') >= 0, sprintf('%J', rb));
let holders = [];
for (let name, r in R.all())
	if (type(r) == 'object' && type(r.registration) == 'object' && r.registration.id == 'F1')
		push(holders, name);
eq('one record of the device', sort(holders), [ 'pa' ]);
eq('each process stored the device\'s key for its own instance',
	[ psk_of('pa', 'F1'), psk_of('pb', 'F1') ], [ W.KEYPAIRS[1].psk, W.KEYPAIRS[1].psk ]);
for (let n in [ 'pa', 'pb' ]) {
	let d = A.delete_instance(cursor(), n);
	ok('(cleanup) ' + n + ' is deleted', d.ok === true || d.reset === true, sprintf('%J', d));
}

// ── device ids of every accepted length ──────────────────────────────────
// A store field name may be 64 characters, as a device id may, so the keys
// are kept in one field by the full id. The two longest ids share their
// first sixty characters, and the last device has the first one's keypair
// with another preshared key.
{
	let shared = sprintf('%060d', 4), long = [
		[ 'a', 'long1', W.KEYPAIRS[0], W.KEYPAIRS[0].psk ],
		[ sprintf('%050d', 1), 'long50', W.KEYPAIRS[1], W.KEYPAIRS[1].psk ],
		[ sprintf('%060d', 2), 'long60', W.KEYPAIRS[2], W.KEYPAIRS[2].psk ],
		[ shared + 'x', 'long61', W.KEYPAIRS[3], W.KEYPAIRS[3].psk ],
		[ shared + 'xyzw', 'long64', W.KEYPAIRS[0], W.KEYPAIRS[1].psk ]
	];
	let extra = [];
	for (let l in long) {
		let n = index(W.KEYPAIRS, l[2]);
		answer('device=' + l[1], 200, conf_like(W.make().conf(DEVICES[n].name), l[2], null, null, l[3]));
		let d = json(js(DEVICES[2]));
		d.id = l[0];
		d.name = l[1];
		d.wireguard_ipv4 = l[2].ipv4;
		d.wireguard_ipv6 = l[2].ipv6;
		d.wireguard_public_key = l[2].public_key;
		push(extra, d);
	}
	device_list({}, extra);
	for (let l in long) {
		let inst = 'len' + length(l[0]), want = {};
		want[l[0]] = l[3];
		A.create_instance(cursor(), inst, 'airvpn1');
		set(cursor(), inst, { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: l[0] });
		ap = A.apply(cursor(), inst);
		u = cursor();
		ok(sprintf('a device id of %d characters binds, its peer built from the stored key', length(l[0])),
			ap.state == 'success' && reg_field(inst, 'id') == l[0] && field_of(u, 'pv_' + inst, 'preshared_key') == l[3],
			sprintf('%J', ap));
		eq('and its key is kept under the full id', psks_of(inst), want);
		rn = A.renew_registration(cursor(), inst);
		ok('a renewal finds it again', rn.ok === true && rn.registration.id == l[0], sprintf('%J', rn));
	}
	let lines = [];
	let ctx = CTX.make({ provider: 'airvpn', scope: { kind: 'account', id: 'airvpn1' }, instance: 'len61', options: {},
		sink: function(line) { push(lines, line); } });
	ctx.log('the keys ' + long[3][3] + ' and ' + long[4][3] + ' in one line');
	ok('every key kept in that one field is a secret to the log: the core\'s redaction removes each of them',
		length(lines) == 1 && index(lines[0], '<redacted>') >= 0 && !quoted(lines[0], [ long[3][3], long[4][3] ]), lines);
	for (let l in long) {
		let d = A.delete_instance(cursor(), 'len' + length(l[0]));
		ok('(cleanup) the instance is deleted', d.ok === true || d.reset === true, sprintf('%J', d));
	}
	api();
}

// ── a renewal the core cannot finish ─────────────────────────────────────
// The provider answers a renewal before the core records it and gives the
// interface its key. When either fails the record stays due, and the daemon
// asks again on its next tick: the answer is not confirmed then, and the
// backoff holds as it does after a refusal. The provider's clock is driven
// here, thirty seconds a tick.
{
	A.create_instance(cursor(), 'beta', 'airvpn1');
	set(cursor(), 'beta', { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: 'F1' });
	use_clock(true);
	clock = time();
	ap = A.apply(cursor(), 'beta');
	ok('(setup) an instance binds the third device', ap.state == 'success' && reg_field('beta', 'id') == 'F1',
		sprintf('%J', ap));
	let F1 = W.KEYPAIRS[1];
	// Ten minutes of ticks: a renewal at the first and one five minutes later,
	// every tick between and after it refused.
	let quiet = [ 3 ];
	for (let t = 30; t < 300; t += 30)
		push(quiet, 0);
	push(quiet, 3);
	for (let t = 330; t <= 600; t += 30)
		push(quiet, 0);
	for (let kind in [ 'record', 'commit' ]) {
		if (kind == 'commit') {
			device_list({ F1: { wireguard_public_key: RENEWED.public_key, wireguard_ipv4: '10.128.9.2',
				wireguard_ipv6: 'fd7d:76ee:e68f:a993::9:2' } });
			answer('device=phone', 200, conf_like(W.make().conf('phone'), F1, RENEWED.private_key,
				RENEWED.addresses[0] + ',' + RENEWED.addresses[1], null));
		}
		// A record past its renewal time, as the daemon finds one.
		clock += 20000;
		make_due('beta');
		let writer = R.io.write_store, commit = R.io.commit_network;
		if (kind == 'record')
			R.io.write_store = function() { return false; };
		else
			R.io.commit_network = function() { return false; };
		let t0 = clock, counts = [], codes = [];
		for (let t = 0; t <= 600; t += 30) {
			clock = t0 + t;
			let before = curl_calls();
			let got = A.renew_registration(cursor(), 'beta', 0, true);
			push(counts, curl_calls() - before);
			if (curl_calls() == before)
				push(codes, (got.error != null) ? got.error.code : null);
		}
		eq('while the core cannot ' + kind + ' the renewal, ten minutes of due-only ticks ask twice', counts, quiet);
		ok('and every other tick is refused as busy', length(codes) == 19 && !length(filter(codes, (c) => c != 'busy')),
			codes);
		eq('the second window is twice the first', [ backoff_of('beta').wait, backoff_of('beta').after ],
			[ 600, t0 + 900 ]);
		let steps = [];
		for (let at in [ 900, 2100, 4500 ]) {
			clock = t0 + at;
			let before = curl_calls();
			A.renew_registration(cursor(), 'beta', 0, true);
			push(steps, [ curl_calls() - before, backoff_of('beta').wait ]);
		}
		eq('one attempt after each window, the wait doubling', steps, [ [ 3, 1200 ], [ 3, 2400 ], [ 3, 4800 ] ]);
		R.io.write_store = writer;
		R.io.commit_network = commit;
		// With the core whole again the next renewal is recorded. A renewal
		// right after it is not held by the window the recorded one armed:
		// the core hands that one back, which confirms it.
		clock += 20000;
		make_due('beta');
		calls = curl_calls();
		rn = A.renew_registration(cursor(), 'beta', 0, true);
		ok('with the core whole again the renewal goes through and is recorded (' + kind + ')', rn.ok === true &&
			curl_calls() - calls == 3 && rec_field('beta', 'pending') == null, sprintf('%J', rn));
		clock += 60;
		make_due('beta');
		calls = curl_calls();
		rn = A.renew_registration(cursor(), 'beta', 0, true);
		ok('and the renewal right after it, which the core handed back, is not held by that window: it goes out ' +
			'at once, from the base wait (' + kind + ')', rn.ok === true && curl_calls() - calls == 3 &&
			backoff_of('beta').wait == 300, backoff_of('beta'));
	}
	// The guard itself cannot be kept: the instance's store refuses every
	// write. Then no renewal is admitted at all, whatever the core would do.
	use_clock(true, true);
	for (let kind in [ 'record', 'commit' ]) {
		make_due('beta');
		let writer = R.io.write_store, commit = R.io.commit_network;
		if (kind == 'record')
			R.io.write_store = function() { return false; };
		else
			R.io.commit_network = function() { return false; };
		let counts = [], codes = [];
		for (let i = 0; i < 3; i++) {
			clock += 30;
			let before = curl_calls();
			let got = A.renew_registration(cursor(), 'beta', 0, true);
			push(counts, curl_calls() - before);
			push(codes, (got.error != null) ? got.error.code : null);
		}
		eq('while the store refuses the guard no request is made (' + kind + ')', counts, [ 0, 0, 0 ]);
		ok('and every tick is refused in burrow\'s own words (' + kind + ')',
			sprintf('%J', codes) == sprintf('%J', [ 'provider', 'provider', 'provider' ]), codes);
		R.io.write_store = writer;
		R.io.commit_network = commit;
	}
	use_clock(true);
	make_due('beta');
	calls = curl_calls();
	rn = A.renew_registration(cursor(), 'beta', 0, true);
	ok('with the store writable again the renewal is admitted and recorded', rn.ok === true &&
		curl_calls() - calls == 3 && rec_field('beta', 'pending') == null, sprintf('%J', rn));
	use_clock(false);
	api();
}

// ── where the secrets are ────────────────────────────────────────────────
function private_keys() {
	let out = [ RENEWED.private_key ];
	for (let k in W.KEYPAIRS)
		push(out, k.private_key);
	return out;
}
// Which kind of secret a value holds, if any.
function kind_of(value) {
	let text = js(value);
	if (index(text, W.KEY) >= 0 || index(text, W.OTHER_KEY) >= 0)
		return 'the API key';
	if (quoted(text, private_keys()))
		return 'a private key';
	return quoted(text, SECRETS) ? 'a preshared key' : null;
}
// What is where it does not belong, after a stage: the log lines of a
// second process are given with `logs`.
function problems_in(logs) {
	let problems = [];
	for (let pkg, sections in (global.MOCK_UCI || {}))
		for (let name, section in sections) {
			let type = section['.type'];
			for (let k, v in section) {
				if (k == '.type')
					continue;
				let kind = kind_of(v);
				if (kind == null)
					continue;
				let allowed = (pkg == 'network' && type == 'interface' && k == 'private_key' && kind == 'a private key') ||
					(pkg == 'network' && substr(type, 0, 10) == 'wireguard_' && k == 'preshared_key' && kind == 'a preshared key');
				if (!allowed)
					push(problems, sprintf('%s in %s.%s.%s', kind, pkg, type, k));
			}
		}
	if (quoted(readfile(R.STORE) || '', SECRETS))
		push(problems, 'a secret in the registration store');
	if (quoted(readfile(ACCOUNT) || '', private_keys()))
		push(problems, 'a private key in the provider\'s store');
	if (quoted(join('\n', log_lines()), SECRETS) || quoted(join('\n', logs || []), SECRETS))
		push(problems, 'a secret in the log');
	let argv = join('\n', [ readfile(RUN + '/curl-argv') || '', readfile(STATE + '/wg-calls') || '' ]);
	if (quoted(argv, SECRETS))
		push(problems, 'a secret in a command line');
	// The scripted answers, the request the stub kept a copy of, the wg
	// table, this test's own files and the provider's own store (checked for
	// private keys above; the API key and the preshared keys belong in it)
	// are not the router's other files.
	let skip = [ RESPONSES, WORK, STATE + '/wg-pubkeys', RUN + '/curl-config', RUN + '/curl-body', ACCOUNT ];
	for (let f in files_under(RUN, skip))
		if (!RUN_BEFORE[f] && quoted(readfile(f) || '', SECRETS))
			push(problems, 'a secret in ' + f);
	for (let f in files_under(STATE, skip))
		if (!STATE_BEFORE[f] && quoted(readfile(f) || '', SECRETS))
			push(problems, 'a secret in ' + f);
	return problems;
}
function scan(stage, logs) {
	let problems = problems_in(logs);
	ok('after ' + stage + ': the API key is in no package, no command line and no log line; a private key is only on ' +
		'its interface, and a preshared key only on its peer and in the root-only store', !length(problems), problems);
}
// The scan itself is held to find a key which is not where it belongs.
global.MOCK_UCI.firewall.planted = { '.type': 'rule', comment: D2.psk };
let planted = problems_in([]);
delete global.MOCK_UCI.firewall.planted;
ok('(setup) the scan finds a key put where it does not belong', length(planted) == 1 &&
	index(planted[0], 'a preshared key in firewall.rule.comment') == 0, planted);
scan('the applies, the renewal and the deletions', []);
ok('the core\'s log tells the story without any key', length(filter(log_lines(), (l) =>
	index(l, 'registered a key for main with AirVPN') >= 0)) == 2 && length(filter(log_lines(), (l) =>
	index(l, 'renewed the key registration of main') >= 0)) == 1 && length(filter(log_lines(), (l) =>
	index(l, 'cleared the WireGuard identity of main') >= 0)) == 1, length(log_lines()));

// ── a reload: the daemon's work for each instance, run again ─────────────
let RECOVER = require('burrow.recover');
for (let name in [ 'main', 'alpha' ]) {
	let cu = A.catch_up(cursor(), name, I.resolve(cursor(), name));
	ok('(setup) the catch-up of ' + name + ' goes through', type(cu) == 'object' && cu.ok !== false, sprintf('%J', cu));
	let t = RECOVER.tick(name, cursor());
	ok('(setup) the recovery\'s step for ' + name + ' runs', t == null || type(t) == 'object', sprintf('%J', t));
}
scan('a reload', []);

// ── a reboot: a fresh process finds only what was committed ──────────────
share();
for (let name in [ 'main', 'alpha' ]) {
	unlink(WORK + '/boot-' + name);
	child('-D mode=boot -D name=' + name + ' -D log=' + WORK + '/boot-' + name + '.log', WORK + '/boot-' + name);
	answer_of(WORK + '/boot-' + name, 30000);
}
scan('a simulated reboot', split(readfile(WORK + '/boot-main.log') || '', '\n'));
ok('the peer and the key survived the reboot as they were', field_of(cursor(), 'burrow', 'preshared_key') == D2.psk &&
	cursor().get('network', 'burrow', 'private_key') == D2.private_key);

// ── the wg stub hands its stdin to no other command ──────────────────────
// Every command it might run is replaced by one which writes down its
// arguments before doing its work.
{
	let bin = WORK + '/bin';
	mkdir(bin);
	for (let tool in [ 'awk', 'sed', 'grep', 'cut', 'tr', 'sort', 'head', 'tail', 'cat', 'wc' ]) {
		let p = popen('command -v ' + tool, 'r'), path = trim((p ? p.read('all') : '') || '');
		if (p)
			p.close();
		writefile(bin + '/' + tool, '#!/bin/sh\nprintf \'%s\\n\' "$0 $*" >> ' + WORK + '/spy-argv.log\n' +
			(length(path) ? 'exec ' + path + ' "$@"\n' : 'exit 127\n'));
		chmod(bin + '/' + tool, 0o755);
	}
	unlink(WORK + '/spy-argv.log');
	writefile(WORK + '/key', D1.private_key);
	let p = popen('PATH=' + bin + ':$PATH BURROW_STATE_DIR=' + STATE + ' wg pubkey < ' + WORK + '/key', 'r');
	let out = (p ? p.read('all') : '') || '';
	if (p)
		p.close();
	let seen = readfile(WORK + '/spy-argv.log') || '';
	eq('the stub still answers the public key of the key on its stdin', trim(out), D1.public_key);
	ok('and that key is in the arguments of no command it runs', !quoted(seen, [ D1.private_key ]), seen);
}

// ── cleanup ──────────────────────────────────────────────────────────────
RT.netifd_dump = real_dump;
Cm.log_to('/dev/stderr');
system([ 'rm', '-rf', RESPONSES, WORK ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(STATE + '/wg-pubkeys');
unlink(STATE + '/wg-calls');
unlink(R.STORE);
unlink(ACCOUNT);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN CORE TESTS PASSED');
exit(fails ? 1 : 0);
