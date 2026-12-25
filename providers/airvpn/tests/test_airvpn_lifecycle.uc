#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// An instance's device through every way it can go, driven by the core as
// it runs on a router: the production context, the real rpcd methods
// (apply, clear, delete, move, sign-out, account removal and the device
// relays), the daemon's renewal, the curl stub answering the device service
// from the state the test keeps (helpers/panel-account.uc), and second
// processes where two operations meet or one of them stops halfway. It runs
// in a child process whose `ip` and `nft` are models (helpers/kernel.uc),
// and so do the second processes: the host's are never run.
//
// Each section starts from the same account: Default, F1 (a phone), D1
// burrow-a1b2c3 bound by instance `a`, and D2 burrow-d4e5f6 unused. It ends
// by stating the devices the account lists and what the core holds.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 unless it names another (mocks/uci.uc,
// MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, stat, lsdir, chmod, popen } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const KERNEL = loadfile(ROOT + '/burrow/tests/helpers/kernel.uc')();
KERNEL.modelled(sourcepath());
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const PANEL = loadfile(HERE + '/helpers/panel-account.uc')();
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');
const ROT = require('burrow.rotate');
const CTX = require('burrow.ctx');
const Cm = require('burrow.common');
const SERVERS = require('burrow.provider.airvpn.servers');
const SHAPES = require('burrow.provider.airvpn.shapes');
const RPC = loadfile(global.RPCD)().burrow;

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';
const WORK = RUN + '/airvpn-lifecycle';
const PANEL_STATE = WORK + '/panel-state.json';
const ACCOUNT = STATE + '/accounts/airvpn1.json';
// A second account of the same provider, signed in with a key of its own.
const KEY_B = 'fakeAPIkeyB0000000';
const D1 = W.KEYPAIRS[2], D2 = W.KEYPAIRS[3];
const START = [ 'Default', 'F1', 'D1', 'D2' ];
const NEW_NAME_URL = 'New%20device';
let drawn = 0;
function counting() {
	drawn++;
	return chr(0) + chr(0) + chr(drawn);
}

let hooks = { responses: RESPONSES, random: counting, dry: null, pause: null, die_on: null };
let panel = PANEL.make(hooks);
panel.install();
// Every request a context of this process makes, in order, before the
// scripted service sees it: { method, service, action }.
let trace = [];
{
	let made = CTX.make;
	CTX.make = function(o) {
		let c = made(o);
		let h = c.http;
		c.http = function(req) {
			if (type(req) == 'object' && type(req.url) == 'string') {
				let m = match(req.url, /\/api\/([a-z]+)\//);
				push(trace, { method: req.method, service: m ? m[1] : req.url,
					action: (type(req.form) == 'object') ? req.form.action : null });
			}
			return h(req);
		};
		return c;
	};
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
function js(v) {
	return sprintf('%J', v);
}
function until(cond, ms) {
	for (let t = 0; t < ms; t += 50) {
		if (cond())
			return true;
		sleep(50);
	}
	return cond();
}
function from(list, n) {
	let out = [];
	for (let i = n; i < length(list); i++)
		push(out, list[i]);
	return out;
}
function curl_calls() {
	return length(filter(split(readfile(RUN + '/curl-calls') || '', '\n'), (l) => length(l)));
}
// The services asked since `n` requests of the trace, and the device
// actions among them.
function services(n) {
	return map(from(trace, n), (t) => t.service);
}
function posts(n) {
	return map(filter(from(trace, n), (t) => t.method == 'POST'), (t) => t.action);
}
function answer(key, status, body) {
	writefile(RESPONSES + '/' + key, status + '\n' + ((type(body) == 'string') ? body : sprintf('%J', body)) + '\n');
}
function config() {
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN },
		airvpn1: { '.type': 'account', '.name': 'airvpn1', provider: 'airvpn', label: 'airvpn', n: '1' },
		airvpn2: { '.type': 'account', '.name': 'airvpn2', provider: 'airvpn', label: 'airvpn two', n: '2' } },
		network: {}, firewall: {}, dhcp: {} };
	return cursor();
}
function set(uci, section, extra) {
	for (let k, v in extra)
		uci.set('burrow', section, k, v);
	uci.commit('burrow');
}
function instance(name, device, account) {
	let made = A.create_instance(cursor(), name, account || 'airvpn1');
	set(cursor(), name, { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: device });
	return made;
}
function instances() {
	let out = [];
	for (let name, s in (global.MOCK_UCI.burrow || {}))
		if (type(s) == 'object' && s['.type'] == 'instance')
			push(out, name);
	return out;
}
function entry_of(res, id) {
	for (let d in ((type(res) == 'object' && type(res.devices) == 'array') ? res.devices : []))
		if (d.id == id)
			return d;
	return {};
}
function peer_of(c, iface) {
	let p = null;
	c.foreach('network', 'wireguard_' + iface, function(sec) { p = sec; });
	return p;
}
function field_of(c, iface, k) {
	let p = peer_of(c, iface);
	return (p != null) ? p[k] : null;
}
function reg_field(name, k) {
	let rec = R.read(name);
	return (rec != null && type(rec.registration) == 'object') ? rec.registration[k] : null;
}
// The instances whose records hold device `id`, current or a repair's.
function holders(id) {
	let out = [];
	for (let name, r in R.all())
		if (type(r) == 'object' && type(r.registration) == 'object' && r.registration.id == id)
			push(out, name);
	return sort(out);
}
function account_doc(path) {
	try {
		return json(readfile(path || ACCOUNT) || 'null');
	} catch (e) {
		return null;
	}
}
// What the account lists now, by id: the devices which are not deleted,
// once the service has worked its queue up to the test's clock.
function listed(world) {
	let w = world || panel.world;
	let r = w.respond({ method: 'GET', url: W.BASE + '/devices/', headers: { 'API-KEY': w.key } });
	let docs = (type(r) == 'object' && type(r.body) == 'object' && type(r.body.devices) == 'array') ? r.body.devices : [];
	return map(filter(docs, (d) => d.status != 'deleted'), (d) => d.id);
}
function name_of(id, world) {
	for (let d in (world || panel.world).devices)
		if (d.id == id)
			return d.name;
	return null;
}
function devices_are(label, want, world) {
	eq('devices on the account afterwards: ' + label, listed(world), want);
}
// The rpcd methods the page has.
function detail(account) {
	return RPC.provider_rpc.call({ args: { account: account || 'airvpn1', method: 'devices_detail', args: {} } });
}
function create() {
	let res = RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'create_device', args: {} } });
	if (type(res) == 'object' && res.ok === true)
		for (let d in panel.world.devices)
			if (d.id == res.id)
				d.keypair = 1;
	return res;
}
function rename(id, name) {
	return RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'rename_device',
		args: { id: id, name: name } } });
}
function restore(id) {
	return RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'restore_device', args: { id: id } } });
}
function remove(id, account) {
	return RPC.remove_device.call({ args: { account: account || 'airvpn1', id: id } });
}
function apply(name) {
	return RPC.apply.call({ args: { instance: name } });
}
function ready_now(id) {
	for (let d in panel.world.devices)
		if (d.id == id && d.status == 'create')
			d.created_at = panel.now() - W.READY_AFTER - 1;
}
// A device burrow adds through the page, ready at once and with the keypair
// the generator's canned answers have, so an instance can bind it.
function burrow_device() {
	let id = create().id;
	ready_now(id);
	return id;
}
function make_due(name) {
	let seed = R.read(name);
	seed.renew_owed = true;
	R.restore(name, seed);
}
// A second process of the helper, answering into `out`. `bare` leaves the
// provider's package out of its module path, as on a router it was removed
// from.
function child(args, out, bare) {
	let lib = bare ? '' : sprintf('-L \'%s\'', HERE + '/../files/usr/share/ucode/*.uc');
	let cmd = sprintf('BURROW_MOCK_UCI=%s %s %s %s -D out=%s -D panel=%s -D state=%s %s -S %s/register-process.uc',
		WORK + '/uci.json', getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', lib, out, HERE + '/helpers',
		PANEL_STATE, args, HERE + '/helpers');
	system([ '/bin/sh', '-c', cmd + ' >>' + WORK + '/child.log 2>&1 &' ]);
}
function answer_of(out, ms) {
	until(() => length(readfile(out)) > 0, ms || 20000);
	let raw = readfile(out);
	panel.load(PANEL_STATE);
	try {
		return json(raw);
	} catch (e) {
		return raw;
	}
}
function rpc_args(args) {
	let f = WORK + '/args-' + length(lsdir(WORK) || []) + '.json';
	writefile(f, sprintf('%J', args));
	return f;
}
function share() {
	writefile(WORK + '/uci.json', sprintf('%J', global.MOCK_UCI));
	panel.save(PANEL_STATE);
}
function marker(name) {
	let path = WORK + '/' + name;
	unlink(path);
	return path;
}
function crashes_logged() {
	return length(split(readfile(WORK + '/child.log') || '', 'simulated crash')) - 1;
}
// The configuration a second process left committed, taken as this one's.
function take_uci(path) {
	let doc = null;
	try {
		doc = json(readfile(path) || 'null');
	} catch (e) {
		doc = null;
	}
	if (type(doc) == 'object')
		global.MOCK_UCI = doc;
	return type(doc) == 'object';
}
function ctx_of(account) {
	return CTX.make({ provider: 'airvpn', scope: { kind: 'account', id: account || 'airvpn1' }, options: {} });
}

// The starting account: every instance gone, the registration store empty,
// the service as it was, nothing left in the account scope but the session,
// and instance `a` bound to D1.
function fresh() {
	for (let name in instances())
		A.delete_instance(cursor(), name);
	unlink(R.STORE);
	let w = W.make({ now: panel.now });
	panel.world.devices = w.devices;
	panel.world.actions = [];
	panel.world.made = 0;
	for (let knob in [ 'action_reply', 'silent', 'done_reply' ])
		panel.world[knob] = {};
	panel.world.lose = null;
	panel.world.add_answer = null;
	panel.world.devices_error = null;
	let c = ctx_of('airvpn1');
	for (let k in [ 'restore_names', 'delete_not_sent', 'cooldown_until' ])
		c.secrets.delete(k);
	unlink(RUN + '/curl-uplink-fail');
	instance('a', 'D1');
	let ap = A.apply(cursor(), 'a');
	return ap.state == 'success' && reg_field('a', 'id') == 'D1';
}

// run.sh shares one state directory and one run directory between its
// tests. The last section removes the account, which the core records for
// good: the record is put back as it was at the end, for the tests after
// this one.
const DELETED_BEFORE = readfile(Cm.ACCOUNTS_DELETED);
system([ 'rm', '-rf', RESPONSES, WORK ]);
mkdir(WORK);
unlink(R.STORE);
unlink(ACCOUNT);
unlink(STATE + '/accounts/airvpn2.json');
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
writefile(STATE + '/wg-pubkeys', join('\n', map(W.KEYPAIRS, (k) => k.private_key + ' ' + k.public_key)) + '\n');
unlink(STATE + '/wg-calls');
let real_dump = RT.netifd_dump;
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth0', metric: 0,
		route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
RT.stack_refusal = function(dev) { return null; };
Cm.log_to(WORK + '/core.log');
mkdir(RESPONSES);
answer('userinfo', 200, { result: 'ok', user: { login: 'fixture-user', premium: true,
	expiration_unix: time() + 30 * 86400 }, sessions: [] });
answer('status', 200, SAMPLE);
for (let name in [ 'Default', 'phone', 'burrow-a1b2c3', 'burrow-d4e5f6' ])
	answer('device=' + name, 200, W.make().conf(name));
// The devices burrow adds have the keypair of the account's second one.
answer('device=' + NEW_NAME_URL, 200, W.make().conf('phone'));
for (let i = 1; i <= 40; i++)
	answer('device=burrow-' + sprintf('%06x', i), 200, W.make().conf('phone'));

let uci = config();
let lr = RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
ok('(setup) signing in works through rpcd and the production context', lr.ok === true, sprintf('%J', lr));
let rf = CACHE.refresh(uci, 'airvpn');
ok('(setup) the core refreshes the server list', rf.ok === true, sprintf('%J', rf));
ok('(setup) instance a is bound to D1', fresh(), sprintf('%J', R.read('a')));

// ── a core without the registration reader ───────────────────────────────
// The module copied by hand beside a core which has no
// account_registrations: every call that binds, builds a peer from or
// changes a device is refused before anything is asked of the service.
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D2');
	let res_a = I.resolve(cursor(), 'a');
	let old = CTX.make;
	CTX.make = function(o) {
		let c = old(o);
		delete c.account_registrations;
		return c;
	};
	let calls = curl_calls(), n = length(trace), store = readfile(R.STORE);
	let got = {
		'an apply of a new instance': apply('b'),
		'a renewal': RPC.key_renew.call({ args: { instance: 'a' } }),
		'the device list': detail(),
		'adding a device': RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'create_device',
			args: {} } }),
		'renaming a device': rename('D2', 'renamed'),
		'restoring a device': restore('D2'),
		'removing a device': remove('D2'),
		'the peer': I.call(res_a.provider, 'peer', { instance: 'a', settings: res_a.s, uci: cursor() },
			[ SERVERS.normalize(SAMPLE).servers[0], 'standard', null ])
	};
	CTX.make = old;
	for (let what, r in got) {
		let msg = (type(r) == 'object') ? ((type(r.error) == 'object') ? r.error.message : r.error) : null;
		let code = (type(r) == 'object') ? ((type(r.error) == 'object') ? r.error.code : r.code) : null;
		ok(what + ' is refused as needing a newer core', r != null && r.ok !== true && r.state != 'success' &&
			code == 'unsupported' && index(msg || '', 'needs burrow core >= 0.4.0') >= 0, sprintf('%J', r));
	}
	eq('and nothing was asked of the service', [ curl_calls() - calls, length(trace) - n ], [ 0, 0 ]);
	ok('nothing was recorded: a keeps D1, b holds nothing', readfile(R.STORE) == store &&
		reg_field('a', 'id') == 'D1' && R.read('b') == null, R.all());
	devices_are('Default, F1, D1 and D2', START);
}

// ── installing the provider beside the others ────────────────────────────
// What rpcd tells the page about the other providers is the same with the
// provider installed and without it; the provider appears only with it.
{
	let script = WORK + '/providers.uc';
	writefile(script, 'print(sprintf(\'%J\', loadfile(global.rpcd)().burrow.providers.call({ args: {} })));\n');
	let libs = [];
	for (let p in sort(lsdir(ROOT + '/providers') || []))
		if (p != 'airvpn' && stat(ROOT + '/providers/' + p + '/files/usr/share/ucode') != null)
			push(libs, sprintf('-L \'%s/providers/%s/files/usr/share/ucode/*.uc\'', ROOT, p));
	let own = sprintf('-L \'%s\'', HERE + '/../files/usr/share/ucode/*.uc');
	let run_one = function(with_it) {
		share();
		let p = popen(sprintf('BURROW_MOCK_UCI=%s %s %s %s %s -D rpcd=%s -S %s 2>>%s', WORK + '/uci.json',
			getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', join(' ', libs), with_it ? own : '', global.RPCD,
			script, WORK + '/child.log'), 'r');
		let out = p ? p.read('all') : '';
		if (p)
			p.close();
		try {
			return json(out).providers;
		} catch (e) {
			return null;
		}
	};
	let without = run_one(false), with_it = run_one(true);
	let by_id = function(list) {
		let out = {};
		for (let e in (list || []))
			out[e.id] = js(e);
		return out;
	};
	let a = by_id(without), b = by_id(with_it);
	let others = filter(keys(b), (id) => id != 'airvpn');
	ok('(setup) rpcd lists the other providers of the repository', length(keys(a)) >= 5 && a.airvpn == null,
		keys(a));
	eq('with the provider installed rpcd lists exactly one provider more', sort(keys(b)),
		sort([ ...keys(a), 'airvpn' ]));
	ok('and what it tells of every other provider is byte for byte the same',
		length(others) == length(keys(a)) && !length(filter(others, (id) => a[id] != b[id])),
		filter(others, (id) => a[id] != b[id]));
	let entry = json(b.airvpn || '{}');
	ok('the provider is listed with its rpc table and exclusive devices', entry.name == 'AirVPN' &&
		entry.unavailable == null && entry.capabilities.exclusive_devices === true &&
		js(sort(map(entry.rpc, (r) => r.name + ':' + r.access))) == js([ 'create_device:write',
			'devices_detail:read', 'rename_device:write', 'restore_device:write' ]), entry);
}

// ── moving an instance to another account of the provider ────────────────
// The device stays with the first account; on the second the instance's
// choice names a device which is not there.
let B = panel.account(KEY_B);
B.devices = [ { id: 'B0', name: 'Default', description: '', status: 'ready', version: 'sha512', renew_counter: 0,
	renew_first_unix: 0, renew_last_unix: 0, vpn_attempt_unix: 0, vpn_attempt_message: '', vpn_last_from_unix: 0,
	vpn_last_to_unix: 0, wireguard_ipv4: W.KEYPAIRS[0].ipv4, wireguard_ipv6: W.KEYPAIRS[0].ipv6,
	wireguard_public_key: W.KEYPAIRS[0].public_key, keypair: 0 } ];
lr = RPC.login.call({ args: { account: 'airvpn2', payload: { token: KEY_B } } });
ok('(setup) the second account signs in with its own key', lr.ok === true, sprintf('%J', lr));
{
	ok('(setup) the starting account', fresh());
	let n = length(trace);
	let mv = RPC.set_instance_account.call({ args: { instance: 'a', account: 'airvpn2' } });
	ok('the move goes through', type(mv) == 'object' && mv.ok === true, sprintf('%J', mv));
	ok('a is on the second account with no registration', cursor().get('burrow', 'a', 'account') == 'airvpn2' &&
		R.read('a') == null && cursor().get('network', 'pv_a', 'private_key') == null, R.read('a'));
	eq('and nothing was asked of either account', posts(n), []);
	let b_log = length(B.log), a_log = length(panel.world.log);
	n = length(trace);
	let ap = apply('a');
	ok('its choice, the first account\'s D1, is refused on the second: it no longer exists there',
		ap.state == 'failure' && ap.code == 'invalid_input' &&
		index(ap.error || '', 'the chosen AirVPN device no longer exists; choose another') >= 0, sprintf('%J', ap));
	eq('asked of the second account\'s list only, and never of the generator', [ services(n),
		length(B.log) - b_log, length(panel.world.log) - a_log ], [ [ 'devices' ], 1, 0 ]);
	ok('and nothing is recorded or written', R.read('a') == null &&
		cursor().get('network', 'pv_a', 'private_key') == null);
	devices_are('the first account keeps Default, F1, D1 and D2', START);
	devices_are('the second keeps its own', [ 'B0' ], B);
	instance('b', 'D1');
	ap = apply('b');
	ok('the first account\'s D1 is free for its other instances', ap.state == 'success' && reg_field('b', 'id') == 'D1',
		sprintf('%J', ap));
	set(cursor(), 'a', { airvpn_device: 'B0' });
	ap = apply('a');
	ok('once the user chooses a device of the second account the instance binds it', ap.state == 'success' &&
		reg_field('a', 'id') == 'B0' && (R.read('a') || {}).account == 'airvpn2', sprintf('%J', [ ap, R.read('a') ]));
	eq('with no device action on either account', [ length(panel.world.actions), length(B.actions) ], [ 0, 0 ]);
}

// ── clear the credentials, then apply ────────────────────────────────────
{
	ok('(setup) the starting account', fresh());
	let n = length(trace);
	let cl = RPC.clear_credentials.call({ args: { instance: 'a' } });
	ok('the clear goes through and says the device stays on the account', cl.ok === true &&
		index(cl.retained || '', 'The device burrow-a1b2c3 stays on your AirVPN account') == 0, sprintf('%J', cl));
	eq('without a request', services(n), []);
	n = length(trace);
	let ap = apply('a');
	let c = cursor();
	ok('the next apply registers D1 again', ap.state == 'success' && reg_field('a', 'id') == 'D1', sprintf('%J', ap));
	eq('with the same key, addresses and preshared key', [ c.get('network', 'pv_a', 'private_key'),
		c.get('network', 'pv_a', 'addresses'), field_of(c, 'pv_a', 'preshared_key') ],
		[ D1.private_key, [ D1.ipv4 + '/32', D1.ipv6 + '/128' ], D1.psk ]);
	eq('asking the list, the server list and the generator, and no device action', [ services(n), posts(n) ],
		[ [ 'devices', 'status', 'generator' ], [] ]);
	panel.advance(W.READY_AFTER + 1);
	devices_are('Default, F1, D1 and D2, also once the service has worked its queue', START);
}

// ── sign out, sign in, apply ─────────────────────────────────────────────
{
	ok('(setup) the starting account', fresh());
	let before = R.read('a');
	let lo = RPC.logout.call({ args: { account: 'airvpn1' } });
	ok('(setup) the sign-out goes through, the tunnel stopped first', lo.ok === true, sprintf('%J', lo));
	lr = RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
	ok('(setup) and the sign-in', lr.ok === true, sprintf('%J', lr));
	let n = length(trace);
	let ap = apply('a');
	let c = cursor();
	ok('the apply connects a again on D1', ap.state == 'success' && reg_field('a', 'id') == 'D1' &&
		c.get('network', 'pv_a', 'private_key') == D1.private_key &&
		field_of(c, 'pv_a', 'preshared_key') == D1.psk, sprintf('%J', ap));
	ok('from the registration it had: no registration asked for', !length(filter(services(n),
		(s) => s == 'devices' || s == 'generator')) && js(before.registration) == js(R.read('a').registration),
		services(n));
	n = length(trace);
	let res = remove('D1');
	ok('removing D1 is refused: the core\'s registration holds it, whatever the sign-out wiped',
		res.ok === false && res.code == 'invalid_input' && index(res.error || '', 'used by instance a') >= 0,
		sprintf('%J', res));
	eq('without a request', services(n), []);
	devices_are('Default, F1, D1 and D2', START);
}

// ── the provider's package removed, the instance deleted meanwhile ───────
{
	ok('(setup) the starting account', fresh());
	// The package's removal script as the package manager runs it, every
	// system path relocated into this run.
	let mk = readfile(HERE + '/../Makefile') || '';
	let head = 'define Package/burrow-airvpn/postrm\n', at = index(mk, head);
	let body = (at >= 0) ? substr(mk, at + length(head)) : '';
	body = replace(substr(body, 0, index(body, '\nendef')), /\$\$/g, () => '$');
	let bin = WORK + '/bin';
	mkdir(bin);
	for (let name in [ 'refresh', 'rpcd', 'burrow' ]) {
		writefile(bin + '/' + name, '#!/bin/sh\necho "' + name + ' $*" >> ' + WORK + '/hook-calls\n' +
			((name == 'burrow') ? '[ "$1" = running ] && exit 0\n' : '') + 'exit 0\n');
		chmod(bin + '/' + name, 0o755);
	}
	let text = body;
	text = replace(text, /\/usr\/libexec\/burrow-rpcd-refresh/g, bin + '/refresh');
	text = replace(text, /\/etc\/init\.d\/rpcd/g, bin + '/rpcd');
	text = replace(text, /\/etc\/init\.d\/burrow/g, bin + '/burrow');
	text = replace(text, /\/var\/run\/burrow-rpcd/g, WORK + '/burrow-rpcd');
	text = replace(text, /\/etc\/burrow/g, STATE);
	let rest = join('', split(join('', split(text, WORK)), STATE));
	ok('(setup) the removal script names no path left to relocate', length(body) > 0 &&
		index(rest, '/etc/') < 0 && index(rest, '/var/') < 0 && index(rest, '/usr/') < 0, rest);
	writefile(WORK + '/postrm.sh', text);
	unlink(WORK + '/hook-calls');
	let keys = readfile(ACCOUNT), store = readfile(R.STORE);
	system([ '/bin/sh', '-c', 'IPKG_INSTROOT= sh ' + WORK + '/postrm.sh remove >/dev/null 2>&1' ]);
	ok('(setup) the removal script ran: it asked for rpcd to be refreshed',
		index(readfile(WORK + '/hook-calls') || '', 'refresh') >= 0, readfile(WORK + '/hook-calls'));
	ok('it leaves the account\'s keys and the registrations as they were', readfile(ACCOUNT) == keys &&
		readfile(R.STORE) == store && index(keys || '', W.KEY) >= 0);
	// A process without the provider's modules deletes the instance.
	share();
	let out = marker('deleted');
	let calls = curl_calls();
	child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=delete_instance -D args=' +
		rpc_args({ instance: 'a' }) + ' -D uci_out=' + WORK + '/uci-8.json', out, true);
	let del = answer_of(out);
	ok('the instance is deleted while the provider is missing', type(del) == 'object' && del.ok === true &&
		take_uci(WORK + '/uci-8.json') && cursor().get('burrow', 'a') == null, sprintf('%J', del));
	ok('its registration is forgotten, as for any provider', R.read('a') == null && !length(holders('D1')),
		R.all());
	eq('and nothing was asked of the service', curl_calls() - calls, 0);
	// The package is back: this process has its modules.
	ok('the account is still signed in with its key', index(readfile(ACCOUNT) || '', W.KEY) >= 0 &&
		RPC.session_state.call({ args: { account: 'airvpn1' } }).logged_in === true);
	instance('b', 'D1');
	let ap = apply('b');
	ok('and D1 is free for another instance', ap.state == 'success' && reg_field('b', 'id') == 'D1', sprintf('%J', ap));
	devices_are('Default, F1, D1 and D2', START);
}

// ── two instances choosing D2 at once, in two processes ──────────────────
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D2');
	instance('c', 'D2');
	share();
	let go = marker('go-9'), paused = marker('paused-9'), out = marker('apply-9');
	child('-D mode=apply -D name=b -D pause=generator -D marker=' + paused + ' -D go=' + go +
		' -D uci_out=' + WORK + '/uci-9.json', out);
	ok('(setup) b\'s detached apply has passed the provider\'s check and asks the generator',
		until(() => readfile(paused) != null, 20000));
	let ac = apply('c');
	ok('c\'s apply through rpcd meanwhile binds D2', ac.state == 'success' && reg_field('c', 'id') == 'D2',
		sprintf('%J', ac));
	writefile(go, '');
	let ab = answer_of(out);
	ok('b\'s apply is then refused by the core when it records', type(ab) == 'object' && ab.state == 'failure' &&
		index(ab.error || '', 'is already used by instance c') >= 0, sprintf('%J', ab));
	eq('exactly one registration holds D2', holders('D2'), [ 'c' ]);
	let theirs = json(readfile(WORK + '/uci-9.json') || '{}');
	let net = (type(theirs.network) == 'object') ? theirs.network : null;
	ok('and b\'s process wrote no key and no peer for it', net != null &&
		(type(net.pv_b) != 'object' || net.pv_b.private_key == null) &&
		!length(filter(values(net), (sec) => type(sec) == 'object' && sec['.type'] == 'wireguard_pv_b')), net);
	eq('no device action on the account', panel.actions(), []);
	devices_are('Default, F1, D1 and D2', START);
}

// ── a device added whose name could not be set ───────────────────────────
{
	ok('(setup) the starting account', fresh());
	panel.world.action_reply.modify = { status: 200, body: { error: 'No' }, headers: {} };
	let first = create();
	panel.world.action_reply.modify = null;
	ok('(setup) the device is added, its name not set', first.ok === true && first.renamed === false &&
		name_of(first.id) == W.NEW_NAME, sprintf('%J', first));
	ready_now(first.id);
	instance('b', first.id);
	let n = length(trace);
	let ap = apply('b');
	ok('the only "New device" of the account binds: its name is unique', ap.state == 'success' &&
		reg_field('b', 'id') == first.id && index(readfile(RUN + '/curl-config') || '', 'device=' + NEW_NAME_URL) >= 0,
		sprintf('%J', ap));
	eq('with the three requests of a registration', services(n), [ 'devices', 'status', 'generator' ]);
	A.delete_instance(cursor(), 'b');
	panel.world.action_reply.modify = { status: 200, body: { error: 'No' }, headers: {} };
	let second = create();
	panel.world.action_reply.modify = null;
	ready_now(second.id);
	instance('c', second.id);
	n = length(trace);
	ap = apply('c');
	ok('with a second "New device" neither binds: rename it first', ap.state == 'failure' &&
		ap.code == 'invalid_input' && index(ap.error || '', 'rename it in the Client Area first') >= 0,
		sprintf('%J', ap));
	eq('refused after the list, before the generator is asked', services(n), [ 'devices' ]);
	ok('nothing recorded', R.read('c') == null && cursor().get('network', 'pv_c', 'private_key') == null);
	let res = detail();
	ok('the panel shows both names as not unique', entry_of(res, first.id).name_unique === false &&
		entry_of(res, second.id).name_unique === false, sprintf('%J', res));
	devices_are('Default, F1, D1, D2 and the two new devices', [ ...START, first.id, second.id ]);
}

// ── D1 deleted on the website, then the renewal ──────────────────────────
{
	ok('(setup) the starting account', fresh());
	for (let d in panel.world.devices)
		if (d.id == 'D1')
			d.delete_at = panel.now() - W.READY_AFTER - 1;
	make_due('a');
	let n = length(trace);
	let rn = A.renew_registration(cursor(), 'a', 0, true);
	ok('the renewal is refused: the device no longer exists', rn.ok === false && rn.error.code == 'invalid_input' &&
		index(rn.error.message, 'the chosen AirVPN device no longer exists; choose another') >= 0, sprintf('%J', rn));
	eq('after the list, with no generator asked', services(n), [ 'devices' ]);
	let c = cursor();
	ok('the old registration is kept until the user chooses another device', reg_field('a', 'id') == 'D1' &&
		c.get('network', 'pv_a', 'private_key') == D1.private_key && field_of(c, 'pv_a', 'preshared_key') == D1.psk,
		R.read('a'));
	devices_are('Default, F1 and D2', [ 'Default', 'F1', 'D2' ]);
}

// ── the service rate limits one call ─────────────────────────────────────
// Every path of the account is refused until the cooldown ends, a forced one
// included, in this process and in a new one.
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D2');
	panel.world.devices_error = { status: 429, body: { error: 'Too many requests' }, headers: { 'retry-after': '300' } };
	let res = detail();
	panel.world.devices_error = null;
	ok('a call answered 429 is rate limited', res.ok === false && res.code == 'rate_limited', sprintf('%J', res));
	let calls = curl_calls();
	let got = {
		'the device list': detail(),
		'adding a device': RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'create_device',
			args: {} } }),
		'renaming a device': rename('D2', 'renamed'),
		'removing a device': remove('D2'),
		'a first registration': apply('b'),
		'a renewal': RPC.key_renew.call({ args: { instance: 'a' } }),
		'a forced refresh of the session': RPC.refresh_session.call({ args: { account: 'airvpn1' } })
	};
	for (let what, r in got)
		ok(what + ' is refused by the cooldown', type(r) == 'object' && r.ok !== true && r.state != 'success' &&
			r.code == 'rate_limited', sprintf('%J', r));
	eq('without a request', curl_calls() - calls, 0);
	share();
	let out = marker('cooldown-17');
	child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=provider_rpc -D args=' +
		rpc_args({ account: 'airvpn1', method: 'devices_detail', args: {} }), out);
	let other = answer_of(out);
	ok('a new process is refused the same way, without a request', type(other) == 'object' && other.ok === false &&
		other.code == 'rate_limited' && curl_calls() == calls, sprintf('%J', other));
	panel.advance(301);
	res = detail();
	ok('once the cooldown is over the account is asked again', res.ok === true && curl_calls() == calls + 1,
		sprintf('%J', res));
	ok('nothing was recorded meanwhile', R.read('b') == null && reg_field('a', 'id') == 'D1');
	devices_are('Default, F1, D1 and D2', START);
}

// ── a device made for an instance, and the instance deleted with it ──────
// What the instance form and the delete dialog do, as the core sees it: the
// device is added and re-read until it is ready, chosen together with the
// marker, applied; the instance is deleted and the device then removed.
{
	ok('(setup) the starting account', fresh());
	let n = length(trace);
	let made = create();
	ok('(setup) the form adds a device', made.ok === true && made.renamed === true, sprintf('%J', made));
	let reads = 0, ready = false;
	while (reads < 18 && !ready) {
		panel.advance(10);
		reads++;
		let d = entry_of(detail(), made.id);
		ready = d.status == 'ready';
	}
	ok('it is ready after two re-reads ten seconds apart', ready && reads == 2, reads);
	eq('a list, the add, its name, and a list per re-read', services(n), [ 'devices', 'devices', 'devices', 'devices',
		'devices' ]);
	instance('c', made.id);
	set(cursor(), 'c', { airvpn_device_made: made.id });
	let ap = apply('c');
	ok('the instance binds the device made for it', ap.state == 'success' && reg_field('c', 'id') == made.id,
		sprintf('%J', ap));
	let res_c = I.resolve(cursor(), 'c');
	let opts = I.context(res_c.provider, { instance: 'c', settings: res_c.s, uci: cursor() }).options;
	eq('the marker is the instance\'s own option, as the provider reads it', [ opts.device, opts.device_made ],
		[ made.id, made.id ]);
	let rn = RPC.key_renew.call({ args: { instance: 'c' } });
	unlink(RUN + '/burrow_rotate_c.lock');
	let rot = ROT.rotate(cursor(), 'c');
	ok('(setup) the renewal and a rotation go through', rn.ok === true && rot.error == null, sprintf('%J', [ rn, rot ]));
	eq('and neither changes the marker or the choice', [ cursor().get('burrow', 'c', 'airvpn_device'),
		cursor().get('burrow', 'c', 'airvpn_device_made') ], [ made.id, made.id ]);
	ok('it is configuration, not a secret: no store holds it', index(readfile(ACCOUNT) || '', 'device_made') < 0 &&
		index(readfile(R.STORE) || '', 'device_made') < 0);
	devices_are('Default, F1, D1, D2 and the new device', [ ...START, made.id ]);

	// The dialog's removal is sent only after the core deleted the instance.
	n = length(trace);
	let res = remove(made.id);
	ok('before the deletion the removal is refused as in use, with no request', res.ok === false &&
		index(res.error || '', 'used by instance c') >= 0 && !length(services(n)), sprintf('%J', res));
	let del = RPC.delete_instance.call({ args: { instance: 'c' } });
	ok('the core deletes the instance, asking nothing of the service', del.ok === true && R.read('c') == null &&
		!length(services(n)), sprintf('%J', del));
	n = length(trace);
	res = remove(made.id);
	ok('then the removal goes through', res.ok === true && res.removed === true, sprintf('%J', res));
	eq('the marking name and the deletion, nothing else', posts(n), [ 'modify', 'delete' ]);
	panel.advance(W.READY_AFTER + 1);
	devices_are('Default, F1, D1 and D2 once the service has removed it', START);

	// The user's own device: the instance deleted, nothing asked.
	n = length(trace);
	del = RPC.delete_instance.call({ args: { instance: 'a' } });
	ok('deleting the instance of a device the user picked asks nothing of the service', del.ok === true &&
		R.read('a') == null && !length(services(n)), sprintf('%J', del));
	devices_are('Default, F1, D1 and D2: D1 stays', START);
}

// ── the dialog's removal fails ───────────────────────────────────────────
{
	ok('(setup) the starting account', fresh());
	let id = burrow_device();
	instance('c', id);
	set(cursor(), 'c', { airvpn_device_made: id });
	ok('(setup) an instance binds a device made for it', apply('c').state == 'success' && reg_field('c', 'id') == id);
	let del = RPC.delete_instance.call({ args: { instance: 'c' } });
	ok('(setup) the core deletes it', del.ok === true, sprintf('%J', del));
	writefile(RUN + '/curl-uplink-fail', '7');
	let n = length(trace), actions = length(panel.actions());
	let res = remove(id);
	unlink(RUN + '/curl-uplink-fail');
	ok('the removal fails on the network, and says so', res.ok === false && res.code == 'network', sprintf('%J', res));
	eq('one request asked for, the list, and no device action reached the service', [ services(n),
		length(panel.actions()) - actions ], [ [ 'devices' ], 0 ]);
	// The daemon's next work: nothing of it asks for the device.
	panel.advance(3600);
	n = length(trace);
	make_due('a');
	A.renew_registration(cursor(), 'a', 0, true);
	let RECOVER = require('burrow.recover');
	RECOVER.tick('a', cursor());
	A.catch_up(cursor(), 'a', I.resolve(cursor(), 'a'));
	// The service's tick asks each account's provider to maintain it.
	let pr = I.provider('airvpn');
	for (let force in [ false, true ])
		I.call(pr.provider, 'maintain', { uci: cursor(), scope: { kind: 'account', id: 'airvpn1' } },
			[ { force: force } ]);
	eq('nothing retries the removal: no device action, later on', posts(n), []);
	devices_are('Default, F1, D1, D2 and the device, which is still listed', [ ...START, id ]);
	ok('the panel shows it unused and not marked, so it can be removed later', entry_of(detail(), id).used_by == null &&
		entry_of(detail(), id).removing === false);
	res = remove(id);
	ok('and the removal from the panel goes through later', res.ok === true && res.removed === true, sprintf('%J', res));
}

// ── moving an instance to the other account, the box checked ─────────────
{
	ok('(setup) the starting account', fresh());
	let id = burrow_device();
	instance('c', id);
	set(cursor(), 'c', { airvpn_device_made: id });
	ok('(setup) an instance binds a device made for it', apply('c').state == 'success' && reg_field('c', 'id') == id);
	let mv = RPC.set_instance_account.call({ args: { instance: 'c', account: 'airvpn2' } });
	ok('the move goes through, the instance on the other account without a device', mv.ok === true &&
		R.read('c') == null && cursor().get('burrow', 'c', 'account') == 'airvpn2', sprintf('%J', mv));
	let b_actions = length(B.actions);
	let res = remove(id, 'airvpn2');
	ok('a removal asked of the account it moved to finds no such device and removes nothing', res.ok === true &&
		res.removed === false && index(listed(), id) >= 0 && name_of(id) != null &&
		!SHAPES.is_removing(name_of(id)), sprintf('%J', res));
	let n = length(panel.actions());
	res = remove(id, 'airvpn1');
	ok('the removal from the account it came from goes through', res.ok === true && res.removed === true,
		sprintf('%J', res));
	eq('the marking name and the deletion on that account', from(panel.actions(), n), [ 'modify', 'delete' ]);
	eq('and no device action on the other one', length(B.actions) - b_actions, 0);
	panel.advance(W.READY_AFTER + 1);
	devices_are('the first account: Default, F1, D1 and D2', START);
	devices_are('the second account: as it was', [ 'B0' ], B);
}

// ── Remove while an apply binds the device, in two processes ─────────────
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D2');
	share();
	let go = marker('go-24'), paused = marker('paused-24'), out = marker('apply-24');
	child('-D mode=apply -D name=b -D pause=generator -D marker=' + paused + ' -D go=' + go, out);
	ok('(setup) b\'s detached apply is binding D2, before its record', until(() => readfile(paused) != null, 20000));
	let calls = curl_calls();
	let res = remove('D2');
	ok('removing D2 meanwhile is busy', res.ok !== true && res.code == 'busy' &&
		index(res.error || '', 'an apply is running') >= 0, sprintf('%J', res));
	eq('without a request', curl_calls() - calls, 0);
	writefile(go, '');
	let ab = answer_of(out);
	ok('the apply finishes and b holds D2', type(ab) == 'object' && ab.state == 'success' && reg_field('b', 'id') == 'D2',
		sprintf('%J', ab));
	calls = curl_calls();
	res = remove('D2');
	ok('removing it now is refused as in use, without a request', res.ok === false &&
		index(res.error || '', 'used by instance b') >= 0 && curl_calls() == calls, sprintf('%J', res));
	eq('no device action reached the service', panel.actions(), []);
	devices_are('Default, F1, D1 and D2', START);
}

// ── Remove first, the apply meanwhile and for hours after ────────────────
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D2');
	share();
	let go = marker('go-25'), paused = marker('paused-25'), out = marker('remove-25');
	child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=remove_device -D args=' +
		rpc_args({ account: 'airvpn1', id: 'D2' }) + ' -D pause=modify -D pause_before=1 -D marker=' + paused +
		' -D go=' + go, out);
	ok('(setup) the removal of D2 is held before its first write', until(() => readfile(paused) != null, 20000));
	let seen = json(readfile(PANEL_STATE) || '{}');
	ok('the service has not seen the marking yet: D2 keeps its name, no device action', type(seen.devices) == 'array' &&
		length(filter(seen.devices, (d) => d.id == 'D2' && d.name == 'burrow-d4e5f6')) == 1 &&
		!length(seen.actions || []), sprintf('%J', seen));
	let started = A.run_apply('b');
	ok('b\'s detached apply meanwhile is skipped', type(started) == 'object' && started.skipped === true &&
		started.reason == 'apply already running', sprintf('%J', started));
	let ap = apply('b');
	ok('and its apply through rpcd is busy', ap.ok !== true && ap.state != 'success' && ap.code == 'busy',
		sprintf('%J', ap));
	writefile(go, '');
	let res = answer_of(out);
	ok('the removal finishes', type(res) == 'object' && res.ok === true && res.removed === true, sprintf('%J', res));
	// The service keeps the device listed for hours, marked, as a deletion
	// it keeps queued.
	for (let d in panel.world.devices)
		if (d.id == 'D2')
			d.delete_at = panel.now() + 8 * 3600;
	ok('(setup) the account lists D2 under the marking name, ready', name_of('D2') == W.removing('D2') &&
		index(listed(), 'D2') >= 0);
	let refusals = [], asked = [];
	for (let h = 1; h <= 5; h++) {
		panel.advance(3600);
		let n = length(trace);
		ap = apply('b');
		push(refusals, ap.state == 'failure' && index(ap.error || '', 'is being removed') >= 0);
		push(asked, services(n));
	}
	eq('an apply of b every hour for five hours is refused: the device is being removed', refusals,
		[ true, true, true, true, true ]);
	ok('each after the list, never asking the generator', !length(filter(asked, (s) => index(s, 'generator') >= 0)),
		asked);
	RPC.logout.call({ args: { account: 'airvpn1' } });
	lr = RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
	ap = apply('b');
	ok('so is one after a sign-out and a sign-in', lr.ok === true && ap.state == 'failure' &&
		index(ap.error || '', 'is being removed') >= 0, sprintf('%J', ap));
	share();
	out = marker('apply-25');
	child('-D mode=apply -D name=b', out);
	ap = answer_of(out);
	ok('and one from a new process', type(ap) == 'object' && ap.state == 'failure' &&
		index(ap.error || '', 'is being removed') >= 0, sprintf('%J', ap));
	panel.advance(4 * 3600);
	ap = apply('b');
	ok('once the service executes the deletion the device no longer exists', ap.state == 'failure' &&
		index(ap.error || '', 'no longer exists') >= 0, sprintf('%J', ap));
	ok('b was never registered', R.read('b') == null && !length(holders('D2')), R.all());
	devices_are('Default, F1 and D1', [ 'Default', 'F1', 'D1' ]);
}

// ── the choice changed in UCI without Change device; the daemon renews ───
{
	ok('(setup) the starting account', fresh());
	set(cursor(), 'a', { airvpn_device: 'D2' });
	make_due('a');
	let n = length(trace);
	let rn = A.renew_registration(cursor(), 'a', 0, true);
	let c = cursor();
	ok('the daemon\'s renewal keeps the device the instance holds', rn.ok === true && rn.registration.id == 'D1' &&
		reg_field('a', 'id') == 'D1', sprintf('%J', rn));
	ok('asking the generator for D1', index(services(n), 'generator') >= 0 &&
		index(readfile(RUN + '/curl-config') || '', 'device=burrow-a1b2c3') >= 0);
	eq('its key and preshared key stay D1\'s', [ c.get('network', 'pv_a', 'private_key'),
		field_of(c, 'pv_a', 'preshared_key') ], [ D1.private_key, D1.psk ]);
	devices_are('Default, F1, D1 and D2', START);
}

// ── clear with the tunnel's stop failing ─────────────────────────────────
{
	let faults = [
		[ 'ifdown fails', () => writefile(STATE + '/ifdown-fails', '1'), () => unlink(STATE + '/ifdown-fails') ],
		[ 'the network commit is refused', () => { global.MOCK_UCI_REFUSE = [ 'network' ]; },
			() => { global.MOCK_UCI_REFUSE = []; } ],
		[ 'netifd refuses the reload', () => unlink(STATE + '/ubus-reload-ok'),
			() => writefile(STATE + '/ubus-reload-ok', '') ]
	];
	for (let f in faults) {
		ok('(setup) the starting account', fresh());
		instance('b', 'D1');
		f[1]();
		let cl = RPC.clear_credentials.call({ args: { instance: 'a' } });
		f[2]();
		ok('when ' + f[0] + ', the clear fails and says so', cl.ok !== true && type(cl.error) == 'string' &&
			length(cl.error), sprintf('%J', cl));
		ok('when ' + f[0] + ', a\'s record keeps D1', reg_field('a', 'id') == 'D1' && js(holders('D1')) == js([ 'a' ]),
			R.all());
		let n = length(trace);
		let ap = apply('b');
		ok('when ' + f[0] + ', b cannot register D1, refused before any request', ap.state == 'failure' &&
			ap.code == 'invalid_input' && index(ap.error || '', 'device D1 is used by instance a') >= 0 &&
			!length(services(n)), sprintf('%J', ap));
		devices_are('Default, F1, D1 and D2 (' + f[0] + ')', START);
	}
}

// ── a clear which dies after the stop, before it forgets, in a process ──
{
	ok('(setup) the starting account', fresh());
	instance('b', 'D1');
	share();
	let out = marker('clear-29'), crashed = crashes_logged();
	child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=clear_credentials -D args=' +
		rpc_args({ instance: 'a' }) + ' -D die_store=1 -D uci_out=' + WORK + '/uci-29.json', out);
	ok('(setup) the clear dies before it forgets the record', until(() => crashes_logged() > crashed, 20000) &&
		readfile(out) == null);
	ok('(setup) what it committed is the router\'s configuration now', take_uci(WORK + '/uci-29.json'));
	ok('the key is off a\'s interface, and the record still holds D1',
		cursor().get('network', 'pv_a', 'private_key') == null && reg_field('a', 'id') == 'D1');
	set(cursor(), 'a', { airvpn_device: 'D2' });
	let ap = apply('a');
	ok('a applied on D2 is refused: finish clearing first', ap.state == 'failure' && ap.code == 'busy' &&
		index(ap.error || '', 'finish clearing this instance first') >= 0, sprintf('%J', ap));
	ok('and its record is unchanged', reg_field('a', 'id') == 'D1' && js(holders('D2')) == js([]), R.all());
	ap = apply('b');
	ok('b applied on D1 is refused: a\'s record still holds it', ap.state == 'failure' &&
		index(ap.error || '', 'device D1 is used by instance a') >= 0, sprintf('%J', ap));
	let cl = RPC.clear_credentials.call({ args: { instance: 'a' } });
	ok('Clear again completes the clear', cl.ok === true && R.read('a') == null, sprintf('%J', cl));
	let aa = apply('a'), ab = apply('b');
	ok('then a binds D2 and b binds D1', aa.state == 'success' && ab.state == 'success' &&
		reg_field('a', 'id') == 'D2' && reg_field('b', 'id') == 'D1', sprintf('%J', [ aa, ab ]));
	eq('one record each', [ holders('D1'), holders('D2') ], [ [ 'b' ], [ 'a' ] ]);
	devices_are('Default, F1, D1 and D2', START);
}

// ── a delete which dies after the stop, before it forgets, in a process ─
{
	ok('(setup) the starting account', fresh());
	let id = burrow_device();
	instance('c', id);
	ok('(setup) an instance binds the new device', apply('c').state == 'success' && reg_field('c', 'id') == id);
	share();
	let out = marker('delete-30'), crashed = crashes_logged();
	child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=delete_instance -D args=' +
		rpc_args({ instance: 'c' }) + ' -D die_store=1 -D uci_out=' + WORK + '/uci-30.json', out);
	ok('(setup) the delete dies before it forgets the record', until(() => crashes_logged() > crashed, 20000) &&
		readfile(out) == null);
	ok('(setup) what it committed is the router\'s configuration now', take_uci(WORK + '/uci-30.json'));
	ok('the instance is still there, with its record', cursor().get('burrow', 'c') != null && reg_field('c', 'id') == id);
	let del = RPC.delete_instance.call({ args: { instance: 'c' } });
	ok('the retried delete finishes it', del.ok === true && cursor().get('burrow', 'c') == null, sprintf('%J', del));
	ok('no record is left', R.read('c') == null && !length(holders(id)), R.all());
	instance('d', id);
	let ap = apply('d');
	ok('and the device is free', ap.state == 'success' && reg_field('d', 'id') == id, sprintf('%J', ap));
	devices_are('Default, F1, D1, D2 and the new device', [ ...START, id ]);
}

// ── Remove whose marking name is refused or not shown ───────────────────
{
	ok('(setup) the starting account', fresh());
	panel.world.action_reply.modify = { status: 200, body: { error: 'No' }, headers: {} };
	let n = length(trace);
	let res = remove('D2');
	panel.world.action_reply.modify = null;
	ok('the removal fails', res.ok === false, sprintf('%J', res));
	eq('no deletion was asked for', posts(n), [ 'modify' ]);
	// The marking name answered, and the list does not show it.
	panel.world.silent.modify = true;
	n = length(trace);
	res = remove('D2');
	panel.world.silent.modify = null;
	ok('the removal fails when the list does not show the marking name either', res.ok === false &&
		index(res.error || '', 'did not confirm the name which marks') >= 0, sprintf('%J', res));
	eq('and no deletion was asked for then', posts(n), [ 'modify' ]);
	instance('b', 'D2');
	let ap = apply('b');
	ok('and D2 stays bindable', ap.state == 'success' && reg_field('b', 'id') == 'D2', sprintf('%J', ap));
	devices_are('Default, F1, D1 and D2', START);
}

// ── a renewal answering another preshared key ────────────────────────────
{
	ok('(setup) the starting account', fresh());
	answer('device=burrow-a1b2c3', 200, replace(W.make().conf('burrow-a1b2c3'), D1.psk, D2.psk));
	let rn = RPC.key_renew.call({ args: { instance: 'a' } });
	answer('device=burrow-a1b2c3', 200, W.make().conf('burrow-a1b2c3'));
	ok('the renewal is refused', rn.ok === false &&
		index(rn.error || '', 'AirVPN changed this device\'s preshared key; use Change device to set it up again') >= 0,
		sprintf('%J', rn));
	let ap = apply('a');
	ok('a cached apply afterwards keeps D1\'s preshared key on the peer', ap.state == 'success' &&
		field_of(cursor(), 'pv_a', 'preshared_key') == D1.psk, sprintf('%J', ap));
	unlink(RUN + '/burrow_rotate_a.lock');
	let rot = ROT.rotate(cursor(), 'a');
	ok('and so does a rotation', rot.error == null && field_of(cursor(), 'pv_a', 'preshared_key') == D1.psk &&
		cursor().get('network', 'pv_a', 'private_key') == D1.private_key, sprintf('%J', rot));
	devices_are('Default, F1, D1 and D2', START);
}

// ── the instance deleted, then the account removed ───────────────────────
{
	ok('(setup) the starting account', fresh());
	let del = RPC.delete_instance.call({ args: { instance: 'a' } });
	ok('(setup) the instance is deleted', del.ok === true, sprintf('%J', del));
	let n = length(trace), actions = length(panel.actions());
	let res = RPC.delete_account.call({ args: { account: 'airvpn1' } });
	ok('the account is removed', type(res) == 'object' && res.ok === true, sprintf('%J', res));
	ok('its section is gone from the configuration', cursor().get('burrow', 'airvpn1') == null,
		sprintf('%J', cursor().get_all('burrow', 'airvpn1')));
	ok('its keys went with it', index(readfile(ACCOUNT) || '', W.KEY) < 0);
	eq('and nothing was deleted on the service', [ posts(n), length(panel.actions()) - actions ], [ [], 0 ]);
	devices_are('Default, F1, D1 and D2', START);
}

ok('ip and nft are the models, and nothing was asked of them but the default route they answer, ' +
	'by this process or the second ones', KERNEL.active() && !length(KERNEL.unanswered()), KERNEL.calls());

// ── cleanup ──────────────────────────────────────────────────────────────
RT.netifd_dump = real_dump;
Cm.log_to('/dev/stderr');
system([ 'rm', '-rf', RESPONSES, WORK ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(STATE + '/wg-pubkeys');
unlink(STATE + '/wg-calls');
unlink(RUN + '/curl-uplink-fail');
unlink(R.STORE);
unlink(ACCOUNT);
unlink(STATE + '/accounts/airvpn2.json');
for (let id in [ 'airvpn1', 'airvpn2' ])
	unlink(Cm.account_hold_path(id));
if (DELETED_BEFORE != null)
	writefile(Cm.ACCOUNTS_DELETED, DELETED_BEFORE);
else
	unlink(Cm.ACCOUNTS_DELETED);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN LIFECYCLE TESTS PASSED');
exit(fails ? 1 : 0);
