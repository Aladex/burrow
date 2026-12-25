#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The account panel's device actions driven by the core, as they run on a
// router: the production context, the real rpcd methods (the provider's read
// and write relays, remove_device with its two locks, apply and
// delete_instance), the curl stub answering the device service from the state
// the test keeps (helpers/panel-account.uc), and second processes where a
// lock, a cooldown or a hint has to outlive one process.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, rmdir, rename as move, stat, lsdir } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const SAMPLE = json(readfile(HERE + '/fixtures/status_sample.json'));
const PANEL = loadfile(HERE + '/helpers/panel-account.uc')();
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');
const Cm = require('burrow.common');
const RPC = loadfile(global.RPCD)().burrow;

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';
const WORK = RUN + '/airvpn-panel';
const PANEL_STATE = WORK + '/panel-state.json';
const ACCOUNT = STATE + '/accounts/airvpn1.json';
// The names burrow gives the devices it adds. A counter stands in for the
// router's randomness: three bytes, hex-encoded, so the first device is
// burrow-000001, the second burrow-000002, and so on.
const OWN_NAME = 'burrow-000001';
const SECRETS = [ W.KEY, W.OTHER_KEY ];
for (let k in W.KEYPAIRS) {
	push(SECRETS, k.private_key);
	push(SECRETS, k.psk);
}
let drawn = 0;
function counting() {
	drawn++;
	return chr(0) + chr(0) + chr(drawn);
}

// The scripted account answers the device service; everything else is the
// curl stub's. Every context of this process is made through it.
let hooks = { responses: RESPONSES, random: counting, dry: null, pause: null, die_on: null };
let panel = PANEL.make(hooks);
panel.install();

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
function quoted(text, secrets) {
	for (let s in secrets)
		if (index(text, s) >= 0)
			return true;
	return false;
}
function private_keys() {
	let out = [];
	for (let k in W.KEYPAIRS)
		push(out, k.private_key);
	return out;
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
// What lies from the nth element of a list on.
function from(list, n) {
	let out = [];
	for (let i = n; i < length(list); i++)
		push(out, list[i]);
	return out;
}
// How many calls the curl stub has had so far: every request of every process.
function curl_calls() {
	return length(filter(split(readfile(RUN + '/curl-calls') || '', '\n'), (l) => length(l)));
}
function answer(key, status, body) {
	writefile(RESPONSES + '/' + key, status + '\n' + ((type(body) == 'string') ? body : sprintf('%J', body)) + '\n');
}
function config() {
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN },
		airvpn1: { '.type': 'account', '.name': 'airvpn1', provider: 'airvpn', label: 'airvpn', n: '1' } },
		network: {}, firewall: {}, dhcp: {} };
	return cursor();
}
function set(uci, section, extra) {
	for (let k, v in extra)
		uci.set('burrow', section, k, v);
	uci.commit('burrow');
}
// An instance of this provider's account, bound to nothing yet.
function instance(name, device) {
	let made = A.create_instance(cursor(), name, 'airvpn1');
	set(cursor(), name, { locations: [ 'ch' ], auto_routing: '1', vpn_dns: 'standard', airvpn_device: device });
	return made;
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
function reg_field(name, k) {
	let rec = R.read(name);
	return (rec != null && type(rec.registration) == 'object') ? rec.registration[k] : null;
}
function account_doc() {
	try {
		return json(readfile(ACCOUNT) || 'null');
	} catch (e) {
		return null;
	}
}
// The service's devices as this process's script has them: id, name, status.
function account_world() {
	return map(panel.world.devices, function(d) { return [ d.id, d.name, d.status ]; });
}
// The provider's hints of the account scope, in a shape tests compare.
function hints() {
	let doc = account_doc(), p = (doc != null && type(doc.provider) == 'object') ? doc.provider : {};
	return { names: type(p.restore_names) == 'object' ? p.restore_names : {},
		not_sent: type(p.delete_not_sent) == 'object' ? p.delete_not_sent : {} };
}
// The keys of the account scope as the store holds them.
function scope_keys() {
	let doc = account_doc();
	return (doc != null && type(doc.provider) == 'object') ? keys(doc.provider) : [];
}
// The rpcd methods the page has.
function detail() {
	return RPC.provider_rpc.call({ args: { account: 'airvpn1', method: 'devices_detail', args: {} } });
}
// A device added through the page. The service is made to give it the
// keypair the generator's canned answers have, so an instance can bind it.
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
function remove(id) {
	return RPC.remove_device.call({ args: { account: 'airvpn1', id: id } });
}
// A second process of the helper, answering into `out`.
function child(args, out) {
	let cmd = sprintf('BURROW_MOCK_UCI=%s %s %s -L \'%s\' -D out=%s -D panel=%s -D state=%s %s -S %s/register-process.uc',
		WORK + '/uci.json', getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '',
		HERE + '/../files/usr/share/ucode/*.uc', out, HERE + '/helpers', PANEL_STATE, args, HERE + '/helpers');
	system([ '/bin/sh', '-c', cmd + ' >>' + WORK + '/child.log 2>&1 &' ]);
}
// A second process's answer, and the service's state as that process left
// it: the process is given the state before it starts and hands it back. The
// file is there, and empty, a moment before the answer is in it.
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
// The router the second processes see, and the account as this one has it.
function share() {
	writefile(WORK + '/uci.json', sprintf('%J', global.MOCK_UCI));
	panel.save(PANEL_STATE);
}
function marker(name, present) {
	let path = WORK + '/' + name;
	if (present)
		writefile(path, '');
	else
		unlink(path);
	return path;
}
// A device the account has had for a while, added as the Client Area would.
function add_ready(id, name, n) {
	let number = int(replace(id, 'N', '')) || 0;
	panel.world.made = (number > panel.world.made) ? number : panel.world.made;
	push(panel.world.devices, { id: id, name: name, description: '', status: 'ready', version: 'sha512',
		renew_counter: 0, renew_first_unix: 0, renew_last_unix: 0, vpn_attempt_unix: 0, vpn_attempt_message: '',
		vpn_last_from_unix: 0, vpn_last_to_unix: 0, created_at: panel.now() - W.READY_AFTER - 1,
		wireguard_ipv4: W.KEYPAIRS[n].ipv4, wireguard_ipv6: W.KEYPAIRS[n].ipv6,
		wireguard_public_key: W.KEYPAIRS[n].public_key, keypair: n });
}
// A device the service created a moment ago is made ready now.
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
// The service keeps a deleted device listed for as long as the test wants.
function keep_listed(id) {
	for (let d in panel.world.devices)
		if (d.id == id)
			d.delete_at = panel.now() + 3600;
}
// The service is still creating a device, from now on.
function still_creating(id) {
	for (let d in panel.world.devices)
		if (d.id == id) {
			d.status = 'create';
			d.created_at = panel.now();
		}
}

// run.sh shares one state directory and one run directory between its
// tests. What the later scan looks at is what this test added to them.
let RUN_BEFORE = {};
for (let f in lsdir(RUN) || [])
	RUN_BEFORE[RUN + '/' + f] = true;
system([ 'rm', '-rf', RESPONSES, WORK ]);
mkdir(WORK);
unlink(R.STORE);
unlink(ACCOUNT);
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
mkdir(RESPONSES);
answer('userinfo', 200, { result: 'ok', user: { login: 'fixture-user', premium: true,
	expiration_unix: time() + 30 * 86400 }, sessions: [] });
answer('status', 200, SAMPLE);
for (let name in [ 'Default', 'phone', 'burrow-a1b2c3', 'burrow-d4e5f6' ])
	answer('device=' + name, 200, W.make().conf(name));
// The devices burrow adds have the keypair of the account's second one.
for (let name in [ 'living-room', 'living-room2' ])
	answer('device=' + name, 200, W.make().conf('phone'));
for (let i = 1; i <= 20; i++)
	answer('device=burrow-' + sprintf('%06x', i), 200, W.make().conf('phone'));

// ── sign-in and the panel's read path ─────────────────────────────────────
let uci = config();
let lr = RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
ok('(setup) signing in works through rpcd and the production context', lr.ok === true, sprintf('%J', lr));
let before = readfile(ACCOUNT), calls = curl_calls(), j = length(panel.journal), res = detail();
ok('the read relay lists the account\'s devices, none used', res.ok === true &&
	js(map(res.devices, function(d) { return d.id; })) == js([ 'Default', 'F1', 'D1', 'D2' ]) &&
	!length(filter(res.devices, function(d) { return d.used_by != null; })), sprintf('%J', res));
eq('with one request, a GET, and no store write', [ curl_calls() - calls, readfile(ACCOUNT) == before,
	panel.journal[j].method ], [ 1, true, 'GET' ]);
res = RPC.provider_rpc.call({ args: { account: 'airvpn1', method: 'create_device', args: {} } });
ok('the write rpcs are refused on the read path', res.ok === false && index(res.error || '', 'write') >= 0 &&
	curl_calls() - calls == 1, sprintf('%J', res));

// ── adding a device ──────────────────────────────────────────────────────
calls = curl_calls();
let n = length(panel.actions());
res = create();
ok('adding a device answers the new id under burrow\'s name, renamed', res.ok === true && res.id == 'N1' &&
	res.name == OWN_NAME && res.renamed === true && index(res.message, 'AirVPN is creating the device') == 0,
	sprintf('%J', res));
eq('the service saw the list, one add and one modify', from(panel.actions(), n), [ 'add', 'modify' ]);
eq('and the stub three requests', curl_calls() - calls, 3);
let w = account_world();
eq('and Default, F1, D1 and D2 are as they were', [ w[0], w[1], w[2], w[3] ],
	[ [ 'Default', 'Default', 'ready' ], [ 'F1', 'phone', 'ready' ], [ 'D1', 'burrow-a1b2c3', 'ready' ],
	  [ 'D2', 'burrow-d4e5f6', 'ready' ] ]);
res = detail();
ok('the panel lists the new device as still being created, not used, its name unique',
	entry_of(res, 'N1').status == 'create' && entry_of(res, 'N1').used_by == null &&
	entry_of(res, 'N1').name_unique === true, sprintf('%J', res));
ready_now('N1');
ok('and lists it as ready twenty seconds on, under the name burrow gave it',
	entry_of(detail(), 'N1').status == 'ready' && entry_of(detail(), 'N1').name == OWN_NAME);
let rf = CACHE.refresh(uci, 'airvpn');
instance('new1', 'N1');
let ap = A.apply(cursor(), 'new1');
ok('and a device created here binds an instance once it is ready', rf.ok === true && ap.state == 'success' &&
	reg_field('new1', 'id') == 'N1', sprintf('%J', [ rf, R.read('new1'), ap ]));
ok('the panel shows which instance uses it', entry_of(detail(), 'N1').used_by == 'new1');

// ── a lost answer to the add, with another tunnel up ─────────────────────
// The tunnel is one a request may be made through again: a fresh handshake
// and a cached address for the service's name, as it has after a call which
// went through it.
const AP = require('burrow.apipath');
AP.io.handshake_age = function() { return 0; };
AP.keep('airvpn', 'airvpn.org', [ '203.0.113.17' ], 300);
ok('(setup) a tunnel of this provider may carry a request again', length(AP.tunnels('airvpn', null)) == 1,
	sprintf('%J', AP.tunnels('airvpn', null)));
calls = curl_calls();
n = length(panel.actions());
let count = length(panel.world.devices);
let store_before = readfile(R.STORE);
panel.world.lose = W.ACTIONS.add;
res = create();
ok('a lost answer to the add is "not confirmed"', res.ok === false && res.code == 'provider' &&
	index(res.error || '', 'AirVPN did not confirm the new device. Reload the list in a minute; if a device appeared, ' +
		'it is yours to use or remove.') == 0, sprintf('%J', res));
eq('exactly one add reached the service, though a tunnel of this provider was up', from(panel.actions(), n), [ 'add' ]);
eq('and exactly one device joined the account', length(panel.world.devices), count + 1);
eq('and exactly two requests were made on the wire', curl_calls() - calls, 2);
ok('and nothing was recorded: the registration store is as it was', store_before != null &&
	readfile(R.STORE) == store_before, sprintf('%J', [ store_before, readfile(R.STORE) ]));
ok('the device was created all the same and is listed under the service\'s own name',
	entry_of(detail(), 'N2').name == W.NEW_NAME);
ok('the tunnel is still up', peer_of(cursor(), 'pv_new1') != null && cursor().get('network', 'pv_new1', 'auto') == '1');
panel.world.lose = null;
// In both cases the service created the device before it answered.
for (let how in [ 'a 5xx', 'an answer without an id' ]) {
	calls = curl_calls();
	n = length(panel.actions());
	count = length(panel.world.devices);
	if (how == 'a 5xx')
		panel.world.done_reply.add = { status: 503, body: 'unavailable', headers: {} };
	else
		panel.world.add_answer = { result: 'ok' };
	res = create();
	ok(how + ' after a real add gives the same message, one add on the wire and one device more', res.ok === false &&
		index(res.error || '', 'AirVPN did not confirm the new device') == 0 && curl_calls() - calls == 2 &&
		js(from(panel.actions(), n)) == js([ 'add' ]) && length(panel.world.devices) == count + 1,
		sprintf('%J', res));
}
panel.world.done_reply.add = null;
panel.world.add_answer = null;
// The device the service added while naming no id in its answer.
let nameless = panel.world.devices[length(panel.world.devices) - 1].id;
panel.world.action_reply.add = { status: 200, body: { error: 'Denied ' + W.KEYPAIRS[2].private_key }, headers: {} };
res = create();
ok('a refused add is burrow\'s own message, with the list read once more', res.ok === false &&
	index(res.error || '', 'the service refused to add the device') == 0 &&
	!quoted(res.error || '', [ W.KEYPAIRS[2].private_key ]), sprintf('%J', res));
panel.world.action_reply.add = null;

// ── no randomness, a name which is taken, the cap ───────────────────────
calls = curl_calls();
hooks.random = function() { return null; };
res = create();
hooks.random = counting;
ok('no randomness refuses the add before any request', res.ok === false &&
	index(res.error || '', 'no randomness') >= 0 &&
	curl_calls() == calls, sprintf('%J', res));
// Every draw gives the name another device has.
res = rename('F1', 'burrow-00000c');
ok('(setup) a device carries the name the next draws give', res.ok === true, sprintf('%J', res));
hooks.random = function() { return '\x00\x00\x0c'; };
calls = curl_calls();
res = create();
hooks.random = counting;
ok('three name collisions refuse the add before any write', res.ok === false &&
	index(res.error || '', 'no free name') >= 0 &&
	curl_calls() == calls + 1, sprintf('%J', res));
res = rename('F1', 'phone');
ok('(cleanup) the device has its name back', res.ok === true, sprintf('%J', res));
// The account at the cap: nine devices besides Default make ten.
panel.world.made = 10;
for (let i = 0; i < 9; i++)
	add_ready('X' + i, 'extra-' + i, i % length(W.KEYPAIRS));
calls = curl_calls();
res = create();
ok('the cap: ten devices refuse the add before any write, with the cap message', res.ok === false &&
	index(res.error || '', 'the account has 10 devices, AirVPN\'s maximum; remove one first') == 0 &&
	curl_calls() == calls + 1, sprintf('%J', res));
panel.world.action_reply.add = { status: 200, body: { error: 'Enough' }, headers: {} };
res = create();
ok('a refusal which the list shows to be the cap is the cap message too', res.ok === false &&
	index(res.error || '', 'the account has 10 devices') == 0, sprintf('%J', res));
panel.world.action_reply.add = null;
panel.world.devices = filter(panel.world.devices, function(d) { return index(d.id, 'X') != 0; });

// ── a rate-limited add, and the next from another process ────────────────
panel.world.action_reply.add = { status: 429, body: { error: 'Too many requests' }, headers: { 'retry-after': '120' } };
res = create();
ok('a rate-limited add answers its class and retry hint', res.ok === false && res.code == 'rate_limited' &&
	res.retry_after == 120, sprintf('%J', res));
panel.world.action_reply.add = null;
calls = curl_calls();
share();
unlink(WORK + '/other');
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=provider_rpc_write -D args=' +
	rpc_args({ account: 'airvpn1', method: 'create_device', args: {} }), WORK + '/other');
let other = answer_of(WORK + '/other');
ok('the next add from another process is refused by the cooldown, without a request',
	type(other) == 'object' && other.ok === false && other.code == 'rate_limited' && curl_calls() == calls,
	sprintf('%J', other));
// The cooldown the limit left in the account lasts 120 seconds. The clock
// moves past it, which also makes the devices added above ready.
panel.advance(125);

// ── removing through rpcd ────────────────────────────────────────────────
instance('main', 'D1');
ok('(setup) the instance is bound to it', A.apply(cursor(), 'main').state == 'success', sprintf('%J', R.read('main')));
calls = curl_calls();
res = remove('D1');
ok('a device an instance holds is refused by name of the instance, without a request', res.ok === false &&
	res.code == 'invalid_input' && index(res.error || '', 'used by instance main') >= 0 && curl_calls() == calls,
	sprintf('%J', res));
calls = curl_calls();
res = remove('D1');
ok('bound, it is refused the same way, without a request', res.ok === false &&
	index(res.error || '', 'used by instance main') >= 0 && curl_calls() == calls, sprintf('%J', res));
panel.world.action_reply.modify = { status: 200, body: { error: 'No' }, headers: {} };
let added = create();
panel.world.action_reply.modify = null;
calls = curl_calls();
res = remove(added.id);
ok('a device still being created is refused with no write', res.ok === false &&
	index(res.error || '', 'still creating') >= 0 &&
	curl_calls() == calls + 1, sprintf('%J', [ added, res ]));
calls = curl_calls();
res = remove('nope');
ok('a device which is not on the account is nothing to do: ok, no write', res.ok === true && res.removed === false &&
	curl_calls() == calls + 1, sprintf('%J', res));
n = length(panel.actions());
res = remove('D2');
ok('a device nobody holds is removed in the two steps, and the answer says the service removes it shortly',
	res.ok === true && res.removed === true &&
	index(res.message || '', 'removes the device shortly') >= 0, sprintf('%J', res));
eq('the marking name, the list, the deletion', from(panel.actions(), n), [ 'modify', 'delete' ]);
let marked = false;
for (let d in panel.world.devices)
	if (d.id == 'D2')
		marked = d.name == 'burrow-removing-D2';
res = detail();
ok('the device carries the marking name on the account, and the panel shows it as being removed, not restorable',
	marked && entry_of(res, 'D2').removing === true && entry_of(res, 'D2').restorable === false &&
	hints().names.D2 == 'burrow-d4e5f6', hints());

// ── the delete dialog's removal, core-driven ──────────────────────────────
calls = curl_calls();
res = remove('N1');
ok('while its instance exists the removal is refused in use, without a request', res.ok === false &&
	index(res.error || '', 'used by instance new1') >= 0 && curl_calls() == calls, sprintf('%J', res));
let del = RPC.delete_instance.call({ args: { instance: 'new1' } });
ok('(setup) the instance is deleted, its registration gone', del.ok === true &&
	R.read('new1') == null, sprintf('%J', del));
res = remove('N1');
ok('after the deletion the dialog\'s removal goes through', res.ok === true && res.removed === true,
	sprintf('%J', res));

// ── a removal and an apply never overlap ─────────────────────────────────
// An apply paused inside register_key holds the apply lock: no removal.
instance('r1', 'F1');
share();
let go = marker('go-1', false), paused = marker('paused-1', false);
child('-D mode=apply -D name=r1 -D pause=generator -D marker=' + paused + ' -D go=' + go, WORK + '/apply-1');
ok('(setup) a detached apply is registering a device', until(() => readfile(paused) != null, 20000));
calls = curl_calls();
res = remove('Default');
ok('a removal while an apply runs is busy, and nothing is asked of the service', !res.ok && res.code == 'busy' &&
	index(res.error || '', 'an apply is running') >= 0 && curl_calls() == calls,
	sprintf('%J %d', res, curl_calls() - calls));
writefile(go, '');
ap = answer_of(WORK + '/apply-1');
ok('and the apply finishes', type(ap) == 'object' && ap.state == 'success', sprintf('%J', ap));
ok('with the instance registered on the device', reg_field('r1', 'id') == 'F1', sprintf('%J', R.read('r1')));

// ── renaming through the write relay ─────────────────────────────────────
n = length(panel.actions());
res = rename('F1', 'living-room');
ok('renaming is one write and renames on the account', res.ok === true &&
	js(from(panel.actions(), n)) == js([ 'modify' ]),
	sprintf('%J', res));
calls = curl_calls();
still_creating(added.id);
let refused = [ rename('nope', 'x'), rename(added.id, 'x'), rename('F1', 'Default'),
	rename('F1', 'burrow-removing-x') ];
ok('an absent device, one still being created, a duplicate name and the reserved prefix are refused before any write',
	!length(filter(refused, function(x) { return x.ok !== false; })) && curl_calls() - calls == 4,
	sprintf('%J %d', refused, curl_calls() - calls));
res = rename('F1', 'living-room2');
// The device is free for the instance which is to bind it.
let del1 = A.delete_instance(cursor(), 'r1');
instance('r5', 'F1');
ap = A.apply(cursor(), 'r5');
ok('a device in use may be renamed, and it binds under the new name', res.ok === true && ap.state == 'success' &&
	reg_field('r5', 'id') == 'F1', sprintf('%J', [ res, ap ]));
let rn = A.renew_registration(cursor(), 'r5', 0, false);
ok('and its next registration asks the service by the name the list has now', rn.ok === true &&
	index(readfile(RUN + '/curl-config') || '', 'device=living-room2') >= 0, sprintf('%J', rn));
let del5 = A.delete_instance(cursor(), 'r5');
ok('(cleanup) the instances of the device are deleted, their registrations gone', del5.ok === true &&
	del1.ok === true &&
	R.read('r5') == null && R.read('r1') == null, sprintf('%J', [ del5, del1 ]));

// A removal paused before its write holds both locks: no apply starts.
share();
go = marker('go-2', false);
paused = marker('paused-2', false);
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=remove_device -D args=' +
	rpc_args({ account: 'airvpn1', id: 'Default' }) + ' -D pause=modify -D pause_before=1 -D marker=' + paused +
	' -D go=' + go, WORK + '/remove-2');
ok('(setup) the removal is with the provider, before its write', until(() => readfile(paused) != null, 20000));
let started = A.run_apply('main');
ok('a detached apply meanwhile is skipped', type(started) == 'object' && started.skipped === true &&
	started.reason == 'apply already running', sprintf('%J', started));
res = RPC.apply.call({ args: { instance: 'main' } });
ok('and a synchronous apply is refused by the write lock', !res.ok && res.code == 'busy' &&
	index(res.error || '', 'another change is still being made') >= 0, sprintf('%J', res));
writefile(go, '');
res = answer_of(WORK + '/remove-2');
ok('the removal finishes', type(res) == 'object' && res.ok === true && res.removed === true, sprintf('%J', res));
// The service still lists the device, marked: an apply which chooses it is
// refused, and nothing is registered.
keep_listed('Default');
instance('r6', 'Default');
ap = A.apply(cursor(), 'r6');
ok('an apply choosing it meanwhile is refused as being removed, with no registration',
	ap.state == 'failure' && index(ap.error || '', 'is being removed') >= 0 && reg_field('r6', 'id') == null,
	sprintf('%J', ap));
A.delete_instance(cursor(), 'r6');

// The other order with the synchronous apply, on a device burrow named.
let d3 = burrow_device();
instance('r3', d3);
share();
go = marker('go-3', false);
paused = marker('paused-3', false);
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=apply -D args=' + rpc_args({ instance: 'r3' }) +
	' -D pause=generator -D marker=' + paused + ' -D go=' + go, WORK + '/apply-3');
ok('(setup) a synchronous apply is registering a device', until(() => readfile(paused) != null, 20000));
calls = curl_calls();
res = remove(nameless);
ok('a removal beside a synchronous apply is refused by the write lock, before any request', !res.ok &&
	res.code == 'busy' && index(res.error || '', 'another change is still being made') >= 0 && curl_calls() == calls,
	sprintf('%J', res));
writefile(go, '');
ap = answer_of(WORK + '/apply-3');
ok('and the apply finishes', type(ap) == 'object' && ap.state == 'success' && reg_field('r3', 'id') == d3,
	sprintf('%J', ap));
calls = curl_calls();
res = remove(d3);
ok('once the apply is done, the removal is refused in use, without a request', !res.ok &&
	index(res.error || '', 'used by instance r3') >= 0 && curl_calls() == calls, sprintf('%J', res));

// ── the removal's states, and Restore ────────────────────────────────────
// The service refuses the marking name: no deletion.
panel.world.action_reply.modify = { status: 200, body: { error: 'No' }, headers: {} };
n = length(panel.actions());
res = remove('F1');
panel.world.action_reply.modify = null;
ok('a refused marking name is burrow\'s message and sends no deletion', res.ok === false &&
	index(res.error || '', 'refused the name which marks') >= 0 && js(from(panel.actions(), n)) == js([ 'modify' ]),
	sprintf('%J', res));
ok('the device is not marked, and nothing is offered to restore', entry_of(detail(), 'F1').removing === false &&
	entry_of(detail(), 'F1').restorable === false && hints().not_sent.F1 === true);
// The marking name is answered but not shown: no deletion.
panel.world.silent.modify = true;
n = length(panel.actions());
res = remove('F1');
panel.world.silent.modify = null;
ok('a marking name the list does not show sends no deletion', res.ok === false &&
	index(res.error || '', 'did not confirm the name which marks') >= 0 &&
	js(from(panel.actions(), n)) == js([ 'modify' ]),
	sprintf('%J', res));
// The deletion's answer is lost: it may have gone out.
panel.world.lose = W.ACTIONS.delete;
n = length(panel.actions());
res = remove('F1');
panel.world.lose = null;
ok('a deletion whose answer is lost is "not confirmed"', res.ok === false &&
	index(res.error || '', 'AirVPN did not confirm the removal') >= 0 &&
	js(from(panel.actions(), n)) == js([ 'modify', 'delete' ]), sprintf('%J', res));
res = detail();
ok('the device is marked, not restorable: the deletion may have gone out', entry_of(res, 'F1').removing === true &&
	entry_of(res, 'F1').restorable === false);
res = rename('F1', 'other-name');
ok('a marked device cannot be renamed', res.ok === false &&
	index(res.error || '', 'being removed') >= 0, sprintf('%J', res));
res = restore('F1');
ok('nor restored without the hint', res.ok === false && index(res.error || '', 'may already have been accepted') >= 0,
	sprintf('%J', res));
instance('r4', 'F1');
ap = A.apply(cursor(), 'r4');
ok('and cannot be bound: no registration was made', ap.state == 'failure' &&
	index(ap.error || '', 'is being removed') >= 0 && reg_field('r4', 'id') == null, sprintf('%J', ap));
A.delete_instance(cursor(), 'r4');
// Then the service executes the queued delete, however late: the device
// leaves the list.
panel.advance(W.READY_AFTER + 1);
ok('once the service executes the queued delete, the device leaves the list',
	length(keys(entry_of(detail(), 'F1'))) == 0 && reg_field('r4', 'id') == null, account_world());
// A deletion refused outright: Restore is offered.
panel.world.action_reply.delete = { status: 200, body: { error: 'Not now' }, headers: {} };
res = remove(nameless);
panel.world.action_reply.delete = null;
ok('a refused deletion is burrow\'s message', res.ok === false &&
	index(res.error || '', 'AirVPN did not confirm the removal') >= 0, sprintf('%J', res));
ok('and Restore is offered', entry_of(detail(), nameless).restorable === true);
// Restore takes the apply lock, as Remove does: while an apply holds it,
// Restore is refused before any request.
let held = Cm.acquire_lock(Cm.APPLY_LOCK_FILE, Cm.APPLY_MAX_RUNTIME);
calls = curl_calls();
res = restore(nameless);
Cm.release_lock(held);
ok('Restore is refused while an apply runs, before any request', !res.ok && res.code == 'busy' &&
	index(res.error || '', 'an apply is running') >= 0 && curl_calls() == calls, sprintf('%J', res));
calls = curl_calls();
share();
unlink(WORK + '/restore');
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=provider_rpc_write -D args=' +
	rpc_args({ account: 'airvpn1', method: 'restore_device', args: { id: nameless } }), WORK + '/restore');
res = answer_of(WORK + '/restore');
ok('and from a new process, which gives the device its name back with one write', type(res) == 'object' &&
	res.ok === true && curl_calls() - calls == 2, sprintf('%J', res));
res = detail();
ok('the hint went with it', entry_of(res, nameless).restorable === false &&
	entry_of(res, nameless).removing === false, sprintf('%J %s', account_world(), nameless));
// The process dies between the marking name and the deletion: the service
// performed the marking, and nothing was asked of it since.
let dying = burrow_device();
share();
unlink(WORK + '/crash');
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=remove_device -D args=' +
	rpc_args({ account: 'airvpn1', id: dying }) + ' -D die_after=modify', WORK + '/crash');
ok('(setup) the process died there', until(() => index(readfile(WORK + '/child.log') || '', 'simulated crash') >= 0,
	20000));
panel.load(PANEL_STATE);
res = detail();
ok('a process dying before the deletion leaves the device marked and restorable',
	entry_of(res, dying).removing === true &&
	entry_of(res, dying).restorable === true && readfile(WORK + '/crash') == null, sprintf('%J', res));
// The process dies after the deletion was asked for, its answer unseen: the
// deletion may have been accepted, so the device is marked for good.
let asked = burrow_device();
share();
unlink(WORK + '/crash-2');
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=remove_device -D args=' +
	rpc_args({ account: 'airvpn1', id: asked }) + ' -D die_after=delete', WORK + '/crash-2');
let crashes = () => length(split(readfile(WORK + '/child.log') || '', 'simulated crash')) - 1;
ok('(setup) the process died after the deletion was asked for', until(() => crashes() >= 2, 20000));
panel.load(PANEL_STATE);
res = detail();
ok('a process dying after the deletion was asked for leaves the device marked, not restorable',
	entry_of(res, asked).removing === true && entry_of(res, asked).restorable === false &&
	readfile(WORK + '/crash-2') == null, sprintf('%J', res));
// A later Remove of it which the service refuses proves nothing — the
// earlier deletion may have been accepted — so Restore stays refused.
keep_listed(asked);
panel.world.action_reply.delete = { status: 200, body: { error: 'Not now' }, headers: {} };
res = remove(asked);
panel.world.action_reply.delete = null;
ok('a removal of it refused later offers no Restore: an earlier deletion may have been accepted',
	res.ok === false && index(res.error || '', 'AirVPN did not confirm the removal') >= 0 &&
	entry_of(detail(), asked).restorable === false, sprintf('%J', res));
res = restore(asked);
ok('and Restore is refused for it', res.ok === false &&
	index(res.error || '', 'may already have been accepted') >= 0, sprintf('%J', res));
instance('r8', asked);
ap = A.apply(cursor(), 'r8');
ok('and no instance binds it', ap.state == 'failure' && index(ap.error || '', 'is being removed') >= 0 &&
	reg_field('r8', 'id') == null, sprintf('%J', ap));
A.delete_instance(cursor(), 'r8');
// A device whose deletion the service keeps queued is marked for good, and
// never restorable: the deletion may have been accepted.
let stuck = 'N2';
panel.world.silent.delete = true;
res = remove(stuck);
panel.world.silent.delete = null;
ok('(setup) a device whose deletion is queued stays marked, not restorable', res.ok === true &&
	entry_of(detail(), stuck).removing === true && entry_of(detail(), stuck).restorable === false, sprintf('%J', res));
res = restore(dying);
ok('so it can be named back', res.ok === true && type(res.name) == 'string', sprintf('%J', res));
instance('r7', dying);
ap = A.apply(cursor(), 'r7');
ok('and is a device an instance can bind again', ap.state == 'success' && reg_field('r7', 'id') == dying,
	sprintf('%J', ap));
A.delete_instance(cursor(), 'r7');
// A sign-out leaves the account scope empty, the hints with it; a sign-in
// does not bring them back, so nothing is offered for Restore afterwards.
let kept = burrow_device();
panel.world.action_reply.delete = { status: 200, body: { error: 'Not now' }, headers: {} };
res = remove(kept);
panel.world.action_reply.delete = null;
ok('(setup) a device is left for Restore before the sign-out', entry_of(detail(), kept).restorable === true,
	sprintf('%J', res));
RPC.logout.call({ args: { account: 'airvpn1' } });
eq('a sign-out leaves the account scope empty, hints included', scope_keys(), []);
RPC.login.call({ args: { account: 'airvpn1', payload: { token: W.KEY } } });
res = detail();
ok('after a sign-in nothing is offered for Restore: the hints went with the session',
	!length(filter(res.devices || [], function(d) { return d.restorable === true; })) &&
	entry_of(res, kept).removing === true, sprintf('%J', res));
res = restore(kept);
ok('and Restore is refused', res.ok === false && index(res.error || '', 'may already have been accepted') >= 0,
	sprintf('%J', res));
// A store which refuses the hint's write sends nothing.
add_ready('N7', 'seventh', 0);
add_ready('N8', 'eighth', 1);
hooks.dry = 'account';
n = length(panel.actions());
res = remove('N7');
hooks.dry = null;
ok('a previous name the store will not keep changes nothing on the account', res.ok === false &&
	index(res.error || '', 'previous name could not be kept') >= 0 && length(panel.actions()) == n, sprintf('%J', res));
panel.world.silent.delete = true;
res = remove('N8');
panel.world.silent.delete = null;
ok('(setup) a deletion the service keeps queued: the device stays marked', res.ok === true &&
	entry_of(detail(), 'N8').removing === true && entry_of(detail(), 'N8').restorable === false);
n = length(panel.actions());
res = remove('N8');
ok('a repeated removal of it asks for the deletion again, without the marking name, and never offers Restore',
	res.ok === true && js(from(panel.actions(), n)) == js([ 'delete' ]) && entry_of(detail(), 'N8').restorable === false,
	sprintf('%J', res));
// The account's store cannot be read from the moment the service performed
// the marking until the removal has answered: a second process removes the
// device, held just after the marking, while the store is a directory no
// process can read, root included. The proof cannot be taken away then, so
// no deletion is asked for.
add_ready('N41', 'forty-one', 0);
share();
let go_b = marker('go-blind', false), paused_b = marker('paused-blind', false);
unlink(WORK + '/blind');
n = length(panel.actions());
child('-D mode=rpc -D rpcd=' + global.RPCD + ' -D method=remove_device -D args=' +
	rpc_args({ account: 'airvpn1', id: 'N41' }) + ' -D pause=burrow-removing-N41 -D marker=' + paused_b +
	' -D go=' + go_b, WORK + '/blind');
ok('(setup) the second process has had the device marked', until(() => readfile(paused_b) != null, 20000));
move(ACCOUNT, ACCOUNT + '.aside');
mkdir(ACCOUNT, 0o700);
writefile(go_b, '');
res = answer_of(WORK + '/blind');
rmdir(ACCOUNT);
move(ACCOUNT + '.aside', ACCOUNT);
let sent_b = map(filter(from(panel.world.actions, n), (a) => a.id == 'N41'), (a) => a.action);
ok('a removal whose proof cannot be read before the deletion sends no deletion', type(res) == 'object' &&
	res.ok === false && index(res.error || '', 'removal could not be recorded') >= 0 && js(sent_b) == js([ 'modify' ]),
	sprintf('%J %J', res, sent_b));
res = detail();
ok('so no deletion of a device went out while the panel offers it for Restore',
	!(index(sent_b, 'delete') >= 0 && entry_of(res, 'N41').restorable === true), sprintf('%J %J', sent_b, res));
ok('the device stays marked and restorable then: no deletion was asked for',
	entry_of(res, 'N41').removing === true && entry_of(res, 'N41').restorable === true, sprintf('%J', res));
n = length(panel.actions());
res = remove('N41');
ok('a later removal with the store readable asks only for the deletion, and offers no Restore after it',
	res.ok === true && res.removed === true && js(from(panel.actions(), n)) == js([ 'delete' ]) &&
	entry_of(detail(), 'N41').restorable === false, sprintf('%J', res));
// A deletion answered "not found": the device left the account in between.
add_ready('N42', 'forty-two', 1);
panel.world.action_reply.delete = { status: 200, body: { error: 'Device not found' }, headers: {} };
res = remove('N42');
panel.world.action_reply.delete = null;
ok('a deletion answered "not found" is a device no longer on the account', res.ok === true &&
	res.removed === false && index(res.message || '', 'no longer on the account') >= 0, sprintf('%J', res));
ok('it offers no Restore, and both locks are free afterwards', entry_of(detail(), 'N42').restorable === false &&
	hints().not_sent.N42 == null && Cm.lock_busy(Cm.APPLY_LOCK_FILE) === false &&
	Cm.lock_busy(Cm.RPC_WRITE_LOCK) === false, sprintf('%J', hints()));

// The name an instance form asks for reaches the provider through rpcd's
// relay; one the device rules refuse is refused before any request.
{
	let calls = curl_calls();
	let res = RPC.provider_rpc_write.call({ args: { account: 'airvpn1', method: 'create_device',
		args: { name: 'burrow-removing-media' } } });
	ok('a name asked for through rpcd reaches the provider, which refuses a reserved one before any request',
		type(res) == 'object' && res.ok === false && res.code == 'invalid_input' &&
		index(res.error || '', 'a device name is 1 to') == 0 && curl_calls() == calls, sprintf('%J', res));
}

// ── secrets ──────────────────────────────────────────────────────────────
{
	let journal = js(panel.journal), hints_text = js(hints());
	ok('no API key, private key or preshared key reaches the requests\' journal or the hints',
		!quoted(journal, SECRETS) && !quoted(hints_text, SECRETS), { journal: length(panel.journal) });
	ok('the hints hold names only', !quoted(hints_text, [ 'private_key', 'preshared_key' ]));
	ok('the root-only store holds no private key', !quoted(readfile(ACCOUNT) || '', private_keys()));
}

// ── cleanup ──────────────────────────────────────────────────────────────
RT.netifd_dump = real_dump;
system([ 'rm', '-rf', RESPONSES, WORK ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(STATE + '/wg-pubkeys');
unlink(STATE + '/wg-calls');
unlink(R.STORE);
unlink(ACCOUNT);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN PANEL TESTS PASSED');
exit(fails ? 1 : 0);
