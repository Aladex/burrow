#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The generic WireGuard provider driven by the core, as it runs on a router:
// files imported through rpcd's provider_rpc_write (what the LuCI plugin
// calls), the production context and secret store, the core's cache
// refresh, apply, the peer with its preshared key, the file's resolvers,
// rotation across the imported peers, renewal, removing a file, sign-out and
// deleting the instance. Nothing in the core knows this provider: the
// imported files reach the core's routing, rotation and handshake check
// through the contract alone.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;
// A WireGuard account keeps a list of its own (capabilities.servers_scope).
const WG_LIST = { kind: 'account', id: 'wireguard1', provider: 'wireguard' };
const SCOPE = { kind: 'account', id: 'wireguard1' };

import { readfile, writefile, unlink, stat } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/fixtures/wg_confs.uc')();
const K = W.K;
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');
const ROT = require('burrow.rotate');
const CTXP = require('burrow.ctx');

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}

function config(extra) {
	let main = { '.type': 'instance', provider: 'wireguard', interface: 'burrow', enabled: '1', hop_mode: 'standard',
		auto_routing: '1', vpn_dns: 'config', locations: [ 'de' ] };
	for (let k, v in (extra || {}))
		main[k] = v;
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: main }, network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } },
		firewall: {}, dhcp: {} };
	return cursor();
}
function set(uci, extra) {
	for (let k, v in extra)
		uci.set('burrow', 'main', k, v);
	uci.commit('burrow');
}
function peer_of(uci) {
	let p = null;
	uci.foreach('network', 'wireguard_burrow', function(s) { p = s; });
	return p;
}
const SECRETS = [ K.PRIVATE, K.PSK ];
function in_uci_outside_wg() {
	// The interface's private key and its peer's preshared key are where
	// WireGuard needs them; anywhere else in UCI is a leak.
	let m = json(sprintf('%J', global.MOCK_UCI));
	if (m.network && m.network.burrow)
		delete m.network.burrow.private_key;
	for (let n, s in (m.network || {}))
		if (s['.type'] == 'wireguard_burrow')
			delete s.preshared_key;
	return filter(SECRETS, (x) => index(sprintf('%J', m), x) >= 0);
}

writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
let real_dump = RT.netifd_dump;
RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };

let rpc = loadfile(RPCD)().burrow;
function rpc_write(method, args) {
	return rpc.provider_rpc_write.call({ args: { provider: 'wireguard', method: method, args: args } });
}

// ── import through rpcd, as the plugin does ──────────────────────────────
let uci = config();
let res = I.resolve(uci, 'main');
ok('an instance with option provider wireguard resolves to this provider', res.ok === true &&
	res.provider.id == 'wireguard', sprintf('%J', res.error));
let st = rpc.session_state.call({ args: { provider: 'wireguard' } });
ok('there is no sign-in: the session is always there', st.logged_in === true, sprintf('%J', st));
let r = rpc_write('import', { name: 'home', country: 'de', city: 'Berlin', text: W.HOME });
ok('a file is imported through rpcd\'s write relay', r.ok === true && r.peers == 1, sprintf('%J', r));
r = rpc_write('import', { name: 'service', country: 'nl', text: W.SERVICE });
ok('and a second one of the same identity', r.ok === true && r.peers == 2, sprintf('%J', r));
r = rpc.provider_rpc.call({ args: { provider: 'wireguard', method: 'import', args: {} } });
ok('the read relay refuses the import', r.ok === false && r.code == 'invalid_input', sprintf('%J', r));
r = rpc_write('import', { name: 'bad', country: 'de', text: replace(W.HOME, '198.51.100.20', 'vpn.example.com') });
ok('a refused file comes back with the reason, for the plugin to show', r.ok === false && r.code == 'invalid_input' &&
	index(r.error, 'host name') >= 0, sprintf('%J', r));
r = rpc_write('import', { name: 'bad', country: 'de', text: replace(W.HOME, 'Address = 10.66.66.2/32', 'Address = ' + K.PSK) });
ok('a key in the wrong field is refused through rpcd without a piece of it', r.ok === false &&
	index(r.error, substr(K.PSK, 0, 8)) < 0 && index(r.error, substr(K.PSK, 20, 8)) < 0, sprintf('%J', r));
let l = rpc.provider_rpc.call({ args: { provider: 'wireguard', method: 'list', args: {} } });
eq('the read relay lists what is imported', map(l.configs, (c) => c.name), [ 'home', 'service' ]);
let sfile = STATE + '/accounts/wireguard1.json';
ok('the files are in the provider\'s root-only secret file', index(readfile(sfile) || '', K.PRIVATE) >= 0 &&
	index(readfile(sfile) || '', K.PSK) >= 0 && (stat(sfile).mode & 0o777) == 0o600);
eq('and in no UCI configuration', in_uci_outside_wg(), []);

// ── the server list, refreshed by the core ───────────────────────────────
let rf = CACHE.refresh(uci, WG_LIST);
ok('the core refreshes the imported peers into its cache', rf.ok === true && rf.path == RUN + '/burrow_servers_acct_wireguard1.json',
	sprintf('%J', rf));
eq('three servers in two countries', [ rf.stats.gateways, rf.stats.countries ], [ 3, 2 ]);
let cache = readfile(rf.path) || '';
ok('the cache holds no key the files carried', index(cache, K.PRIVATE) < 0 && index(cache, K.PSK) < 0);

// ── apply: the file's key, its peer and preshared key, its resolvers ─────
let ap = A.apply(uci, 'main');
ok('apply connects to the home server', ap.state == 'success' && ap.gateway == 'home.1', sprintf('%J', ap));
uci = cursor();
eq('the interface holds the file\'s private key', uci.get('network', 'burrow', 'private_key'), K.PRIVATE);
eq('and its addresses', uci.get('network', 'burrow', 'addresses'), [ '10.66.66.2/32', 'fd42:42:42::2/128' ]);
let p = peer_of(uci);
eq('the peer: the file\'s endpoint, key, preshared key and keepalive', [ p.endpoint_host, p.endpoint_port, p.public_key,
	p.preshared_key, p.persistent_keepalive ], [ '198.51.100.20', '51820', K.HOME_PUB, K.PSK, '15' ]);
eq('the file\'s resolvers are pushed', uci.get('network', 'burrow', 'dns'), [ '10.66.66.1', 'fd42:42:42::1' ]);
eq('and the server forwards IPv6', uci.get('network', 'burrow', 'burrow_ipv6'), '1');
eq('no key reached UCI outside the interface and its peer', in_uci_outside_wg(), []);
let rec = R.read('main');
ok('the core keeps the registration, without the private key', rec != null && rec.provider == 'wireguard' &&
	index(sprintf('%J', rec), K.PRIVATE) < 0, sprintf('%J', rec));

// ── rotation across the imported peers of a place ────────────────────────
set(uci, { locations: [ 'nl' ] });
ap = A.apply(cursor(), 'main');
let first = ap.gateway;
ok('a location with two peers connects to one of them', ap.state == 'success' &&
	index([ 'service.1', 'service.2' ], first) >= 0, sprintf('%J', ap));
let rot = ROT.rotate(cursor(), 'main');
ok('rotation moves to the other one', rot.ok === true && rot.server != first &&
	index([ 'service.1', 'service.2' ], rot.server) >= 0, sprintf('%J', [ first, rot ]));
p = peer_of(cursor());
ok('and the peer of a file without a preshared key carries none', p.preshared_key == null, sprintf('%J', p));

// ── the daemon's renewal: the same key, nothing to change ────────────────
let rn = A.renew_registration(cursor(), 'main');
ok('renewing the registration returns the same key and changes nothing', rn.ok === true && rn.key_changed === false,
	sprintf('%J', rn));

// ── a file removed: its servers leave the list at the next refresh ───────
r = rpc_write('remove', { name: 'service' });
ok('a file is removed through rpcd', r.ok === true, sprintf('%J', r));
rf = CACHE.refresh(cursor(), WG_LIST);
eq('and the refreshed list holds the other file\'s peer only', rf.stats.gateways, 1);

// ── deleting the instance: nothing to unregister ─────────────────────────
let del = A.delete_instance(cursor(), 'main');
ok('deleting the instance works with nothing to unregister', del.ok === true, sprintf('%J', del));
ok('and leaves no registration', R.read('main') == null);
ok('the imported file stays for the next instance', index(readfile(sfile) || '', K.PRIVATE) >= 0);

// ── a sign-out and a removal at the same time ────────────────────────────
// Two production contexts over the real secret file, the sign-out slipped in
// just before the removal writes its remainder back. Both take the imports
// lock, so the sign-out cannot report success and then see the removal put
// a file — and its private key — back.
{
	let P = I.provider('wireguard').provider;
	rpc_write('import', { name: 'service', country: 'nl', text: W.SERVICE });
	let A = CTXP.make({ provider: P, options: {}, scope: SCOPE });
	let B = CTXP.make({ provider: P, options: {}, scope: SCOPE, lock_wait_ms: 300 });
	let real_set = A.secrets.set;
	let lo = null;
	A.secrets = { get: A.secrets.get, delete: A.secrets.delete, set: function(k, v) {
		lo = P.logout(B);
		return real_set(k, v);
	} };
	let rm = P.rpc.remove.call(A, { name: 'service' });
	ok('the removal completes', rm.ok === true, sprintf('%J', rm));
	let left = index(readfile(sfile) || '', K.PRIVATE) >= 0;
	ok('a sign-out during it does not report success while a key stays behind', lo != null && !(lo.ok === true && left),
		sprintf('%J', [ lo, left ]));
	ok('it waits for the lock and says so', lo != null && lo.ok === false && lo.error.code == 'busy', sprintf('%J', lo));
	let again = P.logout(CTXP.make({ provider: P, options: {}, scope: SCOPE }));
	ok('the next sign-out forgets everything', again.ok === true && index(readfile(sfile) || '', K.PRIVATE) < 0,
		sprintf('%J', again));
	rpc_write('import', { name: 'home', country: 'de', city: 'Berlin', text: W.HOME });
}

// ── sign-out forgets the imports ──────────────────────────────────────────
let lo = rpc.logout.call({ args: { provider: 'wireguard' } });
ok('signing out works', lo.ok === true, sprintf('%J', lo));
ok('and leaves no file behind', index(readfile(sfile) || '', K.PRIVATE) < 0 && index(readfile(sfile) || '', K.PSK) < 0);

// ── a record that outlived its instance, cleared by the override ─────────
// Two ways the core deletes or resets an instance without the provider
// hearing of it: the provider package could not be loaded at the time, or
// its unregister answered busy. The identity the instance held stays
// recorded as in use; the explicit override in the import clears it.
function other_identity() {
	return replace(W.HOME, K.PRIVATE, K.OTHER_PRIVATE);
}
function stuck_then_replaced(label, lose_unregister) {
	rpc.logout.call({ args: { provider: 'wireguard' } });
	let u = config();
	rpc_write('import', { name: 'home', country: 'de', city: 'Berlin', text: W.HOME });
	CACHE.refresh(u, WG_LIST);
	let a = A.apply(cursor(), 'main');
	ok(label + ': the instance connects and holds the identity', a.state == 'success' &&
		sprintf('%J', rpc.provider_rpc.call({ args: { provider: 'wireguard', method: 'list', args: {} } }).instances) ==
		'[ "main" ]', sprintf('%J', a));
	let restore = lose_unregister();
	let d = A.delete_instance(cursor(), 'main');
	restore();
	ok(label + ': the reset goes through', d.ok === true, sprintf('%J', d));
	eq(label + ': and the record of main is left behind', rpc.provider_rpc.call({ args: { provider: 'wireguard',
		method: 'list', args: {} } }).instances, [ 'main' ]);
	rpc_write('remove', { name: 'home' });
	let r = rpc_write('import', { name: 'new', country: 'de', text: other_identity() });
	ok(label + ': another identity is refused, naming the instance', r.ok === false &&
		index(r.error, '(in use by: main)') >= 0, sprintf('%J', r));
	r = rpc_write('import', { name: 'new', country: 'de', text: other_identity(), replace_identity: true });
	ok(label + ': the override imports it', r.ok === true, sprintf('%J', r));
	eq(label + ': and no record is left', rpc.provider_rpc.call({ args: { provider: 'wireguard', method: 'list',
		args: {} } }).instances, []);
}
stuck_then_replaced('provider absent during the reset', function() {
	// The account's provider cannot be loaded when the instance is reset.
	let c = cursor();
	c.set('burrow', 'wireguard1', 'provider', 'gone');
	c.commit('burrow');
	return function() {
		let c2 = cursor();
		c2.set('burrow', 'wireguard1', 'provider', 'wireguard');
		c2.commit('burrow');
	};
});
stuck_then_replaced('unregister busy during the reset', function() {
	let P = I.provider('wireguard').provider;
	let real = P.unregister_key;
	P.unregister_key = function() {
		return { ok: false, error: { code: 'busy', message: 'another process holds the imports lock; try again shortly' } };
	};
	return function() { P.unregister_key = real; };
});

// ── two WireGuard accounts: an identity and a list each ──────────────────
// One identity per account, so a second service, or a second identity of
// the same one, is another account; each keeps its own list, and an
// instance connects with its account's identity.
{
	rpc.logout.call({ args: { account: 'wireguard1' } });
	let u = config();
	global.MOCK_UCI.burrow.wireguard2 = { '.type': 'account', provider: 'wireguard', label: 'Office', n: '2' };
	global.MOCK_UCI.burrow.media = { '.type': 'instance', account: 'wireguard2', interface: 'pv_media', enabled: '1',
		hop_mode: 'standard', auto_routing: '0', vpn_dns: 'config', locations: [ 'de' ] };
	global.MOCK_UCI.network.pv_media = { '.type': 'interface', nohostroute: '1', auto: '1' };
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' },
		{ interface: 'pv_media', up: true, proto: 'wireguard' } ] }; };
	let w = (account, method, args) => rpc.provider_rpc_write.call({ args: { account: account, method: method,
		args: args } });
	let r1 = w('wireguard1', 'import', { name: 'home', country: 'de', city: 'Berlin', text: W.HOME });
	let r2 = w('wireguard2', 'import', { name: 'home', country: 'de', city: 'Berlin',
		text: replace(W.HOME, K.PRIVATE, K.OTHER_PRIVATE) });
	ok('two accounts take an identity each', r1.ok === true && r2.ok === true, sprintf('%J / %J', r1, r2));
	let f1 = readfile(STATE + '/accounts/wireguard1.json') || '', f2 = readfile(STATE + '/accounts/wireguard2.json') || '';
	ok('each in its own store', index(f1, K.PRIVATE) >= 0 && index(f1, K.OTHER_PRIVATE) < 0 &&
		index(f2, K.OTHER_PRIVATE) >= 0 && index(f2, K.PRIVATE) < 0);
	eq('the lists in use are the accounts\' own', map(I.lists_in_use(cursor()), (k) => [ k.kind, k.id ]),
		[ [ 'account', 'wireguard1' ], [ 'account', 'wireguard2' ] ]);
	let c1 = CACHE.refresh(cursor(), WG_LIST);
	let c2 = CACHE.refresh(cursor(), { kind: 'account', id: 'wireguard2', provider: 'wireguard' });
	ok('each list is refreshed into a file of its own', c1.ok === true && c2.ok === true &&
		c1.path == RUN + '/burrow_servers_acct_wireguard1.json' && c2.path == RUN + '/burrow_servers_acct_wireguard2.json',
		sprintf('%J / %J', c1, c2));
	let a1 = A.apply(cursor(), 'main'), a2 = A.apply(cursor(), 'media');
	ok('both instances connect', a1.state == 'success' && a2.state == 'success', sprintf('%J / %J', a1, a2));
	let c = cursor();
	eq('each with its account\'s identity', [ c.get('network', 'burrow', 'private_key'), c.get('network', 'pv_media',
		'private_key') ], [ K.PRIVATE, K.OTHER_PRIVATE ]);
	eq('signing one account out leaves the other\'s files', [ rpc.logout.call({ args: { account: 'wireguard1' } }).ok,
		index(readfile(STATE + '/accounts/wireguard1.json') || '', K.PRIVATE) < 0,
		index(readfile(STATE + '/accounts/wireguard2.json') || '', K.OTHER_PRIVATE) >= 0 ], [ true, true, true ]);
	rpc.logout.call({ args: { account: 'wireguard2' } });
	delete global.MOCK_UCI.burrow.media;
	delete global.MOCK_UCI.burrow.wireguard2;
	unlink(RUN + '/burrow_servers_acct_wireguard2.json');
}

RT.netifd_dump = real_dump;
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(R.STORE);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL WIREGUARD CORE TESTS PASSED');
exit(fails ? 1 : 0);
