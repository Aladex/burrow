#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The core's provider wiring: an instance only runs with a provider it names,
// the peer written to the interface is the provider's, a hop mode whose entry
// the core selects gets a different entry server, the routing skips come from
// the registered addresses, a list that needs a session is not fetched
// without one, an account's device limit bounds instance creation, and rpcd
// relays a provider's own calls by access level. Driven through offline test
// providers (fixtures/loader/burrow/provider/). Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, stat } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const I = require('burrow.instance');
const A = require('burrow.apply');
const S = require('burrow.select');
const R = require('burrow.registration');
const RT = require('burrow.routing');
const CACHE = require('burrow.cache');
const SV = loadfile(HERE + '/fixtures/servers.uc')();
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

function config(sections) {
	global.MOCK_UCI = { burrow: sections, network: {}, firewall: {}, dhcp: {} };
	return cursor();
}

// ── an instance runs with the account it names, or not at all ───────────
{
	let uci = config({ main: { '.type': 'instance', interface: 'burrow', enabled: '1' } });
	let res = I.resolve(uci, 'main');
	check('an instance without option account is not runnable', res.ok === false && res.runnable === false);
	check('and says why', index(res.error, 'has no account') >= 0, res.error);
	let ap = A.apply(uci, 'main');
	check('apply refuses it as not runnable', ap.state == 'failure' && ap.runnable === false, sprintf('%J', ap));
	check('and writes nothing to the network configuration', length(keys(global.MOCK_UCI.network)) == 0);
	check('and registers no key for it', R.read('main') == null);
	let st = require('burrow.status').status(uci, 'main');
	check('the status asks for an account', st.runnable === false && st.action_required == 'set_account',
		sprintf('%J', [ st.runnable, st.action_required ]));

	uci = config({ main: { '.type': 'instance', provider: 'nosuch', interface: 'burrow' } });
	res = I.resolve(uci, 'main');
	check('a provider that is not installed makes the instance not runnable', res.ok === false &&
		index(res.error, 'not installed') >= 0, res.error);

	uci = config({ main: { '.type': 'instance', provider: 'local', interface: 'burrow' } });
	res = I.resolve(uci, 'main');
	check('a named provider resolves', res.ok === true && res.provider.id == 'local');
	check('the hop mode defaults to the provider\'s first', res.s.hop_mode == 'standard' && res.s.mode_entry == 'none');
	check('and carries its IPv6 flag', res.s.mode_ipv6 === true);
	uci = config({ main: { '.type': 'instance', provider: 'local', hop_mode: 'double', vpn_dns: 'standard' } });
	res = I.resolve(uci, 'main');
	check('a declared mode without IPv6 says so', res.ok && res.s.mode_ipv6 === false && res.s.mode_entry == 'fixed');
	check('a declared DNS variant resolves to its addresses', res.s.dns_servers != null &&
		sprintf('%J', res.s.dns_servers) == sprintf('%J', { v4: [ '10.64.0.1' ], v6: [ 'fd64::1' ] }));
	uci = config({ main: { '.type': 'instance', provider: 'local', hop_mode: 'secure_core' } });
	res = I.resolve(uci, 'main');
	check('a hop mode the provider does not offer is not runnable, never mapped to another',
		res.ok === false && index(res.error, 'secure_core') >= 0, res.error);
	uci = config({ main: { '.type': 'instance', provider: 'local', vpn_dns: 'elsewhere' } });
	check('an undeclared DNS variant is treated as off', I.resolve(uci, 'main').s.vpn_dns == 'off');
	check('a bad provider id is not a provider', config({ main: { '.type': 'instance', provider: 'Bad Id' } }) &&
		I.resolve(cursor(), 'main').ok === false);
}

// ── the MTU a provider's service expects ─────────────────────────────────
// capabilities.mtu goes along with the settings beside the instance's own
// MTU, never in its place: the automatic value is made of it and of the WAN
// (routing.automatic_mtu). A value that is no MTU reads as none. Nothing of
// this is written back to the config.
{
	const _common = require('burrow.common');
	const hinted = I.provider('fakemtu').provider, plain = I.provider('local').provider;
	// The same provider without the hint.
	const bare = { ...hinted, capabilities: { ...hinted.capabilities } };
	delete bare.capabilities.mtu;
	let settings = function(opts) {
		return _common.load_settings(config({ main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			...opts } }), 'main');
	};
	let fitted = function(opts, prov) {
		let out = I.fit(settings(opts), prov || hinted);
		return (out.ok === true) ? [ out.s.mtu, out.s.provider_mtu ] : out;
	};
	let is = (got, want) => sprintf('%J', got) == sprintf('%J', want);
	check('the provider\'s MTU goes along with an instance without one', is(fitted({}), [ null, 1320 ]));
	check('and beside an MTU of the instance\'s own', is(fitted({ mtu: '1400' }), [ 1400, 1320 ]));
	check('the lowest and the highest value of its own are kept',
		is([ fitted({ mtu: '1280' })[0], fitted({ mtu: '1500' })[0] ], [ 1280, 1500 ]));
	check('a stored value that is no MTU reads as none', is(fitted({ mtu: '9999' }), [ null, 1320 ]));
	check('a provider that declares no MTU says none', is(fitted({}, plain), [ null, null ]));
	check('and keeps one of the instance\'s own', is(fitted({ mtu: '1400' }, plain), [ 1400, null ]));
	check('and the hint changes nothing else in the settings',
		is({ ...I.fit(settings({ mtu: '1400' }), hinted).s, provider_mtu: null }, { ...I.fit(settings({ mtu: '1400' }), bare).s, provider_mtu: null }));
	let loaded = settings({});
	let before = sprintf('%J', global.MOCK_UCI);
	I.fit(loaded, hinted);
	check('the configuration itself is not written', sprintf('%J', global.MOCK_UCI) == before);
	// An instance that does not fit its provider gets its settings back as
	// they were loaded: the hint is no reason to change them.
	let refused = I.fit(settings({ hop_mode: 'tor' }), hinted);
	check('a hop mode that is not offered is not runnable, and its settings stay as loaded',
		refused.ok === false && refused.runnable === false && index(refused.error, 'tor') >= 0 && refused.s.mtu == null,
		sprintf('%J', refused));
}

// ── the peer on the interface is the provider's ──────────────────────────
// And for a hop mode whose entry the core selects: entered at a different
// server, forwarded on the exit's hop port, with the exit's key.
{
	let uci = config({ main: { '.type': 'instance', provider: 'local', interface: 'burrow', hop_mode: 'multi',
		entry_locations: [ 'se' ] } });
	let res = I.resolve(uci, 'main');
	let exit = SV.server('DE#1', { country: 'de', hop_modes: [ 'multi' ], host: '198.51.100.10', hop_port: 3101,
		key: 'yt3ntUCNj3gJ/12RQ7HZZKh4YGZzTiTHp3IBqdpBlHk=' });
	let se = SV.server('SE#1', { country: 'se', hop_modes: [ 'multi' ], host: '198.51.100.20', hop_port: 3102 });
	let fr = SV.server('FR#1', { country: 'fr', hop_modes: [ 'multi' ], host: '198.51.100.30', hop_port: 3103 });
	let doc = SV.doc([ exit, se, fr ]);
	let reg = R.ensure(uci, res);
	check('a key is registered first', reg.ok === true && type(reg.registration.addresses) == 'array', sprintf('%J', reg));

	let entries = {};
	for (let i = 0; i < 20; i++) {
		let e = S.pick_entry(doc, res.s, exit);
		entries[e ? e.server.id : 'none'] = true;
	}
	check('the entry is a different server in the entry locations', sprintf('%J', keys(entries)) == '[ "SE#1" ]',
		sprintf('%J', keys(entries)));
	let anywhere = { ...res.s, entry_locations: [] };
	let seen = {};
	for (let i = 0; i < 40; i++)
		seen[S.pick_entry(doc, anywhere, exit).server.id] = true;
	check('without entry locations, and with no place for the router, any server of the mode in another country may be the entry',
		seen['SE#1'] && seen['FR#1'] && !seen['DE#1']);
	check('with no other server of the mode there is no entry', S.pick_entry(SV.doc([ exit ]), anywhere, exit) == null);

	let env = { res: res, cache: doc, reg: reg.registration, uci: uci };
	let up = A.connect_one(uci, 'burrow', exit, env);
	let peer = null;
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	check('the peer is written', peer != null, sprintf('%J', global.MOCK_UCI.network));
	check('it enters at the entry server', peer && peer.endpoint_host == '198.51.100.20', peer ? peer.endpoint_host : null);
	check('on the exit\'s hop port, with the exit\'s key', peer && peer.endpoint_port == '3101' &&
		peer.public_key == 'yt3ntUCNj3gJ/12RQ7HZZKh4YGZzTiTHp3IBqdpBlHk=');
	check('and the stamps name both servers', peer && peer.burrow_gateway == 'DE#1' && peer.burrow_entry == 'SE#1');
	check('the interface carries the registration\'s addresses',
		sprintf('%J', uci.get('network', 'burrow', 'addresses')) == sprintf('%J', reg.registration.addresses));
	check('and the normalized IPv6 stamp, not a provider bitmask', uci.get('network', 'burrow', 'burrow_ipv6') == '0' &&
		uci.get('network', 'burrow', 'burrow_features') == null);

	let lonely = { res: res, cache: SV.doc([ exit ]), reg: reg.registration, uci: uci };
	check('an exit with no entry server is skipped, not connected single-hop',
		A.connect_one(uci, 'burrow', exit, lonely) === false && lonely.peer == null);
	let wrong = { res: res, cache: doc, reg: reg.registration, uci: uci };
	check('a server outside the hop mode gets no peer from the provider',
		A.build_peer(wrong, SV.server('NL#9', { hop_modes: [ 'standard' ] })).error != null);
}

// ── the routing skips come from the registered addresses ─────────────────
{
	unlink(R.STORE);
	R.record('main', 'local', { addresses: [ '10.5.0.2/16', 'fd05::2/128' ] }, null, null, null, 'local1');
	R.record('second', 'local', { addresses: [ '10.64.7.2/32' ] }, null, null, null, 'local1');
	let own = RT.tunnel_networks();
	check('a registered /16 puts its network into the skips', own['10.5.0.0/16'] === true, sprintf('%J', own));
	check('a registered /32 is its own network', own['10.64.7.2/32'] === true);
	check('no provider range is assumed', own['10.2.0.0/16'] == null);
	global.MOCK_UCI = { network: {
		lan: { '.type': 'interface', proto: 'static', ipaddr: '10.2.0.1/16' },
		vpnside: { '.type': 'interface', proto: 'static', ipaddr: '10.5.0.9/16' },
		guest: { '.type': 'interface', proto: 'static', ipaddr: '192.168.7.1/24' } } };
	let locals = RT.local_subnets(cursor(), {}, own);
	let targets = map(locals, function(l) { return l.target; });
	check('a tunnel network is not routed around the tunnel', index(targets, '10.5.0.0/16') < 0, sprintf('%J', targets));
	check('a LAN in 10.2.0.0/16 is a local subnet like any other', index(targets, '10.2.0.0/16') >= 0);
	check('other local subnets are kept', index(targets, '192.168.7.0/24') >= 0);

	// A provider that hands out the key returns it in the registration; the
	// core keeps it on the interface only, never in its own store.
	const HANDED = 'yE8eNYjsVldbvAwv3ZTDm1hSE9wKIhAGBzKUmUeDr+Y=';
	R.record('third', 'local', { addresses: [ '10.66.0.2/32' ], private_key: HANDED, id: 'k3' }, null, null, null, 'local1');
	check('a handed-out private key is not stored with the registration',
		R.read('third').registration.private_key == null && index(readfile(R.STORE) || '', HANDED) < 0 &&
		R.read('third').registration.id == 'k3');
	unlink(R.STORE);
}

// ── a list that needs a session is not fetched without one ───────────────
{
	let P = I.provider('gated').provider;
	let path = RUN + '/burrow_servers_gated.json';
	writefile(RUN + '/curl-response', '200\n' + sprintf('%J', { servers: [ SV.server('NL#1') ] }));
	let calls = function() { return (json(readfile(STATE + '/gated.json') || '{}').provider || {}).calls || {}; };
	unlink(STATE + '/gated.json');
	let r = CACHE.fetch_and_build(P, path, {});
	check('without a session the refresh is skipped as not signed in', r.skipped === true && r.not_logged_in === true,
		sprintf('%J', r));
	check('and the provider is not asked for the list', calls().fetch_servers == null, sprintf('%J', calls()));
	check('and no cache is written', readfile(path) == null);
	check('the fetch status says why', (CACHE.read_fetch_status('gated') || {}).error == 'not signed in');
	let ctx = I.context(P, {});
	P.login(ctx, { token: P.TOKEN });
	r = CACHE.fetch_and_build(P, path, {});
	check('with a session it is fetched and stored', r.ok === true && calls().fetch_servers == 1, sprintf('%J', r));
	check('in that provider\'s own cache file', CACHE.read_cache(path).provider == 'gated');
	let lp = I.provider('local').provider;
	unlink(RUN + '/burrow_servers_local.json');
	r = CACHE.fetch_and_build(lp, RUN + '/burrow_servers_local.json', {});
	check('a provider whose list needs no session is fetched without one', r.ok === true);
	unlink(RUN + '/curl-response');
}

// ── the device limit bounds instance creation ────────────────────────────
{
	let uci = config({ main: { '.type': 'instance', provider: 'limited', interface: 'burrow' },
		local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' } });
	let r = A.create_instance(uci, 'second', 'limited1');
	check('an account with one device slot gets no second instance', r.error != null && r.code == 'device_limit',
		sprintf('%J', r));
	check('and nothing is created', uci.get('burrow', 'second') == null);
	r = A.create_instance(uci, 'other', 'local1');
	check('another provider\'s instance is not counted against it', r.ok === true && uci.get('burrow', 'other', 'account') == 'local1',
		sprintf('%J', r));
	uci = config({ main: { '.type': 'instance', interface: 'burrow' },
		limited1: { '.type': 'account', provider: 'limited', label: 'Limited', n: '1' },
		nosuch1: { '.type': 'account', provider: 'nosuch', label: 'Gone', n: '1' } });
	r = A.create_instance(uci, 'first', 'limited1');
	check('the first instance of that account is created, enabled', r.ok === true &&
		uci.get('burrow', 'first', 'account') == 'limited1' && uci.get('burrow', 'first', 'enabled') == '1');
	r = A.create_instance(uci, 'loose', null);
	check('an instance without an account is created disabled', r.ok === true &&
		uci.get('burrow', 'loose', 'enabled') == '0' && (uci.get('burrow', 'loose', 'account') || '') == '');
	r = A.create_instance(uci, 'ghost', 'nosuch1');
	check('an account whose provider is not installed gets nothing', r.error != null && uci.get('burrow', 'ghost') == null);
}

// ── the provider's own device count decides, asked at that moment ────────
// The limited provider's account_info answers what LIMITED_DEVICES says, and
// counts the calls in LIMITED_ASKED.
{
	const ACC = require('burrow.account');
	let LIM = { '.type': 'account', provider: 'limited', label: 'Limited', n: '1' };
	let uci = config({ limited1: LIM });
	global.LIMITED_ASKED = 0;
	global.LIMITED_DEVICES = { used: 5, max: 5 };
	let r = A.create_instance(uci, 'phones', 'limited1');
	check('an account its other devices fill refuses a new instance, by number', r.code == 'device_limit' &&
		index(r.error || '', '5 of 5 devices are in use') >= 0 && uci.get('burrow', 'phones') == null &&
		sprintf('%J', r.devices) == sprintf('%J', { used: 5, max: 5, source: 'provider' }), sprintf('%J', r));
	check('the provider was asked for it', global.LIMITED_ASKED == 1, global.LIMITED_ASKED);
	global.LIMITED_DEVICES = { used: 4, max: 5 };
	r = A.create_instance(uci, 'phones', 'limited1');
	check('asked again, a free slot is taken', r.ok === true && global.LIMITED_ASKED == 2, sprintf('%J', r));
	r = A.create_instance(uci, 'third', 'limited1');
	check('an instance here without a device yet counts: it takes one when it connects', r.code == 'device_limit' &&
		index(r.error || '', '5 of 5 devices are in use') >= 0, sprintf('%J', r));

	uci = config({ limited1: LIM });
	delete global.LIMITED_DEVICES;
	r = A.create_instance(uci, 'first', 'limited1');
	check('a provider that cannot say does not block: the instances here decide, as before',
		r.ok === true && global.LIMITED_ASKED == 4, sprintf('%J', r));
	r = A.create_instance(uci, 'second', 'limited1');
	check('and they still bound it', r.code == 'device_limit' &&
		sprintf('%J', r.devices) == sprintf('%J', { used: 1, max: 1, source: 'local' }), sprintf('%J', r));

	// Moves.
	uci = config({ limited1: LIM, local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
		main: { '.type': 'instance', interface: 'burrow', account: 'local1' } });
	global.LIMITED_DEVICES = { used: 1, max: 1 };
	let pv = ACC.set_instance_account(uci, 'main', 'limited1', { preview: true });
	let mv = ACC.set_instance_account(uci, 'main', 'limited1', {});
	check('a full account refuses a move, the preview first, by number', pv.code == 'device_limit' &&
		mv.code == 'device_limit' && index(pv.error || '', '1 of 1 devices are in use') >= 0 &&
		uci.get('burrow', 'main', 'account') == 'local1' && uci.get('burrow', 'main', 'account_pending') == null,
		sprintf('%J / %J', pv, mv));
	global.LIMITED_DEVICES = { used: 0, max: 1 };
	pv = ACC.set_instance_account(uci, 'main', 'limited1', { preview: true });
	check('with a slot free the preview passes and says how many are in use', pv.code != 'device_limit' &&
		pv.plan && sprintf('%J', pv.plan.devices) == sprintf('%J', { used: 0, max: 1, source: 'provider' }),
		sprintf('%J', pv));

	// An instance that already holds a device on the account: a move back,
	// a reconnect, a renewal.
	R.record('main', 'limited', { id: 'dev-main', addresses: [ '10.64.0.2/32' ] }, null, null, null, 'limited1');
	global.LIMITED_DEVICES = { used: 1, max: 1 };
	pv = ACC.set_instance_account(uci, 'main', 'limited1', { preview: true });
	check('an instance that holds a device on the account is never refused for it', pv.code != 'device_limit' &&
		pv.plan && pv.plan.devices.used == 1, sprintf('%J', pv));
	R.forget('main');
	uci = config({ limited1: LIM, main: { '.type': 'instance', interface: 'burrow', account: 'limited1',
		hop_mode: 'standard' } });
	let res = I.resolve(uci, 'main');
	let reg = R.ensure(uci, res);
	let doc = SV.doc([ SV.server('NL#1', { country: 'nl' }) ]);
	A.connect_one(uci, 'burrow', S.by_id(doc, 'NL#1'), { res: res, cache: doc, reg: reg.registration, uci: uci });
	let peer = null;
	uci.foreach('network', 'wireguard_burrow', function(sec) { peer = sec; });
	check('nor is a reconnect on a full account: connecting asks no count', reg.ok === true && peer != null &&
		peer.burrow_gateway == 'NL#1', sprintf('%J', [ reg, peer ]));
	R.forget('main');
	delete global.LIMITED_DEVICES;
	delete global.LIMITED_ASKED;
}

// ── the count and the instances that will take a slot, from one moment ──
// The count is asked before the accounts lock and checked under it. What
// this router has on the account (which instances hold a device there,
// which wait for one) is taken with it: when it changes meanwhile, the count
// is asked again, at most COUNT_ATTEMPTS times; one that stays unsettled
// leaves the decision to the instances here. The scripted provider answers
// what LIMITED_DEVICES said when it was asked: a registration in between is
// in its next answer.
{
	const COMMON = require('burrow.common');
	let LIM = { '.type': 'account', provider: 'limited', label: 'Limited', n: '1' };
	let uci = config({ limited1: LIM, first: { '.type': 'instance', account: 'limited1', interface: 'pv_first',
		hop_mode: 'standard' } });
	R.forget('first');
	global.LIMITED_DEVICES = { used: 0, max: 1 };
	let lock = COMMON.with_accounts_lock, registered = null;
	COMMON.with_accounts_lock = function(fn, wait_ms) {
		COMMON.with_accounts_lock = lock;
		// The first instance connects: its key is registered for real, and
		// the provider counts it from now on.
		registered = R.ensure(uci, I.resolve(uci, 'first'));
		global.LIMITED_DEVICES = { used: 1, max: 1 };
		return lock(fn, wait_ms);
	};
	let r = A.create_instance(uci, 'second', 'limited1');
	COMMON.with_accounts_lock = lock;
	check('the first instance registers between the count and the check', registered && registered.ok === true,
		sprintf('%J', registered));
	check('so it still holds the only slot: the second is refused', r.code == 'device_limit' &&
		uci.get('burrow', 'second') == null, sprintf('%J', r));

	// It registers while the provider is being asked: in one timing the
	// answer was made before (and lacks it), in the other after (and has
	// it). Both end in the same refusal.
	for (let after in [ false, true ]) {
		R.forget('first');
		global.LIMITED_COUNT_AFTER = after;
		global.LIMITED_DEVICES = { used: 0, max: 1 };
		global.LIMITED_ASKED = 0;
		global.LIMITED_DURING = function() {
			delete global.LIMITED_DURING;
			registered = R.ensure(uci, I.resolve(uci, 'first'));
			global.LIMITED_DEVICES = { used: 1, max: 1 };
		};
		r = A.create_instance(uci, 'second', 'limited1');
		delete global.LIMITED_DURING;
		check(sprintf('nor when it registers while the provider is asked (answer made %s it)', after ? 'after' : 'before'),
			registered && registered.ok === true && r.code == 'device_limit' && uci.get('burrow', 'second') == null &&
			global.LIMITED_ASKED == 2, sprintf('%J asked %d', r, global.LIMITED_ASKED));
	}
	delete global.LIMITED_COUNT_AFTER;

	// The same with an instance that registered before the count: it is in
	// the provider's count once, not twice.
	global.LIMITED_DEVICES = { used: 1, max: 2 };
	r = A.create_instance(uci, 'third', 'limited1');
	check('an instance registered before the count is counted once', r.ok === true, sprintf('%J', r));
	R.forget('first');

	// A registration during the request on a two-slot account is counted
	// once, whether the answer was made before or after it: one device
	// leaves room for a second instance.
	A.delete_instance(uci, 'third');
	for (let after in [ false, true ]) {
		R.forget('first');
		global.LIMITED_COUNT_AFTER = after;
		global.LIMITED_DEVICES = { used: 0, max: 2 };
		global.LIMITED_ASKED = 0;
		global.LIMITED_DURING = function() {
			delete global.LIMITED_DURING;
			registered = R.ensure(uci, I.resolve(uci, 'first'));
			global.LIMITED_DEVICES = { used: 1, max: 2 };
		};
		let locks = 0;
		COMMON.with_accounts_lock = function(fn, wait_ms) {
			locks++;
			return lock(fn, wait_ms);
		};
		r = A.create_instance(uci, 'fourth', 'limited1');
		COMMON.with_accounts_lock = lock;
		delete global.LIMITED_DURING;
		let when = after ? 'after' : 'before';
		check(sprintf('a registration during the request is counted once, after asking again (answer made %s it)',
			when), registered.ok === true && r.ok === true && global.LIMITED_ASKED == 2,
			sprintf('%J asked %d', r, global.LIMITED_ASKED));
		check(sprintf('asked again before the accounts lock is taken, which is taken once (answer made %s it)', when),
			locks == 1, locks);
		A.delete_instance(uci, 'fourth');
	}
	delete global.LIMITED_COUNT_AFTER;
	R.forget('first');

	// A slot given up after the count (the instance deleted, or moved to
	// another account) is not counted against the new one.
	let fw = RT.activate_firewall, net = RT.activate_network;
	RT.activate_firewall = function() { return true; };
	RT.activate_network = function() { return true; };
	for (let how in [ 'deleted', 'moved' ]) {
		uci = config({ limited1: LIM, local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
			first: { '.type': 'instance', account: 'limited1', interface: 'pv_first', hop_mode: 'standard' } });
		R.ensure(uci, I.resolve(uci, 'first'));
		global.LIMITED_DEVICES = { used: 1, max: 1 };
		let freed = null;
		COMMON.with_accounts_lock = function(fn, wait_ms) {
			COMMON.with_accounts_lock = lock;
			freed = (how == 'deleted') ? A.delete_instance(uci, 'first')
				: require('burrow.account').set_instance_account(uci, 'first', 'local1', {});
			global.LIMITED_DEVICES = { used: 0, max: 1 };
			return lock(fn, wait_ms);
		};
		r = A.create_instance(uci, 'second', 'limited1');
		COMMON.with_accounts_lock = lock;
		check(sprintf('the only slot, freed by an instance %s after the count, is given to the new one', how),
			freed && freed.ok === true && R.read('first') == null && r.ok === true, sprintf('%J / %J', freed, r));
		R.forget('first');
		R.forget('second');
	}
	RT.activate_firewall = fw;
	RT.activate_network = net;

	// A count made stale before the lock is asked for again, not replaced by
	// the instances here: the provider allows two, the instances here would
	// say one is all there is.
	uci = config({ limited1: LIM, first: { '.type': 'instance', account: 'limited1', interface: 'pv_first',
		hop_mode: 'standard' }, idle: { '.type': 'instance', account: 'limited1', interface: 'pv_idle' } });
	R.ensure(uci, I.resolve(uci, 'first'));
	global.LIMITED_DEVICES = { used: 1, max: 2 };
	global.LIMITED_ASKED = 0;
	COMMON.with_accounts_lock = function(fn, wait_ms) {
		COMMON.with_accounts_lock = lock;
		A.delete_instance(uci, 'idle');
		return lock(fn, wait_ms);
	};
	r = A.create_instance(uci, 'second', 'limited1');
	COMMON.with_accounts_lock = lock;
	check('a count made stale before the lock is asked for again, and decides', r.ok === true &&
		global.LIMITED_ASKED == 2 && r.account == 'limited1', sprintf('%J asked %d', r, global.LIMITED_ASKED));
	R.forget('first');
	R.forget('second');

	// A device held on the account by an instance that is no longer on it
	// (its key still registered there) is part of what the router has there:
	// when that instance goes, the count is asked again.
	uci = config({ limited1: LIM, local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
		odd: { '.type': 'instance', account: 'limited1', interface: 'pv_odd', hop_mode: 'standard' } });
	R.ensure(uci, I.resolve(uci, 'odd'));
	global.MOCK_UCI.burrow.odd.account = 'local1';
	global.LIMITED_DEVICES = { used: 1, max: 1 };
	COMMON.with_accounts_lock = function(fn, wait_ms) {
		COMMON.with_accounts_lock = lock;
		R.forget('odd');
		global.LIMITED_DEVICES = { used: 0, max: 1 };
		return lock(fn, wait_ms);
	};
	r = A.create_instance(uci, 'second', 'limited1');
	COMMON.with_accounts_lock = lock;
	check('a device given up by an instance no longer on the account frees its slot', r.ok === true,
		sprintf('%J', r));
	R.forget('second');

	// What this router has on the account changes every time the accounts
	// lock is taken (another instance's device comes and goes): every count
	// comes stale to the check under the lock. Through create and through a
	// move, the provider is asked COUNT_ATTEMPTS times in all, then the
	// instances here decide; the provider stops answering after eight, so a
	// bound that broke ends rather than hangs.
	for (let op in [ 'create', 'move' ]) {
		uci = config({ limited1: LIM, local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
			odd: { '.type': 'instance', account: 'local1', interface: 'pv_odd' },
			main: { '.type': 'instance', account: 'local1', interface: 'pv_main' } });
		R.forget('odd');
		// Full by the provider's count where the lock is taken, free before
		// (so a move gets that far): only a count the bound gave up on lets
		// either through.
		global.LIMITED_DEVICES = { used: (op == 'create') ? 1 : 0, max: 1 };
		global.LIMITED_ASKED = 0;
		global.LIMITED_ASK_LIMIT = 8;
		let flips = 0;
		COMMON.with_accounts_lock = function(fn, wait_ms) {
			if (flips++ % 2 == 0)
				R.record('odd', 'limited', { id: 'dev-odd', addresses: [ '10.64.0.7/32' ] }, null, null, null, 'limited1');
			else
				R.forget('odd');
			global.LIMITED_DEVICES = { used: 1, max: 1 };
			return lock(fn, wait_ms);
		};
		RT.activate_firewall = function() { return true; };
		RT.activate_network = function() { return true; };
		r = (op == 'create') ? A.create_instance(uci, 'second', 'limited1')
			: require('burrow.account').set_instance_account(uci, 'main', 'limited1', {});
		COMMON.with_accounts_lock = lock;
		RT.activate_firewall = fw;
		RT.activate_network = net;
		check(sprintf('a count that stays stale at the lock is asked three times in all through %s, then the ' +
			'instances here decide', op), r.ok === true && global.LIMITED_ASKED == 3,
			sprintf('%J asked %d', r, global.LIMITED_ASKED));
		delete global.LIMITED_ASK_LIMIT;
		R.forget('odd');
		R.forget('main');
		R.forget('second');
	}

	// What this router has on the account changes during every request: the
	// count is asked COUNT_ATTEMPTS times, then the instances here decide.
	uci = config({ limited1: LIM });
	global.LIMITED_DEVICES = { used: 1, max: 1 };
	global.LIMITED_ASKED = 0;
	let churn = 0;
	global.LIMITED_DURING = function() {
		churn++;
		global.MOCK_UCI.burrow['w' + churn] = { '.type': 'instance', account: 'local1', account_pending: 'limited1',
			interface: 'pv_w' + churn };
		delete global.MOCK_UCI.burrow['w' + (churn - 1)];
	};
	let settled = require('burrow.account').room_now(uci, null, 'limited1', I.provider('limited').provider,
		{ left: require('burrow.account').COUNT_ATTEMPTS });
	delete global.LIMITED_DURING;
	check('a count that never settles is asked three times, then the instances here decide',
		global.LIMITED_ASKED == 3 && settled.fresh == null && settled.room.devices.source == 'local',
		sprintf('asked %d, %J', global.LIMITED_ASKED, settled.room));
	delete global.LIMITED_ASKED;

	// A move under way to the account reserves a slot in the provider's
	// count as well as in the instances here.
	uci = config({ limited1: LIM, local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
		first: { '.type': 'instance', account: 'local1', account_pending: 'limited1', interface: 'pv_first' } });
	global.LIMITED_DEVICES = { used: 0, max: 1 };
	r = A.create_instance(uci, 'second', 'limited1');
	check('an unfinished move to the account holds its slot against the provider\'s count too',
		r.code == 'device_limit' && r.devices.source == 'provider', sprintf('%J', r));

	// A maximum of 0 from the provider: it sets no limit of its own. One it
	// does not give, or gives as something else, is the provider's declared
	// limit.
	uci = config({ limited1: LIM });
	global.LIMITED_DEVICES = { used: 7, max: 0 };
	r = A.create_instance(uci, 'unlimited', 'limited1');
	check('an account the provider sets no maximum for is not refused', r.ok === true, sprintf('%J', r));
	let room = require('burrow.account').room_now(uci, 'other', 'limited1', I.provider('limited').provider,
		{ left: 3 }).room;
	check('and there is no "N of 0" to show', room.full == null && room.devices.max == null, sprintf('%J', room));
	for (let d in [ { used: 1 }, { used: 1, max: -1 }, { used: 1, max: '5' } ]) {
		uci = config({ limited1: LIM });
		global.LIMITED_DEVICES = d;
		r = A.create_instance(uci, 'capped', 'limited1');
		check(sprintf('a maximum given as %J is the declared limit of one', d.max), r.code == 'device_limit' &&
			r.devices.max == 1, sprintf('%J', r));
	}
	delete global.LIMITED_DEVICES;
}

// ── rpcd relays a provider's own calls by access level ───────────────────
{
	let rpc = loadfile(RPCD)().burrow;
	config({ main: { '.type': 'instance', provider: 'gated', interface: 'burrow' } });
	unlink(STATE + '/accounts/gated1.json');
	let r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'plan', args: {} } });
	check('a read method answers through provider_rpc', r.ok === true && r.plan == 'test plan', sprintf('%J', r));
	r = rpc.provider_rpc.call({ args: { instance: 'main', method: 'plan' } });
	check('the provider may come from the instance', r.ok === true && r.plan == 'test plan', sprintf('%J', r));
	r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'reset', args: {} } });
	check('a write method is refused on the read relay', r.ok === false && r.code == 'invalid_input', sprintf('%J', r));
	check('and does not run', json(readfile(STATE + '/accounts/gated1.json') || '{}').provider == null ||
		json(readfile(STATE + '/accounts/gated1.json')).provider.reset == null);
	r = rpc.provider_rpc_write.call({ args: { provider: 'gated', method: 'reset', args: {} } });
	check('it runs through provider_rpc_write', r.ok === true &&
		json(readfile(STATE + '/accounts/gated1.json')).provider.reset === true, sprintf('%J', r));
	r = rpc.provider_rpc_write.call({ args: { provider: 'gated', method: 'plan', args: {} } });
	check('and a read method is refused on the write relay', r.ok === false && r.code == 'invalid_input');
	r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'nothing' } });
	check('an unknown method is unsupported', r.ok === false && r.code == 'unsupported');
	let l = rpc.login.call({ args: { provider: 'gated', payload: { token: 'wrong-token' } } });
	check('login relays the provider\'s refusal with its code', l.ok === false && l.code == 'bad_credentials',
		sprintf('%J', l));
	unlink(STATE + '/accounts/gated1.json');
}

// ── registration persistence: every failure point ───────────────────────
// Store first, then the interface; a failure at either point leaves both as
// they were and gives the new registration up with the provider again.
{
	let calls = function() { return (json(readfile(STATE + '/accounts/local1.json') || '{}').provider || {}).calls || {}; };
	let fresh = function(extra) {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		let sec = { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1' };
		for (let k, v in (extra || {}))
			sec[k] = v;
		global.MOCK_UCI = { burrow: { main: sec }, network: {}, firewall: {}, dhcp: {} };
		let uci = cursor();
		return { uci: uci, res: I.resolve(uci, 'main') };
	};
	let real_write = R.io.write_store, real_commit = R.io.commit_network;

	let f = fresh();
	R.io.write_store = function(all) { return false; };
	let r = R.ensure(f.uci, f.res);
	R.io.write_store = real_write;
	check('a first registration whose record cannot be stored fails', r.ok === false && index(r.error.message, 'could not be stored') >= 0,
		sprintf('%J', r));
	check('and leaves no key on the interface', f.uci.get('network', 'burrow', 'private_key') == null);
	check('and no record', R.read('main') == null);
	check('and gives the registration up again', calls().register == 1 && calls().unregister == 1, sprintf('%J', calls()));

	f = fresh();
	R.io.commit_network = function(uci) { return false; };
	r = R.ensure(f.uci, f.res);
	R.io.commit_network = real_commit;
	check('a first registration whose key cannot be written fails', r.ok === false && index(r.error.message, 'interface') >= 0,
		sprintf('%J', r));
	check('and takes the record back', R.read('main') == null);
	check('and leaves the interface as it was', f.uci.get('network', 'burrow') == null);
	check('and gives the registration up again', calls().unregister == 1);

	f = fresh();
	r = R.ensure(f.uci, f.res);
	let first = R.read('main');
	check('a working first registration stores and writes', r.ok === true && first != null &&
		f.uci.get('network', 'burrow', 'private_key') != null);

	// A renewal that changes the addresses on the interface: the interface
	// is made to disagree first, so the renewed registration has to be
	// written there.
	f.uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
	R.io.write_store = function(all) { return false; };
	r = R.renew(f.uci, f.res);
	R.io.write_store = real_write;
	check('a renewal that cannot be stored fails', r.ok === false && index(r.error.message, 'previous registration stays') >= 0,
		sprintf('%J', r));
	check('and keeps the previous record', sprintf('%J', R.read('main')) == sprintf('%J', first));
	check('and leaves the interface alone', sprintf('%J', f.uci.get('network', 'burrow', 'addresses')) == '[ "10.99.9.9/32" ]');
	R.io.commit_network = function(uci) { return false; };
	r = R.renew(f.uci, f.res);
	R.io.commit_network = real_commit;
	check('a renewal whose key cannot be written fails', r.ok === false && index(r.error.message, 'interface') >= 0);
	check('and puts the previous record back', sprintf('%J', R.read('main').registration) == sprintf('%J', first.registration));
	check('and the interface as it was', sprintf('%J', f.uci.get('network', 'burrow', 'addresses')) == '[ "10.99.9.9/32" ]');

	// A store writer that throws: the exception reaches the caller, and the
	// store's lock is let go on the way out (rpcd or the daemon would keep
	// it otherwise, and every later change of the store would wait on it).
	let CMN_L = require('burrow.common');
	R.io.write_store = function(all) { die('the store writer failed'); };
	let thrown = null;
	try {
		R.forget('main');
	} catch (e) {
		thrown = e.message;
	}
	R.io.write_store = real_write;
	check('a store writer that throws: the exception reaches the caller', thrown == 'the store writer failed', thrown);
	check('and the store\'s lock is let go', length(CMN_L.held_lock_paths()) == 0 &&
		!CMN_L.lock_busy(getenv('BURROW_RUN_DIR') + '/burrow_registrations.lock'), sprintf('%J', CMN_L.held_lock_paths()));
	check('and the store is left as it was', sprintf('%J', R.read('main').registration) == sprintf('%J', first.registration));
	check('and the next change of it goes through', R.forget('other') === true && R.read('main') != null);
	r = R.renew(f.uci, f.res);
	check('a renewal that goes through reports the change it wrote', r.ok === true && r.key_changed === true &&
		sprintf('%J', f.uci.get('network', 'burrow', 'addresses')) == sprintf('%J', r.registration.addresses));
}

// ── a rollback that cannot complete is repaired on the next tick ────────
// The interface write fails and so does putting the store back: the record
// keeps its repair mark, the caller is told, the record is due at once, and
// the next tick (or apply) brings store and interface into agreement. And
// the other way round: the interface write went through but the mark could
// not be cleared.
{
	let calls = function() { return (json(readfile(STATE + '/accounts/local1.json') || '{}').provider || {}).calls || {}; };
	let fresh = function() {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1' } }, network: {}, firewall: {}, dhcp: {} };
		let uci = cursor();
		return { uci: uci, res: I.resolve(uci, 'main') };
	};
	let SVC = require('burrow.service');
	let real_write = R.io.write_store, real_commit = R.io.commit_network;
	let writes = 0;
	// The first store write goes through, every later one fails.
	let first_write_only = function(all) { return (writes++ == 0) ? real_write(all) : false; };
	let agree = function(uci) {
		let rec = R.read('main');
		return rec != null && rec.pending == null &&
			sprintf('%J', rec.registration.addresses) == sprintf('%J', uci.get('network', 'burrow', 'addresses'));
	};

	// First registration.
	let f = fresh();
	writes = 0;
	R.io.write_store = first_write_only;
	R.io.commit_network = function(uci) { return false; };
	let r = R.ensure(f.uci, f.res);
	R.io.write_store = real_write;
	R.io.commit_network = real_commit;
	check('a first registration whose key and rollback both fail says so', r.ok === false &&
		r.needs_repair === true && index(r.error.message, 'nothing was changed') < 0 &&
		index(r.error.message, 'marked for repair') >= 0, sprintf('%J', r));
	let rec = R.read('main');
	check('and the record stays, marked as an unfinished first registration', rec != null &&
		rec.pending.stage == 'register' && rec.pending.previous == null, sprintf('%J', rec));
	check('and the interface has no key', f.uci.get('network', 'burrow', 'private_key') == null);
	check('and the registration is not given up yet (the mark still needs it)', calls().unregister == null);
	check('and the daemon finds it due at once', SVC.should_renew_registration(rec, time()) === true);
	check('and the status says a repair is pending',
		require('burrow.status').status(f.uci, 'main').registration.repair_pending === true);
	r = A.renew_registration(f.uci, 'main');
	check('the next tick takes the registration back', R.read('main') == null && r.repaired == 'reverted',
		sprintf('%J', r));
	check('and gives it up with the provider', calls().unregister == 1, sprintf('%J', calls()));
	check('and asks for an apply, which registers afresh', r.ok === false && index(r.error.message, 'apply') >= 0);
	r = R.ensure(f.uci, f.res);
	check('after which store and interface agree', r.ok === true && agree(f.uci) && calls().register == 2,
		sprintf('%J', R.read('main')));

	// The same failure, resolved by an apply instead of the tick.
	f = fresh();
	writes = 0;
	R.io.write_store = first_write_only;
	R.io.commit_network = function(uci) { return false; };
	R.ensure(f.uci, f.res);
	R.io.write_store = real_write;
	R.io.commit_network = real_commit;
	r = R.ensure(f.uci, f.res);
	check('an apply repairs it first and then registers', r.ok === true && agree(f.uci) &&
		calls().register == 2 && calls().unregister == 1, sprintf('%J', calls()));

	// Renewal.
	f = fresh();
	R.ensure(f.uci, f.res);
	let first = R.read('main');
	f.uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
	writes = 0;
	R.io.write_store = first_write_only;
	R.io.commit_network = function(uci) { return false; };
	r = R.renew(f.uci, f.res);
	R.io.write_store = real_write;
	R.io.commit_network = real_commit;
	check('a renewal whose key and rollback both fail says so', r.ok === false && r.needs_repair === true &&
		index(r.error.message, 'previous registration stays') < 0, sprintf('%J', r));
	rec = R.read('main');
	check('and the renewed record stays, marked with the one it replaced', rec.pending.stage == 'renew' &&
		sprintf('%J', rec.pending.previous.registration) == sprintf('%J', first.registration), sprintf('%J', rec));
	check('and the interface keeps what it had', sprintf('%J', f.uci.get('network', 'burrow', 'addresses')) ==
		'[ "10.99.9.9/32" ]');
	check('and although the renewed registration is not due, the record is', R.due(rec, time()) === true &&
		R.renew_at(rec) > time());
	r = A.renew_registration(f.uci, 'main');
	check('the next tick puts the previous record back and renews again', r.repaired == 'reverted' &&
		r.key_changed === true && agree(f.uci), sprintf('%J', r));
	check('and keeps the device slot', calls().unregister == null && calls().register == 1, sprintf('%J', calls()));

	// The interface write went through; clearing the mark did not.
	f = fresh();
	writes = 0;
	R.io.write_store = first_write_only;
	r = R.ensure(f.uci, f.res);
	R.io.write_store = real_write;
	rec = R.read('main');
	check('a registration whose mark cannot be cleared works and says a repair is pending', r.ok === true &&
		r.repair_pending === true && rec.pending != null &&
		f.uci.get('network', 'burrow', R.IFACE_TAG) == rec.pending.tag, sprintf('%J', [ r, rec ]));
	r = A.renew_registration(f.uci, 'main');
	check('the next tick finds it on the interface and only clears the mark', r.ok === true &&
		r.repaired == 'kept' && R.read('main').pending == null && calls().renew == null && agree(f.uci),
		sprintf('%J', [ r, calls() ]));
	unlink(R.STORE);
}

// ── the store survives what it cannot read or write ──────────────────────
{
	unlink(R.STORE);
	unlink(STATE + '/accounts/local1.json');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow' } }, network: {} };
	let uci = cursor();
	let garbage = '{"main": {"provider": "local", "registration": {"addresses": ["10.64.1.2/32"';
	writefile(R.STORE, garbage);
	let r = R.ensure(uci, I.resolve(uci, 'main'));
	check('a corrupt store refuses a registration before the provider is asked', r.ok === false &&
		index(r.error.message, 'not valid JSON') >= 0 && readfile(STATE + '/accounts/local1.json') == null, sprintf('%J', r));
	check('a corrupt store is not overwritten by another instance\'s record',
		R.record('other', 'local', { addresses: [ '10.64.2.2/32' ] }, null, null, null, 'local1') === false && readfile(R.STORE) == garbage);
	check('and forgetting an instance does not replace it either', R.forget('main') === false && readfile(R.STORE) == garbage);
	check('a missing store is simply empty', unlink(R.STORE) && R.record('other', 'local', { addresses: [ '10.64.2.2/32' ] }, null, null, null, 'local1') === true);
	check('and it is created root-only', (require('fs').stat(R.STORE).mode & 0o777) == 0o600);

	let before = readfile(R.STORE);
	let ucode = getenv('UCODE') || 'ucode';
	let p = require('fs').popen(sprintf("sh -c \"trap '' XFSZ; ulimit -f 2; exec %s %s -S %s\" 2>&1",
		ucode, getenv('PVT_UCODE_L') || '', getenv('PVT_HELPERS') + '/registration-store-limit.uc'), 'r');
	let out = p ? p.read('all') : '';
	p.close();
	check('a store write that cannot complete reports failure', index(out, 'record_result false') >= 0, out);
	check('and the previous store survives it', readfile(R.STORE) == before);
	unlink(R.STORE);
}

// ── one instance's key operations run one at a time ──────────────────────
// The daemon's renewal and an rpc renewal of the same instance: while one
// is talking to the provider, the other waits for it (and here, with a short
// wait, gives up as busy) instead of registering in parallel and each
// persisting half of what it got.
{
	unlink(R.STORE);
	unlink(STATE + '/accounts/local1.json');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1' } },
		network: {}, firewall: {}, dhcp: {} };
	let uci = cursor();
	let res = I.resolve(uci, 'main');
	R.ensure(uci, res);
	let prov = res.provider;
	let real = prov.register_key;
	let inner = null;
	R.io.lock_wait_ms = 300;
	prov.register_key = function(ctx, key, prev) {
		if (inner == null)
			inner = R.renew(uci, I.resolve(uci, 'main'));
		return real(ctx, key, prev);
	};
	let outer = R.renew(uci, res);
	prov.register_key = real;
	R.io.lock_wait_ms = 90000;
	check('a second renewal of the same instance waits for the first', inner && inner.ok === false &&
		inner.error.code == 'busy', sprintf('%J', inner));
	check('and the first one completes', outer.ok === true, sprintf('%J', outer));
	check('the record and the interface agree afterwards',
		sprintf('%J', R.read('main').registration.addresses) == sprintf('%J', uci.get('network', 'burrow', 'addresses')));
	check('after it, a renewal runs again', R.renew(uci, I.resolve(uci, 'main')).ok === true);
	unlink(R.STORE);
}

// ── a renewal that changes the identity takes effect ─────────────────────
{
	unlink(R.STORE);
	unlink(STATE + '/accounts/local1.json');
	unlink(STATE + '/ifup.log');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1',
		auto_routing: '1', vpn_dns: 'assigned' } }, network: {}, firewall: {}, dhcp: {} };
	let uci = cursor();
	R.ensure(uci, I.resolve(uci, 'main'));
	uci.set('network', 'burrow', 'auto', '1');
	// Through the gate without an uplink check, and with netifd accepting
	// the reload and the ifup (stubs/ubus, stubs/ifup): the activation
	// completes, so nothing is owed afterwards.
	uci.set('network', 'burrow', 'nohostroute', '1');
	uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
	uci.commit('network');
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let r = A.renew_registration(uci, 'main');
	check('a renewal with new addresses reports key_changed', r.ok === true && r.key_changed === true, sprintf('%J', r));
	let activated = function(x) {
		return index(readfile(STATE + '/ifup.log') || '', 'ifup burrow') >= 0 && x.restarted === true &&
			!R.owed(R.read('main'));
	};
	check('and brings the interface up on them', activated(r), sprintf('%J', r));
	unlink(STATE + '/ifup.log');
	r = A.renew_registration(uci, 'main');
	check('a renewal that changes nothing leaves the interface alone', r.ok === true && r.key_changed === false &&
		readfile(STATE + '/ifup.log') == null && r.restarted == null);
	let rpc = loadfile(RPCD)().burrow;
	uci.set('network', 'burrow', 'addresses', [ '10.99.9.8/32' ]);
	uci.commit('network');
	r = rpc.key_renew.call({ args: { instance: 'main' } });
	check('the rpc renewal activates a change the same way', r.ok === true && r.key_changed === true &&
		activated(r), sprintf('%J', r));

	// Resolvers bound to the registration: changed ones go through the
	// routing enforcement, which writes them as the DNS override.
	let rec = R.read('main');
	rec.registration.dns = { v4: [ '10.99.9.53' ] };
	R.restore('main', rec);
	r = A.renew_registration(uci, 'main');
	check('a renewal with new resolvers reports and applies them', r.ok === true && r.dns_changed === true &&
		r.dns_applied === true, sprintf('%J', r));
	check('and the interface pushes the registration\'s resolver',
		sprintf('%J', uci.get('network', 'burrow', 'dns')) == sprintf('%J', R.read('main').registration.dns.v4),
		sprintf('%J', uci.get('network', 'burrow', 'dns')));
	unlink(R.STORE);
	unlink(STATE + '/ifup.log');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ubus-reload-ok');
}

// ── an activation that fails stays owed until it succeeds ───────────────
// The gate lets the renewal's activation through (nohostroute), ifup fails:
// the caller is told, and the reconcile on every following tick brings it up
// although the registration is no longer due, until it comes up once.
{
	unlink(R.STORE);
	unlink(STATE + '/accounts/local1.json');
	unlink(STATE + '/ifup.log');
	unlink(STATE + '/ifup-ok');
	const UL = require('burrow.underlay');
	const ROT = require('burrow.rotate');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1' } },
		network: { peer_burrow: { '.type': 'wireguard_burrow', interface: 'burrow', endpoint_host: '198.51.100.7',
			endpoint_port: '51820', public_key: KEY } }, firewall: {}, dhcp: {} };
	let uci = cursor();
	R.ensure(uci, I.resolve(uci, 'main'));
	uci.set('network', 'burrow', 'auto', '1');
	uci.set('network', 'burrow', 'nohostroute', '1');
	uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
	uci.commit('network');
	let ifups = function() { return length(match(readfile(STATE + '/ifup.log') || '', /ifup burrow/g)); };
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: false, proto: 'wireguard' } ] }; };
	// netifd accepts the reloads (stubs/ubus); only ifup is in question here.
	writefile(STATE + '/ubus-reload-ok', '');

	let r = A.renew_registration(uci, 'main');
	check('a renewal whose activation fails is not reported as done', r.ok === false && r.restarted === false &&
		r.activation_pending === true && index(r.error.message, 'ifup') >= 0 && ifups() == 1, sprintf('%J', r));
	check('and the activation stays owed', UL.waiting('main') == A.ACTIVATION_FAILED, UL.waiting('main'));
	check('while the registration itself is no longer due', R.due(R.read('main'), time()) === false);
	let out = ROT.uplink_reconcile(uci);
	check('the next tick tries it again and, failing, keeps it owed', out.main == 'waiting' && ifups() == 2 &&
		UL.waiting('main') == A.ACTIVATION_FAILED, sprintf('%J', [ out, UL.waiting('main') ]));
	writefile(STATE + '/ifup-ok', '1');
	out = ROT.uplink_reconcile(uci);
	check('once ifup works, the tick brings it up', out.main == 'brought up' && ifups() == 3, sprintf('%J', out));
	check('and nothing is owed any more', UL.waiting('main') == null, UL.waiting('main'));
	out = ROT.uplink_reconcile(uci);
	check('so the tick after leaves it alone', out.main == 'down' && ifups() == 3, sprintf('%J', out));

	RT.netifd_dump = real_dump;
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── the interface catches up with every registration generation ─────────
// The record's generation moves with the key, the addresses and the
// resolvers; the interface's catches up only once it was brought up on them.
// Whatever stopped in between — a process that died, an ifup that failed
// while the old tunnel kept running, a renewal that failed after a repair, an
// apply that interleaved with a renewal — leaves that difference, and the
// next tick acts on it.
{
	const UL = require('burrow.underlay');
	const ROT = require('burrow.rotate');
	const CMN = require('burrow.common');
	let real_write = R.io.write_store, real_commit = R.io.commit_network;
	let real_dump = RT.netifd_dump;
	let up_now = false;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: up_now, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	let ifups = function() { return length(match(readfile(STATE + '/ifup.log') || '', /ifup burrow/g)); };
	let calls = function() { return (json(readfile(STATE + '/accounts/local1.json') || '{}').provider || {}).calls || {}; };
	let agree = function(uci) {
		let rec = R.read('main');
		return rec != null && rec.pending == null &&
			sprintf('%J', rec.registration.addresses) == sprintf('%J', uci.get('network', 'burrow', 'addresses'));
	};
	// A registered, running instance; the interface then made to disagree
	// with the next renewal's addresses.
	let running = function() {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		unlink(STATE + '/ifup.log');
		unlink(STATE + '/ifup-ok');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', country_code: 'nl' } },
			network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' },
				peer_burrow: { '.type': 'wireguard_burrow', interface: 'burrow', endpoint_host: '198.51.100.7',
					endpoint_port: '51820', public_key: KEY } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		let res = I.resolve(uci, 'main');
		let kr = R.ensure(uci, res);
		R.mark_active('main', kr.gen);
		uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
		uci.commit('network');
		return { uci: uci, res: res };
	};

	// A renewal that died right after the interface commit: settled, but
	// never brought up. Not due — and yet the next tick brings it up.
	let f = running();
	let r = R.renew(f.uci, f.res);
	let rec = R.read('main');
	check('a renewal that stopped after its interface commit leaves the activation owed', r.ok === true &&
		R.owed(rec) === true && R.due(rec, time()) === false, sprintf('%J', rec));
	writefile(STATE + '/ifup-ok', '');
	up_now = true;
	let out = ROT.uplink_reconcile(f.uci);
	check('the next tick brings the interface up on it, though the old one is up', out.main == 'brought up' &&
		ifups() == 1 && R.owed(R.read('main')) === false, sprintf('%J', [ out, R.read('main') ]));
	out = ROT.uplink_reconcile(f.uci);
	check('and the tick after has nothing left to do', out.main == 'up' && ifups() == 1, sprintf('%J', out));

	// The same, with the mark still set (it is cleared after the commit).
	f = running();
	let writes = 0;
	R.io.write_store = function(all) { return (writes++ == 0) ? real_write(all) : false; };
	r = R.renew(f.uci, f.res);
	R.io.write_store = real_write;
	check('a renewal whose mark stays after the interface commit is due', r.repair_pending === true &&
		R.due(R.read('main'), time()) === true);
	writefile(STATE + '/ifup-ok', '');
	r = A.renew_registration(f.uci, 'main');
	check('the next tick keeps it and brings the interface up on it', r.ok === true && r.repaired == 'kept' &&
		r.restarted === true && ifups() == 1 && !R.owed(R.read('main')) && agree(f.uci) &&
		calls().renew == 1, sprintf('%J', [ r, calls() ]));

	// A repair whose renewal then fails: still due, and done once the
	// provider answers.
	f = running();
	let first = R.read('main');
	writes = 0;
	R.io.write_store = function(all) { return (writes++ == 0) ? real_write(all) : false; };
	R.io.commit_network = function(uci) { return false; };
	r = R.renew(f.uci, f.res);
	R.io.write_store = real_write;
	R.io.commit_network = real_commit;
	check('a renewal that left a repair behind says so', r.needs_repair === true, sprintf('%J', r));
	let prov = f.res.provider;
	let real_register = prov.register_key;
	prov.register_key = function(ctx, key, prev) { return { ok: false, error: { code: 'network', message: 'no route' } }; };
	r = A.renew_registration(f.uci, 'main');
	prov.register_key = real_register;
	rec = R.read('main');
	check('a tick whose repair is followed by a failed renewal fails', r.ok === false && r.repaired == 'reverted' &&
		r.error.code == 'network', sprintf('%J', r));
	check('and puts the previous registration back, still due although its own time is far', rec.pending == null &&
		sprintf('%J', rec.registration) == sprintf('%J', first.registration) && R.renew_at(rec) > time() + 86400 &&
		R.due(rec, time()) === true, sprintf('%J', rec));
	writefile(STATE + '/ifup-ok', '');
	r = A.renew_registration(f.uci, 'main');
	rec = R.read('main');
	check('the tick after renews it, and it is not due any more', r.ok === true && r.key_changed === true &&
		R.due(rec, time()) === false && agree(f.uci) && !R.owed(rec), sprintf('%J', [ r, rec ]));

	// An activation that failed while the old tunnel kept running.
	f = running();
	r = A.renew_registration(f.uci, 'main');
	check('a renewal whose ifup fails stays owed', r.ok === false && r.activation_pending === true &&
		R.owed(R.read('main')) === true && UL.waiting('main') == A.ACTIVATION_FAILED, sprintf('%J', r));
	up_now = true;
	out = ROT.uplink_reconcile(f.uci);
	check('the tick retries it although netifd reports the old interface up', out.main == 'waiting' &&
		ifups() == 2 && R.owed(R.read('main')) === true, sprintf('%J', [ out, ifups() ]));
	writefile(STATE + '/ifup-ok', '');
	out = ROT.uplink_reconcile(f.uci);
	check('and brings it up once ifup works, owing nothing after', out.main == 'brought up' && ifups() == 3 &&
		R.owed(R.read('main')) === false && UL.waiting('main') == null, sprintf('%J', [ out, UL.waiting('main') ]));
	out = ROT.uplink_reconcile(f.uci);
	check('so the tick after leaves the running tunnel alone', out.main == 'up' && ifups() == 3, sprintf('%J', out));

	// An apply with a renewal attempted between its registration and its
	// peer write: the apply holds the instance lock throughout, so the
	// renewal waits; once the apply is done it goes through, keeps its key
	// and addresses together, and the tick catches the interface up on it.
	f = running();
	up_now = false;
	writefile(STATE + '/ifup-ok', '');
	CACHE.write_cache(CACHE.build_document('local', [ SV.server('NL#1', { country: 'nl', host: '198.51.100.7' }) ]),
		CMN.cache_file_path(CMN.load_settings(f.uci, 'main'), 'local'));
	let ap = A.apply(f.uci, 'main');
	check('an apply brings the interface up and owes nothing', ap.state == 'success' && agree(f.uci) &&
		!R.owed(R.read('main')), sprintf('%J', ap));
	let applied_rec = R.read('main');
	// The renewal's addresses differ from what this apply registered.
	let moved = { ...applied_rec, registration: { ...applied_rec.registration, id: 'dev-main-7' } };
	R.restore('main', moved);
	let real_peer = prov.peer, renewed = null;
	prov.peer = function(ctx, server, hop_mode, entry) {
		if (renewed == null)
			renewed = R.renew(f.uci, I.resolve(f.uci, 'main'));
		return real_peer(ctx, server, hop_mode, entry);
	};
	R.io.lock_wait_ms = 300;
	ap = A.apply(f.uci, 'main');
	prov.peer = real_peer;
	R.io.lock_wait_ms = 90000;
	check('a renewal between an apply\'s registration and its peer write waits for the apply', renewed &&
		renewed.ok === false && renewed.error.code == 'busy', sprintf('%J', renewed));
	check('which completes with store and interface in agreement, owing nothing', ap.state == 'success' &&
		agree(f.uci) && !R.owed(R.read('main')), sprintf('%J', ap));
	renewed = R.renew(f.uci, I.resolve(f.uci, 'main'));
	rec = R.read('main');
	check('and the renewal then carries its addresses to the interface, as to the store', renewed.ok === true &&
		renewed.addresses_changed === true && agree(f.uci) && index(rec.registration.addresses[0], '10.64.7.') == 0,
		sprintf('%J', [ renewed, rec.registration.addresses, f.uci.get('network', 'burrow', 'addresses') ]));
	check('its generation owed until brought up', R.owed(rec) === true);
	out = ROT.uplink_reconcile(f.uci);
	check('until the next tick catches up on it', out.main == 'brought up' && !R.owed(R.read('main')) &&
		agree(f.uci), sprintf('%J', out));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── one catch-up at a time, on the current generation ───────────────────
// Two catch-ups of the same instance, with a renewal in between, must not
// leave the older one's resolvers on the interface while the record says
// the newer generation is in force. And a routing enforcement whose commit
// failed has not reconciled anything: the generation stays owed.
{
	const UL = require('burrow.underlay');
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let setup = function() {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', auto_routing: '1', vpn_dns: 'assigned' } },
			network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' },
				peer_burrow: { '.type': 'wireguard_burrow', interface: 'burrow', endpoint_host: '198.51.100.7',
					endpoint_port: '51820', public_key: KEY } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		R.ensure(uci, I.resolve(uci, 'main'));
		return uci;
	};
	let dns = function(uci) { return sprintf('%J', uci.get('network', 'burrow', 'dns')); };
	// The next renewal moves to other addresses and other resolvers.
	let move = function() {
		let rec = R.read('main');
		R.restore('main', { ...rec, registration: { ...rec.registration, id: 'dev-main-7' } });
	};

	// An older catch-up that reaches the lock only after a renewal and the
	// newer catch-up went through.
	let uci = setup();
	let real_with = R.with_instance, hooked = false, renewed = null, newer = null;
	R.with_instance = function(inst, fn, wait) {
		if (!hooked) {
			hooked = true;
			move();
			renewed = R.renew(uci, I.resolve(uci, 'main'));
			newer = A.catch_up(uci, 'main');
		}
		return real_with(inst, fn, wait);
	};
	let older = A.catch_up(uci, 'main');
	R.with_instance = real_with;
	let rec = R.read('main');
	check('a renewal and its catch-up go through while an older catch-up waits', renewed && renewed.dns_changed === true &&
		newer && newer.caught_up === true, sprintf('%J', [ renewed, newer ]));
	check('the older one, inside the lock, finds nothing owed and writes nothing', older.ok === true &&
		older.caught_up === false && older.dns_applied == null, sprintf('%J', older));
	check('the interface keeps the newer generation\'s resolvers, as the record says', dns(uci) ==
		sprintf('%J', rec.registration.dns.v4) && index(rec.registration.dns.v4[0], '10.64.7.') == 0 &&
		rec.gen === 2 && rec.active_gen === 2, sprintf('%J', [ dns(uci), rec ]));

	// While one catch-up holds the lock, neither a second one nor a renewal
	// of the same instance runs.
	uci = setup();
	R.io.lock_wait_ms = 300;
	R.io.catch_up_wait_ms = 300;
	let real_dns = I.dns_addresses, armed = false, inner_cu = null, inner_renew = null;
	I.dns_addresses = function(caps, variant, reg) {
		if (armed) {
			armed = false;
			inner_cu = A.catch_up(uci, 'main', I.resolve(uci, 'main'));
			inner_renew = R.renew(uci, I.resolve(uci, 'main'));
		}
		return real_dns(caps, variant, reg);
	};
	let res = I.resolve(uci, 'main');
	armed = true;
	let outer = A.catch_up(uci, 'main', res);
	I.dns_addresses = real_dns;
	R.io.lock_wait_ms = 90000;
	R.io.catch_up_wait_ms = 20000;
	check('a second catch-up of the instance waits for the first', inner_cu && inner_cu.ok === false &&
		inner_cu.error.code == 'busy' && inner_cu.caught_up === false, sprintf('%J', inner_cu));
	check('and so does a renewal', inner_renew && inner_renew.ok === false && inner_renew.error.code == 'busy',
		sprintf('%J', inner_renew));
	check('while the first one completes', outer.ok === true && outer.caught_up === true &&
		!R.owed(R.read('main')), sprintf('%J', outer));

	// A routing enforcement whose network commit fails, with ifup working.
	uci = setup();
	let real_commit = uci.commit;
	uci.commit = function(conf) { return (conf == 'network') ? false : real_commit(conf); };
	let r = A.catch_up(uci, 'main');
	uci.commit = real_commit;
	check('a catch-up whose resolvers cannot be committed fails and says so', r.ok === false &&
		r.caught_up === false && r.dns_applied == null && index(r.error.message, 'network') >= 0,
		sprintf('%J', r));
	check('though it still brought the interface up on its key', r.restarted === true);
	check('and the generation stays owed', R.owed(R.read('main')) === true);
	uci = cursor();
	r = A.catch_up(uci, 'main');
	check('once the commit works, the next one reconciles it', r.ok === true && r.caught_up === true &&
		r.dns_applied === true && !R.owed(R.read('main')) &&
		dns(uci) == sprintf('%J', R.read('main').registration.dns.v4), sprintf('%J', [ r, dns(uci) ]));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── an apply writes the registration's resolvers the same one way ───────
// Its routing enforcement carries the resolvers a registration assigns, so
// it goes through the locked path a catch-up takes: the record is read under
// the instance lock, every commit is checked, and the generation is marked
// active only when its resolvers are in force.
{
	const UL = require('burrow.underlay');
	const CMN = require('burrow.common');
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let setup = function() {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', auto_routing: '1', vpn_dns: 'assigned', country_code: 'nl' } },
			network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		CACHE.write_cache(CACHE.build_document('local', [ SV.server('NL#1', { country: 'nl', host: '198.51.100.7' }) ]),
			CMN.cache_file_path(CMN.load_settings(uci, 'main'), 'local'));
		R.ensure(uci, I.resolve(uci, 'main'));
		return uci;
	};
	let dns = function(uci) { return sprintf('%J', uci.get('network', 'burrow', 'dns')); };

	// A renewal to other resolvers, and its catch-up, both done before the
	// apply reaches its routing enforcement.
	let uci = setup();
	let real_with = R.with_instance, hooked = false, renewed = null, caught = null;
	R.with_instance = function(inst, fn, wait) {
		if (!hooked) {
			hooked = true;
			let rec = R.read('main');
			R.restore('main', { ...rec, registration: { ...rec.registration, id: 'dev-main-7' } });
			renewed = R.renew(uci, I.resolve(uci, 'main'));
			caught = A.catch_up(uci, 'main');
		}
		return real_with(inst, fn, wait);
	};
	let ap = A.apply(uci, 'main');
	R.with_instance = real_with;
	let rec = R.read('main');
	check('a renewal and its catch-up go through before an apply enforces its routing', renewed &&
		renewed.dns_changed === true && caught && caught.caught_up === true, sprintf('%J', [ renewed, caught ]));
	check('the apply writes the renewed resolvers, not the ones it registered with', ap.state == 'success' &&
		index(rec.registration.dns.v4[0], '10.64.7.') == 0 && dns(uci) == sprintf('%J', rec.registration.dns.v4),
		sprintf('%J', [ ap.state, dns(uci), rec.registration.dns ]));
	check('and the record and the interface agree that generation is in force', rec.gen === 2 &&
		rec.active_gen === 2 && !R.owed(rec), sprintf('%J', rec));

	// While the apply enforces its routing, it holds the instance lock: a
	// renewal or a catch-up of the same instance waits for it.
	uci = setup();
	R.io.lock_wait_ms = 300;
	R.io.catch_up_wait_ms = 300;
	let real_dns = I.dns_addresses, armed = false, first_lock = true, inner_cu = null, inner_renew = null;
	R.with_instance = function(inst, fn, wait) {
		if (first_lock) {
			first_lock = false;
			armed = true;
		}
		return real_with(inst, fn, wait);
	};
	I.dns_addresses = function(caps, variant, reg) {
		if (armed) {
			armed = false;
			inner_renew = R.renew(uci, I.resolve(uci, 'main'));
			inner_cu = A.catch_up(uci, 'main', I.resolve(uci, 'main'));
		}
		return real_dns(caps, variant, reg);
	};
	ap = A.apply(uci, 'main');
	I.dns_addresses = real_dns;
	R.with_instance = real_with;
	R.io.lock_wait_ms = 90000;
	R.io.catch_up_wait_ms = 20000;
	check('a renewal during an apply\'s routing enforcement waits for it', inner_renew && inner_renew.ok === false &&
		inner_renew.error.code == 'busy', sprintf('%J', inner_renew));
	check('and so does a catch-up', inner_cu && inner_cu.ok === false && inner_cu.error.code == 'busy',
		sprintf('%J', inner_cu));
	check('while the apply completes and owes nothing', ap.state == 'success' && !R.owed(R.read('main')),
		sprintf('%J', ap));

	// An apply whose routing commit fails while the peer comes up.
	uci = setup();
	let real_commit = uci.commit;
	uci.commit = function(conf) { return (conf == 'network') ? false : real_commit(conf); };
	ap = A.apply(uci, 'main');
	uci.commit = real_commit;
	check('an apply whose resolvers cannot be committed says so, though it connected', ap.state == 'partial_failure' &&
		ap.restarted === true && ap.dns_applied === false && index(ap.error, 'network') >= 0, sprintf('%J', ap));
	check('and does not mark its generation active', R.owed(R.read('main')) === true, sprintf('%J', R.read('main')));
	uci = cursor();
	let r = A.catch_up(uci, 'main');
	check('the next catch-up puts the resolvers in force and owes nothing', r.ok === true && r.caught_up === true &&
		!R.owed(R.read('main')) && dns(uci) == sprintf('%J', R.read('main').registration.dns.v4), sprintf('%J', r));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── every identity write is one locked operation, and leaves no debt behind ─
// Resolvers that could not be put in force are owed even for a generation
// already active, and only for that one. Giving an identity up, disconnecting
// and deleting each hold the instance lock across all of their writes, so a
// registration or a catch-up cannot land in the middle of them.
{
	const UL = require('burrow.underlay');
	const CMN = require('burrow.common');
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let ifups = function() { return length(match(readfile(STATE + '/ifup.log') || '', /ifup burrow/g) || []); };
	let setup = function(vpn_dns) {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		unlink(STATE + '/ifup.log');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', auto_routing: '1', vpn_dns: vpn_dns, country_code: 'nl' } },
			network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		CACHE.write_cache(CACHE.build_document('local', [ SV.server('NL#1', { country: 'nl', host: '198.51.100.7' }) ]),
			CMN.cache_file_path(CMN.load_settings(uci, 'main'), 'local'));
		return uci;
	};
	let dns = function(uci) { return sprintf('%J', uci.get('network', 'burrow', 'dns')); };
	let prov = I.resolve(cursor(), 'main').provider;

	// An active generation whose resolvers an apply could not commit.
	let uci = setup('off');
	let ap = A.apply(uci, 'main');
	let rec = R.read('main');
	check('an apply without registration resolvers leaves nothing owed', ap.state == 'success' &&
		!R.owed(rec) && rec.active_gen === rec.gen, sprintf('%J', [ ap, rec ]));
	uci.set('burrow', 'main', 'vpn_dns', 'assigned');
	uci.commit('burrow');
	let real_commit = uci.commit;
	uci.commit = function(conf) { return (conf == 'network') ? false : real_commit(conf); };
	ap = A.apply(uci, 'main');
	uci.commit = real_commit;
	rec = R.read('main');
	check('switching to the registration\'s resolvers with a failing commit says so', ap.state == 'partial_failure' &&
		ap.dns_applied === false, sprintf('%J', ap));
	check('and owes them for that generation, though it was active', R.owed(rec) === true &&
		rec.routing_owed === rec.gen && rec.active_gen === rec.gen, sprintf('%J', rec));
	uci = cursor();
	check('a renewal that changes nothing keeps them owed', R.renew(uci, I.resolve(uci, 'main')).ok === true &&
		R.owed(R.read('main')) === true);
	unlink(STATE + '/ifup.log');
	let r = A.catch_up(uci, 'main');
	rec = R.read('main');
	check('the next catch-up puts them in force, without restarting the tunnel', r.ok === true &&
		r.caught_up === true && r.dns_applied === true && r.restarted == null && ifups() == 0 &&
		dns(uci) == sprintf('%J', rec.registration.dns.v4) && !R.owed(rec) && rec.routing_owed == null,
		sprintf('%J', [ r, dns(uci), rec ]));
	let old_gen = rec.gen;
	R.restore('main', { ...rec, registration: { ...rec.registration, id: 'dev-main-7' } });
	R.renew(uci, I.resolve(uci, 'main'));
	R.owe_routing('main', old_gen);
	rec = R.read('main');
	check('a debt recorded for an older generation does not touch the newer one', rec.gen === old_gen + 1 &&
		rec.routing_owed == null, sprintf('%J', rec));

	// Clearing the credentials: a registration cannot land between giving
	// the old one up and removing the key.
	uci = setup('assigned');
	R.ensure(uci, I.resolve(uci, 'main'));
	R.io.lock_wait_ms = 300;
	let real_unreg = prov.unregister_key, inner = null;
	prov.unregister_key = function(ctx, reg) {
		if (inner == null)
			inner = R.ensure(uci, I.resolve(uci, 'main'));
		return real_unreg(ctx, reg);
	};
	let cl = A.clear_credentials(uci, 'main');
	prov.unregister_key = real_unreg;
	R.io.lock_wait_ms = 90000;
	check('a registration while the credentials are cleared waits for it', inner && inner.ok === false &&
		inner.error.code == 'busy', sprintf('%J', inner));
	check('and the identity is gone on both sides', cl.ok === true && R.read('main') == null &&
		uci.get('network', 'burrow', 'private_key') == null && uci.get('network', 'burrow', 'addresses') == null &&
		uci.get('network', 'burrow', R.IFACE_TAG) == null, sprintf('%J', cl));
	let kr = R.ensure(uci, I.resolve(uci, 'main'));
	check('after which a registration stores and writes a fresh one', kr.ok === true && R.read('main') != null &&
		uci.get('network', 'burrow', 'private_key') != null);
	// The exact gap: a registration tried once the old one is forgotten,
	// while the key is being removed.
	R.io.lock_wait_ms = 300;
	let real_guard = RT.reconcile_endpoint_guard;
	inner = null;
	RT.reconcile_endpoint_guard = function(u, st) {
		if (inner == null)
			inner = R.ensure(uci, I.resolve(uci, 'main'));
		return real_guard(u, st);
	};
	cl = A.clear_credentials(uci, 'main');
	RT.reconcile_endpoint_guard = real_guard;
	R.io.lock_wait_ms = 90000;
	check('a registration between forgetting the record and removing the key waits too', inner &&
		inner.ok === false && inner.error.code == 'busy' && cl.ok === true && R.read('main') == null &&
		uci.get('network', 'burrow', 'private_key') == null, sprintf('%J', [ inner, cl ]));
	R.ensure(uci, I.resolve(uci, 'main'));
	// While another key operation holds the lock, nothing is removed.
	R.io.lock_wait_ms = 300;
	cl = R.with_instance('main', function() { return A.clear_credentials(uci, 'main'); });
	R.io.lock_wait_ms = 90000;
	check('clearing while another key operation runs removes nothing and says busy', cl.code == 'busy' &&
		R.read('main') != null && uci.get('network', 'burrow', 'private_key') != null, sprintf('%J', cl));

	// Deleting an instance: the same.
	uci = setup('assigned');
	R.ensure(uci, I.resolve(uci, 'main'));
	global.MOCK_UCI.burrow.media = { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1' };
	R.io.lock_wait_ms = 300;
	let del = R.with_instance('main', function() { return A.delete_instance(uci, 'main'); });
	check('deleting while another key operation runs removes nothing and says busy', del.code == 'busy' &&
		R.read('main') != null && uci.get('network', 'burrow') != null, sprintf('%J', del));
	inner = null;
	prov.unregister_key = function(ctx, reg) {
		if (inner == null)
			inner = R.ensure(uci, I.resolve(uci, 'main'));
		return real_unreg(ctx, reg);
	};
	del = A.delete_instance(uci, 'main');
	prov.unregister_key = real_unreg;
	R.io.lock_wait_ms = 90000;
	check('a registration while the instance is deleted waits for it', inner && inner.ok === false &&
		inner.error.code == 'busy', sprintf('%J', inner));
	check('and the record and the interface are both gone', del.ok === true && R.read('main') == null &&
		uci.get('network', 'burrow') == null, sprintf('%J', del));

	// Disconnecting: a catch-up that decided before the disconnect does not
	// bring the tunnel back or put its resolvers back afterwards.
	uci = setup('assigned');
	R.ensure(uci, I.resolve(uci, 'main'));
	let real_with = R.with_instance, hooked = false, disc = null;
	R.with_instance = function(inst, fn, wait) {
		if (!hooked) {
			hooked = true;
			disc = A.disconnect(uci, 'main');
		}
		return real_with(inst, fn, wait);
	};
	r = A.catch_up(uci, 'main');
	R.with_instance = real_with;
	check('a catch-up that waited behind a disconnect finds the instance off', disc && disc.ok === true &&
		r.ok === true && r.caught_up === false && ifups() == 0, sprintf('%J', [ disc, r ]));
	check('and leaves its resolvers off the interface', uci.get('network', 'burrow', 'dns') == null &&
		uci.get('network', 'burrow', 'auto') == '0', dns(uci));
	// And while the disconnect writes, a key operation waits.
	uci = setup('assigned');
	R.ensure(uci, I.resolve(uci, 'main'));
	R.io.lock_wait_ms = 300;
	let inner_renew = null;
	RT.reconcile_endpoint_guard = function(u, st) {
		if (inner_renew == null)
			inner_renew = R.renew(uci, I.resolve(uci, 'main'));
		return real_guard(u, st);
	};
	disc = A.disconnect(uci, 'main');
	RT.reconcile_endpoint_guard = real_guard;
	R.io.lock_wait_ms = 90000;
	check('a renewal while an instance is disconnected waits for it', disc.ok === true && inner_renew &&
		inner_renew.ok === false && inner_renew.error.code == 'busy', sprintf('%J', inner_renew));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── an operation of an instance runs whole, and nothing outlives a teardown ─
// Every operation holds the instance lock from its first step to its last
// and starts from the settings as they are once it has it. A debt the store
// cannot record is still found, from the interface itself.
{
	const UL = require('burrow.underlay');
	const CMN = require('burrow.common');
	const ROT = require('burrow.rotate');
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let setup = function(vpn_dns) {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', auto_routing: '1', vpn_dns: vpn_dns, country_code: 'nl' } },
			network: { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, '.type': 'interface', nohostroute: '1', auto: '1' } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		CACHE.write_cache(CACHE.build_document('local', [ SV.server('NL#1', { country: 'nl', host: '198.51.100.7' }) ]),
			CMN.cache_file_path(CMN.load_settings(uci, 'main'), 'local'));
		return uci;
	};
	let ifdowns = function() { return length(split(trim(readfile(STATE + '/ifdown.log') || ''), '\n')); };
	let prov = I.resolve(cursor(), 'main').provider;
	let real_write = R.io.write_store;

	// A failed resolver commit whose debt the store cannot record either. A
	// failed commit leaves the interface's configuration as it was, which a
	// cursor without staging has to be told.
	let unrecorded = function(variant) {
		let uci = setup('off');
		A.apply(uci, 'main');
		uci.set('burrow', 'main', 'vpn_dns', variant);
		uci.commit('burrow');
		let was = { dns: uci.get('network', 'burrow', 'dns'), stamp: uci.get('network', 'burrow', 'burrow_managed_dns') };
		let real_commit = uci.commit;
		uci.commit = function(conf) { return (conf == 'network') ? false : real_commit(conf); };
		R.io.write_store = function(all) { return false; };
		let ap = A.apply(uci, 'main');
		R.io.write_store = real_write;
		uci.commit = real_commit;
		for (let k, o in { dns: 'dns', stamp: 'burrow_managed_dns' })
			if (was[k] == null)
				uci.delete('network', 'burrow', o);
			else
				uci.set('network', 'burrow', o, was[k]);
		return { uci: uci, ap: ap };
	};
	let u = unrecorded('assigned');
	let rec = R.read('main');
	check('an apply whose resolvers and whose debt both fail to persist says exactly that', u.ap.state == 'partial_failure' &&
		index(u.ap.error, 'could not be recorded') >= 0 && index(u.ap.error, 'next tick still finds') >= 0,
		sprintf('%J', u.ap));
	check('the store holds no debt for it', rec.routing_owed == null && !R.owed(rec), sprintf('%J', rec));
	check('but the interface itself shows the registration\'s resolvers missing', A.owes_activation(u.uci, 'main') === true);
	let r = A.catch_up(u.uci, 'main');
	check('so the next catch-up puts them in force', r.ok === true && r.caught_up === true && r.dns_applied === true &&
		sprintf('%J', u.uci.get('network', 'burrow', 'dns')) == sprintf('%J', R.read('main').registration.dns.v4) &&
		A.owes_activation(u.uci, 'main') === false, sprintf('%J', r));
	u = unrecorded('standard');
	check('for resolvers not bound to the registration it says nothing will retry them', u.ap.state == 'partial_failure' &&
		index(u.ap.error, 'nothing will retry it') >= 0, sprintf('%J', u.ap));

	// Clearing the credentials while another operation holds the lock:
	// nothing at all happens, the tunnel included.
	let uci = setup('assigned');
	A.apply(uci, 'main');
	let downs = ifdowns();
	R.io.lock_wait_ms = 300;
	let cl = R.with_instance('main', function() { return A.clear_credentials(uci, 'main'); });
	R.io.lock_wait_ms = 90000;
	check('a clear that has to wait for another operation does not take the tunnel down', cl.code == 'busy' &&
		ifdowns() == downs && R.read('main') != null && uci.get('network', 'burrow', 'private_key') != null,
		sprintf('%J', [ cl, ifdowns(), downs ]));

	// Deleting 'main': a registration attempted after the local teardown
	// but before the section goes waits for it, and whatever waited finds
	// the instance gone and creates nothing.
	uci = setup('assigned');
	A.apply(uci, 'main');
	R.io.lock_wait_ms = 300;
	let real_guard = RT.reconcile_endpoint_guard, inner = null;
	RT.reconcile_endpoint_guard = function(cu, st) {
		if (inner == null && st && st.enabled === false)
			inner = A.apply(uci, 'main');
		return real_guard(cu, st);
	};
	let del = A.delete_instance(uci, 'main');
	RT.reconcile_endpoint_guard = real_guard;
	R.io.lock_wait_ms = 90000;
	check('an apply attempted inside a deletion of main waits for it', inner && inner.state == 'failure' &&
		inner.code == 'busy', sprintf('%J', inner));
	check('and the deletion leaves no registration, no key and no section behind', del.ok === true &&
		del.deleted == 'main' && R.read('main') == null && uci.get('network', 'burrow') == null &&
		uci.get('burrow', 'main') == null,
		sprintf('%J', del));
	uci = setup('assigned');
	A.apply(uci, 'main');
	let real_with = R.with_instance, hooked = false;
	R.with_instance = function(inst, fn, wait, held) {
		if (!hooked && !held) {
			hooked = true;
			A.delete_instance(uci, 'main');
		}
		return real_with(inst, fn, wait, held);
	};
	let ap = A.apply(uci, 'main');
	R.with_instance = real_with;
	check('an apply that waited behind the reset refuses the reset instance', ap.state == 'failure' &&
		ap.runnable === false, sprintf('%J', ap));
	check('and recreates neither its registration nor its interface', R.read('main') == null &&
		uci.get('network', 'burrow') == null && uci.get('network', 'burrow', 'private_key') == null);

	// Right after a reset releases the lock, an apply finds it complete:
	// the configuration reset with it, so nothing is registered again.
	uci = setup('assigned');
	A.apply(uci, 'main');
	let armed = true, after = null;
	R.with_instance = function(inst, fn, wait, held) {
		let r = real_with(inst, fn, wait, held);
		if (armed && !held && inst == 'main') {
			armed = false;
			after = A.apply(uci, 'main');
		}
		return r;
	};
	del = A.delete_instance(uci, 'main');
	R.with_instance = real_with;
	check('an apply right after a reset finds main reset and registers nothing', del.ok === true && after &&
		after.state == 'failure' && after.runnable === false && R.read('main') == null &&
		uci.get('network', 'burrow') == null, sprintf('%J', [ del, after ]));

	// The reconcile writes an instance's endpoint guard under its lock: a
	// deletion attempted meanwhile waits, so no guard is written for an
	// instance that is gone.
	uci = setup('assigned');
	A.apply(uci, 'main');
	R.io.lock_wait_ms = 300;
	let inner_del = null;
	RT.reconcile_endpoint_guard = function(cu, st) {
		if (inner_del == null && st && st.name == 'main' && st.enabled)
			inner_del = A.delete_instance(uci, 'main');
		return real_guard(cu, st);
	};
	ROT.uplink_reconcile(uci);
	RT.reconcile_endpoint_guard = real_guard;
	R.io.lock_wait_ms = 90000;
	check('a deletion while the reconcile writes the instance\'s guard waits for it', inner_del &&
		inner_del.code == 'busy' && uci.get('burrow', 'main', 'account') == 'local1', sprintf('%J', inner_del));

	// Deleting another instance: a renewal that waited behind it refuses.
	uci = setup('assigned');
	global.MOCK_UCI.burrow.media = { '.type': 'instance', provider: 'local', interface: 'pv_media', enabled: '1' };
	global.MOCK_UCI.network.pv_media = { '.type': 'interface', nohostroute: '1', auto: '1' };
	uci = cursor();
	R.ensure(uci, I.resolve(uci, 'media'));
	hooked = false;
	R.with_instance = function(inst, fn, wait, held) {
		if (!hooked && !held) {
			hooked = true;
			A.delete_instance(uci, 'media');
		}
		return real_with(inst, fn, wait, held);
	};
	let rn = A.renew_registration(uci, 'media');
	R.with_instance = real_with;
	check('a renewal that waited behind a deletion refuses the deleted instance', rn.ok === false &&
		index(rn.error.message, 'no such instance') >= 0 && R.read('media') == null &&
		uci.get('network', 'pv_media') == null, sprintf('%J', rn));

	// A rotation, and the reconcile's bring-up, while an apply runs: both
	// wait for it (and here give up as busy) instead of moving the peer in
	// its middle.
	uci = setup('assigned');
	A.apply(uci, 'main');
	R.io.catch_up_wait_ms = 300;
	R.io.tick_wait_ms = 300;
	let rot = null, tick = null;
	let real_peer = prov.peer;
	prov.peer = function(ctx, server, hop_mode, entry) {
		if (rot == null) {
			rot = ROT.rotate(uci, 'main');
			UL.park('main', 'test');
			tick = ROT.uplink_reconcile(uci);
		}
		return real_peer(ctx, server, hop_mode, entry);
	};
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: false, proto: 'wireguard' } ] }; };
	ap = A.apply(uci, 'main');
	prov.peer = real_peer;
	R.io.catch_up_wait_ms = 20000;
	R.io.tick_wait_ms = 2000;
	UL.unpark('main');
	check('a rotation during an apply waits for it', rot && rot.skipped === true && rot.busy === true, sprintf('%J', rot));
	check('and so does the reconcile\'s bring-up', tick && tick.main == 'busy', sprintf('%J', tick));
	check('while the apply completes', ap.state == 'success', sprintf('%J', ap));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── bounded, fresh and never waited on from an rpc call ────────────────
// A rotation stops at its time budget. The reconcile decides from the
// settings as they are once it holds the locks. A sign-out does not happen
// while one of the provider's tunnels could not be stopped. And an rpc call
// never waits for an instance's lock: busy is the answer, at once.
{
	const UL = require('burrow.underlay');
	const CMN = require('burrow.common');
	const ROT = require('burrow.rotate');
	let rpc = loadfile(RPCD)().burrow;
	let real_dump = RT.netifd_dump, real_refusal = RT.stack_refusal, real_route = RT.route_device;
	writefile(STATE + '/ubus-reload-ok', '');
	unlink(STATE + '/ifup-ok');
	let ifups = function() { return length(match(readfile(STATE + '/ifup.log') || '', /ifup burrow/g) || []); };
	let ifdowns = function() { return length(split(trim(readfile(STATE + '/ifdown.log') || ''), '\n')); };
	let calls = function() { return (json(readfile(STATE + '/accounts/local1.json') || '{}').provider || {}).calls || {}; };
	let setup = function(extra, net) {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		unlink(STATE + '/ifup.log');
		UL.unpark('main');
		let main = { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1',
			country_code: 'nl' };
		for (let k, v in (extra || {}))
			main[k] = v;
		let network = { burrow: { '.type': 'interface', auto: '1' },
			peer_burrow: { '.type': 'wireguard_burrow', interface: 'burrow', endpoint_host: '198.51.100.7',
				endpoint_port: '51820', public_key: KEY, burrow_gateway: 'NL#0' } };
		for (let k, v in (net || {}))
			network.burrow[k] = v;
		global.MOCK_UCI = { burrow: { main: main }, network: network, firewall: {}, dhcp: {} };
		let uci = cursor();
		let kr = R.ensure(uci, I.resolve(uci, 'main'));
		// Running on that registration already: nothing owed.
		R.mark_active('main', kr.gen);
		return uci;
	};

	// A rotation whose every ifup takes 30 seconds on a simulated clock
	// (stubs/ifup, ifup-advance) and fails, through more candidates than fit.
	let uci = setup({ max_retries: '50', verify_timeout: '30' }, { nohostroute: '1' });
	let fleet = [];
	for (let i = 0; i < 20; i++)
		push(fleet, SV.server(sprintf('NL#%d', i), { country: 'nl', host: sprintf('198.51.100.%d', 10 + i) }));
	CACHE.write_cache(CACHE.build_document('local', fleet), CMN.cache_file_path(CMN.load_settings(uci, 'main'), 'local'));
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/clock', '0');
	writefile(STATE + '/ifup-advance', '30');
	let real_now = CMN.clock.now;
	let base = time();
	CMN.clock.now = function() { return base + int(trim(readfile(STATE + '/clock') || '0')); };
	let rot = ROT.rotate(uci, 'main');
	let spent = int(trim(readfile(STATE + '/clock') || '0'));
	CMN.clock.now = real_now;
	unlink(STATE + '/ifup-advance');
	unlink(STATE + '/clock');
	check('a rotation stops starting candidates at its deadline, and says so', rot.budget_spent === true &&
		rot.tried > 0 && rot.untried > 0 && rot.tried + rot.untried == 19 && index(rot.error, 'time budget') >= 0,
		sprintf('%J', rot));
	check('and its rollback still fits: the whole rotation stays within its bound',
		spent <= ROT.ROTATE_MAX_RUNTIME && spent > ROT.ROTATE_MAX_RUNTIME - ROT.ROLLBACK_RESERVE - 30 &&
		ifups() == rot.tried + 1, sprintf('%d s, %d ifups', spent, ifups()));

	// Candidates that come up but never shake hands, each verified at the
	// longest wait (stubs/wg, wg-no-handshake), on the same clock — the
	// handshake wait counting too (stubs/sleep, sleep-advances-clock): no
	// wait may run past the deadline, so the rollback starts by it.
	unlink(STATE + '/ifup.log');
	unlink(STATE + '/ifup-clock.log');
	writefile(STATE + '/clock', '0');
	writefile(STATE + '/ifup-advance', '5');
	writefile(STATE + '/ifup-ok', '');
	writefile(STATE + '/sleep-advances-clock', '');
	writefile(STATE + '/wg-no-handshake', '');
	base = time();
	CMN.clock.now = function() { return base + int(trim(readfile(STATE + '/clock') || '0')); };
	rot = ROT.rotate(uci, 'main');
	spent = int(trim(readfile(STATE + '/clock') || '0'));
	CMN.clock.now = real_now;
	for (let f in [ 'ifup-advance', 'ifup-ok', 'sleep-advances-clock', 'wg-no-handshake', 'clock' ])
		unlink(STATE + '/' + f);
	let starts = filter(split(trim(readfile(STATE + '/ifup-clock.log') || ''), '\n'), (l) => l != '');
	let rollback_at = int(starts[length(starts) - 1] || -1);
	check('no handshake wait runs past the deadline: the rollback starts by it', rot.budget_spent === true &&
		rollback_at >= 0 && rollback_at <= ROT.ROTATE_MAX_RUNTIME - ROT.ROLLBACK_RESERVE + 1 &&
		spent <= ROT.ROTATE_MAX_RUNTIME, sprintf('%J', [ rot, rollback_at, spent ]));
	unlink(STATE + '/ifup-clock.log');

	// An ifup that blocks: each would take `ifup_secs` on the simulated
	// clock. ucode's system() kills a command at its timeout (SIGKILL, -9);
	// on this clock that is: advance by the timeout and answer -9. Everything
	// else still runs, through the stubs, and pauses advance the clock too.
	let real_system = CMN.exec.system;
	let kills = [];
	let slow_ifup = function(ifup_secs) {
		return function(argv, ms) {
			// A string is a command line whole (shell_bounded).
			if (type(argv) == 'string' || argv[0] != 'ifup')
				return real_system(argv, ms);
			let now = int(trim(readfile(STATE + '/clock') || '0'));
			writefile(STATE + '/ifup.log', (readfile(STATE + '/ifup.log') || '') + 'ifup ' + argv[1] + '\n');
			// A timeout of 0 is none at all.
			let limit = (ms > 0) ? int(ms / 1000) : ifup_secs;
			let killed = ifup_secs > limit;
			push(kills, killed);
			writefile(STATE + '/clock', '' + (now + (killed ? limit : ifup_secs)));
			return killed ? -9 : 1;
		};
	};
	let slow_rotation = function(ifup_secs, preflight_secs) {
		unlink(STATE + '/ifup.log');
		kills = [];
		writefile(STATE + '/clock', '0');
		writefile(STATE + '/sleep-advances-clock', '');
		// An ifup run some other way, without the deadline, blocks the full
		// time (stubs/ifup) and shows as time over the bound.
		writefile(STATE + '/ifup-advance', '' + ifup_secs);
		CMN.exec.system = slow_ifup(ifup_secs);
		base = time();
		CMN.clock.now = function() { return base + int(trim(readfile(STATE + '/clock') || '0')); };
		// Work before the first candidate (the rotation reads the
		// registration there) that takes `preflight_secs`.
		let real_read = R.read, pre = preflight_secs || 0;
		R.read = function(n) {
			if (pre > 0) {
				writefile(STATE + '/clock', '' + (int(trim(readfile(STATE + '/clock') || '0')) + pre));
				pre = 0;
			}
			return real_read(n);
		};
		let r = ROT.rotate(uci, 'main');
		R.read = real_read;
		let used = int(trim(readfile(STATE + '/clock') || '0'));
		CMN.clock.now = real_now;
		CMN.exec.system = real_system;
		unlink(STATE + '/sleep-advances-clock');
		unlink(STATE + '/ifup-advance');
		unlink(STATE + '/ifup-clock.log');
		unlink(STATE + '/clock');
		return { rot: r, used: used, rollback_killed: kills[length(kills) - 1] };
	};
	// The real thing, in real time: a command that outlives the deadline is
	// killed at it (the real sleep, not the suite's instant stub).
	let real_sleep = (stat('/bin/sleep') != null) ? '/bin/sleep' : '/usr/bin/sleep';
	let started = time();
	let killed = CMN.with_deadline(CMN.clock.now() + 1, function() { return CMN.bounded([ real_sleep, '5' ]); });
	check('a command that outlives the deadline is killed at it, and says so', killed.killed === true &&
		killed.code == -9 && time() - started <= 2, sprintf('%J', [ killed, time() - started ]));
	check('a ubus call gets what the deadline leaves as its -t, at least a second',
		CMN.with_deadline(CMN.clock.now() + 2, () => CMN.ubus_timeout('5')) == '2' &&
		CMN.with_deadline(CMN.clock.now() - 3, () => CMN.ubus_timeout('5')) == '1' && CMN.ubus_timeout('5') == '5');
	check('and without a deadline commands run as before', CMN.time_left() == null &&
		CMN.bounded([ 'true' ]).code == 0 && CMN.bounded([ 'false' ]).code != 0);

	// The case that once ran to 321 s: every failing ifup blocks 45 s.
	let sr = slow_rotation(45);
	check('with ifups that block 45 s each, the rotation ends within its bound, rollback and WAN recovery included',
		sr.rot.budget_spent === true && sr.used <= ROT.ROTATE_MAX_RUNTIME && ifups() == sr.rot.tried + 1,
		sprintf('%J', [ sr.rot, sr.used, ifups() ]));
	check('and the last candidate is cut off at its deadline, so the rollback gets its reserve whole',
		sr.rollback_killed === false && kills[length(kills) - 2] === true, sprintf('%J', kills));
	// One ifup that would outlast the whole budget, and the rollback's too.
	sr = slow_rotation(10 * ROT.ROTATE_MAX_RUNTIME);
	check('an ifup that would outlast the whole budget is killed at the candidates\' deadline, the rollback\'s at the end',
		sr.rot.tried == 1 && sr.rot.budget_spent === true && sr.used <= ROT.ROTATE_MAX_RUNTIME && ifups() == 2 &&
		sr.rot.restored_up === false, sprintf('%J', [ sr.rot, sr.used, ifups() ]));

	// Five seconds of work before the first candidate come out of the
	// candidates' time, not the rollback's: with ifups of 58 s the rollback
	// still has its 60 s.
	sr = slow_rotation(58, 5);
	check('time spent before the first candidate comes out of the candidates\' window, not the rollback reserve',
		sr.rot.budget_spent === true && sr.rollback_killed === false && sr.used <= ROT.ROTATE_MAX_RUNTIME,
		sprintf('%J', [ sr.rot, sr.used, kills ]));

	// The IPv6 teardown on a rotation's path is bounded too: an ifdown that
	// blocks (here the real sleep, 3 s) is killed at the deadline.
	writefile(STATE + '/ifdown-blocks-s', '3');
	let t1 = time();
	CMN.with_deadline(CMN.clock.now() + 1, function() { return A.tear_down_peer(uci, 'burrow'); });
	let took = time() - t1;
	unlink(STATE + '/ifdown-blocks-s');
	check('a teardown under a deadline does not outlast it', took <= 2, took);

	// Past the deadline, nothing more that can block is started: not a
	// netifd read (here one that would hang, the wedged-ubus stub)...
	writefile(STATE + '/ubus-wedge-s', '3');
	let c0 = clock();
	let dump = CMN.with_deadline(CMN.clock.now() - 1, function() { return real_dump(); });
	let c1 = clock();
	unlink(STATE + '/ubus-wedge-s');
	let ms = (c1[0] - c0[0]) * 1000 + int((c1[1] - c0[1]) / 1000000);
	check('past the deadline netifd is not asked at all', dump == null && ms < 500, ms);
	// ...nor the heal's reads (a recording `ip` first on PATH, in a child).
	let fake = RUN + '/expired-heal-bin';
	system([ 'mkdir', '-p', fake ]);
	writefile(fake + '/ip', '#!/bin/sh\necho "$*" >> "' + fake + '/ip.log"\nexit 0\n');
	system([ 'chmod', '755', fake + '/ip' ]);
	unlink(fake + '/ip.log');
	let hp = require('fs').popen(sprintf('PATH=%s:%s %s %s -S %s/expired-heal.uc 2>/dev/null', fake, getenv('PATH'),
		getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', getenv('PVT_HELPERS')), 'r');
	let healed = hp ? trim(hp.read('all')) : '';
	if (hp)
		hp.close();
	check('past the deadline the WAN heal stops instead of reading ip or netifd', healed == 'false' &&
		readfile(fake + '/ip.log') == null, sprintf('%J', [ healed, readfile(fake + '/ip.log') ]));
	system([ 'rm', '-rf', fake ]);

	// The reconcile, while it waits for the lock, sees an apply move the
	// endpoint to another uplink and pin it there: it decides from that.
	uci = setup();
	RT.stack_refusal = function(dev) { return null; };
	// Where the kernel routes the endpoint: through wan_a's device.
	RT.route_device = function(family, addr) { return 'eth1'; };
	let uplinks = function(burrow_up) {
		return { interface: [
			{ interface: 'wan_a', up: true, proto: 'dhcp', l3_device: 'eth1', metric: 0,
				route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0' } ] },
			{ interface: 'wan_b', up: true, proto: 'dhcp', l3_device: 'eth2', metric: 0,
				route: [ { target: '203.0.113.0', mask: 24, nexthop: '0.0.0.0' } ] },
			{ interface: 'burrow', up: burrow_up, proto: 'wireguard', l3_device: 'burrow' } ] };
	};
	RT.netifd_dump = function() { return uplinks(true); };
	let real_with = R.with_instance, seen = 0;
	R.with_instance = function(inst, fn, wait, held) {
		if (inst == 'main' && !held && ++seen == 2) {
			// What an apply finishing meanwhile leaves: another server, on
			// another uplink, pinned by the gate.
			let u = cursor();
			u.set('network', 'peer_burrow', 'endpoint_host', '203.0.113.9');
			UL.set_pin(u, 'burrow', 'wan_b');
			u.commit('network');
		}
		return real_with(inst, fn, wait, held);
	};
	let out = ROT.uplink_reconcile(uci);
	R.with_instance = real_with;
	check('the reconcile keeps the pin an apply set while it waited', out.main == 'up' &&
		cursor().get('network', 'burrow', 'tunlink') == 'wan_b', sprintf('%J', [ out, cursor().get('network', 'burrow', 'tunlink') ]));
	// And a leak taken down while the lock was busy gets its pin once it is free.
	uci = setup();
	RT.netifd_dump = function() {
		let d = uplinks(true);
		// The endpoint's route now leads into another tunnel: a leak.
		d.interface[0].proto = 'wireguard';
		return d;
	};
	let downs = ifdowns();
	R.io.tick_wait_ms = 300;
	let busy_out = R.with_instance('main', function() { return ROT.uplink_reconcile(cursor()); });
	R.io.tick_wait_ms = 2000;
	check('a leak is taken down at once, even while the instance is busy', busy_out.main == 'leak' &&
		ifdowns() == downs + 1 && index(UL.waiting('main') || '', 'leak: ') == 0 &&
		cursor().get('network', 'burrow', 'tunlink') == null, sprintf('%J', [ busy_out, UL.waiting('main') ]));
	RT.netifd_dump = function() { return uplinks(false); };
	ROT.uplink_reconcile(cursor());
	check('and pinned to no uplink on the next tick, under the lock', cursor().get('network', 'burrow', 'tunlink') ==
		UL.NO_UPLINK, cursor().get('network', 'burrow', 'tunlink'));
	RT.stack_refusal = real_refusal;
	RT.route_device = real_route;
	UL.forget_leaks('main');
	unlink(RUN + '/burrow/burrow_uplink_main.json');

	// Signing out while an instance of the provider cannot be stopped.
	uci = setup();
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	downs = ifdowns();
	let lo = R.with_instance('main', function() {
		return rpc.logout.call({ args: { provider: 'local' } });
	});
	check('a sign-out with an instance that cannot be stopped now fails and says why', lo.error != null &&
		lo.code == 'busy' && index(lo.error, 'not signed out') >= 0, sprintf('%J', lo));
	check('and stops nothing and signs nothing out', cursor().get('burrow', 'main', 'enabled') == '1' &&
		ifdowns() == downs && length(keys(calls())) > 0, sprintf('%J', calls()));

	// While the reconcile waits for the locks, the tunnel goes down and an
	// activation failure is recorded: it decides from that, not from what
	// netifd said before it waited.
	uci = setup({}, { nohostroute: '1' });
	let tunnel_up = true;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: tunnel_up, proto: 'wireguard' } ] }; };
	real_with = R.with_instance;
	seen = 0;
	R.with_instance = function(inst, fn, wait, held) {
		if (inst == 'main' && !held && ++seen == 2) {
			tunnel_up = false;
			UL.park('main', A.ACTIVATION_FAILED);
		}
		return real_with(inst, fn, wait, held);
	};
	out = ROT.uplink_reconcile(uci);
	R.with_instance = real_with;
	check('a reconcile that waited does not report a tunnel up that went down meanwhile', out.main != 'up' &&
		out.main != null, sprintf('%J', out));
	check('nor clears the retry record of an activation that failed meanwhile', UL.waiting('main') == A.ACTIVATION_FAILED,
		UL.waiting('main'));
	UL.unpark('main');

	// A disconnect whose ifdown fails is not a disconnect, and the sign-out
	// does not go ahead on it.
	uci = setup();
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ifdown-fails', '1');
	let dc = A.disconnect(uci, 'main');
	lo = rpc.logout.call({ args: { provider: 'local' } });
	unlink(STATE + '/ifdown-fails');
	check('a disconnect whose ifdown fails reports it', dc.error != null && index(dc.error, 'ifdown failed') >= 0,
		sprintf('%J', dc));
	check('and a sign-out then keeps the session', lo.error != null && index(lo.error, 'not signed out') >= 0 &&
		length(keys(calls())) > 0, sprintf('%J', [ lo, calls() ]));

	// A sign-out with two instances, one of them busy: the other is stopped
	// and named, nothing is signed out; asked again, it completes.
	uci = setup();
	global.MOCK_UCI.burrow.media = { '.type': 'instance', provider: 'local', interface: 'pv_media', enabled: '1' };
	global.MOCK_UCI.network.pv_media = { '.type': 'interface', auto: '1' };
	lo = R.with_instance('media', function() { return rpc.logout.call({ args: { provider: 'local' } }); });
	check('a sign-out stops what it can and names it when another instance is busy', lo.error != null &&
		lo.code == 'busy' && sprintf('%J', lo.stopped) == '[ "main" ]' && index(lo.error, 'already stopped: main') >= 0 &&
		cursor().get('burrow', 'main', 'enabled') == '0' && cursor().get('burrow', 'media', 'enabled') == '1' &&
		length(keys(calls())) > 0, sprintf('%J', lo));
	lo = rpc.logout.call({ args: { provider: 'local' } });
	check('and asked again once it is free, it stops the rest and signs out', lo.ok === true &&
		cursor().get('burrow', 'media', 'enabled') == '0' && length(keys(calls())) == 0, sprintf('%J', [ lo, calls() ]));

	// rpc calls while another operation holds the instance: busy at once.
	uci = setup();
	let answers = {}, slow = [];
	R.with_instance('main', function() {
		for (let m in [ 'key_renew', 'apply', 'rotate_now', 'disconnect', 'clear_credentials', 'delete_instance' ]) {
			let t0 = time();
			answers[m] = rpc[m].call({ args: { instance: 'main' } });
			if (time() - t0 > 1)
				push(slow, m);
		}
		return null;
	});
	let t0 = time();
	answers.create_instance = R.with_instance('zed', function() {
		return rpc.create_instance.call({ args: { instance: 'zed', provider: 'local' } });
	});
	if (time() - t0 > 1)
		push(slow, 'create_instance');
	check('no rpc call waits for a busy instance', length(slow) == 0, sprintf('%J', slow));
	check('creating an instance whose name is busy answers busy too, and creates nothing',
		answers.create_instance.code == 'busy' && cursor().get('burrow', 'zed') == null, sprintf('%J', answers.create_instance));
	check('each answers busy', answers.key_renew.code == 'busy' && answers.apply.code == 'busy' &&
		answers.rotate_now.busy === true && answers.disconnect.code == 'busy' &&
		answers.clear_credentials.code == 'busy' && answers.delete_instance.code == 'busy', sprintf('%J', answers));
	check('and changes nothing', R.read('main') != null && cursor().get('burrow', 'main', 'enabled') == '1' &&
		cursor().get('network', 'burrow', 'private_key') != null);

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── an expired registration is renewed before it is used ────────────────
// An apply that finds the registration expired renews it, under the same
// lock and with the same activation, instead of reconnecting on a
// registration that no longer works. One that has not expired is reused as
// it is; the daemon renews that on its schedule — and does not renew again
// what an apply has just renewed.
{
	const UL = require('burrow.underlay');
	const CMN = require('burrow.common');
	let real_dump = RT.netifd_dump;
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
	writefile(STATE + '/ubus-reload-ok', '');
	writefile(STATE + '/ifup-ok', '');
	let calls = function() { return (json(readfile(STATE + '/accounts/local1.json') || '{}').provider || {}).calls || {}; };
	let setup = function() {
		unlink(R.STORE);
		unlink(STATE + '/accounts/local1.json');
		UL.unpark('main');
		global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: RUN }, main: { '.type': 'instance', provider: 'local', interface: 'burrow',
			enabled: '1', country_code: 'nl' } },
			network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } }, firewall: {}, dhcp: {} };
		let uci = cursor();
		CACHE.write_cache(CACHE.build_document('local', [ SV.server('NL#1', { country: 'nl', host: '198.51.100.7' }) ]),
			CMN.cache_file_path(CMN.load_settings(uci, 'main'), 'local'));
		A.apply(uci, 'main');
		return uci;
	};
	// The stored registration, made to have expired (or to be due) by now.
	let age_to = function(expires_at, refresh_at) {
		let rec = R.read('main');
		let reg = { ...rec.registration, expires_at: expires_at };
		if (refresh_at != null)
			reg.refresh_at = refresh_at;
		R.restore('main', { ...rec, registration: reg });
	};
	let agree = function(uci) {
		let rec = R.read('main');
		return rec != null && rec.pending == null &&
			sprintf('%J', rec.registration.addresses) == sprintf('%J', uci.get('network', 'burrow', 'addresses'));
	};

	let uci = setup();
	age_to(time() - 60);
	check('a registration past its expiry is expired', R.expired(R.read('main'), time()) === true);
	let ap = A.apply(uci, 'main');
	let rec = R.read('main');
	check('an apply renews an expired registration before it connects', ap.state == 'success' &&
		calls().renew == 1 && calls().register == 1 && !R.expired(rec, time()) && rec.registration.expires_at > time(),
		sprintf('%J', [ ap, calls(), rec ]));
	check('and connects on the renewed one, with nothing left owed', agree(uci) && !R.owed(rec) &&
		rec.active_gen === rec.gen, sprintf('%J', rec));

	// An expired one whose renewal fails: the apply fails with it.
	age_to(time() - 60);
	let prov = I.resolve(uci, 'main').provider, real_reg = prov.register_key;
	prov.register_key = function(ctx, key, prev) { return { ok: false, error: { code: 'network', message: 'no route' } }; };
	unlink(STATE + '/ifup.log');
	ap = A.apply(uci, 'main');
	prov.register_key = real_reg;
	check('an apply whose renewal of an expired registration fails fails with it, and connects nothing',
		ap.state == 'failure' && ap.code == 'network' && readfile(STATE + '/ifup.log') == null &&
		R.expired(R.read('main'), time()), sprintf('%J', ap));
	A.apply(uci, 'main');
	check('the next apply renews it', calls().renew == 2 && !R.expired(R.read('main'), time()), sprintf('%J', calls()));

	// Not yet due: reused exactly as it is.
	let before = sprintf('%J', R.read('main').registration);
	ap = A.apply(uci, 'main');
	check('a registration that has not expired is reused untouched', ap.state == 'success' && calls().renew == 2 &&
		sprintf('%J', R.read('main').registration) == before, sprintf('%J', calls()));
	// Due but still working (the provider asked for it already): the
	// daemon's, not the apply's.
	age_to(time() + 86400, time() - 60);
	check('a due one that still works is due', R.due(R.read('main'), time()) === true);
	ap = A.apply(uci, 'main');
	check('and an apply leaves it to the daemon\'s schedule', ap.state == 'success' && calls().renew == 2,
		sprintf('%J', calls()));

	// The daemon's renewal and the apply's cannot renew twice.
	uci = setup();
	age_to(time() - 60);
	let real_with = R.with_instance, hooked = false, applied = null;
	R.with_instance = function(inst, fn, wait, held) {
		if (!hooked && !held) {
			hooked = true;
			// The daemon saw it due; an apply gets the lock first.
			applied = A.apply(uci, 'main');
		}
		return real_with(inst, fn, wait, held);
	};
	let dr = A.renew_registration(uci, 'main', null, true);
	R.with_instance = real_with;
	check('an apply that renewed an expired registration first leaves the daemon\'s renewal nothing to do',
		applied && applied.state == 'success' && dr.ok === true && dr.skipped != null && calls().renew == 1,
		sprintf('%J', [ dr, calls() ]));
	dr = A.renew_registration(uci, 'main', null, true);
	check('a daemon renewal of a registration that is not due does not happen', dr.skipped != null &&
		calls().renew == 1);
	let forced = A.renew_registration(uci, 'main');
	check('while one asked for (rpc key_renew) still does', forced.ok === true && calls().renew == 2,
		sprintf('%J', calls()));

	RT.netifd_dump = real_dump;
	UL.unpark('main');
	unlink(STATE + '/ubus-reload-ok');
	unlink(STATE + '/ifup-ok');
	unlink(STATE + '/ifup.log');
	unlink(R.STORE);
}

// ── a first apply uses the resolvers its registration brought ────────────
{
	unlink(R.STORE);
	unlink(STATE + '/accounts/local1.json');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1',
		auto_routing: '1', vpn_dns: 'assigned' } }, network: {}, firewall: {}, dhcp: {} };
	let uci = cursor();
	check('before the first registration the variant has no resolvers', I.resolve(uci, 'main').s.dns_servers == null);
	SV.write(SV.doc([ SV.server('NL#1') ]), RUN + '/burrow_servers_local.json');
	A.apply(uci, 'main');
	let reg = R.read('main');
	check('the first apply registers and then pushes the registration\'s resolver', reg != null &&
		sprintf('%J', cursor().get('network', 'burrow', 'dns')) == sprintf('%J', reg.registration.dns.v4),
		sprintf('%J', cursor().get('network', 'burrow', 'dns')));
	unlink(RUN + '/burrow_servers_local.json');
	unlink(R.STORE);
}

// ── keepalive: zero is an answer, absence is not ─────────────────────────
{
	global.MOCK_UCI = { network: { burrow: { '.type': 'interface' } } };
	let uci = cursor();
	let s = { name: 'main', mode_ipv6: true };
	let srv = SV.server('NL#1');
	let base = { endpoint_host: '192.0.2.1', endpoint_port: 51820, public_key: SV.KEY, allowed_ips: [ '0.0.0.0/0' ] };
	A.write_relay(uci, 'burrow', srv, { ...base, persistent_keepalive: 0 }, s, null);
	let ka = null;
	uci.foreach('network', 'wireguard_burrow', function(sec) { ka = sec.persistent_keepalive; });
	check('a peer with keepalive 0 keeps it off', ka == '0', ka);
	A.write_relay(uci, 'burrow', srv, base, s, null);
	uci.foreach('network', 'wireguard_burrow', function(sec) { ka = sec.persistent_keepalive; });
	check('a peer without one gets the default', ka == '25', ka);
}

global.MOCK_UCI = null;
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL INSTANCE TESTS PASSED');
exit(fails ? 1 : 0);
