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

import { readfile, writefile, unlink } from 'fs';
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

// ── an instance runs with the provider it names, or not at all ──────────
{
	let uci = config({ main: { '.type': 'instance', interface: 'burrow', enabled: '1' } });
	let res = I.resolve(uci, 'main');
	check('an instance without option provider is not runnable', res.ok === false && res.runnable === false);
	check('and says why', index(res.error, 'no option provider') >= 0, res.error);
	let ap = A.apply(uci, 'main');
	check('apply refuses it as not runnable', ap.state == 'failure' && ap.runnable === false, sprintf('%J', ap));
	check('and writes nothing to the network configuration', length(keys(global.MOCK_UCI.network)) == 0);
	check('and registers no key for it', R.read('main') == null);
	let st = require('burrow.status').status(uci, 'main');
	check('the status asks for a provider', st.runnable === false && st.action_required == 'set_provider',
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
		entries[e ? e.id : 'none'] = true;
	}
	check('the entry is a different server in the entry locations', sprintf('%J', keys(entries)) == '[ "SE#1" ]',
		sprintf('%J', keys(entries)));
	let anywhere = { ...res.s, entry_locations: [] };
	let seen = {};
	for (let i = 0; i < 40; i++)
		seen[S.pick_entry(doc, anywhere, exit).id] = true;
	check('without entry locations any other server of the mode may be the entry',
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
	R.record('main', 'local', { addresses: [ '10.5.0.2/16', 'fd05::2/128' ] }, null);
	R.record('second', 'local', { addresses: [ '10.64.7.2/32' ] }, null);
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
	R.record('third', 'local', { addresses: [ '10.66.0.2/32' ], private_key: HANDED, id: 'k3' }, null);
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
	let uci = config({ main: { '.type': 'instance', provider: 'limited', interface: 'burrow' } });
	let r = A.create_instance(uci, 'second', 'limited');
	check('an account with one device slot gets no second instance', r.error != null && r.code == 'device_limit',
		sprintf('%J', r));
	check('and nothing is created', uci.get('burrow', 'second') == null);
	r = A.create_instance(uci, 'other', 'local');
	check('another provider\'s instance is not counted against it', r.ok === true && uci.get('burrow', 'other', 'provider') == 'local',
		sprintf('%J', r));
	uci = config({ main: { '.type': 'instance', interface: 'burrow' } });
	r = A.create_instance(uci, 'first', 'limited');
	check('the first instance of that provider is created, enabled', r.ok === true &&
		uci.get('burrow', 'first', 'provider') == 'limited' && uci.get('burrow', 'first', 'enabled') == '1');
	r = A.create_instance(uci, 'loose', null);
	check('an instance without a provider is created disabled', r.ok === true &&
		uci.get('burrow', 'loose', 'enabled') == '0' && (uci.get('burrow', 'loose', 'provider') || '') == '');
	r = A.create_instance(uci, 'ghost', 'nosuch');
	check('a provider that is not installed creates nothing', r.error != null && uci.get('burrow', 'ghost') == null);
}

// ── rpcd relays a provider's own calls by access level ───────────────────
{
	let rpc = loadfile(RPCD)().burrow;
	config({ main: { '.type': 'instance', provider: 'gated', interface: 'burrow' } });
	unlink(STATE + '/gated.json');
	let r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'plan', args: {} } });
	check('a read method answers through provider_rpc', r.ok === true && r.plan == 'test plan', sprintf('%J', r));
	r = rpc.provider_rpc.call({ args: { instance: 'main', method: 'plan' } });
	check('the provider may come from the instance', r.ok === true && r.plan == 'test plan', sprintf('%J', r));
	r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'reset', args: {} } });
	check('a write method is refused on the read relay', r.ok === false && r.code == 'invalid_input', sprintf('%J', r));
	check('and does not run', json(readfile(STATE + '/gated.json') || '{}').provider == null ||
		json(readfile(STATE + '/gated.json')).provider.reset == null);
	r = rpc.provider_rpc_write.call({ args: { provider: 'gated', method: 'reset', args: {} } });
	check('it runs through provider_rpc_write', r.ok === true &&
		json(readfile(STATE + '/gated.json')).provider.reset === true, sprintf('%J', r));
	r = rpc.provider_rpc_write.call({ args: { provider: 'gated', method: 'plan', args: {} } });
	check('and a read method is refused on the write relay', r.ok === false && r.code == 'invalid_input');
	r = rpc.provider_rpc.call({ args: { provider: 'gated', method: 'nothing' } });
	check('an unknown method is unsupported', r.ok === false && r.code == 'unsupported');
	let l = rpc.login.call({ args: { provider: 'gated', payload: { token: 'wrong-token' } } });
	check('login relays the provider\'s refusal with its code', l.ok === false && l.code == 'bad_credentials',
		sprintf('%J', l));
	unlink(STATE + '/gated.json');
}

global.MOCK_UCI = null;
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL INSTANCE TESTS PASSED');
exit(fails ? 1 : 0);
