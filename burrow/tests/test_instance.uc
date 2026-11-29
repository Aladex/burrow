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

// ── registration persistence: every failure point ───────────────────────
// Store first, then the interface; a failure at either point leaves both as
// they were and gives the new registration up with the provider again.
{
	let calls = function() { return (json(readfile(STATE + '/local.json') || '{}').provider || {}).calls || {}; };
	let fresh = function(extra) {
		unlink(R.STORE);
		unlink(STATE + '/local.json');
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
	r = R.renew(f.uci, f.res);
	check('a renewal that goes through reports the change it wrote', r.ok === true && r.key_changed === true &&
		sprintf('%J', f.uci.get('network', 'burrow', 'addresses')) == sprintf('%J', r.registration.addresses));
}

// ── the store survives what it cannot read or write ──────────────────────
{
	unlink(R.STORE);
	unlink(STATE + '/local.json');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow' } }, network: {} };
	let uci = cursor();
	let garbage = '{"main": {"provider": "local", "registration": {"addresses": ["10.64.1.2/32"';
	writefile(R.STORE, garbage);
	let r = R.ensure(uci, I.resolve(uci, 'main'));
	check('a corrupt store refuses a registration before the provider is asked', r.ok === false &&
		index(r.error.message, 'not valid JSON') >= 0 && readfile(STATE + '/local.json') == null, sprintf('%J', r));
	check('a corrupt store is not overwritten by another instance\'s record',
		R.record('other', 'local', { addresses: [ '10.64.2.2/32' ] }, null) === false && readfile(R.STORE) == garbage);
	check('and forgetting an instance does not replace it either', R.forget('main') === false && readfile(R.STORE) == garbage);
	check('a missing store is simply empty', unlink(R.STORE) && R.record('other', 'local', { addresses: [ '10.64.2.2/32' ] }, null) === true);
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
	unlink(STATE + '/local.json');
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
	unlink(STATE + '/local.json');
	unlink(STATE + '/ifup.log');
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow', enabled: '1',
		auto_routing: '1', vpn_dns: 'assigned' } }, network: {}, firewall: {}, dhcp: {} };
	let uci = cursor();
	R.ensure(uci, I.resolve(uci, 'main'));
	uci.set('network', 'burrow', 'auto', '1');
	uci.set('network', 'burrow', 'addresses', [ '10.99.9.9/32' ]);
	uci.commit('network');
	let r = A.renew_registration(uci, 'main');
	check('a renewal with new addresses reports key_changed', r.ok === true && r.key_changed === true, sprintf('%J', r));
	// The activation goes through the same gate as an apply: without an
	// uplink in this test it is parked there, and says so.
	let activated = function(x) {
		return index(readfile(STATE + '/ifup.log') || '', 'ifup burrow') >= 0 ||
			(x.restarted === false && type(x.waiting_for_uplink) == 'string');
	};
	check('and brings the interface up on them (or parks it at the uplink gate)', activated(r), sprintf('%J', r));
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
}

// ── a first apply uses the resolvers its registration brought ────────────
{
	unlink(R.STORE);
	unlink(STATE + '/local.json');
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
	A.write_relay(uci, 'burrow', srv, { ...base, persistent_keepalive: 0 }, s, null, null);
	let ka = null;
	uci.foreach('network', 'wireguard_burrow', function(sec) { ka = sec.persistent_keepalive; });
	check('a peer with keepalive 0 keeps it off', ka == '0', ka);
	A.write_relay(uci, 'burrow', srv, base, s, null, null);
	uci.foreach('network', 'wireguard_burrow', function(sec) { ka = sec.persistent_keepalive; });
	check('a peer without one gets the default', ka == '25', ka);
}

global.MOCK_UCI = null;
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL INSTANCE TESTS PASSED');
exit(fails ? 1 : 0);
