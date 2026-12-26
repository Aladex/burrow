#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Offline tests for the rotation worker, the transactional apply and the
// routing enforcement. Uses the mock 'uci'/'ubus' modules (forced ahead on
// the module search path). The global `KEY` is supplied by
// run.sh. Instances use the offline 'local' test provider
// (tests/fixtures/loader): it registers keys and builds peers without a
// network, so these tests drive the real provider path. The one provider
// with an MTU hint (8g) is the fake provider, installed next to it and
// answered by the curl stub.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { unlink, mkdir, rmdir, writefile, readfile, rename } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');
const SV = loadfile(HERE + '/fixtures/servers.uc')();

const _cmn = require('burrow.common');
const load_settings = _cmn.load_settings;
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const CTX = require('burrow.ctx');
const _apply = require('burrow.apply');
const write_relay = _apply.write_relay,
      build_peer = _apply.build_peer,
      current_peer = _apply.current_peer,
      restore_peer = _apply.restore_peer,
      verify_handshake = _apply.verify_handshake,
      ensure_registration = _apply.ensure_registration,
      apply = _apply.apply;
const _rotate = require('burrow.rotate');
const shuffle = _rotate.shuffle,
      current_key = _rotate.current_key,
      plan_candidates = _rotate.plan_candidates,
      rotate = _rotate.rotate;
const _routing = require('burrow.routing');

// The underlay gate (burrow.underlay) asks netifd which uplink covers the
// endpoint before every ifup, and parks the instance when nothing answers —
// which is what this offline suite looks like to it. This file is not about
// that decision, so the router it runs on gets one plain uplink: a DHCP WAN
// with a default route, on a device the kernel would call hardware. The gate
// itself is tested in test_underlay.uc.
_routing.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp',
		l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0,
			nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
_routing.stack_refusal = function(dev) { return null; };
// And a netifd that accepts `network reload` (stubs/ubus opt-in): the gate
// will not bring a tunnel up while a reload it owes has failed.
const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
writefile(STATE + '/ubus-reload-ok', '');
const detect_routing = _routing.detect,
      enforce_routing = _routing.enforce,
      recommend_mtu = _routing.recommend_mtu;
// Runtime scratch dir of THIS run (see tests/run.sh); never the shared /tmp.
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';


let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }
function eq(l, g, w) { ok(l, sprintf('%J', g) == sprintf('%J', w)); }

// How often the 'local' provider has been asked for `what` (it counts its
// calls in its provider-scope store).
function local_calls(what) {
	let doc = null;
	try {
		// The local provider's counters are kept by its account (local1).
		doc = json(readfile(STATE + '/accounts/local1.json') || 'null');
	} catch (e) {
		doc = null;
	}
	let calls = (type(doc) == 'object' && type(doc.provider) == 'object') ? doc.provider.calls : null;
	return (type(calls) == 'object' && calls[what]) ? calls[what] : 0;
}

// ── A server-list cache document (the shape burrow.cache builds) ─────────
// Three one-hop servers in Amsterdam, a double-hop server in Zurich and a
// multi-hop server in Paris. NL#1 also answers to an older name (an alias),
// the way a pin or a peer stamp from before the current naming does.

const NL = { country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam', key: KEY };
const SERVERS = [
	SV.server('NL#1', { ...NL, host: '1.2.3.4', aliases: [ 'node-nl-01.example.net' ] }),
	SV.server('NL#2', { ...NL, host: '5.6.7.8' }),
	SV.server('NL#3', { ...NL, host: '9.10.11.12' }),
	SV.server('CH#1', { country: 'ch', city: 'Zurich', city_code: 'ch-zurich', host: '2.3.4.5',
		key: KEY, hop_modes: [ 'double' ] }),
	SV.server('FR#1', { country: 'fr', city: 'Paris', city_code: 'fr-paris', host: '3.4.5.6',
		key: KEY, hop_modes: [ 'multi' ], hop_port: 3001 })
];
let cache = SV.doc(SERVERS);

// The same document on disk for the rotate() flow, where the instance's
// provider and cache_dir put it (burrow_servers_<provider>.json), in the
// envelope burrow.cache writes (schema_version + cached_at + cache_info).
let cdir = RUN + '/pvtest_' + time();
mkdir(cdir);
let cpath = cdir + '/burrow_servers_local.json';
SV.write(SV.doc(SERVERS), cpath);

// ── 1. shuffle (pure) ─────────────────────────────────────────────────────
{
	let arr = [ 1, 2, 3, 4, 5 ];
	let sh = shuffle(arr);
	eq('shuffle preserves length', length(sh), 5);
	let sum = 0;
	for (let x in sh) sum += x;
	eq('shuffle preserves members', sum, 15);
	eq('shuffle does not mutate input', length(arr), 5);
}

// ── 2. current_key (pure): stamped gateway wins, endpoint_host is the
//       fallback so an unstamped peer is still excluded ────────────────────
{
	eq('current_key prefers gateway', current_key({ gateway: 'g', endpoint_host: 'e' }), 'g');
	eq('current_key falls back to endpoint_host', current_key({ endpoint_host: 'e' }), 'e');
	eq('current_key null when neither', current_key({}), null);
	eq('current_key null when no peer', current_key(null), null);
}

// ── 3. plan_candidates (pure): excludes the current gateway, respects
//       max_retries, filters by hop mode via select ────────────────────────
{
	let s_nl = { country_code: 'nl', city_code: '', hop_mode: 'standard', locations: [], max_retries: 10 };
	eq('plan includes all matches without exclusion', length(plan_candidates(cache, s_nl, null, 10)), 3);
	let plan = plan_candidates(cache, s_nl, 'NL#1', 10);
	eq('plan excludes current gateway', length(plan), 2);
	let has_current = false;
	for (let r in plan)
		if (r.id == 'NL#1')
			has_current = true;
	eq('plan never contains the current gateway', has_current, false);
	// An unstamped peer falls back to its endpoint host; a server that is
	// known under that name (an alias) is still excluded.
	eq('plan excludes via endpoint_host key',
		length(plan_candidates(cache, s_nl, current_key({ endpoint_host: 'node-nl-01.example.net' }), 10)), 2);
	eq('plan respects max_retries cap', length(plan_candidates(cache, s_nl, null, 2)), 2);
	eq('plan excluding the only match is empty',
		length(plan_candidates(cache, { ...s_nl, country_code: 'ch', hop_mode: 'double' }, 'CH#1', 10)), 0);

	// Hop modes select exactly the servers that list them: every mode is a
	// fleet of its own.
	let s_dh = { country_code: 'ch', city_code: '', hop_mode: 'double', locations: [], max_retries: 10 };
	let dh = plan_candidates(cache, s_dh, null, 10);
	eq('double plan selects the double-hop server', length(dh) == 1 && dh[0].id == 'CH#1', true);
	let s_mh = { country_code: 'fr', city_code: '', hop_mode: 'multi', locations: [], max_retries: 10 };
	let mh = plan_candidates(cache, s_mh, null, 10);
	eq('multi plan selects the multi-hop server', length(mh) == 1 && mh[0].id == 'FR#1', true);
	eq('standard mode never picks double/multi-hop servers',
		length(plan_candidates(cache, { ...s_nl, country_code: 'ch' }, null, 10)), 0);

	// Location sets: the union wins over the legacy country/city selection.
	let s_set = { country_code: 'fr', city_code: '', hop_mode: 'standard', locations: [ 'nl' ], max_retries: 10 };
	eq('plan draws from the location set', length(plan_candidates(cache, s_set, null, 10)), 3);
	eq('plan over the set excludes the gateway',
		length(plan_candidates(cache, s_set, 'NL#2', 1)), 1);
}

// ── 4. rotation state persistence: the daemon's attempt clock survives a
//       restart, record() merges without clobbering, per-instance isolation ─
{
	unlink(RUN + '/burrow_rotate_state_main.json');
	eq('last_attempt 0 when no state', _rotate.last_attempt_ts('main'), 0);
	_rotate.mark_attempt(1000, 'main');
	eq('last_attempt persisted', _rotate.last_attempt_ts('main'), 1000);
	_rotate.record({ last_success: 2000, server: 'NL#1' }, 'main');
	eq('record keeps last_attempt', _rotate.last_attempt_ts('main'), 1000);
	eq('record merged last_success', _rotate.read_state('main').last_success, 2000);
	_rotate.mark_attempt(3000, 'main');
	eq('mark_attempt keeps last_success', _rotate.read_state('main').last_success, 2000);
	unlink(RUN + '/burrow_rotate_state_main.json');

	unlink(RUN + '/burrow_rotate_state_media.json');
	_rotate.mark_attempt(1000, 'main');
	_rotate.mark_attempt(2000, 'media');
	eq('main rotate state isolated', _rotate.last_attempt_ts('main'), 1000);
	eq('media rotate state isolated', _rotate.last_attempt_ts('media'), 2000);
	unlink(RUN + '/burrow_rotate_state_main.json');
	unlink(RUN + '/burrow_rotate_state_media.json');
}

// ── 5. write_relay: the provider's peer and the core's stamps; the
//       interface's addresses stay the registration's ───────────────────
{
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow', provider: 'local',
			country_code: 'nl', city_code: '' } },
		network: { burrow: { '.type': 'interface', proto: 'wireguard',
			private_key: KEY, vpn_type: 'burrow', addresses: [ '10.64.1.2/32', 'fd64::1:2/128' ] } }
	};
	let uci = cursor();
	let res = _instance.resolve(uci, 'main');
	let reg = { addresses: [ '10.64.7.2/32', 'fd64::7:2/128' ] };
	let env = { res: res, cache: cache, reg: reg, uci: uci };
	let relay = SV.server('NL#85', { ...NL, host: '138.199.7.129', ipv6: true,
		aliases: [ 'node-nl-47.example.net' ] });
	let b = build_peer(env, relay);
	ok('the provider built a peer', b.peer != null && b.error == null);
	write_relay(uci, 'burrow', relay, b.peer, res.s, b.entry);

	let net = global.MOCK_UCI.network;
	let peerkey = null;
	for (let k in net)
		if (index(net[k]['.type'], 'wireguard_') == 0)
			peerkey = k;
	ok('write_relay created a peer section', peerkey != null);
	let peer = net[peerkey];
	eq('peer public_key is the endpoint key', peer.public_key, KEY);
	eq('peer endpoint_host is the endpoint host', peer.endpoint_host, '138.199.7.129');
	eq('peer endpoint_port is 51820', peer.endpoint_port, '51820');
	eq('peer keepalive', peer.persistent_keepalive, '25');
	eq('peer allowed_ips is full-tunnel v4+v6', peer.allowed_ips, [ '0.0.0.0/0', '::/0' ]);
	// The stamp is the server id the user sees and pins, not one of its
	// aliases, so status and the picker speak the same identity.
	eq('peer stamped with the server id', peer.burrow_gateway, 'NL#85');
	eq('a one-hop peer carries no entry stamp', peer.burrow_entry, null);
	// The registration writes those, under the instance lock, with the key.
	eq('the peer write leaves the interface\'s addresses alone',
		net.burrow.addresses, [ '10.64.1.2/32', 'fd64::1:2/128' ]);
	eq('iface vpn_type', net.burrow.vpn_type, 'burrow');
	eq('iface city stamp', net.burrow.burrow_city_code, 'nl-amsterdam');
	eq('iface country stamp', net.burrow.burrow_country_code, 'nl');
	ok('iface last-applied stamp', net.burrow.burrow_last_applied != null);
	eq('iface ipv6 stamp follows a server that forwards IPv6', net.burrow.burrow_ipv6, '1');

	// current_peer/restore_peer round-trip.
	let saved = current_peer(uci, 'burrow');
	eq('current_peer snapshots the gateway', saved.gateway, 'NL#85');
	eq('current_peer snapshots the endpoint', saved.endpoint_host, '138.199.7.129');
	let other = SV.server('NL#86', { ...NL, host: '138.199.7.130' });
	write_relay(uci, 'burrow', other, build_peer(env, other).peer, res.s, null);
	eq('iface ipv6 stamp follows a server without IPv6', net.burrow.burrow_ipv6, '0');
	restore_peer(uci, 'burrow', saved);
	let back = current_peer(uci, 'burrow');
	eq('restore_peer brings the gateway back', back.gateway, 'NL#85');
	eq('restore_peer brings the endpoint back', back.endpoint_host, '138.199.7.129');
	eq('restore_peer brings the ipv6 stamp back', net.burrow.burrow_ipv6, '1');

	// A mode whose entry the core selects: the peer enters through another
	// server of the same mode and reaches the exit on its hop port.
	let mres = _instance.resolve(uci, 'main');
	mres.s.hop_mode = 'multi';
	mres.s.mode_entry = 'select';
	let exit = SV.server('SE#1', { country: 'se', hop_modes: [ 'multi' ], hop_port: 3002, key: KEY });
	let mcache = SV.doc([ exit, SV.server('DE#1', { country: 'de', host: '192.0.2.200', hop_modes: [ 'multi' ],
		hop_port: 3003, key: KEY }) ]);
	let mb = build_peer({ res: mres, cache: mcache, reg: reg, uci: uci }, exit);
	ok('a multi-hop peer picks an entry server', mb.entry != null && mb.entry.id == 'DE#1');
	write_relay(uci, 'burrow', exit, mb.peer, mres.s, mb.entry);
	let mp = current_peer(uci, 'burrow');
	ok('and enters there on the exit\'s hop port',
		mp.endpoint_host == '192.0.2.200' && mp.endpoint_port == '3002' && mp.gateway == 'SE#1');
	eq('the entry server is stamped on the peer', mp.entry, 'DE#1');
	let alone = build_peer({ res: mres, cache: SV.doc([ exit ]), reg: reg, uci: uci }, exit);
	ok('without another server there is no multi-hop peer', alone.peer == null && alone.error != null);
}

// ── 6. a refused registration persists nothing and fails the apply ───────
{
	unlink(_registration.STORE);
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow', provider: 'rotdeny' } },
		network: { burrow: { '.type': 'interface', proto: 'wireguard' } }
	};
	let uci = cursor();
	// The provider refuses (signed out), so the key the core made must not
	// reach the interface: register first, persist second.
	let r = ensure_registration(uci, _instance.resolve(uci, 'main'));
	ok('ensure_registration reports the provider\'s refusal',
		r.ok === false && r.error.code == 'not_logged_in');
	let a = apply(uci, 'main');
	ok('apply reports the provider\'s refusal', a.state == 'failure' && a.code == 'not_logged_in' &&
		a.error == 'not logged in');
	ok('no key was persisted', global.MOCK_UCI.network.burrow.private_key == null);
	ok('no registration was recorded', _registration.read('main') == null);
}

// ── 6b. ensure_registration on the SUCCESS path ──────────────────────────
// The refusal above stops before anything is persisted, so nothing there runs
// the branch that writes the key and records the registration. Drive it end
// to end through the offline provider.
{
	unlink(_registration.STORE);
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow', provider: 'local' } },
		network: {}
	};
	let uci = cursor();
	let n_reg = local_calls('register');

	let r = ensure_registration(uci, _instance.resolve(uci, 'main'));

	eq('ensure_registration succeeds', r.error, null);
	ok('ensure_registration reports ok', r.ok == true);
	let priv = uci.get('network', 'burrow', 'private_key');
	ok('a WireGuard private key was persisted', _cmn.validate_wg_key(priv) != null);
	eq('the provider was asked once', local_calls('register'), n_reg + 1);

	// key_source 'core': the provider gets the public half only, and it is the
	// public half of the key on the interface.
	let rec = _registration.read('main');
	let pub = rec ? rec.public_key : null;
	ok('the provider received a public key, not the private one',
		_cmn.validate_wg_key(pub) != null && pub != priv && r.registration.public_key == pub);
	let der = CTX.run_tool([ 'openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER' ],
		'\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20' + b64dec(priv));
	ok('the registered key is the public half of the interface key',
		der.code === 0 && b64enc(substr(der.stdout, 12, 32)) == pub);
	ok('the private key is not in the registration store',
		index(readfile(_registration.STORE) || '', priv) < 0);

	ok('the registration was recorded', rec != null && rec.provider == 'local');
	ok('its id stored', rec && index(rec.registration.id || '', 'dev-main-') == 0);
	ok('its addresses are on the interface', rec &&
		sprintf('%J', uci.get('network', 'burrow', 'addresses')) == sprintf('%J', rec.registration.addresses));
	ok('expires_at stored, so a renewal can be scheduled', rec && rec.registration.expires_at > time() &&
		_registration.renew_at(rec) != null);

	// A second call must take the fast path and not re-register.
	ensure_registration(uci, _instance.resolve(uci, 'main'));
	eq('an existing keypair is not re-registered', local_calls('register'), n_reg + 1);

	// A renewal keeps the key: the same public key is registered again, and
	// the private key on the interface stays as it is.
	let n_renew = local_calls('renew');
	let rn = _apply.renew_registration(uci, 'main');
	ok('a renewal succeeds', rn.ok == true);
	eq('it asks the provider to renew, not to register',
		[ local_calls('renew'), local_calls('register') ], [ n_renew + 1, n_reg + 1 ]);
	ok('and keeps the key on the interface', uci.get('network', 'burrow', 'private_key') == priv);
	let rec2 = _registration.read('main');
	ok('and the registered key and id', rec2 != null && rec2.public_key == pub &&
		rec2.registration.id == rec.registration.id);

	unlink(_registration.STORE);
}

// ── 6c. rotation refuses to run on an instance that cannot possibly connect ─
// Without these guards a rotation would try max_retries servers at
// verify_timeout seconds each and only then give up with a vague error.
{
	unlink(_registration.STORE);
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow', provider: 'local' } },
		network: { burrow: { '.type': 'interface', proto: 'wireguard' } }
	};
	let r = rotate(cursor(), 'main');
	ok('rotation skips an instance with no keypair', r.skipped == true);
	ok('and says why', index(r.reason || '', 'keypair') >= 0);

	// With a key but an expired registration, every candidate would reject us.
	global.MOCK_UCI.network.burrow.private_key = KEY;
	_registration.record('main', 'local', { id: 'dev-main-1', addresses: [ '10.64.1.2/32' ],
		expires_at: time() - 10 }, KEY, null, null, 'local1');
	let r2 = rotate(cursor(), 'main');
	ok('rotation reports an expired registration', r2.registration_expired == true);
	ok('and does not pretend it merely failed', index(r2.error || '', 'expired') >= 0);

	// A valid registration lets it get as far as needing the server list.
	_registration.record('main', 'local', { id: 'dev-main-1', addresses: [ '10.64.1.2/32' ],
		expires_at: time() + 86400 }, KEY, null, null, 'local1');
	let r3 = rotate(cursor(), 'main');
	ok('a valid registration passes the guard', r3.registration_expired == null);
	unlink(_registration.STORE);

	// Without an account there is nothing to rotate with.
	delete global.MOCK_UCI.burrow.main.account;
	let r4 = rotate(cursor(), 'main');
	ok('rotation skips an instance without an account', r4.skipped == true && r4.runnable === false);
	global.MOCK_UCI.burrow.main.provider = 'local';

	// Deleting an instance must not leave its registration behind.
	_registration.record('other', 'local', { id: 'dev-other-9', addresses: [ '10.64.9.2/32' ],
		expires_at: time() + 100 }, KEY, null, null, 'local1');
	_registration.record('main', 'local', { id: 'dev-main-8', addresses: [ '10.64.8.2/32' ],
		expires_at: time() + 100 }, KEY, null, null, 'local1');
	_registration.forget('main');
	ok('forgetting a registration drops just that instance', _registration.read('main') == null);
	ok('and keeps the others', _registration.read('other') != null);
	unlink(_registration.STORE);
}

// ── 7. verify_handshake off-device: wg cannot run, so the check passes
//       through instead of blocking the apply logic ────────────────────────
{
	ok('verify_handshake passes off-device', verify_handshake('burrow', 1) == true);
}

// ── 8. rotate(): every candidate fails off-device (ifup fails), so the
//       previous peer must be restored untouched ───────────────────────────
{
	unlink(RUN + '/burrow_rotate_main.lock');
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow', provider: 'local',
			country_code: 'nl', city_code: '', enabled: '1' } },
		network: {
			burrow: { '.type': 'interface', proto: 'wireguard',
				private_key: KEY, vpn_type: 'burrow' },
			peer0: { '.type': 'wireguard_burrow', interface: 'burrow',
				public_key: KEY, endpoint_host: '1.2.3.4', endpoint_port: '51820',
				burrow_gateway: 'NL#1' }
		}
	};
	let uci = cursor();
	let res = rotate(uci, 'main');
	ok('rotate reports total failure', res.error != null);
	eq('rotate restored the previous peer', res.restored, true);
	let peer = global.MOCK_UCI.network.peer0;
	eq('peer gateway rolled back', peer.burrow_gateway, 'NL#1');
	eq('peer endpoint rolled back', peer.endpoint_host, '1.2.3.4');
	eq('peer port rolled back', peer.endpoint_port, '51820');
	eq('peer pubkey rolled back', peer.public_key, KEY);

	// A pinned fixed server skips rotation entirely.
	global.MOCK_UCI.burrow.main.fixed_server = 'NL#2';
	eq('rotate skips a pinned server', rotate(cursor(), 'main').reason, 'fixed server configured');
	delete global.MOCK_UCI.burrow.main.fixed_server;
	unlink(RUN + '/burrow_rotate_main.lock');
}

// ── 8b. a multi-hop rotation picks its entry by the apply's rule: near the
//        router's time zone, and outside the exit's country ───────────────
{
	unlink(RUN + '/burrow_rotate_main.lock');
	let mdir = RUN + '/pvtest_multi_' + time();
	mkdir(mdir);
	let at = function(id, cc, city, lat, lon) {
		let s = SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY,
			hop_modes: [ 'multi' ], hop_port: 3100 });
		s.latitude = lat;
		s.longitude = lon;
		return s;
	};
	// Berlin and Prague, and six servers in New York.
	let fleet = [ at('DE#1', 'de-ber', 'Berlin', 52.52, 13.40), at('CZ#1', 'cz-prg', 'Prague', 50.08, 14.42) ];
	for (let i = 1; i <= 6; i++)
		push(fleet, at('US#' + i, 'us-nyc', 'New York', 40.71, -74.01));
	SV.write(SV.doc(fleet), mdir + '/burrow_servers_local.json');
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: mdir }, main: { '.type': 'instance', interface: 'burrow',
			provider: 'local', hop_mode: 'multi', enabled: '1' } },
		network: {
			burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow' },
			peer0: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY, endpoint_host: '1.2.3.4',
				endpoint_port: '51820', burrow_gateway: 'US#1', burrow_entry: 'CZ#1' }
		},
		system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
	};
	let uci = cursor();
	ensure_registration(uci, _instance.resolve(uci, 'main'));
	writefile(STATE + '/ifup-ok', '');
	let entries = {}, gateways = {}, bases = {};
	for (let i = 0; i < 12; i++) {
		unlink(RUN + '/burrow_rotate_main.lock');
		let r = rotate(cursor(), 'main');
		let p = global.MOCK_UCI.network.peer0;
		if (r.error || r.skipped) {
			entries['(' + (r.error || r.reason) + ')'] = true;
			continue;
		}
		entries[p.burrow_entry] = true;
		gateways[p.burrow_gateway] = true;
		bases[p.burrow_entry_basis] = true;
		ok(sprintf('a rotation never enters in its exit\'s country (%s through %s)', p.burrow_gateway, p.burrow_entry),
			p.burrow_entry != null && substr(p.burrow_entry, 0, 2) != substr(p.burrow_gateway, 0, 2) &&
			p.burrow_entry_country == lc(substr(p.burrow_entry, 0, 2)));
	}
	unlink(STATE + '/ifup-ok');
	// From Berlin the entry is Prague for a German exit, and Berlin or Prague
	// for any other; never New York, where most of the fleet is.
	ok('rotations enter near the router, never across the ocean', length(keys(entries)) > 0 &&
		length(filter(keys(entries), (k) => k != 'DE#1' && k != 'CZ#1')) == 0, sprintf('%J', entries));
	eq('and say so', keys(bases), [ 'near' ]);
	_registration.forget('main');
}

// ── 8c. a pinned entry server: it stays through rotations, which go on; one
//        that cannot be used fails the apply and the rotation like a pinned
//        exit that cannot, and the status says why ─────────────────────────
{
	unlink(RUN + '/burrow_rotate_main.lock');
	let mdir = RUN + '/pvtest_pin_' + time();
	mkdir(mdir);
	let at = function(id, cc, city) {
		return SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY,
			hop_modes: [ 'multi' ], hop_port: 3100 });
	};
	SV.write(SV.doc([ at('DE#1', 'de-ber', 'Berlin'), at('CZ#1', 'cz-prg', 'Prague'), at('NL#1', 'nl-ams', 'Amsterdam'),
		at('US#1', 'us-nyc', 'New York'), at('US#2', 'us-nyc', 'New York') ]), mdir + '/burrow_servers_local.json');
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals', cache_dir: mdir }, main: { '.type': 'instance', interface: 'burrow',
			provider: 'local', hop_mode: 'multi', enabled: '1', entry_fixed_server: 'US#2',
			rotation_enabled: '1', watchdog: '1' } },
		network: {
			burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow' },
			peer0: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY, endpoint_host: '1.2.3.4',
				endpoint_port: '51820', burrow_gateway: 'DE#1', burrow_entry: 'CZ#1' }
		},
		system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
	};
	let uci = cursor();
	ensure_registration(uci, _instance.resolve(uci, 'main'));
	let SVC = require('burrow.service');
	let settings = load_settings(uci, 'main');
	ok('a pinned entry does not stop the schedule', SVC.should_rotate(settings, 0, 100000, '00:00') === true &&
		SVC.next_rotation(settings, 0, 100000) != null);
	ok('nor the watchdog', SVC.should_recover(settings, 'degraded', 1, 0, 0, 100000) === true);
	writefile(STATE + '/ifup-ok', '');
	let entries = {}, gateways = {}, bases = {}, refused = 0;
	for (let i = 0; i < 8; i++) {
		unlink(RUN + '/burrow_rotate_main.lock');
		let r = rotate(cursor(), 'main');
		let p = global.MOCK_UCI.network.peer0;
		if (r.error || r.skipped) {
			refused++;
			continue;
		}
		entries[p.burrow_entry] = true;
		gateways[p.burrow_gateway] = true;
		bases[p.burrow_entry_basis] = true;
	}
	ok('rotations go on with the entry pinned: the exit moves, the entry stays', refused == 0 &&
		sprintf('%J', keys(entries)) == '[ "US#2" ]' && length(keys(gateways)) >= 2 && !gateways['US#2']);
	eq('and say it is pinned', keys(bases), [ 'pinned' ]);

	// The pinned entry gone from the list: rotation fails, the tunnel stays as
	// it is, and the status says why.
	let before = { ...global.MOCK_UCI.network.peer0 };
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'XX#9';
	unlink(RUN + '/burrow_rotate_main.lock');
	let r = rotate(cursor(), 'main');
	ok('a rotation with a pinned entry that is gone fails, saying so', r.error != null &&
		index(r.error, 'the pinned entry server XX#9 is not in the server list') >= 0);
	ok('and leaves the tunnel as it was', global.MOCK_UCI.network.peer0.burrow_gateway == before.burrow_gateway &&
		global.MOCK_UCI.network.peer0.burrow_entry == before.burrow_entry);
	let st = require('burrow.status').status(cursor(), 'main');
	ok('the status gives the pin and why it cannot be used', st.entry_pin && st.entry_pin.server == 'XX#9' &&
		index(st.entry_pin.unmet || '', 'not in the server list') >= 0);
	let ap = apply(cursor(), 'main');
	ok('so does an apply, the tunnel left as it was', ap.state == 'failure' &&
		index(ap.error || '', 'the pinned entry server XX#9 is not in the server list') >= 0 &&
		global.MOCK_UCI.network.peer0.burrow_gateway == before.burrow_gateway);
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'US#1';
	unlink(RUN + '/burrow_rotate_main.lock');
	r = rotate(cursor(), 'main');
	st = require('burrow.status').status(cursor(), 'main');
	ok('a pin that can be used again connects, and the reason goes', !r.error && st.entry == 'US#1' &&
		st.entry_pin.unmet == null);
	unlink(STATE + '/ifup-ok');
	_registration.forget('main');
}

// ── 8d. the entry mode decides, a rollback keeps the entry configured, the
//        pinned entry is no exit candidate, and both pins on one server are
//        refused by name ───────────────────────────────────────────────────
{
	let mdir = RUN + '/pvtest_mode_' + time();
	mkdir(mdir);
	let at = function(id, cc, city) {
		return SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY,
			hop_modes: [ 'multi' ], hop_port: 3100 });
	};
	SV.write(SV.doc([ at('DE#1', 'de-ber', 'Berlin'), at('US#1', 'us-nyc', 'New York'), at('US#2', 'us-nyc', 'New York') ]),
		mdir + '/burrow_servers_local.json');
	let setup = function(main, peer_entry) {
		global.MOCK_UCI = {
			burrow: { globals: { '.type': 'globals', cache_dir: mdir }, main: { '.type': 'instance', interface: 'burrow',
				provider: 'local', hop_mode: 'multi', enabled: '1', verify_timeout: '1', max_retries: '3', ...main } },
			network: {
				burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow' },
				peer0: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY, endpoint_host: '1.2.3.4',
					endpoint_port: '51820', burrow_gateway: 'DE#1' }
			},
			system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
		};
		if (peer_entry) {
			global.MOCK_UCI.network.peer0.burrow_entry = peer_entry;
			global.MOCK_UCI.network.peer0.burrow_entry_basis = 'chosen';
		}
		let uci = cursor();
		ensure_registration(uci, _instance.resolve(uci, 'main'));
		return uci;
	};

	// The mode, and what a configuration from before it means.
	let mode_of = (main) => load_settings(setup(main), 'main').entry_mode;
	eq('a configuration with a pin and no mode is a pinned entry', mode_of({ entry_fixed_server: 'US#1' }), 'server');
	eq('one with entry locations and no mode is chosen locations', mode_of({ entry_locations: [ 'us' ] }), 'locations');
	eq('one with neither is automatic', mode_of({}), 'auto');
	eq('an explicit mode wins over what is stored', mode_of({ entry_mode: 'auto', entry_fixed_server: 'US#1' }), 'auto');
	eq('and an unknown one is read as before', mode_of({ entry_mode: 'nearby', entry_locations: [ 'us' ] }), 'locations');

	writefile(STATE + '/ifup-ok', '');
	// Only the mode's own value is in effect: a pin kept for a switch back is
	// not the entry under Automatic, nor under chosen locations.
	let uci = setup({ entry_mode: 'auto', entry_fixed_server: 'US#2', entry_locations: [ 'us-nyc' ],
		locations: [ 'de' ] });
	let ap = apply(uci, 'main');
	let st = require('burrow.status').status(cursor(), 'main');
	ok('neither a stored pin nor stored locations decide the entry when the mode is Automatic',
		ap.state == 'success' && index([ 'near', 'anywhere' ], st.entry_detail.basis) >= 0);
	ok('and the status shows no pin', st.entry_pin == null);
	uci = setup({ entry_mode: 'locations', entry_locations: [ 'us-nyc' ], entry_fixed_server: 'DE#9', locations: [ 'de' ] });
	ap = apply(uci, 'main');
	st = require('burrow.status').status(cursor(), 'main');
	ok('nor when it is chosen locations, which are used', ap.state == 'success' && st.entry_detail.basis == 'chosen' &&
		substr(st.entry, 0, 2) == 'US');
	uci = setup({ entry_mode: 'server', locations: [ 'de' ] });
	ap = apply(uci, 'main');
	ok('a specific server with none pinned is refused, saying so', ap.state == 'failure' &&
		index(ap.error || '', 'no entry server is pinned') >= 0);

	// The pinned entry is no exit candidate: with one attempt allowed it is
	// never the one tried. The draw is seeded from the clock: each run gets
	// its own second, so twelve runs are twelve draws.
	let real_time = global.time, base = real_time();
	let fails_on_pin = 0, rot_fails = 0;
	for (let i = 0; i < 12; i++) {
		global.time = () => base + i;
		uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1', locations: [ 'us' ], max_retries: '1' });
		ap = apply(uci, 'main');
		if (ap.state != 'success' || ap.gateway != 'US#2')
			fails_on_pin++;
		setup({ entry_mode: 'server', entry_fixed_server: 'US#1', locations: [ 'us' ], max_retries: '1' });
		unlink(RUN + '/burrow_rotate_main.lock');
		let r = rotate(cursor(), 'main');
		if (r.error || r.skipped || global.MOCK_UCI.network.peer0.burrow_gateway != 'US#2')
			rot_fails++;
	}
	global.time = real_time;
	eq('the one attempt goes to the other exit, every time', fails_on_pin, 0);
	eq('and so does a rotation\'s', rot_fails, 0);

	// Both pins on one server: refused by name.
	uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1', fixed_server: 'US#1' });
	ap = apply(uci, 'main');
	ok('both pins on one server are refused by name', ap.state == 'failure' &&
		index(ap.error || '', 'the entry and the exit are the same server (US#1)') >= 0);

	// A rollback never puts up a peer that does not enter as configured: one
	// entered elsewhere than the pin, or one-hop. The last candidate, entered
	// through the pin, stays.
	writefile(STATE + '/wg-no-handshake', '');
	for (let before in [ 'US#2', null ]) {
		uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1', locations: [ 'de' ] }, before);
		ap = apply(uci, 'main');
		let p = global.MOCK_UCI.network.peer0;
		ok(sprintf('an apply does not roll back to a peer entered %s', before ? 'through ' + before : 'nowhere (one-hop)'),
			ap.state == 'failure' && ap.restored === false && p.burrow_entry == 'US#1' &&
			index(ap.error || '', 'so it was not restored') >= 0);
		unlink(RUN + '/burrow_rotate_main.lock');
		global.MOCK_UCI.network.peer0.burrow_entry = before;
		if (!before)
			delete global.MOCK_UCI.network.peer0.burrow_entry;
		global.MOCK_UCI.network.peer0.burrow_gateway = 'US#2';
		let r = rotate(cursor(), 'main');
		p = global.MOCK_UCI.network.peer0;
		ok(sprintf('nor does a rotation (%s)', before ? 'through ' + before : 'one-hop'),
			r.error != null && r.restored === false && p.burrow_entry == 'US#1');
	}
	// A previous peer that does enter as configured is still put back.
	uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1', locations: [ 'de' ] }, 'US#1');
	ap = apply(uci, 'main');
	ok('a previous peer through the pinned entry is restored as before', ap.state == 'failure' && ap.restored === true &&
		global.MOCK_UCI.network.peer0.burrow_gateway == 'DE#1');
	unlink(STATE + '/wg-no-handshake');
	unlink(STATE + '/ifup-ok');
	_registration.forget('main');
}

// ── 8e. entry_mode edges: a move that drops what the mode needs, an empty
//        chosen set, a failure before anything is written, and Standard ──
{
	let mdir = RUN + '/pvtest_edges_' + time();
	mkdir(mdir);
	let at = function(id, cc, city, aliases) {
		return SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY,
			hop_modes: [ 'standard', 'multi' ], hop_port: 3100, aliases: aliases });
	};
	let mlist = mdir + '/burrow_servers_local.json';
	let mdoc = SV.doc([ at('DE#1', 'de-ber', 'Berlin'), at('US#1', 'us-nyc', 'New York', [ 'old-us.example.net' ]),
		at('US#2', 'us-nyc', 'New York') ]);
	SV.write(mdoc, mlist);
	let setup = function(main, peer_entry) {
		global.MOCK_UCI = {
			burrow: { globals: { '.type': 'globals', cache_dir: mdir }, main: { '.type': 'instance', interface: 'burrow',
				provider: 'local', hop_mode: 'multi', enabled: '1', verify_timeout: '1', locations: [ 'de' ], ...main },
				local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
				local2: { '.type': 'account', provider: 'local', label: 'Other', n: '2' } },
			network: {
				burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow',
					burrow_country_code: 'de' },
				peer0: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY, endpoint_host: '1.2.3.4',
					endpoint_port: '51820', burrow_gateway: 'DE#1' }
			},
			firewall: {}, dhcp: {},
			system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
		};
		if (peer_entry)
			global.MOCK_UCI.network.peer0.burrow_entry = peer_entry;
		let uci = cursor();
		ensure_registration(uci, _instance.resolve(uci, 'main'));
		return uci;
	};
	let ACC = require('burrow.account'), ST = require('burrow.status');

	// A move that drops the value the active mode depends on sends the entry
	// back to Automatic, and the preview says so.
	let fw = _routing.activate_firewall, net = _routing.activate_network;
	_routing.activate_firewall = function() { return true; };
	_routing.activate_network = function() { return true; };
	let uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1', account: 'local1' });
	let pv = ACC.set_instance_account(uci, 'main', 'local2', { preview: true });
	ok('a move dropping the pinned entry of a specific-server entry says the entry goes back to Automatic',
		pv.plan && pv.plan.set.entry_mode == 'auto' && index(pv.plan.unset, 'entry_fixed_server') >= 0 &&
		length(filter(pv.plan.notes, (n) => index(n, 'the entry goes back to Automatic') >= 0)) == 1);
	let mv = ACC.set_instance_account(uci, 'main', 'local2', {});
	ok('and the moved instance is on Automatic, not on a specific server with none pinned', mv.ok === true &&
		global.MOCK_UCI.burrow.main.entry_mode == 'auto' && global.MOCK_UCI.burrow.main.entry_fixed_server == null);
	uci = setup({ entry_mode: 'locations', entry_locations: [ 'fr' ], account: 'local1' });
	mv = ACC.set_instance_account(uci, 'main', 'local2', {});
	ok('so does one that drops every chosen entry location', mv.ok === true &&
		global.MOCK_UCI.burrow.main.entry_mode == 'auto');
	uci = setup({ entry_mode: 'auto', entry_fixed_server: 'US#1', account: 'local1' });
	pv = ACC.set_instance_account(uci, 'main', 'local2', { preview: true });
	ok('a move dropping an inactive pin leaves the mode as it is', pv.plan && pv.plan.set.entry_mode == null);
	_routing.activate_firewall = fw;
	_routing.activate_network = net;

	writefile(STATE + '/ifup-ok', '');
	// Chosen locations with none chosen: refused, never anywhere. An empty
	// list without the mode is Automatic, as it always was.
	uci = setup({ entry_mode: 'locations' });
	let ap = apply(uci, 'main');
	ok('chosen locations with none chosen are refused, saying so', ap.state == 'failure' &&
		index(ap.error || '', 'the entry is set to chosen locations, but none is chosen') >= 0);
	uci = setup({});
	ap = apply(uci, 'main');
	ok('an empty list without the mode is Automatic', ap.state == 'success');

	// A provider that refuses the peer before anything is written: the old
	// peer stays up, the apply fails saying nothing changed, and the status
	// does not pass the old peer off as the configured entry.
	let provider = _instance.provider('local').provider, real_peer = provider.peer;
	for (let before in [ null, 'US#2' ]) {
		uci = setup({ entry_mode: before ? 'server' : 'auto', entry_fixed_server: 'US#1', locations: [ 'de', 'us' ] },
			before);
		let old = { ...global.MOCK_UCI.network.peer0 };
		provider.peer = function() { return { ok: false, error: { code: 'provider', message: 'no peer today' } }; };
		ap = apply(uci, 'main');
		unlink(RUN + '/burrow_rotate_main.lock');
		let r = rotate(cursor(), 'main');
		provider.peer = real_peer;
		let st = ST.status(cursor(), 'main');
		let what = before ? 'a pinned entry not written' : 'multihop not written';
		ok(sprintf('%s: the apply and the rotation fail, saying nothing changed', what), ap.state == 'failure' &&
			index(ap.error || '', 'nothing was changed') >= 0 && r.error != null && index(r.error, 'nothing was changed') >= 0);
		ok(sprintf('%s: the old peer is left as it was', what),
			sprintf('%J', global.MOCK_UCI.network.peer0) == sprintf('%J', old));
		if (before)
			ok('and the status says the pin is not in use yet', st.entry_pin && st.entry_pin.unmet == 'not_applied');
		else
			ok('and the status says multihop is not in use yet', st.entry_missing === true);
	}
	// Once the configured entry is written, the status says nothing of it.
	uci = setup({ entry_mode: 'server', entry_fixed_server: 'US#1' }, 'US#2');
	ap = apply(uci, 'main');
	let st = ST.status(cursor(), 'main');
	ok('once the pinned entry is up the status has nothing against it', ap.state == 'success' &&
		st.entry_pin.unmet == null && st.entry_missing !== true);

	// A pin by an older name of the server is in use once that server is the
	// entry: names are compared as the selection compares them.
	uci = setup({ entry_mode: 'server', entry_fixed_server: 'old-us.example.net' }, 'US#2');
	ap = apply(uci, 'main');
	st = ST.status(cursor(), 'main');
	ok('a pin by an alias, applied, is in use', ap.state == 'success' && st.entry == 'US#1' && st.entry_pin.unmet == null);
	// Without a readable list the name cannot be resolved: neither in use nor
	// not, but unchecked. A pin by the stamped id itself needs no list.
	rename(mlist, mlist + '.away');
	st = ST.status(cursor(), 'main');
	ok('without the server list an alias pin is unchecked, not called unapplied', st.entry_pin.unmet == 'unchecked');
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'US#1';
	st = ST.status(cursor(), 'main');
	ok('while a pin by the stamped id is in use without any list', st.entry_pin.unmet == null);
	global.MOCK_UCI.network.peer0.burrow_entry = 'US#2';
	st = ST.status(cursor(), 'main');
	ok('another entry is unchecked too: the pin could be its older name', st.entry_pin.unmet == 'unchecked');
	delete global.MOCK_UCI.network.peer0.burrow_entry;
	st = ST.status(cursor(), 'main');
	ok('while a one-hop peer is not the pinned entry, list or not', st.entry_pin.unmet == 'not_applied');
	rename(mlist + '.away', mlist);
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'old-us.example.net';
	st = ST.status(cursor(), 'main');
	ok('an alias pin of another server than the entry is not in use', st.entry_pin.unmet == 'not_applied');
	// The other way round: the pin by the current id, the peer stamped by an
	// older one the server still answers to.
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'US#1';
	global.MOCK_UCI.network.peer0.burrow_entry = 'old-us.example.net';
	st = ST.status(cursor(), 'main');
	ok('a peer stamped by an older name of the pinned server is in use', st.entry_pin.unmet == null);
	// A list every reader slot of which is taken: the status does not queue
	// for it, it says the pin is unchecked at once.
	global.MOCK_UCI.burrow.main.entry_fixed_server = 'old-us.example.net';
	global.MOCK_UCI.network.peer0.burrow_entry = 'US#2';
	let FILE = require('burrow.cachefile'), held = [];
	for (let i = 0; i < FILE.READER_SLOTS; i++)
		push(held, FILE.take_reader_slot(0));
	let t0 = time();
	st = ST.status(cursor(), 'main');
	let waited = time() - t0;
	for (let token in held)
		_cmn.release_owned_lock(token);
	ok('with every reader slot taken the status says unchecked, without waiting',
		length(filter(held, (h) => h != null)) == FILE.READER_SLOTS && st.entry_pin.unmet == 'unchecked' && waited <= 1);
	// No peer at all: the pin is not in use, for want of a connection.
	delete global.MOCK_UCI.network.peer0;
	st = ST.status(cursor(), 'main');
	ok('with no peer the pin is not in use, saying so', st.entry_pin.unmet == 'no_peer' && st.entry_missing !== true);

	// The current exit is the only one, and the live peer does not enter as
	// configured: a rotation rebuilds that exit through the entry.
	for (let pinned in [ true, false ]) {
		uci = setup({ entry_mode: pinned ? 'server' : 'auto', entry_fixed_server: 'US#1' });
		provider.peer = function() { return { ok: false, error: { code: 'provider', message: 'no peer today' } }; };
		ap = apply(uci, 'main');
		provider.peer = real_peer;
		unlink(RUN + '/burrow_rotate_main.lock');
		let r = rotate(cursor(), 'main');
		st = ST.status(cursor(), 'main');
		let what = pinned ? 'pinned entry' : 'multihop';
		ok(sprintf('%s not applied, the sole exit current: a rotation applies it there', what),
			ap.state == 'failure' && r.ok === true && st.gateway == 'DE#1' && (pinned ? st.entry == 'US#1' : st.entry != null) &&
			(!pinned || st.entry_pin.unmet == null) && st.entry_missing !== true);
		unlink(RUN + '/burrow_rotate_main.lock');
		r = rotate(cursor(), 'main');
		ok(sprintf('%s applied: the current exit is no candidate again', what), r.skipped === true);
	}

	// Standard: a stored specific-server pin gives no entry.
	uci = setup({ hop_mode: 'standard', entry_mode: 'server', entry_fixed_server: 'US#1' });
	ap = apply(uci, 'main');
	st = ST.status(cursor(), 'main');
	ok('Standard with a stored server-mode pin connects one-hop, with no entry', ap.state == 'success' &&
		st.entry == null && global.MOCK_UCI.network.peer0.burrow_entry == null && st.entry_pin == null &&
		st.entry_missing !== true);
	unlink(STATE + '/ifup-ok');
	_registration.forget('main');
}

// ── 8f. exit_mode: a pinned exit is a mode, as the entry's is ───────────
{
	let xdir = RUN + '/pvtest_exitmode_' + time();
	mkdir(xdir);
	let at = function(id, cc, city) {
		return SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY,
			hop_modes: [ 'standard', 'multi' ], hop_port: 3100 });
	};
	SV.write(SV.doc([ at('DE#1', 'de-ber', 'Berlin'), at('US#1', 'us-nyc', 'New York') ]),
		xdir + '/burrow_servers_local.json');
	let setup = function(main) {
		global.MOCK_UCI = {
			burrow: { globals: { '.type': 'globals', cache_dir: xdir }, main: { '.type': 'instance', interface: 'burrow',
				provider: 'local', hop_mode: 'standard', enabled: '1', verify_timeout: '1', locations: [ 'de' ],
				rotation_enabled: '1', watchdog: '1', ...main },
				local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
				local2: { '.type': 'account', provider: 'local', label: 'Other', n: '2' } },
			network: {
				burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY, vpn_type: 'burrow',
					burrow_country_code: 'de' },
				peer0: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY, endpoint_host: '1.2.3.4',
					endpoint_port: '51820', burrow_gateway: 'DE#1' }
			},
			firewall: {}, dhcp: {},
			system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
		};
		let uci = cursor();
		ensure_registration(uci, _instance.resolve(uci, 'main'));
		return uci;
	};
	let SVC = require('burrow.service'), ST = require('burrow.status'), ACC = require('burrow.account');

	// What a stored configuration means.
	let s = load_settings(setup({ fixed_server: 'US#1' }), 'main');
	ok('a pin and no mode is a specific server, as before', s.exit_mode == 'server' && s.fixed_server == 'US#1');
	s = load_settings(setup({}), 'main');
	ok('no pin and no mode is chosen locations', s.exit_mode == 'locations' && s.fixed_server == '');
	s = load_settings(setup({ exit_mode: 'locations', fixed_server: 'US#1' }), 'main');
	ok('with chosen locations a stored pin is not in effect', s.exit_mode == 'locations' && s.fixed_server == '');
	s = load_settings(setup({ exit_mode: 'server', fixed_server: 'US#1' }), 'main');
	ok('and with a specific server it is', s.exit_mode == 'server' && s.fixed_server == 'US#1');
	s = load_settings(setup({ exit_mode: 'bogus', fixed_server: 'US#1' }), 'main');
	ok('an unknown mode is read as before', s.exit_mode == 'server' && s.fixed_server == 'US#1');

	writefile(STATE + '/ifup-ok', '');
	// Chosen locations with a stored pin: the locations decide, rotation and
	// the watchdog run.
	let uci = setup({ exit_mode: 'locations', fixed_server: 'US#1' });
	let ap = apply(uci, 'main');
	let st = ST.status(cursor(), 'main');
	ok('an apply on chosen locations connects in them, not to the stored pin', ap.state == 'success' &&
		ap.gateway == 'DE#1' && st.fixed === false && st.exit_mode == 'locations');
	s = load_settings(cursor(), 'main');
	ok('rotation runs on chosen locations whatever pin is stored', SVC.should_rotate(s, 0, time(), '00:00') === true &&
		SVC.next_rotation(s, 0, time()) != null);
	ok('and so does the watchdog', SVC.should_recover(s, 'disconnected', time() - 3600, 0, 0, time()) === true);
	ok('the stored pin is kept', global.MOCK_UCI.burrow.main.fixed_server == 'US#1');
	global.MOCK_UCI.burrow.main.locations = [ 'de', 'us' ];
	unlink(RUN + '/burrow_rotate_main.lock');
	let rr = rotate(cursor(), 'main');
	ok('and a rotation runs, not skipped for a pin that is not in effect', rr.skipped !== true && rr.ok === true);

	// A specific server: connects to the pin, rotation stops.
	uci = setup({ exit_mode: 'server', fixed_server: 'US#1' });
	ap = apply(uci, 'main');
	st = ST.status(cursor(), 'main');
	s = load_settings(cursor(), 'main');
	ok('a specific server connects to the pin', ap.state == 'success' && ap.gateway == 'US#1' && st.fixed === true);
	ok('and stops rotation and the watchdog', SVC.should_rotate(s, 0, time(), '00:00') === false &&
		SVC.next_rotation(s, 0, time()) == null &&
		SVC.should_recover(s, 'disconnected', time() - 3600, 0, 0, time()) === false);
	unlink(RUN + '/burrow_rotate_main.lock');
	ok('a rotation is skipped', rotate(cursor(), 'main').skipped === true);

	// A specific server with no pin: refused, never a server of the locations.
	uci = setup({ exit_mode: 'server' });
	ap = apply(uci, 'main');
	ok('a specific server with none pinned is refused, saying so', ap.state == 'failure' &&
		index(ap.error || '', 'the exit is set to a specific server, but no server is pinned') >= 0);
	s = load_settings(cursor(), 'main');
	ok('and does not rotate either', SVC.should_rotate(s, 0, time(), '00:00') === false &&
		SVC.next_rotation(s, 0, time()) == null);
	ok('nor does the watchdog recover it', SVC.should_recover(s, 'disconnected', time() - 3600, 0, 0, time()) === false);
	ok('the status calls it a pinned exit, rotation off', ST.status(cursor(), 'main').fixed === true);
	unlink(STATE + '/ifup-ok');

	// A move that drops the pin of a specific server sends the exit back to
	// its locations; one that drops a pin not in effect leaves the mode.
	let fw = _routing.activate_firewall, net = _routing.activate_network;
	_routing.activate_firewall = function() { return true; };
	_routing.activate_network = function() { return true; };
	for (let mode in [ null, 'server' ]) {
		uci = setup(mode ? { exit_mode: mode, fixed_server: 'US#1', account: 'local1' }
			: { fixed_server: 'US#1', account: 'local1' });
		let pv = ACC.set_instance_account(uci, 'main', 'local2', { preview: true });
		ok(sprintf('a move dropping the pin of a specific server (%s) says the exit goes back to locations',
			mode || 'no mode'), pv.plan && pv.plan.set.exit_mode == 'locations' &&
			length(filter(pv.plan.notes, (n) => index(n, 'the exit goes back to chosen locations') >= 0)) == 1);
	}
	uci = setup({ exit_mode: 'locations', fixed_server: 'US#1', account: 'local1' });
	let pv = ACC.set_instance_account(uci, 'main', 'local2', { preview: true });
	ok('a move dropping a pin not in effect leaves the mode', pv.plan && pv.plan.set.exit_mode == null &&
		index(pv.plan.unset, 'fixed_server') >= 0);
	_routing.activate_firewall = fw;
	_routing.activate_network = net;
	_registration.forget('main');
}

// ── 8g. the MTU a provider's service expects stays through a rotation ────
// A rotation resolves the instance's settings as an apply does, so the peer
// it writes carries the MTU the provider declared (capabilities.mtu), or the
// instance's own: the option is the same after the rotation as before it.
{
	unlink(RUN + '/burrow_rotate_main.lock');
	unlink(_registration.STORE);
	let hdir = RUN + '/pvtest_hint_' + time();
	mkdir(hdir);
	let at = function(id, cc, city) {
		return SV.server(id, { country: substr(cc, 0, 2), city: city, city_code: cc, key: KEY });
	};
	SV.write(SV.doc([ at('DE#1', 'de-ber', 'Berlin'), at('US#1', 'us-nyc', 'New York'), at('US#2', 'us-nyc', 'New York') ],
		'fakemtu'), hdir + '/burrow_servers_fakemtu.json');
	// The fake provider's API (the curl stub): a session, and the device the
	// apply registers.
	const API = loadfile(HERE + '/fixtures/fake_api.uc')();
	mkdir(RUN + '/curl-responses');
	writefile(RUN + '/curl-responses/session', '200\n' +
		sprintf('%J', { session: 'S-1-Hx8Ke2Lr5Mv7Pq3Wt9', expires_in: 30 * 86400 }) + '\n');
	writefile(RUN + '/curl-responses/devices', '201\n' + sprintf('%J', { id: 'dev1', name: 'burrow main',
		created: time() - 60, ipv4: '10.99.1.5/32', ipv6: 'fd99::1:5/128' }) + '\n');
	unlink(STATE + '/accounts/fakemtu1.json');
	let setup = function(mtu) {
		global.MOCK_UCI = {
			burrow: { globals: { '.type': 'globals', cache_dir: hdir }, main: { '.type': 'instance', interface: 'burrow',
				provider: 'fakemtu', enabled: '1', verify_timeout: '1', locations: [ 'us' ],
				...(mtu ? { mtu: mtu } : {}) } },
			network: {}, firewall: {}, dhcp: {},
			system: { cfg01: { '.type': 'system', '.anonymous': true, zonename: 'Europe/Berlin' } }
		};
		let uci = cursor();
		let res = _instance.resolve(uci, 'main');
		let lr = _instance.call(res.provider, 'login', { uci: uci, scope: res.s.scope }, [ { token: API.GOOD_TOKEN } ]);
		ok(sprintf('signed in to the provider with the hint (instance MTU %s)', mtu || 'unset'),
			res.ok === true && lr.ok === true, sprintf('%J / %J', res.ok ? res.s.mtu : res.error, lr));
		return uci;
	};
	let mtu_of = function() { return global.MOCK_UCI.network.burrow.mtu; };
	writefile(STATE + '/ifup-ok', '');

	// Without an MTU of its own: the provider's, before and after.
	let uci = setup();
	let ap = apply(uci, 'main');
	ok('an apply writes the MTU the provider expects', ap.state == 'success' && mtu_of() == '1320',
		sprintf('%J / %J', ap, global.MOCK_UCI.network.burrow));
	unlink(RUN + '/burrow_rotate_main.lock');
	let r = rotate(cursor(), 'main');
	ok('a rotation moves the tunnel', r.ok === true && r.server != ap.gateway, sprintf('%J', r));
	eq('and keeps the MTU the provider expects', mtu_of(), '1320');
	unlink(RUN + '/burrow_rotate_main.lock');
	r = rotate(cursor(), 'main');
	ok('a second rotation keeps it too', r.ok === true && mtu_of() == '1320', sprintf('%J / %J', r, mtu_of()));

	// With an MTU of its own: that one, before and after.
	uci = setup('1400');
	ap = apply(uci, 'main');
	ok('an apply writes an MTU of the instance\'s own', ap.state == 'success' && mtu_of() == '1400',
		sprintf('%J / %J', ap, global.MOCK_UCI.network.burrow));
	unlink(RUN + '/burrow_rotate_main.lock');
	r = rotate(cursor(), 'main');
	ok('a rotation keeps an MTU of the instance\'s own', r.ok === true && mtu_of() == '1400', sprintf('%J', r));

	// ── the automatic MTU: an empty option follows the WAN ───────────────
	// `wan` is what the WAN's MTU reads as, null when it cannot be read.
	let wan = 1460, reads = 0, real_read = _routing.wan_l3_mtu;
	_routing.wan_l3_mtu = function(u) { reads++; return wan; };
	let hint = function(v) { global.FAKE_MTU = v; require('burrow.provider').reset(); };
	let connect = function() { return apply(cursor(), 'main').state; };
	let turn = function() {
		unlink(RUN + '/burrow_rotate_main.lock');
		return rotate(cursor(), 'main');
	};
	let own = function(v) {
		let u = cursor();
		if (v == null)
			u.delete('burrow', 'main', 'mtu');
		else
			u.set('burrow', 'main', 'mtu', v);
		u.commit('burrow');
	};
	hint(null);
	setup();
	for (let c in [ [ 1460, '1380' ], [ 1500, '1420' ], [ 1492, '1412' ], [ 1000, '1280' ] ]) {
		wan = c[0];
		eq(sprintf('automatic: WAN %d, on an apply', wan), [ connect(), mtu_of() ], [ 'success', c[1] ]);
	}
	eq('automatic: the instance\'s own option is never written', global.MOCK_UCI.burrow.main.mtu, null);
	wan = 1460;
	eq('automatic: and on a rotation', [ turn().ok, mtu_of() ], [ true, '1380' ]);
	eq('automatic: nor by that', global.MOCK_UCI.burrow.main.mtu, null);

	// The WAN cannot be read: what the last reading gives stands.
	wan = null;
	eq('automatic: WAN unknown, an apply keeps it', [ connect(), mtu_of() ], [ 'success', '1380' ]);
	eq('automatic: WAN unknown, a rotation keeps it', [ turn().ok, mtu_of() ], [ true, '1380' ]);
	own('1500');
	eq('automatic: a value of the user\'s wins', [ connect(), mtu_of() ], [ 'success', '1500' ]);
	own(null);
	eq('automatic: cleared while the WAN is unknown, the automatic one is back, not the user\'s',
		[ connect(), mtu_of() ], [ 'success', '1380' ]);
	hint(1320);
	eq('automatic: WAN unknown, what the provider expects still bounds it', [ connect(), mtu_of() ], [ 'success', '1320' ]);
	wan = 1380;
	eq('automatic: a WAN that needs less than the provider expects', [ connect(), mtu_of() ], [ 'success', '1300' ]);
	hint(null);

	// Never read before: as it was without an automatic one.
	wan = null;
	setup('1400');
	connect();
	own(null);
	eq('automatic: cleared with the WAN never read, no value of the user\'s stays', [ connect(), mtu_of() ], [ 'success', null ]);
	wan = 1460;
	eq('automatic: and the next rotation sets it', [ turn().ok, mtu_of() ], [ true, '1380' ]);

	// A user's value needs no reading; an attempt with several candidates one.
	reads = 0;
	own('1400');
	connect();
	eq('automatic: a value of the user\'s needs no look at the WAN', reads, 0);
	own(null);
	connect();

	// Nobody answers: the previous connection is put back, its MTU with it.
	wan = 1492;
	reads = 0;
	unlink(STATE + '/ifup-ok');
	let peer_of = () => { let u = cursor(); return u.get('network', require('burrow.tunnel').section(u, 'burrow'), 'burrow_gateway'); };
	let gw = peer_of();
	let failed = apply(cursor(), 'main');
	eq('automatic: a failed apply puts the MTU back with the peer', [ failed.state, failed.restored, peer_of() == gw, mtu_of() ],
		[ 'failure', true, true, '1380' ]);
	eq('automatic: the WAN is read once for all its candidates', reads, 1);
	// What was read stays read: the WAN had 1492 last, and that is what the
	// next connect goes by when it cannot ask.
	{
		let stamp = () => cursor().get('network', 'burrow', _routing.WAN_MTU_STAMP);
		eq('automatic: a failed apply keeps the WAN MTU it read', stamp(), '1492');
		wan = null;
		writefile(STATE + '/ifup-ok', '');
		eq('automatic: with the WAN unknown after it, the last reading counts, not the MTU put back',
			[ connect(), mtu_of(), stamp() ], [ 'success', '1412', '1492' ]);
		wan = 1460;
		eq('automatic: and a reading replaces it', [ connect(), mtu_of(), stamp() ], [ 'success', '1380', '1460' ]);
		unlink(STATE + '/ifup-ok');
		wan = 1492;
		gw = peer_of();
	}
	failed = turn();
	eq('automatic: and so does a failed rotation', [ failed.restored, peer_of() == gw, mtu_of() ], [ true, true, '1380' ]);
	own('1300');
	apply(cursor(), 'main');
	eq('automatic: also from a value of the user\'s', mtu_of(), '1380');
	{
		let u = cursor();
		u.delete('network', 'burrow', 'mtu');
		u.commit('network');
	}
	apply(cursor(), 'main');
	eq('automatic: a connection made without one is put back without', mtu_of(), null);
	writefile(STATE + '/ifup-ok', '');
	_routing.wan_l3_mtu = real_read;
	hint(1320);
	delete global.FAKE_MTU;
	require('burrow.provider').reset();

	unlink(STATE + '/ifup-ok');
	unlink(RUN + '/curl-responses/session');
	unlink(RUN + '/curl-responses/devices');
	rmdir(RUN + '/curl-responses');
	unlink(hdir + '/burrow_servers_fakemtu.json');
	rmdir(hdir);
	unlink(_registration.STORE);
	unlink(STATE + '/accounts/fakemtu1.json');
}

// ── 9. routing detection: none vs manual vs steered vs auto ──────────────
{
	let mks = function(over) {
		let base = { interface: 'burrow', routing_table: '', auto_routing: false,
			killswitch: false, ipv6_mode: 'block', vpn_dns: 'off' };
		for (let k in over)
			base[k] = over[k];
		return base;
	};
	let mknet = function() {
		return {
			burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY },
			peer: { '.type': 'wireguard_burrow', interface: 'burrow',
				endpoint_host: '138.199.7.129' }
		};
	};
	let mkfw = function() {
		return {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] }
		};
	};

	// A bare custom routing table is NOT manual on its own — only user routes
	// or rules make it manual, so the table can be used for steered mode.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	let uci = cursor();
	eq('routing: bare table is not manual', detect_routing(uci, mks({ routing_table: '101' }), false).mode, 'none');

	// A user route living in the instance's table (not referencing the iface)
	// still forces manual — that is a real hand-built policy scheme.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	global.MOCK_UCI.network.tblroute = { '.type': 'route', interface: 'lan', target: '10.0.0.0/8', table: '101' };
	uci = cursor();
	eq('routing: route in the table forces manual', detect_routing(uci, mks({ routing_table: '101' }), false).mode, 'manual');

	// A user route referencing the interface means manual mode, and enforce()
	// must not change a single byte even with every toggle on.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	global.MOCK_UCI.network.myroute = { '.type': 'route', interface: 'burrow', target: '0.0.0.0/0' };
	uci = cursor();
	eq('routing: manual via user route', detect_routing(uci, mks({ auto_routing: true }), false).mode, 'manual');
	let before = sprintf('%J', global.MOCK_UCI);
	let res = enforce_routing(uci, mks({ auto_routing: true, killswitch: true, vpn_dns: 'standard' }));
	eq('routing: manual scheme untouched', sprintf('%J', global.MOCK_UCI), before);
	eq('routing: manual reports no changes', res.changed_network || res.changed_firewall, false);

	// Fresh install with automatic routing: zone, forwarding, default route,
	// kill switch and IPv6 block appear; everything stamped.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	uci = cursor();
	let pristine = sprintf('%J', global.MOCK_UCI);
	res = enforce_routing(uci, mks({ auto_routing: true, killswitch: true }));
	ok('routing: auto changed firewall', res.changed_firewall);
	ok('routing: auto changed network', res.changed_network);
	let det = detect_routing(uci, mks({ auto_routing: true }), false);
	eq('routing: auto mode', det.mode, 'auto');
	eq('routing: zone created', det.zone, 'burrow');
	ok('routing: zone is stamped', det.zone_managed);
	ok('routing: default route set', det.route_allowed_ips);
	ok('routing: kill switch installed', det.killswitch);
	ok('routing: ipv6 block installed', det.ipv6_block);

	// Idempotent: a second run changes nothing.
	res = enforce_routing(uci, mks({ auto_routing: true, killswitch: true }));
	eq('routing: idempotent', res.changed_network || res.changed_firewall, false);

	// Turning a single toggle off removes exactly that object.
	res = enforce_routing(uci, mks({ auto_routing: true, killswitch: false }));
	ok('routing: kill switch removed', !detect_routing(uci, mks({ auto_routing: true }), false).killswitch);
	ok('routing: ipv6 block survives the ks toggle', detect_routing(uci, mks({ auto_routing: true }), false).ipv6_block);
	res = enforce_routing(uci, mks({ auto_routing: true, ipv6_mode: 'off' }));
	ok('routing: ipv6 block removed', !detect_routing(uci, mks({ auto_routing: true }), false).ipv6_block);
	res = enforce_routing(uci, mks({ auto_routing: true }));

	// Turning automatic mode off restores the pristine configuration.
	res = enforce_routing(uci, mks({ auto_routing: false }));
	eq('routing: off restores pristine config', sprintf('%J', global.MOCK_UCI), pristine);

	// DNS override: a variant pushes the resolvers its provider declares
	// (resolved by burrow.instance into s.dns_servers), the stamp records
	// those addresses, 'off' removes the override.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	uci = cursor();
	let local_caps = require('burrow.provider').load('local').provider.capabilities;
	let std_dns = _instance.dns_addresses(local_caps, 'standard', null);
	enforce_routing(uci, mks({ auto_routing: true, vpn_dns: 'standard', dns_servers: std_dns }));
	eq('dns: standard pair applied', global.MOCK_UCI.network.burrow.dns, [ '10.64.0.1', 'fd64::1' ]);
	eq('dns: stamp records the addresses', global.MOCK_UCI.network.burrow.burrow_managed_dns, '10.64.0.1 fd64::1');
	enforce_routing(uci, mks({ auto_routing: true, vpn_dns: 'off' }));
	eq('dns: off removes the override', global.MOCK_UCI.network.burrow.dns, null);
	eq('dns: off clears the stamp', global.MOCK_UCI.network.burrow.burrow_managed_dns, null);

	// A disabled instance releases all managed objects.
	global.MOCK_UCI = { network: mknet(), firewall: mkfw() };
	uci = cursor();
	pristine = sprintf('%J', global.MOCK_UCI);
	enforce_routing(uci, mks({ auto_routing: true, killswitch: true }));
	res = enforce_routing(uci, mks({ auto_routing: true, killswitch: true, enabled: false }));
	eq('routing: disabled releases everything', sprintf('%J', global.MOCK_UCI), pristine);
}

// ── 10. source-network steering: lookup/prohibit rules, reconciliation,
//        teardown. Numeric table '101' needs no rt_tables registration ─────
{
	let ssteer = function(over) {
		let base = { interface: 'pv_media', routing_table: '101', auto_routing: false,
			killswitch: false, ipv6_mode: 'block', vpn_dns: 'off', source_networks: [ 'media' ] };
		for (let k in over)
			base[k] = over[k];
		return base;
	};
	let mkall = function() {
		return { network: {
			pv_media: { '.type': 'interface', proto: 'wireguard', private_key: KEY },
			peer_m: { '.type': 'wireguard_pv_media', interface: 'pv_media', endpoint_host: '138.199.7.129' },
			media: { '.type': 'interface', proto: 'static', ipaddr: '10.9.1.1', netmask: '255.255.255.0' },
			guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24' }
		}, firewall: {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
			zmedia: { '.type': 'zone', name: 'media', network: [ 'media' ] }
		} };
	};

	global.MOCK_UCI = mkall();
	let uci = cursor();
	let pris = sprintf('%J', global.MOCK_UCI);

	let res = enforce_routing(uci, ssteer({}));
	ok('steer: changed network', res.changed_network);
	ok('steer: changed firewall', res.changed_firewall);
	let det = detect_routing(uci, ssteer({}), false);
	eq('steer: mode', det.mode, 'steered');
	eq('steer: zone named after iface', det.zone, 'pv_media');
	ok('steer: default route into table', det.route_allowed_ips);
	ok('steer: v6 block on by default', det.ipv6_block);
	ok('steer: no kill switch by default', !det.killswitch);
	ok('steer: networks listed', index(det.networks, 'media') >= 0 && index(det.networks, 'pv_media') < 0);

	let lookup = null;
	for (let k in global.MOCK_UCI.network) {
		let sec = global.MOCK_UCI.network[k];
		if (sec['.type'] == 'rule' && sec['in'] == 'media' && sec.burrow_managed == '1' && sec.lookup)
			lookup = sec;
	}
	ok('steer: media lookup rule targets the table', lookup != null && lookup.lookup == '101');

	// Local subnets get stamped bypass routes in the instance table.
	let localr = 0;
	for (let k in global.MOCK_UCI.network) {
		let sec = global.MOCK_UCI.network[k];
		if (sec['.type'] == 'route' && sec.burrow_role == 'steer_local' && sec.table == '101')
			localr++;
	}
	eq('steer: local bypass routes created', localr, 2);

	// Reconciliation: switch the steering to another network, kill switch on.
	res = enforce_routing(uci, ssteer({ source_networks: [ 'guest' ], killswitch: true }));
	let media_rules = 0, guest_rules = 0;
	for (let k in global.MOCK_UCI.network) {
		let sec = global.MOCK_UCI.network[k];
		if ((sec['.type'] == 'rule' || sec['.type'] == 'rule6') && sec.burrow_managed == '1') {
			if (sec['in'] == 'media') media_rules++;
			if (sec['in'] == 'guest') guest_rules++;
		}
	}
	eq('steer: old network rules removed', media_rules, 0);
	eq('steer: new network gets lookup+ks+v6', guest_rules, 3);
	ok('steer: kill switch appears', detect_routing(uci, ssteer({ source_networks: [ 'guest' ] }), false).killswitch);

	// A user route inside the instance's table is a companion, not a manual
	// scheme — steering stays; a route referencing the interface forces manual.
	global.MOCK_UCI.network.companion = { '.type': 'route', interface: 'lan',
		target: '10.0.0.0/24', table: '101' };
	eq('steer: companion route in table keeps steering',
		detect_routing(uci, ssteer({ source_networks: [ 'guest' ] }), false).mode, 'steered');
	global.MOCK_UCI.network.takeover = { '.type': 'route', interface: 'pv_media', target: '0.0.0.0/0' };
	eq('steer: interface route forces manual',
		detect_routing(uci, ssteer({ source_networks: [ 'guest' ] }), false).mode, 'manual');
	delete global.MOCK_UCI.network.companion;
	delete global.MOCK_UCI.network.takeover;

	// A missing routing table disables steering with a note, creating nothing.
	global.MOCK_UCI = { network: { pv_media: { '.type': 'interface', proto: 'wireguard' } }, firewall: {} };
	uci = cursor();
	let before = sprintf('%J', global.MOCK_UCI);
	res = enforce_routing(uci, ssteer({ routing_table: '' }));
	eq('steer: no table -> untouched', sprintf('%J', global.MOCK_UCI), before);
	ok('steer: no table -> note', length(res.notes) > 0);

	// Teardown restores the pristine configuration.
	global.MOCK_UCI = mkall();
	uci = cursor();
	pris = sprintf('%J', global.MOCK_UCI);
	enforce_routing(uci, ssteer({ killswitch: true }));
	enforce_routing(uci, ssteer({ source_networks: [] }));
	eq('steer: teardown restores pristine config', sprintf('%J', global.MOCK_UCI), pris);
}

// ── 11. MTU recommendation (pure) + wireguard interfaces are never
//        steerable nor counted as WAN candidates ───────────────────────────
{
	eq('mtu 1500 -> 1420 (vendor default)', recommend_mtu(1500), 1420);
	eq('mtu 1492 PPPoE -> 1412', recommend_mtu(1492), 1412);
	eq('mtu 1428 LTE -> 1348', recommend_mtu(1428), 1348);
	eq('mtu clamps up to the 1280 IPv6 floor', recommend_mtu(1350), 1280);
	eq('mtu clamps down to the 1420 ceiling', recommend_mtu(1600), 1420);
	eq('mtu null when WAN unknown', recommend_mtu(null), null);
	eq('mtu null on zero/garbage', recommend_mtu(0), null);
	// With what the provider's service expects: the lower of the two, which
	// may be above 1420, never below the floor.
	for (let c in [ [ 1500, 1320, 1320 ], [ 1380, 1320, 1300 ], [ 1500, 1500, 1420 ], [ 1600, 1500, 1500 ],
		[ 1600, 1320, 1320 ], [ 1300, 1320, 1280 ], [ 1300, 1500, 1280 ], [ 1400, 1500, 1320 ], [ null, 1320, null ] ])
		eq(sprintf('mtu: WAN %J, the provider expects %d', c[0], c[1]), recommend_mtu(c[0], c[1]), c[2]);

	// With a wireguard interface present, runtime detection must not blow up
	// and must not offer the tunnel as a steerable network. (The WAN-MTU
	// probe itself needs a live ubus, so off-device it reports null.)
	global.MOCK_UCI = { network: {
		burrow: { '.type': 'interface', proto: 'wireguard', private_key: KEY },
		lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24' }
	}, firewall: {
		zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan', 'burrow' ] }
	} };
	let uci = cursor();
	let det = detect_routing(uci, { interface: 'burrow', routing_table: '',
		auto_routing: false, killswitch: false, ipv6_mode: 'block', vpn_dns: 'off' }, true);
	eq('mtu: wireguard iface not steerable', index(det.networks, 'burrow') >= 0, false);
	ok('mtu: runtime detection survives off-device', det.mode == 'none');
	eq('mtu: no WAN MTU off-device', det.wan_mtu, null);
	eq('mtu: no recommendation without WAN MTU', det.recommended_mtu, null);
}

unlink(cpath);
rmdir(cdir);
unlink(_registration.STORE);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ROTATE/APPLY/ROUTING TESTS PASSED');
exit(fails ? 1 : 0);
