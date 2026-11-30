#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The NordVPN provider driven by the core, as it runs on a router: the
// production context (burrow.ctx, curl through the suite's stub answering as
// the NordVPN API), sign-in, the core's cache refresh, apply in each hop
// mode, rotation within a mode, renewal, a revoked token, sign-out and
// teardown of one instance. Nothing here is Nord-specific code in the core —
// that is the point: what Nord's own package did (its hop modes, its DNS
// presets, its assigned key, rotation within a mode) is reached through the
// provider alone. Multiple instances, steering and the kill switch are the
// core's too, but this file does not exercise them: the core's own tests do.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, stat } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/fixtures/nord_world.uc')();
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const CMN = require('burrow.common');
const RT = require('burrow.routing');
const ROT = require('burrow.rotate');
const UL = require('burrow.underlay');

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';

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

// The NordVPN API as the curl stub answers it: one file per URL fragment,
// the status on the first line and the body after it, ending in a newline
// (curl's -w puts one before the status).
function api(credentials_status) {
	mkdir(RESPONSES);
	writefile(RESPONSES + '/credentials', credentials_status + '\n' + sprintf('%J', (credentials_status == 200)
		? { username: W.SERVICE_USER, password: W.SERVICE_PASSWORD, nordlynx_private_key: W.PRIVATE_KEY }
		: { errors: { message: 'Unauthorized' } }) + '\n');
	writefile(RESPONSES + '/servers', '200\n' + sprintf('%J', W.sample()) + '\n');
}

function config(extra) {
	let main = { '.type': 'instance', provider: 'nord', interface: 'burrow', enabled: '1', hop_mode: 'single',
		country_code: 'ee', auto_routing: '1', vpn_dns: 'threat' };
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

writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
let real_dump = RT.netifd_dump;
RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };

// ── sign-in through the core: the token is kept root-only, and only there ─
api(200);
let uci = config();
let res = I.resolve(uci, 'main');
ok('an instance with option provider nord resolves to the NordVPN provider', res.ok === true &&
	res.provider.id == 'nord', sprintf('%J', res.error));
let lr = I.call(res.provider, 'login', { uci: uci, scope: res.s.scope }, [ { token: W.TOKEN } ]);
ok('signing in with the token works through the production context', lr.ok === true, sprintf('%J', lr));
let sfile = STATE + '/accounts/nord1.json';
ok('the token is in the provider\'s root-only secret file', index(readfile(sfile) || '', W.TOKEN) >= 0 &&
	(stat(sfile).mode & 0o777) == 0o600);
ok('it never reached curl\'s command line, only its root-only config', index(readfile(RUN + '/curl-argv') || '', W.TOKEN) < 0 &&
	index(readfile(RUN + '/curl-argv') || '', b64enc('token:' + W.TOKEN)) < 0 &&
	index(readfile(RUN + '/curl-config') || '', b64enc('token:' + W.TOKEN)) >= 0);
ok('nor any UCI configuration', index(sprintf('%J', global.MOCK_UCI), W.TOKEN) < 0);
ok('the session shows as signed in', I.call(res.provider, 'session_status', { uci: uci, scope: res.s.scope }, []).logged_in === true);

// ── the server list, refreshed by the core ───────────────────────────────
let rf = CACHE.refresh(uci, 'nord');
ok('the core refreshes the NordVPN list into its own cache', rf.ok === true && rf.path == RUN + '/burrow_servers_nord.json',
	sprintf('%J', rf));
eq('five WireGuard servers in four countries and four cities',
	[ rf.stats.gateways, rf.stats.countries, rf.stats.cities ], [ 5, 4, 4 ]);
let doc = CACHE.read_cache(rf.path);
let tree = CACHE.locations_tree(doc, res.caps);
eq('the location tree counts each country\'s servers per hop mode',
	map(tree, (c) => [ c.code, c.gateway_count, c.modes.single.count, c.modes.multihop.count, c.modes.onion.count ]),
	[ [ 'ee', 1, 1, 0, 0 ], [ 'fr', 1, 0, 1, 0 ], [ 'nl', 2, 0, 1, 1 ], [ 'us', 1, 1, 0, 0 ] ]);

// ── apply: the assigned key, the station endpoint, Threat Protection ─────
let ap = A.apply(uci, 'main');
ok('apply connects a single-hop instance', ap.state == 'success' && ap.gateway == 'ee70.nordvpn.com', sprintf('%J', ap));
uci = cursor();
eq('the interface holds the account\'s NordLynx key', uci.get('network', 'burrow', 'private_key'), W.PRIVATE_KEY);
eq('and Nord\'s address', uci.get('network', 'burrow', 'addresses'), [ '10.5.0.2/16' ]);
let p = peer_of(uci);
eq('the peer is the server\'s station address and key, on 51820', [ p.endpoint_host, p.endpoint_port, p.public_key ],
	[ '192.0.2.10', '51820', 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE=' ]);
eq('the Threat Protection resolvers are pushed', uci.get('network', 'burrow', 'dns'), [ '103.86.96.96', '103.86.99.99' ]);
eq('no IPv6 is routed into the tunnel as a service', uci.get('network', 'burrow', 'burrow_ipv6'), '0');
ok('the key never reached UCI outside the interface', index(sprintf('%J', global.MOCK_UCI.burrow), W.PRIVATE_KEY) < 0);
let rec = R.read('main');
ok('the core keeps the registration, without the private key', rec != null && rec.provider == 'nord' &&
	index(sprintf('%J', rec), W.PRIVATE_KEY) < 0, sprintf('%J', rec));

// ── each hop mode is its own fleet ───────────────────────────────────────
set(uci, { hop_mode: 'multihop', country_code: 'nl' });
ap = A.apply(cursor(), 'main');
ok('Double VPN connects to the Double VPN server only', ap.state == 'success' && ap.gateway == 'de-nl12.nordvpn.com' &&
	peer_of(cursor()).endpoint_host == '192.0.2.30', sprintf('%J', ap));
set(uci, { hop_mode: 'onion' });
ap = A.apply(cursor(), 'main');
ok('Onion over VPN connects to the onion server only', ap.state == 'success' && ap.gateway == 'nl-onion1.nordvpn.com',
	sprintf('%J', ap));
set(uci, { hop_mode: 'single' });
ap = A.apply(cursor(), 'main');
ok('and single hop never falls back onto them: there is none in nl', ap.state == 'failure', sprintf('%J', ap));

// ── rotation stays within the instance's mode ────────────────────────────
set(uci, { hop_mode: 'single', country_code: '', locations: [ 'ee', 'us' ] });
ap = A.apply(cursor(), 'main');
let first = ap.gateway;
let rot = ROT.rotate(cursor(), 'main');
ok('rotation moves to the other single-hop server', rot.ok === true && rot.server != first &&
	index([ 'ee70.nordvpn.com', 'us9999.nordvpn.com' ], rot.server) >= 0, sprintf('%J', [ first, rot ]));

// ── the daemon's renewal: the same key, nothing to change ────────────────
let rn = A.renew_registration(cursor(), 'main');
ok('renewing the registration fetches the same key and changes nothing', rn.ok === true && rn.key_changed === false,
	sprintf('%J', rn));

// ── a revoked token: the next key fetch asks the user to sign in again ───
api(401);
let kr = R.renew(cursor(), I.resolve(cursor(), 'main'));
ok('a revoked token makes the renewal an expired session', kr.ok === false && kr.error.code == 'session_expired',
	sprintf('%J', kr));
ok('and the session is gone', I.call(res.provider, 'session_status', { uci: cursor(), scope: res.s.scope }, []).logged_in === false);
api(200);
I.call(res.provider, 'login', { uci: cursor(), scope: res.s.scope }, [ { token: W.TOKEN } ]);

// ── sign-out takes the provider's tunnels down and forgets the token ─────
let rpc = loadfile(RPCD)().burrow;
let lo = rpc.logout.call({ args: { provider: 'nord' } });
ok('signing out works', lo.ok === true, sprintf('%J', lo));
ok('and stopped the instance first', cursor().get('burrow', 'main', 'enabled') == '0');
ok('and left no token behind', index(readfile(sfile) || '', W.TOKEN) < 0);

// ── deleting the instance: nothing to unregister, the identity goes ──────
let del = A.delete_instance(cursor(), 'main');
ok('deleting the instance works with nothing to unregister', del.ok === true, sprintf('%J', del));
ok('and leaves no registration', R.read('main') == null);

RT.netifd_dump = real_dump;
system([ 'rm', '-rf', RESPONSES ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(R.STORE);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL NORD CORE TESTS PASSED');
exit(fails ? 1 : 0);
