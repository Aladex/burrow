#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Mullvad provider driven by the core, as it runs on a router: the
// production context (burrow.ctx, curl through the suite's stub answering as
// the Mullvad API from the real relay samples), sign-in, the core's cache
// refresh, apply in both hop modes with a key the core makes, a renewal that
// keeps the device, a full account, deleting an instance (its device goes),
// sign-out, and on the real lock and store a token refresh and a paid-time
// answer each racing a sign-in. Nothing here is Mullvad code in the core: the device, the
// multihop peer and the blocking resolver are reached through the provider
// alone.
// Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, mkdir, stat } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/fixtures/mullvad_world.uc')();
const I = require('burrow.instance');
const A = require('burrow.apply');
const R = require('burrow.registration');
const CACHE = require('burrow.cache');
const RT = require('burrow.routing');

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESPONSES = RUN + '/curl-responses';
const DEVICE_ID = 'b5c4d3e2-1f0a-4b9c-8d7e-6f5a4b3c2d1e';
const ADDR4 = '10.67.89.12/32';
const ADDR6 = 'fc00:bbbb:bbbb:bb01::4:590b/128';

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

// The Mullvad API as the curl stub answers it: one file per distinctive URL
// fragment, the status on the first line and the body after it. The stub
// cannot tell methods apart, so a test sets the devices answer it needs
// before each step.
function answer(key, status, body) {
	mkdir(RESPONSES);
	writefile(RESPONSES + '/' + key, status + '\n' + ((type(body) == 'string') ? body : sprintf('%J', body)) + '\n');
}
function device(status, with_addresses, pubkey) {
	let d = { id: DEVICE_ID, name: 'quiet lynx', pubkey: pubkey || 'unset', hijack_dns: false,
		created: W.rfc3339(time()) };
	if (with_addresses) {
		d.ipv4_address = ADDR4;
		d.ipv6_address = ADDR6;
	}
	answer('devices', status, d);
}
function api() {
	answer('app', 200, W.relays());
	answer('www', 200, W.www());
	answer('auth', 200, { access_token: 'mva_core_51b0e3d7a9c2f468', expiry: W.rfc3339(time() + 3600) });
	answer('me', 200, { id: 'b8e1f8a6-4c1d-4a8e-9f0e-3d2c1b0a9f8e', expiry: W.rfc3339(time() + 30 * 86400) });
}

function config(extra) {
	let main = { '.type': 'instance', provider: 'mullvad', interface: 'burrow', enabled: '1', hop_mode: 'standard',
		locations: [ 'se-got' ], auto_routing: '1', vpn_dns: 'block_ads' };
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

// run.sh shares one state directory between its tests: start from an empty
// registration store and no Mullvad session.
unlink(R.STORE);
unlink(STATE + '/accounts/mullvad1.json');
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
let real_dump = RT.netifd_dump;
RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };

// ── sign-in through the core: the account number stays root-only ────────
api();
let uci = config();
let res = I.resolve(uci, 'main');
ok('an instance with option provider mullvad resolves to the Mullvad provider', res.ok === true &&
	res.provider.id == 'mullvad', sprintf('%J', res.error));
let lr = I.call(res.provider, 'login', { uci: uci, scope: res.s.scope }, [ { account_number: W.ACCOUNT } ]);
ok('signing in with the account number works through the production context', lr.ok === true, sprintf('%J', lr));
let sfile = STATE + '/accounts/mullvad1.json';
ok('the number is in the provider\'s root-only secret file', index(readfile(sfile) || '', W.ACCOUNT) >= 0 &&
	(stat(sfile).mode & 0o777) == 0o600);
ok('it never reached curl\'s command line', index(readfile(RUN + '/curl-argv') || '', W.ACCOUNT) < 0);
ok('nor any UCI configuration', index(sprintf('%J', global.MOCK_UCI), W.ACCOUNT) < 0);
ok('the session shows as signed in', I.call(res.provider, 'session_status', { uci: uci, scope: res.s.scope }, []).logged_in === true);

// ── the relay list, refreshed by the core ────────────────────────────────
let rf = CACHE.refresh(uci, 'mullvad');
ok('the core refreshes the Mullvad list into its own cache', rf.ok === true &&
	rf.path == RUN + '/burrow_servers_mullvad.json', sprintf('%J', rf));
eq('five active relays in four countries and five cities', [ rf.stats.gateways, rf.stats.countries, rf.stats.cities ],
	[ 5, 4, 5 ]);
let tree = CACHE.locations_tree(CACHE.read_cache(rf.path), res.caps);
eq('every relay serves both modes, and every relay has IPv6',
	map(tree, (c) => [ c.code, c.modes.standard.count, c.modes.multihop.count, c.ipv6_count ]),
	[ [ 'al', 1, 1, 1 ], [ 'de', 1, 1, 1 ], [ 'fr', 1, 1, 1 ], [ 'se', 2, 2, 2 ] ]);

// ── apply: a key the core makes, registered as a device ──────────────────
device(201, true);
let ap = A.apply(uci, 'main');
ok('apply connects a standard instance', ap.state == 'success' && ap.gateway == 'se-got-wg-001', sprintf('%J', ap));
uci = cursor();
let body = json(readfile(RUN + '/curl-body') || 'null');
let rec = R.read('main');
ok('the device was registered with the core\'s public key, and no DNS hijacking',
	type(body) == 'object' && body.hijack_dns === false && rec != null && body.pubkey == rec.public_key,
	sprintf('%J / %J', body, rec));
ok('the interface holds a private key the provider never saw', length(uci.get('network', 'burrow', 'private_key') || '') == 44 &&
	index(sprintf('%J', rec), uci.get('network', 'burrow', 'private_key')) < 0);
eq('and the device\'s own tunnel addresses', uci.get('network', 'burrow', 'addresses'), [ ADDR4, ADDR6 ]);
let p = peer_of(uci);
let sample = {};
for (let r in W.relays().wireguard.relays)
	sample[r.hostname] = r;
eq('the peer is the relay\'s IPv4 address, port 51820 and key', [ p.endpoint_host, p.endpoint_port, p.public_key ],
	[ '185.213.154.66', '51820', sample['se-got-wg-001'].public_key ]);
eq('the ad-blocking resolver is pushed', uci.get('network', 'burrow', 'dns'), [ '100.64.0.1' ]);
eq('the server forwards IPv6 in this mode', uci.get('network', 'burrow', 'burrow_ipv6'), '1');
eq('the core keeps the device id', rec.registration.id, DEVICE_ID);

// ── multihop: entered at one relay, out through another ──────────────────
set(uci, { hop_mode: 'multihop', locations: [ 'se-got' ], entry_locations: [ 'se-mma' ] });
ap = A.apply(cursor(), 'main');
p = peer_of(cursor());
ok('multihop connects through the exit chosen', ap.state == 'success' && ap.gateway == 'se-got-wg-001', sprintf('%J', ap));
eq('to the entry relay\'s address, on the exit\'s multihop port, with the exit\'s key',
	[ p.endpoint_host, p.endpoint_port, p.public_key ],
	[ sample['se-mma-wg-001'].ipv4_addr_in, '3020', sample['se-got-wg-001'].public_key ]);
eq('the key and the device stayed the same', R.read('main').registration.id, DEVICE_ID);

// ── renewal: the same key, the same device ───────────────────────────────
device(200, false, rec.public_key);
let rn = A.renew_registration(cursor(), 'main');
ok('a renewal checks the device and changes nothing', rn.ok === true && rn.key_changed === false &&
	rn.registration.id == DEVICE_ID, sprintf('%J', rn));

// ── a full account ───────────────────────────────────────────────────────
answer('devices', 400, { code: 'MAX_DEVICES_REACHED', error: 'Maximum number of devices reached.' });
let ci = A.create_instance(cursor(), 'media', 'mullvad1');
ok('a second instance can be created', ci.ok === true, sprintf('%J', ci));
let rm = R.ensure(cursor(), I.resolve(cursor(), 'media'));
ok('registering it on a full account is device_limit, with Mullvad\'s words',
	rm.ok === false && rm.error.code == 'device_limit' && index(rm.error.message, 'Maximum number of devices') >= 0,
	sprintf('%J', rm));
ok('and leaves no registration behind', R.read('media') == null);

// ── deleting the instance removes its device ─────────────────────────────
answer('devices', 204, '');
let del = A.delete_instance(cursor(), 'media');
ok('deleting the instance without a device works', del.ok === true || del.reset === true, sprintf('%J', del));
del = A.delete_instance(cursor(), 'main');
ok('deleting the main instance works', del.ok === true || del.reset === true, sprintf('%J', del));
ok('its device was deleted at Mullvad', index(readfile(RUN + '/curl-config') || '', 'DELETE') >= 0 &&
	index(readfile(RUN + '/curl-config') || '', '/accounts/v1/devices/' + DEVICE_ID) >= 0,
	readfile(RUN + '/curl-config'));
ok('and the core keeps no registration', R.read('main') == null);

// ── sign-out forgets the number ──────────────────────────────────────────
let rpc = loadfile(RPCD)().burrow;
let lo = rpc.logout.call({ args: { provider: 'mullvad' } });
ok('signing out works', lo.ok === true, sprintf('%J', lo));
ok('and leaves no account number behind', index(readfile(sfile) || '', W.ACCOUNT) < 0);

// ── a refresh and a sign-in in two contexts, on the real lock and store ──
// The production context: the lock is a file, the store the root-only one.
// While context A refreshes the token of account A and waits for Mullvad,
// context B signs in with account B. B must wait (here: busy, after a short
// wait); A then stores A's token for A. Then the lock is taken from A as a
// dead holder's would be, B's sign-in goes through, and A, coming back, must
// leave B's session alone.
{
	const CTX = require('burrow.ctx');
	const MV = require('burrow.provider.mullvad');
	const API = require('burrow.provider.mullvad.api');
	let mk = () => CTX.make({ provider: MV, options: {}, scope: { kind: 'account', id: 'mullvad1' }, lock_wait_ms: 300, sink: function() {} });
	let token_answer = (t) => answer('auth', 200, { access_token: t, expiry: W.rfc3339(time() + 3600) });
	let stored = () => (json(readfile(sfile) || '{}').provider || {});
	token_answer('mva_core_a_1f2e3d4c5b6a7980');
	ok('(setup) context A signs in with account A', MV.login(mk(), { account_number: W.ACCOUNT }).ok === true);

	let a = mk(), b = null;
	let real_http = a.http;
	a.http = function(req) {
		if (b == null && match(req.url, /auth\/v1\/token/)) {
			token_answer('mva_core_b_0a9b8c7d6e5f4a3b');
			b = MV.login(mk(), { account_number: W.OTHER_ACCOUNT });
			token_answer('mva_core_a_2b3c4d5e6f7a8b9c');
		}
		return real_http(req);
	};
	let t = API.token(a, true);
	ok('B\'s sign-in waits for A\'s refresh and gives up as busy', b != null && b.ok === false && b.error.code == 'busy',
		sprintf('%J', b));
	ok('A stores its own token for its own account', t.ok === true &&
		stored().account_number == W.ACCOUNT && stored().access_token == 'mva_core_a_2b3c4d5e6f7a8b9c',
		sprintf('%J', t));

	let lockfile = RUN + '/burrow_acct_mullvad1.session.lock';
	a = mk();
	b = null;
	real_http = a.http;
	a.http = function(req) {
		if (b == null && match(req.url, /auth\/v1\/token/)) {
			ok('(setup) A holds the session lock file while it waits for Mullvad', stat(lockfile) != null);
			// A taken for dead: its lock file is reclaimed.
			unlink(lockfile);
			token_answer('mva_core_b_0a9b8c7d6e5f4a3b');
			b = MV.login(mk(), { account_number: W.OTHER_ACCOUNT });
			token_answer('mva_core_a_3c4d5e6f7a8b9c0d');
		}
		return real_http(req);
	};
	t = API.token(a, true);
	ok('B signs in once the lock is taken over', b != null && b.ok === true, sprintf('%J', b));
	ok('A, coming back, does not commit', t.ok === false && t.error.code == 'busy', sprintf('%J', t));
	eq('the session is B\'s, with B\'s token', [ stored().account_number, stored().access_token ],
		[ W.OTHER_ACCOUNT, 'mva_core_b_0a9b8c7d6e5f4a3b' ]);
	MV.logout(mk());
	eq('(cleanup) signed out', stored().account_number, null);
}

// ── a paid-time answer and a sign-in in two contexts, on the real lock and store ──
// While context A reads the paid time of account A and waits for Mullvad,
// context B signs in with account B and stores B's paid time. A's answer,
// of an account that ran out, then arrives: it must neither overwrite B's
// paid time nor be reported as B's.
{
	const CTX = require('burrow.ctx');
	const MV = require('burrow.provider.mullvad');
	let mk = () => CTX.make({ provider: MV, options: {}, scope: { kind: 'account', id: 'mullvad1' }, lock_wait_ms: 300, sink: function() {} });
	let token_answer = (t) => answer('auth', 200, { access_token: t, expiry: W.rfc3339(time() + 3600) });
	let me_answer = (exp) => answer('me', 200, { id: 'b8e1f8a6-4c1d-4a8e-9f0e-3d2c1b0a9f8e', expiry: W.rfc3339(exp) });
	let stored = () => (json(readfile(sfile) || '{}').provider || {});
	let a_expiry = time() - 86400, b_expiry = time() + 30 * 86400;
	me_answer(time() + 3600);
	token_answer('mva_core_a_5d6e7f8a9b0c1d2e');
	ok('(setup) context A signs in with account A', MV.login(mk(), { account_number: W.ACCOUNT }).ok === true);
	eq('(setup) with a paid time still ahead', stored().account_expires_at > time(), true);

	let a = mk(), b = null, once = false;
	let real_http = a.http;
	a.http = function(req) {
		if (!once && match(req.url, /accounts\/me/)) {
			once = true;
			// A's time ran out since; and B signs in while Mullvad answers A.
			me_answer(b_expiry);
			token_answer('mva_core_b_0a9b8c7d6e5f4a3b');
			b = MV.login(mk(), { account_number: W.OTHER_ACCOUNT });
			me_answer(a_expiry);
		}
		return real_http(req);
	};
	let ai = MV.account_info(a);
	ok('B signs in while A\'s paid time is being read, and stores B\'s paid time', b != null && b.ok === true &&
		stored().account_expires_at == b_expiry, sprintf('%J', b));
	ok('A\'s answer, of a session that is gone, is refused as stale', ai.ok === false && ai.error.code == 'busy' &&
		index(ai.error.message, 'session changed') >= 0, sprintf('%J', ai));
	eq('B\'s paid time stays', stored().account_expires_at, b_expiry);
	eq('and B\'s session reads as signed in, not as ran out', MV.session_status(mk()), { logged_in: true });
	MV.logout(mk());
	eq('(cleanup) signed out', stored().account_number, null);

	// A's token refused by the API, and B signed in before the retry: the
	// retry goes with B's token, so the answer is B's and is stored as B's.
	me_answer(time() + 7200);
	token_answer('mva_core_a_6e7f8a9b0c1d2e3f');
	ok('(setup) context A signs in with account A again', MV.login(mk(), { account_number: W.ACCOUNT }).ok === true);
	a = mk(); b = null;
	let asks = 0;
	real_http = a.http;
	a.http = function(req) {
		if (match(req.url, /accounts\/me/)) {
			asks++;
			if (asks == 1) {
				me_answer(b_expiry);
				token_answer('mva_core_b_1b2c3d4e5f6a7b8c');
				b = MV.login(mk(), { account_number: W.OTHER_ACCOUNT });
				answer('me', 401, { code: 'INVALID_ACCESS_TOKEN', detail: 'Incorrect authentication credentials.' });
			} else {
				me_answer(b_expiry);
			}
		}
		return real_http(req);
	};
	ai = MV.account_info(a);
	ok('B signed in before the retry, and the retried read is stored as B\'s', b != null && b.ok === true && asks == 2 &&
		ai.ok === true, sprintf('%J / %J / %d asks', b, ai, asks));
	eq('B\'s paid time stays', [ stored().account_number, stored().account_expires_at ], [ W.OTHER_ACCOUNT, b_expiry ]);
	MV.logout(mk());
	eq('(cleanup) signed out', stored().account_number, null);
}

RT.netifd_dump = real_dump;
system([ 'rm', '-rf', RESPONSES ]);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');
unlink(R.STORE);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL MULLVAD CORE TESTS PASSED');
exit(fails ? 1 : 0);
