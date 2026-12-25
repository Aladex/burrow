#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The Mullvad provider's own behaviour, on the scripted API
// (fixtures/mullvad_world.uc, built on the real relay samples) and the ctx
// test double: what the contract suite cannot know about Mullvad — the
// account-number sign-in and where the number goes, the access token's
// cache and renewal, the account's paid time, the relay lists merged into
// servers (dropped relays, IP-literal endpoints, multihop ports), the peer
// in both modes and the port option, devices with their addresses, a
// renewal that keeps the slot, and a device removed elsewhere.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/mullvad_world.uc')();
const MV = require('burrow.provider.mullvad');
const API = require('burrow.provider.mullvad.api');
const RELAYS = require('burrow.provider.mullvad.relays');
const C = require('burrow.contract');

const KEYS = [
	'+xN6gbxdI19lCt+FJ6pqZU3HJBO1Hb0tUXhYjB1apis=', 'a0EZP6LIchkmowEcMh6+0mm9LisB0e8sLZLyOw9vpRo=',
	'Mvr+g0hprKFG5j5qgAyuRWIrAhCMel3OuLNVxDjYsCg=', 'VpKnhMYX8GfYzOZZWZiLPZqbG8Wt5Zwrg2o6e79m3AY=',
	'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=', 'AfsrsQLrC1W7T+m4ruy/jtcHD8L3lCtF3lnr4+XEPww='
];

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

// A backing over a fresh world: { b, world, j }.
function env(opts, options) {
	let holder = {};
	let t0 = time();
	let world = W.make({ now: function() { return holder.b ? holder.b.journal.now : t0; } }, opts);
	// `hook`, when set, sees each request first: it can act as another
	// process would while this one waits for the API.
	holder.b = CTXD.make({ provider: 'mullvad', settings: function(i) { return { name: i, hop_mode: 'standard' }; },
		options: options || { port: 51820 }, now: t0,
		respond: function(req) {
			if (holder.hook)
				holder.hook(req);
			return world.respond(req);
		} });
	return { b: holder.b, world: world, j: holder.b.journal, hook: function(fn) { holder.hook = fn; } };
}
function signed_in(opts, options) {
	let e = env(opts, options);
	let r = MV.login(e.b.account(), { account_number: W.ACCOUNT });
	ok('(setup) the sign-in works', r.ok === true, sprintf('%J', r));
	return e;
}
// A context whose secret store refuses: `refuse` maps an operation
// ('set', 'delete') to the keys it refuses, which then stay as they were.
function refusing(ctx, refuse) {
	let inner = ctx.secrets;
	let says_no = (op, k) => (type(refuse[op]) == 'array' && index(refuse[op], k) >= 0);
	ctx.secrets = {
		get: (k) => inner.get(k),
		set: (k, v) => says_no('set', k) ? false : inner.set(k, v),
		delete: (k) => says_no('delete', k) ? false : inner.delete(k)
	};
	return ctx;
}
// Contexts over one backing whose lock is exclusive, as the core's is: a
// lock already held answers busy, unless `stale` says the waiter took it
// over as a dead holder's (what the core does after max_age).
function exclusive(e, stale) {
	let held = {};
	let wrap = function(ctx) {
		ctx.lock = function(name, max_age, fn) {
			push(e.j.locks, name);
			if (held[name] && !stale[name])
				return { ok: false, error: { code: 'busy', message: 'another process holds the ' + name + ' lock' } };
			held[name] = true;
			let r = fn();
			delete held[name];
			return r;
		};
		return ctx;
	};
	return { account: () => wrap(e.b.account()), instance: (i) => wrap(e.b.instance(i)) };
}
function requests(e, re) {
	return filter(e.j.requests, (r) => match(r.method + ' ' + r.url, re));
}
function by_id(list, id) {
	for (let s in list)
		if (s.id == id)
			return s;
	return null;
}
function servers_of(e) {
	let r = MV.fetch_servers(e.b.account());
	return (r && r.ok) ? r.servers : [];
}

// ── capabilities ─────────────────────────────────────────────────────────
{
	let c = MV.capabilities;
	eq('the capabilities are valid', C.validate_capabilities(c), []);
	eq('sign-in is the account number', c.login, 'account_number');
	eq('IPv6 on every relay', c.ipv6, 'all');
	eq('standard first, then multihop with an entry the core selects', map(c.hop_modes, (m) => [ m.id, m.entry, m.ipv6 ]),
		[ [ 'standard', 'none', true ], [ 'multihop', 'select', true ] ]);
	eq('the core makes the key', c.key_source, 'core');
	eq('five devices per account', c.device_limit, 5);
	eq('the relay list needs no sign-in', c.servers_need_login, false);
	eq('the in-tunnel resolver is the relay gateway, both families', c.dns[0],
		{ id: 'standard', v4: [ '10.64.0.1' ], v6: [ 'fc00:bbbb:bbbb:bb01::1' ] });
	eq('the blocking resolvers are 100.64.0.<mask>, IPv4 only', map(slice(c.dns, 1), (d) => [ d.id, d.v4, d.v6 ]), [
		[ 'block_ads', [ '100.64.0.1' ], null ], [ 'block_trackers', [ '100.64.0.2' ], null ],
		[ 'block_malware', [ '100.64.0.4' ], null ], [ 'block_ads_trackers', [ '100.64.0.3' ], null ],
		[ 'block_ads_trackers_malware', [ '100.64.0.7' ], null ], [ 'block_adult', [ '100.64.0.8' ], null ],
		[ 'block_gambling', [ '100.64.0.16' ], null ], [ 'block_social', [ '100.64.0.32' ], null ],
		[ 'block_all', [ '100.64.0.63' ], null ] ]);
	eq('the one feature tag is Mullvad-owned hardware', c.features, [ 'owned' ]);
	eq('one option, the single-hop port, per instance', map(c.options, (o) => [ o.name, o.scope, o.type, o.default ]),
		[ [ 'port', 'instance', 'int', 51820 ] ]);
}

// ── sign-in: the account number, and where it goes ───────────────────────
{
	let e = env();
	for (let bad in [ '', '1234', '73629184506273190', '7362918450627a19', null, W.ACCOUNT + chr(0) + '1' ]) {
		let r = MV.login(e.b.account(), { account_number: bad });
		ok(sprintf('a malformed account number %J is refused as bad_credentials', bad),
			r.ok === false && r.error.code == 'bad_credentials', sprintf('%J', r));
	}
	eq('and none of them was sent anywhere', length(e.j.requests), 0);

	let r = MV.login(e.b.account(), { account_number: W.OTHER_ACCOUNT });
	ok('an account Mullvad does not know is bad_credentials', r.ok === false && r.error.code == 'bad_credentials',
		sprintf('%J', r));
	eq('and nothing is stored', keys(e.j.secrets), []);

	r = MV.login(e.b.account(), { account_number: '7362 9184-5062 7319' });
	ok('spaces and dashes in the number are accepted', r.ok === true, sprintf('%J', r));
	let tok = requests(e, /auth\/v1\/token/);
	eq('the number travels in the token request body, digits only', tok[length(tok) - 1].body,
		{ account_number: W.ACCOUNT });
	ok('and in no URL or header of any request', length(filter(e.j.requests, (q) =>
		index(q.url, W.ACCOUNT) >= 0 || index(sprintf('%J', q.headers), W.ACCOUNT) >= 0)) == 0);
	eq('the session keeps the number and the token', [ e.j.secrets.account_number, type(e.j.secrets.access_token) ],
		[ W.ACCOUNT, 'string' ]);
	eq('the account\'s paid time is read at sign-in', e.j.secrets.account_expires_at, e.world.account_expiry);
	ok('no log line holds the number or the token', length(filter(e.j.logs, (l) =>
		index(l, W.ACCOUNT) >= 0 || index(l, e.j.secrets.access_token) >= 0)) == 0, sprintf('%J', e.j.logs));
	eq('the session is signed in', MV.session_status(e.b.account()), { logged_in: true });
	let n = length(e.j.requests);
	MV.session_status(e.b.account());
	eq('session_status() makes no request', length(e.j.requests), n);
	eq('logout forgets everything', [ MV.logout(e.b.account()).ok, keys(e.j.secrets) ], [ true, [] ]);
}

// ── the access token ─────────────────────────────────────────────────────
{
	let e = signed_in();
	let before = length(requests(e, /auth\/v1\/token/));
	MV.list_devices(e.b.account());
	MV.list_devices(e.b.account());
	eq('a valid token is reused, not fetched again', length(requests(e, /auth\/v1\/token/)), before);
	ok('the account calls carry it as a Bearer token', length(filter(requests(e, /accounts\/v1\/devices/),
		(q) => q.headers.Authorization == 'Bearer ' + e.j.secrets.access_token)) > 0);
	e.b.advance(3600 - 30);
	MV.list_devices(e.b.account());
	eq('one about to run out is fetched again first', length(requests(e, /auth\/v1\/token/)), before + 1);

	// The API forgets the token early (a revocation, a restart).
	e.world.tokens = {};
	let r = MV.list_devices(e.b.account());
	ok('a token the API refuses is replaced and the call repeated once', r.ok === true &&
		length(requests(e, /auth\/v1\/token/)) == before + 2, sprintf('%J', r));

	e.world.scenario = 'session_expired';
	r = MV.list_devices(e.b.account());
	ok('an account Mullvad no longer accepts is session_expired', r.ok === false &&
		r.error.code == 'session_expired', sprintf('%J', r));
	eq('and the session is forgotten', keys(e.j.secrets), []);
	ok('and reads as signed out', MV.session_status(e.b.account()).logged_in === false);
}

// ── a secret store that refuses ──────────────────────────────────────────
{
	let e = signed_in();
	let lo = MV.logout(refusing(e.b.account(), { delete: [ 'access_token' ] }));
	ok('a sign-out the store refuses is a failure, not a success', lo.ok === false && lo.error.code == 'provider',
		sprintf('%J', lo));
	ok('and does not say it signed out', index(lo.error.message, 'did not complete') >= 0, lo.error.message);
	eq('what the store kept is still there', e.j.secrets.access_token != null, true);
	ok('a sign-out the store accepts then completes', MV.logout(e.b.account()).ok === true && !length(keys(e.j.secrets)));

	e = signed_in();
	e.world.scenario = 'session_expired';
	let r = MV.list_devices(refusing(e.b.account(), { delete: [ 'account_number' ] }));
	ok('an account Mullvad refuses, whose session the store keeps, is not reported as signed out',
		r.ok === false && r.error.code == 'provider' && index(r.error.message, 'could not be removed') >= 0,
		sprintf('%J', r));

	e = signed_in();
	e.b.set_now(e.world.account_expiry + 1);
	e.world.account_expiry = e.j.now + 30 * 86400;
	let checked = e.j.secrets.account_checked_at;
	for (let k in [ 'account_expires_at', 'account_checked_at' ]) {
		let m = MV.maintain(refusing(e.b.account(), { set: [ k ] }), { force: true });
		ok(sprintf('a forced refresh whose %s the store refuses is a failure', k), m.ok === false &&
			m.error.code == 'provider' && index(m.error.message, 'paid time could not be stored') >= 0, sprintf('%J', m));
		if (k == 'account_expires_at')
			eq('and a refused expiry leaves the check time as it was', e.j.secrets.account_checked_at, checked);
	}
	eq('the expiry goes first: a refused check time leaves the status right', e.j.secrets.account_expires_at,
		e.world.account_expiry);
	ok('account_info() says the same', MV.account_info(refusing(e.b.account(), { set: [ 'account_expires_at' ] })).ok === false);

	e = signed_in();
	let l2 = MV.login(refusing(e.b.account(), { delete: [ 'access_token' ] }), { account_number: W.ACCOUNT });
	ok('a sign-in that cannot clear the previous session fails', l2.ok === false && l2.error.code == 'provider' &&
		index(l2.error.message, 'previous session') >= 0, sprintf('%J', l2));
	e = env();
	let l3 = MV.login(refusing(e.b.account(), { set: [ 'token_expires_at' ] }), { account_number: W.ACCOUNT });
	ok('a sign-in the store cannot keep fails and keeps nothing', l3.ok === false && l3.error.code == 'provider' &&
		!length(keys(e.j.secrets)), sprintf('%J / %J', l3, e.j.secrets));
}

// ── a refresh and a sign-in at the same time ─────────────────────────────
{
	// While the refresh for the signed-in account waits for Mullvad, another
	// process signs in.
	let e = signed_in();
	let x = exclusive(e, {});
	let other = null, once = false;
	e.hook(function(req) {
		if (!once && match(req.url, /auth\/v1\/token/)) {
			once = true;
			other = MV.login(x.account(), { account_number: W.ACCOUNT });
		}
	});
	let t = API.token(x.account(), true);
	ok('a sign-in while a refresh holds the session waits its turn (busy)', other != null && other.ok === false &&
		other.error.code == 'busy', sprintf('%J', other));
	ok('and the refresh stores the token of the account it refreshed', t.ok === true &&
		e.j.secrets.access_token == t.token && e.j.secrets.account_number == W.ACCOUNT, sprintf('%J', t));
	let lo = null;
	once = false;
	e.hook(function(req) {
		if (!once && match(req.url, /auth\/v1\/token/)) {
			once = true;
			lo = MV.logout(x.account());
		}
	});
	API.token(x.account(), true);
	ok('a sign-out during a refresh waits its turn too', lo != null && lo.ok === false && lo.error.code == 'busy',
		sprintf('%J', lo));
	eq('the session stays', e.j.secrets.account_number, W.ACCOUNT);
	eq('login, logout and the refresh share one lock', uniq(e.j.locks), [ 'session' ]);

	// The lock taken over as a dead holder's while the refresh waits: it
	// must still not write the old account's token over the new session.
	e = signed_in();
	x = exclusive(e, { session: true });
	let swapped = false;
	e.hook(function(req) {
		if (!swapped && match(req.url, /auth\/v1\/token/)) {
			swapped = true;
			e.j.secrets.account_number = W.OTHER_ACCOUNT;
			e.j.secrets.access_token = 'mva_other_session';
		}
	});
	t = API.token(x.account(), true);
	ok('a refresh whose session was replaced meanwhile does not commit', t.ok === false && t.error.code == 'busy',
		sprintf('%J', t));
	eq('the new session keeps its own token', [ e.j.secrets.account_number, e.j.secrets.access_token ],
		[ W.OTHER_ACCOUNT, 'mva_other_session' ]);

	// Nor does a refresh Mullvad refuses forget the replacement.
	e = signed_in();
	x = exclusive(e, { session: true });
	swapped = false;
	e.hook(function(req) {
		if (!swapped && match(req.url, /auth\/v1\/token/)) {
			swapped = true;
			e.j.secrets.account_number = W.OTHER_ACCOUNT;
			e.world.scenario = 'session_expired';
		}
	});
	t = API.token(x.account(), true);
	ok('a refused refresh of a replaced session leaves the new one alone', t.ok === false &&
		e.j.secrets.account_number == W.OTHER_ACCOUNT, sprintf('%J / %J', t, e.j.secrets));
}

// ── the paid time and a sign-in at the same time ──────────────────────────
// The request is made outside the session lock (only its commit is under
// it), so a sign-in can replace the session while Mullvad answers. The
// answer is then for an account that is gone: it is neither stored over the
// new account's paid time nor reported as the new account's.
{
	// The lock taken over as a dead holder's, the session replaced meanwhile.
	let e = signed_in();
	let x = exclusive(e, { session: true });
	let b_expiry = e.j.now + 30 * 86400, swapped = false;
	e.hook(function(req) {
		if (!swapped && match(req.url, /accounts\/me/)) {
			swapped = true;
			e.j.secrets.account_number = W.OTHER_ACCOUNT;
			e.j.secrets.access_token = 'mva_other_session';
			e.j.secrets.account_expires_at = b_expiry;
			e.j.secrets.account_checked_at = e.j.now;
		}
	});
	e.world.account_expiry = e.j.now - 86400;
	let a = MV.account_info(x.account());
	ok('a paid time that arrives for a session that was replaced is not taken', a.ok === false && a.error.code == 'busy' &&
		index(a.error.message, 'session changed while the account\'s paid time was being read') >= 0, sprintf('%J', a));
	eq('the new account keeps its own paid time', [ e.j.secrets.account_number, e.j.secrets.account_expires_at ],
		[ W.OTHER_ACCOUNT, b_expiry ]);
	eq('and reads as signed in, not as ran out', MV.session_status(e.b.account()), { logged_in: true });

	// A sign-out meanwhile: the answer of the account that was signed out is
	// not stored either, and nothing resurrects its session.
	e = signed_in();
	x = exclusive(e, { session: true });
	swapped = false;
	e.hook(function(req) {
		if (!swapped && match(req.url, /accounts\/me/)) {
			swapped = true;
			API.clear_session(e.b.account());
		}
	});
	a = MV.account_info(x.account());
	ok('a paid time that arrives after a sign-out is not stored', a.ok === false && a.error.code == 'busy' &&
		!length(keys(e.j.secrets)), sprintf('%J / %J', a, e.j.secrets));

	// The commit itself runs under the session lock: a sign-in that comes
	// while the paid time is being written waits its turn.
	e = signed_in();
	x = exclusive(e, {});
	let c = x.account();
	let inner = c.secrets, during = null, once = false;
	c.secrets = {
		get: (k) => inner.get(k),
		set: (k, v) => {
			if (!once && k == 'account_expires_at') {
				once = true;
				during = MV.login(x.account(), { account_number: W.ACCOUNT });
			}
			return inner.set(k, v);
		},
		delete: (k) => inner.delete(k)
	};
	a = MV.account_info(c);
	ok('a sign-in while the paid time is being stored waits its turn (busy)', during != null && during.ok === false &&
		during.error.code == 'busy', sprintf('%J', during));
	ok('and the paid time is stored', a.ok === true && e.j.secrets.account_expires_at == e.world.account_expiry,
		sprintf('%J', a));
	eq('the read and its commit share the session lock', uniq(e.j.locks), [ 'session' ]);

	// A token about to run out is renewed inside the read; the paid time is
	// still stored for the account the new token belongs to.
	e = signed_in();
	e.b.advance(3600 - 30);
	let n = length(requests(e, /auth\/v1\/token/));
	a = MV.account_info(e.b.account());
	ok('a read that renews the token first stores the paid time for its account', a.ok === true &&
		a.account.expires_at == e.world.account_expiry && length(requests(e, /auth\/v1\/token/)) == n + 1,
		sprintf('%J', a));
}

// ── the account's paid time ──────────────────────────────────────────────
{
	let e = signed_in();
	let a = MV.account_info(e.b.account());
	ok('account_info() answers the paid time and the devices', a.ok === true &&
		a.account.expires_at == e.world.account_expiry && a.account.devices_max == 5 &&
		a.account.devices_used == 0, sprintf('%J', a));
	eq('account_info() is a valid result', C.validate_result(a), []);

	e.b.set_now(e.world.account_expiry + 1);
	eq('an account whose time ran out reads as account_expired, not as a lost sign-in',
		MV.session_status(e.b.account()), { logged_in: false, action: 'account_expired' });
	eq('the session itself is kept', e.j.secrets.account_number, W.ACCOUNT);
	e.world.account_expiry = e.j.now + 30 * 86400;
	let m = MV.maintain(e.b.account(), { force: true });
	ok('a forced refresh reads the new paid time', m.ok === true &&
		MV.session_status(e.b.account()).logged_in === true, sprintf('%J', m));
}

// ── maintain: cheap when nothing is due ──────────────────────────────────
{
	let e0 = env();
	eq('without a session an unforced maintain() does nothing', [ MV.maintain(e0.b.account()).ok, length(e0.j.requests) ],
		[ true, 0 ]);
	let f = MV.maintain(e0.b.account(), { force: true });
	ok('and a forced one says not_logged_in', f.ok === false && f.error.code == 'not_logged_in', sprintf('%J', f));

	let e = signed_in();
	let n = length(e.j.requests);
	MV.maintain(e.b.account());
	eq('right after sign-in maintain() makes no request', length(e.j.requests), n);
	e.b.advance(3600 - 30);
	MV.maintain(e.b.account());
	eq('a token about to run out is renewed ahead of time', length(requests(e, /auth\/v1\/token/)), 2);
	e.b.advance(6 * 3600);
	n = length(requests(e, /accounts\/me/));
	MV.maintain(e.b.account());
	eq('the paid time is read again every few hours', length(requests(e, /accounts\/me/)), n + 1);
	e.world.scenario = 'network_down';
	e.b.advance(6 * 3600);
	let r = MV.maintain(e.b.account());
	ok('a dead network is network, and the session stays', r.ok === false && r.error.code == 'network' &&
		e.j.secrets.account_number == W.ACCOUNT, sprintf('%J', r));
}

// ── servers ──────────────────────────────────────────────────────────────
{
	let e = env();
	let s = servers_of(e);
	eq('the relay lists need no sign-in, and every request is a public list',
		map(e.j.requests, (q) => q.method + ' ' + q.url),
		[ 'GET https://api.mullvad.net/app/v1/relays', 'GET https://api.mullvad.net/www/relays/wireguard/' ]);
	eq('every active relay becomes a server; the inactive one is dropped', map(s, (x) => x.id),
		[ 'al-tia-wg-001', 'de-dus-wg-101', 'fr-par-wg-001', 'se-got-wg-001', 'se-mma-wg-001' ]);
	eq('they are valid contract servers', C.validate_servers(s, MV.capabilities), []);
	let g = by_id(s, 'se-got-wg-001');
	eq('a server is the relay\'s location, city, addresses, key and multihop port', g, {
		id: 'se-got-wg-001', name: 'se-got-wg-001', country: 'se', city: 'Gothenburg', city_code: 'se-got',
		load: null, hop_modes: [ 'standard', 'multihop' ], ipv6: true,
		endpoints: [ { host: '185.213.154.66', host6: '2a03:1b20:5:f011:31::a03f', port: 51820,
			public_key: g.endpoints[0].public_key, hop_port: 3020 } ],
		latitude: 57.70887, longitude: 11.97456,
		features: [ 'owned' ] });
	ok('the endpoints are address literals, IPv4 in host and IPv6 in host6', length(filter(s, (x) =>
		!C.is_ip(x.endpoints[0].host) || index(x.endpoints[0].host, ':') >= 0 ||
		!C.is_ip(x.endpoints[0].host6) || index(x.endpoints[0].host6, ':') < 0)) == 0);
	ok('a rented relay carries no owned tag', by_id(s, 'al-tia-wg-001').features == null);
	ok('no relay keeps the selection weight or anything raw', length(filter(s, (x) => x.raw != null)) == 0);

	// What a relay needs to be used at all.
	let e2 = env();
	let bad = e2.world.relays.wireguard.relays;
	bad[0].ipv4_addr_in = 'al-tia-wg-001.relays.mullvad.net';
	bad[2].ipv6_addr_in = null;
	bad[3].public_key = 'not a key';
	bad[4].location = 'Gothenburg';
	let s2 = servers_of(e2);
	eq('a relay with a host name for an address, without IPv6, without a key or an unknown location is dropped',
		map(s2, (x) => x.id), [ 'se-mma-wg-001' ]);

	// A NUL byte: a regex ends the text at it on every ucode, and lc()/uc()
	// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so
	// such a value is refused before it is case-folded, on all of them.
	let e6 = env();
	e6.world.relays.wireguard.relays[0].location += chr(0) + 'x';
	e6.world.relays.wireguard.relays[2].hostname += chr(0);
	eq('a relay whose location or host name carries a NUL is dropped', map(servers_of(e6), (x) => x.id),
		[ 'fr-par-wg-001', 'se-got-wg-001', 'se-mma-wg-001' ]);
	ok('and an expiry with one is no time', API.epoch('2026-12-31T23:59:59Z' + chr(0)) == null &&
		API.epoch('2026-12-31T23:59:59Z') != null);

	// A location without a usable position: the relay stays, without one.
	let e7 = env();
	e7.world.relays.locations['se-got'].latitude = '57.7';
	e7.world.relays.locations['fr-par'].longitude = 181;
	delete e7.world.relays.locations['al-tia'].latitude;
	let s7 = servers_of(e7);
	eq('a location without a usable position keeps its relays, with none',
		map(filter(s7, (x) => index([ 'se-got-wg-001', 'fr-par-wg-001', 'al-tia-wg-001' ], x.id) >= 0),
			(x) => [ x.id, x.latitude, x.longitude ]),
		[ [ 'al-tia-wg-001', null, null ], [ 'fr-par-wg-001', null, null ], [ 'se-got-wg-001', null, null ] ]);
	eq('and they are valid contract servers', C.validate_servers(s7, MV.capabilities), []);

	// A well-formed location the list does not describe.
	let e5 = env();
	e5.world.relays.wireguard.relays[0].location = 'zz-mis';
	eq('a relay whose location the list does not describe is dropped', map(servers_of(e5), (x) => x.id),
		[ 'de-dus-wg-101', 'fr-par-wg-001', 'se-got-wg-001', 'se-mma-wg-001' ]);

	let e3 = env();
	e3.world.scenario = 'no_www';
	let r3 = MV.fetch_servers(e3.b.account());
	ok('without the multihop ports the relays still come, for the standard mode only', r3.ok === true &&
		length(r3.servers) == 5 && length(filter(r3.servers, (x) => index(x.hop_modes, 'multihop') >= 0)) == 0 &&
		length(filter(r3.servers, (x) => x.endpoints[0].hop_port != null)) == 0, sprintf('%J', r3));
	ok('and the log says multihop is unavailable', length(filter(e3.j.logs, (l) => index(l, 'multihop') >= 0)) == 1,
		sprintf('%J', e3.j.logs));

	let e4 = env();
	e4.world.relays = { wireguard: { relays: [] }, locations: {} };
	let r4 = MV.fetch_servers(e4.b.account());
	ok('a list with no usable relay is a failure, so the cache keeps the last one', r4.ok === false &&
		r4.error.code == 'provider', sprintf('%J', r4));
}

// ── peer ─────────────────────────────────────────────────────────────────
{
	let e = env();
	let s = servers_of(e);
	let exit = by_id(s, 'se-got-wg-001'), entry = by_id(s, 'se-mma-wg-001');
	let n = length(e.j.requests);
	let p = MV.peer(e.b.instance('main'), exit, 'standard', null);
	eq('standard: the relay\'s IPv4 address, port 51820 and key', p.peer, {
		allowed_ips: [ '0.0.0.0/0', '::/0' ], persistent_keepalive: 25, public_key: exit.endpoints[0].public_key,
		endpoint_host: '185.213.154.66', endpoint_port: 51820 });
	let m = MV.peer(e.b.instance('main'), exit, 'multihop', entry);
	eq('multihop: the entry relay\'s address, the exit relay\'s multihop port and key',
		[ m.peer.endpoint_host, m.peer.endpoint_port, m.peer.public_key ],
		[ entry.endpoints[0].host, 3020, exit.endpoints[0].public_key ]);
	eq('peer() makes no request', length(e.j.requests), n);
	for (let c in [ [ exit, 'multihop', null, 'multihop without an entry' ],
	                [ exit, 'multihop', exit, 'the exit as its own entry' ],
	                [ exit, 'standard', entry, 'an entry for the standard mode' ],
	                [ exit, 'tor', null, 'a mode Mullvad does not have' ] ]) {
		let r = MV.peer(e.b.instance('main'), c[0], c[1], c[2]);
		ok(sprintf('peer() refuses %s', c[3]), r.ok === false && r.error.code == 'invalid_input', sprintf('%J', r));
	}
	let lone = json(sprintf('%J', entry));
	lone.hop_modes = [ 'standard' ];
	let r = MV.peer(e.b.instance('main'), exit, 'multihop', lone);
	ok('peer() refuses an entry that does not carry multihop', r.ok === false && r.error.code == 'invalid_input');

	let e2 = env(null, { port: 53 });
	eq('the port option moves the standard peer to another of Mullvad\'s ports',
		MV.peer(e2.b.instance('main'), exit, 'standard', null).peer.endpoint_port, 53);
	eq('and leaves multihop on the exit\'s multihop port',
		MV.peer(e2.b.instance('main'), exit, 'multihop', entry).peer.endpoint_port, 3020);
	let e3 = env(null, { port: 3000 });
	eq('a port outside Mullvad\'s ranges falls back to 51820',
		MV.peer(e3.b.instance('main'), exit, 'standard', null).peer.endpoint_port, 51820);
	eq('validate_options() names it', length(MV.validate_options({ port: 3000 })), 1);
	ok('and its text starts with the option\'s name', index(MV.validate_options({ port: 3000 })[0], 'port') == 0);
	for (let p in [ 53, 123, 4000, 33433, 33565, 51820, 52001, 60000 ])
		eq(sprintf('port %d is one of Mullvad\'s', p), MV.validate_options({ port: p }), []);
	for (let p in [ 54, 3999, 33434, 33564, 51821, 52000, 60001 ])
		eq(sprintf('port %d is not', p), length(MV.validate_options({ port: p })), 1);
}

// ── devices ──────────────────────────────────────────────────────────────
{
	let e = env();
	let r0 = MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, null);
	ok('registering without a session is not_logged_in', r0.ok === false && r0.error.code == 'not_logged_in');
	e = signed_in();
	let bad = MV.register_key(e.b.instance('main'), null, null);
	ok('registering without the core\'s public key is invalid_input', bad.ok === false &&
		bad.error.code == 'invalid_input');

	let r = MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, null);
	ok('registering creates a device with the public key', r.ok === true &&
		e.world.devices[0].pubkey == KEYS[0], sprintf('%J', r));
	let reg = r.registration;
	eq('the registration is the device id, name, key and both tunnel addresses', reg, {
		id: e.world.devices[0].id, public_key: KEYS[0],
		addresses: [ e.world.devices[0].ipv4, e.world.devices[0].ipv6 ], name: e.world.devices[0].name });
	eq('the request asked for no DNS hijacking', requests(e, /^POST .*devices$/)[0].body,
		{ pubkey: KEYS[0], hijack_dns: false });
	ok('no private key went anywhere', index(sprintf('%J', e.j.requests), 'IAV+vdUEREpBa') < 0);

	// A renewal with the same key: checked, not re-registered.
	let n = length(e.j.requests);
	let rn = MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, reg);
	eq('a renewal with the same key keeps the registration as it was', rn.registration, reg);
	eq('and only looks the device up', map(slice(e.j.requests, n), (q) => q.method + ' ' +
		replace(q.url, /devices\/.*/, 'devices/<id>')), [ 'GET https://api.mullvad.net/accounts/v1/devices/<id>' ]);
	eq('the account still holds one device', length(e.world.devices), 1);

	// The device holds another key: replaced elsewhere, or this router came
	// back from an old backup. Its key here is not authorized any more.
	e.world.devices[0].pubkey = KEYS[2];
	n = length(e.j.requests);
	let rb = MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, reg);
	ok('a renewal finds the device holding another key and puts this key back', rb.ok === true &&
		rb.registration.id == reg.id && e.world.devices[0].pubkey == KEYS[0] && length(e.world.devices) == 1,
		sprintf('%J / %J', rb, e.world.devices));
	eq('on the same device, through PUT …/pubkey', map(slice(e.j.requests, n), (q) => q.method + ' ' +
		replace(q.url, /devices\/[^\/]+/, 'devices/<id>')), [ 'GET https://api.mullvad.net/accounts/v1/devices/<id>',
		'PUT https://api.mullvad.net/accounts/v1/devices/<id>/pubkey' ]);
	eq('and the log says why', length(filter(e.j.logs, (l) => index(l, 'holds another key') >= 0)), 1);
	n = length(e.j.requests);
	MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, rb.registration);
	eq('after that the same key is only looked up again', length(e.j.requests) - n, 1);
	reg = rb.registration;

	// A rotated key goes to the same device.
	let rk = MV.register_key(e.b.instance('main'), { public_key: KEYS[1] }, reg);
	ok('a rotated key replaces the key of the same device', rk.ok === true && rk.registration.id == reg.id &&
		e.world.devices[0].pubkey == KEYS[1] && length(e.world.devices) == 1, sprintf('%J', rk));
	eq('through PUT …/pubkey', requests(e, /^PUT /)[0].url, API.DEVICES_URL + '/' + reg.id + '/pubkey');

	// Removed elsewhere: the renewal registers it again.
	e.world.devices = [];
	let ra = MV.register_key(e.b.instance('main'), { public_key: KEYS[1] }, rk.registration);
	ok('a device removed elsewhere is registered again on renewal', ra.ok === true && length(e.world.devices) == 1 &&
		ra.registration.id != reg.id, sprintf('%J', ra));
	ok('and the log says so', length(filter(e.j.logs, (l) => index(l, 'no longer on the account') >= 0)) == 1);

	// Five devices, then a sixth.
	for (let i = 2; i < 6; i++)
		MV.register_key(e.b.instance('i' + i), { public_key: KEYS[i] }, null);
	eq('the account holds five devices', length(e.world.devices), 5);
	let six = MV.register_key(e.b.instance('six'), { public_key: KEYS[0] }, null);
	ok('a sixth is device_limit, with Mullvad\'s own words and what to do', six.ok === false &&
		six.error.code == 'device_limit' && index(six.error.message, 'Maximum number of devices reached') >= 0 &&
		index(six.error.message, 'remove one') >= 0, sprintf('%J', six));

	let l = MV.list_devices(e.b.account());
	eq('list_devices() answers id, name and creation time', l.devices[0], {
		id: e.world.devices[0].id, name: e.world.devices[0].name, created_at: e.j.now });
	let rm = MV.remove_device(e.b.account(), e.world.devices[4].id);
	ok('remove_device() deletes a device', rm.ok === true && length(e.world.devices) == 4);
	eq('a device id that is not one is refused before any request',
		MV.remove_device(e.b.account(), '../accounts/me').error.code, 'invalid_input');

	let u = MV.unregister_key(e.b.instance('main'), ra.registration);
	ok('unregister_key() deletes the instance\'s device', u.ok === true &&
		by_id(e.world.devices, ra.registration.id) == null, sprintf('%J', u));
	ok('twice is fine', MV.unregister_key(e.b.instance('main'), ra.registration).ok === true);
	ok('a registration without an id has nothing to remove', MV.unregister_key(e.b.instance('main'), {}).ok === true);
	MV.logout(e.b.account());
	let u2 = MV.unregister_key(e.b.instance('i2'), { id: e.world.devices[0].id });
	ok('without a session the device cannot be removed, and says why', u2.ok === false &&
		u2.error.code == 'not_logged_in', sprintf('%J', u2));
}

// ── a device address without its prefix ──────────────────────────────────
{
	// The app parses the addresses as networks ("10.x.y.z/32"); should the
	// API ever answer bare addresses, they are one address each.
	let e = signed_in({ bare_addresses: true });
	let r = MV.register_key(e.b.instance('main'), { public_key: KEYS[0] }, null);
	eq('bare device addresses are taken as /32 and /128', r.ok ? r.registration.addresses : r,
		[ e.world.devices[0].ipv4 + '/32', e.world.devices[0].ipv6 + '/128' ]);
	eq('and make a valid registration', r.ok ? C.validate_registration(r.registration, MV.capabilities) : r, []);
}

// ── time ─────────────────────────────────────────────────────────────────
{
	// Derived from the clock, written the ways the API writes it.
	let t0 = time();
	let iso = W.rfc3339(t0);
	eq('RFC 3339 with an offset', API.epoch(iso), t0);
	eq('with Z and fractions', API.epoch(replace(iso, '+00:00', '.123456Z')), t0);
	eq('a negative offset is behind UTC', API.epoch(replace(W.rfc3339(t0 - 7200), '+00:00', '-02:00')), t0);
	eq('anything else is null', [ API.epoch('tomorrow'), API.epoch(null), API.epoch(substr(iso, 0, 10)) ],
		[ null, null, null ]);
	let t = time();
	eq('the world\'s timestamps read back exactly', API.epoch(W.rfc3339(t)), t);
}

// ── peer over TCP ────────────────────────────────────────────────────────
// A relay takes WireGuard packets in TCP at its own address. The framing
// carries no port, and the port is what picks the exit of a multihop.
{
	let e = env();
	let s = servers_of(e);
	let exit = by_id(s, 'se-got-wg-001'), entry = by_id(s, 'se-mma-wg-001');
	let host = exit.endpoints[0].host;
	let n = length(e.j.requests);

	eq('one transport, UDP over TCP, for standard connections only', MV.capabilities.transports,
		[ { id: 'tcp', mode: 'udp2tcp', hop_modes: [ 'standard' ] } ]);

	let plain = MV.peer(e.b.instance('main'), exit, 'standard', null).peer;
	let r = MV.peer(e.b.instance('main'), exit, 'standard', null, 'tcp');
	eq('standard over TCP: the peer of plain UDP, and the relay at port 443 of the relay\'s own address',
		r.peer, { ...plain, relay: { host: host, port: 443 } });
	eq('and the core takes it', C.validate_peer(r.peer, 'tcp'), []);
	eq('no transport, said or left out, is plain UDP',
		MV.peer(e.b.instance('main'), exit, 'standard', null, null).peer, plain);

	// The port option is the UDP port of a single hop.
	let moved = env(null, { port: 53 });
	eq('the port option does not reach the relay',
		MV.peer(moved.b.instance('main'), exit, 'standard', null, 'tcp').peer?.relay, { host: host, port: 443 });

	for (let c in [ [ entry, 'with an entry relay' ], [ null, 'without one' ] ]) {
		let m = MV.peer(e.b.instance('main'), exit, 'multihop', c[0], 'tcp');
		ok(sprintf('multihop over TCP is refused, %s, and says that TCP carries no port', c[1]),
			m.ok === false && m.error.code == 'invalid_input' && index(m.error.message, 'TCP') >= 0 &&
			index(m.error.message, 'port') >= 0, sprintf('%J', m));
	}
	let x = MV.peer(e.b.instance('main'), exit, 'standard', entry, 'tcp');
	ok('an entry relay is refused over TCP too', x.ok === false && x.error.code == 'invalid_input', sprintf('%J', x));

	for (let transport in [ 'udp', 'udp2tcp', 'tls', '' ]) {
		let w = MV.peer(e.b.instance('main'), exit, 'standard', null, transport);
		ok(sprintf('transport "%s", which Mullvad does not offer, is refused', transport),
			w.ok === false && w.error.code == 'invalid_input' && index(w.error.message, 'transport') >= 0,
			sprintf('%J', w));
	}

	for (let odd_host in [ '2001:db8::1', '127.0.0.1' ]) {
		let odd = json(sprintf('%J', exit));
		odd.endpoints[0].host = odd_host;
		let t = MV.peer(e.b.instance('main'), odd, 'standard', null, 'tcp');
		ok(sprintf('a relay at %s cannot be used over TCP', odd_host),
			t.ok === false && t.error.code == 'invalid_input' && index(t.error.message, 'IPv4') >= 0, sprintf('%J', t));
		eq(sprintf('and over plain UDP it is answered as before (%s)', odd_host),
			MV.peer(e.b.instance('main'), odd, 'standard', null).peer?.endpoint_host, odd_host);
	}
	eq('none of this asks the API', length(e.j.requests), n);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL MULLVAD TESTS PASSED');
exit(fails ? 1 : 0);
