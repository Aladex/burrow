#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The NordVPN provider's own behaviour, on the scripted API
// (fixtures/nord_world.uc) and the ctx test double: what the contract suite
// cannot know about Nord — the token sign-in and where the token goes, a
// sign-out the secret store refuses, the assigned key and its address, the
// server list (paging, the WireGuard filter, what is dropped, the three
// hop-mode fleets, the hostname's country aliases, a refused public list,
// the IP-literal endpoints), the peer, and the capabilities Nord does not
// have.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/nord_world.uc')();
const NORD = require('burrow.provider.nord');
const SERVERS = require('burrow.provider.nord.servers');
const API = require('burrow.provider.nord.api');
const C = require('burrow.contract');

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

// A backing over a fresh world: { b, world }.
function env(opts) {
	let world = W.make(null, opts);
	let b = CTXD.make({ provider: 'nord', settings: function(i) { return { name: i, hop_mode: 'single' }; },
		options: {}, respond: world.respond });
	return { b: b, world: world };
}
function signed_in(opts) {
	let e = env(opts);
	NORD.login(e.b.account(), { token: W.TOKEN });
	return e;
}
function by_id(list, id) {
	for (let s in list)
		if (s.id == id)
			return s;
	return null;
}

// ── capabilities: what Nord has, and what it does not ─────────────────────
{
	let c = NORD.capabilities;
	eq('the capabilities are valid', C.validate_capabilities(c), []);
	eq('sign-in is a token', c.login, 'token');
	eq('no tunnel IPv6', c.ipv6, 'none');
	ok('and no hop mode carries IPv6', length(filter(c.hop_modes, (m) => m.ipv6 !== false)) == 0);
	eq('the hop modes are today\'s UCI values, single first', map(c.hop_modes, (m) => m.id),
		[ 'single', 'multihop', 'onion' ]);
	eq('Double VPN is a fixed-entry mode, the others one hop', map(c.hop_modes, (m) => m.entry),
		[ 'none', 'fixed', 'none' ]);
	eq('the key is assigned by the provider', c.key_source, 'provider');
	eq('no device limit', c.device_limit, null);
	eq('the server list needs no sign-in', c.servers_need_login, false);
	eq('the standard resolvers', c.dns[0], { id: 'standard', v4: [ '103.86.96.100', '103.86.99.100' ] });
	eq('the Threat Protection resolvers', c.dns[1], { id: 'threat', v4: [ '103.86.96.96', '103.86.99.99' ] });
	eq('and no other DNS variant', length(c.dns), 2);
	eq('no provider options, no feature tags', [ c.options, c.features ], [ [], [] ]);
}

// ── sign-in: the token is checked, then kept as the session ──────────────
{
	let e = env();
	let r = NORD.login(e.b.account(), { token: 'not-a-token' });
	ok('a malformed token is refused as bad credentials', r.ok === false && r.error.code == 'bad_credentials',
		sprintf('%J', r));
	ok('without asking the API', length(e.b.journal.requests) == 0);
	r = NORD.login(e.b.account(), { token: W.OTHER_TOKEN });
	ok('a token the API refuses is bad credentials', r.ok === false && r.error.code == 'bad_credentials' &&
		index(r.error.message, 'refused the access token') >= 0, sprintf('%J', r));
	ok('and nothing is stored', e.b.journal.secrets.token == null);
	ok('so there is no session', NORD.session_status(e.b.account()).logged_in === false);
	r = NORD.login(e.b.account(), { token: '  ' + W.TOKEN + '\n' });
	ok('a good token signs in (pasted with surrounding space)', r.ok === true, sprintf('%J', r));
	let req = e.b.journal.requests[length(e.b.journal.requests) - 1];
	ok('it was checked with the credentials call', req.url == API.CREDENTIALS_URL && req.method == 'GET');
	ok('the token went in the Authorization header as Basic token:<token>',
		req.headers.Authorization == 'Basic ' + b64enc('token:' + W.TOKEN) && index(req.url, W.TOKEN) < 0,
		sprintf('%J', req.headers));
	eq('the token is kept in the provider\'s secret store, and nothing else is',
		e.b.journal.secrets, { token: W.TOKEN });
	ok('the service username, password and key are not kept anywhere',
		index(sprintf('%J', e.b.journal.ever_secrets), W.SERVICE_PASSWORD) < 0 &&
		index(sprintf('%J', e.b.journal.ever_secrets), W.SERVICE_USER) < 0 &&
		index(sprintf('%J', e.b.journal.ever_secrets), W.PRIVATE_KEY) < 0);
	let st = NORD.session_status(e.b.account());
	ok('a stored token is the session', st.logged_in === true, sprintf('%J', st));
	let before = length(e.b.journal.requests);
	NORD.session_status(e.b.account());
	ok('the session status asks nothing', length(e.b.journal.requests) == before);
	ok('logout forgets the token', NORD.logout(e.b.account()).ok === true && e.b.journal.secrets.token == null &&
		NORD.session_status(e.b.account()).logged_in === false);
	ok('and asks nothing of the API', length(e.b.journal.requests) == before);
	ok('the log never carried the token', index(join('\n', e.b.journal.logs), W.TOKEN) < 0);
}

// ── the key: assigned, fetched with the stored token ─────────────────────
{
	let e = env();
	let r = NORD.register_key(e.b.instance('main'), null, null);
	ok('without a session there is no key', r.ok === false && r.error.code == 'not_logged_in', sprintf('%J', r));
	e = signed_in();
	r = NORD.register_key(e.b.instance('main'), null, null);
	ok('the key is the account\'s NordLynx key', r.ok === true && r.registration.private_key == W.PRIVATE_KEY,
		sprintf('%J', r));
	eq('the address is the one Nord gives every client', r.registration.addresses, [ '10.5.0.2/16' ]);
	eq('the registration is valid for these capabilities', C.validate_registration(r.registration, NORD.capabilities), []);
	ok('no expiry: the key does not age', r.registration.expires_at == null && r.registration.refresh_at == null);
	let again = NORD.register_key(e.b.instance('main'), null, r.registration);
	ok('a renewal fetches the same key again', again.ok === true && again.registration.private_key == W.PRIVATE_KEY);
	let other = NORD.register_key(e.b.instance('media'), null, null);
	ok('every instance gets the same key', other.registration.private_key == W.PRIVATE_KEY);
	r = NORD.register_key(e.b.instance('main'), { public_key: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=' }, null);
	ok('a key from the core is refused: Nord assigns its own', r.ok === false && r.error.code == 'invalid_input');
	r = NORD.register_key(e.b.account(), null, null);
	ok('outside an instance there is no key', r.ok === false && r.error.code == 'invalid_input');
	ok('there is nothing to unregister', NORD.unregister_key(e.b.instance('main'), again.registration).ok === true);

	// A token the dashboard revoked: no session any more.
	delete e.world.tokens[W.TOKEN];
	r = NORD.register_key(e.b.instance('main'), null, null);
	ok('a revoked token is an expired session', r.ok === false && r.error.code == 'session_expired' &&
		index(r.error.message, 'no longer accepts the stored access token') >= 0, sprintf('%J', r));
	ok('and is forgotten, so the user is asked again', e.b.journal.secrets.token == null &&
		NORD.session_status(e.b.account()).logged_in === false);

	// Cloudflare in front of the API.
	e = signed_in();
	e.world.scenario = 'rate_limited';
	r = NORD.register_key(e.b.instance('main'), null, null);
	ok('a rate-limit page is rate_limited, with its Retry-After', r.ok === false && r.error.code == 'rate_limited' &&
		r.error.retry_after == 60, sprintf('%J', r));
	ok('and keeps the session', e.b.journal.secrets.token != null);
	e.world.scenario = 'ok';
	let real = e.world.respond;
	e.world.respond = function(req) {
		return { status: 403, headers: { 'content-type': 'text/html' },
			body: '<html><body><h1>Error 1015</h1>You are being rate limited</body></html>' };
	};
	let b2 = CTXD.make({ provider: 'nord', options: {}, respond: e.world.respond });
	NORD.login(b2.account(), { token: W.TOKEN });
	ok('Cloudflare\'s 403 "error 1015" page at sign-in is rate limiting too, not a refused token',
		NORD.login(b2.account(), { token: W.TOKEN }).error.code == 'rate_limited');
	e.world.respond = real;

	// What the credentials call can answer instead of a key.
	let answers = [
		[ 'a body that is not JSON', { status: 200, body: 'not json', headers: {} } ],
		[ 'no key at all', { status: 200, body: { username: 'u' }, headers: {} } ],
		[ 'a key that is not a WireGuard key', { status: 200, body: { nordlynx_private_key: 'abc' }, headers: {} } ]
	];
	for (let a in answers) {
		let b3 = CTXD.make({ provider: 'nord', options: {}, respond: (req) => a[1] });
		b3.journal.secrets.token = W.TOKEN;
		let x = NORD.register_key(b3.instance('main'), null, null);
		ok('credentials with ' + a[0] + ' are a provider error, not a key', x.ok === false && x.error.code == 'provider',
			sprintf('%J', x));
	}
}

// ── a secret store that refuses deletes ──────────────────────────────────
// On the router the store answers false when its file cannot be read or
// written, or is locked by another process (burrow/ctx.uc). The shared
// double always deletes, so the refusal is put in front of it here.
function refusing_deletes(ctx) {
	let real = ctx.secrets;
	ctx.secrets = { get: real.get, set: real.set, delete: function(key) { return false; } };
	return ctx;
}
{
	let e = signed_in();
	let before = length(e.b.journal.requests);
	let r = NORD.logout(refusing_deletes(e.b.account()));
	ok('a logout whose token the store would not delete is no sign-out',
		r.ok === false && r.error.code == 'provider', sprintf('%J', r));
	eq('and a valid result', C.validate_result(r), []);
	ok('it says the token is still stored', type(r.error) == 'object' && index(r.error.message, 'still stored') >= 0,
		sprintf('%J', r));
	ok('the token is still there, so the session is too', e.b.journal.secrets.token == W.TOKEN &&
		NORD.session_status(e.b.account()).logged_in === true);
	ok('and nothing was asked of the API', length(e.b.journal.requests) == before);
	ok('with a store that deletes, the same sign-out works', NORD.logout(e.b.account()).ok === true &&
		NORD.session_status(e.b.account()).logged_in === false);

	// The expiry cleanup: the API refuses the token, and the store keeps it.
	let e2 = signed_in();
	delete e2.world.tokens[W.TOKEN];
	r = NORD.register_key(refusing_deletes(e2.b.instance('main')), null, null);
	ok('a refused token is still an expired session when the store will not forget it',
		r.ok === false && r.error.code == 'session_expired', sprintf('%J', r));
	eq('and a valid result', C.validate_result(r), []);
	ok('its message says the token could not be deleted',
		type(r.error) == 'object' && index(r.error.message, 'could not be deleted') >= 0, sprintf('%J', r));
	ok('and so does the log', length(filter(e2.b.journal.logs, (l) => index(l, 'could not be deleted') >= 0)) > 0,
		join('\n', e2.b.journal.logs));
	ok('and it is still there', e2.b.journal.secrets.token == W.TOKEN &&
		NORD.session_status(e2.b.account()).logged_in === true);
}

// ── the server list ───────────────────────────────────────────────────────
{
	let e = env();
	let r = NORD.fetch_servers(e.b.account());
	ok('the list is fetched without a session', r.ok === true, sprintf('%J', r));
	let list = r.servers;
	eq('the WireGuard servers of the sample, the one without WireGuard dropped', map(list, (s) => s.id),
		[ 'ee70.nordvpn.com', 'us9999.nordvpn.com', 'de-nl12.nordvpn.com', 'uk-fr11.nordvpn.com', 'nl-onion1.nordvpn.com' ]);
	eq('six records seen, five kept', [ e.b.journal.progress[0].loaded, length(list) ], [ 6, 5 ]);
	eq('every server is valid for the contract', C.validate_servers(list, NORD.capabilities), []);
	let req = e.b.journal.requests[0];
	ok('the list is asked for filtered to WireGuard, in large mode', req.large === true &&
		index(req.url, 'filters[servers_technologies][identifier]=wireguard_udp') > 0 && index(req.url, 'limit=250') > 0 &&
		index(req.url, 'offset=0') > 0, req.url);
	ok('one short page is the whole list', length(e.b.journal.requests) == 1);

	let ee = by_id(list, 'ee70.nordvpn.com'), dv = by_id(list, 'de-nl12.nordvpn.com'),
	    uk = by_id(list, 'uk-fr11.nordvpn.com'), onion = by_id(list, 'nl-onion1.nordvpn.com'),
	    us = by_id(list, 'us9999.nordvpn.com');
	eq('a server is its hostname, named as Nord names it', [ ee.id, ee.name ], [ 'ee70.nordvpn.com', 'Estonia #70' ]);
	eq('its endpoint is the station address, not the hostname, on 51820, with its key',
		ee.endpoints, [ { host: '192.0.2.10', port: 51820, public_key: 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE=' } ]);
	eq('the exit\'s country, city and the city code saved choices use', [ ee.country, ee.city, ee.city_code ],
		[ 'ee', 'Tallinn', 'ee-tallinn' ]);
	eq('a city with a space keeps its old code', us.city_code, 'us-newyork');
	// A line break in a name is dropped like any other character outside
	// a-z0-9, on every ucode: which ones a [^...] class takes in a line break
	// changed upstream (8a8b4d1, after the ucode of OpenWrt 24.10).
	eq('a line break in a city name is dropped too', SERVERS.city_code('us', 'New\nYork'), 'us-newyork');
	eq('its load', ee.load, 12);
	ok('no server forwards IPv6', length(filter(list, (s) => s.ipv6 !== false)) == 0);
	eq('ordinary servers are single hop', [ ee.hop_modes, us.hop_modes ], [ [ 'single' ], [ 'single' ] ]);
	eq('a Double VPN server is that mode only, entering in the first country', [ dv.hop_modes, dv.entry_country,
		dv.country ], [ [ 'multihop' ], 'de', 'nl' ]);
	eq('one entering in the United Kingdom enters in gb, the ISO code, though its hostname says uk',
		[ uk.hop_modes, uk.entry_country, uk.country, uk.city_code ], [ [ 'multihop' ], 'gb', 'fr', 'fr-paris' ]);
	ok('two Double VPN servers, each that mode only', length(filter(list, (s) => s.hop_modes[0] == 'multihop')) == 2);
	eq('an onion server is that mode only', onion.hop_modes, [ 'onion' ]);
	ok('only onion servers carry the onion mode', length(filter(list, (s) => index(s.hop_modes, 'onion') >= 0)) == 1);
	ok('and no ordinary server has an entry country', ee.entry_country == null && onion.entry_country == null);
	ok('nothing provider-private travels in the record', length(filter(list, (s) => s.raw != null || s.entry_name != null)) == 0);

	// Paging: 600 servers in pages of 250.
	let fleet = [];
	for (let i = 0; i < 600; i++)
		push(fleet, { hostname: sprintf('se%d.nordvpn.com', i + 1), station: sprintf('198.51.%d.%d', int(i / 250), i % 250 + 1),
			name: sprintf('Sweden #%d', i + 1), load: i % 100, status: 'online',
			locations: [ { country: { name: 'Sweden', code: 'SE', city: { name: 'Stockholm' } } } ],
			technologies: [ { identifier: 'wireguard_udp', metadata: [ { name: 'public_key',
				value: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=' } ] } ] });
	e = env({ servers: fleet });
	r = NORD.fetch_servers(e.b.account());
	ok('a list of 600 is read in full', r.ok === true && length(r.servers) == 600);
	eq('page by page, 250 at a time', map(e.b.journal.requests, (q) => match(q.url, /offset=([0-9]+)/)[1]),
		[ '0', '250', '500' ]);
	ok('reporting progress per page', length(e.b.journal.progress) == 3 && e.b.journal.progress[2].loaded == 600,
		sprintf('%J', e.b.journal.progress));
	e = env({ servers: slice(fleet, 0, 500) });
	r = NORD.fetch_servers(e.b.account());
	ok('a list that ends on a full page is confirmed by one empty page', r.ok === true && length(r.servers) == 500 &&
		length(e.b.journal.requests) == 3);
	// A page that fails half-way loses the whole refresh: the core keeps the
	// previous list.
	e = env({ servers: fleet });
	let n = 0, inner = e.world.respond;
	let b4 = CTXD.make({ provider: 'nord', options: {}, respond: function(req) {
		return (++n == 2) ? { status: 503, body: 'down', headers: {} } : inner(req);
	} });
	r = NORD.fetch_servers(b4.account());
	ok('a failed page fails the refresh', r.ok === false && r.error.code == 'network', sprintf('%J', r));

	// The list is public and fetched without a token: a refusal of it says
	// nothing about the session, and must not read as if it did.
	function list_refused(status) {
		return CTXD.make({ provider: 'nord', options: {}, respond: function(req) {
			return { status: status, body: { errors: { message: 'Forbidden' } }, headers: {} };
		} });
	}
	for (let status in [ 401, 403 ]) {
		let x = NORD.fetch_servers(list_refused(status).account());
		ok('a public list answered with ' + status + ' is a provider error, not an expired session',
			x.ok === false && x.error.code == 'provider', sprintf('%J', x));
		ok('its message names the status and sends nobody to sign in again',
			index(x.error.message, 'HTTP ' + status) >= 0 && index(x.error.message, 'stored access token') < 0 &&
			index(x.error.message, 'sign in again') < 0, x.error.message);
		eq('and a valid result', C.validate_result(x), []);
	}

	// What is dropped, and what is classified how.
	let base = json(sprintf('%J', W.sample()[0]));
	let variant = function(changes) {
		let s = json(sprintf('%J', base));
		for (let k, v in changes)
			s[k] = v;
		return SERVERS.normalize(s);
	};
	// A NUL byte: a regex ends the text at it on every ucode, and lc()/uc()
	// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so
	// such a value is refused before it is case-folded, on all of them.
	ok('a host name with a NUL is dropped', variant({ hostname: base.hostname + chr(0) + 'x' }) == null &&
		variant({ station: base.station + chr(0) }) == null);
	let nul_country = json(sprintf('%J', base));
	nul_country.locations[0].country.code = 'DE' + chr(0) + 'X';
	ok('so is one whose country code carries a NUL', SERVERS.normalize(nul_country) == null &&
		SERVERS.country_code('DE' + chr(0) + 'X') == '');
	ok('a server that is not online is dropped', variant({ status: 'offline' }) == null);
	ok('one with no status is kept, as the sample\'s records are', variant({ status: null }) != null &&
		variant({ status: 'online' }) != null);
	ok('a server without an IPv4 station is dropped', variant({ station: 'ee70.nordvpn.com' }) == null &&
		variant({ station: '2001:db8::1' }) == null && variant({ station: null }) == null);
	ok('a server without a usable key is dropped', variant({ technologies: [ { identifier: 'wireguard_udp',
		metadata: [ { name: 'public_key', value: 'short' } ] } ] }) == null);
	ok('a server without a country is dropped', variant({ locations: [] }) == null);
	ok('a load outside 0..100 is left out, not trusted', variant({ load: 250 }).load == null);
	eq('a Double VPN server known only by its name enters where its name says',
		SERVERS.resolve_entries([ variant({ hostname: 'xx7.nordvpn.com', name: 'Germany - Estonia #7' }) ],
			{ germany: 'de', estonia: 'ee' })[0].entry_country, 'de');
	eq('and is a Double VPN server', variant({ hostname: 'xx7.nordvpn.com', name: 'Germany - Estonia #7' }).hop_modes,
		[ 'multihop' ]);
	eq('one whose name says the United Kingdom enters in gb as well',
		SERVERS.resolve_entries([ variant({ hostname: 'xx9.nordvpn.com', name: 'United Kingdom - Estonia #9' }) ],
			{ 'united kingdom': 'gb', estonia: 'ee' })[0].entry_country, 'gb');
	eq('a pattern that names the exit country twice is an ordinary server',
		variant({ hostname: 'ee-ee3.nordvpn.com' }).hop_modes, [ 'single' ]);
	let britain = { name: 'United Kingdom', code: 'GB', city: { name: 'London' } };
	eq('also when both say uk: the entry is gb before it is compared',
		variant({ hostname: 'uk-uk3.nordvpn.com', name: 'United Kingdom #3', locations: [ { country: britain } ] }).hop_modes,
		[ 'single' ]);
	eq('and a location code the list gives as uk is exported as gb',
		variant({ hostname: 'uk1234.nordvpn.com', name: 'United Kingdom #1234',
			locations: [ { country: { name: 'United Kingdom', code: 'UK', city: { name: 'London' } } } ] }).country, 'gb');
	let names = {};
	SERVERS.note_country(names, { locations: [ { country: { name: 'United Kingdom', code: 'UK' } } ] });
	eq('and noted as gb under its name, for the servers known only by name', names, { 'united kingdom': 'gb' });
	eq('an onion server known by its name', variant({ hostname: 'ee99.nordvpn.com', name: 'Estonia Onion #2' }).hop_modes,
		[ 'onion' ]);
}

// ── the peer: the server's own address, port and key ─────────────────────
{
	let list = NORD.fetch_servers(env().b.account()).servers;
	let ctx = env().b.instance('main');
	let dv = by_id(list, 'de-nl12.nordvpn.com');
	let p = NORD.peer(ctx, dv, 'multihop', null);
	eq('a Double VPN peer is that server\'s own station, port and key', p.peer,
		{ endpoint_host: '192.0.2.30', endpoint_port: 51820, public_key: dv.endpoints[0].public_key,
		  allowed_ips: [ '0.0.0.0/0', '::/0' ], persistent_keepalive: 25 });
	eq('the peer is valid for the contract', C.validate_peer(p.peer), []);
	let onion = by_id(list, 'nl-onion1.nordvpn.com');
	ok('an onion server is no peer for an ordinary connection', NORD.peer(ctx, onion, 'single', null).error.code ==
		'invalid_input');
	ok('nor is an ordinary server one for Onion over VPN', NORD.peer(ctx, by_id(list, 'ee70.nordvpn.com'), 'onion', null)
		.error.code == 'invalid_input');
	ok('no Nord mode takes an entry server', NORD.peer(ctx, dv, 'multihop', by_id(list, 'ee70.nordvpn.com'))
		.error.code == 'invalid_input');
	ok('::/0 goes into the tunnel too, so IPv6 cannot leak around it',
		index(NORD.peer(ctx, onion, 'onion', null).peer.allowed_ips, '::/0') >= 0);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL NORD TESTS PASSED');
exit(fails ? 1 : 0);
