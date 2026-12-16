#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// What the AdGuard VPN provider makes of the service's answers: the
// locations as servers, the account's plan, the proxy credentials and the
// tunnel the core writes for an instance.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const H = loadfile(HERE + '/fixtures/adguard_harness.uc')();
const C = require('burrow.contract');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
		return true;
	}
	fails++;
	printf('FAIL %s\n', label);
	if (detail != null)
		printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	return false;
}
function code_of(r) {
	return (type(r) == 'object' && type(r.error) == 'object') ? r.error.code : null;
}
function by_city(list, city) {
	return filter(list || [], (s) => s.city == city)[0];
}

// ── capabilities ─────────────────────────────────────────────────────────
{
	let h = H.make();
	let c = h.P.capabilities;
	ok('id adguard, the name the user knows', h.P.id == 'adguard' && h.P.name == 'AdGuard VPN');
	ok('a process tunnel on the trusttunnel engine, signed in with a device code',
		c.tunnel.kind == 'process' && c.tunnel.engine == 'trusttunnel' && c.login == 'device_code');
	ok('one hop mode, no entry, no IPv6 anywhere', sprintf('%J', c.hop_modes) ==
		sprintf('%J', [ { id: 'standard', entry: 'none', ipv6: false } ]) && c.ipv6 == 'none');
	ok('no device limit: none can be seen or freed', c.device_limit === null);
	ok('a provider list, which needs a sign-in, with plan tiers', c.servers_need_login === true &&
		c.servers_scope == 'provider' && c.tiered === true);
	ok('the filtering and the unfiltered resolvers', sprintf('%J', c.dns) == sprintf('%J', [
		{ id: 'adguard', v4: [ '94.140.14.14', '94.140.15.15' ] },
		{ id: 'adguard_unfiltered', v4: [ '94.140.14.140', '94.140.14.141' ] } ]), c.dns);
	let o = {};
	for (let x in c.options)
		o[x.name] = x;
	ok('options: protocol http2|http3 (http2), post_quantum (on), per instance',
		o.protocol && o.protocol.scope == 'instance' && sprintf('%J', o.protocol.values) == '[ "http2", "http3" ]' &&
		o.protocol.default == 'http2' && o.post_quantum && o.post_quantum.type == 'bool' &&
		o.post_quantum.default === true && o.post_quantum.scope == 'instance', c.options);
	ok('option tls_profile per instance: chrome by default, the fingerprints the engine takes',
		o.tls_profile && o.tls_profile.scope == 'instance' && o.tls_profile.type == 'enum' &&
		o.tls_profile.default == 'chrome' && o.tls_profile.values[0] == 'chrome' &&
		sprintf('%J', o.tls_profile.values) == sprintf('%J', C.ENGINES.trusttunnel.options.tls_profile.values), o.tls_profile);
	ok('option app_version per account, a pinned default it matches',
		o.app_version && o.app_version.scope == 'account' && o.app_version.default == '2.12.0.3' &&
		match(o.app_version.default, o.app_version.pattern) != null && match('1.2.3a', o.app_version.pattern) == null &&
		match('1' + sprintf('%32s', '') , o.app_version.pattern) == null, o.app_version);
	ok('the module is a valid provider', !length(C.validate_provider(h.P)), C.validate_provider(h.P));
}

// ── locations ────────────────────────────────────────────────────────────
{
	let h = H.make();
	let r0 = h.P.fetch_servers(h.A());
	ok('fetch_servers before a sign-in: not_logged_in, no request', code_of(r0) == 'not_logged_in' && !length(h.w.log));
	h.signin();
	let r = h.P.fetch_servers(h.A());
	ok('fetch_servers succeeds', r && r.ok === true, r);
	let list = r.servers || [];
	ok('every server is valid for the provider', !length(C.validate_servers(list, h.P.capabilities)),
		C.validate_servers(list, h.P.capabilities));
	let req = filter(h.w.log, (x) => x.kind == 'locations')[0];
	let a = h.acct();
	ok('the request: GET locations with app_id, the vpn token and language=en, nothing else',
		req && req.method == 'GET' && sprintf('%J', req.keys) == '[ "app_id", "token", "language" ]' &&
		req.query.app_id == a.app_id && req.query.token == a.session.vpn_token && req.query.language == 'en', req);
	let fra = by_city(list, 'Frankfurt');
	ok('a location becomes a server: the id from its base64 id, its country and city',
		fra && fra.id == 'REUtRlJBLTAx' && fra.country == 'de' && fra.city == 'Frankfurt' &&
		fra.city_code == 'de-frankfurt' && fra.name == 'Frankfurt', fra);
	ok('its endpoint: the IPv4 address, port 443 and the domain name the certificate carries',
		fra && sprintf('%J', fra.endpoints) == sprintf('%J', [ { host: '192.0.2.10', port: 443,
			server_name: 'de-fra-01.example-vpn.invalid' } ]), fra ? fra.endpoints : null);
	ok('the endpoint\'s domain name is an alias a pin can use', fra && sprintf('%J', fra.aliases) ==
		'[ "de-fra-01.example-vpn.invalid" ]', fra ? fra.aliases : null);
	ok('its position, no IPv6, one hop mode', fra && fra.latitude == 50.1109 && fra.longitude == 8.6821 &&
		fra.ipv6 === false && sprintf('%J', fra.hop_modes) == '[ "standard" ]', fra);
	ok('a location on every plan: tier 0, marked free', fra && fra.tier == 0 && index(fra.features || [], 'free') >= 0, fra);
	let nyc = by_city(list, 'New York');
	ok('a premium location: tier 1, not free', nyc && nyc.tier == 1 && index(nyc.features || [], 'free') < 0, nyc);
	ok('a base64 id with "+", "/" and "=" becomes a server id the core takes, the same every time',
		nyc && nyc.id == 'VVMtTllDKzAx_w' && match(nyc.id, /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/) != null, nyc ? nyc.id : null);
	ok('a city of several words gets one slug', nyc && nyc.city_code == 'us-new-york', nyc);
	let vir = by_city(list, 'Andorra la Vella');
	ok('a virtual location is kept', vir != null && vir.tier == 1, list);
	ok('a location whose only endpoint has no IPv4 address is left out', by_city(list, 'Stockholm') == null);
	ok('four servers in all', length(list) == 4, map(list, (s) => s.id));
	ok('the list is the same on a second fetch', sprintf('%J', h.P.fetch_servers(h.A()).servers) == sprintf('%J', list));

	// What does not read is not an empty list.
	for (let body in [ {}, { locations: 'x' }, { locations: [] }, { locations: [ { id: 'x' } ] }, 'not json' ]) {
		h.w.locations_body = body;
		let rb = h.P.fetch_servers(h.A());
		ok(sprintf('an answer with no usable location (%J) is an error, not an empty list', body),
			rb && rb.ok === false && code_of(rb) == 'provider', rb);
	}
	h.w.locations_body = null;
	// Damaged entries next to good ones: the good ones stay.
	let broken = [ { id: 'QkFELTAx', country_code: 'XXX', city_name: 'Nowhere', premium_only: false,
		endpoints: [ { domain_name: 'bad.example-vpn.invalid', ipv4_address: '192.0.2.99' } ] },
		{ id: 'QkFELTAy', country_code: 'FR', city_name: 'Paris', premium_only: false,
		  endpoints: [ { domain_name: 'not a host name', ipv4_address: '192.0.2.98' } ] },
		{ id: 'QkFELTAz', country_code: 'FR', city_name: 'Lyon', premium_only: false,
		  endpoints: [ { domain_name: 'fr-lyo.example-vpn.invalid', ipv4_address: '300.0.2.97' } ] },
		{ id: '', country_code: 'FR', city_name: 'Nice', premium_only: false,
		  endpoints: [ { domain_name: 'fr-nic.example-vpn.invalid', ipv4_address: '192.0.2.96' } ] },
		H.W.LOCATIONS[0], H.W.LOCATIONS[0] ];
	h.w.locations_body = { locations: broken };
	let rd = h.P.fetch_servers(h.A());
	ok('entries that do not read are left out, the rest kept, a repeated id once',
		rd && rd.ok === true && length(rd.servers) == 1 && rd.servers[0].id == 'REUtRlJBLTAx', rd);
	h.w.locations_body = null;

	// Refusals and failures.
	for (let sc in [ [ 'network_down', 'network' ], [ 'server_error', 'network' ], [ 'rate_limited', 'rate_limited' ] ]) {
		h.w.scenario = sc[0];
		ok(sprintf('fetch_servers under %s: %s', sc[0], sc[1]), code_of(h.P.fetch_servers(h.A())) == sc[1]);
	}
	h.w.scenario = 'session_expired';
	let rx = h.P.fetch_servers(h.A());
	h.w.scenario = 'ok';
	ok('a vpn token the service refuses: session_expired, and the session is gone', code_of(rx) == 'session_expired' &&
		h.acct().session == null && h.P.session_status(h.A()).logged_in === false, rx);
}

// ── account_info: the plan, from the license ─────────────────────────────
{
	let h = H.make();
	ok('account_info before a sign-in: not_logged_in', code_of(h.P.account_info(h.A())) == 'not_logged_in');
	h.signin();
	let n0 = length(h.w.log);
	let r = h.P.account_info(h.A());
	ok('a premium license (it has a license key): tier 1', r && r.ok === true && r.account.tier == 1 &&
		r.account.expires_at == h.acct().session.license.expires_at, r);
	ok('and no request: the license was read with the sign-in', length(h.w.log) == n0);
	ok('no device count is claimed: the service does not count the router\'s engines',
		r.account.devices_used == null && r.account.devices_max == null, r.account);
	let h2 = H.make();
	h2.w.license.premium = false;
	h2.signin();
	let r2 = h2.P.account_info(h2.A());
	ok('a free license: tier 0', r2 && r2.ok === true && r2.account.tier == 0 && r2.account.plan == 'free', r2);
	ok('account_info in an instance context is invalid_input', code_of(h2.P.account_info(h2.I())) == 'invalid_input');
}
{
	// What the stored license says of itself, read with the sign-in or the
	// daily license read: its status and how many devices it allows. No
	// request, and nothing the license does not say.
	let h = H.make();
	h.signin();
	let n0 = length(h.w.log);
	let r = h.P.account_info(h.A());
	ok('the license\'s status and its devices allowed are reported, with no request',
		r.ok === true && r.account.license_status == 'VALID' && r.account.max_devices == 10 && length(h.w.log) == n0, r);
	let h2 = H.make();
	h2.w.license.status = 'LIMIT_EXCEEDED';
	h2.w.license.max_devices = 3;
	h2.signin();
	let r2 = h2.P.account_info(h2.A());
	ok('a license over its device limit (the sign-in still holds) says so', r2.ok === true &&
		r2.account.license_status == 'LIMIT_EXCEEDED' && r2.account.max_devices == 3, r2);
	for (let v in [
		[ 'no device count', null, 'VALID' ], [ 'a device count of 0', 0, 'VALID' ],
		[ 'a device count that is not a number', '10', 'VALID' ], [ 'a negative device count', -2, 'VALID' ],
		[ 'a status that is not the service\'s word', 10, 'valid; rm' ], [ 'a status in lower case', 10, 'valid' ]
	]) {
		let a = h.acct();
		a.session.license.max_devices = v[1];
		a.session.license.status = v[2];
		h.put(a);
		let rv = h.P.account_info(h.A());
		let want_max = (v[1] === 10) ? 10 : null, want_status = (v[2] == 'VALID') ? 'VALID' : null;
		ok('a stored license with ' + v[0] + ': that field is null, never a guess, and the plan stays',
			rv.ok === true && rv.account.max_devices === want_max && rv.account.license_status === want_status &&
			rv.account.plan == 'premium', rv);
	}
}

// ── credentials ──────────────────────────────────────────────────────────
{
	let h = H.make();
	ok('register_key before a sign-in: not_logged_in', code_of(h.P.register_key(h.I(), null, null)) == 'not_logged_in');
	ok('credentials before a sign-in: not_logged_in', code_of(h.P.credentials(h.I())) == 'not_logged_in');
	let t0 = h.now();
	h.signin();
	let t1 = h.now();
	ok('credentials before any were fetched: provider', code_of(h.P.credentials(h.I())) == 'provider');
	ok('register_key with a key is invalid_input', code_of(h.P.register_key(h.I(), { public_key: 'x' }, null)) == 'invalid_input');
	ok('register_key in an account context is invalid_input', code_of(h.P.register_key(h.A(), null, null)) == 'invalid_input');
	let r = h.P.register_key(h.I(), null, null);
	let a = h.acct();
	let req = filter(h.w.log, (x) => x.kind == 'credentials')[0];
	ok('register_key fetches the account\'s credentials', r && r.ok === true && a.cred != null, r);
	ok('the request: POST with the query the measured requests carried, the app version from the option',
		req && req.method == 'POST' && sprintf('%J', req.keys) == sprintf('%J', [ 'app_id', 'token',
			'send_technical_interaction_data', 'send_crash_reports', 'version', 'language', 'system_language' ]) &&
		req.query.app_id == a.app_id && req.query.token == a.session.vpn_token && req.query.version == '2.12.0.3' &&
		req.query.send_crash_reports == 'false' && req.query.send_technical_interaction_data == 'false', req);
	ok('the registration: when they expire, renewed two days before, nothing else',
		r.registration.expires_at == h.now() + 604799 && r.registration.refresh_at == h.now() + 604799 - 2 * 86400 &&
		!length(C.validate_registration(r.registration, h.P.capabilities)), r.registration);
	let c = h.P.credentials(h.I());
	ok('credentials: the vpn token and the proxy password, with a revision', c && c.ok === true &&
		c.credentials.username == a.session.vpn_token && c.credentials.password == a.cred.password &&
		!length(C.validate_credentials(c.credentials)), c);
	ok('the pair is stored whole with what it belongs to', a.cred.username == a.session.vpn_token &&
		a.cred.session_epoch == a.session.epoch && a.cred.app_id_gen == a.app_id_gen, a.cred);
	let n0 = length(h.w.log);
	let r2 = h.P.register_key(h.I('second'), null, null);
	ok('fresh credentials are not fetched again: the same registration, unchanged, no request',
		r2.ok === true && r2.changed === false && length(h.w.log) == n0 &&
		sprintf('%J', r2.registration) == sprintf('%J', r.registration), r2);
	// Close to their expiry: fetched again.
	h.b.set_now(r.registration.refresh_at + 1);
	h.P.register_key(h.I(), null, null);
	ok('within two days of their expiry they are fetched again', length(h.w.log) == n0 + 1);
	// The same pair from the service: the revision stays.
	let c2 = h.P.credentials(h.I());
	ok('the same pair again keeps its revision', c2.credentials.revision == c.credentials.revision, [ c, c2 ]);
	// A new pair: a new revision.
	h.w.cred_by_app = {};
	let rf = h.P.register_key(h.I(), null, null, { force: true });
	let c3 = h.P.credentials(h.I());
	ok('a forced renewal asks the service and a new pair gets a new revision', length(h.w.log) == n0 + 2 &&
		rf.changed === true && c3.credentials.password != c2.credentials.password &&
		c3.credentials.revision != c2.credentials.revision, [ rf, c3 ]);
	// A new sign-in after a logout, with the clock set back so that it
	// completes in the very second the first one did: the old pair is gone,
	// and the next one has a revision never handed out before.
	let revs = {};
	revs[c.credentials.revision] = true;
	revs[c3.credentials.revision] = true;
	h.P.logout(h.A());
	h.b.set_now(t0);
	h.signin();
	ok('the new sign-in completes in the same second as the first', h.now() == t1, [ t1, h.now() ]);
	h.P.register_key(h.I(), null, null);
	let c4 = h.P.credentials(h.I());
	ok('after a logout and a new sign-in in the same second, a new pair has a revision never handed out before',
		c4.ok === true && c4.credentials.password != c.credentials.password && !revs[c4.credentials.revision],
		[ revs, c4 ]);
	ok('unregister_key is a local no-op', h.P.unregister_key(h.I(), r.registration).ok === true &&
		length(h.w.log) == n0 + 2 + 5);
}
{
	// LIMIT_EXCEEDED on the credentials: the extension uses them; so does the router.
	let h = H.make();
	h.signin();
	h.w.cred_status = 'LIMIT_EXCEEDED';
	let r = h.P.register_key(h.I(), null, null);
	ok('credentials answered with LIMIT_EXCEEDED (a 400) are used', r && r.ok === true &&
		h.P.credentials(h.I()).ok === true, r);
	for (let st in [ 'EXPIRED', 'BLOCKED', 'NOT_EXISTS' ]) {
		let h2 = H.make();
		h2.signin();
		h2.w.cred_status = st;
		let r2 = h2.P.register_key(h2.I(), null, null);
		ok(sprintf('credentials refused with %s: account_inactive, nothing stored', st),
			code_of(r2) == 'account_inactive' && index(r2.error.message, st) >= 0 && h2.acct().cred == null, r2);
	}
	let h3 = H.make();
	h3.signin();
	h3.w.hook = (req, kind) => (kind == 'credentials') ? { status: 200, body: { license_status: 'VALID',
		result: { credentials: '', expires_in_sec: 10 } }, headers: {} } : null;
	ok('an answer without a password is a provider error, nothing stored',
		code_of(h3.P.register_key(h3.I(), null, null)) == 'provider' && h3.acct().cred == null);
	let h4 = H.make();
	h4.signin();
	h4.w.scenario = 'session_expired';
	let r4 = h4.P.register_key(h4.I(), null, null);
	ok('a vpn token refused while fetching credentials: session_expired, the session dropped',
		code_of(r4) == 'session_expired' && h4.acct().session == null, r4);
	// A new sign-in between the request and its answer: the answer is dropped.
	let h5 = H.make();
	h5.signin();
	h5.w.hook = function(req, kind) {
		if (kind == 'credentials') {
			h5.w.hook = null;
			h5.as(6300);
			h5.signin();
			h5.as(4100);
		}
		return null;
	};
	let r5 = h5.P.register_key(h5.I(), null, null);
	ok('credentials fetched for a session that was replaced meanwhile are dropped', h5.acct().cred == null &&
		r5.ok !== true, [ r5, h5.acct().cred ]);
}

// ── tunnel ───────────────────────────────────────────────────────────────
{
	let h = H.make();
	h.signin();
	let srv = by_city(h.P.fetch_servers(h.A()).servers, 'Frankfurt');
	let t = h.P.tunnel(h.I(), srv, 'standard', null);
	ok('tunnel: the endpoint, its TLS name and the engine options of the defaults', t && t.ok === true &&
		sprintf('%J', t.tunnel) == sprintf('%J', { endpoint_host: '192.0.2.10', endpoint_port: 443,
			server_name: 'de-fra-01.example-vpn.invalid', options: { upstream_protocol: 'http2', post_quantum: true } }), t);
	let h2 = H.make({ options: { protocol: 'http3', post_quantum: false, app_version: '2.12.0.3' } });
	let t2 = h2.P.tunnel(h2.I(), srv, 'standard', null);
	ok('protocol http3 and post_quantum off reach the engine options', t2 && t2.ok === true &&
		t2.tunnel.options.upstream_protocol == 'http3' && t2.tunnel.options.post_quantum === false, t2);
	ok('and the tunnel is valid for the engine', !length(C.validate_tunnel(t2.tunnel, h2.P.capabilities)));
	ok('the default fingerprint is not handed on: the engine keeps its own', t && t.ok === true &&
		!('tls_profile' in t.tunnel.options) && !('tls_profile' in t2.tunnel.options), [ t, t2 ]);
	for (let fp in [ 'firefox', 'safari', 'okhttp' ]) {
		let hf = H.make({ options: { protocol: 'http2', post_quantum: true, tls_profile: fp, app_version: '2.12.0.3' } });
		let tf = hf.P.tunnel(hf.I(), srv, 'standard', null);
		ok('fingerprint ' + fp + ' reaches the engine options, a valid tunnel', tf && tf.ok === true &&
			tf.tunnel.options.tls_profile == fp && !length(C.validate_tunnel(tf.tunnel, hf.P.capabilities)), tf);
	}
	{
		let hf = H.make({ options: { protocol: 'http2', post_quantum: true, tls_profile: 'edge', app_version: '2.12.0.3' } });
		let tf = hf.P.tunnel(hf.I(), srv, 'standard', null);
		ok('a fingerprint it does not offer is not handed on', tf && tf.ok === true && !('tls_profile' in tf.tunnel.options), tf);
	}
	ok('tunnel asks nothing of the service', !length(h2.w.log));
	ok('tunnel refuses an entry server', code_of(h.P.tunnel(h.I(), srv, 'standard', srv)) == 'invalid_input');
	ok('tunnel refuses another hop mode', code_of(h.P.tunnel(h.I(), srv, 'double', null)) == 'invalid_input');
	ok('tunnel refuses a server without endpoints', code_of(h.P.tunnel(h.I(), { hop_modes: [ 'standard' ], endpoints: [] },
		'standard', null)) == 'invalid_input');
	ok('tunnel in an account context is invalid_input', code_of(h.P.tunnel(h.A(), srv, 'standard', null)) == 'invalid_input');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD SERVER TESTS PASSED');
exit(fails ? 1 : 0);
