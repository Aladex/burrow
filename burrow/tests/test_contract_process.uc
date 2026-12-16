#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The parts of the contract that describe a process tunnel (a supervised
// userspace engine on a TUN instead of a WireGuard peer), the device-code
// sign-in and the form-encoded request body: one test per rule, through
// burrow.contract. Run via tests/run.sh.

'use strict';

const C = require('burrow.contract');

let fails = 0;
function ok(l, cond, extra) {
	if (cond)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s%s\n', l, extra ? sprintf(' %J', extra) : '');
	}
}
function clean(l, problems) { ok(l, type(problems) == 'array' && length(problems) == 0, problems); }
function caught(l, problems, needle) {
	let hit = false;
	for (let p in (problems || []))
		if (index(p, needle) >= 0)
			hit = true;
	ok(l, hit, problems);
}
function copy(v) { return json(sprintf('%J', v)); }

const KEY = 'ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGk=';

// A WireGuard provider's capabilities, as every provider in the tree has them.
const WG_CAPS = {
	login: 'token',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ],
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.0.0.1' ] } ],
	device_limit: null,
	key_source: 'core',
	servers_need_login: false,
	features: [],
	options: []
};

// A process provider's: no key source, one engine, a device-code sign-in.
const PROC_CAPS = {
	login: 'device_code',
	tunnel: { kind: 'process', engine: 'trusttunnel' },
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
	ipv6: 'none',
	dns: [ { id: 'plain', v4: [ '198.51.100.53' ] } ],
	device_limit: null,
	servers_need_login: true,
	features: [],
	options: []
};

function fn() {}
function wg_provider() {
	return { contract_version: C.CONTRACT_VERSION, id: 'demo', name: 'Demo', capabilities: copy(WG_CAPS),
		session_status: fn, login: fn, logout: fn, fetch_servers: fn, register_key: fn,
		unregister_key: fn, peer: fn };
}
function proc_provider() {
	return { contract_version: C.CONTRACT_VERSION, id: 'demoproc', name: 'Demo process', capabilities: copy(PROC_CAPS),
		session_status: fn, login: fn, logout: fn, fetch_servers: fn, register_key: fn,
		unregister_key: fn, tunnel: fn, credentials: fn };
}

// ── tunnel kind ──────────────────────────────────────────────────────────
ok('no tunnel capability is a WireGuard provider', C.tunnel_kind(WG_CAPS) == 'wireguard');
ok('an explicit wireguard tunnel is a WireGuard provider',
	C.tunnel_kind({ ...copy(WG_CAPS), tunnel: { kind: 'wireguard' } }) == 'wireguard');
ok('a process tunnel is a process provider', C.tunnel_kind(PROC_CAPS) == 'process');
ok('capabilities that are not an object are WireGuard (the validator refuses them anyway)',
	C.tunnel_kind(null) == 'wireguard');

// ── capabilities ─────────────────────────────────────────────────────────
clean('a WireGuard provider without a tunnel capability is still valid', C.validate_capabilities(WG_CAPS));
clean('a process provider is valid', C.validate_capabilities(PROC_CAPS));
{
	let c = copy(WG_CAPS);
	c.tunnel = { kind: 'wireguard' };
	clean('a WireGuard provider may state its kind', C.validate_capabilities(c));
	c.tunnel = { kind: 'wireguard', engine: 'trusttunnel' };
	caught('a WireGuard tunnel naming an engine is caught', C.validate_capabilities(c), 'engine');
	c.tunnel = { kind: 'ipsec' };
	caught('an unknown tunnel kind is caught', C.validate_capabilities(c), 'tunnel.kind');
	c.tunnel = 'process';
	caught('a tunnel given as text is caught', C.validate_capabilities(c), 'tunnel must be an object');

	c = copy(PROC_CAPS);
	c.tunnel.engine = 'nosuchengine';
	caught('a process tunnel with an unknown engine is caught', C.validate_capabilities(c), 'engine');
	delete c.tunnel.engine;
	caught('a process tunnel without an engine is caught', C.validate_capabilities(c), 'engine');

	c = copy(PROC_CAPS);
	c.key_source = 'core';
	caught('a process provider naming a key source is caught', C.validate_capabilities(c), 'key_source');
	c = copy(WG_CAPS);
	delete c.key_source;
	caught('a WireGuard provider without a key source is still caught', C.validate_capabilities(c), 'key_source');

	c = copy(PROC_CAPS);
	push(c.hop_modes, { id: 'multi', entry: 'select', ipv6: false });
	caught('a process provider with an entry-select hop mode is caught', C.validate_capabilities(c), 'entry');
	c = copy(PROC_CAPS);
	c.dns = [ { id: 'device', from_registration: true } ];
	caught('a process provider taking resolvers from the registration is caught',
		C.validate_capabilities(c), 'from_registration');
	c = copy(PROC_CAPS);
	c.ipv6 = 'all';
	caught('a process provider with tunnel IPv6 is caught', C.validate_capabilities(c), 'ipv6');
	c = copy(PROC_CAPS);
	c.device_limit = 10;
	caught('a process provider with a device limit is caught', C.validate_capabilities(c), 'device_limit');
}

// ── login kinds ──────────────────────────────────────────────────────────
ok('device_code is a login type', index(C.LOGIN_TYPES, 'device_code') >= 0);
{
	let c = copy(WG_CAPS);
	c.login = 'device_code';
	clean('a WireGuard provider may sign in with a device code too', C.validate_capabilities(c));
	c.login = 'device-code';
	caught('a misspelt login type is still caught', C.validate_capabilities(c), 'login');
}

// ── provider module ──────────────────────────────────────────────────────
clean('a WireGuard provider module is valid', C.validate_provider(wg_provider()));
clean('a process provider module is valid', C.validate_provider(proc_provider()));
ok('a WireGuard provider must still have peer()',
	index(C.required_functions(WG_CAPS), 'peer') >= 0 &&
	index(C.required_functions(WG_CAPS), 'tunnel') < 0);
ok('a process provider must have tunnel() and credentials() and not peer()',
	index(C.required_functions(PROC_CAPS), 'tunnel') >= 0 &&
	index(C.required_functions(PROC_CAPS), 'credentials') >= 0 &&
	index(C.required_functions(PROC_CAPS), 'peer') < 0);
for (let f in [ 'tunnel', 'credentials' ]) {
	let p = proc_provider();
	delete p[f];
	caught('a process provider without ' + f + '() is caught', C.validate_provider(p), f + '()');
}
{
	let p = wg_provider();
	delete p.peer;
	caught('a WireGuard provider without peer() is caught', C.validate_provider(p), 'peer()');
	// The declared capability decides which functions are used; an export
	// beyond them is the module's own business, as it always was in contract 2.
	p = wg_provider();
	p.tunnel = fn;
	p.credentials = fn;
	clean('a WireGuard provider with unused tunnel() and credentials() exports is still valid', C.validate_provider(p));
	p = proc_provider();
	p.peer = fn;
	clean('a process provider with an unused peer() export is valid', C.validate_provider(p));
}
// The WireGuard fake as it ships, plus a helper that happens to be called
// credentials(): valid before process tunnels existed, valid now.
{
	push(REQUIRE_SEARCH_PATH, replace(sourcepath(), /\/[^\/]+$/, '') + '/fixtures/*.uc');
	let wg = loadfile(replace(sourcepath(), /\/[^\/]+$/, '') + '/fixtures/fake_provider.uc')();
	clean('the WireGuard fake provider is valid', C.validate_provider(wg));
	wg.credentials = function() { return { ok: true }; };
	clean('and stays valid with an extra credentials() export', C.validate_provider(wg));
}

// ── engines ──────────────────────────────────────────────────────────────
ok('the trusttunnel engine is registered', C.engine('trusttunnel') != null);
ok('an unknown engine is not', C.engine('nosuchengine') == null);
{
	clean('a test engine can be registered',
		C.register_engine('testeng', { options: { speed: { type: 'enum', values: [ 'a', 'b' ] }, quick: { type: 'bool' } } }));
	ok('and is then known', C.engine('testeng') != null);
	let c = copy(PROC_CAPS);
	c.tunnel.engine = 'testeng';
	clean('and a process provider may name it', C.validate_capabilities(c));
	caught('an engine id that is not an id is refused', C.register_engine('Bad Id', { options: {} }), 'engine id');
	caught('an engine option of an unknown type is refused',
		C.register_engine('testeng2', { options: { x: { type: 'float' } } }), 'type');
	caught('an enum engine option without values is refused',
		C.register_engine('testeng3', { options: { x: { type: 'enum' } } }), 'values');
	ok('a refused engine is not registered', C.engine('testeng2') == null && C.engine('testeng3') == null);
}

// ── servers of a process provider ────────────────────────────────────────
const PSERVER = {
	id: 'de-fra', name: 'Frankfurt', country: 'de', city: 'Frankfurt', city_code: 'de-frankfurt',
	hop_modes: [ 'standard' ], ipv6: false,
	endpoints: [ { host: '192.0.2.10', port: 443, server_name: 'de-fra-01.vpn.example.net' } ]
};
clean('a process server is valid', C.validate_server(PSERVER, PROC_CAPS));
{
	let s = copy(PSERVER);
	delete s.endpoints[0].server_name;
	caught('a process endpoint without a TLS name is caught', C.validate_server(s, PROC_CAPS), 'server_name');
	s = copy(PSERVER);
	s.endpoints[0].server_name = 'not a host name';
	caught('a TLS name that is not a host name is caught', C.validate_server(s, PROC_CAPS), 'server_name');
	s.endpoints[0].server_name = 'host.example.net\nevil.example.net';
	caught('a TLS name on two lines is caught', C.validate_server(s, PROC_CAPS), 'server_name');
	s = copy(PSERVER);
	s.endpoints[0].public_key = KEY;
	caught('a process endpoint carrying a WireGuard key is caught', C.validate_server(s, PROC_CAPS), 'public_key');
	s = copy(PSERVER);
	s.endpoints[0].host6 = '2001:db8::10';
	caught('a process endpoint with an IPv6 entry is caught', C.validate_server(s, PROC_CAPS), 'host6');
	s = copy(PSERVER);
	s.endpoints[0].hop_port = 444;
	caught('a process endpoint with a hop port is caught', C.validate_server(s, PROC_CAPS), 'hop_port');
	s = copy(PSERVER);
	s.endpoints[0].host = '2001:db8::10';
	caught('a process endpoint addressed over IPv6 is caught', C.validate_server(s, PROC_CAPS), 'IPv4');
	// The same record is not a WireGuard server: it has no key.
	caught('a process server is not a valid WireGuard server', C.validate_server(PSERVER, WG_CAPS), 'public_key');
	caught('nor a valid server when no capabilities are given', C.validate_server(PSERVER), 'public_key');
}

// ── tunnel ───────────────────────────────────────────────────────────────
const TUNNEL = { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 'de-fra-01.vpn.example.net',
	options: { upstream_protocol: 'http2', post_quantum: true } };
clean('a tunnel is valid', C.validate_tunnel(TUNNEL, PROC_CAPS));
{
	let t = copy(TUNNEL);
	t.options = {};
	clean('a tunnel with no engine options is valid (the driver has defaults)', C.validate_tunnel(t, PROC_CAPS));
	// A WireGuard peer is not a tunnel: a provider that mixed the two up is
	// told so on every field the peer carries.
	let peer = { endpoint_host: '192.0.2.10', endpoint_port: 51820, public_key: KEY,
		allowed_ips: [ '0.0.0.0/0' ], persistent_keepalive: 25 };
	caught('a WireGuard-shaped peer is not a tunnel', C.validate_tunnel(peer, PROC_CAPS), 'not a tunnel field');
	caught('and is told its TLS name is missing', C.validate_tunnel(peer, PROC_CAPS), 'server_name');
	t = copy(TUNNEL);
	t.public_key = KEY;
	caught('a tunnel carrying a key is caught', C.validate_tunnel(t, PROC_CAPS), 'public_key');
	t = copy(TUNNEL);
	t.password = 'secret-pw-1234';
	caught('a tunnel carrying a secret field is caught', C.validate_tunnel(t, PROC_CAPS), 'not a tunnel field');
	t = copy(TUNNEL);
	t.endpoint_host = '2001:db8::10';
	caught('an IPv6 endpoint is caught (outer IPv6 is refused)', C.validate_tunnel(t, PROC_CAPS), 'IPv4');
	t.endpoint_host = 'de-fra-01.vpn.example.net';
	caught('an endpoint given as a name is caught', C.validate_tunnel(t, PROC_CAPS), 'endpoint_host');
	t = copy(TUNNEL);
	t.endpoint_port = '443';
	caught('a port given as text is caught', C.validate_tunnel(t, PROC_CAPS), 'endpoint_port');
	t = copy(TUNNEL);
	t.options.upstream_protocol = 'http9';
	caught('an engine option outside its values is caught', C.validate_tunnel(t, PROC_CAPS), 'upstream_protocol');
	t = copy(TUNNEL);
	t.options.post_quantum = 'yes';
	caught('a boolean engine option given as text is caught', C.validate_tunnel(t, PROC_CAPS), 'post_quantum');
	t = copy(TUNNEL);
	t.options.tls_profile = 'edge';
	caught('a TLS fingerprint the engine does not take is caught', C.validate_tunnel(t, PROC_CAPS), 'tls_profile');
	for (let fp in [ 'chrome', 'firefox', 'safari', 'okhttp' ]) {
		t = copy(TUNNEL);
		t.options.tls_profile = fp;
		ok('a TLS fingerprint the engine takes passes: ' + fp, length(C.validate_tunnel(t, PROC_CAPS)) == 0,
			C.validate_tunnel(t, PROC_CAPS));
	}
	t = copy(TUNNEL);
	t.options.killswitch_enabled = false;
	caught('an option the engine does not declare is caught', C.validate_tunnel(t, PROC_CAPS), 'killswitch_enabled');
	t = copy(TUNNEL);
	t.options = 'http2';
	caught('options given as text are caught', C.validate_tunnel(t, PROC_CAPS), 'options');
	caught('a tunnel for a WireGuard provider is caught', C.validate_tunnel(TUNNEL, WG_CAPS), 'process');
	caught('a tunnel that is not an object is caught', C.validate_tunnel('x', PROC_CAPS), 'must be an object');
}

// ── credentials ──────────────────────────────────────────────────────────
const CRED = { username: 'user-token-Hq72Lp', password: 'pass-word-Zx81Mn', revision: '3.7' };
clean('credentials are valid', C.validate_credentials(CRED));
{
	let c = copy(CRED);
	delete c.revision;
	caught('credentials without a revision are caught', C.validate_credentials(c), 'revision');
	c = copy(CRED);
	c.revision = 'pass-word-Zx81Mn';
	caught('a revision that is the password is caught', C.validate_credentials(c), 'revision');
	c.revision = 'r.pass-word-Zx81Mn';
	caught('a revision that carries the password is caught', C.validate_credentials(c), 'revision');
	c.revision = 'user-token-Hq72Lp';
	caught('a revision that is the username is caught', C.validate_credentials(c), 'revision');
	c.revision = 'has space';
	caught('a revision with a space is caught', C.validate_credentials(c), 'revision');
	c = copy(CRED);
	c.password = '';
	caught('an empty password is caught', C.validate_credentials(c), 'password');
	c = copy(CRED);
	c.username = 'a\nb';
	caught('a username on two lines is caught', C.validate_credentials(c), 'username');
	c = copy(CRED);
	c.sni = 'x.example.net';
	caught('an extra field is caught', C.validate_credentials(c), 'not a credentials field');
	caught('credentials that are not an object are caught', C.validate_credentials(null), 'must be an object');
}

// ── registration of a process provider ───────────────────────────────────
{
	let r = { id: 'cred', expires_at: time() + 7 * 86400, refresh_at: time() + 5 * 86400 };
	clean('a process registration without key or addresses is valid', C.validate_registration(r, PROC_CAPS));
	caught('the same is not a WireGuard registration', C.validate_registration(r, WG_CAPS), 'addresses');
	let x = copy(r);
	x.addresses = [ '10.2.0.2/32' ];
	caught('a process registration carrying addresses is caught', C.validate_registration(x, PROC_CAPS), 'addresses');
	x = copy(r);
	x.private_key = KEY;
	caught('a process registration carrying a private key is caught', C.validate_registration(x, PROC_CAPS), 'private_key');
	x = copy(r);
	x.public_key = KEY;
	caught('a process registration carrying a public key is caught', C.validate_registration(x, PROC_CAPS), 'public_key');
	x = copy(r);
	x.dns = { v4: [ '10.64.0.1' ] };
	caught('a process registration carrying dns is caught', C.validate_registration(x, PROC_CAPS), 'dns');
	x = copy(r);
	x.refresh_at = x.expires_at + 1;
	caught('a refresh after the expiry is still caught', C.validate_registration(x, PROC_CAPS), 'refresh_at');
}

// ── session status ───────────────────────────────────────────────────────
{
	let st = { logged_in: false, action: 'login', pending_action: 'device_pending', session_epoch: 0 };
	clean('a device-code status with a pending sign-in is valid', C.validate_status(st, PROC_CAPS));
	clean('and the same without capabilities', C.validate_status(st));
	clean('a signed-in status may report a pending re-sign-in',
		C.validate_status({ logged_in: true, pending_action: 'device_pending', session_epoch: 4 }, PROC_CAPS));
	caught('a pending sign-in reported by a provider that does not sign in with a device code is caught',
		C.validate_status({ logged_in: false, pending_action: 'device_pending' }, WG_CAPS), 'pending_action');
	caught('a pending action that is not an id is caught',
		C.validate_status({ logged_in: false, pending_action: 'Device Pending' }, PROC_CAPS), 'pending_action');
	caught('a negative session epoch is caught',
		C.validate_status({ logged_in: true, session_epoch: -1 }, PROC_CAPS), 'session_epoch');
	caught('a session epoch given as text is caught',
		C.validate_status({ logged_in: true, session_epoch: '4' }, PROC_CAPS), 'session_epoch');
	clean('a WireGuard provider\'s status is unchanged', C.validate_status({ logged_in: true, account: 'a' }, WG_CAPS));
}

// ── device-code sign-in ──────────────────────────────────────────────────
ok('the device-code steps are start, poll, resume and cancel',
	sprintf('%J', C.DEVICE_CODE_STEPS) == sprintf('%J', [ 'start', 'poll', 'resume', 'cancel' ]));
{
	let next = { step: 'confirm', data: { user_code: 'ABCD-EFGH',
		verification_uri: 'https://auth.example.net/device',
		verification_uri_complete: 'https://auth.example.net/device?user_code=ABCD-EFGH',
		expires_at: time() + 1799, interval: 10 } };
	clean('a device-code confirm step is valid', C.validate_device_code_next(next));
	let n = copy(next);
	n.step = 'proof';
	caught('a device-code step other than confirm is caught', C.validate_device_code_next(n), 'confirm');
	n = copy(next);
	delete n.data.user_code;
	caught('a confirm step without a user code is caught', C.validate_device_code_next(n), 'user_code');
	n = copy(next);
	n.data.verification_uri = 'http://auth.example.net/device';
	caught('a verification URI that is not https is caught', C.validate_device_code_next(n), 'verification_uri');
	n = copy(next);
	n.data.verification_uri_complete = 'javascript:alert(1)';
	caught('a complete verification URI that is not https is caught', C.validate_device_code_next(n),
		'verification_uri_complete');
	n = copy(next);
	delete n.data.verification_uri_complete;
	clean('the complete verification URI is optional', C.validate_device_code_next(n));
	n = copy(next);
	n.data.interval = 0;
	caught('a zero polling interval is caught', C.validate_device_code_next(n), 'interval');
	n = copy(next);
	n.data.expires_at = 'soon';
	caught('an expiry given as text is caught', C.validate_device_code_next(n), 'expires_at');
	n = copy(next);
	n.data.device_code = 'secret-device-code-1234';
	caught('a confirm step handing the device code to the browser is caught', C.validate_device_code_next(n),
		'device_code');
}

// ── form-encoded request bodies ──────────────────────────────────────────
ok('unreserved characters pass unchanged',
	C.encode_form({ a: 'AZaz09-._~' }) == 'a=AZaz09-._~');
ok('a space is %20, never +', C.encode_form({ q: 'a b' }) == 'q=a%20b');
ok('+ & % = are escaped', C.encode_form({ v: '+&%=' }) == 'v=%2B%26%25%3D');
ok('a key is escaped like a value', C.encode_form({ 'k&k=k': 'v' }) == 'k%26k%3Dk=v');
ok('fields keep their order and are joined with &',
	C.encode_form({ client_id: 'cli', scope: 'trust', response_type: 'device_code' }) ==
	'client_id=cli&scope=trust&response_type=device_code');
ok('UTF-8 bytes are escaped one by one', C.encode_form({ n: 'ä' }) == 'n=%C3%A4');
ok('a newline and a quote are escaped', C.encode_form({ n: 'a\n"b' }) == 'n=a%0A%22b');
ok('an empty value is allowed', C.encode_form({ e: '' }) == 'e=');
ok('an empty form is an empty body', C.encode_form({}) == '');
// Every byte, against a reference written independently of the encoder: the
// unreserved set spelled out character by character, and %XX built from a
// table of upper-case hex digits.
{
	const UNRESERVED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
	const HEX = '0123456789ABCDEF';
	let wrong = [];
	for (let b = 0; b < 256; b++) {
		let c = chr(b);
		let want = (index(UNRESERVED, c) >= 0 && b != 0) ? c
			: '%' + substr(HEX, b >> 4, 1) + substr(HEX, b & 15, 1);
		if (C.encode_form({ v: c }) != 'v=' + want)
			push(wrong, sprintf('0x%02X -> %s (want %s)', b, C.encode_form({ v: c }), want));
		// An object key cannot hold NUL in ucode, so 0x00 is checked as a value only.
		if (b != 0 && C.encode_form({ [c]: 'x' }) != want + '=x')
			push(wrong, sprintf('0x%02X as a name', b));
	}
	ok('every byte 0x00..0xFF encodes as the reference says, as a value and as a name', length(wrong) == 0, wrong);
}
clean('a form of strings is valid', C.validate_form({ grant_type: 'device_code', device_code: 'x y' }));
caught('a form that is not an object is caught', C.validate_form([ 'a' ]), 'form must be an object');
caught('a form value that is not a string is caught', C.validate_form({ interval: 10 }), 'interval');
caught('an empty form key is caught', C.validate_form({ '': 'v' }), 'name');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROCESS CONTRACT TESTS PASSED');
exit(fails ? 1 : 0);
