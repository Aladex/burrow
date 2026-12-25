#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The validators of burrow.contract, one property at a time. The contract
// suite (tests/contract/suite.uc) leans on these to check a provider, so a
// validator that accepts what the contract forbids would let every provider
// past that rule at once; each rule gets a value that keeps it and one that
// breaks it.

'use strict';

const C = require('burrow.contract');

let fails = 0;
function ok(l, c, extra) {
	if (c)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s%s\n', l, extra ? sprintf(' %J', extra) : '');
	}
}
// `problems` must be empty / must mention `needle`.
function clean(l, problems) { ok(l, length(problems) == 0, problems); }
function caught(l, problems, needle) {
	let hit = false;
	for (let p in problems)
		if (index(p, needle) >= 0)
			hit = true;
	ok(l, hit, problems);
}
function copy(v) { return json(sprintf('%J', v)); }
function eq(l, got, want) { ok(l, sprintf('%J', got) == sprintf('%J', want), [ got, want ]); }

const KEY = 'ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGk=';

const CAPS = {
	login: 'token',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true }, { id: 'multi', entry: 'select', ipv6: true } ],
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.0.0.1' ], v6: [ 'fd00::1' ] } ],
	device_limit: null,
	key_source: 'core',
	servers_need_login: false,
	features: [ 'p2p' ],
	options: [ { name: 'app_version', scope: 'account', type: 'string', default: '' } ]
};

const SERVER = {
	id: 'NL#85', name: 'NL#85', country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam',
	load: 40, score: 1.5, hop_modes: [ 'standard' ], ipv6: true, features: [ 'p2p' ],
	aliases: [ 'node-nl-85.example.net' ],
	endpoints: [ { host: '192.0.2.1', port: 51820, public_key: KEY } ]
};

const PEER = { endpoint_host: '192.0.2.1', endpoint_port: 51820, public_key: KEY,
	allowed_ips: [ '0.0.0.0/0', '::/0' ], persistent_keepalive: 25 };

const REG = { addresses: [ '10.2.0.2/32', 'fd00::2/128' ], id: 'serial-1',
	expires_at: time() + 86400, refresh_at: time() + 3600 };

function provider() {
	let f = function() {};
	return { contract_version: C.CONTRACT_VERSION, id: 'demo', name: 'Demo',
		capabilities: copy(CAPS), session_status: f, login: f, logout: f, fetch_servers: f,
		register_key: f, unregister_key: f, peer: f };
}

// ── provider ─────────────────────────────────────────────────────────────
clean('a complete provider is valid', C.validate_provider(provider()));
// copy() would turn a regexp into its source text, so patterns are added here.
{
	let p = provider();
	p.capabilities.options[0].pattern = /^v[0-9]+$/;
	clean('a string option with a regexp pattern is valid', C.validate_provider(p));
	p.capabilities.options[0].pattern = '^v[0-9]+$';
	caught('a pattern given as text is caught', C.validate_provider(p), 'pattern');
}
for (let fname in C.REQUIRED_FUNCTIONS) {
	let p = provider();
	delete p[fname];
	caught('a provider without ' + fname + '() is caught', C.validate_provider(p), fname + '()');
}
{
	let p = provider();
	p.contract_version = C.CONTRACT_VERSION + 1;
	caught('a provider written for another contract version is refused', C.validate_provider(p), 'contract_version');
	p = provider();
	p.id = 'my_vpn';
	caught('a provider id with an underscore is refused (it prefixes options)', C.validate_provider(p), 'id must match');
	p = provider();
	p.capabilities.device_limit = 5;
	caught('a device limit without list_devices() is caught', C.validate_provider(p), 'list_devices()');
	p = provider();
	p.capabilities.tiered = true;
	caught('a tiered provider without account_info() is caught', C.validate_provider(p), 'account_info()');
	p.account_info = function() {};
	clean('with account_info() it is valid', C.validate_provider(p));
	p = provider();
	p.rpc = { client_versions: { access: 'read', call: function() {} } };
	clean('a provider rpc table is valid', C.validate_provider(p));
	p.rpc.client_versions.access = 'admin';
	caught('an rpc method of unknown access is caught', C.validate_provider(p), 'rpc.client_versions');
	p = provider();
	p.rpc = { tidy: { access: 'write', apply_lock: true, call: function() {} } };
	clean('a write method may ask for the apply lock', C.validate_provider(p));
	p.rpc.tidy.apply_lock = false;
	clean('a write method may say it needs no apply lock', C.validate_provider(p));
	p.rpc.tidy.apply_lock = 'yes';
	caught('a request for the apply lock which is not true or false is caught', C.validate_provider(p), 'apply_lock');
	p.rpc.tidy.apply_lock = 1;
	caught('and so is one which is a number', C.validate_provider(p), 'apply_lock');
	p.rpc.tidy.apply_lock = true;
	p.rpc.tidy.access = 'read';
	caught('a read method cannot ask for the apply lock', C.validate_provider(p), 'apply_lock');
	p.rpc.tidy.apply_lock = false;
	clean('a read method may say it needs no apply lock', C.validate_provider(p));
	p = provider();
	p.maintain = 'yes';
	caught('an optional function that is not a function is caught', C.validate_provider(p), 'maintain');
	caught('a module that is not an object is caught', C.validate_provider(null), 'must return an object');
}

// ── capabilities ─────────────────────────────────────────────────────────
for (let f in C.CAPABILITY_FIELDS) {
	let c = copy(CAPS);
	delete c[f];
	caught('capabilities without ' + f + ' are caught', C.validate_capabilities(c), 'capabilities.' + f);
}
{
	let c = copy(CAPS);
	c.hop_modes = [];
	caught('an empty hop mode list is caught', C.validate_capabilities(c), 'hop_modes');
	c = copy(CAPS);
	c.hop_modes = [ 'standard' ];
	caught('a hop mode given as a bare string is caught', C.validate_capabilities(c), 'must be an object');
	c = copy(CAPS);
	push(c.hop_modes, { id: 'standard', entry: 'none', ipv6: true });
	caught('a duplicate hop mode is caught', C.validate_capabilities(c), 'declared twice');
	c = copy(CAPS);
	c.hop_modes[0].entry = 'both';
	caught('an unknown entry kind is caught', C.validate_capabilities(c), '.entry');
	c = copy(CAPS);
	c.ipv6 = 'none';
	c.dns[0].v6 = [];
	caught('a hop mode claiming IPv6 under ipv6 "none" is caught', C.validate_capabilities(c), 'claims IPv6');
	c = copy(CAPS);
	c.dns[0].id = 'off';
	caught('a dns variant named "off" is caught', C.validate_capabilities(c), 'must not be "off"');
	c = copy(CAPS);
	c.dns[0].v4 = [ 'fd00::1' ];
	caught('an IPv6 address among v4 resolvers is caught', C.validate_capabilities(c), 'not an IPv4');
	c = copy(CAPS);
	c.dns = [ { id: 'device', from_registration: true } ];
	clean('a dns variant taken from the registration is valid', C.validate_capabilities(c));
	c.dns[0].v4 = [ '10.0.0.1' ];
	caught('one that also lists resolvers is caught', C.validate_capabilities(c), 'must not list');
	c = copy(CAPS);
	c.options[0].secret = true;
	caught('a secret UCI option is refused', C.validate_capabilities(c), 'secret');
	c = copy(CAPS);
	c.options[0].name = 'fake_app_version';
	clean('an option name is any id (the prefix rule is the core\'s to apply)', C.validate_capabilities(c));
	c = copy(CAPS);
	c.options = [ { name: 'mode', scope: 'instance', type: 'enum', values: [ 'a', 'b' ], default: 'c' } ];
	caught('an enum default outside its values is caught', C.validate_capabilities(c), 'default');
	c = copy(CAPS);
	c.login = 'none';
	c.servers_need_login = true;
	caught('a list that needs a login nobody can give is caught', C.validate_capabilities(c), 'servers_need_login');
	c = copy(CAPS);
	c.options = [ { name: 'port', scope: 'instance', type: 'int', min: 1, max: 65535, default: 70000 } ];
	caught('an int default outside its own min/max is caught', C.validate_capabilities(c), 'outside its own min/max');
	c.options[0].default = 51820;
	clean('an int default inside min/max is valid', C.validate_capabilities(c));
	c.options[0].min = 70000;
	caught('min above max is caught', C.validate_capabilities(c), 'min lies above');
	c = copy(CAPS);
	delete c.options[0].default;
	caught('an option without a default is caught', C.validate_capabilities(c), 'default is required');
	c = copy(CAPS);
	c.options = [ { name: 'mode', scope: 'instance', type: 'enum', values: [ 'a', 1 ], default: 'a' } ];
	caught('an enum value that is not a string is caught', C.validate_capabilities(c), 'single-line strings');
	c = copy(CAPS);
	c.options[0].default = 'linux';
	c.options[0].pattern = /^v[0-9]+$/;
	caught('a string default that fails its own pattern is caught', C.validate_capabilities(c), 'does not match its own pattern');
	c.options[0].default = 'v1';
	clean('a string default that matches its pattern is valid', C.validate_capabilities(c));
	c = copy(CAPS);
	c.dns[0].v6 = 'fd00::1';
	caught('capabilities dns v6 given as a string is caught', C.validate_capabilities(c), 'v6 must be an array');
	c = copy(CAPS);
	c.device_limit = 0;
	caught('a zero device limit is caught', C.validate_capabilities(c), 'device_limit');
	c = copy(CAPS);
	c.key_source = 'server';
	caught('an unknown key source is caught', C.validate_capabilities(c), 'key_source');

	// Version 2: options live on the account or the instance; a list is
	// the provider's (shared by its accounts) or each account's own; a
	// shared list can be tiered by plan.
	eq('the contract is version 2', C.CONTRACT_VERSION, 2);
	eq('option scopes are account and instance', C.OPTION_SCOPES, [ 'account', 'instance' ]);
	c = copy(CAPS);
	c.options = [ { name: 'region', scope: 'globals', type: 'string', default: '' } ];
	caught('contract 1\'s globals scope is refused', C.validate_capabilities(c), 'scope must be one of');
	caught('with what it is called now', C.validate_capabilities(c), '"account" now');
	c.options[0].scope = 'account';
	clean('an account option is valid', C.validate_capabilities(c));
	c = copy(CAPS);
	for (let v in [ 'provider', 'account' ]) {
		c.servers_scope = v;
		clean(sprintf('servers_scope %J is valid', v), C.validate_capabilities(c));
	}
	c.servers_scope = 'instance';
	caught('servers_scope "instance" is caught', C.validate_capabilities(c), 'servers_scope');
	c = copy(CAPS);
	c.tiered = true;
	clean('a tiered provider is valid', C.validate_capabilities(c));
	c.tiered = 'yes';
	caught('tiered that is not a boolean is caught', C.validate_capabilities(c), 'tiered must be a boolean');
	c.tiered = true;
	c.servers_scope = 'account';
	caught('a tiered list of one account is caught', C.validate_capabilities(c), 'shared among accounts');
	c.servers_scope = 'provider';
	clean('a tiered shared list is valid', C.validate_capabilities(c));
	// A server that stands for its whole location (a pool the service
	// balances behind one address): optional, a boolean when present.
	c = copy(CAPS);
	clean('a provider that says nothing of pools is valid', C.validate_capabilities(c));
	for (let v in [ true, false ]) {
		c.pooled = v;
		clean(sprintf('pooled %J is valid', v), C.validate_capabilities(c));
	}
	for (let v in [ 'yes', 1, null ]) {
		c.pooled = v;
		if (v === null)
			clean('pooled null reads as absent', C.validate_capabilities(c));
		else
			caught(sprintf('pooled %J is caught', v), C.validate_capabilities(c), 'pooled must be a boolean');
	}
	// The MTU a WireGuard provider's service expects: optional, read as
	// absent when null, an integer from the IPv6 minimum to the Ethernet
	// maximum, and never anything another type could be read into.
	c = copy(CAPS);
	clean('a provider that says nothing of an MTU is valid', C.validate_capabilities(c));
	for (let v in [ 1280, 1320, 1500 ]) {
		c.mtu = v;
		clean(sprintf('mtu %d is valid', v), C.validate_capabilities(c));
	}
	c.mtu = null;
	clean('mtu null reads as absent', C.validate_capabilities(c));
	for (let v in [ 1279, 1501, '1320', 1320.5, true ]) {
		c.mtu = v;
		caught(sprintf('mtu %J is caught', v), C.validate_capabilities(c), 'capabilities.mtu must be an integer 1280..1500');
	}
	// A process tunnel's MTU is the engine's, which the core sets: the
	// capability is refused there, whatever its value.
	let proc = { ...copy(CAPS), tunnel: { kind: 'process', engine: 'trusttunnel' } };
	delete proc.key_source;
	proc.hop_modes = [ { id: 'standard', entry: 'none', ipv6: false } ];
	proc.ipv6 = 'none';
	proc.dns[0].v6 = [];
	clean('a process tunnel\'s capabilities are valid', C.validate_capabilities(proc));
	proc.mtu = 1320;
	caught('an MTU is refused on a process tunnel', C.validate_capabilities(proc),
		'capabilities.mtu belongs to WireGuard providers');
	delete proc.mtu;
	clean('and one that declares none is still valid', C.validate_capabilities(proc));
	// Devices that only one instance may use at a time: optional, a
	// boolean when present, and a WireGuard provider's only.
	c = copy(CAPS);
	for (let v in [ true, false ]) {
		c.exclusive_devices = v;
		clean(sprintf('exclusive_devices %J is valid', v), C.validate_capabilities(c));
	}
	c.exclusive_devices = null;
	clean('exclusive_devices null reads as absent', C.validate_capabilities(c));
	for (let v in [ 'yes', 1, {} ]) {
		c.exclusive_devices = v;
		caught(sprintf('exclusive_devices %J is caught', v), C.validate_capabilities(c),
			'capabilities.exclusive_devices must be a boolean when present');
	}
	proc.exclusive_devices = true;
	caught('exclusive devices are refused on a process tunnel', C.validate_capabilities(proc),
		'capabilities.exclusive_devices belongs to WireGuard providers');
	delete proc.exclusive_devices;
	// Transports beside plain UDP: optional, WireGuard providers only, each
	// an id of the provider's over a mode the core's relay speaks.
	c = copy(CAPS);
	for (let mode in [ 'proton-tls', 'proton-tcp', 'udp2tcp' ]) {
		c.transports = [ { id: 'stealth', mode: mode } ];
		clean(sprintf('a transport over %s is valid', mode), C.validate_capabilities(c));
	}
	c.transports = [ { id: 'stealth-tls', mode: 'proton-tls' }, { id: 'tcp_2', mode: 'proton-tcp' } ];
	clean('several transports are valid', C.validate_capabilities(c));
	eq('a transport is found by its id', C.transport(c, 'tcp_2'), { id: 'tcp_2', mode: 'proton-tcp' });
	eq('one that is not declared is not', [ C.transport(c, 'udp'), C.transport(c, 'proton-tcp'), C.transport(CAPS, 'tcp_2') ], [ null, null, null ]);
	for (let bad in [
		[ 'an empty list', [], 'capabilities.transports must be a non-empty array' ],
		[ 'an object', { id: 'a', mode: 'udp2tcp' }, 'capabilities.transports must be a non-empty array' ],
		[ 'a bare name', [ 'udp2tcp' ], 'capabilities.transports[0] must be an object { id, mode }' ],
		[ 'an unknown mode', [ { id: 'a', mode: 'quic' } ], 'capabilities.transports[0].mode must be one of' ],
		[ 'no mode', [ { id: 'a' } ], 'capabilities.transports[0].mode must be one of' ],
		[ 'an id with a space', [ { id: 'a b', mode: 'udp2tcp' } ], 'capabilities.transports[0].id must match' ],
		[ 'an id of two lines', [ { id: 'a\nb', mode: 'udp2tcp' } ], 'capabilities.transports[0].id must match' ],
		[ 'the implicit id', [ { id: 'udp', mode: 'udp2tcp' } ], 'capabilities.transports[0].id "udp" is always there' ],
		[ 'one id twice', [ { id: 'a', mode: 'udp2tcp' }, { id: 'a', mode: 'proton-tls' } ], 'capabilities.transports declares "a" twice' ]
	]) {
		c.transports = bad[1];
		caught(bad[0] + ' is caught in transports', C.validate_capabilities(c), bad[2]);
	}
	// The hop modes a transport carries: the provider's own, all when absent.
	let own = map(CAPS.hop_modes, (m) => m.id);
	for (let some in [ own, [ own[0] ] ]) {
		c.transports = [ { id: 'a', mode: 'udp2tcp', hop_modes: some } ];
		clean(sprintf('a transport for hop modes %J is valid', some), C.validate_capabilities(c));
	}
	for (let bad in [
		[ 'no hop mode', [], '.hop_modes must be a non-empty array of ids' ],
		[ 'a hop mode instead of a list', own[0], '.hop_modes must be a non-empty array of ids' ],
		[ 'a hop mode that is no name', [ 1 ], '.hop_modes names "1", which capabilities.hop_modes does not declare' ],
		[ 'a hop mode of somebody else', [ own[0], 'nowhere' ], '.hop_modes names "nowhere", which capabilities.hop_modes does not declare' ],
		[ 'a hop mode twice', [ own[0], own[0] ], '.hop_modes names "' + own[0] + '" twice' ]
	]) {
		c.transports = [ { id: 'a', mode: 'udp2tcp', hop_modes: bad[1] } ];
		caught(bad[0] + ' is caught in a transport', C.validate_capabilities(c), 'capabilities.transports[0]' + bad[2]);
	}
	eq('a transport carries the hop modes it names', [ C.carries({ hop_modes: [ 'x' ] }, 'x'), C.carries({ hop_modes: [ 'x' ] }, 'y') ], [ true, false ]);
	eq('and every one when it names none', C.carries({}, 'y'), true);
	proc.transports = [ { id: 'stealth', mode: 'proton-tls' } ];
	caught('transports are refused on a process tunnel', C.validate_capabilities(proc),
		'capabilities.transports belongs to WireGuard providers');
	delete proc.transports;
	c = copy(CAPS);
	ok('a provider without the capability has no exclusive devices', C.exclusive_devices(c) === false);
	c.exclusive_devices = true;
	ok('one that declares it has', C.exclusive_devices(c) === true);
	c.exclusive_devices = 'yes';
	ok('a value that is not true is no declaration', C.exclusive_devices(c) === false);
	ok('nor are capabilities that are not an object', C.exclusive_devices(null) === false);
}

// ── server ───────────────────────────────────────────────────────────────
clean('a normalized server is valid', C.validate_server(SERVER, CAPS));
for (let f in [ 'id', 'name', 'country', 'city', 'city_code', 'hop_modes', 'ipv6', 'endpoints' ]) {
	let s = copy(SERVER);
	delete s[f];
	caught('a server without ' + f + ' is caught', C.validate_server(s, CAPS), f);
}
{
	let bad = [
		[ 'an upper-case country', 'country', 'NL', 'country' ],
		[ 'a city code of another country', 'city_code', 'de-berlin', 'does not start with' ],
		[ 'a city code without a country prefix', 'city_code', 'amsterdam', 'city_code' ],
		[ 'a load above 100', 'load', 140, 'load' ],
		[ 'a load given as text', 'load', '40', 'load' ],
		[ 'ipv6 given as text', 'ipv6', '1', 'ipv6' ],
		[ 'an id with a space', 'id', 'NL 85', 'id must match' ],
		[ 'a multi-line name', 'name', 'NL#85\nforged', 'name' ],
		[ 'an undeclared hop mode', 'hop_modes', [ 'tor' ], 'not declared' ],
		[ 'an undeclared feature', 'features', [ 'streaming' ], 'not declared' ],
		[ 'an oversized raw', 'raw', { blob: sprintf('%1100s', 'x') }, 'raw takes' ]
	];
	for (let b in bad) {
		let s = copy(SERVER);
		s[b[1]] = b[2];
		caught('a server with ' + b[0] + ' is caught', C.validate_server(s, CAPS), b[3]);
	}
	let s = copy(SERVER);
	s.endpoints[0].host = 'nl-85.example.net';
	caught('an endpoint given as a host name is caught', C.validate_server(s), 'not a name');
	s = copy(SERVER);
	s.endpoints[0].public_key = 'not-a-key';
	caught('an endpoint without a WireGuard key is caught', C.validate_server(s), 'public_key');
	s = copy(SERVER);
	s.endpoints[0].port = 0;
	caught('an endpoint on port 0 is caught', C.validate_server(s), 'port');
	s = copy(SERVER);
	s.endpoints = [];
	caught('a server without endpoints is caught', C.validate_server(s), 'endpoints');
	// The plan tier a server needs.
	let tc = copy(CAPS);
	tc.tiered = true;
	s = copy(SERVER);
	caught('a tiered provider\'s server without a tier is caught', C.validate_server(s, tc), 'tier is required');
	clean('an untiered provider\'s server needs none', C.validate_server(s, CAPS));
	for (let t in [ 0, 2, 99 ]) {
		s.tier = t;
		clean(sprintf('tier %d is valid', t), C.validate_server(s, tc));
	}
	for (let t in [ -1, 100, '2', 1.5, true ]) {
		s.tier = t;
		caught(sprintf('tier %J is caught', t), C.validate_server(s, tc), 'tier must be an integer from 0 to 99');
	}
	s = copy(SERVER);
	s.endpoints[0].hop_port = 3004;
	clean('an endpoint with a hop port is valid', C.validate_server(s, CAPS));
	s.endpoints[0].hop_port = 70000;
	caught('an endpoint with a hop port out of range is caught', C.validate_server(s), 'hop_port');
	s = copy(SERVER);
	s.hop_modes = [ 'standard', 'standard' ];
	caught('a hop mode listed twice is caught', C.validate_server(s, CAPS), 'twice');
	s = copy(SERVER);
	s.features = [ 'P2P!' ];
	caught('a feature that is not an id is caught even without capabilities', C.validate_server(s), 'not a feature id');
	let c = copy(CAPS);
	c.ipv6 = 'all';
	s = copy(SERVER);
	s.ipv6 = false;
	caught('ipv6 false under ipv6 "all" is caught', C.validate_server(s, c), 'ipv6');
	c.ipv6 = 'none';
	caught('ipv6 true under ipv6 "none" is caught', C.validate_server(SERVER, c), 'ipv6');
	s = copy(SERVER);
	s.load = null;
	delete s.score;
	clean('load and score are optional', C.validate_server(s, CAPS));
	clean('so is a position', C.validate_server({ ...s, latitude: 47.37, longitude: 8.54 }, CAPS));
	clean('a position may be whole degrees, and on the edge of the globe',
		C.validate_server({ ...s, latitude: -90, longitude: 180 }, CAPS));
	caught('a latitude needs a longitude', C.validate_server({ ...s, latitude: 47.37 }, CAPS), 'come together');
	caught('and a longitude a latitude', C.validate_server({ ...s, longitude: 8.54 }, CAPS), 'come together');
	caught('a latitude past a pole is refused', C.validate_server({ ...s, latitude: 90.5, longitude: 8 }, CAPS),
		'latitude must be');
	caught('a longitude past the date line is refused', C.validate_server({ ...s, latitude: 47, longitude: -180.5 },
		CAPS), 'longitude must be');
	caught('a position in text is refused', C.validate_server({ ...s, latitude: '47.37', longitude: '8.54' }, CAPS),
		'latitude must be');
}
{
	let a = copy(SERVER), b = copy(SERVER);
	caught('two servers with one id are caught', C.validate_servers([ a, b ], CAPS), 'more than once');
	b.id = 'NL#86';
	b.aliases = [ 'NL#85' ];
	caught('an alias that is another server\'s id is caught', C.validate_servers([ a, b ], CAPS), 'alias');
	b.aliases = [];
	clean('distinct servers are valid', C.validate_servers([ a, b ], CAPS));
	// A pooled provider's server is its location: one per city in each hop
	// mode. Two in one city are fine for any other provider.
	let pooled = { ...copy(CAPS), pooled: true };
	caught('a pooled provider with two servers in one city of one mode is caught',
		C.validate_servers([ a, b ], pooled), 'one server per city');
	b.hop_modes = [ 'multi' ];
	a.hop_modes = [ 'standard' ];
	clean('a pooled provider may list one city once in each of two modes', C.validate_servers([ a, b ], pooled));
	b.city_code = 'nl-rotterdam';
	b.hop_modes = [ 'standard' ];
	clean('a pooled provider with one server in each of two cities is valid', C.validate_servers([ a, b ], pooled));
	a.hop_modes = b.hop_modes = [ 'standard', 'multi' ];
	b.city_code = a.city_code;
	clean('two servers in one city of a provider that is not pooled are valid',
		C.validate_servers([ a, b ], { ...copy(CAPS), pooled: false }));
	let many = [];
	for (let i = 0; i < 200; i++)
		push(many, { id: 'x' + i });
	ok('a broken list reports a bounded number of problems',
		length(C.validate_servers(many, CAPS)) <= 51);
}

// ── peer ─────────────────────────────────────────────────────────────────
clean('a peer is valid', C.validate_peer(PEER));
{
	let p = copy(PEER);
	delete p.public_key;
	caught('a peer without a public key is caught', C.validate_peer(p), 'public_key');
	p = copy(PEER);
	p.endpoint_host = '192.0.2.1:51820';
	caught('an endpoint with the port glued on is caught', C.validate_peer(p), 'endpoint_host');
	p = copy(PEER);
	p.endpoint_host = 'nl-85.example.net';
	caught('an endpoint given as a name is caught', C.validate_peer(p), 'endpoint_host');
	p = copy(PEER);
	p.endpoint_port = '51820';
	caught('a port given as text is caught', C.validate_peer(p), 'endpoint_port');
	p = copy(PEER);
	p.allowed_ips = [ '0.0.0.0' ];
	caught('an allowed ip without a prefix is caught', C.validate_peer(p), 'allowed_ips');
	p = copy(PEER);
	p.allowed_ips = [ '::/129' ];
	caught('an IPv6 prefix above 128 is caught', C.validate_peer(p), 'allowed_ips');
	p = copy(PEER);
	p.private_key = KEY;
	caught('a peer carrying an extra field (a private key) is caught', C.validate_peer(p), 'not a peer field');
	p = copy(PEER);
	p.endpoint_host = '2001:db8::1';
	clean('an IPv6 endpoint literal is valid', C.validate_peer(p));
	// Over a transport the peer says where its relay connects to; without
	// one it says no such thing.
	const RELAY = { host: '192.0.2.7', port: 443 };
	p = { ...copy(PEER), relay: RELAY };
	clean('a peer over a transport with its relay is valid', C.validate_peer(p, 'stealth'));
	caught('a relay nobody asked for is caught', C.validate_peer(p), 'peer.relay is not a peer field');
	caught('over udp as well', C.validate_peer(p, 'udp'), 'peer.relay is not a peer field');
	clean('udp is the plain peer', C.validate_peer(copy(PEER), 'udp'));
	caught('a peer without the relay the transport needs is caught', C.validate_peer(copy(PEER), 'stealth'),
		'peer.relay must be an object { host, port }');
	for (let bad in [
		[ 'a name', { ...RELAY, host: 'relay.example.net' }, 'peer.relay.host' ],
		[ 'an IPv6 address', { ...RELAY, host: '2001:db8::1' }, 'peer.relay.host' ],
		[ 'the loopback', { ...RELAY, host: '127.0.0.53' }, 'peer.relay.host' ],
		[ 'no address', { ...RELAY, host: '0.0.0.0' }, 'peer.relay.host' ],
		[ 'a multicast address', { ...RELAY, host: '224.0.0.1' }, 'peer.relay.host' ],
		[ 'a port as text', { ...RELAY, port: '443' }, 'peer.relay.port' ],
		[ 'no port', { host: RELAY.host }, 'peer.relay.port' ],
		[ 'port 0', { ...RELAY, port: 0 }, 'peer.relay.port' ],
		[ 'a field of its own', { ...RELAY, sni: 'x' }, 'peer.relay.sni is not a relay field' ],
		[ 'text', '192.0.2.7:443', 'peer.relay must be an object { host, port }' ]
	])
		caught(bad[0] + ' is caught in a relay', C.validate_peer({ ...copy(PEER), relay: bad[1] }, 'stealth'), bad[2]);
	p = { ...copy(PEER), relay: RELAY, endpoint_host: 'x' };
	caught('the ordinary fields are held to their rules all the same', C.validate_peer(p, 'stealth'), 'endpoint_host');
}

// ── registration ─────────────────────────────────────────────────────────
clean('a registration is valid', C.validate_registration(REG, CAPS));
{
	let r = copy(REG);
	r.addresses = [];
	caught('a registration without addresses is caught', C.validate_registration(r), 'addresses');
	r.addresses = [ 'fd00::2/128' ];
	caught('a registration with only IPv6 is caught', C.validate_registration(r), 'no IPv4');
	r = copy(REG);
	r.refresh_at = r.expires_at + 1;
	caught('a refresh after the expiry is caught', C.validate_registration(r), 'refresh_at');
	r = copy(REG);
	r.private_key = KEY;
	caught('a private key from a provider that is not the key source is caught',
		C.validate_registration(r, CAPS), 'must not carry');
	let c = copy(CAPS);
	c.key_source = 'provider';
	caught('a provider key source without a private key is caught', C.validate_registration(REG, c), 'must carry');
	r.private_key = 'short';
	caught('a malformed private key is caught', C.validate_registration(r), 'private_key');
	c = copy(CAPS);
	c.ipv6 = 'none';
	caught('an IPv6 address under ipv6 "none" is caught', C.validate_registration(REG, c), 'IPv6');
	r = copy(REG);
	r.dns = { v4: [ '10.64.0.1' ], v6: [ 'fc00::1' ] };
	clean('a registration with dns is valid', C.validate_registration(r));
	r.dns = [ '10.64.0.1' ];
	caught('dns given as a bare list is caught', C.validate_registration(r), 'dns');
	r.dns = { v4: [ '10.64.0.1' ], v6: 'fc00::1' };
	caught('dns.v6 given as a string is caught', C.validate_registration(r), 'v6 must be an array');
	r.dns = { v4: [] };
	caught('dns without an IPv4 resolver is caught', C.validate_registration(r), 'at least one IPv4');
	let c2 = copy(CAPS);
	c2.dns = [ { id: 'device', from_registration: true } ];
	caught('a registration without dns where the capabilities take it from there is caught',
		C.validate_registration(REG, c2), 'registration.dns is required');
	r = copy(REG);
	r.dns = { v4: [ '10.64.0.1' ] };
	clean('and one that carries it is valid', C.validate_registration(r, c2));
	c2.ipv6 = 'none';
	r.addresses = [ '10.2.0.2/32' ];
	r.dns.v6 = [ 'fc00::1' ];
	caught('an IPv6 resolver in a registration under ipv6 "none" is caught', C.validate_registration(r, c2), 'dns.v6');
	// A provider whose devices are exclusive names the device of each
	// registration: the core's record-time check compares those ids.
	let cx = copy(CAPS);
	cx.exclusive_devices = true;
	r = copy(REG);
	r.id = 'dev-7';
	clean('a registration naming its device is valid for exclusive devices', C.validate_registration(r, cx));
	for (let v in [ null, '' ]) {
		r.id = v;
		caught(sprintf('a registration with id %J is caught for exclusive devices', v), C.validate_registration(r, cx),
			'capabilities.exclusive_devices is set, so the registration must name its device (id)');
	}
	r.id = null;
	clean('without the capability a registration need not name its device', C.validate_registration(r, CAPS));
}

// ── results, errors, status, devices ─────────────────────────────────────
clean('an ok result is valid', C.validate_result({ ok: true }));
caught('a result without ok is caught', C.validate_result({ servers: [] }), 'boolean "ok"');
for (let code in C.ERROR_CODES)
	clean('error code ' + code + ' is valid', C.validate_result({ ok: false, error: { code: code, message: 'm' } }));
caught('an unknown error code is caught',
	C.validate_result({ ok: false, error: { code: 'oops', message: 'm' } }), 'not one of');
caught('an error without a message is caught',
	C.validate_result({ ok: false, error: { code: 'network' } }), 'message');
caught('a negative retry_after is caught',
	C.validate_result({ ok: false, error: { code: 'rate_limited', message: 'm', retry_after: -1 } }), 'retry_after');
caught('a failed result without an error is caught', C.validate_result({ ok: false }), 'must be an object');
clean('a login result asking for a next step is valid', C.validate_result({ ok: false, next: { step: 'totp' } }, true));
caught('a next step outside login is caught', C.validate_result({ ok: false, next: { step: 'totp' } }), 'error');
caught('a next step without a step id is caught', C.validate_result({ ok: false, next: {} }, true), 'step');
caught('a next step whose data is not an object is caught',
	C.validate_result({ ok: false, next: { step: 'proof', data: 'x' } }, true), 'next.data');
clean('a status is valid', C.validate_status({ logged_in: true, account: 'a', expires_at: time() + 60 }));
caught('a status with logged_in as text is caught', C.validate_status({ logged_in: 'yes' }), 'logged_in');
clean('a device is valid', C.validate_device({ id: 'd1', name: 'router', created_at: time() - 60 }));
caught('a device without an id is caught', C.validate_device({ name: 'router' }), 'device.id');

// ── ctx.exec allow-list and the source check ─────────────────────────────
clean('openssl genpkey is an allowed exec', C.validate_exec([ 'openssl', 'genpkey', '-algorithm', 'ED25519' ]));
clean('wg pubkey is an allowed exec', C.validate_exec([ 'wg', 'pubkey' ]));
caught('uci is refused as an exec', C.validate_exec([ 'uci', 'set', 'burrow.main.x=y' ]), 'not an allowed tool');
caught('ubus is refused as an exec', C.validate_exec([ 'ubus', 'call', 'uci', 'set' ]), 'not an allowed tool');
caught('a shell is refused as an exec', C.validate_exec([ 'sh', '-c', 'openssl rand 4' ]), 'not an allowed tool');
caught('wg set is refused (it writes the interface)', C.validate_exec([ 'wg', 'set', 'bw_main' ]), 'not an allowed form');
// Only the exact stdin/stdout forms run: no file-taking flag, no file argument.
for (let form in [ [ 'openssl', 'pkey', '-pubout' ], [ 'openssl', 'pkey', '-outform', 'DER' ],
                   [ 'openssl', 'pkey', '-inform', 'DER', '-pubout' ], [ 'openssl', 'dgst', '-sha512', '-binary' ],
                   [ 'wg', 'genkey' ] ])
	clean('the allowed form "' + join(' ', form) + '" passes', C.validate_exec(form));
for (let bad in [
	[ 'openssl', 'enc', '-none', '-out', '/etc/config/burrow' ],
	[ 'openssl', 'dgst', '-sha256', '/etc/burrow/fake.json' ],
	[ 'openssl', 'dgst', '-sha512', '-binary', '/etc/burrow/fake.json' ],
	[ 'openssl', 'pkey', '-in', '/etc/burrow/other.json', '-pubout' ],
	[ 'openssl', 'pkey', '-pubout', '-out', '/etc/config/network' ],
	[ 'openssl', 'genpkey', '-algorithm', 'ED25519', '-out', '/etc/config/burrow' ],
	[ 'openssl', 'genpkey', '-algorithm', 'RSA' ],
	[ 'openssl', 'genpkey', '-algorithm', 'ED25519', '-config', '/tmp/x.cnf' ],
	[ 'openssl', 'pkey', '-pubout', '-engine', 'x' ],
	[ 'openssl', 'enc', '-base64', '-d', '-A' ],
	[ 'openssl', 'rand', '-hex', '16' ],
	[ 'openssl', '-pubout', 'pkey' ],
	[ 'wg', 'genkey', '/etc/x' ],
	[ 'wg', 'pubkey', '-' ]
])
	caught('"' + join(' ', bad) + '" is refused', C.validate_exec(bad), 'not an allowed form');
caught('a tool named by path is refused', C.validate_exec([ '/usr/bin/openssl', 'pkey' ]), 'bare');
caught('an argument with a newline is refused', C.validate_exec([ 'openssl', 'pkey', 'a\nb' ]), 'single-line');
caught('an empty argv is refused', C.validate_exec([]), 'non-empty');
clean('a source without forbidden imports passes', C.validate_source("'use strict';\nconst C = require('burrow.contract');\n"));
for (let m in C.FORBIDDEN_MODULES) {
	caught('importing ' + m + ' is caught', C.validate_source("import { x } from '" + m + "';\n"), '"' + m + '"');
	caught('requiring ' + m + ' is caught', C.validate_source('let x = require("' + m + '");\n'), '"' + m + '"');
}
for (let f in C.FORBIDDEN_CALLS)
	caught('calling ' + f + '() is caught', C.validate_source('let a = 1;\n' + f + " ('x');\n"), f + '()');
caught('require() with a computed name is caught', C.validate_source("let m = require('f' + 's');\n"), 'computed');
caught('require() of a variable is caught', C.validate_source('let m = require(name);\n'), 'computed');
clean('require() of a literal pure module passes', C.validate_source("let m = require('burrow.contract');\n"));
// Legal whitespace does not hide a forbidden module.
caught('require (\'fs\') with a space is caught', C.validate_source("const fs = require ('fs');\n"), '"fs"');
caught('import … from<TAB>\'fs\' is caught', C.validate_source("import { writefile } from\t'fs';\n"), '"fs"');
caught('an import with newlines inside the braces is caught',
	C.validate_source("import {\n\twritefile,\n\treadfile\n}\nfrom\n'fs';\n"), '"fs"');
caught('require( \'fs\' ) with spaces inside is caught', C.validate_source("let f = require( 'fs' );\n"), '"fs"');
caught('a call to system with a space before the parenthesis is caught',
	C.validate_source("system ('true');\n"), 'system()');
// Text is not code: strings and comments do not trip it.
clean('"Avoid system() here" inside a string is accepted', C.validate_source('log("Avoid system() here");\n'));
clean('an import written inside a string is accepted', C.validate_source("let doc = \"import { x } from 'fs'\";\n"));
clean('a template literal mentioning require(\'fs\') is accepted', C.validate_source("let t = `require('fs')`;\n"));
caught('code inside a template ${...} is still code', C.validate_source("let t = `x ${require('fs').stat('/')} y`;\n"), '"fs"');
clean('a template ${...} with harmless code is accepted', C.validate_source("let t = `n = ${length(a) + 1}`;\n"));
clean('a block comment with a forbidden import is accepted', C.validate_source("/* import { x } from 'fs' */\nlet a = 1;\n"));
clean('a trailing comment with a forbidden import is accepted', C.validate_source("let a = 1; // require('fs')\n"));
clean('a regex literal holding quotes does not confuse the scanner',
	C.validate_source("let r = /[\"']/g;\nlet b = 'x';\n"));
caught('and code after it is still checked', C.validate_source("let r = /[\"']/g;\nconst f = require('fs');\n"), '"fs"');
// Every provider-owned file is checked, and problems name the file.
clean('an entry module and a clean helper pass', C.validate_sources([
	{ name: 'burrow/provider/demo.uc', text: "const h = require('burrow.provider.demo.servers');\n" },
	{ name: 'burrow/provider/demo/servers.uc', text: "return { n: 1 };\n" } ]));
caught('a helper with a forbidden import is caught', C.validate_sources([
	{ name: 'burrow/provider/demo.uc', text: "const h = require('burrow.provider.demo.servers');\n" },
	{ name: 'burrow/provider/demo/servers.uc', text: "import { writefile } from 'fs';\n" } ]),
	'burrow/provider/demo/servers.uc: source: imports the forbidden module "fs"');
caught('an empty file set is refused', C.validate_sources([]), 'no provider files');
clean('a method of the same name on an object is not a call to the builtin',
	C.validate_source('let a = obj.system(1);\n'));
clean('a whole-line comment naming a module is not an import',
	C.validate_source("// never: import { cursor } from 'uci';\nlet a = 1;\n"));

// ── primitives ───────────────────────────────────────────────────────────
ok('is_ip accepts IPv4', C.is_ip('10.2.0.1'));
ok('is_ip accepts IPv6', C.is_ip('fd54:20a4:d33b:b10c:0:2:0:1'));
ok('is_ip refuses a name', !C.is_ip('example.net'));
ok('is_ip refuses a value with a second line', !C.is_ip('10.2.0.1\n10.2.0.2'));
ok('is_ip refuses a zone index', !C.is_ip('fe80::1%eth0'));
ok('is_cidr refuses /33', !C.is_cidr('10.0.0.0/33'));
ok('is_wg_key refuses a key whose last character cannot end 32 bytes',
	!C.is_wg_key('ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGl='));
ok('is_wg_key refuses a multi-line value with a valid line', !C.is_wg_key('x\n' + KEY));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CONTRACT VALIDATOR TESTS PASSED');
exit(fails ? 1 : 0);
