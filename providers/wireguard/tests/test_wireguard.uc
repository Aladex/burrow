#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The generic WireGuard provider's own behaviour, on the ctx test double:
// what the contract suite cannot know about it — the configuration reader and
// every file it refuses, the import, list and remove methods, the one
// identity per router, the store's refusals, the servers made from the
// imported peers, the peer with its preshared key, the key, and sign-out.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/wg_confs.uc')();
const WG = require('burrow.provider.wireguard');
const CONF = require('burrow.provider.wireguard.conf');
const C = require('burrow.contract');

const K = W.K;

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

function env() {
	return CTXD.make({ provider: 'wireguard', settings: function(i) { return { name: i, hop_mode: 'standard' }; },
		options: {}, respond: function(req) { return { status: 0, error: 'no network' }; } });
}
function imp(b, name, country, text, city) {
	return WG.rpc['import'].call(b.account(), { name: name, country: country, city: city, text: text });
}
function both(b) {
	imp(b, 'home', 'de', W.HOME, 'Berlin');
	imp(b, 'service', 'nl', W.SERVICE);
	return b;
}
function by_id(list, id) {
	for (let s in list)
		if (s.id == id)
			return s;
	return null;
}
// A minimal valid file, with what a case changes spliced in.
function conf(iface_extra, peer_extra, opts) {
	opts = opts || {};
	let out = '[Interface]\nPrivateKey = ' + (opts.key || K.PRIVATE) + '\nAddress = ' + (opts.address || '10.66.66.2/32') +
		'\n' + (iface_extra || '') + '\n[Peer]\nPublicKey = ' + K.HOME_PUB + '\n' +
		(opts.no_endpoint ? '' : 'Endpoint = ' + (opts.endpoint || '198.51.100.20:51820') + '\n') +
		'AllowedIPs = 0.0.0.0/0\n' + (peer_extra || '');
	return out;
}
const SECRETS = [ K.PRIVATE, K.PSK, K.OTHER_PRIVATE ];
function leaks(v) {
	let s = sprintf('%J', v);
	return filter(SECRETS, (x) => index(s, x) >= 0);
}

// ── capabilities ──────────────────────────────────────────────────────────
{
	let c = WG.capabilities;
	eq('the capabilities are valid', C.validate_capabilities(c), []);
	eq('no sign-in', c.login, 'none');
	eq('the key comes with the imported file', c.key_source, 'provider');
	eq('one hop mode, which can carry IPv6', c.hop_modes, [ { id: 'standard', entry: 'none', ipv6: true } ]);
	eq('IPv6 is decided per server', c.ipv6, 'per_server');
	eq('the resolvers come from the file', c.dns, [ { id: 'config', from_registration: true } ]);
	eq('the list needs no session, and there is no device limit', [ c.servers_need_login, c.device_limit ], [ false, null ]);
	eq('the import methods: two writes and a read', map(sort(keys(WG.rpc)), (k) => [ k, WG.rpc[k].access ]),
		[ [ 'import', 'write' ], [ 'list', 'read' ], [ 'remove', 'write' ] ]);
	let b = env();
	eq('there is always a session', WG.session_status(b.account()), { logged_in: true });
	eq('and signing in does nothing', WG.login(b.account(), {}), { ok: true });
}

// ── the reader: the files as services and servers write them ─────────────
{
	let h = CONF.parse(W.HOME);
	eq('a self-hosted file: both addresses', h.iface.addresses, [ '10.66.66.2/32', 'fd42:42:42::2/128' ]);
	eq('both resolvers', h.iface.dns, { v4: [ '10.66.66.1' ], v6: [ 'fd42:42:42::1' ] });
	eq('MTU is reported as ignored', h.ignored, [ 'MTU' ]);
	eq('its peer, with the preshared key and keepalive, the comments gone', h.peers, [ { public_key: K.HOME_PUB,
		host: '198.51.100.20', port: 51820, allowed_ips: [ '0.0.0.0/0', '::/0' ], preshared_key: K.PSK, keepalive: 15 } ]);
	let s = CONF.parse(W.SERVICE);
	ok('a service\'s file with CRLF line ends and lower-case keys reads', s.error == null, s.error);
	eq('repeated Address lines add up', s.iface.addresses, [ '10.66.66.2/32', 'fd42:42:42::2/128' ]);
	eq('the same resolvers', s.iface.dns, { v4: [ '10.66.66.1' ], v6: [ 'fd42:42:42::1' ] });
	eq('two peers, repeated AllowedIPs adding up, an IPv6 endpoint', map(s.peers, (p) => [ p.host, p.port, p.allowed_ips ]),
		[ [ '2001:db8:7::1', 51820, [ '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1' ] ],
		  [ '203.0.113.9', 443, [ '0.0.0.0/0' ] ] ]);
	// The mark's three bytes, as a file carries them. Built with chr(): before
	// upstream 754590d (the 24.10 release) a '\xHH' escape above 0x7f in a
	// literal is the UTF-8 form of that code point, two bytes, not the byte.
	let bom = CONF.parse(chr(0xef, 0xbb, 0xbf) + conf());
	ok('a byte-order mark is skipped', bom.error == null, bom.error);
	// A NUL byte: a regex ends the text at it on every ucode, and lc()/uc()
	// stop at it only before upstream 6fc93bf (the ucode of OpenWrt 24.10), so
	// such a value is refused before it is case-folded, on all of them.
	let nul = CONF.parse(conf() + chr(0));
	ok('a file with a NUL byte is refused', nul.error != null && index(nul.error, 'NUL') >= 0, nul.error);
	let bare = CONF.parse(conf(null, null, { address: '10.66.66.2' }));
	eq('a bare address is a host address', bare.iface.addresses, [ '10.66.66.2/32' ]);
	let hooks = CONF.parse(conf('PostUp = iptables -A FORWARD -j ACCEPT\nPreDown = true\nListenPort = 51820\nDNS = 10.0.0.1, corp.example'));
	eq('hooks and wg-quick-only keys are never run, only reported', hooks.ignored,
		[ 'PostUp', 'PreDown', 'ListenPort', 'DNS search domain' ]);
	eq('a DNS search domain is not a resolver', hooks.iface.dns, { v4: [ '10.0.0.1' ] });
	let off = CONF.parse(conf(null, 'PersistentKeepalive = off\n'));
	eq('keepalive off is 0', off.peers[0].keepalive, 0);
	let upper = CONF.parse(replace(conf(), /\[Interface\]/, '[INTERFACE]'));
	ok('section headers are matched without regard to case', upper.error == null, upper.error);
}

// ── the reader: what it refuses, and that it never repeats a key ─────────
{
	let peers17 = '[Interface]\nPrivateKey = ' + K.PRIVATE + '\nAddress = 10.66.66.2/32\n';
	for (let i = 0; i < 17; i++)
		peers17 += sprintf('[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.%d:51820\n',
			b64enc(sprintf('%032d', i)), i + 1);
	let cases = [
		[ 'nothing', '', /empty/ ],
		[ 'more than 64 KiB', conf() + '#' + join('', map([ 1, 2, 3, 4, 5, 6, 7, 8, 9 ], () => sprintf('%8000s', 'x'))),
			/larger than 65536 bytes/ ],
		[ 'a setting before any section', 'PrivateKey = ' + K.PRIVATE + '\n' + conf(), /line 1: a setting before/ ],
		[ 'an unknown section', conf() + '[Peers]\n', /an unknown section; only \[Interface\] and \[Peer\] are read/ ],
		[ 'a second [Interface]', conf() + '[Interface]\n', /a second \[Interface\]/ ],
		[ 'no [Interface]', '[Peer]\nPublicKey = ' + K.HOME_PUB + '\nEndpoint = 198.51.100.20:51820\n', /no \[Interface\]/ ],
		[ 'no PrivateKey', '[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = ' + K.HOME_PUB +
			'\nEndpoint = 198.51.100.20:51820\n', /no PrivateKey/ ],
		[ 'a PrivateKey that is no key', conf(null, null, { key: 'not-a-key' }), /PrivateKey is not a WireGuard key/ ],
		[ 'PrivateKey twice', conf('PrivateKey = ' + K.OTHER_PRIVATE), /PrivateKey is given twice/ ],
		[ 'no IPv4 address', conf(null, null, { address: 'fd42::2/128' }), /no IPv4 Address/ ],
		[ 'an address that is none', conf(null, null, { address: '10.66.66/24' }), /line 3: an Address value is not an address/ ],
		[ 'an unknown [Interface] key', conf('Port = 1'), /line 4: not a setting of the \[Interface\] section/ ],
		[ 'an unknown [Peer] key', conf(null, 'Keepalive = 25\n'), /line 9: not a setting of the \[Peer\] section/ ],
		[ 'a line that is no setting', conf('just words'), /expected Key = Value/ ],
		[ 'no [Peer]', '[Interface]\nPrivateKey = ' + K.PRIVATE + '\nAddress = 10.0.0.2/32\n', /no \[Peer\]/ ],
		[ 'a peer without a key', replace(conf(), /PublicKey = [^\n]*\n/, ''), /has no PublicKey/ ],
		[ 'a peer without an endpoint', conf(null, null, { no_endpoint: true }), /has no Endpoint/ ],
		[ 'a host name as endpoint', conf(null, null, { endpoint: 'vpn.example.com:51820' }),
			/Endpoint is a host name, not an address; burrow needs the server's IP address/ ],
		[ 'an IPv6 endpoint without brackets', conf(null, null, { endpoint: '2001:db8::1:51820' }), /must be an address and a port/ ],
		[ 'port 0', conf(null, null, { endpoint: '198.51.100.20:0' }), /port must be 1\.\.65535/ ],
		[ 'port 70000', conf(null, null, { endpoint: '198.51.100.20:70000' }), /port must be 1\.\.65535/ ],
		[ 'AllowedIPs that are none', conf(null, 'AllowedIPs = everything\n'), /line 9: an AllowedIPs value is not an address\/prefix/ ],
		[ 'a PresharedKey that is no key', conf(null, 'PresharedKey = short\n'), /PresharedKey is not a WireGuard key/ ],
		[ 'a keepalive that is no number', conf(null, 'PersistentKeepalive = soon\n'), /PersistentKeepalive must be/ ],
		[ 'two peers with one key', conf() + '[Peer]\nPublicKey = ' + K.HOME_PUB + '\nEndpoint = 198.51.100.21:51820\n',
			/repeats the PublicKey/ ],
		[ 'more than 16 peers', peers17, /more than 16 \[Peer\] sections/ ]
	];
	let leaked = [];
	for (let c in cases) {
		let r = CONF.parse(c[1]);
		ok(sprintf('the reader refuses %s', c[0]), r.error != null && match(r.error, c[2]) != null, r.error);
		push(leaked, ...leaks(r.error));
	}
	eq('no refusal repeats a key', leaked, []);
	ok('a PSK on the wrong line is not echoed either',
		length(leaks(CONF.parse(conf('PresharedKey = ' + K.PSK)).error)) == 0);
}

// ── refusals never carry a piece of a key ────────────────────────────────
// A key pasted on the wrong line is the likeliest mistake there is: whatever
// the reader refuses, no 8 characters of the value, the section header or
// the key name come back.
function shares8(text, secret) {
	for (let i = 0; i + 8 <= length(secret); i++)
		if (index(text, substr(secret, i, 8)) >= 0)
			return true;
	return false;
}
{
	let bad = [];
	for (let secret in [ K.PRIVATE, K.PSK ]) {
		let cases = [
			[ 'Address', conf(null, null, { address: secret }) ],
			[ 'Address in a list', conf(null, null, { address: '10.66.66.2/32, ' + secret }) ],
			[ 'AllowedIPs', conf(null, 'AllowedIPs = ' + secret + '\n') ],
			[ 'Endpoint', conf(null, null, { endpoint: secret + ':51820' }) ],
			[ 'Endpoint in brackets', conf(null, null, { endpoint: '[' + secret + ']:51820' }) ],
			[ 'Endpoint without a port', conf(null, null, { endpoint: secret }) ],
			[ 'an [Interface] key name', conf(secret + ' = 1') ],
			[ 'a [Peer] key name', conf(null, secret + ' = 1\n') ],
			[ 'a key name before any section', secret + ' = 1\n' + conf() ],
			[ 'a section header', conf() + '[' + secret + ']\n' ],
			[ 'PrivateKey', conf(null, null, { key: secret + 'x' }) ],
			[ 'PersistentKeepalive', conf(null, 'PersistentKeepalive = ' + secret + '\n') ]
		];
		for (let c in cases) {
			let r = CONF.parse(c[1]);
			let i = WG.rpc['import'].call(env().account(), { name: 'x', country: 'de', text: c[1] });
			if (r.error == null || i.ok !== false)
				push(bad, c[0] + ': not refused');
			else if (shares8(r.error, secret) || shares8(sprintf('%J', i), secret))
				push(bad, c[0] + ': ' + r.error);
		}
		let ign = CONF.parse(conf('DNS = 10.0.0.1, ' + secret + '\nPostUp = ' + secret));
		if (ign.error != null || shares8(sprintf('%J', ign.ignored), secret))
			push(bad, 'the ignored list: ' + sprintf('%J', ign.ignored));
	}
	eq('a key in Address, AllowedIPs, Endpoint, a key name or a section header is refused without a piece of it', bad, []);
}

// ── import: what the form must give ───────────────────────────────────────
{
	let b = env();
	for (let c in [ [ 'Home', 'de' ], [ '', 'de' ], [ 'a-very-long-name-of-25-chr', 'de' ], [ '-home', 'de' ], [ 'home\nx', 'de' ],
	                [ 'home', 'deu' ], [ 'home', '' ], [ 'home', 'd1' ] ]) {
		let r = imp(b, c[0], c[1], W.HOME);
		ok(sprintf('import refuses name %J with country %J', c[0], c[1]), r.ok === false && r.error.code == 'invalid_input',
			sprintf('%J', r));
	}
	let r = WG.rpc['import'].call(b.account(), { name: 'home', country: 'de', city: 'a\nb', text: W.HOME });
	ok('a city of two lines is refused', r.ok === false && r.error.code == 'invalid_input');
	r = WG.rpc['import'].call(b.account(), 'home');
	ok('arguments that are no object are refused', r.ok === false && r.error.code == 'invalid_input');
	r = imp(b, 'home', 'de', conf(null, null, { endpoint: 'vpn.example.com:51820' }));
	ok('a file the reader refuses is refused, in the reader\'s words', r.ok === false && r.error.code == 'invalid_input' &&
		index(r.error.message, 'host name') >= 0, sprintf('%J', r));
	eq('and nothing was stored', b.journal.secrets, {});
	r = imp(b, 'home', 'UK', W.HOME);
	ok('UK is taken for gb, the ISO code', r.ok === true && WG.fetch_servers(b.account()).servers[0].country == 'gb',
		sprintf('%J', r));
}

// ── import, list, and the one identity ────────────────────────────────────
{
	let b = env();
	let r = imp(b, 'home', 'de', W.HOME, 'Berlin');
	eq('a file is imported', [ r.ok, r.name, r.peers, r.replaced, r.ignored ], [ true, 'home', 1, false, [ 'MTU' ] ]);
	r = imp(b, 'service', 'nl', W.SERVICE);
	eq('a second file of the same identity too', [ r.ok, r.peers ], [ true, 2 ]);
	let l = WG.rpc.list.call(b.account(), {});
	eq('the list: names, places, peers, IPv6 and preshared counts', map(l.configs, (c) => [ c.name, c.country, c.city,
		c.peers, c.ipv6, c.preshared ]), [ [ 'home', 'de', 'Berlin', 1, 1, 1 ], [ 'service', 'nl', '', 2, 1, 0 ] ]);
	eq('and the identity\'s addresses and resolvers', [ l.addresses, l.dns ],
		[ [ '10.66.66.2/32', 'fd42:42:42::2/128' ], { v4: [ '10.66.66.1' ], v6: [ 'fd42:42:42::1' ] } ]);
	eq('the list carries no key', leaks(l), []);
	ok('the keys are in the provider\'s secret store, root-only on a router', b.journal.secrets.imports != null &&
		b.journal.secrets.imports.identity.private_key == K.PRIVATE);
	eq('and the log names files and counts, never a key',
		[ length(b.journal.logs), length(filter(b.journal.logs, (x) => length(leaks(x)))) ], [ 2, 0 ]);
	ok('every write held the import lock', length(filter(b.journal.locks, (x) => x == 'imports')) == 2);

	// One identity: a file that differs in its key only, its addresses only,
	// or its resolvers only, is another one.
	const SAME_ADDR = '10.66.66.2/32, fd42:42:42::2/128';
	const SAME_DNS = 'DNS = 10.66.66.1, fd42:42:42::1';
	const REFUSAL = /Import it into another WireGuard account, or remove the existing imported configurations first; instances using them must be reset or deleted/;
	for (let c in [ [ 'another key', conf(SAME_DNS, null, { key: K.OTHER_PRIVATE, address: SAME_ADDR }) ],
	                [ 'other addresses', conf(SAME_DNS, null, { address: '10.99.0.2/32' }) ],
	                [ 'other resolvers', conf('DNS = 10.66.66.53', null, { address: SAME_ADDR }) ] ]) {
		r = imp(b, 'other', 'fr', c[1]);
		ok(sprintf('a file with %s is refused while others are imported', c[0]), r.ok === false &&
			r.error.code == 'invalid_input' && match(r.error.message, REFUSAL) != null, sprintf('%J', r));
		eq(sprintf('%s: the refusal names no key', c[0]), leaks(r), []);
	}
	ok('a file of the same identity is accepted: key, addresses and resolvers alike',
		imp(b, 'same', 'fr', conf(SAME_DNS, null, { address: SAME_ADDR })).ok === true);
	WG.rpc.remove.call(b.account(), { name: 'same' });
	r = imp(b, 'home', 'de', conf(SAME_DNS, null, { key: K.OTHER_PRIVATE, address: SAME_ADDR }));
	ok('replacing one of two files with another identity is refused too', r.ok === false &&
		match(r.error.message, REFUSAL) != null, sprintf('%J', r));
	r = imp(b, 'home', 'at', W.HOME, 'Wien');
	eq('the same name replaces its file, in place', [ r.ok, r.replaced,
		map(WG.rpc.list.call(b.account(), {}).configs, (c) => c.name + ':' + c.country) ],
		[ true, true, [ 'home:at', 'service:nl' ] ]);

	r = WG.rpc.remove.call(b.account(), { name: 'nothing' });
	ok('removing a name that is not imported is refused', r.ok === false && r.error.code == 'invalid_input');
	r = WG.rpc.remove.call(b.account(), {});
	ok('so is a remove without a name', r.ok === false && r.error.code == 'invalid_input');
	r = WG.rpc.remove.call(b.account(), { name: 'service' });
	eq('removing one file keeps the other', [ r.ok, r.left, map(WG.rpc.list.call(b.account(), {}).configs, (c) => c.name) ],
		[ true, 1, [ 'home' ] ]);
	r = imp(b, 'home', 'de', conf(null, null, { key: K.OTHER_PRIVATE }));
	ok('with one file left and no instance using it, replacing it may change the identity', r.ok === true &&
		b.journal.secrets.imports.identity.private_key == K.OTHER_PRIVATE, sprintf('%J', r));
	r = WG.rpc.remove.call(b.account(), { name: 'home' });
	eq('removing the last file, with no instance using it, forgets the identity', [ r.ok, b.journal.secrets ], [ true, {} ]);
	r = imp(b, 'other', 'fr', conf(null, null, { address: '10.99.0.2/32' }));
	ok('after which any identity can be imported', r.ok === true, sprintf('%J', r));
}

// ── an identity in use by an instance stays until the instance lets go ────
// The sequence that left an instance on a stale key: import and connect,
// remove the other file, replace the last one with another identity.
// The store as it is now, null-safe: a missing part is a failed check here,
// never a crash.
function stored(b) {
	let st = b.journal.secrets.imports;
	return (type(st) == 'object') ? st : { configs: null, identity: {}, issued: null };
}
{
	let b = both(env());
	let reg = WG.register_key(b.instance('main'), null, null);
	ok('an instance registers the identity', reg.ok === true);
	eq('and the provider records that it holds it', stored(b).issued,
		{ main: stored(b).identity.id });
	eq('the list says which instances use it', WG.rpc.list.call(b.account(), {}).instances, [ 'main' ]);
	WG.rpc.remove.call(b.account(), { name: 'service' });
	let other = conf(null, null, { key: K.OTHER_PRIVATE, address: '10.99.0.2/32' });
	let r = imp(b, 'home', 'de', other);
	ok('replacing the last file with another identity is refused while an instance holds the current one',
		r.ok === false && match(r.error.message, /or reset or delete them first, or replace the identity: .* \(in use by: main\)$/) != null,
		sprintf('%J', r));
	r = WG.rpc.remove.call(b.account(), { name: 'home' });
	ok('removing the last file is allowed', r.ok === true && length(stored(b).configs || [ 1 ]) == 0);
	ok('but the identity stays while main holds it', stored(b).identity.private_key == K.PRIVATE);
	eq('so main\'s renewal still has its key', (WG.register_key(b.instance('main'), null, reg.registration).registration
		|| {}).private_key, K.PRIVATE);
	r = imp(b, 'new', 'de', other);
	ok('and another identity is still refused, with nothing imported', r.ok === false &&
		match(r.error.message, /in use by: main/) != null, sprintf('%J', r));
	ok('the same identity can come back meanwhile', imp(b, 'home', 'de', W.HOME, 'Berlin').ok === true);
	WG.rpc.remove.call(b.account(), { name: 'home' });

	// The instance is deleted (or reset): the core gives the registration back.
	eq('once the core gives the registration back', WG.unregister_key(b.instance('main'), reg.registration), { ok: true });
	eq('nothing holds the identity, and with no file left it is gone', b.journal.secrets, {});
	r = imp(b, 'new', 'de', other);
	ok('then another identity is imported', r.ok === true, sprintf('%J', r));
	let reg2 = WG.register_key(b.instance('main'), null, null);
	eq('and a new registration carries it', [ (reg2.registration || {}).private_key, (reg2.registration || {}).addresses ],
		[ K.OTHER_PRIVATE, [ '10.99.0.2/32' ] ]);
	eq('giving back a registration twice is fine', WG.unregister_key(b.instance('main'), reg.registration), { ok: true });
}
// ── a record that outlived its instance: the explicit override ───────────
// An instance deleted while the provider could not be loaded, or reset
// while the record was busy, never gives its registration back. The guard
// must not leave the user stuck: replace_identity forgets every such record.
{
	let b = both(env());
	WG.register_key(b.instance('main'), null, null);
	WG.register_key(b.instance('media'), null, null);
	WG.rpc.remove.call(b.account(), { name: 'service' });
	WG.rpc.remove.call(b.account(), { name: 'home' });
	let other = conf(null, null, { key: K.OTHER_PRIVATE, address: '10.99.0.2/32' });
	let call = function(args) {
		return WG.rpc['import'].call(b.account(), { name: 'new', country: 'de', text: other, ...args });
	};
	let r = call({});
	ok('without the override the records still refuse another identity, naming every instance', r.ok === false &&
		match(r.error.message, /\(in use by: main, media\)$/) != null, sprintf('%J', r));
	for (let v in [ 'yes', 1, 'true', {} ]) {
		r = call({ replace_identity: v });
		ok(sprintf('an override of %J is no override', v), r.ok === false && index(r.error.message, 'in use by') >= 0,
			sprintf('%J', r));
	}
	r = call({ replace_identity: true });
	ok('with replace_identity: true the new identity is imported', r.ok === true, sprintf('%J', r));
	eq('every old record is forgotten, the new identity is the store\'s', [ stored(b).issued,
		stored(b).identity.private_key ], [ {}, K.OTHER_PRIVATE ]);
	ok('and the log says whose records went, without a key', length(filter(b.journal.logs,
		(x) => index(x, 'main, media') >= 0)) == 1 && !length(filter(b.journal.logs, (x) => length(leaks(x)))));
	let rn = WG.register_key(b.instance('main'), null, null);
	eq('an instance that renews gets the new identity', (rn.registration || {}).private_key, K.OTHER_PRIVATE);
}
{
	// The override never puts two identities side by side: files of the old
	// one have to go first, override or not.
	let b = both(env());
	WG.register_key(b.instance('main'), null, null);
	let other = conf(null, null, { key: K.OTHER_PRIVATE, address: '10.99.0.2/32' });
	let r = WG.rpc['import'].call(b.account(), { name: 'new', country: 'de', text: other, replace_identity: true });
	ok('the override does not import beside files of the old identity', r.ok === false &&
		match(r.error.message, /remove the existing imported configurations first/) != null &&
		index(r.error.message, 'in use by') < 0, sprintf('%J', r));
	eq('and changes nothing', [ stored(b).identity.private_key, keys(stored(b).issued) ], [ K.PRIVATE, [ 'main' ] ]);
	r = WG.rpc['import'].call(b.account(), { name: 'service', country: 'nl', text: W.SERVICE, replace_identity: true });
	ok('with the same identity the override is a plain import that keeps the records', r.ok === true &&
		sprintf('%J', keys(stored(b).issued)) == '[ "main" ]', sprintf('%J', r));
}
{
	// The record is lost with a sign-out, which must empty the provider
	// scope: a renewal still carries the new identity to the instance.
	let b = both(env());
	let reg = WG.register_key(b.instance('main'), null, null);
	ok('every registration asks to be renewed after a day', (reg.registration || {}).refresh_at == b.journal.now + 86400,
		sprintf('%J', reg.registration));
	WG.logout(b.account());
	let other = conf(null, null, { key: K.OTHER_PRIVATE, address: '10.99.0.2/32' });
	ok('after a sign-out another identity can be imported', imp(b, 'new', 'de', other).ok === true);
	let rn = WG.register_key(b.instance('main'), null, reg.registration);
	eq('and the renewal hands the instance the new key and addresses', [ (rn.registration || {}).private_key,
		(rn.registration || {}).addresses ], [ K.OTHER_PRIVATE, [ '10.99.0.2/32' ] ]);
}
{
	let b = env();
	for (let i = 0; i < 32; i++)
		imp(b, sprintf('c%d', i), 'de', conf());
	let r = imp(b, 'one-more', 'de', conf());
	ok('at most 32 files', r.ok === false && index(r.error.message, 'at most 32') >= 0, sprintf('%J', r));
	r = imp(b, 'c5', 'nl', conf());
	ok('but a file can still be replaced at the limit', r.ok === true && r.replaced === true, sprintf('%J', r));
}

// ── a secret store that refuses writes ───────────────────────────────────
function refusing(ctx) {
	let real = ctx.secrets;
	ctx.secrets = { get: real.get, set: function() { return false; }, delete: function() { return false; } };
	return ctx;
}
{
	let b = both(env());
	let before = sprintf('%J', b.journal.secrets);
	let r = WG.rpc['import'].call(refusing(b.account()), { name: 'third', country: 'de',
		text: conf('DNS = 10.66.66.1, fd42:42:42::1', null, { address: '10.66.66.2/32, fd42:42:42::2/128' }) });
	ok('an import the store refuses fails, and says so', r.ok === false && r.error.code == 'provider' &&
		index(r.error.message, 'could not be stored') >= 0, sprintf('%J', r));
	r = WG.rpc.remove.call(refusing(b.account()), { name: 'home' });
	ok('a removal the store refuses says the file is still imported', r.ok === false &&
		index(r.error.message, 'still imported') >= 0, sprintf('%J', r));
	r = WG.logout(refusing(b.account()));
	ok('a sign-out the store refuses is no sign-out', r.ok === false && r.error.code == 'provider', sprintf('%J', r));
	eq('and nothing changed', sprintf('%J', b.journal.secrets), before);
}

// ── servers: one per imported peer ────────────────────────────────────────
{
	let b = both(env());
	let r = WG.fetch_servers(b.account());
	eq('the list is valid', C.validate_servers(r.servers, WG.capabilities), []);
	eq('one server per peer, named after its file', map(r.servers, (s) => [ s.id, s.name ]),
		[ [ 'home.1', 'home' ], [ 'service.1', 'service #1' ], [ 'service.2', 'service #2' ] ]);
	eq('the place from the form; without a city the file\'s name stands in', map(r.servers, (s) => [ s.country, s.city,
		s.city_code ]), [ [ 'de', 'Berlin', 'de-berlin' ], [ 'nl', 'service', 'nl-service' ], [ 'nl', 'service', 'nl-service' ] ]);
	eq('IPv6 where the peer takes all of it (::/0, or its two halves)', map(r.servers, (s) => s.ipv6), [ true, true, false ]);
	eq('the endpoints, host, port and key', map(r.servers, (s) => s.endpoints), [
		[ { host: '198.51.100.20', port: 51820, public_key: K.HOME_PUB } ],
		[ { host: '2001:db8:7::1', port: 51820, public_key: K.AMS_PUB } ],
		[ { host: '203.0.113.9', port: 443, public_key: K.FRA_PUB } ] ]);
	eq('no load, one hop mode', map(r.servers, (s) => [ s.load, s.hop_modes ]),
		[ [ null, [ 'standard' ] ], [ null, [ 'standard' ] ], [ null, [ 'standard' ] ] ]);
	eq('no key, preshared key or private key in the list', leaks(r.servers), []);
	eq('and no network', length(b.journal.requests), 0);

	let nc = env();
	let nr = imp(nc, 'nulcc', 'de' + chr(0) + 'x', conf(), 'Berlin');
	ok('a country with a NUL byte is refused, not cut short to "de"', nr.ok === false &&
		nr.error.code == 'invalid_input' && length(WG.fetch_servers(nc.account()).servers) == 0, sprintf('%J', nr));
	let v4 = env();
	imp(v4, 'v4only', 'se', conf(null, null, { address: '10.66.66.2/32' }) + '');
	imp(v4, 'v4b', 'se', replace(conf(), /AllowedIPs = [^\n]*/, 'AllowedIPs = 0.0.0.0/0, ::/0'), 'Göteborg');
	eq('an identity without an IPv6 address carries no IPv6, whatever AllowedIPs say',
		map(WG.fetch_servers(v4.account()).servers, (s) => s.ipv6), [ false, false ]);
	eq('a city with letters outside a-z keeps what it can', WG.fetch_servers(v4.account()).servers[1].city_code, 'se-g-teborg');
	let cyr = env();
	imp(cyr, 'msk', 'ru', conf(), 'Москва');
	eq('and one with none falls back to the file\'s name for its code', WG.fetch_servers(cyr.account()).servers[0].city_code,
		'ru-msk');
	eq('an empty store is an empty list', WG.fetch_servers(env().account()), { ok: true, servers: [] });
}

// ── the peer ──────────────────────────────────────────────────────────────
{
	let b = both(env());
	let list = WG.fetch_servers(b.account()).servers;
	let p = WG.peer(b.instance('main'), by_id(list, 'home.1'), 'standard', null);
	eq('the home peer: its endpoint, preshared key and keepalive, both families routed', p.peer, {
		endpoint_host: '198.51.100.20', endpoint_port: 51820, public_key: K.HOME_PUB,
		allowed_ips: [ '0.0.0.0/0', '::/0' ], preshared_key: K.PSK, persistent_keepalive: 15 });
	eq('a valid peer', C.validate_peer(p.peer), []);
	p = WG.peer(b.instance('main'), by_id(list, 'service.2'), 'standard', null);
	eq('a peer without either has neither, and still routes both families', p.peer, {
		endpoint_host: '203.0.113.9', endpoint_port: 443, public_key: K.FRA_PUB, allowed_ips: [ '0.0.0.0/0', '::/0' ] });
	p = WG.peer(b.instance('main'), by_id(list, 'service.1'), 'standard', null);
	eq('an IPv6 endpoint', [ p.peer.endpoint_host, p.peer.endpoint_port ], [ '2001:db8:7::1', 51820 ]);
	eq('the peer is offline', length(b.journal.requests), 0);

	WG.rpc.remove.call(b.account(), { name: 'service' });
	p = WG.peer(b.instance('main'), by_id(list, 'service.2'), 'standard', null);
	ok('a server of a removed file, still in a list not yet refreshed, is refused with advice',
		p.ok === false && p.error.code == 'invalid_input' && index(p.error.message, 'refresh the server list') >= 0,
		sprintf('%J', p));
	let forged = json(sprintf('%J', by_id(list, 'home.1')));
	forged.endpoints[0].public_key = K.FRA_PUB;
	p = WG.peer(b.instance('main'), forged, 'standard', null);
	ok('so is a record whose key is not the imported peer\'s', p.ok === false, sprintf('%J', p));
	p = WG.peer(b.instance('main'), by_id(list, 'home.1'), 'standard', by_id(list, 'service.1'));
	ok('an entry server is refused', p.ok === false && p.error.code == 'invalid_input');
	p = WG.peer(b.instance('main'), by_id(list, 'home.1'), 'multihop', null);
	ok('another hop mode is refused', p.ok === false && p.error.code == 'invalid_input');
}

// ── the key: the imported identity ────────────────────────────────────────
{
	let b = env();
	let r = WG.register_key(b.instance('main'), null, null);
	ok('with nothing imported there is no key, and the message says to import', r.ok === false &&
		r.error.code == 'provider' && index(r.error.message, 'import one first') >= 0, sprintf('%J', r));
	both(b);
	r = WG.register_key(b.instance('main'), null, null);
	eq('the identity is the registration: key, addresses, resolvers, a renewal a day later', r.registration, {
		private_key: K.PRIVATE, addresses: [ '10.66.66.2/32', 'fd42:42:42::2/128' ], refresh_at: b.journal.now + 86400,
		dns: { v4: [ '10.66.66.1' ], v6: [ 'fd42:42:42::1' ] } });
	eq('a valid registration', C.validate_registration(r.registration, WG.capabilities), []);
	let r2 = WG.register_key(b.instance('main'), null, r.registration);
	eq('a renewal returns it again', r2.registration, r.registration);
	eq('and a second instance gets it too', WG.register_key(b.instance('second'), null, null).registration, r.registration);
	ok('a key from the core is refused', WG.register_key(b.instance('main'), { public_key: K.HOME_PUB }, null).ok === false);
	ok('and so is an account-wide context', WG.register_key(b.account(), null, null).ok === false);
	eq('unregistering is nothing to do', WG.unregister_key(b.instance('main'), r.registration), { ok: true });

	let nodns = env();
	imp(nodns, 'plain', 'de', conf());
	ok('a file without resolvers registers without them', WG.register_key(nodns.instance('main'), null, null)
		.registration.dns == null);
}

// ── sign-out forgets the imports ──────────────────────────────────────────
{
	let b = both(env());
	let r = WG.logout(b.account());
	eq('sign-out leaves the provider scope empty', [ r, b.journal.secrets ], [ { ok: true }, {} ]);
	eq('so the list is empty', WG.fetch_servers(b.account()).servers, []);
	ok('and there is no key until the next import', WG.register_key(b.instance('main'), null, null).ok === false);
	eq('signing out with nothing imported is fine too', WG.logout(b.account()), { ok: true });
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL WIREGUARD PROVIDER TESTS PASSED');
exit(fails ? 1 : 0);
