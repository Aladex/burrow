#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Generator requests, strict WireGuard configuration parsing and proof that
// the returned configuration belongs to the selected device.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const W = loadfile(HERE + '/fixtures/airvpn_world.uc')();
const C = require('burrow.contract');
const API = require('burrow.provider.airvpn.api');
let CONF = null, GENERATOR = null, VERIFY = null;
try { CONF = require('burrow.provider.airvpn.conf'); } catch (e) {}
try { GENERATOR = require('burrow.provider.airvpn.generator'); } catch (e) {}
try { VERIFY = require('burrow.provider.airvpn.verify'); } catch (e) {}

const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
const PRIVATE_D1 = 'mDF+E/muqQMSivT5uWxDCwSc1p1BvRNA6CFk9MV6Qn4=';
const PSK_D1 = 'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=';
const PUBLIC_D1 = 'Mvr+g0hprKFG5j5qgAyuRWIrAhCMel3OuLNVxDjYsCg=';
const PUBLIC_D2 = 'VpKnhMYX8GfYzOZZWZiLPZqbG8Wt5Zwrg2o6e79m3AY=';
const OTHER_PRIVATE = '+IqPWDwcsVpnUY3GvNuVVn5NgK//m9soteSrV6F/8Hg=';
// A valid WireGuard key whose 43 data characters are all ASCII letters. As a
// line of its own it reads as "<name> =" with the whole key for the name, so
// it is the shape a diagnostic must never repeat.
const LETTER_KEY = 'qAxycHlNRzLwtuYdoNijLEiJrxIDqUifURzyVpqqVFo=';
// What a refused profile's error may quote back.
const PROFILE_SECRETS = [ PRIVATE_D1, PSK_D1 ];

let fails = 0, error_texts = [];
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function invoke(fn) {
	try { return fn(); } catch (e) { return { threw: '' + e }; }
}
function env() {
	let holder = {}, t0 = time();
	let world = W.make({ now: function() { return holder.b ? holder.b.journal.now : t0; } });
	holder.b = CTXD.make({ provider: 'airvpn', options: {}, now: t0,
		respond: function(req) { return world.respond(req); }, exec: world.exec });
	return { b: holder.b, world: world, j: holder.b.journal, t0: t0 };
}
function parse(text) {
	return invoke(() => CONF.parse(text));
}
function fetch(ctx, key, device, server) {
	return invoke(() => GENERATOR.fetch(ctx, key, device, server));
}
function verify(ctx, device, conf) {
	return invoke(() => VERIFY.verify(ctx, device, conf));
}
function session(e) {
	e.j.secrets.token = W.KEY;
}
// Fields of a result's error envelope, null when there is none.
function field(r, name) {
	return (type(r) == 'object' && type(r.error) == 'object') ? r.error[name] : null;
}
// Whether any of `secrets` is in `text`, padded or without its padding '='.
function quoted(text, secrets) {
	for (let s in secrets) {
		if (index(text, s) >= 0)
			return true;
		if (substr(s, -1) == '=' && index(text, substr(s, 0, -1)) >= 0)
			return true;
	}
	return false;
}
function rejected(label, r, key) {
	push(error_texts, sprintf('%J', r));
	ok(label, r.ok === false && field(r, 'message') != null && index(field(r, 'message'), key) >= 0, r);
}
function without_key(raw, key) {
	return join('\n', filter(split(raw, '\n'), (line) => index(line, key + ' = ') != 0));
}
// The generator answers `text` whatever device it is asked for.
function answers(e, text) {
	e.world.conf = function(name) { return text; };
}
function fetch_d1(e) {
	return fetch(e.b.account(), W.KEY, 'burrow-a1b2c3', 'Achernar');
}

// ── parser ───────────────────────────────────────────────────────────────
{
	let e = env(), raw = e.world.conf('burrow-a1b2c3'), r = parse(raw);
	ok('the exact live-shaped configuration parses', r.ok === true, r);
	eq('its addresses are one IPv4 /32 and one IPv6 /128', r.addresses,
		[ '10.128.1.2/32', 'fd7d:76ee:e68f:a993::1:2/128' ]);
	eq('its resolvers preserve both families', r.dns, { v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] });
	ok('its private, peer and preshared keys have the expected values', r.private_key == PRIVATE_D1 &&
		r.public_key == SERVER_KEY && r.preshared_key == PSK_D1, r);
	ok('MTU and keepalive are integers', r.mtu == 1320 && r.persistent_keepalive == 15, r);

	let commented = '# a comment\n; another comment\n' + replace(raw, '\n', '\r\n');
	r = parse(commented);
	ok('CRLF and full-line comments are accepted', r.ok === true && r.private_key == PRIVATE_D1, r);

	for (let key in [ 'Address', 'PrivateKey', 'DNS', 'PublicKey', 'PresharedKey' ]) {
		let missing = without_key(raw, key);
		r = parse(missing);
		rejected('a missing ' + key + ' is refused by key name', r, key);
	}
	r = parse(raw + '[Peer]\n');
	rejected('a second [Peer] is refused', r, 'Peer');
	r = parse(raw + '[Interface]\n');
	rejected('a second [Interface] is refused', r, 'Interface');
	r = parse(replace(raw, '/32,', '/24,'));
	rejected('an IPv4 prefix other than /32 is refused', r, 'Address');
	r = parse(replace(raw, /Address = [^\n]+\n/, 'Address = fd7d:76ee:e68f:a993::1:2/128\n'));
	rejected('an IPv6-only address list is refused', r, 'Address');
	r = parse(replace(raw, 'PrivateKey = ' + PRIVATE_D1, 'PrivateKey = not-a-key'));
	rejected('an invalid private key is refused without its value', r, 'PrivateKey');
	r = parse(replace(raw, 'PrivateKey = ', 'Address = 10.128.1.2/32\nPrivateKey = '));
	rejected('a duplicate Address is refused', r, 'Address');
	r = parse(raw + sprintf('%9000s', ''));
	rejected('an oversized configuration is refused', r, '8192');

	// Whatever stands before an assignment sign is not repeated: not a name
	// the configuration offers, and not a key which reads as one.
	let shapes = [
		[ 'an unknown key', 'unsupported key in [Interface]',
			replace(raw, 'PrivateKey = ', 'SecretValue = hidden\nPrivateKey = ') ],
		[ 'a key-shaped standalone line in [Peer]', 'unsupported key in [Peer]', raw + LETTER_KEY + '\n' ],
		[ 'a key-shaped standalone line in [Interface]', 'unsupported key in [Interface]',
			replace(raw, 'MTU = ', LETTER_KEY + '\nMTU = ') ],
		[ 'a key-shaped line without its padding', 'a line which is not key = value',
			raw + substr(LETTER_KEY, 0, -1) + '\n' ]
	];
	let logenv = env(), logged = [];
	for (let shape in shapes) {
		r = parse(shape[2]);
		push(error_texts, sprintf('%J', r));
		logenv.b.account().log('' + field(r, 'message'));
		push(logged, field(r, 'message'));
		ok(shape[0] + ' is refused by a static message', r.ok === false && field(r, 'code') == 'invalid_input' &&
			field(r, 'message') == shape[1] && !quoted('' + field(r, 'message'), [ LETTER_KEY, 'SecretValue', 'hidden' ]), r);
	}
	ok('a logged parser error repeats none of it', !quoted(join('\n', logenv.j.logs), [ LETTER_KEY ]) &&
		index(join('\n', logenv.j.logs), 'hidden') < 0, logged);
	let letters = match(LETTER_KEY, /^([A-Za-z]+)=$/);
	ok('the letter-only key really is a valid WireGuard key which reads as a name and an assignment sign',
		C.is_wg_key(LETTER_KEY) == true && letters != null && letters[1] == substr(LETTER_KEY, 0, -1),
		LETTER_KEY);
	ok('the parser takes no context and logs nothing', length(e.j.logs) == 0, e.j.logs);
}
let parser_errors = join('\n', error_texts);
ok('no parser error contains key material, an address or a rejected value',
	!quoted(parser_errors, [ PRIVATE_D1, PSK_D1, LETTER_KEY ]) &&
	index(parser_errors, '10.128.1.2') < 0 && index(parser_errors, 'not-a-key') < 0 &&
	index(parser_errors, 'hidden') < 0 && index(parser_errors, 'SecretValue') < 0);

// ── generator request and response ───────────────────────────────────────
{
	let e = env();
	session(e);
	let r = fetch_d1(e), q = e.j.requests[0];
	ok('the generator returns the plain configuration text', r.ok === true && r.text == e.world.conf('burrow-a1b2c3'), r);
	ok('the request matches the confirmed generator request', q != null && q.method == 'GET' &&
		q.url == W.BASE + '/generator/?protocols=wireguard_1_udp_1637&servers=Achernar&device=burrow-a1b2c3' +
		'&system=other&wireguard_mtu=1320&wireguard_persistent_keepalive=15&format=json' &&
		q.timeout == 15 && q.headers['API-KEY'] == W.KEY, q);
	ok('format=json still has the octet-stream response and attachment', r.headers != null &&
		r.headers['content-type'] == 'application/octetstream' && index(r.headers['content-disposition'], '.conf') >= 0,
		r.headers);
}
{
	// A comment is not a section to the parser; the generator reads the same.
	let e = env();
	session(e);
	let text = replace(e.world.conf('burrow-a1b2c3'), 'MTU = 1320\n',
		'MTU = 1320\n# [Peer] and [Interface], named in a comment\n; [Peer] once more\n');
	answers(e, text);
	let parsed = parse(text), r = fetch_d1(e);
	ok('a comment naming a section is not a section, to the generator as to the parser', parsed.ok === true &&
		r.ok === true && r.text == text, { parsed: parsed, generated: r });
}
{
	let e = env();
	session(e);
	let text = '# generated for a test device\n\n; another comment\n' + e.world.conf('burrow-a1b2c3');
	answers(e, text);
	let parsed = parse(text), r = fetch_d1(e);
	ok('leading comments and blank lines are accepted by both parser and generator', parsed.ok === true &&
		r.ok === true && r.text == text, { parsed: parsed, generated: r });
}
{
	let e = env();
	session(e);
	let raw = e.world.conf('burrow-a1b2c3'), cut = index(raw, '[Peer]\n');
	let cases = [
		[ 'two concatenated profiles', raw + raw ],
		[ 'a second [Peer]', raw + '[Peer]\n' ],
		[ 'a reversed configuration', substr(raw, cut) + '\n' + substr(raw, 0, cut) ],
		[ 'an unknown section', raw + '[Other]\n' ],
		[ 'an empty body', '' ],
		[ 'an HTML body', '<html>Service unavailable</html>\n' ]
	];
	for (let c in cases) {
		answers(e, c[1]);
		let parsed = parse(c[1]), r = fetch_d1(e);
		ok(c[0] + ' is refused by the generator as by the parser', parsed.ok === false && r.ok === false &&
			field(r, 'code') == 'provider', { parsed: parsed, generated: r });
	}
}
{
	let e = env();
	session(e);
	e.world.generator_doc = { result: 'ok', files: [ 'one.conf', 'two.conf' ] };
	let r = fetch_d1(e);
	ok('several returned files are a provider error, not a configuration', r.ok === false &&
		field(r, 'code') == 'provider', r);
}

// ── generator errors ─────────────────────────────────────────────────────
{
	let e = env();
	session(e);
	// The service may quote the profile it refused, by label, in its error.
	let errors = [
		[ 'a generator error quoting the private and preshared keys returns neither, nor any of its text',
			{ PrivateKey: PRIVATE_D1, PresharedKey: PSK_D1 } ],
		[ 'the same error as one line of text returns neither either',
			'PrivateKey = ' + PRIVATE_D1 + ', PresharedKey = ' + PSK_D1 ],
		[ 'any other generator error text is left out as well', 'Unrelated text about a device' ]
	], left_out = [ 'PrivateKey', 'PresharedKey', 'Unrelated', PRIVATE_D1, PSK_D1 ], messages = [];
	for (let error in errors) {
		e.world.error = error[1];
		let r = fetch_d1(e), whole = sprintf('%J', r);
		push(messages, field(r, 'message'));
		ok(error[0], r.ok === false && field(r, 'code') == 'provider' && type(field(r, 'message')) == 'string' &&
			!quoted(whole, left_out) && length(e.j.logs) == 0, r);
	}
	ok('a generator error\'s message is the same whatever the service said',
		type(messages[0]) == 'string' && messages[0] == messages[1] && messages[1] == messages[2],
		messages);
	e.b.account().log(join(' ', messages));
	ok('a logged generator error repeats none of it', !quoted(join('\n', e.j.logs), PROFILE_SECRETS) &&
		index(join('\n', e.j.logs), 'PrivateKey') < 0, e.j.logs);
}
{
	let e = env();
	session(e);
	e.world.error = 'Too many requests ' + PRIVATE_D1;
	let r = fetch_d1(e), limited = field(r, 'message');
	ok('a rate-limit error keeps its class and retry hint without the text', r.ok === false &&
		field(r, 'code') == 'rate_limited' && field(r, 'retry_after') == 600 && e.j.secrets.cooldown_until == e.t0 + 600 &&
		!quoted(sprintf('%J', r), PROFILE_SECRETS) && index('' + limited, 'Too many') < 0, r);
	delete e.j.secrets.cooldown_until;
	e.world.error = null;
	e.world.scenario = 'rate_limited';
	r = fetch_d1(e);
	ok('an HTTP 429 keeps its own retry hint and the same message', r.ok === false && field(r, 'code') == 'rate_limited' &&
		field(r, 'retry_after') == 120 && e.j.secrets.cooldown_until == e.t0 + 120 && field(r, 'message') == limited, r);
	delete e.j.secrets.cooldown_until;
	e.world.scenario = 'ok';

	e.world.result = 'No user';
	r = fetch_d1(e);
	ok('No user is session_expired, drops the stored key and keeps its text out', r.ok === false &&
		field(r, 'code') == 'session_expired' && e.j.secrets.token == null &&
		index('' + field(r, 'message'), 'No user') < 0, r);
	session(e);
	e.world.result = 'Not authorized ' + PRIVATE_D1;
	r = fetch_d1(e);
	ok('a refusal quoting a key is session_expired without it', r.ok === false && field(r, 'code') == 'session_expired' &&
		e.j.secrets.token == null && !quoted(sprintf('%J', r), PROFILE_SECRETS), r);
	session(e);
	let respond = e.world.respond;
	e.world.respond = function(req) {
		let answer = respond(req);
		e.j.secrets.token = W.OTHER_KEY;
		return answer;
	};
	r = fetch_d1(e);
	ok('a session replaced while the generator answered is busy, with a static message', r.ok === false &&
		field(r, 'code') == 'busy' && e.j.secrets.token == W.OTHER_KEY &&
		index('' + field(r, 'message'), 'Not authorized') < 0, r);
	e.world.respond = respond;

	e.world.result = null;
	e.world.error = 'Device not found';
	r = fetch_d1(e);
	ok('generator not_found keeps its internal answer', r.not_found === true, r);
	e.world.error = null;
	e.world.scenario = 'network_down';
	r = fetch_d1(e);
	let failed = field(r, 'message');
	ok('generator transport failure stays a network error', r.ok === false && field(r, 'code') == 'network', r);
	e.world.scenario = 'server_error';
	r = fetch_d1(e);
	ok('a 5xx answer is the same network error with the same message', r.ok === false && field(r, 'code') == 'network' &&
		field(r, 'message') == failed, r);
}
{
	// Below the generator, the transport's own error text has keys removed.
	let e = env();
	session(e);
	e.world.error = 'PrivateKey = ' + PRIVATE_D1 + ', PresharedKey = ' + PSK_D1;
	let r = invoke(() => API.get(e.b.account(), 'generator', {}, W.KEY, { format_last: true }));
	ok('the transport removes a WireGuard key quoted in a service error, as it does the API key', r.ok === false &&
		field(r, 'code') == 'provider' && field(r, 'message') == 'PrivateKey = [redacted], PresharedKey = [redacted]', r);
}
{
	let e = env();
	session(e);
	e.j.secrets.cooldown_until = e.t0 + 600;
	let r = fetch_d1(e);
	ok('the generator request honors the account cooldown', r.ok === false && field(r, 'code') == 'rate_limited' &&
		length(e.j.requests) == 0, r);
}

// ── verification ─────────────────────────────────────────────────────────
{
	let e = env(), device = e.world.devices[2], conf = parse(e.world.conf('burrow-a1b2c3'));
	let r = verify(e.b.account(), device, conf);
	ok('a correct configuration passes verification', r.ok === true, r);
	ok('wg pubkey receives the private key only on stdin', length(e.j.execs) == 1 &&
		e.j.execs[0][0] == 'wg' && e.j.execs[0][1] == 'pubkey' &&
		index(sprintf('%J', e.j.execs), PRIVATE_D1) < 0 && index(sprintf('%J', e.j.execs), PSK_D1) < 0, e.j.execs);

	r = verify(e.b.account(), device, parse(e.world.conf('no-such-device')));
	ok('Default\'s silent-fallback configuration is another device', r.error == 'other_device', r);
	let wrong_address = CTXD.clone(device);
	wrong_address.wireguard_ipv4 = '10.128.1.3';
	r = verify(e.b.account(), wrong_address, conf);
	ok('the right key with the wrong IPv4 is another device', r.error == 'other_device', r);
	let wrong_key = CTXD.clone(device);
	wrong_key.wireguard_public_key = PUBLIC_D2;
	r = verify(e.b.account(), wrong_key, conf);
	ok('the right address with the wrong public key is another device', r.error == 'other_device', r);
	let wrong_v6 = CTXD.clone(device);
	wrong_v6.wireguard_ipv6 = 'fd7d:76ee:e68f:a993::1:3';
	r = verify(e.b.account(), wrong_v6, conf);
	ok('a wrong IPv6 is another device too', r.error == 'other_device', r);
	let without_v6 = parse(replace(e.world.conf('burrow-a1b2c3'), /Address = [^\n]+\n/,
		'Address = 10.128.1.2/32\n'));
	ok('a configuration with its IPv4 address only parses', without_v6.ok === true && length(without_v6.addresses) == 1,
		without_v6);
	r = verify(e.b.account(), device, without_v6);
	ok('a listed IPv6 missing from the configuration is another device', r.error == 'other_device', r);
	let no_v6 = CTXD.clone(device);
	delete no_v6.wireguard_ipv6;
	r = verify(e.b.account(), no_v6, conf);
	ok('an unlisted device IPv6 does not reject a configuration which has one', r.ok === true, r);
	r = verify(e.b.account(), no_v6, without_v6);
	ok('neither side listing IPv6 is valid too', r.ok === true, r);
	no_v6.wireguard_ipv6 = '';
	r = verify(e.b.account(), no_v6, conf);
	ok('an empty device IPv6 counts as unlisted as well', r.ok === true, r);

	let before = length(e.j.execs);
	r = verify(e.b.account(), device, parse(replace(e.world.conf('burrow-a1b2c3'), SERVER_KEY, PUBLIC_D1)));
	ok('a wrong peer key is another device without invoking wg pubkey', r.error == 'other_device' &&
		length(e.j.execs) == before, r);
	r = verify(e.b.account(), device, parse(replace(e.world.conf('burrow-a1b2c3'), PRIVATE_D1, OTHER_PRIVATE)));
	ok('wg pubkey failure is a provider error', r.ok === false && field(r, 'code') == 'provider', r);
	ok('neither private nor preshared key reaches argv or an error text',
		index(sprintf('%J', e.j.execs), PRIVATE_D1) < 0 && index(sprintf('%J', e.j.execs), OTHER_PRIVATE) < 0 &&
		index(sprintf('%J', r), OTHER_PRIVATE) < 0 &&
		index(sprintf('%J', r), PSK_D1) < 0, r);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL AIRVPN GENERATOR TESTS PASSED');
exit(fails ? 1 : 0);
