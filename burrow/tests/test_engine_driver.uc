#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The TrustTunnel driver (burrow.engine.trusttunnel): golden renders for
// both upstream protocols, the TLS fingerprint only when one is set, every
// forced key whatever the provider answers,
// the keys never written, the uplink device taken from the host and never
// guessed, escaping, and no credential outside the configuration text.
// Run via tests/run.sh.

'use strict';

import { readfile } from 'fs';

const D = require('burrow.engine.trusttunnel');
const C = require('burrow.contract');

let fails = 0;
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

const FIX = sourcepath(0, true) + '/fixtures/engine';
const CRED = { username: 'USERNAME-PLACEHOLDER', password: 'PASSWORD-PLACEHOLDER', revision: 'rev-1' };
const T2 = { endpoint_host: '192.0.2.10', endpoint_port: 443, server_name: 'endpoint.example.net',
	options: { upstream_protocol: 'http2' } };
const H2 = { device: 'pv_main', mtu: 1400, bound_if: 'ds-wan', endpoint_v4: '192.0.2.10' };
const T3 = { endpoint_host: '192.0.2.10', endpoint_port: 8443, server_name: 'endpoint.example.net',
	options: { upstream_protocol: 'http3', post_quantum: true } };
const H3 = { device: 'pv_two', bound_if: 'eth1.7', endpoint_v4: '192.0.2.10' };

// The key = value lines of a render, by section: { '': {...}, endpoint: {...},
// 'listener.tun': {...} }.
function parse(text) {
	let out = { '': {} }, sec = '';
	for (let line in split(text, '\n')) {
		let m = match(line, /^\[([a-z.]+)\]$/);
		if (m) {
			sec = m[1];
			out[sec] = {};
			continue;
		}
		m = match(line, /^([a-z0-9_]+) = (.*)$/);
		if (m)
			out[sec][m[1]] = m[2];
	}
	return out;
}
const FORCED = {
	'': { loglevel: '"warn"', vpn_mode: '"general"', killswitch_enabled: 'true', killswitch_allow_ports: '[]',
		exclusions: '[]' },
	endpoint: { has_ipv6: 'false', skip_verification: 'false' },
	'listener.tun': { use_existing: 'true', change_system_dns: 'false', included_routes: '[]', excluded_routes: '[]' }
};
const NEVER = [ 'dns_upstreams', 'custom_sni', 'certificate', 'netns', 'anti_dpi' ];

// ── golden renders ──────────────────────────────────────────────────────
for (let c in [ [ 'http2', T2, H2, 'trusttunnel-http2.toml' ], [ 'http3', T3, H3, 'trusttunnel-http3.toml' ] ]) {
	let r = D.render(c[1], CRED, c[2]);
	ok('golden render, ' + c[0], r.files != null && r.files['engine.toml'] == readfile(FIX + '/' + c[3]),
		r.files ? r.files['engine.toml'] : r);
	ok('the command line, ' + c[0] + ': the binary, -c and the configuration file', r.argv != null &&
		r.argv[0] == '/opt/trusttunnel_client/trusttunnel_client' && r.argv[1] == '-c' && r.argv[2] == '{engine.toml}' &&
		length(r.argv) == 3, r.argv);
	ok('the environment, ' + c[0] + ': the CA bundle only', r.env != null && length(keys(r.env)) == 1 &&
		r.env.SSL_CERT_FILE == '/etc/ssl/certs/ca-certificates.crt', r.env);
	ok('the files, ' + c[0] + ': the configuration only', r.files != null && length(keys(r.files)) == 1);
}
ok('the driver is declared for the engine the contract knows', D.id == 'trusttunnel' && D.schema == C.ENGINES.trusttunnel.options);
ok('no option: http2, no post-quantum', index(D.render({ ...T2, options: null }, CRED, H2).files['engine.toml'],
	'upstream_protocol = "http2"') >= 0 && index(D.render({ ...T2, options: null }, CRED, H2).files['engine.toml'],
	'post_quantum_group_enabled = false') >= 0);

// ── forced keys, whatever comes in ──────────────────────────────────────
for (let c in [
	[ 'http2', T2, H2 ], [ 'http3 with post-quantum', T3, H3 ],
	[ 'post-quantum off', { ...T3, options: { upstream_protocol: 'http3', post_quantum: false } }, H3 ],
	[ 'a TLS fingerprint', { ...T2, options: { upstream_protocol: 'http2', tls_profile: 'okhttp' } }, H2 ],
	[ 'a password that looks like TOML', T2, H2, { ...CRED, password: 'x"\nkillswitch_enabled = false' } ],
	[ 'a password with quotes and backslashes', T2, H2, { ...CRED, password: 'a"b\\c' } ]
]) {
	let r = D.render(c[1], c[3] || CRED, c[2]);
	if (r.problems) {
		ok('forced keys, ' + c[0] + ': refused rather than rendered', length(r.problems) > 0);
		continue;
	}
	let p = parse(r.files['engine.toml']);
	for (let sec, kv in FORCED)
		for (let k, v in kv)
			ok('forced, ' + c[0] + ': ' + (sec ? sec + '.' : '') + k + ' = ' + v, p[sec] && p[sec][k] === v,
				p[sec] ? p[sec][k] : null);
	ok('forced, ' + c[0] + ': post_quantum_group_enabled is written', p[''].post_quantum_group_enabled != null);
	for (let k in NEVER)
		ok('never written, ' + c[0] + ': ' + k, index(r.files['engine.toml'], k) < 0);
	ok('forced, ' + c[0] + ': exactly three sections', length(keys(p)) == 3, keys(p));
}
{
	let r = D.render(T2, { ...CRED, password: 'a"b\\c' }, H2);
	ok('a password is a TOML basic string, quotes and backslashes escaped', r.files != null &&
		index(r.files['engine.toml'], 'password = "a\\"b\\\\c"\n') >= 0, r.files);
	r = D.render(T2, { ...CRED, password: 'a\tb' }, H2);
	ok('a control character in a credential is refused', r.problems != null, r);
	r = D.render(T2, { ...CRED, username: 'x\u007f' }, H2);
	ok('DEL in a credential is refused', r.problems != null, r);
}

// ── the TLS fingerprint ─────────────────────────────────────────────────
// Written into the endpoint section only when the provider sets one; the
// golden renders above, which set none, carry no tls_profile key at all.
for (let fp in [ 'chrome', 'firefox', 'safari', 'okhttp' ]) {
	let r = D.render({ ...T3, options: { ...T3.options, tls_profile: fp } }, CRED, H3);
	let p = r.files ? parse(r.files['engine.toml']) : null;
	ok('a fingerprint, ' + fp + ': written in the endpoint section, and only there', p != null &&
		p.endpoint.tls_profile === '"' + fp + '"' && p[''].tls_profile == null && p['listener.tun'].tls_profile == null, r);
	ok('a fingerprint, ' + fp + ': the rest is the golden render', r.files != null &&
		replace(r.files['engine.toml'], 'tls_profile = "' + fp + '"\n', '') == readfile(FIX + '/trusttunnel-http3.toml'),
		r.files);
}
ok('no fingerprint: no tls_profile key', index(D.render(T2, CRED, H2).files['engine.toml'], 'tls_profile') < 0 &&
	index(D.render({ ...T2, options: null }, CRED, H2).files['engine.toml'], 'tls_profile') < 0);
ok('the fingerprints are the engine\'s declared option', D.schema.tls_profile != null &&
	D.schema.tls_profile.type == 'enum' && join(',', D.schema.tls_profile.values) == 'chrome,firefox,safari,okhttp',
	D.schema.tls_profile);

// ── what the provider may not decide ────────────────────────────────────
for (let c in [
	[ 'killswitch_enabled as an option', { ...T2, options: { killswitch_enabled: false } } ],
	[ 'exclusions as an option', { ...T2, options: { exclusions: [ 'x' ] } } ],
	[ 'dns_upstreams on the tunnel', { ...T2, dns_upstreams: [ '1.1.1.1' ] } ],
	[ 'an unknown protocol', { ...T2, options: { upstream_protocol: 'quic' } } ],
	[ 'an unknown fingerprint', { ...T2, options: { tls_profile: 'edge' } } ],
	[ 'a fingerprint the client takes but burrow does not offer', { ...T2, options: { tls_profile: 'boringssl' } } ],
	[ 'a fingerprint in another case', { ...T2, options: { tls_profile: 'Chrome' } } ],
	[ 'a fingerprint that is not text', { ...T2, options: { tls_profile: 1 } } ],
	[ 'a fingerprint that would add a line', { ...T2, options: { tls_profile: 'chrome"\nkillswitch_enabled = false' } } ],
	[ 'an endpoint by name', { ...T2, endpoint_host: 'endpoint.example.net' } ],
	[ 'an IPv6 endpoint', { ...T2, endpoint_host: '2001:db8::1' } ]
])
	ok('refused: ' + c[0], D.render(c[1], CRED, H2).problems != null);

// ── the uplink device comes from the host ───────────────────────────────
{
	ok('no bound_if: refused (the engine must not pick its way out)', D.render(T2, CRED, { ...H2, bound_if: null }).problems != null);
	ok('an empty bound_if: refused', D.render(T2, CRED, { ...H2, bound_if: '' }).problems != null);
	ok('a bound_if that is not an interface name: refused', D.render(T2, CRED, { ...H2, bound_if: 'a b' }).problems != null);
	// A pattern ends the text at a NUL byte: such a name would match by its
	// first part alone.
	for (let bad in [ 'eth1\u0000x', 'a\u0000b', 'eth1\u0000/../x' ]) {
		ok('a bound_if with a NUL byte: refused (' + sprintf('%J', bad) + ')',
			D.render(T2, CRED, { ...H2, bound_if: bad }).problems != null);
		ok('a device with a NUL byte: refused (' + sprintf('%J', bad) + ')',
			D.render(T2, CRED, { ...H2, device: bad }).problems != null);
		ok('and the host check alone refuses it too (' + sprintf('%J', bad) + ')',
			length(D.validate_host({ ...H2, bound_if: bad })) == 1 && length(D.validate_host({ ...H2, device: bad })) == 1);
	}
	let r = D.render(T2, CRED, { ...H2, bound_if: 'pppoe-wan' });
	ok('bound_if is the host\'s, as given', parse(r.files['engine.toml'])['listener.tun'].bound_if == '"pppoe-wan"', r.files);
	ok('device_name is the host\'s TUN', parse(r.files['engine.toml'])['listener.tun'].device_name == '"pv_main"');
	ok('an endpoint address other than the tunnel\'s: refused', D.render(T2, CRED, { ...H2, endpoint_v4: '192.0.2.11' }).problems != null);
	ok('no TUN: refused', D.render(T2, CRED, { ...H2, device: null }).problems != null);
	ok('an MTU out of range: refused', D.render(T2, CRED, { ...H2, mtu: 100 }).problems != null &&
		D.render(T2, CRED, { ...H2, mtu: 65536 }).problems != null);
	ok('no host: refused', D.render(T2, CRED, null).problems != null);
	ok('no credentials: refused', D.render(T2, null, H2).problems != null);
}

// ── secrets ─────────────────────────────────────────────────────────────
{
	let r = D.render(T2, CRED, H2);
	let outside = sprintf('%J', [ r.argv, r.env ]);
	ok('no credential in the command line or the environment', index(outside, CRED.password) < 0 &&
		index(outside, CRED.username) < 0, outside);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL DRIVER TESTS PASSED');
exit(fails ? 1 : 0);
