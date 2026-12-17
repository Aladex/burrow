// SPDX-License-Identifier: MIT
// Strict parsing of one WireGuard configuration. An error names at most a
// supported key whose value is wrong, never that value nor the line: what
// stands before an assignment sign may be anything, key material included,
// so an unsupported one is reported by its section only.

'use strict';

const C = require('burrow.contract');
const API = require('burrow.provider.airvpn.api');

const MAX_SIZE = 8192;
const ALLOWED = {
	Interface: [ 'Address', 'PrivateKey', 'MTU', 'DNS' ],
	Peer: [ 'PublicKey', 'PresharedKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive' ]
};

function bad(key) {
	return API.fail('invalid_input', key);
}

// A line which carries nothing: blank, or a comment to its end.
function skipped(line) {
	return line == '' || substr(line, 0, 1) == '#' || substr(line, 0, 1) == ';';
}

// The section a line opens, or null. A header is a whole trimmed line, so a
// comment naming a section opens nothing.
function section_of(line) {
	let m = match(line, /^\[([A-Za-z][A-Za-z0-9]*)\]$/);
	return m ? m[1] : null;
}

// The sections a text opens, in order, read exactly as parse() reads them. A
// caller which needs the shape of a text and not its values shares this
// reading with the parser instead of keeping rules of its own.
function sections(text) {
	let out = [];
	if (type(text) == 'string')
		for (let raw in split(text, '\n')) {
			let name = section_of(trim(raw));
			if (name != null)
				push(out, name);
		}
	return out;
}

function addresses(value) {
	let parts = split(value, ','), out = [];
	if (length(parts) < 1 || length(parts) > 2)
		return null;
	let v4 = trim(parts[0]);
	if (!C.is_cidr(v4) || index(v4, ':') >= 0 || substr(v4, -3) != '/32')
		return null;
	push(out, v4);
	if (length(parts) == 2) {
		let v6 = trim(parts[1]);
		if (!C.is_cidr(v6) || index(v6, ':') < 0 || substr(v6, -4) != '/128')
			return null;
		push(out, v6);
	}
	return out;
}

function dns(value) {
	let out = { v4: [], v6: [] };
	for (let part in split(value, ',')) {
		let ip = trim(part);
		if (!C.is_ip(ip))
			return null;
		push(out[(index(ip, ':') >= 0) ? 'v6' : 'v4'], ip);
	}
	return length(out.v4) ? out : null;
}

function endpoint(value) {
	let host, port;
	if (substr(value, 0, 1) == '[') {
		let m = match(value, /^\[([0-9A-Fa-f:]+)\]:([0-9]+)$/);
		if (!m)
			return null;
		host = m[1];
		port = m[2];
	} else {
		let m = match(value, /^([0-9.]+):([0-9]+)$/);
		if (!m)
			return null;
		host = m[1];
		port = m[2];
	}
	if (!C.is_ip(host) || !match(port, /^[0-9]+$/) || int(port) < 1 || int(port) > 65535)
		return null;
	return { host: host, port: int(port) };
}

function prefixes(value) {
	let out = [];
	for (let part in split(value, ',')) {
		let prefix = trim(part);
		if (!C.is_cidr(prefix))
			return null;
		push(out, prefix);
	}
	return length(out) ? out : null;
}

function parse(text) {
	if (type(text) != 'string')
		return bad('the configuration is not text');
	if (length(text) > MAX_SIZE)
		return bad('the configuration exceeds 8192 bytes');
	let section = null, counts = { Interface: 0, Peer: 0 }, seen = {}, out = { addresses: [] };
	for (let raw in split(text, '\n')) {
		let line = trim(raw);
		if (skipped(line))
			continue;
		let name = section_of(line);
		if (name != null) {
			if (!(name in ALLOWED))
				return bad('an unknown section');
			section = name;
			counts[name]++;
			if (counts[name] > 1)
				return bad('a second [' + name + '] section');
			if (name == 'Interface' && counts.Peer > 0)
				return bad('[Interface] must precede [Peer]');
			seen = {};
			continue;
		}
		if (substr(line, 0, 1) == '[')
			return bad('an unknown section');
		if (section == null)
			return bad('content outside a section');
		let m = match(line, /^([A-Za-z]+)[ \t]*=[ \t]*(.*?)$/);
		if (!m)
			return bad('a line which is not key = value');
		let key = m[1], value = trim(m[2]);
		if (index(ALLOWED[section], key) < 0)
			return bad('unsupported key in [' + section + ']');
		if (seen[key])
			return bad('duplicate key ' + key);
		seen[key] = true;
		if (key == 'Address') {
			out.addresses = addresses(value);
			if (out.addresses == null)
				return bad('Address');
		} else if (key == 'DNS') {
			out.dns = dns(value);
			if (out.dns == null)
				return bad('DNS');
		} else if (key == 'PrivateKey' || key == 'PublicKey' || key == 'PresharedKey') {
			if (!C.is_wg_key(value))
				return bad(key);
			let dest = { PrivateKey: 'private_key', PublicKey: 'public_key', PresharedKey: 'preshared_key' };
			out[dest[key]] = value;
		} else if (key == 'MTU') {
			if (!match(value, /^[0-9]+$/) || int(value) < 1280 || int(value) > 1500)
				return bad(key);
			out.mtu = int(value);
		} else if (key == 'PersistentKeepalive') {
			if (!match(value, /^[0-9]+$/) || int(value) < 1 || int(value) > 65535)
				return bad(key);
			out.persistent_keepalive = int(value);
		} else if (key == 'Endpoint') {
			let ep = endpoint(value);
			if (ep == null)
				return bad(key);
			out.endpoint_host = ep.host;
			out.endpoint_port = ep.port;
		} else if (key == 'AllowedIPs') {
			out.allowed_ips = prefixes(value);
			if (out.allowed_ips == null)
				return bad(key);
		}
	}
	let required = { addresses: 'Address', private_key: 'PrivateKey', dns: 'DNS',
		public_key: 'PublicKey', preshared_key: 'PresharedKey' };
	for (let key in [ 'addresses', 'private_key', 'dns', 'public_key', 'preshared_key' ])
		if (out[key] == null || (type(out[key]) == 'array' && !length(out[key])))
			return bad(required[key]);
	return { ok: true, ...out };
}

return { MAX_SIZE, sections, parse };
