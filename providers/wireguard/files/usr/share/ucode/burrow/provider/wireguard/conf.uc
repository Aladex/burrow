// SPDX-License-Identifier: MIT
// A reader for standard WireGuard configuration files (the wg-quick format:
// an [Interface] section and one or more [Peer] sections of `Key = Value`
// lines, `#` comments). It reads what a client configuration needs and
// refuses anything it cannot use, with a message that names the line and the
// key — never any part of a value, nor an unknown section header or key name,
// since a key pasted on the wrong line would be one: the file carries a
// private key and possibly preshared keys.
//
// What it accepts, and why:
//   - Keys are matched without regard to case, as `wg` itself does; the
//     section headers too.
//   - List keys (Address, DNS, AllowedIPs) take comma-separated values and
//     may be repeated; each repetition adds to the list.
//   - The keys wg-quick knows but burrow does not use (MTU, ListenPort,
//     FwMark, Table, SaveConfig and the Pre/Post Up/Down hooks) are reported
//     as ignored: burrow never runs a hook from a file. MTU has the core's
//     own `mtu` option. A DNS entry that is not an address is a search domain
//     to wg-quick; it is ignored and reported too.
//   - An Endpoint must be an IP address and a port. The contract needs an IP
//     literal (the core's underlay gate, endpoint guard and uplink reconcile
//     key on the address), and the provider has no resolver: a host name is
//     refused, with the advice to put the address in the file.
//   - Anything else — an unknown key, a key given twice, a line outside a
//     section, a second [Interface], a peer without a key or an endpoint, an
//     address burrow cannot use — is refused.

'use strict';

const C = require('burrow.contract');

const MAX_BYTES = 65536;
const MAX_PEERS = 16;

const IGNORED = [ 'mtu', 'listenport', 'fwmark', 'table', 'saveconfig', 'preup', 'postup', 'predown', 'postdown' ];
const IFACE_KEYS = [ 'privatekey', 'address', 'dns', ...IGNORED ];
const PEER_KEYS = [ 'publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive' ];

// The names wg-quick writes, for messages and the ignored list.
const NAMES = {
	privatekey: 'PrivateKey', address: 'Address', dns: 'DNS', mtu: 'MTU', listenport: 'ListenPort',
	fwmark: 'FwMark', table: 'Table', saveconfig: 'SaveConfig', preup: 'PreUp', postup: 'PostUp',
	predown: 'PreDown', postdown: 'PostDown', publickey: 'PublicKey', presharedkey: 'PresharedKey',
	allowedips: 'AllowedIPs', endpoint: 'Endpoint', persistentkeepalive: 'PersistentKeepalive'
};

function fail(msg) {
	return { error: msg };
}

function list_of(v) {
	let out = [];
	for (let x in split(v, ','))
		if (length(trim(x)))
			push(out, trim(x));
	return out;
}

// An address with its prefix; a bare address is a host route, as `ip` reads
// it. Null when it is not one.
function prefixed(a) {
	let v = (index(a, '/') < 0) ? a + ((index(a, ':') >= 0) ? '/128' : '/32') : a;
	return C.is_cidr(v) ? v : null;
}

// `addr:port` or `[addr6]:port`: { host, port }, or { error }.
function endpoint(v, at) {
	let host = null, port = null;
	let m = match(v, /^\[([^\]]+)\]:([0-9]+)$/);
	if (m) {
		host = m[1];
		port = m[2];
	} else {
		m = match(v, /^([^:]+):([0-9]+)$/);
		if (m) {
			host = m[1];
			port = m[2];
		}
	}
	if (host == null)
		return fail(sprintf('%s: Endpoint must be an address and a port (203.0.113.7:51820, or [2001:db8::7]:51820 for IPv6)', at));
	if (!C.is_ip(host))
		return fail(sprintf('%s: Endpoint is a host name, not an address; burrow needs the server\'s IP address. Look ' +
			'the name up yourself (for example with nslookup) and put the address in the file', at));
	let p = int(port);
	if (length(port) > 5 || p < 1 || p > 65535)
		return fail(sprintf('%s: the Endpoint port must be 1..65535', at));
	return { host: host, port: p };
}

// The UTF-8 byte-order mark some editors put first. Built with chr(), not
// written as '\xef\xbb\xbf': before upstream 754590d (the ucode of OpenWrt
// 24.10) such an escape is the UTF-8 form of the code point, two bytes each,
// and would never match the mark a file carries.
const BOM = chr(0xef, 0xbb, 0xbf);

// The whole file: { iface: { private_key, addresses, dns, ignored }, peers }
// or { error }.
function parse(text) {
	if (type(text) != 'string' || !length(text))
		return fail('the configuration is empty');
	if (length(text) > MAX_BYTES)
		return fail(sprintf('the configuration is larger than %d bytes', MAX_BYTES));
	// A NUL byte is no part of a text file, and lc() of a line holding one
	// differs between ucode versions (upstream 6fc93bf).
	if (index(text, chr(0)) >= 0)
		return fail('the configuration contains a NUL byte');
	if (substr(text, 0, 3) == BOM)
		text = substr(text, 3);

	let iface = null, peers = [], cur = null, section = null;
	let ignored = [];
	let lines = split(text, '\n');
	for (let i = 0; i < length(lines); i++) {
		let at = sprintf('line %d', i + 1);
		let line = lines[i];
		let hash = index(line, '#');
		if (hash >= 0)
			line = substr(line, 0, hash);
		line = trim(replace(line, /\r/g, ''));
		if (!length(line))
			continue;

		if (substr(line, 0, 1) == '[') {
			let h = lc(line);
			if (h == '[interface]') {
				if (iface)
					return fail(at + ': a second [Interface] section');
				iface = { seen: {}, addresses: [], dns4: [], dns6: [] };
				cur = iface;
				section = 'interface';
			} else if (h == '[peer]') {
				if (length(peers) >= MAX_PEERS)
					return fail(sprintf('%s: more than %d [Peer] sections', at, MAX_PEERS));
				cur = { seen: {}, allowed_ips: [], line: i + 1 };
				push(peers, cur);
				section = 'peer';
			} else {
				return fail(at + ': an unknown section; only [Interface] and [Peer] are read');
			}
			continue;
		}
		let eq = index(line, '=');
		if (eq < 1)
			return fail(at + ': expected Key = Value');
		if (section == null)
			return fail(at + ': a setting before the [Interface] section');
		let key = lc(trim(substr(line, 0, eq)));
		let value = trim(substr(line, eq + 1));
		if (index((section == 'interface') ? IFACE_KEYS : PEER_KEYS, key) < 0)
			return fail(sprintf('%s: not a setting of the %s section', at, (section == 'interface') ? '[Interface]' : '[Peer]'));
		let name = NAMES[key];
		let lists = [ 'address', 'dns', 'allowedips' ];
		if (index(lists, key) < 0 && cur.seen[key])
			return fail(sprintf('%s: %s is given twice', at, name));
		cur.seen[key] = true;

		if (section == 'interface') {
			if (key == 'privatekey') {
				if (!C.is_wg_key(value))
					return fail(at + ': PrivateKey is not a WireGuard key');
				iface.private_key = value;
			} else if (key == 'address') {
				for (let a in list_of(value)) {
					let p = prefixed(a);
					if (!p)
						return fail(at + ': an Address value is not an address');
					if (index(iface.addresses, p) < 0)
						push(iface.addresses, p);
				}
			} else if (key == 'dns') {
				for (let a in list_of(value)) {
					if (!C.is_ip(a)) {
						if (index(ignored, 'DNS search domain') < 0)
							push(ignored, 'DNS search domain');
					} else if (index(a, ':') >= 0) {
						push(iface.dns6, a);
					} else {
						push(iface.dns4, a);
					}
				}
			} else {
				// One of IGNORED: the only other [Interface] keys let through.
				if (index(ignored, name) < 0)
					push(ignored, name);
			}
		} else {
			if (key == 'publickey') {
				if (!C.is_wg_key(value))
					return fail(at + ': PublicKey is not a WireGuard key');
				cur.public_key = value;
			} else if (key == 'presharedkey') {
				if (!C.is_wg_key(value))
					return fail(at + ': PresharedKey is not a WireGuard key');
				cur.preshared_key = value;
			} else if (key == 'allowedips') {
				for (let a in list_of(value)) {
					if (!C.is_cidr(a))
						return fail(at + ': an AllowedIPs value is not an address/prefix');
					push(cur.allowed_ips, a);
				}
			} else if (key == 'endpoint') {
				let e = endpoint(value, at);
				if (e.error)
					return e;
				cur.host = e.host;
				cur.port = e.port;
			} else if (key == 'persistentkeepalive') {
				if (lc(value) == 'off') {
					cur.keepalive = 0;
				} else {
					if (!match(value, /^[0-9]{1,5}$/) || int(value) > 65535)
						return fail(at + ': PersistentKeepalive must be a number of seconds or off');
					cur.keepalive = int(value);
				}
			}
		}
	}

	if (!iface)
		return fail('the configuration has no [Interface] section');
	if (!iface.private_key)
		return fail('the [Interface] section has no PrivateKey');
	if (!length(filter(iface.addresses, (a) => index(a, ':') < 0)))
		return fail('the [Interface] section has no IPv4 Address; burrow needs one');
	if (!length(peers))
		return fail('the configuration has no [Peer] section');
	let keys = {};
	for (let p in peers) {
		let at = sprintf('the [Peer] section on line %d', p.line);
		if (!p.public_key)
			return fail(at + ' has no PublicKey');
		if (p.host == null)
			return fail(at + ' has no Endpoint');
		if (keys[p.public_key])
			return fail(at + ' repeats the PublicKey of another peer');
		keys[p.public_key] = true;
	}

	let dns = length(iface.dns4) ? { v4: iface.dns4 } : null;
	if (dns && length(iface.dns6))
		dns.v6 = iface.dns6;
	if (!dns && length(iface.dns6))
		push(ignored, 'DNS without an IPv4 resolver');
	return {
		iface: { private_key: iface.private_key, addresses: iface.addresses, dns: dns },
		peers: map(peers, function(p) {
			let out = { public_key: p.public_key, host: p.host, port: p.port, allowed_ips: p.allowed_ips };
			if (p.preshared_key)
				out.preshared_key = p.preshared_key;
			if (p.keepalive != null)
				out.keepalive = p.keepalive;
			return out;
		}),
		ignored: ignored
	};
}

return { parse, MAX_BYTES, MAX_PEERS };
