// SPDX-License-Identifier: MIT
// The engine driver for the TrustTunnel client (trusttunnel_client, from the
// TrustTunnelOpenWrt feed). Pure: it turns what a provider answers (tunnel()
// and credentials()) and what the core decided about the host (the TUN, its
// MTU, the uplink device, the endpoint address) into the client's
// configuration, its command line and its environment. It writes nothing and
// runs nothing; burrow.engine does that.
//
// Only the endpoint (its name, address and port), the two credentials and
// the options the engine declares (upstream_protocol, post_quantum,
// tls_profile) come from the provider. Every other key is forced here:
//
//   * vpn_mode is always written: the client refuses a configuration
//     without it;
//   * killswitch_enabled = true, with no allowed ports: with it off the
//     client sends DNS and pending connections around the tunnel while it
//     is disconnected;
//   * exclusions = [], no dns_upstreams, change_system_dns = false and no
//     routes of its own: what goes through the tunnel is burrow's routing,
//     never the client's;
//   * use_existing = true on the TUN the core created for the engine user
//     (the engine has no privilege to make one), and bound_if is the uplink
//     device the core derived: the client would otherwise pick its own;
//   * has_ipv6 = false and one IPv4 address: the endpoint is reached over
//     IPv4 only;
//   * skip_verification = false: the endpoint's certificate is checked
//     against the system's CA bundle (SSL_CERT_FILE).
//
// tls_profile is written only when the provider sets it: without the key the
// client uses its default fingerprint (chrome), and a client older than
// 1.3.0, which does not know the key, reads the same file as before.
//
// Never written: dns_upstreams, custom_sni, certificate, netns, anti_dpi.
//
// render() refers to the configuration file in argv by its name in `files`
// ('{engine.toml}'); whoever writes the file puts its path there. That keeps
// the command line free of the generation the file is named after, which is
// computed over the command line itself.
//
// CommonJS return, like the core modules.

'use strict';

const C = require('burrow.contract');

const ID = 'trusttunnel';
const BINARY = '/opt/trusttunnel_client/trusttunnel_client';
const CA_FILE = '/etc/ssl/certs/ca-certificates.crt';
const CONFIG = 'engine.toml';
const CONFIG_REF = '{' + CONFIG + '}';
const DEFAULT_MTU = 1280;
const MIN_MTU = 576;
const MAX_MTU = 9000;
const CAPS = { tunnel: { kind: 'process', engine: ID } };
const IFNAME_RE = /^[A-Za-z0-9_.-]{1,15}$/;

// A device name for the configuration: the pattern, and no NUL byte (a
// pattern ends the text at one, so it would look only at what comes before).
function ifname_ok(v) {
	return type(v) == 'string' && index(v, '\u0000') < 0 && match(v, IFNAME_RE) != null;
}
// Packages that must not be installed while this engine runs. The feed's
// own trusttunnel package runs the same client with routing, a firewall
// table and a restart on WAN hotplug of its own; burrow-adguard declares the
// conflict, but opkg checks only the package being installed, so it can
// still arrive second (burrow.engine conflict_why).
const CONFLICTS = [ 'trusttunnel' ];

// A TOML basic string: `\` and `"` escaped. A control character (or DEL)
// is refused: null.
function toml_string(v) {
	if (type(v) != 'string')
		return null;
	for (let i = 0; i < length(v); i++) {
		let c = ord(v, i);
		if (c < 0x20 || c == 0x7f)
			return null;
	}
	return '"' + replace(replace(v, '\\', '\\\\'), '"', '\\"') + '"';
}

// The problems with what a provider's tunnel() answered, for this engine.
function validate(tunnel) {
	return C.validate_tunnel(tunnel, CAPS);
}

// The problems with what the core decided about the host: { device (the
// TUN), mtu, bound_if (the uplink's device, which the core derives and the
// driver never guesses), endpoint_v4 (the address the engine connects to) }.
function validate_host(host) {
	let out = [];
	if (type(host) != 'object')
		return [ 'host must be an object { device, mtu, bound_if, endpoint_v4 }' ];
	if (!ifname_ok(host.device))
		push(out, 'host.device must be the TUN\'s interface name');
	if (!ifname_ok(host.bound_if))
		push(out, 'host.bound_if must be the uplink\'s device: the engine must not pick its own way out');
	if (host.mtu != null && !(type(host.mtu) == 'int' && host.mtu >= MIN_MTU && host.mtu <= MAX_MTU))
		push(out, sprintf('host.mtu must be an integer %d..%d', MIN_MTU, MAX_MTU));
	if (type(host.endpoint_v4) != 'string' || !match(host.endpoint_v4, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) ||
	    iptoarr(host.endpoint_v4) == null)
		push(out, 'host.endpoint_v4 must be an IPv4 address');
	return out;
}

// { files: { 'engine.toml': text }, argv, env } for one engine, or
// { problems } when any input is refused.
function render(tunnel, credentials, host) {
	let problems = [ ...validate(tunnel), ...C.validate_credentials(credentials), ...validate_host(host) ];
	if (!length(problems) && host.endpoint_v4 != tunnel.endpoint_host)
		push(problems, 'host.endpoint_v4 must be the tunnel\'s endpoint_host');
	if (length(problems))
		return { problems: problems };
	let o = tunnel.options || {};
	let proto = (o.upstream_protocol != null) ? o.upstream_protocol : 'http2';
	let s = {
		hostname: toml_string(tunnel.server_name),
		address: toml_string(host.endpoint_v4 + ':' + tunnel.endpoint_port),
		username: toml_string(credentials.username),
		password: toml_string(credentials.password),
		proto: toml_string(proto),
		tls_profile: (o.tls_profile != null) ? toml_string(o.tls_profile) : '',
		device: toml_string(host.device),
		bound_if: toml_string(host.bound_if)
	};
	for (let k, v in s)
		if (v == null)
			push(problems, k + ' holds a control character');
	if (length(problems))
		return { problems: problems };
	let lines = [
		'loglevel = "warn"',
		'vpn_mode = "general"',
		'killswitch_enabled = true',
		'killswitch_allow_ports = []',
		'exclusions = []',
		'post_quantum_group_enabled = ' + ((o.post_quantum === true) ? 'true' : 'false'),
		'',
		'[endpoint]',
		'hostname = ' + s.hostname,
		'addresses = [' + s.address + ']',
		'has_ipv6 = false',
		'username = ' + s.username,
		'password = ' + s.password,
		'skip_verification = false',
		'upstream_protocol = ' + s.proto,
		...((o.tls_profile != null) ? [ 'tls_profile = ' + s.tls_profile ] : []),
		'',
		'[listener.tun]',
		'device_name = ' + s.device,
		'use_existing = true',
		'bound_if = ' + s.bound_if,
		'change_system_dns = false',
		'included_routes = []',
		'excluded_routes = []',
		'mtu_size = ' + ((host.mtu != null) ? host.mtu : DEFAULT_MTU),
		''
	];
	return {
		files: { [CONFIG]: join('\n', lines) },
		argv: [ BINARY, '-c', CONFIG_REF ],
		env: { SSL_CERT_FILE: CA_FILE }
	};
}

return {
	id: ID,
	binary: BINARY,
	conflicts: CONFLICTS,
	schema: C.ENGINES[ID].options,
	CONFIG, CONFIG_REF, DEFAULT_MTU,
	validate, validate_host, render, toml_string
};
