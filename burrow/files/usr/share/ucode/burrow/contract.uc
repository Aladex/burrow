// SPDX-License-Identifier: MIT
// The provider contract as code. docs/provider-contract.md is the prose; this
// module is the part of it a machine can check: the contract version, the
// functions and capability fields a provider module must carry, and one
// validator per value that crosses the boundary between the core and a
// provider.
//
// Every validator returns a list of human-readable problems; an empty list
// means valid. A list rather than a boolean because the loader logs all of
// them at once and the contract tests print them on failure: finding out
// about the second defect only after fixing the first is how a provider port
// turns into many rounds.
//
// Pure on purpose: no file, uci, ubus or network access, so the core's loader,
// the contract tests and any future linting tool all get the same answer from
// the same code, and none of them needs a router to get it.
//
// CommonJS return rather than ES `export`, like common.uc: the CI compile
// check parses this file as a program, and a program rejects `export`.

'use strict';

// ── Version ──────────────────────────────────────────────────────────────

// Bumped on any change a provider written against the previous version could
// trip over: a new required function or field, a narrowed value space, a
// changed meaning. Purely additive optional fields do not bump it; a provider
// that does not know them simply does not set them. See "Versioning" in the
// contract document.
const CONTRACT_VERSION = 2;

// ── Vocabulary ───────────────────────────────────────────────────────────

// Functions every provider exports. Each takes the context object first.
const REQUIRED_FUNCTIONS = [
	'session_status', 'login', 'logout',
	'fetch_servers',
	'register_key', 'unregister_key',
	'peer'
];

// Functions a provider may export. list_devices/remove_device become required
// when the provider declares a device_limit (see validate_provider): a limit
// the user cannot inspect or free is a dead end in the UI.
const OPTIONAL_FUNCTIONS = [ 'maintain', 'account_info', 'list_devices', 'remove_device',
	'validate_options' ];

// Access classes of a provider's own rpc methods (the optional `rpc` table):
// they map onto the read and write halves of the LuCI ACL.
const RPC_ACCESS = [ 'read', 'write' ];

// Capability fields, all required. Defaults are not guessed here: a provider
// states each one, so a missing field is a defect in the provider and not a
// silent "probably false" in the core.
const CAPABILITY_FIELDS = [
	'login', 'hop_modes', 'ipv6', 'dns', 'device_limit', 'key_source',
	'servers_need_login', 'features', 'options'
];

// How the user signs in. The value picks the login form in the LuCI plugin
// and tells the core which payload shape rpcd relays; see the document for
// each type's payload.
const LOGIN_TYPES = [ 'browser_srp', 'token', 'account_number', 'device_code', 'none' ];

// The payload steps of a device-code sign-in (OAuth 2.0 device authorization,
// RFC 8628): start shows a code, poll asks whether it was confirmed, resume
// hands the pending code back without a request, cancel drops it.
const DEVICE_CODE_STEPS = [ 'start', 'poll', 'resume', 'cancel' ];

// What carries a provider's traffic. 'wireguard' (the default, when the
// capability is absent): the core writes a WireGuard interface and peer.
// 'process': a supervised userspace engine on a TUN the core owns; the
// provider names the engine and answers tunnel() and credentials() instead
// of peer().
const TUNNEL_KINDS = [ 'wireguard', 'process' ];

// The functions a process provider answers in place of peer().
const PROCESS_FUNCTIONS = [ 'tunnel', 'credentials' ];

// The engines the core can drive, each with the options a provider may set
// in tunnel().options. Everything else in an engine's configuration is the
// core's to decide. Tests register engines of their own (register_engine).
const ENGINES = {
	trusttunnel: { options: {
		upstream_protocol: { type: 'enum', values: [ 'http2', 'http3' ] },
		post_quantum: { type: 'bool' },
		// The TLS fingerprint of the connection's ClientHello. Absent: the
		// engine's own default, which is chrome.
		tls_profile: { type: 'enum', values: [ 'chrome', 'firefox', 'safari', 'okhttp' ] }
	} }
};
const ENGINE_OPTION_TYPES = [ 'enum', 'bool' ];

// Whether tunnel IPv6 can exist and where it is decided: never; per server
// (Server.ipv6 varies); or on every server (Server.ipv6 is always true).
const IPV6_KINDS = [ 'none', 'per_server', 'all' ];

// Who makes the WireGuard keypair: the core (`wg genkey`, the provider only
// registers the public half) or the provider (it derives or is handed the
// private key and returns it in the registration).
const KEY_SOURCES = [ 'core', 'provider' ];

// The MTU a tunnel interface may be given: the IPv6 minimum to the largest
// untagged Ethernet frame. The range of the instance's `mtu` and of the MTU
// a WireGuard provider declares for its service (capabilities.mtu).
const MTU_MIN = 1280, MTU_MAX = 1500;

// How a hop mode reaches its exit. 'none': one server, one hop. 'fixed': the
// server record itself encodes the entry (the entry is the provider's choice,
// tied to that server). 'select': the core chooses a second server as the
// entry and passes it to peer().
const ENTRY_KINDS = [ 'none', 'fixed', 'select' ];

// Provider option types the core knows how to read and validate.
const OPTION_TYPES = [ 'string', 'bool', 'int', 'enum' ];
// Where a declared option lives: on the account's section (one value per
// account) or on the instance's. Contract 1's 'globals' (one value per
// router) is gone: an account is what a provider's settings belong to now.
const OPTION_SCOPES = [ 'account', 'instance' ];

// Whose a provider's server list is: one list the core shares among the
// provider's accounts ('provider', the default), or one per account
// ('account'), for a list that depends on the account itself (the files a
// generic WireGuard account imported).
const SERVERS_SCOPES = [ 'provider', 'account' ];

// The error codes a provider may report, and what the core does with each
// (the document's "Error model" has the full table). A closed list: a code the
// core cannot react to is just a message, and `provider` already covers that.
const ERROR_CODES = [
	'not_logged_in',      // no session at all
	'session_expired',    // the provider refused the session; sign in again
	'bad_credentials',    // the login payload was refused
	'second_factor',      // a second-factor code was wrong (the session stays)
	'rate_limited',       // back off; retry_after when the provider said
	'network',            // transport failure or a 5xx; transient, never a logout
	'device_limit',       // the account has no free device slot
	'account_inactive',   // the account exists but cannot connect (unpaid, expired)
	'client_rejected',    // the provider refuses this client (version gate, captcha)
	'invalid_input',      // the core passed something the provider cannot use
	'unsupported',        // the provider does not do this
	'busy',               // a lock is held by another worker; try again shortly
	'provider'            // anything else the provider reported; show it verbatim
];

// What ctx.exec may run: local computation the core does not provide, and
// nothing else — as EXACT argument lists, tool and subcommand included. Every
// form reads stdin and writes stdout; none names a file, so none can read or
// overwrite one (openssl's -in/-out/-config/-engine/-pass file: and its
// positional file arguments are all outside the list by construction). The
// set is what an Ed25519-certificate provider needs once its sh pipelines
// become chained calls, with base64 and byte slicing done in ucode:
//   genpkey -algorithm ED25519   new key, PEM private key on stdout
//   pkey -pubout                 PEM private (stdin) -> PEM public
//   pkey -outform DER            PEM private (stdin) -> PKCS#8 DER (seed = last 32 bytes)
//   pkey -inform DER -pubout     PKCS#8 DER rebuilt from the seed (stdin) -> PEM public
//   dgst -sha512 -binary         seed (stdin) -> SHA-512, the WireGuard key's source
// plus wg genkey / wg pubkey (stdin -> stdout, no arguments). Anything else,
// including the same flags in another order, is refused; extending the list
// is a contract change.
const EXEC_ALLOW = {
	openssl: [
		[ 'genpkey', '-algorithm', 'ED25519' ],
		[ 'pkey', '-pubout' ],
		[ 'pkey', '-outform', 'DER' ],
		[ 'pkey', '-inform', 'DER', '-pubout' ],
		[ 'dgst', '-sha512', '-binary' ]
	],
	wg: [
		[ 'genkey' ],
		[ 'pubkey' ]
	]
};

// Modules a provider must not load: everything that reaches files, UCI,
// ubus, sockets, the event loop, netlink or syslog. A provider does all of
// that through ctx or not at all. Pure modules (math, struct, digest, the
// burrow.* helpers) stay allowed.
const FORBIDDEN_MODULES = [ 'fs', 'uci', 'ubus', 'uloop', 'socket', 'rtnl', 'nl80211',
	'resolv', 'io', 'log', 'debug' ];

// Builtins that run a command or another source file outside the checks
// above.
const FORBIDDEN_CALLS = [ 'system', 'include', 'loadfile', 'loadstring', 'render' ];

// Hop mode and dns ids end up in UCI values and in LuCI element ids.
const ID_RE = /^[a-z][a-z0-9_]{0,31}$/;
// Provider ids also name a UCI option prefix and a package suffix, so they
// are shorter and may not carry an underscore (`<id>_<option>` must split
// unambiguously at the first one).
const PROVIDER_ID_RE = /^[a-z][a-z0-9]{1,15}$/;
// Server ids are what a user pins (`fixed_server`): logical server names
// carry '#' ('NL#85'), relay host names carry '-' and '.'.
const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/;
const COUNTRY_RE = /^[a-z]{2}$/;
// A transport's id is the value of an instance's `option transport` and names
// nothing else, so it may carry a hyphen.
const TRANSPORT_ID_RE = /^[a-z][a-z0-9_-]{0,31}$/;
// A host name a TLS certificate is checked against: dot-separated labels of
// letters, digits and inner dashes, at least two of them.
const HOSTNAME_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
// A credentials revision: short, opaque, non-secret.
const REVISION_RE = /^[A-Za-z0-9._:-]{1,64}$/;
// Longest credential a provider may hand over (a token, a password).
const MAX_CREDENTIAL = 1024;
const CITY_CODE_RE = /^[a-z]{2}-[a-z0-9]+(-[a-z0-9]+)*$/;
// A WireGuard key: 32 bytes in base64 is 43 significant characters, the last
// of which can only carry the 4 bits that remain, plus one '=' of padding.
const WG_KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

// Longest text any field may carry. The values travel through ubus, whose
// frames are capped at 1 MiB, and through the server cache on tmpfs: a bound
// per field is what keeps one broken record from growing either.
const MAX_TEXT = 128;
const MAX_MESSAGE = 512;
// Server.raw is the provider's own scratch space on a record; it is stored in
// the cache for every server, so it has to stay small.
const MAX_RAW = 1024;
const MAX_ENDPOINTS = 16;

// ── Primitives ───────────────────────────────────────────────────────────

// ucode since upstream 8a8b4d1 (OpenWrt 25.12 on; not 24.10) compiles a regex
// without the `s` flag with REG_NEWLINE, so ^ and $ match at LINE breaks and
// an anchored test alone accepts a multi-line value one of whose lines has the
// right shape. A NUL byte ends the text for a regex on every ucode, so it is
// refused here as well. Every pattern check below goes through this first,
// which makes it the same test on every ucode.
function one_line(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

function matches(v, re) {
	return one_line(v) && match(v, re) != null;
}

function is_text(v, max) {
	return one_line(v) && length(v) <= (max || MAX_TEXT);
}

function is_int(v) {
	return type(v) == 'int';
}

function is_number(v) {
	return type(v) == 'int' || type(v) == 'double';
}

function is_bool(v) {
	return type(v) == 'bool';
}

// An IPv4 or IPv6 literal, nothing else: no prefix, no zone, no port, no
// surrounding space. iptoarr() is ucode's own parser and refuses all of those.
function is_ip(v) {
	return one_line(v) && length(v) <= 45 && iptoarr(v) != null;
}

function is_ip6(v) {
	return is_ip(v) && index(v, ':') >= 0;
}

function is_ip4(v) {
	return is_ip(v) && index(v, ':') < 0;
}

function is_hostname(v) {
	return matches(v, HOSTNAME_RE) && length(v) <= 253;
}

// An https URL on one line, without quotes, spaces or backslashes.
function is_https_url(v) {
	return one_line(v) && length(v) <= 512 && match(v, /^https:\/\/[^ \t"\\]+$/) != null;
}

// address/prefix with the prefix in range for the family.
function is_cidr(v) {
	if (!one_line(v))
		return false;
	let p = split(v, '/');
	if (length(p) != 2 || !is_ip(p[0]) || !match(p[1], /^[0-9]{1,3}$/))
		return false;
	let n = int(p[1]);
	return n <= (is_ip6(p[0]) ? 128 : 32);
}

function is_wg_key(v) {
	return matches(v, WG_KEY_RE);
}

function is_port(v) {
	return is_int(v) && v >= 1 && v <= 65535;
}

function is_list(v) {
	return type(v) == 'array';
}

function in_list(list, v) {
	return index(list, v) >= 0;
}

function fn(v) {
	return type(v) == 'function';
}

// Bytes a JSON value takes once serialized; how Server.raw is bounded.
function json_size(v) {
	return length(sprintf('%J', v));
}

// ── Tunnel kinds and engines ─────────────────────────────────────────────

// 'wireguard' or 'process'. An absent capability, or capabilities that are
// not an object at all, are WireGuard: every provider written before process
// tunnels existed is one, and nothing about it changes.
function tunnel_kind(caps) {
	if (type(caps) == 'object' && type(caps.tunnel) == 'object' && caps.tunnel.kind == 'process')
		return 'process';
	return 'wireguard';
}

// Whether a provider's devices are exclusive (capabilities.exclusive_devices):
// a registration names its device (id), and no two instances of one account
// may hold the same one. Only true declares it.
function exclusive_devices(caps) {
	return type(caps) == 'object' && caps.exclusive_devices === true && tunnel_kind(caps) == 'wireguard';
}

// The functions a provider with these capabilities must export.
function required_functions(caps) {
	if (tunnel_kind(caps) != 'process')
		return REQUIRED_FUNCTIONS;
	return [ ...filter(REQUIRED_FUNCTIONS, function(f) { return f != 'peer'; }), ...PROCESS_FUNCTIONS ];
}

// Whether `fname` belongs to the other tunnel kind than `caps` declares:
// peer() for a process tunnel, tunnel() and credentials() for WireGuard. A
// module may export such a function (contract 2 never forbade extra
// exports); the core must never call it.
function foreign_function(caps, fname) {
	if (tunnel_kind(caps) == 'process')
		return fname == 'peer';
	return in_list(PROCESS_FUNCTIONS, fname);
}

// An engine's declaration, or null when the core does not know it.
function engine(id) {
	return (type(id) == 'string' && exists(ENGINES, id)) ? ENGINES[id] : null;
}

// Adds an engine to the registry: the problems, or [] once it is registered.
// The core's own engines are declared above; this is how a test brings one.
function register_engine(id, decl) {
	let out = [];
	if (!matches(id, PROVIDER_ID_RE))
		push(out, 'engine id must match ' + PROVIDER_ID_RE);
	if (type(decl) != 'object' || type(decl.options) != 'object')
		push(out, 'an engine is declared as { options: { <name>: { type, values? } } }');
	else
		for (let name, o in decl.options) {
			if (!matches(name, ID_RE))
				push(out, 'engine option name "' + name + '" must match ' + ID_RE);
			if (type(o) != 'object' || !in_list(ENGINE_OPTION_TYPES, o.type)) {
				push(out, 'engine option "' + name + '": type must be one of ' + join(', ', ENGINE_OPTION_TYPES));
				continue;
			}
			if (o.type == 'enum' && (!is_list(o.values) || !length(o.values) ||
			    length(filter(o.values, function(v) { return !is_text(v); }))))
				push(out, 'engine option "' + name + '": an enum lists its values as single-line strings');
		}
	if (!length(out))
		ENGINES[id] = decl;
	return out;
}

function validate_tunnel_cap(c, out) {
	let t = c.tunnel;
	if (t == null)
		return;
	if (type(t) != 'object') {
		push(out, 'capabilities.tunnel must be an object { kind, engine? } when present');
		return;
	}
	if (!in_list(TUNNEL_KINDS, t.kind)) {
		push(out, 'capabilities.tunnel.kind must be one of ' + join(', ', TUNNEL_KINDS));
		return;
	}
	if (t.kind == 'wireguard') {
		if (t.engine != null)
			push(out, 'capabilities.tunnel names an engine, but a WireGuard tunnel has none');
		return;
	}
	if (engine(t.engine) == null)
		push(out, sprintf('capabilities.tunnel.engine %J is not an engine this core drives (known: %s)',
			t.engine, join(', ', sort(keys(ENGINES)))));
	// What a process tunnel cannot be: the core keeps its key-, entry-,
	// resolver- and device-related machinery for WireGuard.
	if (exists(c, 'key_source'))
		push(out, 'capabilities.key_source belongs to WireGuard providers; a process tunnel has no key');
	if (is_list(c.hop_modes))
		for (let m in c.hop_modes)
			if (type(m) == 'object' && m.entry == 'select')
				push(out, 'capabilities.hop_modes "' + m.id + '": a process tunnel has one hop, so entry "select" is not available');
	if (is_list(c.dns))
		for (let d in c.dns)
			if (type(d) == 'object' && d.from_registration === true)
				push(out, 'capabilities.dns "' + d.id + '": a process tunnel has no registration to take resolvers from (from_registration)');
	if (c.ipv6 != null && c.ipv6 != 'none')
		push(out, 'capabilities.ipv6 must be "none" for a process tunnel: tunnel IPv6 is not supported');
	if (c.exclusive_devices != null)
		push(out, 'capabilities.exclusive_devices belongs to WireGuard providers; a process tunnel has no device');
	if (c.device_limit != null)
		push(out, 'capabilities.device_limit must be null for a process tunnel: it has no device slots');
	if (c.mtu != null)
		push(out, 'capabilities.mtu belongs to WireGuard providers; the MTU of a process tunnel\'s TUN is the core\'s');
	if (c.transports != null)
		push(out, 'capabilities.transports belongs to WireGuard providers; a process tunnel has a transport of its own');
}

// ── Capabilities ─────────────────────────────────────────────────────────

function validate_hop_modes(list, out) {
	if (!is_list(list) || !length(list)) {
		push(out, 'capabilities.hop_modes must be a non-empty array (the first entry is the default)');
		return;
	}
	let seen = {};
	for (let i, m in list) {
		let at = sprintf('capabilities.hop_modes[%d]', i);
		if (type(m) != 'object') {
			push(out, at + ' must be an object { id, entry, ipv6 }');
			continue;
		}
		if (!matches(m.id, ID_RE))
			push(out, at + '.id must match ' + ID_RE);
		else if (seen[m.id])
			push(out, at + '.id "' + m.id + '" is declared twice');
		else
			seen[m.id] = true;
		if (!in_list(ENTRY_KINDS, m.entry))
			push(out, at + '.entry must be one of ' + join(', ', ENTRY_KINDS));
		if (!is_bool(m.ipv6))
			push(out, at + '.ipv6 must be a boolean');
	}
}

function validate_dns(list, ipv6, out) {
	if (!is_list(list)) {
		push(out, 'capabilities.dns must be an array (empty when the provider has no in-tunnel resolver)');
		return;
	}
	let seen = {};
	for (let i, d in list) {
		let at = sprintf('capabilities.dns[%d]', i);
		if (type(d) != 'object') {
			push(out, at + ' must be an object { id, v4, v6 } or { id, from_registration }');
			continue;
		}
		// 'off' is the core's own value for "do not override DNS".
		if (!matches(d.id, ID_RE) || d.id == 'off')
			push(out, at + '.id must match ' + ID_RE + ' and must not be "off"');
		else if (seen[d.id])
			push(out, at + '.id "' + d.id + '" is declared twice');
		else
			seen[d.id] = true;
		if (d.from_registration === true) {
			if (d.v4 != null || d.v6 != null)
				push(out, at + ' takes its resolvers from the registration and must not list v4/v6 too');
			continue;
		}
		if (!is_list(d.v4) || !length(d.v4))
			push(out, at + '.v4 must be a non-empty array of IPv4 addresses');
		else
			for (let a in d.v4)
				if (!is_ip(a) || is_ip6(a))
					push(out, at + '.v4 holds "' + a + '", which is not an IPv4 address');
		if (d.v6 != null && !is_list(d.v6))
			push(out, at + '.v6 must be an array when present');
		else
			for (let a in (d.v6 || []))
				if (!is_ip6(a))
					push(out, at + '.v6 holds "' + a + '", which is not an IPv6 address');
		if (ipv6 == 'none' && length(d.v6 || []))
			push(out, at + '.v6 lists resolvers although capabilities.ipv6 is "none"');
	}
}

function validate_options_decl(list, out) {
	if (!is_list(list)) {
		push(out, 'capabilities.options must be an array (empty when the provider has none)');
		return;
	}
	let seen = {};
	for (let i, o in list) {
		let at = sprintf('capabilities.options[%d]', i);
		if (type(o) != 'object') {
			push(out, at + ' must be an object { name, scope, type, default }');
			continue;
		}
		// The name is given WITHOUT the provider prefix; the core adds
		// `<id>_` when it reads UCI, so a provider cannot reach another
		// provider's options or a core option by naming it.
		if (!matches(o.name, ID_RE))
			push(out, at + '.name must match ' + ID_RE + ' (no provider prefix; the core adds it)');
		else if (seen[o.name])
			push(out, at + '.name "' + o.name + '" is declared twice');
		else
			seen[o.name] = true;
		if (!in_list(OPTION_SCOPES, o.scope))
			push(out, at + '.scope must be one of ' + join(', ', OPTION_SCOPES) +
				((o.scope == 'globals') ? ' (contract 1\'s "globals" is "account" now)' : ''));
		if (!in_list(OPTION_TYPES, o.type)) {
			push(out, at + '.type must be one of ' + join(', ', OPTION_TYPES));
			continue;
		}
		// Secrets never live in UCI (contract §15), so an option cannot be one.
		if (o.secret)
			push(out, at + ' is marked secret; secrets belong in ctx.secrets, never in UCI');
		// The default is what the core falls back to when the stored value
		// is invalid, so it must exist and pass the very checks it stands in
		// for — otherwise the fallback hands the provider an invalid value.
		if (o.default == null)
			push(out, at + '.default is required (it is the fallback for an invalid value)');
		if (o.type == 'enum') {
			if (!is_list(o.values) || !length(o.values))
				push(out, at + '.values must list the allowed values of an enum');
			else {
				for (let v in o.values)
					if (!is_text(v))
						push(out, at + '.values must be single-line strings (they are UCI values)');
				if (o.default != null && !in_list(o.values, o.default))
					push(out, at + '.default is not one of its own values');
			}
		}
		if (o.type == 'int') {
			if (o.min != null && !is_int(o.min))
				push(out, at + '.min must be an integer');
			if (o.max != null && !is_int(o.max))
				push(out, at + '.max must be an integer');
			if (is_int(o.min) && is_int(o.max) && o.min > o.max)
				push(out, at + '.min lies above .max');
			if (o.default != null && !is_int(o.default))
				push(out, at + '.default must be an integer');
			else if (is_int(o.default) && ((is_int(o.min) && o.default < o.min) ||
			                               (is_int(o.max) && o.default > o.max)))
				push(out, at + '.default lies outside its own min/max');
		}
		if (o.type == 'bool' && o.default != null && !is_bool(o.default))
			push(out, at + '.default must be a boolean');
		if (o.type == 'string') {
			if (o.pattern != null && type(o.pattern) != 'regexp')
				push(out, at + '.pattern must be a regexp');
			if (o.default != null && !is_text(o.default))
				push(out, at + '.default must be a single-line string');
			else if (type(o.pattern) == 'regexp' && is_text(o.default) && length(o.default) &&
			         match(o.default, o.pattern) == null)
				push(out, at + '.default does not match its own pattern');
		}
	}
}

// The modes the core's relay speaks: what a transport of a provider can be
// made of. A closed list, as the engines are: a mode is code of the core's.
const RELAY_MODES = [ 'proton-tls', 'proton-tcp', 'udp2tcp' ];

// The transports a provider offers beside plain UDP, which every WireGuard
// provider has and none declares. `modes` are the ids of its own hop modes.
function validate_transports(list, modes, out) {
	if (!is_list(list) || !length(list)) {
		push(out, 'capabilities.transports must be a non-empty array of { id, mode } when present');
		return;
	}
	let seen = {};
	for (let i, t in list) {
		let at = sprintf('capabilities.transports[%d]', i);
		if (type(t) != 'object') {
			push(out, at + ' must be an object { id, mode }');
			continue;
		}
		if (!matches(t.id, TRANSPORT_ID_RE))
			push(out, at + '.id must match ' + TRANSPORT_ID_RE);
		else if (t.id == 'udp')
			push(out, at + '.id "udp" is always there and is not declared');
		else if (seen[t.id])
			push(out, 'capabilities.transports declares "' + t.id + '" twice');
		else
			seen[t.id] = true;
		if (!in_list(RELAY_MODES, t.mode))
			push(out, at + '.mode must be one of ' + join(', ', RELAY_MODES));
		if (t.hop_modes == null)
			continue;
		if (!is_list(t.hop_modes) || !length(t.hop_modes)) {
			push(out, at + '.hop_modes must be a non-empty array of ids when present');
			continue;
		}
		let named = {};
		for (let m in t.hop_modes) {
			if (type(m) != 'string' || !in_list(modes, m))
				push(out, sprintf('%s.hop_modes names "%s", which capabilities.hop_modes does not declare', at, m));
			else if (named[m])
				push(out, sprintf('%s.hop_modes names "%s" twice', at, m));
			else
				named[m] = true;
		}
	}
}

// Whether transport `t`, as declared, carries hop mode `mode`: one that names
// none carries them all.
function carries(t, mode) {
	return t.hop_modes == null || in_list(t.hop_modes, mode);
}

// The transport `id` of capabilities `caps`, as declared, or null when they
// declare none of that id ('udp' is never declared).
function transport(caps, id) {
	for (let t in ((type(caps) == 'object' && is_list(caps.transports)) ? caps.transports : []))
		if (type(t) == 'object' && t.id == id)
			return t;
	return null;
}

function validate_capabilities(c) {
	let out = [];
	if (type(c) != 'object')
		return [ 'capabilities must be an object' ];
	let process = (tunnel_kind(c) == 'process');
	for (let f in CAPABILITY_FIELDS)
		if (!exists(c, f) && !(process && f == 'key_source'))
			push(out, 'capabilities.' + f + ' is missing');

	if (!in_list(LOGIN_TYPES, c.login))
		push(out, 'capabilities.login must be one of ' + join(', ', LOGIN_TYPES));
	validate_hop_modes(c.hop_modes, out);
	if (!in_list(IPV6_KINDS, c.ipv6))
		push(out, 'capabilities.ipv6 must be one of ' + join(', ', IPV6_KINDS));
	else if (c.ipv6 == 'none' && is_list(c.hop_modes))
		for (let m in c.hop_modes)
			if (type(m) == 'object' && m.ipv6 === true)
				push(out, 'capabilities.hop_modes "' + m.id + '" claims IPv6 although capabilities.ipv6 is "none"');
	validate_dns(c.dns, c.ipv6, out);
	if (c.device_limit !== null && !(is_int(c.device_limit) && c.device_limit > 0))
		push(out, 'capabilities.device_limit must be null or a positive integer');
	if (!process && !in_list(KEY_SOURCES, c.key_source))
		push(out, 'capabilities.key_source must be one of ' + join(', ', KEY_SOURCES));
	validate_tunnel_cap(c, out);
	if (!is_bool(c.servers_need_login))
		push(out, 'capabilities.servers_need_login must be a boolean');
	if (!is_list(c.features))
		push(out, 'capabilities.features must be an array of feature ids (empty when none)');
	else {
		let seen = {};
		for (let f in c.features) {
			if (!matches(f, ID_RE))
				push(out, 'capabilities.features holds "' + f + '", which does not match ' + ID_RE);
			else if (seen[f])
				push(out, 'capabilities.features declares "' + f + '" twice');
			seen[f] = true;
		}
	}
	validate_options_decl(c.options, out);
	// Optional, additive within contract 2.
	if (c.servers_scope != null && !in_list(SERVERS_SCOPES, c.servers_scope))
		push(out, 'capabilities.servers_scope must be one of ' + join(', ', SERVERS_SCOPES) + ' when present');
	if (c.tiered != null && !is_bool(c.tiered))
		push(out, 'capabilities.tiered must be a boolean when present');
	if (c.tiered === true && c.servers_scope == 'account')
		push(out, 'capabilities.tiered applies to a list shared among accounts; servers_scope is "account"');
	if (c.pooled != null && !is_bool(c.pooled))
		push(out, 'capabilities.pooled must be a boolean when present');
	// Devices only one instance may use at a time: the core never lets two
	// instances of one account record the same device id
	// (exclusive_devices()).
	if (c.exclusive_devices != null && !is_bool(c.exclusive_devices))
		push(out, 'capabilities.exclusive_devices must be a boolean when present');
	// The MTU a WireGuard provider's service expects: the most an instance
	// without one of its own runs with (burrow.routing automatic_mtu). Only an
	// integer in the range option mtu accepts, so nothing else (a string
	// off a configuration file, a boolean) is read into the interface.
	if (c.mtu != null && !(is_int(c.mtu) && c.mtu >= MTU_MIN && c.mtu <= MTU_MAX))
		push(out, sprintf('capabilities.mtu must be an integer %d..%d when present', MTU_MIN, MTU_MAX));
	if (c.transports != null)
		validate_transports(c.transports, map(filter(is_list(c.hop_modes) ? c.hop_modes : [],
			(m) => type(m) == 'object'), (m) => m.id), out);
	if (c.login == 'none' && c.servers_need_login === true)
		push(out, 'capabilities.servers_need_login is true but capabilities.login is "none"');
	return out;
}

// ── Provider module ──────────────────────────────────────────────────────

function validate_provider(mod) {
	let out = [];
	if (type(mod) != 'object')
		return [ 'a provider module must return an object' ];
	if (mod.contract_version !== CONTRACT_VERSION)
		push(out, sprintf('contract_version is %J; this core implements contract %d',
			mod.contract_version, CONTRACT_VERSION));
	if (!matches(mod.id, PROVIDER_ID_RE))
		push(out, 'id must match ' + PROVIDER_ID_RE);
	if (!is_text(mod.name) || !length(mod.name))
		push(out, 'name must be a non-empty single-line string');
	// The declared capability decides which functions the core calls
	// (tunnel_kind); an export beyond them is the module's own business.
	for (let f in required_functions(mod.capabilities))
		if (!fn(mod[f]))
			push(out, 'function ' + f + '() is missing');
	for (let f in OPTIONAL_FUNCTIONS)
		if (mod[f] != null && !fn(mod[f]))
			push(out, f + ' is present but not a function');
	let caps = validate_capabilities(mod.capabilities);
	for (let p in caps)
		push(out, p);
	// Provider-only calls the LuCI plugin needs and the contract has no
	// function for (a client-version picker, say). The core relays them
	// through one generic rpcd method, so each must say which ACL half it
	// belongs to.
	if (mod.rpc != null) {
		if (type(mod.rpc) != 'object')
			push(out, 'rpc must be an object of { access, call } entries when present');
		else
			for (let name, r in mod.rpc) {
				if (!matches(name, ID_RE))
					push(out, 'rpc method name "' + name + '" must match ' + ID_RE);
				if (type(r) != 'object' || !in_list(RPC_ACCESS, r.access) || !fn(r.call))
					push(out, 'rpc.' + name + ' must be { access: read|write, call: function }');
				// apply_lock is true or false, and only a write method may ask
				// for the lock.
				else if (r.apply_lock != null && (type(r.apply_lock) != 'bool' ||
				         (r.apply_lock === true && r.access != 'write')))
					push(out, 'rpc.' + name + ' apply_lock must be true or false, and true only on a write method');
			}
	}
	let c = mod.capabilities;
	if (type(c) == 'object' && is_int(c.device_limit) && c.device_limit > 0)
		for (let f in [ 'list_devices', 'remove_device' ])
			if (!fn(mod[f]))
				push(out, 'capabilities.device_limit is set, so function ' + f + '() is required');
	// A plan's tier is known only from account_info: without it every
	// account of a tiered provider would be offered the free servers only.
	if (type(c) == 'object' && c.tiered === true && !fn(mod.account_info))
		push(out, 'capabilities.tiered is set, so function account_info() is required');
	return out;
}

// ── Servers ──────────────────────────────────────────────────────────────

function hop_ids(caps) {
	let ids = {};
	if (type(caps) == 'object' && is_list(caps.hop_modes))
		for (let m in caps.hop_modes)
			if (type(m) == 'object')
				ids[m.id] = m;
	return ids;
}

// `caps` is optional: without it the shape is checked; with it, the server's
// hop modes and features must be ones the provider declared, and its ipv6
// flag must agree with capabilities.ipv6.
function validate_server(s, caps) {
	let out = [];
	if (type(s) != 'object')
		return [ 'a server must be an object' ];
	let at = 'server ' + (is_text(s.id) ? '"' + s.id + '"' : '(no id)');

	if (!matches(s.id, SERVER_ID_RE))
		push(out, at + ': id must match ' + SERVER_ID_RE);
	if (!is_text(s.name) || !length(s.name))
		push(out, at + ': name must be a non-empty single-line string');
	if (!matches(s.country, COUNTRY_RE))
		push(out, at + ': country must be a lower-case ISO 3166 alpha-2 code');
	if (!is_text(s.city))
		push(out, at + ': city must be a single-line string (the display name)');
	if (!matches(s.city_code, CITY_CODE_RE))
		push(out, at + ': city_code must look like "<country>-<slug>"');
	else if (matches(s.country, COUNTRY_RE) && substr(s.city_code, 0, 3) != s.country + '-')
		push(out, at + ': city_code "' + s.city_code + '" does not start with its country "' + s.country + '-"');
	if (s.entry_country != null && !matches(s.entry_country, COUNTRY_RE))
		push(out, at + ': entry_country must be a lower-case ISO 3166 alpha-2 code when present');
	// The plan tier a server needs (0: every plan). A tiered provider gives
	// every server one: a server whose eligibility cannot be told is no use
	// to any account.
	if (s.tier != null && !(is_int(s.tier) && s.tier >= 0 && s.tier <= 99))
		push(out, at + ': tier must be an integer from 0 to 99 when present');
	else if (s.tier == null && type(caps) == 'object' && caps.tiered === true)
		push(out, at + ': tier is required: the provider declares capabilities.tiered');
	if (s.load != null && !(is_int(s.load) && s.load >= 0 && s.load <= 100))
		push(out, at + ': load must be an integer percentage 0..100, or null');
	if (s.score != null && !is_number(s.score))
		push(out, at + ': score must be a number when present (lower is better)');
	if (!is_bool(s.ipv6))
		push(out, at + ': ipv6 must be a boolean');
	// Where the server is, in degrees: both or neither. The core keeps one
	// position per city and selects a multi-hop entry near the router by it.
	if ((s.latitude != null) != (s.longitude != null))
		push(out, at + ': latitude and longitude come together or not at all');
	if (s.latitude != null && !(is_number(s.latitude) && s.latitude >= -90 && s.latitude <= 90))
		push(out, at + ': latitude must be a number from -90 to 90 when present');
	if (s.longitude != null && !(is_number(s.longitude) && s.longitude >= -180 && s.longitude <= 180))
		push(out, at + ': longitude must be a number from -180 to 180 when present');

	if (!is_list(s.hop_modes) || !length(s.hop_modes))
		push(out, at + ': hop_modes must be a non-empty array');
	else {
		let seen = {};
		for (let m in s.hop_modes) {
			if (!matches(m, ID_RE))
				push(out, at + ': hop_modes holds "' + m + '", which is not a hop mode id');
			else if (seen[m])
				push(out, at + ': hop_modes lists "' + m + '" twice');
			seen[m] = true;
		}
	}

	if (s.features != null && !is_list(s.features))
		push(out, at + ': features must be an array when present');
	else
		for (let f in (s.features || []))
			if (!matches(f, ID_RE))
				push(out, at + ': features holds "' + f + '", which is not a feature id');
	if (s.aliases != null) {
		if (!is_list(s.aliases))
			push(out, at + ': aliases must be an array when present');
		else
			for (let a in s.aliases)
				if (!matches(a, SERVER_ID_RE))
					push(out, at + ': aliases holds "' + a + '", which is not a server id');
	}

	let process = (tunnel_kind(caps) == 'process');
	if (!is_list(s.endpoints) || !length(s.endpoints))
		push(out, at + ': endpoints must be a non-empty array');
	else if (length(s.endpoints) > MAX_ENDPOINTS)
		push(out, sprintf('%s: endpoints holds %d entries; at most %d', at,
			length(s.endpoints), MAX_ENDPOINTS));
	else
		for (let i, e in s.endpoints) {
			let ea = sprintf('%s: endpoints[%d]', at, i);
			if (type(e) != 'object') {
				push(out, ea + (process ? ' must be an object { host, port, server_name }'
					: ' must be an object { host, port, public_key }'));
				continue;
			}
			if (process) {
				// The engine connects to an IPv4 address and checks the TLS
				// certificate against server_name; it has no WireGuard key and
				// no second hop.
				if (!is_ip4(e.host))
					push(out, ea + '.host must be an IPv4 address (a process tunnel is reached over IPv4)');
				if (!is_port(e.port))
					push(out, ea + '.port must be an integer 1..65535');
				if (!is_hostname(e.server_name))
					push(out, ea + '.server_name must be the host name the endpoint\'s certificate carries');
				for (let k in [ 'public_key', 'host6', 'hop_port' ])
					if (e[k] != null)
						push(out, ea + '.' + k + ' does not belong to a process tunnel endpoint');
				continue;
			}
			// An IP literal: the underlay gate, the endpoint guard and the
			// uplink reconcile all key on the address, and a name would need
			// a DNS lookup outside the tunnel on every one of them.
			if (!is_ip(e.host))
				push(out, ea + '.host must be an IPv4 or IPv6 address, not a name');
			if (e.host6 != null && !is_ip6(e.host6))
				push(out, ea + '.host6 must be an IPv6 address when present');
			if (!is_port(e.port))
				push(out, ea + '.port must be an integer 1..65535');
			// The port another server forwards to this one on, when it is the
			// exit of an entry 'select' hop mode (a relay's multi-hop port).
			if (e.hop_port != null && !is_port(e.hop_port))
				push(out, ea + '.hop_port must be an integer 1..65535 when present');
			if (!is_wg_key(e.public_key))
				push(out, ea + '.public_key must be a base64 WireGuard key');
		}

	if (s.raw != null) {
		if (type(s.raw) != 'object')
			push(out, at + ': raw must be an object when present');
		else if (json_size(s.raw) > MAX_RAW)
			push(out, sprintf('%s: raw takes %d bytes; at most %d', at, json_size(s.raw), MAX_RAW));
	}

	if (type(caps) == 'object') {
		let ids = hop_ids(caps);
		for (let m in (is_list(s.hop_modes) ? s.hop_modes : []))
			if (matches(m, ID_RE) && !ids[m])
				push(out, at + ': hop mode "' + m + '" is not declared in capabilities.hop_modes');
		let feats = is_list(caps.features) ? caps.features : [];
		for (let f in (is_list(s.features) ? s.features : []))
			if (!in_list(feats, f))
				push(out, at + ': feature "' + f + '" is not declared in capabilities.features');
		if (caps.ipv6 == 'none' && s.ipv6 === true)
			push(out, at + ': ipv6 is true although capabilities.ipv6 is "none"');
		if (caps.ipv6 == 'all' && s.ipv6 === false)
			push(out, at + ': ipv6 is false although capabilities.ipv6 is "all"');
	}
	return out;
}

// A whole fetch_servers() list: every record valid, ids unique (they are what
// pins and exclusions match on), aliases not colliding with another server's
// id. Problems are capped so one systematically broken normalizer does not
// produce eighteen thousand lines.
const MAX_REPORTED = 50;

function validate_servers(list, caps) {
	let out = [];
	if (!is_list(list))
		return [ 'servers must be an array' ];
	let ids = {};
	for (let s in list) {
		for (let p in validate_server(s, caps)) {
			if (length(out) >= MAX_REPORTED)
				break;
			push(out, p);
		}
		if (type(s) == 'object' && is_text(s.id)) {
			if (ids[s.id] && length(out) < MAX_REPORTED)
				push(out, 'server id "' + s.id + '" occurs more than once');
			ids[s.id] = true;
		}
	}
	// A pooled provider's server stands for its whole location (the service
	// balances a pool behind its address): one per city in each hop mode,
	// or a location would read as two.
	if (type(caps) == 'object' && caps.pooled === true) {
		let at = {};
		for (let s in list) {
			if (type(s) != 'object' || !is_text(s.city_code) || !is_list(s.hop_modes))
				continue;
			for (let m in s.hop_modes) {
				let k = s.city_code + ' ' + m;
				if (at[k] == null)
					at[k] = s.id;
				else if (length(out) < MAX_REPORTED)
					push(out, sprintf('servers "%s" and "%s" are both in %s for hop mode "%s": a pooled provider ' +
						'lists one server per city', at[k], s.id, s.city_code, m));
			}
		}
	}
	for (let s in list)
		if (type(s) == 'object' && is_list(s.aliases))
			for (let a in s.aliases)
				if (a != s.id && ids[a] && length(out) < MAX_REPORTED)
					push(out, 'server "' + s.id + '" has alias "' + a + '", which is another server\'s id');
	if (length(out) >= MAX_REPORTED)
		push(out, '(further problems not shown)');
	return out;
}

// ── Peer ─────────────────────────────────────────────────────────────────

// Whether `v` is an address a relay can connect to: IPv4, and a host's. The
// relay runs on this router, so the loopback is not a server but a mistake.
function is_relay_host(v) {
	if (!is_ip4(v))
		return false;
	let first = int(split(v, '.')[0]);
	return first > 0 && first != 127 && first < 224;
}

// Where the relay of a transport connects to.
function validate_relay(r, out) {
	if (type(r) != 'object') {
		push(out, 'peer.relay must be an object { host, port }: the instance uses a transport that needs it');
		return;
	}
	if (!is_relay_host(r.host))
		push(out, 'peer.relay.host must be the IPv4 address of the server, not a name');
	if (!is_port(r.port))
		push(out, 'peer.relay.port must be an integer 1..65535');
	for (let k in keys(r))
		if (k != 'host' && k != 'port')
			push(out, 'peer.relay.' + k + ' is not a relay field');
}

// `transport` is the id peer() was asked for, null or 'udp' for none: only a
// peer over another one carries `relay`, and that one must.
function validate_peer(p, transport) {
	let out = [];
	if (type(p) != 'object')
		return [ 'a peer must be an object' ];
	if (!is_ip(p.endpoint_host))
		push(out, 'peer.endpoint_host must be an IPv4 or IPv6 address, not a name');
	if (!is_port(p.endpoint_port))
		push(out, 'peer.endpoint_port must be an integer 1..65535');
	if (!is_wg_key(p.public_key))
		push(out, 'peer.public_key must be a base64 WireGuard key');
	if (!is_list(p.allowed_ips) || !length(p.allowed_ips))
		push(out, 'peer.allowed_ips must be a non-empty array of prefixes');
	else
		for (let a in p.allowed_ips)
			if (!is_cidr(a))
				push(out, 'peer.allowed_ips holds "' + a + '", which is not an address/prefix');
	if (p.preshared_key != null && !is_wg_key(p.preshared_key))
		push(out, 'peer.preshared_key must be a base64 WireGuard key when present');
	if (p.persistent_keepalive != null &&
	    !(is_int(p.persistent_keepalive) && p.persistent_keepalive >= 0 && p.persistent_keepalive <= 65535))
		push(out, 'peer.persistent_keepalive must be an integer 0..65535 when present');
	let relayed = (transport != null && transport != 'udp');
	if (relayed)
		validate_relay(p.relay, out);
	// The peer is written to UCI network by the core; anything else on it is
	// either a typo or provider data that has no business there.
	for (let k in keys(p))
		if (!in_list([ 'endpoint_host', 'endpoint_port', 'public_key', 'allowed_ips',
		               'preshared_key', 'persistent_keepalive' ], k) && !(relayed && k == 'relay'))
			push(out, 'peer.' + k + ' is not a peer field');
	return out;
}

// ── Tunnel and credentials (process tunnels) ─────────────────────────────

// What tunnel() answers: the non-secret half of what the engine needs, which
// the core writes to UCI. `caps` names the engine whose options are checked.
const TUNNEL_FIELDS = [ 'endpoint_host', 'endpoint_port', 'server_name', 'options' ];

function validate_tunnel(t, caps) {
	let out = [];
	if (type(t) != 'object')
		return [ 'a tunnel must be an object' ];
	if (tunnel_kind(caps) != 'process')
		push(out, 'a tunnel belongs to a provider whose capabilities.tunnel is of kind process');
	if (!is_ip(t.endpoint_host))
		push(out, 'tunnel.endpoint_host must be an IPv4 address, not a name');
	else if (!is_ip4(t.endpoint_host))
		push(out, 'tunnel.endpoint_host must be an IPv4 address: a tunnel reached over IPv6 is not supported');
	if (!is_port(t.endpoint_port))
		push(out, 'tunnel.endpoint_port must be an integer 1..65535');
	if (!is_hostname(t.server_name))
		push(out, 'tunnel.server_name must be the host name the endpoint\'s certificate carries');
	let eng = (type(caps) == 'object' && type(caps.tunnel) == 'object') ? engine(caps.tunnel.engine) : null;
	if (t.options != null && type(t.options) != 'object')
		push(out, 'tunnel.options must be an object of the engine\'s options');
	else
		for (let k, v in (t.options || {})) {
			let d = eng ? eng.options[k] : null;
			if (d == null)
				push(out, 'tunnel.options.' + k + ' is not an option the engine declares');
			else if (d.type == 'bool' && !is_bool(v))
				push(out, 'tunnel.options.' + k + ' must be a boolean');
			else if (d.type == 'enum' && !in_list(d.values, v))
				push(out, 'tunnel.options.' + k + ' must be one of ' + join(', ', d.values));
		}
	// The tunnel lands in UCI: anything else on it is either a typo or a
	// value (a key, a password) that has no business there.
	for (let k in keys(t))
		if (!in_list(TUNNEL_FIELDS, k))
			push(out, 'tunnel.' + k + ' is not a tunnel field');
	return out;
}

// What credentials() answers. The core never stores the two secrets; it keeps
// the revision, which must change whenever they do and give neither away.
function validate_credentials(c) {
	let out = [];
	if (type(c) != 'object')
		return [ 'credentials must be an object { username, password, revision }' ];
	for (let f in [ 'username', 'password' ])
		if (!is_text(c[f], MAX_CREDENTIAL) || !length(c[f]))
			push(out, 'credentials.' + f + ' must be a non-empty single-line string');
	if (!matches(c.revision, REVISION_RE))
		push(out, 'credentials.revision must match ' + REVISION_RE);
	else
		for (let f in [ 'username', 'password' ])
			if (is_text(c[f], MAX_CREDENTIAL) && length(c[f]) >= 4 && index(c.revision, c[f]) >= 0)
				push(out, 'credentials.revision must not carry the ' + f);
	for (let k in keys(c))
		if (!in_list([ 'username', 'password', 'revision' ], k))
			push(out, 'credentials.' + k + ' is not a credentials field');
	return out;
}

// ── Device-code sign-in ──────────────────────────────────────────────────

// The `next` a device-code provider answers to start, poll and resume: the
// code the user confirms and where. The device code itself stays on the
// router: whoever holds it can finish the sign-in.
function validate_device_code_next(n) {
	let out = [];
	if (type(n) != 'object' || n.step != 'confirm')
		return [ 'a device-code sign-in asks for step "confirm"' ];
	let d = n.data;
	if (type(d) != 'object')
		return [ 'the confirm step carries data { user_code, verification_uri, expires_at, interval }' ];
	if (!is_text(d.user_code) || !length(d.user_code))
		push(out, 'data.user_code must be a non-empty single-line string');
	if (!is_https_url(d.verification_uri))
		push(out, 'data.verification_uri must be an https URL');
	if (d.verification_uri_complete != null && !is_https_url(d.verification_uri_complete))
		push(out, 'data.verification_uri_complete must be an https URL when present');
	if (!(is_int(d.expires_at) && d.expires_at > 0))
		push(out, 'data.expires_at must be a positive epoch timestamp');
	if (!(is_int(d.interval) && d.interval >= 1 && d.interval <= 3600))
		push(out, 'data.interval must be an integer number of seconds, 1..3600');
	for (let k in keys(d))
		if (!in_list([ 'user_code', 'verification_uri', 'verification_uri_complete', 'expires_at', 'interval' ], k))
			push(out, 'data.' + k + ' is not part of the confirm step (the device code never leaves the router)');
	return out;
}

// ── Form-encoded request bodies ──────────────────────────────────────────

// A ctx.http form: field names and values, all strings.
function validate_form(f) {
	if (type(f) != 'object')
		return [ 'form must be an object of field names and string values' ];
	let out = [];
	for (let k, v in f) {
		if (!length(k))
			push(out, 'form: a field name must not be empty');
		if (type(v) != 'string')
			push(out, 'form.' + k + ' must be a string');
	}
	return out;
}

// application/x-www-form-urlencoded, byte by byte: the unreserved characters
// (RFC 3986) stay, every other byte becomes %XX, a space included, so a
// value means the same to every server whatever it makes of '+'.
function encode_form_part(s) {
	let out = [];
	for (let i = 0; i < length(s); i++) {
		let b = ord(s, i);
		if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) ||
		    b == 0x2d || b == 0x2e || b == 0x5f || b == 0x7e)
			push(out, chr(b));
		else
			push(out, sprintf('%%%02X', b));
	}
	return join('', out);
}

// The fields in the order the form lists them, joined with '&'.
function encode_form(f) {
	let parts = [];
	for (let k, v in f)
		push(parts, encode_form_part('' + k) + '=' + encode_form_part('' + v));
	return join('&', parts);
}

// ── Registration ─────────────────────────────────────────────────────────

// `caps` is optional; with it, the private key must be present exactly when
// the provider is the key source.
function validate_registration(r, caps) {
	let out = [];
	if (type(r) != 'object')
		return [ 'a registration must be an object' ];
	if (tunnel_kind(caps) == 'process') {
		// A process tunnel registers no key and gets no address from its
		// service: the core allocates the address the TUN carries. What
		// stays is when the provider's credentials expire and want renewing.
		for (let k in [ 'private_key', 'public_key', 'addresses', 'dns' ])
			if (r[k] != null)
				push(out, 'registration.' + k + ' does not belong to a process tunnel (no key; the core allocates the address)');
		if (r.id != null && !is_text(r.id))
			push(out, 'registration.id must be a single-line string when present');
		if (r.name != null && !is_text(r.name))
			push(out, 'registration.name must be a single-line string when present');
		for (let f in [ 'expires_at', 'refresh_at' ])
			if (r[f] != null && !(is_int(r[f]) && r[f] > 0))
				push(out, 'registration.' + f + ' must be a positive epoch timestamp when present');
		if (is_int(r.expires_at) && is_int(r.refresh_at) && r.refresh_at > r.expires_at)
			push(out, 'registration.refresh_at lies after registration.expires_at');
		return out;
	}
	if (r.private_key != null && !is_wg_key(r.private_key))
		push(out, 'registration.private_key must be a base64 WireGuard key when present');
	if (r.public_key != null && !is_wg_key(r.public_key))
		push(out, 'registration.public_key must be a base64 WireGuard key when present');
	if (!is_list(r.addresses) || !length(r.addresses))
		push(out, 'registration.addresses must be a non-empty array of address/prefix');
	else {
		let v4 = false;
		for (let a in r.addresses) {
			if (!is_cidr(a))
				push(out, 'registration.addresses holds "' + a + '", which is not an address/prefix');
			else if (!is_ip6(split(a, '/')[0]))
				v4 = true;
		}
		// Every routing path in the core assumes an IPv4 tunnel address.
		if (!v4)
			push(out, 'registration.addresses holds no IPv4 address');
	}
	if (r.dns != null) {
		if (type(r.dns) != 'object' || !is_list(r.dns.v4) || !length(r.dns.v4))
			push(out, 'registration.dns must be { v4: [...], v6?: [...] } with at least one IPv4 resolver');
		else {
			for (let a in r.dns.v4)
				if (!is_ip(a) || is_ip6(a))
					push(out, 'registration.dns.v4 holds "' + a + '", which is not an IPv4 address');
			if (r.dns.v6 != null && !is_list(r.dns.v6))
				push(out, 'registration.dns.v6 must be an array when present');
			else
				for (let a in (r.dns.v6 || []))
					if (!is_ip6(a))
						push(out, 'registration.dns.v6 holds "' + a + '", which is not an IPv6 address');
		}
	}
	if (r.id != null && !is_text(r.id))
		push(out, 'registration.id must be a single-line string when present');
	if (r.name != null && !is_text(r.name))
		push(out, 'registration.name must be a single-line string when present');
	for (let f in [ 'expires_at', 'refresh_at' ])
		if (r[f] != null && !(is_int(r[f]) && r[f] > 0))
			push(out, 'registration.' + f + ' must be a positive epoch timestamp when present');
	if (is_int(r.expires_at) && is_int(r.refresh_at) && r.refresh_at > r.expires_at)
		push(out, 'registration.refresh_at lies after registration.expires_at');
	if (exclusive_devices(caps) && !(is_text(r.id) && length(r.id)))
		push(out, 'capabilities.exclusive_devices is set, so the registration must name its device (id)');
	if (type(caps) == 'object') {
		if (caps.key_source == 'provider' && r.private_key == null)
			push(out, 'capabilities.key_source is "provider", so the registration must carry private_key');
		if (caps.key_source == 'core' && r.private_key != null)
			push(out, 'capabilities.key_source is "core", so the registration must not carry a private key');
		if (caps.ipv6 == 'none' && is_list(r.addresses))
			for (let a in r.addresses)
				if (is_cidr(a) && is_ip6(split(a, '/')[0]))
					push(out, 'registration.addresses holds IPv6 "' + a + '" although capabilities.ipv6 is "none"');
		if (caps.ipv6 == 'none' && type(r.dns) == 'object' && is_list(r.dns.v6) && length(r.dns.v6))
			push(out, 'registration.dns.v6 lists resolvers although capabilities.ipv6 is "none"');
		// A dns variant that takes its resolvers from the registration has
		// nothing to push without them.
		let needs_dns = false;
		if (is_list(caps.dns))
			for (let d in caps.dns)
				if (type(d) == 'object' && d.from_registration === true)
					needs_dns = true;
		if (needs_dns && r.dns == null)
			push(out, 'capabilities.dns takes resolvers from the registration, so registration.dns is required');
	}
	return out;
}

// ── ctx.exec and the module source ───────────────────────────────────────

// One ctx.exec argv: a bare allowed tool followed by exactly one of its
// allowed argument lists. Secrets travel on stdin, which this does not see;
// that argv carries no secret is the suite's business, because only it knows
// the secrets.
function validate_exec(argv) {
	if (!is_list(argv) || !length(argv))
		return [ 'exec: argv must be a non-empty array' ];
	for (let a in argv)
		if (type(a) != 'string' || !one_line(a))
			return [ 'exec: every argument must be a single-line string' ];
	let tool = argv[0];
	if (index(tool, '/') >= 0)
		return [ 'exec: name the tool bare, not by path ("' + tool + '")' ];
	if (!exists(EXEC_ALLOW, tool))
		return [ 'exec: "' + tool + '" is not an allowed tool (allowed: ' +
			join(', ', sort(keys(EXEC_ALLOW))) + ')' ];
	let rest = sprintf('%J', slice(argv, 1));
	for (let form in EXEC_ALLOW[tool])
		if (sprintf('%J', form) == rest)
			return [];
	return [ 'exec: "' + join(' ', argv) + '" is not an allowed form; allowed: ' +
		join('; ', map(EXEC_ALLOW[tool], function(f) { return tool + ' ' + join(' ', f); })) ];
}

function is_space(c) {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

// Where a '/' starts a regular expression literal rather than a division:
// after an operator, an opening bracket, a separator, or at the start.
function regex_may_follow(last) {
	return last == '' || index('(,=:[!&|?{};+-*%<>~^', last) >= 0;
}

// The code of a source text with comments removed, string, template and
// regex literals replaced by placeholders, and every run of whitespace
// folded to one space. A string literal becomes "#<n>" and its text is kept
// in `strings`, so a check can still read a module name without ever
// mistaking prose inside a string for code. This is a scanner, not a ucode
// parser: it is exact for the code a provider normally contains, and makes
// no claim about text written to confuse it. The code inside a template's
// ${...} is scanned as code, by a call to itself, so the function is
// declared ahead of its body.
let strip_source = null;
strip_source = function(text) {
	let out = [], strings = [];
	let n = length(text), i = 0, last = '';
	while (i < n) {
		let c = substr(text, i, 1), d = substr(text, i + 1, 1);
		if (c == '/' && d == '/') {
			let e = index(substr(text, i), '\n');
			i = (e < 0) ? n : i + e;
			continue;
		}
		if (c == '/' && d == '*') {
			let e = index(substr(text, i + 2), '*/');
			i = (e < 0) ? n : i + 2 + e + 2;
			push(out, ' ');
			continue;
		}
		if (c == "'" || c == '"' || c == '`') {
			let j = i + 1, buf = [];
			while (j < n && substr(text, j, 1) != c) {
				if (substr(text, j, 1) == '\\') {
					push(buf, substr(text, j, 2));
					j += 2;
					continue;
				}
				// A template's ${...} is code, not text: scan it as code.
				if (c == '`' && substr(text, j, 2) == '${') {
					let depth = 1, k = j + 2;
					while (k < n && depth > 0) {
						let t = substr(text, k, 1);
						if (t == '{')
							depth++;
						else if (t == '}')
							depth--;
						k++;
					}
					let inner = strip_source(substr(text, j + 2, k - j - 3));
					for (let x in inner.strings)
						push(strings, x);
					// Renumber the inner placeholders past the ones so far.
					let base = length(strings) - length(inner.strings);
					push(out, ' ' + replace(inner.code, /"#([0-9]+)"/g, function(m, num) {
						return '"#' + (base + int(num)) + '"';
					}) + ' ');
					push(buf, '${}');
					j = k;
					continue;
				}
				push(buf, substr(text, j, 1));
				j++;
			}
			push(strings, join('', buf));
			push(out, '"#' + (length(strings) - 1) + '"');
			last = '"';
			i = j + 1;
			continue;
		}
		if (c == '/' && regex_may_follow(last)) {
			let j = i + 1, in_class = false;
			while (j < n) {
				let r = substr(text, j, 1);
				if (r == '\\') {
					j += 2;
					continue;
				}
				if (r == '\n')
					break;
				if (r == '[')
					in_class = true;
				else if (r == ']')
					in_class = false;
				else if (r == '/' && !in_class)
					break;
				j++;
			}
			j++;
			while (j < n && match(substr(text, j, 1), /^[a-z]$/))
				j++;
			push(out, ' /re/ ');
			last = '/';
			i = j;
			continue;
		}
		if (is_space(c)) {
			if (length(out) && out[length(out) - 1] != ' ')
				push(out, ' ');
		} else {
			push(out, c);
			last = c;
		}
		i++;
	}
	return { code: join('', out), strings: strings };
};

// A static look at one provider source file: no forbidden module imported
// or required, every require() naming its module literally, no forbidden
// builtin called. Comments and string contents are not code, so prose about
// these modules — in a comment or in a log message — does not trip it, and
// whitespace the language allows (`require ('fs')`, a tab or newline before
// `from`) does not hide anything.
//
// What it is: a guard against mistakes in first-party code that is reviewed
// like the core. What it is not: a sandbox. Deliberate evasion (reaching a
// builtin through global[...], building code at run time) is out of its
// scope; the contract suite's runtime tripwires and code review cover the
// rest.
function validate_source(text) {
	if (type(text) != 'string')
		return [ 'source: no text to check' ];
	let st = strip_source(text);
	let code = st.code;
	let out = [];
	let name_of = function(ph) {
		let m = match(ph, /^"#([0-9]+)"$/);
		return m ? st.strings[int(m[1])] : null;
	};
	let mods = [];
	for (let m in (match(code, /(^|[^A-Za-z0-9_$.])(from|import) ?("#[0-9]+")/g) || []))
		push(mods, [ 'imports', name_of(m[3]) ]);
	let calls = match(code, /(^|[^A-Za-z0-9_$.])require ?\(/g) || [];
	let literal = match(code, /(^|[^A-Za-z0-9_$.])require ?\( ?("#[0-9]+") ?\)/g) || [];
	for (let m in literal)
		push(mods, [ 'requires', name_of(m[2]) ]);
	if (length(calls) != length(literal))
		push(out, 'source: calls require() with a computed module name; name the module literally');
	for (let m in mods)
		if (in_list(FORBIDDEN_MODULES, m[1]))
			push(out, 'source: ' + m[0] + ' the forbidden module "' + m[1] + '"');
	for (let f in FORBIDDEN_CALLS)
		if (match(code, regexp('(^|[^A-Za-z0-9_$.])' + f + ' ?\\(')))
			push(out, 'source: calls ' + f + '(), which runs code outside the contract');
	return uniq(out);
}

// Every file a provider owns: [ { name, text } ], its entry module
// burrow/provider/<id>.uc and every helper under burrow/provider/<id>/
// (module names burrow.provider.<id>.*). Problems carry the file name.
// Finding the files is the caller's job — this module does no I/O — and
// both the core's loader and the contract suite list them the same way.
function validate_sources(files) {
	if (!is_list(files) || !length(files))
		return [ 'source: no provider files to check' ];
	let out = [];
	for (let f in files)
		for (let p in validate_source(type(f) == 'object' ? f.text : null))
			push(out, ((type(f) == 'object' && type(f.name) == 'string') ? f.name : '?') + ': ' + p);
	return out;
}

// ── Results and errors ───────────────────────────────────────────────────

function validate_error(e) {
	let out = [];
	if (type(e) != 'object')
		return [ 'an error must be an object { code, message }' ];
	if (!in_list(ERROR_CODES, e.code))
		push(out, sprintf('error.code %J is not one of the contract codes', e.code));
	if (!is_text(e.message, MAX_MESSAGE) || !length(e.message))
		push(out, 'error.message must be a non-empty single-line string');
	if (e.retry_after != null && !(is_int(e.retry_after) && e.retry_after >= 0))
		push(out, 'error.retry_after must be a non-negative integer (seconds) when present');
	return out;
}

// Every fallible provider function answers { ok: true, ... } or
// { ok: false, error }. login() may instead answer { ok: false, next } to ask
// for another step (a 2FA code, the second half of an SRP exchange).
function validate_result(res, allow_next) {
	if (type(res) != 'object' || !is_bool(res.ok))
		return [ 'a result must be an object with a boolean "ok"' ];
	if (res.ok)
		return (res.error != null) ? [ 'a successful result must not carry an error' ] : [];
	if (allow_next && res.next != null) {
		let n = res.next;
		if (type(n) != 'object' || !matches(n.step, ID_RE))
			return [ 'result.next must be { step, data? } with step matching ' + ID_RE ];
		if (n.data != null && type(n.data) != 'object')
			return [ 'result.next.data must be an object when present' ];
		return (res.error != null) ? [ 'a result asking for a next step must not carry an error' ] : [];
	}
	return validate_error(res.error);
}

// `caps` is optional; with it, only a device-code provider may report a
// sign-in pending in the background.
function validate_status(st, caps) {
	let out = [];
	if (type(st) != 'object')
		return [ 'session_status() must return an object' ];
	if (!is_bool(st.logged_in))
		push(out, 'status.logged_in must be a boolean');
	if (st.account != null && !is_text(st.account))
		push(out, 'status.account must be a single-line string when present');
	if (st.expires_at != null && !(is_int(st.expires_at) && st.expires_at > 0))
		push(out, 'status.expires_at must be a positive epoch timestamp when present');
	if (st.action != null && !matches(st.action, ID_RE))
		push(out, 'status.action must be an id matching ' + ID_RE + ' when present');
	// The provider's own session generation: a new sign-in raises it, so the
	// core can tell a session it has finished setting up from a new one.
	if (st.session_epoch != null && !(is_int(st.session_epoch) && st.session_epoch >= 0))
		push(out, 'status.session_epoch must be a non-negative integer when present');
	// A sign-in waiting in the background, whether or not a session is
	// already working (a renewal started before the old one runs out).
	if (st.pending_action != null) {
		if (!matches(st.pending_action, ID_RE))
			push(out, 'status.pending_action must be an id matching ' + ID_RE + ' when present');
		else if (type(caps) == 'object' && caps.login != 'device_code')
			push(out, 'status.pending_action reports a sign-in pending in the background, which only a ' +
				'device_code sign-in has; this provider signs in with ' + sprintf('%J', caps.login));
	}
	return out;
}

// The core, not the provider, knows which device belongs to which instance:
// it matches the ids against the registrations it stored.
function validate_device(d) {
	let out = [];
	if (type(d) != 'object')
		return [ 'a device must be an object { id, name }' ];
	if (!is_text(d.id) || !length(d.id))
		push(out, 'device.id must be a non-empty single-line string');
	if (!is_text(d.name))
		push(out, 'device.name must be a single-line string');
	if (d.created_at != null && !(is_int(d.created_at) && d.created_at > 0))
		push(out, 'device.created_at must be a positive epoch timestamp when present');
	return out;
}

return {
	CONTRACT_VERSION, REQUIRED_FUNCTIONS, OPTIONAL_FUNCTIONS, CAPABILITY_FIELDS, SERVERS_SCOPES,
	LOGIN_TYPES, IPV6_KINDS, KEY_SOURCES, ENTRY_KINDS, OPTION_TYPES, OPTION_SCOPES,
	DEVICE_CODE_STEPS, TUNNEL_KINDS, PROCESS_FUNCTIONS, ENGINES, TUNNEL_FIELDS, RELAY_MODES,
	tunnel_kind, exclusive_devices, required_functions, foreign_function, engine, register_engine,
	validate_tunnel, validate_credentials, validate_device_code_next, validate_form, encode_form,
	RPC_ACCESS, ERROR_CODES, MAX_TEXT, MAX_RAW,
	EXEC_ALLOW, FORBIDDEN_MODULES, FORBIDDEN_CALLS, validate_exec, validate_source,
	validate_sources, strip_source,
	is_ip, is_cidr, is_wg_key, is_relay_host, transport, carries,
	validate_provider, validate_capabilities,
	validate_server, validate_servers,
	validate_peer, validate_registration,
	validate_error, validate_result, validate_status, validate_device
};
