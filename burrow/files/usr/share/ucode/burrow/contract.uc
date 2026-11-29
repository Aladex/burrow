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
const CONTRACT_VERSION = 1;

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
const LOGIN_TYPES = [ 'browser_srp', 'token', 'account_number', 'none' ];

// Whether tunnel IPv6 can exist and where it is decided: never; per server
// (Server.ipv6 varies); or on every server (Server.ipv6 is always true).
const IPV6_KINDS = [ 'none', 'per_server', 'all' ];

// Who makes the WireGuard keypair: the core (`wg genkey`, the provider only
// registers the public half) or the provider (it derives or is handed the
// private key and returns it in the registration).
const KEY_SOURCES = [ 'core', 'provider' ];

// How a hop mode reaches its exit. 'none': one server, one hop. 'fixed': the
// server record itself encodes the entry (the entry is the provider's choice,
// tied to that server). 'select': the core chooses a second server as the
// entry and passes it to peer().
const ENTRY_KINDS = [ 'none', 'fixed', 'select' ];

// Provider option types the core knows how to read and validate.
const OPTION_TYPES = [ 'string', 'bool', 'int', 'enum' ];
const OPTION_SCOPES = [ 'globals', 'instance' ];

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
// nothing else. A tool is named bare (no path) with its subcommand, so no
// shell, no `uci`/`ubus`/`ip`/`wg set`, nothing that writes configuration or
// talks to the network. Proton needs openssl for its Ed25519 key handling;
// `wg pubkey`/`wg genkey` cover deriving and making WireGuard keys. Extending
// this list is a contract change.
const EXEC_ALLOW = {
	openssl: [ 'genpkey', 'pkey', 'dgst', 'enc', 'rand' ],
	wg: [ 'genkey', 'pubkey' ]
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
// Server ids are what a user pins (`fixed_server`): Proton's logical names
// carry '#' ('NL#85'), relay host names carry '-' and '.'.
const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$/;
const COUNTRY_RE = /^[a-z]{2}$/;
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

// ucode compiles regexes with REG_NEWLINE, so ^ and $ match at LINE breaks and
// an anchored test alone accepts a multi-line value one of whose lines has the
// right shape. Every pattern check below goes through this first.
function one_line(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0;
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
			push(out, at + '.scope must be one of ' + join(', ', OPTION_SCOPES));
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

function validate_capabilities(c) {
	let out = [];
	if (type(c) != 'object')
		return [ 'capabilities must be an object' ];
	for (let f in CAPABILITY_FIELDS)
		if (!exists(c, f))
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
	if (!in_list(KEY_SOURCES, c.key_source))
		push(out, 'capabilities.key_source must be one of ' + join(', ', KEY_SOURCES));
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
	for (let f in REQUIRED_FUNCTIONS)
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
			}
	}
	let c = mod.capabilities;
	if (type(c) == 'object' && is_int(c.device_limit) && c.device_limit > 0)
		for (let f in [ 'list_devices', 'remove_device' ])
			if (!fn(mod[f]))
				push(out, 'capabilities.device_limit is set, so function ' + f + '() is required');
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
	if (s.load != null && !(is_int(s.load) && s.load >= 0 && s.load <= 100))
		push(out, at + ': load must be an integer percentage 0..100, or null');
	if (s.score != null && !is_number(s.score))
		push(out, at + ': score must be a number when present (lower is better)');
	if (!is_bool(s.ipv6))
		push(out, at + ': ipv6 must be a boolean');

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

	if (!is_list(s.endpoints) || !length(s.endpoints))
		push(out, at + ': endpoints must be a non-empty array');
	else if (length(s.endpoints) > MAX_ENDPOINTS)
		push(out, sprintf('%s: endpoints holds %d entries; at most %d', at,
			length(s.endpoints), MAX_ENDPOINTS));
	else
		for (let i, e in s.endpoints) {
			let ea = sprintf('%s: endpoints[%d]', at, i);
			if (type(e) != 'object') {
				push(out, ea + ' must be an object { host, port, public_key }');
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
			// exit of an entry 'select' hop mode (Mullvad's multihop_port).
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

function validate_peer(p) {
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
	// The peer is written to UCI network by the core; anything else on it is
	// either a typo or provider data that has no business there.
	for (let k in keys(p))
		if (!in_list([ 'endpoint_host', 'endpoint_port', 'public_key', 'allowed_ips',
		               'preshared_key', 'persistent_keepalive' ], k))
			push(out, 'peer.' + k + ' is not a peer field');
	return out;
}

// ── Registration ─────────────────────────────────────────────────────────

// `caps` is optional; with it, the private key must be present exactly when
// the provider is the key source.
function validate_registration(r, caps) {
	let out = [];
	if (type(r) != 'object')
		return [ 'a registration must be an object' ];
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

// One ctx.exec argv: a bare allowed tool, an allowed subcommand, every
// argument a single-line string. Secrets travel on stdin, which this does not
// see; that argv carries no secret is the suite's business, because only it
// knows the secrets.
function validate_exec(argv) {
	if (!is_list(argv) || !length(argv))
		return [ 'exec: argv must be a non-empty array' ];
	let out = [];
	for (let a in argv)
		if (type(a) != 'string' || !one_line(a))
			push(out, 'exec: every argument must be a single-line string');
	if (length(out))
		return out;
	let tool = argv[0];
	if (index(tool, '/') >= 0)
		return [ 'exec: name the tool bare, not by path ("' + tool + '")' ];
	if (!exists(EXEC_ALLOW, tool))
		return [ 'exec: "' + tool + '" is not an allowed tool (allowed: ' +
			join(', ', sort(keys(EXEC_ALLOW))) + ')' ];
	if (length(argv) < 2 || !in_list(EXEC_ALLOW[tool], argv[1]))
		return [ 'exec: "' + tool + ' ' + (argv[1] || '') + '" is not allowed (allowed: ' +
			join(', ', EXEC_ALLOW[tool]) + ')' ];
	return [];
}

// A static look at a provider's source text: no forbidden module is
// imported or required, and no forbidden builtin is called. It cannot prove
// a provider well-behaved — the contract suite's runtime tripwires do that
// part — but it catches the plain route before anything runs, and the core's
// loader runs the same check. Whole-line comments are ignored, so prose
// about these modules does not trip it.
function validate_source(text) {
	if (type(text) != 'string')
		return [ 'source: no text to check' ];
	let code = [];
	for (let line in split(text, '\n')) {
		let t = trim(line);
		if (substr(t, 0, 2) == '//' || substr(t, 0, 1) == '*' || substr(t, 0, 2) == '/*')
			continue;
		push(code, line);
	}
	let body = join('\n', code);
	let out = [];
	for (let m in FORBIDDEN_MODULES) {
		for (let q in [ "'", '"' ]) {
			if (index(body, 'from ' + q + m + q) >= 0)
				push(out, 'source: imports the forbidden module "' + m + '"');
			if (index(body, 'require(' + q + m + q + ')') >= 0)
				push(out, 'source: requires the forbidden module "' + m + '"');
		}
	}
	for (let f in FORBIDDEN_CALLS)
		if (match(body, regexp('(^|[^A-Za-z0-9_.])' + f + '[ \t]*\\(')))
			push(out, 'source: calls ' + f + '(), which runs code outside the contract');
	// A module name built at run time ('f' + 's') would walk past every
	// check above, so require() only takes a literal.
	let calls = match(body, /(^|[^A-Za-z0-9_.])require[ \t]*\(/g) || [];
	let literal = match(body, /(^|[^A-Za-z0-9_.])require[ \t]*\([ \t]*('[^'\n]*'|"[^"\n]*")[ \t]*\)/g) || [];
	if (length(calls) != length(literal))
		push(out, 'source: calls require() with a computed module name; name the module literally');
	return uniq(out);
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

function validate_status(st) {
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
	CONTRACT_VERSION, REQUIRED_FUNCTIONS, OPTIONAL_FUNCTIONS, CAPABILITY_FIELDS,
	LOGIN_TYPES, IPV6_KINDS, KEY_SOURCES, ENTRY_KINDS, OPTION_TYPES, OPTION_SCOPES,
	RPC_ACCESS, ERROR_CODES, MAX_TEXT, MAX_RAW,
	EXEC_ALLOW, FORBIDDEN_MODULES, FORBIDDEN_CALLS, validate_exec, validate_source,
	is_ip, is_cidr, is_wg_key,
	validate_provider, validate_capabilities,
	validate_server, validate_servers,
	validate_peer, validate_registration,
	validate_error, validate_result, validate_status, validate_device
};
