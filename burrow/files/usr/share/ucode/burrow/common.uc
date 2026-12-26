// SPDX-License-Identifier: MIT
// Shared helpers for the burrow backend: constants, strict input
// validation, /etc/config/burrow loading, logging with credential redaction,
// and injection-safe filesystem/process helpers.
//
// Loaded via `require('burrow.common')` (resolves to
// /usr/share/ucode/burrow/common.uc on the ucode search path). ucode on
// OpenWrt 24.10 does not support ES `export`, so modules use CommonJS return.

'use strict';

import { open, stat, lstat, unlink, rename, popen, readfile, mkdir, lsdir, realpath, readlink } from 'fs';

// ── Constants ────────────────────────────────────────────────────────────

const VERSION = 'dev';                    // stamped with PKG_VERSION-rPKG_RELEASE at install time by the Makefile

// An instance's interface when its section names none: pv_<instance>.
const INTERFACE_PREFIX = 'pv_';
// WireGuard's keepalive when a provider's peer does not set one.
const DEFAULT_KEEPALIVE = 25;

// Runtime scratch: the status files, the locks and the server-list cache all
// live on tmpfs, under fixed names because separate processes (rpcd, the
// daemon, the detached apply worker) have to find each other's.
//
// BURROW_RUN_DIR relocates the lot, the same convention as
// BURROW_STATE_DIR: the offline suite gives each run its own directory so
// two runs cannot overwrite each other's status files and invent failures.
// Production never sets it.
const RUN_DIR = getenv('BURROW_RUN_DIR') || '/tmp';
// The package's own directory in it, root's and 0700 (private_dir): every
// file the package keeps in the run directory and reads back is here, where
// no other user can make a name. The run directory itself holds only the
// names of the package's locks (tokens: lock_file), never a file it reads.
const PRIVATE_DIR = RUN_DIR + '/burrow';

// Server-list caches live here unless cache_dir says otherwise, one per
// provider (cache_file_path); the fetch status and the refresh lock are per
// provider too (fetch_status_path, cache_lock_path).
const DEFAULT_CACHE_DIR = PRIVATE_DIR;
// Progress/outcome of the detached apply worker, polled by the UI — same
// runtime-file convention as the cache fetch status.
const APPLY_STATUS_FILE = PRIVATE_DIR + '/burrow_apply_status.json';
const APPLY_LOCK_FILE = RUN_DIR + '/burrow_apply.lock';
const CACHE_MAX_AGE = 86400;          // 24h staleness threshold
// 4: one JSON object per line, at most burrow.cachefile LINE_SERVERS servers
// on a line. 5: a tiered provider's servers carry their tier, and its list
// says which tier it was fetched with (fetched_tier).
const CACHE_SCHEMA_VERSION = 5;

const MIN_ROTATION_INTERVAL = 5;      // minutes
const MAX_ROTATION_INTERVAL = 44640;  // 31 days
const MIN_CACHE_REFRESH = 60;         // seconds
const MAX_CACHE_REFRESH = 604800;     // 7 days
const MIN_VERIFY_TIMEOUT = 2;         // seconds to wait for a handshake
const MAX_VERIFY_TIMEOUT = 30;
// Longest one apply may plausibly take: key registration over HTTPS,
// a full cache read and up to four candidates at MAX_VERIFY_TIMEOUT each,
// with slack. Past it a 'running' apply record is an abandoned one.
const APPLY_MAX_RUNTIME = 300;

// The daemon's tick (burrow-service): what is retried "at the next tick"
// is held back for a share of it, so the two cannot drift apart.
const TICK_MS = 30000;

const WATCHDOG_GRACE = 60;
const WATCHDOG_COOLDOWN_BASE = 120;
const WATCHDOG_COOLDOWN_MAX = 900;

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const DIR_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-';

// ── Primitive validators ─────────────────────────────────────────────────
// Each returns a normalized value or null; callers treat null as invalid.

// Coerce to an int within [min, max], else null. Only numbers and numeric
// strings are accepted: int() happily turns a bool, an array or a garbage
// string into 0, which would silently pass a bounds check that spans zero.
// A string that is ONE line, which is the precondition every anchored shape
// test below silently assumes.
//
// The ucode of OpenWrt 25.12 and later compiles a regex without the `s` flag
// with REG_NEWLINE (upstream 8a8b4d1; 24.10's without it), so `^` and `$`
// match LINE boundaries there rather than string boundaries, and the same
// test differs from one ucode to the next. An anchored test therefore only
// says "SOME line of this value has the right shape", and the validator hands
// back the WHOLE value — so `pv_home\njunk` passes an interface-name test and
// becomes an interface name with a newline in it. api.uc's app_version() has
// carried this guard on its own since a multiline override could inject
// options into the curl config it is concatenated into; the validators here
// feed the same kinds of places. `validate_routing_table` names a table
// written into /etc/iproute2/rt_tables, where a second line is a second
// table; `validate_interface` names the interface every stamped routing and
// firewall object is tagged with, and a name that is two lines is two
// different answers to "who owns this" depending on who asks.
//
// CR is refused alongside LF so the predicate means what its name says, and
// to match the guard api.uc already carries. It changes no outcome for the
// validators below — none of their character classes admit CR, so the shape
// test rejects it on its own — and a mutation run will not be able to tell
// this clause from its absence. It is here for the next caller, not for
// today's.
//
// A NUL byte is refused too. A regex ends the text at it on every ucode, so
// `us` + NUL + `evil` passes a two-letter test; and lc()/uc() stop at it only
// before upstream 6fc93bf (the ucode of 24.10), so the value handed back is
// `us` on one ucode and keeps the rest on the next.
//
// Once the value is a single line without NUL the anchors do constrain every
// character of it, so this is the only thing the shape tests were missing.
function one_line(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// A value safe to interpolate into a QUOTED field of curl's --config, which
// is where every header burrow.ctx sends ends up (http_request builds that
// file by concatenation, one option per line, values in double quotes).
//
// On the SINK's terms, and the sink is a parser with rules of its own —
// measured against curl 8.x rather than assumed, because assuming is how the
// backslash case below got shipped:
//
//   \n \r \t   are UNESCAPED to a real LF, CR and TAB. This is the one that
//               matters: a stored token holding the two ordinary characters
//               backslash and n leaves curl as a line feed, which ends the
//               header and starts whatever followed it as another one — a
//               header nobody asked to send, on an authenticated request,
//               and curl reports success.
//   \\         becomes a single backslash.
//   \<other>   an UNKNOWN escape drops the backslash and keeps the letter,
//               so the value that arrives is not the value that was stored.
//   \ at end   a backslash against the closing quote makes that quote
//               literal, so the field swallows the rest of the line.
//   "          closes the field, and the remainder is read as options.
//   LF CR      end the line, so what follows is another option.
//   NUL        makes curl stop reading the config THERE. Everything below is
//               silently dropped — in api_call that is the Authorization
//               header, or the request body, gone without a word.
//
// Refused rather than escaped, deliberately. An encoder would be a second
// implementation of the rules above, and they have corners (an unknown escape
// swallows its backslash; a trailing backslash eats the closing quote) that a
// second implementation gets to be wrong about — the same second-definition
// hazard this module has been bitten by before. No provider credential seen
// so far has carried a backslash or a NUL, a credential that did could not
// travel through this format without an encoder anyway, and a refused session
// is recoverable: the user is asked to sign in again.
function safe_header_value(v) {
	return one_line(v) && index(v, '"') < 0 &&
		index(v, '\\') < 0 && index(v, chr(0)) < 0;
}

function bounded_int(v, min, max) {
	let n;
	let t = type(v);
	if (t == 'int') {
		n = v;
	} else if (t == 'double') {
		n = int(v);
	} else if (t == 'string') {
		if (!one_line(v) || !match(v, /^-?[0-9]+$/))
			return null;
		n = int(v);
	} else {
		return null;
	}
	if (n < min || n > max)
		return null;
	return n;
}

// Interface name: 1-15 chars, alnum/underscore.
function validate_interface(name) {
	if (!one_line(name) || length(name) < 1 || length(name) > 15)
		return null;
	return match(name, /^[A-Za-z0-9_]+$/) ? name : null;
}

// A kernel network device name as the kernel or netifd gives it (an uplink:
// eth1, ds-wan, pppoe-wan, eth0.2), or null. Narrower than the kernel allows:
// no '/', ':', '@', whitespace or control characters, not '.' or '..', at
// most 15 bytes, and not starting with '-' (it is passed to commands).
function validate_device(name) {
	if (!one_line(name) || length(name) < 1 || length(name) > 15 || name == '.' || name == '..')
		return null;
	return match(name, /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) ? name : null;
}

// WireGuard key: 44 chars, base64 with '=' padding (char-by-char, no regex).
function validate_wg_key(k) {
	// substr(), not k[i]: ucode strings are not indexable as arrays, and the
	// subscript form throws a reference error on any real 44-char key.
	if (type(k) != 'string' || length(k) != 44 || substr(k, 43, 1) != '=')
		return null;
	for (let i = 0; i < 43; i++)
		if (index(BASE64_ALPHABET, substr(k, i, 1)) < 0)
			return null;
	return k;
}

// Hostname: 1-253 chars of the usual DNS-safe set.
function validate_hostname(h) {
	if (!one_line(h) || length(h) < 1 || length(h) > 253)
		return null;
	return match(h, /^[A-Za-z0-9._:-]+$/) ? h : null;
}

// UDP/TCP port number.
function validate_port(p) {
	return bounded_int(p, 1, 65535);
}

// Hop mode: the shape of a hop-mode id. Which ids exist is the instance's
// provider's to say (capabilities.hop_modes); burrow.instance checks that.
function validate_hop_mode(m) {
	return (one_line(m) && match(m, /^[a-z][a-z0-9_]{0,31}$/)) ? m : null;
}

// DNS variant: 'off' (keep the system resolver) or a variant id the
// provider declares (capabilities.dns), checked by burrow.instance.
function validate_dns_mode(m) {
	if (m == 'off')
		return m;
	return (one_line(m) && match(m, /^[a-z][a-z0-9_]{0,31}$/)) ? m : null;
}

// Provider id: the shape of `option provider` (contract §2).
function validate_provider_id(p) {
	return (one_line(p) && match(p, /^[a-z][a-z0-9]{1,15}$/)) ? p : null;
}

// An account id: the provider's id and a number (`wireguard1`).
function validate_account_id(id) {
	return (one_line(id) && match(id, /^[a-z][a-z0-9]{1,15}[0-9]{1,5}$/)) ? id : null;
}

// ── Lists, and whose they are ──────────────────────────────────────────
//
// A server list, its refresh lock and its fetch status — and a provider
// context's secret store and locks (burrow.ctx) — belong either to a provider
// or to one account. `key` is a provider id (a string), or
// { kind: 'provider'|'account', id } (an account key may also carry its
// `provider`). Their files are named by list_stem(): a provider's id, as
// they always were, or 'acct_' and an account's id. A provider id never
// contains '_', so the two kinds never share a name, even where the ids are
// the same text: provider `wireguard1` and account `wireguard1`.
function list_stem(key) {
	if (type(key) == 'object') {
		if (key.kind == 'account') {
			let id = validate_account_id(key.id);
			return id ? 'acct_' + id : null;
		}
		return (key.kind == 'provider') ? validate_provider_id(key.id) : null;
	}
	return validate_provider_id(key);
}

// The list a command-line argument names: `account:<id>`, `provider:<id>`
// or a bare provider id. Null for anything else; nothing is guessed from
// the shape of an id.
function parse_list_arg(arg) {
	arg = '' + (arg || '');
	if (substr(arg, 0, 8) == 'account:') {
		let id = validate_account_id(substr(arg, 8));
		return id ? { kind: 'account', id: id } : null;
	}
	if (substr(arg, 0, 9) == 'provider:')
		arg = substr(arg, 9);
	return validate_provider_id(arg);
}

// IPv6 handling for an instance: 'block' (prohibit IPv6 on the steered
// networks), 'auto' (route it through the tunnel when the gateway forwards
// IPv6, prohibit it when it does not) or 'off' (do not touch IPv6 at all).
function validate_ipv6_mode(m) {
	return (m == 'block' || m == 'auto' || m == 'off') ? m : null;
}

// Rotation mode: 'interval' or 'time'.
function validate_rotation_mode(m) {
	return (m == 'interval' || m == 'time') ? m : null;
}

function validate_interval(v) {
	return bounded_int(v, MIN_ROTATION_INTERVAL, MAX_ROTATION_INTERVAL);
}

// "HH:MM" 24-hour local time.
function validate_time(s) {
	return (one_line(s) && match(s, /^([01][0-9]|2[0-3]):[0-5][0-9]$/)) ? s : null;
}

// Two-letter country code, normalized to lowercase.
function validate_country_code(c) {
	if (!one_line(c) || !match(c, /^[A-Za-z]{2}$/))
		return null;
	return lc(c);
}

// Location slug like "nl-amsterdam".
function validate_location_code(c) {
	if (!one_line(c) || !match(c, /^[A-Za-z0-9-]+$/))
		return null;
	return lc(c);
}

// Instance name: 1-32 chars, alnum/underscore.
function validate_instance(n) {
	if (!one_line(n) || length(n) < 1 || length(n) > 32)
		return null;
	return match(n, /^[A-Za-z0-9_]+$/) ? n : null;
}

// The interface an instance OWNS, from the raw `interface` option: the name
// every stamped routing/firewall object is tagged with, and the name netifd
// knows the tunnel by. A value validate_interface refuses is not an error the
// user is stopped on — the option is simply not honoured and the instance
// falls back to the default name — so the raw option and the owned name are
// not the same string, and anything that reasons about ownership has to ask
// for the second.
//
// This is the ONLY place that conversion lives. load_settings() below reads
// the option through it, and so does the uci-defaults migration, which asks
// burrow-instance-owners rather than reimplementing the rule: the migration decides
// what is an orphan by this name, and a second copy of the rule would be one
// edit to validate_interface away from calling a live instance's objects
// orphaned — starting with its IPv6 prohibit, which is a leak.
//
// The default is pv_<instance>, for every instance alike: the name the
// instance was created with (burrow.apply create_instance). A name too long
// for one owns no interface (null), and an operation on it is refused.
function instance_interface(raw, instance) {
	let n = validate_instance(instance);
	let dflt = n ? validate_interface(INTERFACE_PREFIX + n) : null;
	let want = (raw == null || raw == '') ? dflt : raw;
	return validate_interface(want) || dflt;
}

// Routing table name; empty stays empty.
function validate_routing_table(t) {
	if (t == null || t == '')
		return '';
	if (!one_line(t))
		return null;
	return match(t, /^[A-Za-z0-9_]+$/) ? t : null;
}

// `path` in one spelling: repeated slashes, a trailing slash and `.`
// components gone. Null for a path with a `..` component (its meaning
// depends on what the components are, which a spelling cannot tell) or no
// string.
function norm_path(path) {
	if (type(path) != 'string')
		return null;
	let parts = [];
	for (let c in split(path, '/')) {
		if (c == '..')
			return null;
		if (c != '' && c != '.')
			push(parts, c);
	}
	let abs = substr(path, 0, 1) == '/';
	return (abs ? '/' : '') + join('/', parts);
}

// Absolute directory path from a safe alphabet, in one spelling (norm_path);
// empty stays empty. Null for anything else, a `..` component included.
function validate_dir(d) {
	if (d == null || d == '')
		return '';
	if (type(d) != 'string' || substr(d, 0, 1) != '/')
		return null;
	for (let i = 0; i < length(d); i++)
		if (index(DIR_ALPHABET, substr(d, i, 1)) < 0)
			return null;
	return norm_path(d);
}

// ── IP literals ──────────────────────────────────────────────────────────

// An IPv4 or IPv6 literal as 16-bit words — two for IPv4, eight for IPv6 —
// so one prefix comparison serves both families: { v6, words }, or null for
// anything that is not a plain address (a hostname, a CIDR, an IPv6 zone).
// Used to decide which netifd route covers a tunnel endpoint, so a lenient
// parse would be a wrong routing answer rather than a cosmetic one.
function ip4_words(a) {
	let m = match(a, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m)
		return null;
	let o = [ int(m[1]), int(m[2]), int(m[3]), int(m[4]) ];
	for (let x in o)
		if (x > 255)
			return null;
	return [ o[0] * 256 + o[1], o[2] * 256 + o[3] ];
}

function ip_words(addr) {
	if (type(addr) != 'string' || !one_line(addr))
		return null;
	if (index(addr, ':') < 0) {
		let w = ip4_words(addr);
		return w ? { v6: false, words: w } : null;
	}
	let halves = split(addr, '::');
	if (length(halves) > 2)
		return null;
	let groups = function(s) {
		if (s == '')
			return [];
		let out = [];
		let parts = split(s, ':');
		for (let i = 0; i < length(parts); i++) {
			let p = parts[i];
			// An IPv4 tail (::ffff:192.0.2.1) is two groups.
			if (i == length(parts) - 1 && index(p, '.') >= 0) {
				let w = ip4_words(p);
				if (!w)
					return null;
				push(out, ...w);
				continue;
			}
			if (!match(p, /^[0-9A-Fa-f]{1,4}$/))
				return null;
			push(out, hex(p));
		}
		return out;
	};
	let head = groups(halves[0]);
	let tail = (length(halves) == 2) ? groups(halves[1]) : [];
	if (head == null || tail == null)
		return null;
	let n = length(head) + length(tail);
	if (length(halves) == 1 ? n != 8 : n > 7)
		return null;
	let words = [ ...head ];
	for (let i = n; i < 8; i++)
		push(words, 0);
	push(words, ...tail);
	return { v6: true, words: words };
}

// Whether `addr` (ip_words) lies inside `net`/`mask` (ip_words + prefix
// length). Different families never match.
function ip_in_prefix(addr, net, mask) {
	if (!addr || !net || addr.v6 != net.v6)
		return false;
	let bits = int(mask);
	if (bits < 0 || bits > length(addr.words) * 16)
		return false;
	for (let i = 0; i < length(addr.words) && bits > 0; i++) {
		let take = (bits >= 16) ? 16 : bits;
		let keep = (0xffff << (16 - take)) & 0xffff;
		if ((addr.words[i] & keep) != (net.words[i] & keep))
			return false;
		bits -= take;
	}
	return true;
}

// ── IPv6 stamp ───────────────────────────────────────────────────────────

// True when the server currently written on `iface` forwards IPv6 in the
// instance's hop mode. apply stamps that answer on the interface as
// burrow_ipv6 ('1' or '0', from Server.ipv6 and the hop mode's ipv6 flag) so
// the routing layer can read it back without the server list.
//
// Anything but exactly '1' reads as "no IPv6": an interface written by an
// older version carries no stamp, and guessing the other way would point a
// v6 default route at a gateway that silently drops it — a black hole, which
// is worse than no IPv6 at all.
function iface_ipv6_capable(uci, iface) {
	let raw = uci.get('network', iface, 'burrow_ipv6');
	return (type(raw) == 'string' && raw == '1');
}

// Whether the "only gateways that forward IPv6" requirement actually applies
// to this instance's server selection.
//
// The option is only meaningful under ipv6_mode 'auto': that is the one mode
// where the flag changes what happens to a client's traffic, so narrowing the
// fleet in 'block'/'off' would cost servers and buy nothing. And it is only
// satisfiable in a hop mode that can carry IPv6 at all: the provider says so
// per mode (capabilities.hop_modes[].ipv6), and burrow.instance copies that
// into s.mode_ipv6. In a mode that cannot, the requirement could only ever
// yield an empty candidate list. Settings that were not fitted to a provider
// carry no answer (null) and are not narrowed by it.
//
// It also has to be routing IPv6 at all. 'auto' hands clients IPv6 only
// through the per-network policy rules that steered routing creates, so with
// auto_routing, with no steered network, or with no routing table to steer
// into, the mode is inert whatever gateway is picked. Requiring IPv6 there
// could only refuse an otherwise usable VPN over an option that changes
// nothing — the same bad trade the ipv6_mode guard above avoids. The three
// conditions mirror burrow.routing steering_configured(), read off the
// settings so this stays pure and the selection layer needs no uci cursor.
//
// The raw option stays in UCI whatever any of this says, so flipping hop mode
// or routing out and back does not silently forget what the user asked for;
// this function is the single place that decides whether it bites.
function require_ipv6_active(s) {
	if (!s || !s.require_ipv6)
		return false;
	if (s.ipv6_mode != 'auto' || s.mode_ipv6 === false)
		return false;
	if (s.auto_routing)
		return false;
	return length(s.source_networks || []) > 0 &&
		s.routing_table != null && s.routing_table != '';
}

// Why this instance's IPv6 requirement could not be met, as recorded on the
// managed interface by the apply/rotation paths, or null.
//
// It has to be persisted rather than recomputed because the distinction is
// only knowable at the moment of the refusal: afterwards there is no peer to
// inspect, and telling "the selected locations hold no IPv6 gateway" apart
// from "the IPv6 gateways here could not be reached" would mean re-reading the
// 7.5 MB server cache on a path the UI polls every five seconds.
//
// The distinction matters because the advice differs and the wrong advice is
// worse than none: the first case wants wider locations, while the second
// wants another attempt — the gateways do forward IPv6, they were merely
// unreachable, so widening the locations or dropping the requirement would
// undo a setting that was never the problem.
const IPV6_UNMET_CAUSES = [ 'no_gateway', 'unreachable', 'pinned' ];

function iface_ipv6_unmet(uci, iface) {
	let raw = uci.get('network', iface, 'burrow_ipv6_unmet');
	if (raw == null)
		return null;
	let v = '' + raw;
	for (let c in IPV6_UNMET_CAUSES)
		if (v == c)
			return v;
	// An unknown value is treated as "no idea why", which still lets the UI
	// say the requirement is the reason without inventing a cause.
	return null;
}

// ── Settings ─────────────────────────────────────────────────────────────

// All `config instance` section names, in the order of the names. No name
// comes first: every instance is one the user created.
function list_instances(uci) {
	let out = [];
	uci.foreach('burrow', 'instance', function(s) {
		push(out, s['.name']);
	});
	return sort(out);
}

// The instance a command-line program acts on: the one it is given, or the
// only one there is. { name } or { error }, the error naming the instances
// that exist so the caller can pick one.
function cli_instance(uci, args) {
	let names = list_instances(uci);
	let have = length(names) ? 'instances: ' + join(', ', names) : 'no instance is configured';
	if (type(args) == 'array' && length(args) > 0) {
		let n = validate_instance(args[0]);
		if (n && index(names, n) >= 0)
			return { name: n };
		return { error: sprintf('no such instance: %s (%s)', args[0], have) };
	}
	if (length(names) == 1)
		return { name: names[0] };
	if (!length(names))
		return { error: 'no instance is configured; create one first (Add instance on the page, ' +
			'or ubus call burrow create_instance)' };
	return { error: 'several instances are configured; name one (' + have + ')' };
}

// The options every instance shares, from `config globals 'globals'` and from
// nowhere else; a config without that section gets the defaults.
function load_shared(uci) {
	let gs = function(opt, dflt) {
		let v = uci.get('burrow', 'globals', opt);
		return (v == null || v == '') ? dflt : v;
	};
	let refresh = bounded_int(gs('cache_refresh_interval', '21600'), MIN_CACHE_REFRESH, MAX_CACHE_REFRESH);
	return {
		cache_dir: gs('cache_dir', ''),
		cache_refresh_interval: (refresh == null) ? 21600 : refresh
	};
}

// Load and normalize the non-secret settings of instance `instance` from
// /etc/config/burrow; null when the name is not a valid one (there is no
// default instance). `uci` is a connected uci cursor. Numeric/bounded
// fields fall back to the documented defaults when missing or invalid. The
// shared options come along from load_shared().
// An account id an option names, when it is one.
function account_of(uci, id) {
	return validate_account_id(id);
}

// The provider of account `id`: its section's `option provider`, or null when
// there is no such account.
function account_provider(uci, id) {
	if (!id || uci.get('burrow', id) != 'account')
		return null;
	return validate_provider_id(uci.get('burrow', id, 'provider'));
}

// Whether the exit is pinned (load_settings exit_mode): rotation and the
// watchdog stop. Settings without the mode (built by hand) go by the pin.
function exit_pinned(s) {
	if (!s)
		return false;
	if (s.exit_mode != null)
		return s.exit_mode == 'server';
	return s.fixed_server != null && s.fixed_server != '';
}

function load_settings(uci, instance) {
	let name = validate_instance(instance);
	if (!name)
		return null;
	let g = function(opt, dflt) {
		let v = uci.get('burrow', name, opt);
		return (v == null || v == '') ? dflt : v;
	};
	let bi = function(opt, dflt, min, max) {
		let v = bounded_int(g(opt, dflt), min, max);
		return (v == null) ? int(dflt) : v;
	};
	let shared = load_shared(uci);

	// `list source_network` — logical networks steered through this instance.
	let sn = uci.get('burrow', name, 'source_network');
	let source_networks = [];
	if (type(sn) == 'array') {
		for (let x in sn)
			if (validate_interface(x))
				push(source_networks, x);
	} else if (type(sn) == 'string' && validate_interface(sn)) {
		push(source_networks, sn);
	}

	// `list locations` — the instance's location set: countries ('ch') and/or
	// cities ('nl-amsterdam') that both the initial connect and the rotation
	// pick from. Empty = the legacy country_code/city_code selection. A city
	// code always carries its country prefix, so entries without a '-' are
	// only valid as country codes.
	let location_list = function(opt) {
		let raw = uci.get('burrow', name, opt);
		let out = [];
		let add = function(x) {
			let cc = validate_country_code(x);
			if (cc) {
				push(out, cc);
				return;
			}
			let loc = validate_location_code(x);
			if (loc && index(loc, '-') > 0)
				push(out, loc);
		};
		if (type(raw) == 'array') {
			for (let x in raw)
				add(x);
		} else if (type(raw) == 'string') {
			add(raw);
		}
		return out;
	};
	let locations = location_list('locations');

	// `list entry_locations` — where a hop mode whose entry the core selects
	// (capabilities.hop_modes[].entry 'select') may enter: the same location
	// codes as `locations`. Empty = any server that carries the mode.
	let entry_locations = location_list('entry_locations');
	// How the exit (in a one-hop mode: the server) is chosen, `option
	// exit_mode`: 'locations' (a server of `locations`, rotating) or
	// 'server' (the pin, `fixed_server`; rotation and the watchdog stop).
	// Named and valued like entry_mode, its counterpart. Only the mode's own
	// value is in effect, so `fixed_server` here is the pin of the 'server'
	// mode and '' otherwise; the stored one stays for a switch back. A
	// configuration from before the option means what it meant then: a pin
	// is 'server', anything else 'locations'.
	let stored_pin = g('fixed_server', '');
	let exit_mode = (index([ 'locations', 'server' ], g('exit_mode', '')) >= 0) ? g('exit_mode', '')
		: ((stored_pin != '') ? 'server' : 'locations');

	let settings = {
		name: name,
		// The instance's account (`option account`), the provider that
		// account is of, and the target of an unfinished change of account.
		// An instance without an account is not runnable. `option provider`
		// on an instance is no longer read: what is left of one from before
		// accounts is reported (legacy_provider), never used.
		account: account_of(uci, g('account', '')),
		account_pending: validate_account_id(g('account_pending', '')),
		provider: account_provider(uci, account_of(uci, g('account', ''))),
		legacy_provider: validate_provider_id(g('provider', '')),
		source_networks: source_networks,
		locations: locations,
		entry_locations: entry_locations,
		enabled: g('enabled', '0') == '1',
		interface: instance_interface(g('interface', null), name),
		// Through the validator, not raw. This value is written into
		// /etc/iproute2/rt_tables one line at a time (ensure_rt_table), so a
		// multiline one is a second table entry there, under an id nothing
		// allocated and a name nothing will clean up. A refused value reads
		// as "no custom table", which is the same thing an absent option
		// means: the instance is then not set up for steering and the page
		// says so, rather than the backend quietly writing a poisoned file.
		routing_table: validate_routing_table(g('routing_table', '')) || '',
		// The user's MTU for the interface; null = automatic
		// (burrow.routing automatic_mtu), as is a value out of the valid
		// Ethernet/IPv6 range.
		mtu: (function() {
			let v = int(g('mtu', '0'));
			return (v >= 1280 && v <= 1500) ? v : null;
		})(),
		// Null when unset: the provider's first hop mode applies
		// (burrow.instance), as do mode_entry and mode_ipv6.
		hop_mode: validate_hop_mode(g('hop_mode', '')),
		mode_entry: null,
		mode_ipv6: null,
		// What carries the packets to the server (burrow.transport): 'udp'
		// unless the option says otherwise. Whether the provider offers it is
		// for the provider's capabilities to say (burrow.instance fit). A
		// value that is no transport's name is kept as something that is
		// offered nowhere, never read as 'udp'.
		transport: (function() {
			let t = g('transport', 'udp');
			return (type(t) == 'string') ? substr(replace(t, /[[:cntrl:]]/g, '?'), 0, 64) : sprintf('%J', t);
		})(),
		country_code: g('country_code', ''),
		city_code: g('city_code', ''),
		exit_mode: exit_mode,
		fixed_server: (exit_mode == 'server') ? stored_pin : '',
		// The pinned entry server of a hop mode whose entry the core selects
		// (burrow.apply pinned_entry); '' for none. Unlike fixed_server it
		// does not stop rotation: the exit rotates, the entry stays.
		entry_fixed_server: g('entry_fixed_server', ''),
		// How that entry is chosen (`option entry_mode`): 'auto' (near the
		// router), 'locations' (entry_locations) or 'server' (the pin). Only
		// the mode's own value is in effect; the others stay stored for a
		// switch back. A configuration from before the option means what it
		// meant then: a pin is 'server', entry locations are 'locations',
		// nothing is 'auto'.
		entry_mode: (function() {
			let m = g('entry_mode', '');
			if (index([ 'auto', 'locations', 'server' ], m) >= 0)
				return m;
			if (g('entry_fixed_server', '') != '')
				return 'server';
			return length(entry_locations) ? 'locations' : 'auto';
		})(),
		rotation_enabled: g('rotation_enabled', '0') == '1',
		rotation_mode: validate_rotation_mode(g('rotation_mode', 'interval')) || 'interval',
		rotation_interval: bi('rotation_interval', '360', MIN_ROTATION_INTERVAL, MAX_ROTATION_INTERVAL),
		rotation_time: validate_time(g('rotation_time', '04:30')) || '04:30',
		// Optional watchdog: auto-reconnect (rotate away) when the tunnel stays
		// unhealthy. Off by default; never fires with a pinned fixed_server.
		watchdog: g('watchdog', '0') == '1',
		verify_timeout: bi('verify_timeout', '8', MIN_VERIFY_TIMEOUT, MAX_VERIFY_TIMEOUT),
		max_retries: bi('max_retries', '10', 1, 50),
		// Automatic traffic routing (zone + default route via the tunnel). Off
		// unless the instance's section turns it on (the page's routing
		// choice writes it), so a setup with its own scheme keeps it.
		auto_routing: g('auto_routing', '0') == '1',
		killswitch: g('killswitch', '0') == '1',
		// IPv6 handling: 'block' (default), 'auto' or 'off'. The boolean
		// block_ipv6 this replaced is converted once by the uci-defaults
		// migration and then gone, so there is a single source of truth.
		ipv6_mode: validate_ipv6_mode(g('ipv6_mode', 'block')) || 'block',
		// Narrow server selection to servers that forward IPv6 (Server.ipv6).
		// Stored raw; require_ipv6_active() decides whether it applies.
		require_ipv6: g('require_ipv6', '0') == '1',
		// DNS override: 'off' keeps the system/WAN resolver; a variant id the
		// provider declares pushes that variant's resolvers while the tunnel
		// is up.
		vpn_dns: validate_dns_mode(g('vpn_dns', '')) || 'off',
		cache_dir: shared.cache_dir,
		cache_refresh_interval: shared.cache_refresh_interval,
	};
	// A process tunnel runs only with its kill switch on and IPv6 blocked,
	// whatever the configuration says (burrow.tunnel force_profile).
	return require('burrow.tunnel').force_profile(uci, settings);
}

// Absolute path of one provider's server-list cache file. Every provider
// has its own (contract §15): instances of different providers run side by
// side, and one provider's refresh must never replace another's list. The
// provider is `provider` when given, else the settings' own; with neither
// there is no list to name, and the answer is null. Callers reach for this
// on paths where the settings may not have been loaded (an unknown instance,
// a failed load), so a missing object must not throw.
//
// `provider` is a list key (list_stem): a provider id, or an account key.
function cache_file_path(settings, provider) {
	let stem = list_stem(provider || (settings ? (settings.list_key || settings.provider) : null));
	if (!stem)
		return null;
	let dir = validate_dir(settings ? settings.cache_dir : '');
	if (!dir)
		dir = DEFAULT_CACHE_DIR;
	return (dir == '/' ? '' : dir) + '/burrow_servers_' + stem + '.json';
}

// The refresh progress the UI polls, per list (a list key). burrow.ctx
// writes the provider's ctx.progress() into the same file. Null for a key
// that names no list.
function fetch_status_path(key) {
	let stem = list_stem(key);
	return stem ? PRIVATE_DIR + '/burrow_' + stem + '_fetch_status.json' : null;
}

// The single-writer lock of one list's refresh (a list key), held by the
// refreshing process for the whole refresh (owner-aware).
function cache_lock_path(key) {
	let stem = list_stem(key);
	return stem ? RUN_DIR + '/burrow_' + stem + '_cache.lock' : null;
}

// Held by whichever refresh is downloading and publishing a list: one at a
// time on the router (burrow.cache fetch_and_build).
const REFRESH_SLOT = RUN_DIR + '/burrow_refresh_slot.lock';
// How long a refresh waits for the slot before it gives up.
const REFRESH_SLOT_WAIT_S = 600;

// ── Logging ──────────────────────────────────────────────────────────────

// UTC ISO-8601 timestamp for cache/state files.
function iso_ts(ts) {
	let t = gmtime(ts != null ? ts : time());
	return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',
		t.year, t.mon, t.mday, t.hour, t.min, t.sec);
}

// Redact anything looking like a token/key before it reaches syslog.
function redact(str) {
	return replace('' + str, /[0-9a-fA-F]{64}/g, '<redacted-token>');
}

// Where the log goes: standard error, or the handle log_to() opened. A
// line that is only information goes to standard output (procd hands it to
// the system log at info level, standard error at error level), or to the
// handle log_to() opened for it.
let log_fh = null, info_fh = null;

// Write one finished line of information (prefixed, redacted, newline
// included).
function info_write(line) {
	if (info_fh) {
		info_fh.write(line);
		info_fh.flush();
	} else {
		print(line);
	}
}

// Write one finished log line (prefixed, redacted, newline included).
function log_write(line) {
	if (log_fh) {
		log_fh.write(line);
		log_fh.flush();
	} else {
		warn(line);
	}
}

function log(msg) {
	log_write('burrow: ' + redact('' + msg) + '\n');
}

// From here on, send the log to `path`, opened for appending, or nowhere
// when it cannot be opened. Returns whether `path` was opened.
//
// For a uloop.task child (burrow-service), first thing in it. Before
// upstream 38f21be (the ucode of OpenWrt 24.10 and 25.12) such a child
// starts with descriptor 2 closed, so the first file it opens becomes its
// standard error and every later warn() lands in that file: a state file, a
// server list, a ubus socket. Since that commit its standard error is
// /dev/null and the lines are lost. The open here takes descriptor 2 where it
// is free, so standard error is no other file's, and the log reaches `path`
// through the handle on every ucode.
//
// `info_path`, when given, takes the lines of information the same way.
function log_to(path, info_path) {
	let fh = open(path, 'a');
	log_fh = fh || open('/dev/null', 'a');
	if (info_path)
		info_fh = open(info_path, 'a') || log_fh;
	return fh != null;
}

// ── Stopping ─────────────────────────────────────────────────────────────
// A stop asked of this process: burrow-service on SIGTERM, and each of its
// job children, which it hands the signal on to. From then on a wait for a
// lock gives up instead of waiting, and no request to a provider starts
// (burrow.ctx), so whatever is in progress ends on its ordinary failure
// path: what it took it gives back, and nothing is cut off between a write
// and its commit.
let stopping = false;

function request_stop() {
	stopping = true;
}

function stop_requested() {
	return stopping;
}

// For a process that goes on after a stop was taken back (the suite).
function clear_stop() {
	stopping = false;
}

// ── The private directory ────────────────────────────────────────────────
// The directory of this package's private files in the run directory
// (PRIVATE_DIR): the lock files, the bounded commands' output and their guards' pipes, the
// recovery's state. The run directory is /tmp on a router, where any user
// (the engine's is one) can make a name: in this one only its owner can.
// Root makes it before anything of the package runs (the init scripts,
// the daemon as it starts, rpcd's plugin as it loads, the publisher before
// it sets procd), so no engine can be first at its name. Its other files:
// the rotation state, the park records, the fetch and apply statuses, the
// marks of reloads owed, and the server lists unless cache_dir names
// another directory.

// The effective uid of this process, or null.
function self_uid() {
	let m = match(readfile('/proc/self/status') || '', /(^|\n)Uid:[ \t]+[0-9]+[ \t]+([0-9]+)/);
	return m ? int(m[2]) : null;
}

// ── who may own what root keeps things under ─────────────────────────────
// A directory root keeps something under (the run directory, its ancestors,
// /) must not be one an unprivileged identity of this router can rename or
// replace a name in. Its owner can, whatever its mode says. Root is one such
// owner; a uid no identity has is another: community images often leave the
// root filesystem (an overlay's upper directory) to the uid of whoever built
// the image or packed a backup, an uid with no account on the router.

function etc_path(name) {
	return (getenv('BURROW_TEST_ROOT') || '') + '/etc/' + name;
}
function proc_dir() {
	return getenv('BURROW_PROC_ROOT') || '/proc';
}

// Where the C library asks nscd about accounts that /etc/passwd lacks (musl
// does, when this socket is there).
function nscd_path() {
	return (getenv('BURROW_TEST_ROOT') || '') + '/var/run/nscd/socket';
}

// A number past every uid: what larger numbers are read as here.
const NUM_CAP = 1 << 40;

// The uid field of a passwd line as musl reads it (atou): decimal digits,
// none read as 0, wrapping at 2^32; null for a field musl skips the line
// for (anything but digits).
function passwd_uid(f) {
	if (!match(f, /^[0-9]*$/))
		return null;
	let x = 0;
	for (let i = 0; i < length(f); i++)
		x = (x * 10 + ord(f, i) - 48) % 4294967296;
	return x;
}

// A field of /etc/subuid as shadow reads it (strtoul with base 0, the whole
// field): leading blanks, then decimal, 0x hexadecimal or 0 octal. A number
// (very large ones read as NUM_CAP), null when shadow refuses the field
// (so the line grants nothing), or 'negative' for a sign strtoul wraps.
function subuid_num(f) {
	if (match(f, /^[ \t\n\v\f\r]*-/))
		return 'negative';
	let m = match(f, /^[ \t\n\v\f\r]*\+?(0[xX][0-9A-Fa-f]+|0[0-7]*|[1-9][0-9]*)$/);
	if (!m)
		return null;
	let t = m[1], base = 10, at = 0;
	if (length(t) > 2 && (substr(t, 0, 2) == '0x' || substr(t, 0, 2) == '0X')) {
		base = 16;
		at = 2;
	} else if (length(t) > 1 && substr(t, 0, 1) == '0') {
		base = 8;
		at = 1;
	}
	let x = 0;
	for (let i = at; i < length(t); i++) {
		let c = lc(substr(t, i, 1));
		x = x * base + ((c >= 'a') ? ord(c) - 87 : ord(c) - 48);
		if (x > NUM_CAP)
			return NUM_CAP;
	}
	return x;
}

// What /proc/<name>/uid_map of a process says about uid `uid`: { who } when
// it is in a user namespace whose map covers it (whoever is that
// namespace's root acts as it on its files), { unknown } when the map is
// there and cannot be read, null otherwise. The initial namespace's map
// (0 0 4294967295), which every process outside a container has, covers
// every uid and says nothing. Nor does the map of a process in our own
// user namespace (burrow run in a container): read from inside, its second
// column counts the parent namespace's uids, not ours.
function ns_holder(name, uid) {
	let own = readlink(proc_dir() + '/self/ns/user');
	if (own != null && readlink(proc_dir() + '/' + name + '/ns/user') === own)
		return null;
	let raw = readfile(proc_dir() + '/' + name + '/uid_map');
	if (raw == null)
		return null;
	let lines = filter(split(raw, '\n'), (l) => trim(l) != '');
	let rows = [];
	for (let l in lines) {
		let m = match(trim(l), /^([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)$/);
		if (!m)
			return { unknown: 'the user namespace of process ' + name + ' cannot be read' };
		push(rows, [ int(m[1]), int(m[2]), int(m[3]) ]);
	}
	if (length(rows) == 1 && rows[0][0] == 0 && rows[0][1] == 0 && rows[0][2] == 4294967295)
		return null;
	for (let r in rows)
		if (uid >= r[1] && uid < r[1] + r[2])
			return { who: 'the user namespace of process ' + name + ' (its uid map)' };
	return null;
}

// How /proc is listed; the tests replace `list`.
const uid_scan = { list: lsdir };

// How many times the processes are listed and read again when one listed
// went away before it was read (a process that keeps forking and letting
// its parent exit is always somewhere else): no answer then.
const UID_SCANS = 4;

// One pass over the processes: { who }, { unknown }, { moved } when one
// listed was gone when read, or null.
function proc_holder(uid) {
	let names = uid_scan.list(proc_dir());
	if (names == null)
		return { unknown: proc_dir() + ' cannot be listed' };
	let moved = false;
	for (let name in names) {
		if (!match(name, /^[0-9]+$/))
			continue;
		let st = readfile(proc_dir() + '/' + name + '/status');
		if (st == null) {
			if (lstat(proc_dir() + '/' + name) == null) {
				moved = true;
				continue;
			}
			return { unknown: 'the uids of process ' + name + ' cannot be read' };
		}
		// At the start of a line: a process's name is printed as it is, and
		// may itself read "Uid:".
		let m = match(st, /(^|\n)Uid:[ \t]*([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)/);
		if (!m)
			return { unknown: 'the uids of process ' + name + ' cannot be read' };
		for (let i = 2; i <= 5; i++)
			if (int(m[i]) == uid)
				return { who: 'process ' + name };
		let ns = ns_holder(name, uid);
		if (ns != null)
			return ns;
	}
	return moved ? { moved: true } : null;
}

// Who on this router can act as uid `uid`: { who } naming the first found
// (an account of /etc/passwd with that uid, an account whose subordinate
// uids in /etc/subuid cover it, a process running with it as its real,
// effective, saved or filesystem uid, a user namespace whose map covers it),
// { unknown } saying what could not be read to its end (nobody is never
// assumed; an nscd that may know more accounts is such a case), or null
// when nobody can. The numbers are read as the programs that grant the
// identity read them: passwd as musl does, subuid as shadow does.
function uid_holder(uid) {
	let pw = readfile(etc_path('passwd'));
	if (pw == null)
		return { unknown: etc_path('passwd') + ' cannot be read' };
	for (let line in split(pw, '\n')) {
		let f = split(line, ':');
		if (length(f) > 2 && passwd_uid(f[2]) === uid)
			return { who: 'the account ' + f[0] };
	}
	if (lstat(nscd_path()) != null)
		return { unknown: 'an nscd answers for accounts (' + nscd_path() + '), and whom it knows cannot be read' };
	let sub = readfile(etc_path('subuid'));
	if (sub == null && lstat(etc_path('subuid')) != null)
		return { unknown: etc_path('subuid') + ' cannot be read' };
	for (let line in split(sub || '', '\n')) {
		let f = split(trim(line), ':');
		if (length(f) != 3)
			continue;
		let a = subuid_num(f[1]), n = subuid_num(f[2]);
		if (a === 'negative' || n === 'negative')
			return { unknown: etc_path('subuid') + ' has a negative number, which shadow wraps' };
		if (a != null && n != null && uid >= a && uid < a + n)
			return { who: 'the subordinate uids of ' + f[0] + ' (' + etc_path('subuid') + ')', plural: true };
	}
	for (let i = 0; i < UID_SCANS; i++) {
		let r = proc_holder(uid);
		if (r == null || r.who != null || r.unknown != null)
			return r;
	}
	return { unknown: sprintf('processes went away between being listed and being read, %d times over', UID_SCANS) };
}

// The upper directory of the overlay mounted at /, or null.
function root_upper() {
	for (let line in split(readfile(proc_dir() + '/mounts') || '', '\n')) {
		let f = split(line, ' ');
		if (length(f) > 3 && f[1] == '/' && f[2] == 'overlay') {
			let m = match(f[3], /(^|,)upperdir=([^,]+)/);
			if (m)
				return m[2];
		}
	}
	return null;
}

// How to give directory `path` to root, as a reason's remedy.
function chown_remedy(path) {
	let r = 'give it to root: chown 0:0 ' + path;
	if (path == '/') {
		let up = root_upper();
		if (up != null)
			r += ' (/ is an overlay: that changes the owner of its upper directory ' + up + ')';
	}
	return r;
}

// Why directory `path` (`s`, its lstat) must not hold what root keeps under
// it, by its owner and mode, or null. Its owner is root (uid 0, or `root`,
// the uid root runs as here), or a uid nobody on the router can act as
// (uid_holder) that is not `forbid` (the engine user's, when given); others
// and its group may write to it only when it is sticky. Each refusal says
// how to remedy it.
function owner_why(path, s, root, forbid) {
	if ((s.mode & 0o022) && !(s.mode & 0o1000))
		return sprintf('%s is writable by %s (mode %o): take that away (chmod go-w %s), or, if others are meant ' +
			'to write to it as to /tmp, make it sticky (chmod +t %s)', path, (s.mode & 0o002) ? 'others' : 'its group',
			s.mode & 0o7777, path, path);
	if (s.uid == 0 || s.uid == root)
		return null;
	let pre = sprintf('%s is not owned by root but by uid %d', path, s.uid);
	if (forbid != null && s.uid == forbid)
		return pre + ', the engine user\'s: ' + chown_remedy(path);
	let h = uid_holder(s.uid);
	if (h == null)
		return null;
	if (h.who != null)
		return pre + ', which ' + h.who + (h.plural ? ' have' : ' has') +
			', and whoever acts as it can replace what is under it: ' +
			chown_remedy(path);
	return pre + ', and whether anyone can act as it cannot be told (' + h.unknown + '): ' + chown_remedy(path);
}

// PRIVATE_DIR, made when missing and checked before every use: a directory
// (not a symlink) of this process's user (root on a router), mode 0700,
// under a run directory that is not a symlink and that no one else can
// rename it out of (owner_why: root's, or a uid nobody here has; theirs to
// write only when sticky). { dir } or { why }.
// One made or replaced by anyone else is refused, never taken over.
function private_dir() {
	let me = self_uid();
	if (me == null)
		return { why: 'this process\'s user cannot be read' };
	// A missing run directory is made (a relocated one: /tmp is always
	// there on a router), as the records of a reload owed always did.
	if (lstat(RUN_DIR) == null)
		mkdir(RUN_DIR, 0o755);
	let p = lstat(RUN_DIR);
	if (p == null || p.type != 'directory')
		return { why: RUN_DIR + ' is not a directory' };
	let ow = owner_why(RUN_DIR, p, me);
	if (ow != null)
		return { why: ow };
	if (lstat(PRIVATE_DIR) == null)
		mkdir(PRIVATE_DIR, 0o700);
	let s = lstat(PRIVATE_DIR);
	if (s == null)
		return { why: PRIVATE_DIR + ' could not be created' };
	if (s.type == 'link' || s.type == 'symlink')
		return { why: PRIVATE_DIR + ' is a symlink' };
	if (s.type != 'directory')
		return { why: PRIVATE_DIR + ' is not a directory' };
	if (s.uid != me)
		return { why: PRIVATE_DIR + ' is not this process\'s user\'s' };
	if ((s.mode & 0o7777) != 0o700)
		return { why: sprintf('%s is %o, not 0700', PRIVATE_DIR, s.mode & 0o7777) };
	return { dir: PRIVATE_DIR };
}

// The private directory's problem last said, in this process: said once
// per cause, and again once it has been used meanwhile (private_used).
//
// In a job child of the daemon (private_quiet) nothing is said: every job
// is a process of its own, which would say it at every tick. The child
// keeps what it found instead (private_found: the problem, '' when the
// directory was used, null when neither), its job's answer carries it, and
// the daemon says it, once per cause (private_heard).
let private_said = null, private_hush = false, private_seen = null;
function private_why(why) {
	if (why != null) {
		private_seen = why;
		if (!private_hush && why !== private_said)
			log('the private directory cannot be used (no lock is taken, no bounded command runs, nothing is recovered, ' +
				'no probe is recorded): ' + why);
	}
	private_said = why;
	return why;
}
function private_used() {
	private_said = null;
	private_seen = '';
}
function private_quiet() {
	private_hush = true;
	private_seen = null;
}
function private_found() {
	return private_seen;
}
// In the daemon: what a job found (private_found), said once per cause,
// whether or not this process was quiet itself.
function private_heard(found) {
	if (type(found) != 'string')
		return;
	if (found == '') {
		private_said = null;
		return;
	}
	let hush = private_hush;
	private_hush = false;
	private_why(found);
	private_hush = hush;
}

// In the daemon, at every tick: the private directory's problem, said
// once per cause, and again after it was usable in between. Its children
// (private_quiet) say nothing of it: one line however many there are. The
// problem, or null.
function private_check() {
	let d = private_dir();
	if (d.why != null)
		return private_why(d.why);
	private_used();
	return null;
}

// File `name` of the private directory: { path }, or { why } (said once).
function private_path(name) {
	let d = private_dir();
	if (d.why != null)
		return { why: private_why(d.why) };
	private_used();
	return { path: d.dir + '/' + name };
}

// ── Filesystem helpers ───────────────────────────────────────────────────

// Whether `path` names something in the private directory, at any depth and
// however it is spelled (norm_path): a cache_dir of `<run dir>/burrow/` or
// `<run dir>/burrow/.` is the private directory too. A path with a `..`
// component counts as in it: it cannot be told apart.
function in_private(path) {
	if (type(path) != 'string')
		return false;
	let n = norm_path(path), p = norm_path(PRIVATE_DIR);
	if (n == null || index(n, p + '/') == 0)
		return true;
	// Spelled otherwise, but reaching it: a symlink to the private directory,
	// or a path through a symlinked parent. Decided by where the file's
	// directory resolves to, when it does (realpath); lexically otherwise.
	// Only while the private directory's name is a directory itself: anything
	// else there (a symlink to somewhere else included) is refused as the
	// private directory, and does not make where it points private.
	let pl = lstat(p);
	if (pl == null || pl.type != 'directory')
		return false;
	let d = realpath(replace(n, /\/[^\/]*$/, '') || '/');
	let r = realpath(p);
	return d != null && r != null && (d == r || index(d, r + '/') == 0);
}

// Why the directory of `path` may not be used now: for a path in the private
// directory, its problem while private_dir() refuses it (said once); null
// for any other (a cache_dir of the owner's: theirs to keep) and while the
// private directory is usable.
function dir_refusal(path) {
	if (!in_private(path))
		return null;
	let d = private_dir();
	if (d.why != null)
		return private_why(d.why);
	private_used();
	return null;
}

// Whether the directory of `path` may be used (dir_refusal). A reader then
// answers as if the file were not there, a writer writes nothing.
function dir_usable(path) {
	return dir_refusal(path) == null;
}


// Close `fh`, a file just created at `path` and written with fh.write(), and
// say whether all `size` bytes landed in it. The writes are buffered, so a
// byte count proves nothing on its own: a full tmpfs or a file-size limit
// only shows when the buffer goes out. Neither flush() nor close() can be
// asked about that on every ucode OpenWrt ships: before upstream afe4be6
// (the 24.10 release) flush() answers null when it succeeded and true when
// it failed, and close() answers true either way. The size of the file once
// it is closed says the same on all of them.
function write_landed(fh, path, size) {
	fh.close();
	let st = stat(path);
	return st != null && st.size === size;
}

// Write via a unique temp file + rename so readers never see a partial file.
//
// The previous file is replaced only by a complete new one: the bytes the
// write took and what landed on disk (write_landed) are both checked before
// the rename; on any failure the temp file goes and the previous file stays
// exactly as it was. `perm` (optional) is the mode the file is created with,
// so a root-only file is never readable by anyone else, not even for the
// moment before a chmod.
function atomic_write(path, data, perm) {
	if (type(path) != 'string' || !dir_usable(path))
		return false;
	let fh = null;
	let tmp = null;
	let n = 0;
	while (n < 1000) {
		tmp = path + '.tmp.' + time() + '.' + n;
		fh = (perm != null) ? open(tmp, 'wx', perm) : open(tmp, 'wx'); // exclusive create; retry on collision
		if (fh)
			break;
		n++;
	}
	if (!fh)
		return false;

	let written = fh.write(data);
	if (!write_landed(fh, tmp, length(data)) || written !== length(data)) {
		unlink(tmp);
		return false;
	}
	if (!rename(tmp, path)) {
		unlink(tmp);
		return false;
	}
	return true;
}

// Whether `path` is the regular file of this process's user with one
// link: what an earlier version of this package made, and nobody else.
function own_plain(path) {
	let s = lstat(path);
	let me = self_uid();
	return s != null && me != null && s.type == 'file' && s.uid === me && s.nlink === 1;
}

// The open open_own makes, in an object of its own so a test can put an
// opener in front of it and replay a file replaced in between.
const opener = { open: open };

// The file at `path`, opened for reading, only when it is a regular file of
// this process's user with one link, as the open file itself says: open
// first, then the opened file is looked at (/proc/self/fd), so what is read
// is what was checked. The open is read-write, which never waits on a pipe
// and never makes a file; lstat before it keeps a symlink from being
// followed, and the opened file must be the one lstat saw. Null for
// anything else (a pipe, a symlink, another user's file, a second link,
// none), or when the private directory cannot be used (dir_usable).
function open_own(path) {
	if (type(path) != 'string' || !dir_usable(path))
		return null;
	let me = self_uid();
	let l = lstat(path);
	if (me == null || l == null || l.type != 'file' || l.uid !== me || l.nlink !== 1)
		return null;
	let fh = opener.open(path, 'r+e');
	if (!fh)
		return null;
	let s = stat('/proc/self/fd/' + fh.fileno());
	if (s == null || s.type != 'file' || s.uid !== me || s.nlink !== 1 || s.inode !== l.inode ||
	    s.dev.major !== l.dev.major || s.dev.minor !== l.dev.minor) {
		fh.close();
		return null;
	}
	return fh;
}

// The content of `path` when open_own takes it, or null.
function read_own(path) {
	let fh = open_own(path);
	if (!fh)
		return null;
	let raw = fh.read('all');
	fh.close();
	return raw;
}

// The files 0.2.0 kept at the run directory's top that this version keeps
// in the private directory (the rotation states, the park records, the
// fetch and apply statuses, and the server lists when `lists`: cache_dir is
// the default), removed: they are not read (all of it is rebuilt: at worst
// one rotation interval or one fetch starts again) and would only take
// tmpfs. Each only when it is that version's own file (own_plain): anything
// else at those names is left and never opened. The records of a reload
// owed are taken over by their readers instead (burrow.routing). The
// daemon calls this as it starts, after an upgrade's drain has ended every
// process of the old version. The number removed.
function drop_old_run_files(lists) {
	let n = 0;
	for (let f in (lsdir(RUN_DIR) || [])) {
		let old = match(f, /^burrow_(rotate_state_.+|uplink_.+|.+_fetch_status|apply_status)\.json$/) ||
			(lists && match(f, /^burrow_servers_.+\.json$/));
		if (old && own_plain(RUN_DIR + '/' + f) && unlink(RUN_DIR + '/' + f))
			n++;
	}
	return n;
}


// "<pid> <start time>" of a process, or null when it does not exist: a pid
// alone is reused, the pair names one process (burrow-service's stop walks
// its jobs' processes by it).
function process_identity(pid) {
	let raw = readfile('/proc/' + pid + '/stat');
	if (!raw)
		return null;
	// The command name is in parentheses and may contain anything, spaces
	// and parentheses included: the fields are counted after the last ')'.
	let i = rindex(raw, ')');
	if (i < 0)
		return null;
	let f = split(trim(substr(raw, i + 1)), ' ');
	let own = (pid == 'self') ? split(trim(raw), ' ')[0] : '' + pid;
	return (length(f) > 19 && match(own, /^[0-9]+$/)) ? own + ' ' + f[19] : null;
}

// Whether process `pid`, known by its identity `id` (process_identity), is
// still running: not gone, not a zombie, and not another process that took
// its pid over (a pid alone is reused; its start time differs).
function process_running(pid, id) {
	let st = readfile('/proc/' + pid + '/stat');
	if (!st)
		return false;
	let i = rindex(st, ')');
	if (i < 0 || substr(trim(substr(st, i + 1)), 0, 1) == 'Z')
		return false;
	return process_identity(pid) === id;
}

// This process, by its identity.
function lock_owner() {
	return process_identity('self');
}

// The owner of a reservation that outlives the call that made it (an
// address the allocator set aside, a provider's request in flight): the boot
// it was made in, its process and that process's start time. The boot id
// makes sure a reboot never lets a stale owner look alive because its pid
// and start time happen to recur. `proc_io` reads the kernel's view, in one
// object so a test can replace each part; burrow.alloc passes its own.
const proc_io = {
	boot_id: function() {
		let b = readfile('/proc/sys/kernel/random/boot_id');
		return b ? trim(b) : null;
	},
	// The start time of process `pid` (field 22 of /proc/<pid>/stat), or
	// null when there is no such process.
	starttime: function(pid) {
		let raw = readfile('/proc/' + pid + '/stat');
		if (!raw)
			return null;
		// The command name is in parentheses and may hold spaces: the fields
		// are counted after its closing one, where field 3 is the first.
		let rest = substr(raw, rindex(raw, ')') + 2);
		let f = split(rest, ' ');
		return (length(f) > 19 && match(f[19], /^[0-9]+$/)) ? int(f[19]) : null;
	},
	self: function() {
		let raw = readfile('/proc/self/stat');
		let pid = raw ? int(split(raw, ' ')[0]) : null;
		return { pid: pid, starttime: pid ? this.starttime(pid) : null };
	}
};

// This process as an owner: { boot_id, pid, starttime }.
function owner_self(io) {
	io = io || proc_io;
	let me = io.self();
	return { boot_id: io.boot_id(), pid: me.pid, starttime: me.starttime };
}

// Whether `owner` (owner_self) still runs: the same boot, and its pid held by
// the process that started at the recorded time.
function owner_alive(owner, io) {
	io = io || proc_io;
	if (type(owner) != 'object' || type(owner.pid) != 'int')
		return false;
	let boot = io.boot_id();
	// Without a boot id nothing can be told apart: the owner counts as
	// alive, and whoever asks keeps the reservation rather than hand out
	// what it holds twice.
	if (boot == null)
		return true;
	if (owner.boot_id != boot)
		return false;
	let st = io.starttime(owner.pid);
	return st != null && st === owner.starttime;
}

// ── Locks ────────────────────────────────────────────────────────────────
// Every lock is a flock(2) on a file of its own, opened for as long as the
// lock is held: the kernel lets it go when its holder ends, however it ends
// (SIGKILL included), so there is nothing to tell a dead holder from a live
// one, nothing to take over and nothing to age out. The file stays where it
// is: removing one somebody holds a lock on would let the next taker lock a
// new file, and two would hold "the" lock. What a file holds is ignored.
//
// The file is opened close-on-exec, so a command run while a lock is held
// does not hold it too. A forked child (a uloop task) shares the open file,
// and with it the lock, until it closes its copy: drop_inherited_locks(),
// first thing in a child.
//
// Tokens are the lock's name, as before (<run dir>/burrow_<what>.lock); the
// flock is taken on the file of the name's last part plus FLOCK_SUFFIX in
// the private directory (lock_file), where no other user can make a name: a
// pipe there would hold every taker in its open, a file another user holds
// under flock would hold the lock for good. No lock is taken while the
// private directory cannot be used. A process holds a lock once: a second
// take of one this process holds fails, as one held by another does.
//
// The lock's old places in the run directory are what the earlier versions
// held: its own name (0.1.x, legacy_held) and <name>.flk (0.2.0,
// legacy_flk). Each is looked at only when lstat finds the regular file of
// this process's user (root on a router) with one link that the version
// made; another user cannot make one, and anything else there (a pipe, a
// symlink, another user's file, a second link) holds nothing and is never
// opened. Both can go once no version that wrote them can still be running
// when this one starts: until then an upgrade's operation of the old
// version, already running when the files were replaced, holds its lock
// there until the postinst's drain has ended it.
const FLOCK_SUFFIX = '.flk';
// The age after which 0.1.x took a plain lock of its own for abandoned when
// its caller named none (legacy_held).
const LEGACY_PLAIN_MAX_AGE = 600;
// Each lock held, by token: { fh, old } (old: 0.2.0's file, held too).
let held_locks = {};

// The file of lock `path` in the private directory, or null (said once)
// when the private directory cannot be used.
function lock_file(path) {
	let d = private_dir();
	if (d.why != null) {
		private_why(d.why);
		return null;
	}
	private_used();
	return d.dir + '/' + replace(path, /^.*\//, '') + FLOCK_SUFFIX;
}

// For upgrades from 0.1.x, whose operations may still be running when this
// version starts. 0.1.x held a lock by the file of its name, and no flock.
// An owned lock wrote "<pid> <start time>" in it: while that names a
// process that still runs (not a zombie, not another process on a reused
// pid), the lock is busy. A plain lock wrote the time: given the lock's
// `max_age` (plain locks only), it is busy until the file is older than
// that, by its modification time, as 0.1.x itself judged it. The file is
// only read: never written, removed or taken over. One that names a process
// that is gone, an aged one, one with anything else in it, one that cannot
// be read, anything but 0.1.x's own file (own_plain), or none holds
// nothing.
function legacy_held(path, max_age) {
	if (!own_plain(path))
		return false;
	// Exactly one record, as 0.1.x wrote it: the line and its line break,
	// nothing before or after (one_line; some ucode versions match ^ and $ at
	// every line of a string). Anything else holds nothing.
	let raw = readfile(path, 128);
	if (type(raw) != 'string' || length(raw) >= 128)
		return false;
	let line = (substr(raw, -1) == '\n') ? substr(raw, 0, -1) : raw;
	if (!one_line(line))
		return false;
	let m = match(line, /^([0-9]+) ([0-9]+)$/);
	if (m)
		return process_running(m[1], m[0]);
	if (max_age == null || !match(line, /^[0-9]+$/))
		return false;
	let st = stat(path);
	return st != null && (!st.mtime || time() - st.mtime <= max_age);
}

// For upgrades from 0.2.0, which held a lock by flock on <name>.flk in the
// run directory: that file, when it is 0.2.0's own (own_plain), taken as
// well: its open file, held; false when another process holds it (busy);
// null when there is none to take. Never the private directory's own file.
function legacy_flk(path, mine) {
	let old = path + FLOCK_SUFFIX;
	if (old == mine || !own_plain(old))
		return null;
	let fh = open(old, 're');
	if (!fh)
		return null;
	if (!fh.lock('xn')) {
		fh.close();
		return false;
	}
	return fh;
}

function lock_take(path, wait, max_age) {
	if (!path || held_locks[path])
		return null;
	let f = lock_file(path);
	if (f == null || legacy_held(path, max_age))
		return null;
	let fh = open(f, 'ae', 0o600);
	if (!fh)
		return null;
	if (!fh.lock(wait ? 'x' : 'xn')) {
		fh.close();
		return null;
	}
	let old = legacy_flk(path, f);
	if (old === false) {
		fh.lock('u');
		fh.close();
		return null;
	}
	held_locks[path] = { fh: fh, old: old };
	return path;
}

function lock_give(token) {
	let h = token ? held_locks[token] : null;
	if (!h)
		return;
	delete held_locks[token];
	for (let fh in [ h.old, h.fh ])
		if (fh) {
			fh.lock('u');
			fh.close();
		}
}

// The locks this process holds, as paths.
function held_lock_paths() {
	return keys(held_locks);
}

// In a forked child: close the copies of the parent's lock files without
// unlocking them, which would let the parent's locks go. The child holds
// none of them after this, and the parent still holds each. The child is
// the daemon's (burrow-service run_task, its only caller), which says the
// private directory's problem itself at its tick (private_check): the
// child is quiet about it (private_quiet), whatever it takes.
function drop_inherited_locks() {
	for (let p, h in held_locks)
		for (let fh in [ h.old, h.fh ])
			if (fh)
				fh.close();
	held_locks = {};
	private_quiet();
}

// Why no lock can be taken at all now: the private directory's problem, or
// null. A taker that could not have its lock asks this before it waits for
// a holder: there is none to wait for, and its answer names the reason.
function lock_refused() {
	return private_dir().why;
}

// Whether `path` is locked by anyone, this process included: a check that
// takes the lock and lets it go at once, never waiting. `max_age` is that of
// a plain lock (legacy_held), none for an owned one. Busy too while the
// private directory cannot be used: the lock cannot be taken then.
function lock_busy(path, max_age) {
	if (held_locks[path])
		return true;
	let f = lock_file(path);
	if (f == null || legacy_held(path, max_age))
		return true;
	let fh = open(f, 'ae', 0o600);
	if (!fh)
		return false;
	let free = fh.lock('xn');
	if (free) {
		let old = legacy_flk(path, f);
		if (old === false)
			free = false;
		else if (old) {
			old.lock('u');
			old.close();
		}
		fh.lock('u');
	}
	fh.close();
	return !free;
}

// Take `path` now, or null when it is held. The lock itself never outlives
// its holder, whatever its age. `max_age` (default LEGACY_PLAIN_MAX_AGE)
// counts only for a 0.1.x plain lock file at the lock's name: one younger
// than that makes the lock busy (legacy_held), and the caller retries as it
// would against any holder. Old and new code are not meant to run together:
// an upgrade's postinst stops and drains every process of the old version
// first. Until then, from the moment the files were replaced, a 0.1.x
// operation already running and one of this version can overlap, since
// 0.1.x does not see these locks; one of 0.2.0 cannot (legacy_flk).
function acquire_lock(path, max_age) {
	return lock_take(path, false, max_age || LEGACY_PLAIN_MAX_AGE);
}

function release_lock(token) {
	lock_give(token);
}

// The same lock, for one held across a whole operation: the names stay so
// their callers read as they did.
function acquire_owned_lock(path) {
	return lock_take(path, false);
}

function release_owned_lock(token) {
	lock_give(token);
}

// Run fn() with the locks `tokens` (a token, or a list of them in the order
// they were taken) held, and let them go, last taken first, on every way out
// of it: a return, or an exception, raised again once they are let go. A
// lock left held by an exception would stay held for as long as the process
// lives, which for rpcd or the daemon is until it is restarted. Returns what
// fn returned.
function holding(tokens, fn) {
	let list = reverse((type(tokens) == 'array') ? tokens : [ tokens ]);
	let res;
	try {
		res = fn();
	} catch (e) {
		for (let t in list)
			lock_give(t);
		die((type(e) == 'object') ? e.message : e);
	}
	for (let t in list)
		lock_give(t);
	return res;
}

// ── Process helpers ──────────────────────────────────────────────────────

// Single-quote a string for /bin/sh.
function sh_quote(s) {
	return "'" + replace('' + s, /'/g, "'\\''") + "'";
}

// popen() over an argv list with every argument shell-quoted.
function open_cmd(argv, mode) {
	let cmd = join(' ', map(argv, sh_quote));
	return popen(cmd, mode || 'r');
}

// Run an argv list to completion. Returns { code, stdout }; code is -1 when
// the process could not start.
function run(argv) {
	let proc = open_cmd(argv, 'r');
	if (!proc)
		return { code: -1, stdout: '' };
	let out = proc.read('all') || '';
	let code = proc.close();
	return { code: code, stdout: out };
}

// run(), with the command's standard error discarded: for a read whose
// failure is expected and answered by the caller (a table not there yet),
// so that the command's complaint does not reach the boot log.
function run_quiet(argv) {
	let proc = popen(join(' ', map(argv, sh_quote)) + ' 2>/dev/null', 'r');
	if (!proc)
		return { code: -1, stdout: '' };
	let out = proc.read('all') || '';
	let code = proc.close();
	return { code: code, stdout: out };
}

// run(), with the command's standard error in `stdout` as well, for a command
// whose complaints the caller decides about rather than the terminal.
function run_merged(argv) {
	let proc = popen(join(' ', map(argv, sh_quote)) + ' 2>&1', 'r');
	if (!proc)
		return { code: -1, stdout: '' };
	let out = proc.read('all') || '';
	let code = proc.close();
	return { code: code, stdout: out };
}

// ── Commands under a deadline ────────────────────────────────────────────
// An operation that promises to end by a given time (a rotation, rollback
// included) sets that deadline here, and the commands that can block on its
// path run against it: bounded() kills one at the deadline (ucode's
// system() with a timeout sends it SIGKILL and answers -9) and that counts as
// the step failing. system() does not capture output, so it serves the
// commands whose output nobody reads (ifup, ifdown, a reload, a pause); the
// ubus reads stay on run(), bounded by ubus's own -t (ubus_timeout). Once
// the deadline has passed, nothing more that can block is started
// (expired()): bounded() answers killed without running, and the reads that
// ask it are skipped.
//
// What the bound does not cover:
//   * local netlink reads through `ip` and `wg show` are not bounded, but for
//     the WAN's MTU (burrow.routing ask_ip); they do not wait on the network
//     or on netifd;
//   * a killed command's own children are not: SIGKILL reaches the direct
//     child only, so what it started (the ubus call behind ifup, say) may
//     still finish after the operation has moved on. netifd brings
//     interfaces up asynchronously in any case: the instance lock serializes
//     burrow's own decisions, not netifd's work.

// The clock deadlines are read from; a test runs it at its own pace.
let mono_source = null;
const clock = {
	now: function() { return time(); },
	// Seconds on the monotonic clock, for elapsed time: a correction of the
	// wall clock (NTP, or a router without a battery-backed clock setting
	// its time after boot) neither shortens nor refunds it. ucode's
	// clock(true) is CLOCK_MONOTONIC on every supported release; the
	// kernel's uptime stands in should it answer nothing. One source for the
	// whole process, chosen at the first reading, so no budget mixes two;
	// never the wall clock. Null when the source chosen cannot be read, or
	// there is none: the caller then measures nothing (see burrow.ctx).
	mono: function() {
		if (mono_source == null)
			mono_source = (this.read_monotonic() != null) ? 'clock'
				: ((this.read_uptime() != null) ? 'uptime' : 'none');
		if (mono_source == 'clock') {
			let c = this.read_monotonic();
			return c ? c[0] + c[1] / 1e9 : null;
		}
		return (mono_source == 'uptime') ? this.read_uptime() : null;
	},
	read_monotonic: function() { return global.clock(true); },
	read_uptime: function() {
		let up = readfile('/proc/uptime');
		let m = up ? match(up, /^([0-9]+(\.[0-9]+)?) /) : null;
		return m ? +m[1] : null;
	},
	// Forget the source chosen (the suite, to choose again).
	reset_mono: function() { mono_source = null; }
};
// How a bounded command is run (argv, timeout in ms → exit code, -9 when
// killed). A test stands in for it to run commands on its clock.
const exec = {
	system: function(argv, ms) { return system(argv, ms); }
};
let deadline = null;

// Run `fn` with `at` (a clock time) as the deadline of every bounded command
// in it; an earlier deadline already in force stays in force.
function with_deadline(at, fn) {
	let prev = deadline;
	if (prev == null || at < prev)
		deadline = at;
	let r = null;
	try {
		r = fn();
	} catch (e) {
		deadline = prev;
		die((type(e) == 'object') ? e.message : e);
	}
	deadline = prev;
	return r;
}

// Seconds left until the deadline, or null when none is set.
function time_left() {
	return (deadline == null) ? null : deadline - clock.now();
}

// The deadline in force (a clock time), or null.
function deadline_at() {
	return deadline;
}

// Whether a deadline is set and has passed: nothing more that can block may
// start.
function expired() {
	let left = time_left();
	return left != null && left <= 0;
}

// Run `argv` (output discarded), killed at the deadline when one is set.
// { code, killed }: killed when the deadline ended it or had already passed.
// Without a deadline it runs as the caller always ran it: through `runner`
// when given (a module's own reference to run, looked up at call time).
function bounded(argv, runner) {
	let left = time_left();
	if (left == null)
		return { code: (runner || run)(argv).code, killed: false };
	if (left <= 0)
		return { code: -1, killed: true };
	let code = exec.system(argv, left * 1000);
	return { code: code, killed: code == -9 };
}

function self_pid() {
	let f = open('/proc/self/stat', 'r');
	let line = f ? f.read('line') : null;
	if (f)
		f.close();
	let m = line ? match(line, /^([0-9]+) /) : null;
	return m ? m[1] : '0';
}

// The bounded commands' names: burrow_out_<pid>_<n>, `n` counted per
// process from 1. A process starts its count with its pid's files cleared:
// any there are of a gone process that had the same pid.
let out_seq = 0, out_pid = null;
function out_name(dir) {
	let me = self_pid();
	if (me !== out_pid) {
		out_pid = me;
		out_seq = 0;
		for (let f in (lsdir(dir) || []))
			if (index(f, 'burrow_out_' + me + '_') == 0)
				unlink(dir + '/' + f);
	}
	return sprintf('%s/burrow_out_%s_%d', dir, me, ++out_seq);
}

// The files of the bounded commands (the output and its guard's pipe) of
// callers that are gone, removed: a caller killed while its command ran
// leaves them. Those of callers that run are theirs, but for the pipe
// names this process has already used: none of its commands runs while it
// is here, so one there is late (a shell killed while its mkfifo ran,
// which made the name after shell_bounded had removed it).
function sweep_out(dir) {
	let me = self_pid();
	for (let f in (lsdir(dir) || [])) {
		let m = match(f, /^burrow_out_([0-9]+)_([0-9]+)(\.fifo)?$/);
		if (m && ((m[1] == me && m[3] != null && out_pid === me && int(m[2]) <= out_seq) ||
				(m[1] != me && !stat('/proc/' + m[1]))))
			unlink(dir + '/' + f);
	}
}

// What runs before a bounded command: a guard of its own bound. ucode's
// timed wait (system) ends when any child of the caller ends, and the
// command is then waited for without a bound; the guard does not depend on
// it. The shell makes the pipe (never one that is already there: without
// it the command does not run, code 125), opens it for reading and
// writing, which does not wait, and removes its name; the command keeps
// that descriptor (3). The guard reopens the pipe for reading through its
// own descriptor, which does not wait either, and lets the inherited one
// go: once the command has ended nothing writes to the pipe, and the guard
// sees it at once. Otherwise, after `%d` whole seconds, or as soon as the
// caller is gone, it kills the command. Whole seconds: the system's sleep
// and read take no fractions. Nothing it does waits on anyone else, so a
// shell killed at any point leaves no guard behind.
const GUARD = 'umask 077; ' +
	'mkfifo %s 2>/dev/null || exit 125; exec 3<>%s; rm -f %s; ' +
	'( exec 4</proc/self/fd/3 3>&-; n=0; ' +
		'while [ $n -lt %d ]; do read -t 1 x <&4; read -t 0 x <&4 && exit 0; n=$((n+1)); ' +
			'kill -0 $PPID 2>/dev/null || break; done; ' +
		'kill -9 $$ ) >/dev/null 2>&1 </dev/null & ';

// The exit code of a bounded command whose guard's pipe could not be made:
// the command did not run. So no command run bounded may answer 125 itself
// (none does: ping, curl, kill, logread, nft): it would read as not run.
const NO_PIPE = 125;

// Run shell command `cmd` for at most `ms` milliseconds and never past the
// deadline in force: { code, killed, ran, why? }. Not started at all when
// no time is left (ran false, code null), nor when its files cannot be had
// in the private directory (ran false, code null, `why`, said once in the
// log); exit code 125 is that (NO_PIPE), and no command run here may
// answer it. The command is to `exec` what it runs, so the process killed at
// the bound is the command itself, with no shell left behind it (a command
// that forks children of its own must not be run here). The bound holds
// whatever else the caller runs (GUARD): at `ms` as ucode times it, at the
// latest the next whole second after. `out`: the output file prepared for
// it (run_bounded), whose name it shares.
function shell_bounded(cmd, ms, out) {
	let left = time_left();
	if (left != null && (ms == null || left * 1000 < ms))
		ms = left * 1000;
	if (ms == null || ms < 1)
		return { code: null, killed: false, ran: false };
	let base = out;
	if (base == null) {
		let d = private_dir();
		if (d.why != null)
			return { code: null, killed: false, ran: false, why: private_why(d.why) };
		sweep_out(d.dir);
		base = out_name(d.dir);
	}
	let pipe = base + '.fifo';
	if (lstat(pipe) != null)
		return { code: null, killed: false, ran: false, why: private_why(pipe + ' is already there') };
	let q = sh_quote(pipe);
	let secs = int((ms + 999) / 1000);
	let code = exec.system(sprintf(GUARD, q, q, q, secs) + cmd, int(ms));
	// A shell killed between its mkfifo and its rm leaves the name: it is
	// removed here, nothing else uses it (one made later still, by a mkfifo
	// that outlived its shell: sweep_out, at the next command).
	unlink(pipe);
	if (code === NO_PIPE)
		return { code: null, killed: false, ran: false, why: private_why('the pipe ' + pipe + ' could not be made') };
	private_used();
	return { code: code, killed: code == -9, ran: true };
}

// Run `argv` for at most `ms` milliseconds and never past the deadline in
// force, its standard output captured, at most `most` bytes of it (none
// when `most` is 0 or null): { code, stdout, killed, ran, why? }. The
// output goes to a file of the private directory, made here (0600, never
// one that is already there) and removed after, so a command that does not
// end cannot hold the caller on a pipe; the file cannot grow past `most`
// (rounded up to 512 bytes: the shell's file size limit; a command that
// writes more is stopped there, by SIGXFSZ or a failed write); standard
// error and input are /dev/null. Not started when no time is left (ran
// false, code null, stdout ''), nor when its files cannot be had (the
// same, with `why`).
function run_bounded(argv, ms, most) {
	let q = join(' ', map(argv, sh_quote));
	if (type(most) != 'int' || most <= 0) {
		let r = shell_bounded('exec ' + q + ' >/dev/null 2>&1 </dev/null', ms);
		return { ...r, stdout: '' };
	}
	let left = time_left();
	if (ms == null || ms < 1 || (left != null && left <= 0))
		return { code: null, killed: false, ran: false, stdout: '' };
	let d = private_dir();
	if (d.why != null)
		return { code: null, killed: false, ran: false, why: private_why(d.why), stdout: '' };
	sweep_out(d.dir);
	let path = out_name(d.dir);
	let f = open(path, 'wx', 0o600);
	if (!f)
		return { code: null, killed: false, ran: false, why: private_why(path + ' could not be made (or is already there)'),
			stdout: '' };
	f.close();
	let r = shell_bounded(sprintf('ulimit -f %d; exec %s >%s 2>/dev/null </dev/null', int((most + 511) / 512), q,
		sh_quote(path)), ms, path);
	let out = '';
	if (r.ran) {
		let h = open(path, 'r');
		if (h) {
			out = h.read(most) || '';
			h.close();
		}
	}
	unlink(path);
	return { ...r, stdout: out };
}

// Wait `secs` seconds — or until the deadline, whichever comes first.
// `runner` as for bounded().
//
// Not at all once a stop is asked for; one under way is ended by
// burrow-service, which ends the sleep of each job it stops.
function pause(secs, runner) {
	if (stopping)
		return;
	let left = time_left();
	if (left != null && left < secs)
		secs = (left > 0) ? left : 0;
	if (secs > 0)
		bounded([ 'sleep', '' + secs ], runner);
}

// The -t for a ubus call: its usual bound, cut down to what the deadline
// leaves — at least one second while any time is left, so the call can
// still answer. Past the deadline a call is not to be made at all
// (expired()); what is returned then is only a placeholder for an argv that
// bounded() will not run.
function ubus_timeout(usual) {
	let left = time_left();
	if (left == null || left >= int(usual))
		return '' + usual;
	return '' + ((left > 1) ? left : 1);
}

// Run `ip` with the given arguments, reporting its absence once.
//
// `ip` is a declared dependency (see the Makefile), and on the router this was
// written for busybox has no ip applet, so /usr/bin/ip from iproute2 is the
// only one there is. A package can still be force-installed onto an image
// without it, or `ip` removed afterwards, and until this wrapper every call
// site turned "not installed" into an ordinary negative answer: no IPv6
// default route on the WAN, no WAN MTU, no pinned routes to mirror, no WAN
// default route to put back. Every one of those is a plausible answer, so five
// features degraded at once and nothing said why.
//
// 127 is the shell's "command not found" and popen runs the argv through a
// shell, so the number is defined by the thing actually producing it — unlike
// a timeout status, which no shell defines. Nothing BRANCHES on it either:
// callers get exactly the result they got before, and it only decides whether
// to speak. Once per process: a missing dependency is one fact, and repeating
// it per probe would bury the log the user has to read.
let ip_reported = false;
function run_ip(argv) {
	let full = [ 'ip' ];
	for (let a in argv)
		push(full, a);
	let r = run(full);
	if (r.code == 127 && !ip_reported) {
		ip_reported = true;
		log('`ip` is not installed, so IPv6 leak detection, the automatic MTU, ' +
			'pinned-route mirroring and WAN default-route recovery cannot ' +
			'run. Install ip-tiny or ip-full (this package depends on `ip`; ' +
			'busybox is usually built without the applet).');
	}
	return r;
}

// run_ip(), with ip's standard error discarded: for a call whose failure
// is expected and answered by the caller (a table the kernel never had),
// so that ip's complaint does not reach the boot log.
function run_ip_quiet(argv) {
	return run_quiet([ 'ip', ...argv ]);
}

// CommonJS export (ucode on OpenWrt 24.10 does not support ES `export`).
// ── Removal of the package ───────────────────────────────────────────────
//
// The prerm's `burrow-uplink --uninstall` sets this mark before it takes
// anything back, and it stays set: the package is going away. While it is
// there no operation of an instance starts (burrow.registration
// with_instance refuses once it has the lock, so work that was already
// inside finishes first: the removal waits for that lock), no rpc write is
// accepted (the rpc write wrapper refuses once it has RPC_WRITE_LOCK, which
// the removal waits for in the same way), and the uplink reconcile does
// nothing.
//
// The mark is kept with the package's state, not on tmpfs: a removal that
// failed leaves the package installed, and a reboot before the retry must
// not bring it back to life. A completed removal takes it with that
// directory (the postrm). Only an explicit start of the service lifts it
// (the init script; a reinstall's postinst starts the service too), which is
// the decision not to remove after all; the start at boot leaves it, and
// the service stays down.
const STATE_DIR = getenv('BURROW_STATE_DIR') || '/etc/burrow';
const UNINSTALL_MARK = STATE_DIR + '/uninstalling';
// Held by every rpc write for its whole run (rpcd answers one call at a
// time, so it is never contended between them), and by the removal.
const RPC_WRITE_LOCK = RUN_DIR + '/burrow_rpc_write.lock';

function uninstall_held() {
	return stat(UNINSTALL_MARK) != null;
}

// The mark names the process of the removal that set it (owner_self), so
// that a removal still running can be told from one that failed or that a
// reboot cut short (removal_running).
function hold_for_uninstall() {
	if (!stat(STATE_DIR))
		mkdir(STATE_DIR, 0700);
	return atomic_write(UNINSTALL_MARK, sprintf('%J\n', { at: time(), owner: owner_self() }));
}

function read_mark() {
	let raw = readfile(UNINSTALL_MARK);
	let m = null;
	try {
		m = raw ? json(raw) : null;
	} catch (e) {
		m = null;
	}
	return (type(m) == 'object') ? m : null;
}

// The removal's last step, once everything is taken back: the mark says
// the removal ended well, so that a publication after it (an interface
// event before the package manager deletes the hook, the removal's own
// event when the hotplug scripts ahead of the hook are slow) is the
// removal's again and loads nothing. Bool.
function end_removal() {
	let m = read_mark();
	if (m == null)
		return false;
	return atomic_write(UNINSTALL_MARK, sprintf('%J\n', { ...m, ended: time() }));
}

// Where the removal that set the mark is: null (no mark), 'ended' (its
// last step recorded that it went through), 'running' (its process, in
// this boot), or 'pending': it failed, or a reboot cut it short. A mark
// that cannot be read, or one of an older version (a bare time), is
// pending.
function removal_state() {
	if (!uninstall_held())
		return null;
	let m = read_mark();
	if (m != null && m.ended != null)
		return 'ended';
	return (m != null && owner_alive(m.owner)) ? 'running' : 'pending';
}

// Whether the removal that set the mark is still running.
function removal_running() {
	return removal_state() == 'running';
}

// ── Accounts on disk ─────────────────────────────────────────────────────
//
// An account's secret store is ACCOUNTS_DIR/<id>.json (burrow.ctx). While
// the account is being removed it has a hold, ACCOUNTS_DIR/<id>.hold; once
// removed, its id is in ACCOUNTS_DELETED, one "<id> <n>" line per account
// ever removed (n: the number it was given out with), and stays there: ids
// are never reused, and no process — however long it was stopped, whatever
// context it saved — writes for a removed account again (burrow.account).
const ACCOUNTS_DIR = STATE_DIR + '/accounts';
const ACCOUNTS_DELETED = ACCOUNTS_DIR + '/deleted';

function account_hold_path(id) {
	return ACCOUNTS_DIR + '/' + id + '.hold';
}

// The deleted-ids record: { ok: true, ids: { <id>: n } }, or { ok: false }
// when it is there but cannot be read or does not parse.
function deleted_accounts() {
	let st = stat(ACCOUNTS_DELETED);
	if (!st)
		return { ok: true, ids: {} };
	let raw = (st.type == 'file') ? readfile(ACCOUNTS_DELETED) : null;
	if (raw == null)
		return { ok: false };
	let ids = {};
	for (let line in split(raw, '\n')) {
		if (line == '')
			continue;
		let m = match(line, /^([a-z][a-z0-9]{1,15}[0-9]{1,5}) ([0-9]{1,5})$/);
		if (!m)
			return { ok: false };
		ids[m[1]] = int(m[2]);
	}
	return { ok: true, ids: ids };
}

// Held around every change of the accounts in the configuration and of the
// instances' references to them (burrow.account, apply create_instance):
// re-read, check, one commit. Never while a provider is called.
const ACCOUNTS_LOCK = RUN_DIR + '/burrow_accounts.lock';
let accounts_held = 0;

// Run fn() under ACCOUNTS_LOCK, waiting up to `wait_ms` (default 5 s, on
// the monotonic clock); fn's answer, or { ok: false, code: 'busy', error }.
function with_accounts_lock(fn, wait_ms) {
	let limit = (type(wait_ms) == 'int') ? wait_ms : 5000;
	let c0 = global.clock(true);
	let start = c0 ? c0[0] + c0[1] / 1e9 : time();
	let l = null;
	for (;;) {
		l = acquire_owned_lock(ACCOUNTS_LOCK);
		let c = global.clock(true);
		let now = c ? c[0] + c[1] / 1e9 : time();
		if (l || (now - start) * 1000 >= limit || stopping)
			break;
		sleep(100);
	}
	if (!l)
		return { ok: false, code: 'busy', error: 'the accounts are being changed by other work; try again' };
	let r, raised = null;
	accounts_held++;
	try {
		r = fn();
	} catch (e) {
		raised = e;
	}
	accounts_held--;
	release_owned_lock(l);
	if (raised)
		die(raised);
	return r;
}

// Whether this process holds ACCOUNTS_LOCK (with_accounts_lock): nothing
// may pause under it, every change of an account would wait behind that.
function accounts_lock_held() {
	return accounts_held > 0;
}

// The token a removal in progress gives its own sign-out (the second word of
// the hold), or null.
function account_hold_token(id) {
	let raw = readfile(account_hold_path(id));
	let m = raw ? match(raw, /^[0-9]+ ([0-9a-f]{16})\n?$/) : null;
	return m ? m[1] : null;
}

// The passes of sign-outs running in this process right now: token -> the
// account. A removal opens one just before its sign-out and closes it as
// soon as the sign-out returns, whatever happened (burrow.account remove).
// A context only lives in the process that made it, so a context saved from
// the sign-out finds its pass closed afterwards, here, whatever the hold on
// disk still says.
let open_passes = {};

function open_removal_pass(id, token) {
	open_passes[token] = id;
}

function close_removal_pass(token) {
	delete open_passes[token];
}

// Whether a write for account `id` may happen, with `pass` the token a
// removal gave its own sign-out (or null). Never for a removed account,
// whatever the caller holds. During a removal only with a pass that is still
// open in this process (the sign-out has not returned yet) and is the token
// the hold carries. Fails closed.
function account_write_allowed(id, pass) {
	if (!validate_account_id(id))
		return false;
	let d = deleted_accounts();
	if (!d.ok || d.ids[id] != null)
		return false;
	if (stat(account_hold_path(id)) == null)
		return true;
	if (pass == null || open_passes[pass] !== id)
		return false;
	let token = account_hold_token(id);
	return token != null && pass === token;
}

// Whether account `id` is being removed or was removed: nothing may be
// written for it any more. Fails closed: a record that cannot be read
// counts every account as removed.
function account_dead(id) {
	if (!validate_account_id(id))
		return true;
	if (stat(account_hold_path(id)) != null)
		return true;
	let d = deleted_accounts();
	return !d.ok || d.ids[id] != null;
}

// The device slots account `id` has given out: each instance that uses it,
// or is being moved to it, once — all but instance `except`. A caller that
// adds one checks this against the provider's device_limit under the
// accounts lock (with_accounts_lock), so two additions never both see a
// free slot.
function account_slots_used(uci, id, except) {
	let used = 0;
	for (let n in list_instances(uci))
		if (n != except && (uci.get('burrow', n, 'account') == id || uci.get('burrow', n, 'account_pending') == id))
			used++;
	return used;
}

// The accounts of provider `pid` that are not being removed, by id.
function provider_accounts(uci, pid) {
	let out = [];
	uci.foreach('burrow', 'account', function(s) {
		let id = validate_account_id(s['.name']);
		if (id && s.provider == pid && !account_dead(id))
			push(out, id);
	});
	return sort(out);
}

// The plan tier the core last read for account `id` (burrow.account
// tiers): { tier, at }, or null when none was read or it does not parse.
// Read locally: selection and the page never ask the provider for it.
function account_tier_path(id) {
	return ACCOUNTS_DIR + '/' + id + '.meta';
}

function account_tier(id) {
	if (!validate_account_id(id))
		return null;
	let raw = readfile(account_tier_path(id));
	let m = null;
	try {
		m = raw ? json(raw) : null;
	} catch (e) {
		return null;
	}
	if (type(m) != 'object' || type(m.tier) != 'int' || m.tier < 0 || m.tier > 99 || type(m.at) != 'int')
		return null;
	return { tier: m.tier, at: m.at };
}

// A tier is the answer of one sign-in. Each sign-in and each sign-out
// starts a new session generation of the account (a counter in
// <id>.session); a tier read under one generation is recorded only while it
// is still the current one, so an answer that arrives after a sign-out, or
// after the account signed in again (perhaps on another plan), is dropped.
// The generation, the tier and the check between them are under one lock.
function account_session_path(id) {
	return ACCOUNTS_DIR + '/' + id + '.session';
}

// The record is the bare counter ("N\n"), or, once a sign-in of a provider
// whose sessions carry an epoch of their own (`session_status`
// session_epoch: a device-code sign-in) began it, { gen, provider_epoch }:
// the provider's session the generation stands for, so that beginning it
// again for the same session changes nothing (new_account_session).
//
// Read and checked: { state: 'absent', gen: 0 } (no record: no session
// began yet), { state: 'valid', gen, provider_epoch }, or { state:
// 'unknown' } (there, but unreadable, unparsable or of another shape: the
// generation is not known, and never read as the first one).
function read_session(id) {
	const ABSENT = { state: 'absent', gen: 0, provider_epoch: null };
	const UNKNOWN = { state: 'unknown', gen: null, provider_epoch: null };
	if (!validate_account_id(id))
		return ABSENT;
	let path = account_session_path(id);
	if (lstat(path) == null)
		return ABSENT;
	let raw = read_own(path);
	if (raw == null)
		return UNKNOWN;
	let t = trim(raw);
	if (substr(t, 0, 1) == '{') {
		let v = null;
		try { v = json(t); } catch (e) { v = null; }
		if (type(v) != 'object' || type(v.gen) != 'int' || v.gen <= 0 ||
		    (v.provider_epoch != null && type(v.provider_epoch) != 'int'))
			return UNKNOWN;
		return { state: 'valid', gen: v.gen, provider_epoch: v.provider_epoch };
	}
	if (!one_line(t) || !match(t, /^[1-9][0-9]*$/))
		return UNKNOWN;
	return { state: 'valid', gen: int(t), provider_epoch: null };
}

// The generation an unknown record stands for to its callers: equal to no
// generation a record can hold (those are > 0, the absent one 0).
const SESSION_UNKNOWN = -1;

// Account `id`'s session generation: the record's, 0 when there is none,
// SESSION_UNKNOWN when it is unknown.
function account_session(id) {
	let r = read_session(id);
	return (r.state == 'unknown') ? SESSION_UNKNOWN : r.gen;
}

// The provider session (session_epoch) account `id`'s current generation
// stands for, or null when it stands for none (or is unknown).
function account_session_epoch(id) {
	return read_session(id).provider_epoch;
}

// The kernel's random generator, as an object of its own so that a test
// can stand in for it.
const entropy = {
	read: function(n) {
		return readfile('/dev/urandom', n);
	}
};

// `n` bytes (1..256) of the kernel's randomness, as a string; null when the
// count is not one or no randomness can be had. Never a weaker stand-in:
// math's generator is seeded from the clock alone, so two processes started
// in the same millisecond would draw alike.
function random_bytes(n) {
	if (type(n) != 'int' || n < 1 || n > 256)
		return null;
	let raw = entropy.read(n);
	return (type(raw) == 'string' && length(raw) == n) ? raw : null;
}

// A generation begun over a record that is unknown: one no caller can
// hold already. Whatever generation the record held before (the counter's
// last value, or an earlier fence) is not known, so it is not counted on:
// a random value at least 2^52 (fresh from /dev/urandom, 48 bits) stands
// apart from every counter and, but for a chance of one in 2^48, from
// every earlier fence. Null when no randomness can be had.
function session_fence() {
	let raw = random_bytes(6);
	if (raw == null)
		return null;
	let r = 0;
	for (let i = 0; i < 6; i++)
		r = r * 256 + ord(raw, i);
	return (1 << 52) + r;
}

function with_tier_lock(id, fn) {
	let path = RUN_DIR + '/burrow_tier_' + id + '.lock';
	let l = null;
	for (let i = 0; i < 50 && !l; i++) {
		l = acquire_lock(path, 30);
		if (!l && stopping)
			break;
		if (!l)
			sleep(100);
	}
	if (!l)
		return false;
	let r, raised = null;
	try {
		r = fn();
	} catch (e) {
		raised = e;
	}
	release_lock(l);
	if (raised)
		die(raised);
	return r;
}

// Record the tier read for account `id` under session generation `session`
// (account_session, taken before the read); nothing for an account that is
// being removed, nor once another session has begun.
//
// A record that is unknown matches no generation a reader holds. A reader
// that found it unknown too (SESSION_UNKNOWN) and still finds it so begins a
// fenced generation here (session_fence: equal to none an in-flight caller
// holds) and records the tier under it: the record is repaired, and the plan
// keeps being recorded without waiting for a sign-in or a sign-out.
function write_account_tier(id, tier, session) {
	if (type(tier) != 'int' || tier < 0 || tier > 99 || type(session) != 'int' || !account_write_allowed(id, null))
		return false;
	return with_tier_lock(id, function() {
		let cur = read_session(id);
		if (cur.state == 'unknown') {
			if (session != SESSION_UNKNOWN)
				return false;
			let gen = session_fence();
			if (gen == null || !atomic_write(account_session_path(id), sprintf('%d\n', gen), 0o600))
				return false;
			log(sprintf('the session record of account %s could not be read; a new generation is begun over it', id));
		} else if (cur.gen != session)
			return false;
		if (!stat(ACCOUNTS_DIR))
			mkdir(ACCOUNTS_DIR, 0o700);
		return atomic_write(account_tier_path(id), sprintf('%J', { tier: tier, at: time() }), 0o600);
	}) === true;
}

// Begin a new session generation of account `id` (a sign-in or a sign-out):
// the tier of the one before is forgotten, and a read still under way for it
// is no longer recorded. True when both are done.
//
// `provider_epoch` (an int), for a sign-in whose provider session has an
// epoch: the generation begins only when the current one does not already
// stand for that session (compare and set, under the tier lock), so a
// completion run again after a crash does not begin it twice.
//
// `expect_gen` (an int): and only while the current generation is still
// that one (a completion begins its session only on the generation it
// observed before it asked the provider; a sign-in or a sign-out since
// leaves it unchanged: false).
function new_account_session(id, provider_epoch, expect_gen) {
	if (!validate_account_id(id) || !account_write_allowed(id, null))
		return false;
	let epoch = (type(provider_epoch) == 'int') ? provider_epoch : null;
	return with_tier_lock(id, function() {
		if (!stat(ACCOUNTS_DIR))
			mkdir(ACCOUNTS_DIR, 0o700);
		let cur = read_session(id);
		let cur_gen = (cur.state == 'unknown') ? SESSION_UNKNOWN : cur.gen;
		if (epoch != null && cur.state == 'valid' && cur.provider_epoch === epoch)
			return true;
		if (type(expect_gen) == 'int' && cur_gen != expect_gen)
			return false;
		// Over an unknown record, a fence (session_fence), never the
		// counter's start again.
		let gen = (cur.state == 'unknown') ? session_fence() : cur.gen + 1;
		if (gen == null)
			return false;
		let next = (epoch != null) ? sprintf('%J\n', { gen: gen, provider_epoch: epoch }) : sprintf('%d\n', gen);
		if (!atomic_write(account_session_path(id), next, 0o600))
			return false;
		unlink(account_tier_path(id));
		return stat(account_tier_path(id)) == null;
	}) === true;
}

// Run `fn` under the tier lock while account `id`'s session is still the
// one a caller observed: generation `gen`, or one standing for provider
// session `epoch`. Its answer, 'superseded' otherwise (a sign-in or a
// sign-out since), or false when the lock cannot be had.
function with_account_session(id, gen, epoch, fn) {
	if (!validate_account_id(id))
		return false;
	return with_tier_lock(id, function() {
		let cur = read_session(id);
		let cur_gen = (cur.state == 'unknown') ? SESSION_UNKNOWN : cur.gen;
		if (cur_gen != gen && !(type(epoch) == 'int' && cur.state == 'valid' && cur.provider_epoch === epoch))
			return 'superseded';
		return fn();
	});
}

// Forget account `id`'s tier and session generation (the account is being
// deleted). True when neither is left.
function forget_account_tier(id) {
	if (!validate_account_id(id))
		return false;
	unlink(account_tier_path(id));
	unlink(account_session_path(id));
	return stat(account_tier_path(id)) == null && stat(account_session_path(id)) == null;
}

return {
	VERSION,
	RUN_DIR,
	INTERFACE_PREFIX, DEFAULT_KEEPALIVE,
	DEFAULT_CACHE_DIR, fetch_status_path, cache_lock_path, REFRESH_SLOT, REFRESH_SLOT_WAIT_S,
	validate_account_id, list_stem, parse_list_arg,
	APPLY_STATUS_FILE, APPLY_LOCK_FILE, APPLY_MAX_RUNTIME,
	CACHE_MAX_AGE, CACHE_SCHEMA_VERSION,
	MIN_ROTATION_INTERVAL, MAX_ROTATION_INTERVAL, MIN_CACHE_REFRESH, MAX_CACHE_REFRESH,
	MIN_VERIFY_TIMEOUT, MAX_VERIFY_TIMEOUT,
	WATCHDOG_GRACE, WATCHDOG_COOLDOWN_BASE, WATCHDOG_COOLDOWN_MAX, TICK_MS,
	bounded_int, one_line, safe_header_value,
	validate_interface, validate_device, instance_interface, validate_wg_key, validate_hostname,
	validate_port, validate_hop_mode, validate_dns_mode, validate_ipv6_mode, validate_provider_id,
	iface_ipv6_capable, require_ipv6_active,
	iface_ipv6_unmet, IPV6_UNMET_CAUSES,
	validate_rotation_mode, validate_interval, validate_time,
	validate_country_code, validate_location_code, validate_instance, validate_routing_table, validate_dir,
	ip_words, ip_in_prefix,
	load_settings, exit_pinned, load_shared, list_instances, cli_instance, cache_file_path, iso_ts, redact, log, log_write, log_to,
	info_write, request_stop, stop_requested, clear_stop,
	write_landed, atomic_write, acquire_lock, release_lock, acquire_owned_lock, release_owned_lock, lock_owner,
	held_lock_paths, drop_inherited_locks, lock_busy, lock_file, holding, process_running,
	process_identity, proc_io, owner_self, owner_alive, entropy, random_bytes,
	sh_quote, open_cmd, run, run_quiet, run_merged, run_ip, run_ip_quiet,
	clock, exec, with_deadline, time_left, deadline_at, expired, bounded, shell_bounded, run_bounded, private_dir,
	uid_holder, uid_scan, UID_SCANS, owner_why, chown_remedy,
	private_path, PRIVATE_DIR, private_quiet, private_found, private_heard, private_check, lock_refused, own_plain,
	norm_path, in_private, dir_refusal, dir_usable, opener, open_own, read_own, drop_old_run_files, pause, ubus_timeout,
	UNINSTALL_MARK, RPC_WRITE_LOCK, uninstall_held, hold_for_uninstall, removal_running, removal_state, end_removal, self_uid,
	ACCOUNTS_DIR, ACCOUNTS_DELETED, account_hold_path, deleted_accounts, account_dead, account_hold_token,
	account_write_allowed, open_removal_pass, close_removal_pass,
	account_provider, provider_accounts, account_tier_path, account_tier, write_account_tier, forget_account_tier,
	account_session, new_account_session, with_account_session, account_slots_used, SESSION_UNKNOWN,
	ACCOUNTS_LOCK, with_accounts_lock, accounts_lock_held, account_session_epoch
};
