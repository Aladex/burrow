// SPDX-License-Identifier: MIT
// Moves a router from the two single-provider packages burrow replaces —
// protonvpn-wireguard and nordvpn-wireguard — to burrow, keeping its tunnels
// up and asking nothing of the user. Run once per old package by
// /usr/bin/burrow-migrate-legacy, from the uci-defaults script, before the
// service starts.
//
// What it does, per old package whose /etc/config/<package> is still there:
//
//   0. Decide everything that can refuse the migration, before anything of
//      burrow's is written: read and check the old state files, run the old
//      package's own migrations — Proton's config_version 1..3 (the stamp,
//      block_ipv6 -> ipv6_mode, the sweep of stamped rules whose instance
//      is gone) and Nord's version 1 (settings kept on the interface by its
//      oldest releases); the sweep runs for Nord's rules too — and resolve
//      every instance's section name in burrow.
//   1. Copy its instances into /etc/config/burrow with `option provider`, a
//      `migrated_from` marker and `migrating`, the interface pointing at the
//      old name; committed before any stamp is converted, so every object
//      that becomes burrow's has a configured instance behind it from the
//      first moment and no other instance's enforcement takes it for an
//      orphan. While `migrating` is set the core leaves the instance alone.
//      The shared cache options come from the section the old package read
//      them from ('globals' when it has one, else 'main'), never from an
//      instance.
//   2. Convert its stamps in network, firewall and dhcp to burrow's, so the
//      core recognizes everything the old package owned: <pkg>_managed,
//      _role, _iface, _managed_v6, _managed_routing, _managed_dns,
//      _saved_<option>, _gateway, _country_code, _city_code, _last_applied,
//      _ipv6_unmet, _v6_ra_at, _tunlink; vpn_type <pkg> -> burrow; the
//      no-uplink tunlink value; the firewall rule display names; Proton's
//      feature bitmask -> burrow_ipv6. An option nobody stamped is never
//      touched. Names (interfaces, zones, routing tables) stay as they are.
//      The kill switch and IPv6 leak block of automatic routing, which named
//      no interface there, go to the migrated instance the core proves owns
//      them, or to none (attribute_auto_rules).
//   3. Move its state: Proton's session and Ed25519 seeds into the provider's
//      secret store, its certificates into the core's registration store
//      (marked as already in force, so nothing is owed for a tunnel that is
//      up), with the repair of the oldest installs that kept the seed itself
//      on the interface; Nord's assigned key is already on the interface, and
//      a record is made from it. Nord never stored its token: the user signs
//      in once, for new instances and key refreshes only.
//   4. Re-stamp its lines in /etc/iproute2/rt_tables.
//   5. Clear `migrating`: the core takes the instances over.
//   6. Rename the old state files, then /etc/config/<package>, to
//      <name>.migrated.
//
// The rule every step keeps: nothing is retired, overwritten or converted
// until everything that depends on it is durably in place, and every step
// can be run again from any point.
//
//   - Everything that can refuse the migration is decided in step 0. A state
//     file that is there but cannot be used, or a name that cannot be found,
//     converts nothing.
//   - Ownership moves only to a durable owner: the instances are committed
//     (step 1) before any stamp names them (step 2).
//   - Every uci write and commit, and every write to the secret and
//     registration stores, is checked. The first one that fails ends the
//     package's migration with a diagnostic that names what failed (never a
//     value), and the old config and state stay where they are: they are
//     what makes the next run try again.
//   - The original Proton seed is in the secret store before the interface
//     key derived from it replaces it; a seed already in the store wins over
//     anything read from the interface, so a derived key is never hashed
//     again.
//   - A registration record is marked in force in a second write; a run cut
//     short between the two completes the mark.
//   - The old config is renamed last, the old state files just before it.
//
// A package that is still installed (its init script exists) is left for a
// later run: converting its stamps while it still runs would have it and
// burrow fight over the same objects.

'use strict';

import { readfile, rename, stat } from 'fs';
const _common = require('burrow.common');
const _registration = require('burrow.registration');
const CTX = require('burrow.ctx');
const _instance = require('burrow.instance');
const _routing = require('burrow.routing');

// Where the old packages kept their files. The environment relocates them
// for the offline suite, which may also point them elsewhere directly.
const paths = {
	confdir: getenv('BURROW_CONFIG_DIR') || '/etc/config',
	initd: getenv('BURROW_LEGACY_INITD') || '/etc/init.d',
	proton_state: getenv('BURROW_LEGACY_PROTON_STATE') || '/etc/protonvpn',
	rt_tables: getenv('BURROW_RT_TABLES') || '/etc/iproute2/rt_tables'
};
const MARK = 'burrow_managed';
const NO_UPLINK = 'burrow-no-uplink';

// The old packages, in the order they are migrated: the first keeps its
// section names, a later one gets `<name>_<provider>` where a name is taken.
const LEGACY = [
	{ pkg: 'protonvpn', provider: 'proton', label: 'ProtonVPN', iface: 'protonvpn' },
	{ pkg: 'nordvpn', provider: 'nord', label: 'NordVPN', iface: 'nordvpn' }
];

// Stamps renamed as they are, <pkg>_<suffix> -> burrow_<suffix>.
const STAMPS = [ 'managed', 'role', 'iface', 'managed_v6', 'managed_routing', 'managed_dns', 'gateway',
	'country_code', 'city_code', 'last_applied', 'ipv6_unmet', 'v6_ra_at', 'tunlink' ];
// Shared between instances: read from burrow's globals section.
const SHARED = [ 'cache_dir', 'cache_refresh_interval' ];
// Not copied into an instance: the old package's own bookkeeping,
// converted on the way, or shared (step 1 takes those from the old package's
// shared section only).
const NOT_COPIED = [ 'config_version', 'block_ipv6', 'use_vpn_dns', 'app_version', 'cache_dir',
	'cache_refresh_interval' ];
// burrow's shared options, kept on a section an old instance is copied over.
const BURROW_SHARED = [ 'cache_dir', 'cache_refresh_interval', 'proton_app_version' ];
const NAME_MAX = 32;
const NAME_TRIES = 99;
const KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

function log(msg) {
	_common.log('migrate: ' + msg);
}

function is_key(k) {
	return type(k) == 'string' && match(k, KEY_RE) != null;
}

// Ends the package's migration. The message says what could not be done and
// never carries a value (keys, seeds and tokens pass through here).
function abort(msg) {
	die(msg);
}

// Checked uci writes: a write or commit that fails aborts.
function put(uci, config, section, option, value) {
	if (!uci.set(config, section, option, value))
		abort(sprintf('could not write %s.%s.%s', config, section, option));
}
function put_section(uci, config, section, typ) {
	if (!uci.set(config, section, typ))
		abort(sprintf('could not create %s.%s', config, section));
}
function drop(uci, config, section, option) {
	let ok = (option == null) ? uci.delete(config, section) : uci.delete(config, section, option);
	if (!ok)
		abort(sprintf('could not delete %s.%s%s', config, section, (option == null) ? '' : '.' + option));
}
function save(uci, config) {
	if (!uci.commit(config))
		abort('could not commit ' + config);
}

// Sections of `config` (optionally of one type), as [ name, values ].
function sections(uci, config, typ) {
	let out = [];
	uci.foreach(config, typ, function(s) {
		push(out, [ s['.name'], s ]);
	});
	return out;
}

function own_options(s) {
	let out = {};
	for (let k, v in s)
		if (substr(k, 0, 1) != '.')
			out[k] = v;
	return out;
}

// The interface an old instance owns: its option, or the old default.
function old_iface(L, s) {
	return _common.validate_interface(s.interface) || L.iface;
}

// ── 0. The old package's own migrations ──────────────────────────────────

// Nord's version 1: its oldest releases kept everything on the interface.
function nord_v1(uci, L) {
	let legacy = null;
	uci.foreach('network', 'interface', function(s) {
		if (legacy == null && s.vpn_type == 'nordvpn')
			legacy = s;
	});
	if (uci.get(L.pkg, 'main') == null)
		put_section(uci, L.pkg, 'main', 'instance');
	if (legacy) {
		let name = legacy['.name'];
		put(uci, L.pkg, 'main', 'interface', name);
		put(uci, L.pkg, 'main', 'auto_routing', '0');
		for (let pair in [ [ 'nordvpn_hop_mode', 'hop_mode' ], [ 'nordvpn_country_code', 'country_code' ],
		    [ 'nordvpn_city_code', 'city_code' ], [ 'nordvpn_rotation_enabled', 'rotation_enabled' ],
		    [ 'nordvpn_rotation_mode', 'rotation_mode' ], [ 'nordvpn_rotation_interval', 'rotation_interval' ],
		    [ 'nordvpn_rotation_time', 'rotation_time' ], [ 'nordvpn_max_retries', 'max_retries' ],
		    [ 'ip4table', 'routing_table' ] ])
			if (legacy[pair[0]] != null && legacy[pair[0]] != '')
				put(uci, L.pkg, 'main', pair[1], legacy[pair[0]]);
		if (legacy.nordvpn_fixed_server == '1' && legacy.nordvpn_server_hostname)
			put(uci, L.pkg, 'main', 'fixed_server', legacy.nordvpn_server_hostname);
		if (type(legacy.nordvpn_cache_dir) == 'string' && substr(legacy.nordvpn_cache_dir, 0, 1) == '/')
			put(uci, L.pkg, 'main', 'cache_dir', legacy.nordvpn_cache_dir);
		if (is_key(legacy.private_key))
			put(uci, L.pkg, 'main', 'enabled', '1');
		// The token, once kept here in the clear.
		if (legacy.nordvpn_token != null)
			drop(uci, 'network', name, 'nordvpn_token');
	}
	let old = uci.get_all(L.pkg, 'settings');
	if (type(old) == 'object') {
		if (type(old.cache_dir) == 'string' && substr(old.cache_dir, 0, 1) == '/' && !uci.get(L.pkg, 'main', 'cache_dir'))
			put(uci, L.pkg, 'main', 'cache_dir', old.cache_dir);
		if (old.cache_refresh_interval)
			put(uci, L.pkg, 'main', 'cache_refresh_interval', old.cache_refresh_interval);
	}
	put(uci, L.pkg, 'main', 'config_version', '1');
}

// block_ipv6 -> ipv6_mode, as Proton's version 2 and burrow's do; an
// ipv6_mode already set wins.
function ipv6_mode_of(s) {
	if (s.ipv6_mode)
		return s.ipv6_mode;
	if (s.block_ipv6 == null || s.block_ipv6 == '')
		return null;
	return (s.block_ipv6 == '0') ? 'off' : 'block';
}

// Stamped rules whose instance no longer exists: Proton's version 3. Ownership
// is the only test — an unstamped rule, or one that names no interface, is
// left alone.
function sweep(uci, L, live) {
	let n = 0;
	for (let typ in [ 'rule6', 'rule' ])
		for (let p in sections(uci, 'network', typ)) {
			let s = p[1];
			if (s[L.pkg + '_managed'] != '1')
				continue;
			let owner = s[L.pkg + '_iface'];
			if (type(owner) != 'string' || owner == '' || live[owner])
				continue;
			drop(uci, 'network', p[0]);
			n++;
		}
	return n;
}

function bring_up_to_date(uci, L) {
	let cv = uci.get(L.pkg, 'main', 'config_version');
	cv = match(cv || '', /^[0-9]+$/) ? int(cv) : 0;
	if (L.pkg == 'nordvpn' && cv < 1)
		nord_v1(uci, L);
	if (L.pkg == 'protonvpn' && cv < 2)
		for (let p in sections(uci, L.pkg, 'instance')) {
			let mode = ipv6_mode_of(p[1]);
			if (mode && p[1].ipv6_mode != mode)
				put(uci, L.pkg, p[0], 'ipv6_mode', mode);
			if (p[1].block_ipv6 != null)
				drop(uci, L.pkg, p[0], 'block_ipv6');
		}
	let live = {};
	for (let p in sections(uci, L.pkg, 'instance'))
		live[old_iface(L, p[1])] = true;
	let swept = sweep(uci, L, live);
	if (swept)
		log(sprintf('%s: removed %d rule(s) left by instances that no longer exist', L.pkg, swept));
	save(uci, L.pkg);
	save(uci, 'network');
}

// ── 2. Stamps ────────────────────────────────────────────────────────────

// The old packages stamped the DNS override with the variant's name; burrow
// stamps the addresses, so a change of addresses under one name is seen. The
// addresses come from the provider's own declaration when it is installed;
// otherwise the name stays, and the first enforcement simply writes the
// override again.
function dns_stamp(L, v) {
	if (type(v) != 'string' || v == '' || index(v, ' ') >= 0 || match(v, /^[0-9A-Fa-f:.]+$/))
		return v;
	let r = _instance.provider(L.provider);
	if (!r.ok)
		return v;
	for (let d in (r.provider.capabilities.dns || []))
		if (type(d) == 'object' && d.id == v && !d.from_registration)
			return join(' ', [ ...(d.v4 || []), ...(d.v6 || []) ]);
	return v;
}

// Convert one section's stamps in place. Returns whether anything changed.
function convert_section(uci, config, name, s, L) {
	let p = L.pkg + '_';
	let changed = false;
	// A copy: the section is changed while it is walked.
	s = own_options(s);
	let owned = (s[p + 'managed'] != null || s[p + 'iface'] != null || s[p + 'tunlink'] != null);
	for (let k, v in s) {
		if (substr(k, 0, length(p)) != p)
			continue;
		let rest = substr(k, length(p));
		let to = null;
		if (index(STAMPS, rest) >= 0 || substr(rest, 0, 6) == 'saved_')
			to = 'burrow_' + rest;
		else if (rest == 'features') {
			// Proton's raw feature bitmask; burrow stamps whether the server
			// forwards IPv6 (bit 16).
			if (s.burrow_ipv6 == null && match('' + v, /^[0-9]+$/))
				put(uci, config, name, 'burrow_ipv6', (int(v) & 16) ? '1' : '0');
			drop(uci, config, name, k);
			changed = true;
			continue;
		} else if (rest == 'location' || rest == 'token') {
			// Nord's location stamp (burrow has none) and the token its
			// oldest releases kept on the interface.
			drop(uci, config, name, k);
			changed = true;
			continue;
		}
		if (to == null)
			continue;
		// A run cut short may have written the new stamp already: it wins.
		if (s[to] == null)
			put(uci, config, name, to, (to == 'burrow_tunlink' && v == L.pkg + '-no-uplink') ? NO_UPLINK :
				(to == 'burrow_managed_dns') ? dns_stamp(L, v) : v);
		drop(uci, config, name, k);
		changed = true;
	}
	if (config == 'network' && s.vpn_type == L.pkg) {
		put(uci, config, name, 'vpn_type', 'burrow');
		changed = true;
	}
	if (config == 'network' && s.tunlink == L.pkg + '-no-uplink') {
		put(uci, config, name, 'tunlink', NO_UPLINK);
		changed = true;
	}
	if (owned && config == 'firewall' && type(s.name) == 'string' && index(s.name, L.label + ' ') == 0) {
		put(uci, config, name, 'name', 'burrow ' + substr(s.name, length(L.label) + 1));
		changed = true;
	}
	return changed;
}

function convert_stamps(uci, L) {
	let n = 0;
	for (let config in [ 'network', 'firewall', 'dhcp' ]) {
		let touched = false;
		for (let p in sections(uci, config))
			if (convert_section(uci, config, p[0], p[1], L)) {
				touched = true;
				n++;
			}
		if (touched)
			save(uci, config);
	}
	return n;
}

// ── 1. Instances ─────────────────────────────────────────────────────────

// Whether burrow's section `name` may be taken over: the shipped `main` that
// nobody has given a provider yet.
function unclaimed(uci, name) {
	let t = uci.get('burrow', name);
	if (t == null)
		return true;
	return t == 'instance' && name == 'main' && !uci.get('burrow', name, 'provider') &&
		!uci.get('burrow', name, 'migrated_from');
}

// Candidate names for an old instance whose own name is taken:
// <name>_<provider>, <name>_<provider>2 … <name>_<provider>99. A name too long
// to take the suffix within burrow's 32 characters is cut short first, so
// every candidate is a valid section name and the search is bounded.
function alternates(L, name) {
	let out = [];
	for (let i = 1; i <= NAME_TRIES; i++) {
		let suffix = '_' + L.provider + ((i > 1) ? i : '');
		push(out, substr(name, 0, NAME_MAX - length(suffix)) + suffix);
	}
	return out;
}

// The burrow section an old instance lands in: the one an earlier run made
// for it, else its own name when free, else the first free alternate.
// `taken` holds the names already given to this package's other instances.
// Null when there is none.
function target_of(uci, L, name, taken) {
	taken = taken || {};
	let marker = L.pkg + '.' + name;
	let found = null;
	uci.foreach('burrow', 'instance', function(s) {
		if (found == null && s.migrated_from == marker)
			found = s['.name'];
	});
	if (found)
		return found;
	if (_common.validate_instance(name) == name && !taken[name] && unclaimed(uci, name))
		return name;
	for (let n in alternates(L, name))
		if (_common.validate_instance(n) == n && !taken[n] && uci.get('burrow', n) == null)
			return n;
	return null;
}

// Step 0: every instance's section, decided before anything is converted.
// { old name: burrow name }; aborts when a name cannot be found.
function plan_targets(uci, L) {
	let map = {}, taken = {};
	for (let p in sections(uci, L.pkg, 'instance')) {
		let target = target_of(uci, L, p[0], taken);
		if (!target)
			abort('no free section name in burrow for ' + L.pkg + '.' + p[0]);
		map[p[0]] = target;
		taken[target] = true;
	}
	return map;
}

function copy_instance(uci, L, name, s, target) {
	let marker = L.pkg + '.' + name;
	let fresh = (uci.get('burrow', target, 'migrated_from') != marker);
	if (fresh) {
		// What the section being taken over keeps: its schema stamp, and
		// burrow's shared options when it is the section that holds them.
		let keep = {};
		for (let k in [ 'config_version', ...BURROW_SHARED ]) {
			let v = uci.get('burrow', target, k);
			if (v != null)
				keep[k] = v;
		}
		if (uci.get('burrow', target) != null)
			drop(uci, 'burrow', target);
		put_section(uci, 'burrow', target, 'instance');
		for (let k, v in keep)
			put(uci, 'burrow', target, k, v);
		for (let k, v in own_options(s))
			if (index(NOT_COPIED, k) < 0)
				put(uci, 'burrow', target, k, v);
		put(uci, 'burrow', target, 'provider', L.provider);
		// The old default interface name is not burrow's: say it.
		put(uci, 'burrow', target, 'interface', old_iface(L, s));
		let mode = ipv6_mode_of(s);
		if (mode)
			put(uci, 'burrow', target, 'ipv6_mode', mode);
		if (!s.vpn_dns && s.use_vpn_dns == '1')
			put(uci, 'burrow', target, 'vpn_dns', 'standard');
		put(uci, 'burrow', target, 'migrated_from', marker);
	}
	// Owned by burrow from here on, acted on only once the move completes.
	if (uci.get('burrow', target, 'migrating') != L.pkg)
		put(uci, 'burrow', target, 'migrating', L.pkg);
	return fresh;
}

// The shared options the old package was actually running with: read from
// its 'globals' section when it has one, else from 'main' — as both old
// packages read them. Never from any other instance.
function old_shared(uci, L) {
	let g = (uci.get(L.pkg, 'globals') != null) ? 'globals' : 'main';
	let v = function(opt) {
		let x = uci.get(L.pkg, g, opt);
		return (type(x) == 'string' && x != '') ? x : null;
	};
	let ri = v('cache_refresh_interval');
	return {
		cache_dir: v('cache_dir'),
		cache_refresh_interval: (ri != null && match(ri, /^[0-9]+$/)) ? int(ri) : null,
		app_version: (L.provider == 'proton') ? v('app_version') : null
	};
}

// Where burrow's shared values came from, which decides what an old
// package's values do to them:
//   'own'    — burrow was set up before (an instance with a provider that no
//              migration made): its values are the user's and win;
//   'merged' — another old package was migrated into it already: its cache
//              directory stays, and the shorter of the two refresh
//              intervals is kept, so both lists stay as fresh as either
//              package kept them;
//   'fresh'  — the shipped defaults: the old package's values replace them.
// Instances this package's own earlier, cut-short run made count for none
// of these, so a repeated run decides the same way.
function shared_origin(uci, L) {
	let own = false, merged = false;
	uci.foreach('burrow', 'instance', function(s) {
		let from = s.migrated_from;
		if (type(from) == 'string' && from != '') {
			if (substr(from, 0, length(L.pkg) + 1) != L.pkg + '.')
				merged = true;
		} else if (type(s.provider) == 'string' && s.provider != '') {
			own = true;
		}
	});
	return own ? 'own' : (merged ? 'merged' : 'fresh');
}

function merge_shared(uci, L, old, origin) {
	let g = _common.globals_section(uci);
	if (uci.get('burrow', g) == null)
		put_section(uci, 'burrow', g, (g == 'globals') ? 'globals' : 'instance');
	let cur = function(opt) {
		let x = uci.get('burrow', g, opt);
		return (type(x) == 'string' && x != '') ? x : null;
	};
	let set = function(opt, val) {
		if (cur(opt) !== val)
			put(uci, 'burrow', g, opt, val);
	};
	if (old.cache_dir != null && (origin == 'fresh' || cur('cache_dir') == null))
		set('cache_dir', old.cache_dir);
	if (old.cache_refresh_interval != null) {
		let c = cur('cache_refresh_interval');
		c = (c != null && match(c, /^[0-9]+$/)) ? int(c) : null;
		if (origin == 'fresh' || c == null || (origin == 'merged' && old.cache_refresh_interval < c))
			set('cache_refresh_interval', '' + old.cache_refresh_interval);
	}
	if (old.app_version != null && (origin == 'fresh' || cur('proton_app_version') == null))
		set('proton_app_version', old.app_version);
}

// Every instance, copied into the section planned for it, and the shared
// options; one commit. Before any stamp is converted: every object that
// becomes burrow's has a configured instance behind it from the first
// moment, so no other instance's enforcement takes it for an orphan, even
// while a move that failed part way waits for the next run. The instances
// carry `migrating` until finish_instances: the core leaves them alone until
// their stamps and state are in place.
function import_instances(uci, L, map) {
	let origin = shared_origin(uci, L);
	for (let p in sections(uci, L.pkg, 'instance'))
		if (copy_instance(uci, L, p[0], p[1], map[p[0]]))
			log(sprintf('%s.%s -> burrow.%s (provider %s)', L.pkg, p[0], map[p[0]], L.provider));
	merge_shared(uci, L, old_shared(uci, L), origin);
	save(uci, 'burrow');
}

// The old packages' kill switch and IPv6 leak block of automatic routing
// named no interface: one global rule each, converted in step 2 without an
// owner. One goes to the instance the core itself would give it — on, its
// routing effectively automatic (an instance with a user route of its own is
// manual whatever `auto_routing` says), wanting the rule: decided by
// burrow.routing's own test, on the instance as migrated. `main` first, then
// by name, as burrow lists instances. When no migrated instance is that owner
// the rule stays without one, and the core's enforcement settles it: taken
// over in place by the instance that turns out to own it, or removed when no
// instance does (burrow.routing reconcile_auto_rule). Never an owner that
// cannot be proven: one that is not would remove the rule on its first
// enforcement, and the LAN would be without it until the real owner's.
function attribute_auto_rules(uci, L, map) {
	let mine = {};
	for (let old, target in map)
		mine[target] = true;
	let changed = false;
	for (let role in [ 'killswitch', 'ipv6block' ]) {
		let loose = _routing.unowned_rules(uci, role);
		if (!length(loose))
			continue;
		for (let n in _common.list_instances(uci)) {
			if (!mine[n])
				continue;
			let s = _common.load_settings(uci, n);
			if (s.interface && _routing.owns_auto_rule(uci, s, role)) {
				put(uci, 'firewall', loose[0], 'burrow_iface', s.interface);
				changed = true;
				break;
			}
		}
	}
	if (changed)
		save(uci, 'firewall');
}

// The move of these instances is complete: the core may act on them.
function finish_instances(uci, map) {
	let changed = false;
	for (let old, target in map)
		if (uci.get('burrow', target, 'migrating') != null) {
			drop(uci, 'burrow', target, 'migrating');
			changed = true;
		}
	if (changed)
		save(uci, 'burrow');
}

// ── 3. State ─────────────────────────────────────────────────────────────

// A file of the old state directory, or its renamed copy when an earlier run
// got as far as renaming it: { data }, { absent: true } or { error }. A file
// that is there but cannot be read or parsed is not an absent one.
function read_state(name) {
	for (let path in [ paths.proton_state + '/' + name, paths.proton_state + '/' + name + '.migrated' ]) {
		let st = stat(path);
		if (!st)
			continue;
		if (st.type != 'file')
			return { error: path + ' is not a regular file' };
		let raw = readfile(path);
		if (raw == null)
			return { error: path + ' cannot be read' };
		try {
			return { data: json(raw) };
		} catch (e) {
			return { error: path + ' is not valid JSON' };
		}
	}
	return { absent: true };
}

function opt_int(v) {
	return v == null || type(v) == 'int';
}

// Proton's session.json: null when absent, else the session; aborts when it
// is there but is not one.
function proton_session() {
	let r = read_state('session.json');
	if (r.error)
		abort(r.error);
	if (r.absent)
		return null;
	let s = r.data;
	let str = function(v) { return type(v) == 'string' && v != ''; };
	if (type(s) != 'object' || !str(s.uid) || !str(s.access_token) || !str(s.refresh_token) ||
	    !opt_int(s.access_expires_at) || !opt_int(s.session_expires_at) || !opt_int(s.expires_at))
		abort('session.json does not hold a Proton session');
	return s;
}

// Proton's certificate.json: { instance: entry }, empty when absent; aborts
// when it is there but is not one. Proton wrote two shapes: a certificate
// ({ serial, expires_at, refresh_at, key_seed, created_at }; serial null and
// times 0 when the API left them out), and — repairing an install that kept
// the seed on the interface — only { key_seed } for an instance it had no
// certificate metadata of. Both are entries; one that carries neither a
// serial nor a seed, or a field of the wrong kind, is not.
function proton_certificates() {
	let r = read_state('certificate.json');
	if (r.error)
		abort(r.error);
	if (r.absent)
		return {};
	if (type(r.data) != 'object')
		abort('certificate.json does not hold certificates');
	for (let name, cs in r.data) {
		let serial = (type(cs) == 'object') ? cs.serial : null;
		let serial_ok = serial == null || (type(serial) == 'string' && serial != '') || type(serial) == 'int';
		if (type(cs) != 'object' || !serial_ok || !opt_int(cs.expires_at) || !opt_int(cs.refresh_at) ||
		    !opt_int(cs.created_at) || (cs.key_seed != null && !is_key(cs.key_seed)) ||
		    (serial == null && cs.key_seed == null))
			abort('certificate.json: the entry of ' + (_common.validate_instance(name) || 'an instance') +
				' is not a certificate');
	}
	return r.data;
}

function retire_state(name) {
	let path = paths.proton_state + '/' + name;
	if (stat(path) && !rename(path, path + '.migrated'))
		abort('could not rename ' + path);
}

// The WireGuard key of a Proton seed: base64(SHA-512(seed)[0:32]), as the
// provider derives it.
function proton_key_of_seed(seed_b64) {
	let seed = b64dec(seed_b64);
	if (seed == null || length(seed) != 32)
		return null;
	let d = CTX.run_tool([ 'openssl', 'dgst', '-sha512', '-binary' ], seed);
	return (d.code === 0 && length(d.stdout) == 64) ? b64enc(substr(d.stdout, 0, 32)) : null;
}

function addresses_of(uci, iface) {
	let a = uci.get('network', iface, 'addresses');
	if (type(a) == 'string')
		a = [ a ];
	return (type(a) == 'array') ? a : null;
}

// A registration record for an instance whose key is on its interface, in
// force already (gen = active_gen = 1). Written in two steps (the record,
// then the mark), so a run cut short in between finds its own record —
// same provider and registration, generation 1, never marked — and marks it.
// A record that is not the migration's is left alone. Aborts on a failed
// write.
function record_in_force(target, provider, reg) {
	let same = function(r) {
		return type(r) == 'object' && r.provider == provider && r.gen === 1 && r.pending == null &&
			type(r.registration) == 'object' && r.registration.id == reg.id &&
			sprintf('%J', r.registration.addresses) == sprintf('%J', reg.addresses);
	};
	let rec = _registration.read(target);
	if (rec == null) {
		if (!_registration.record(target, provider, reg, null, null, 1))
			abort('could not write the registration record of ' + target);
		rec = _registration.read(target);
		if (!same(rec))
			abort('the registration record of ' + target + ' did not read back');
	}
	if (!same(rec) || rec.active_gen === 1)
		return;
	if (!_registration.mark_active(target, 1) || (_registration.read(target) || {}).active_gen !== 1)
		abort('could not mark the registration of ' + target + ' in force');
}

// Proton's state. `session` and `certs` were read and checked before anything
// was converted.
function move_proton_state(uci, L, map, session, certs) {
	let l = CTX.store_load(L.provider, null);
	if (l.error)
		abort('the secret store cannot be used: ' + l.error);
	let stored = l.doc;

	// What every instance needs: its seed, and whether its interface still
	// holds the seed itself (the oldest installs) and needs the derived key.
	let todo = [];
	for (let old, target in map) {
		let cs = certs[old];
		if (type(cs) != 'object')
			continue;
		let iface = uci.get('burrow', target, 'interface');
		let key = uci.get('network', iface, 'private_key');
		if (!is_key(key))
			continue;
		let mine = (type(stored.instances[target]) == 'object') ? stored.instances[target].key_seed : null;
		let seed = null, repair = false;
		if (is_key(mine)) {
			// Moved by an earlier run: it wins, and the interface is repaired
			// only while it still holds exactly that seed.
			seed = mine;
			repair = (cs.key_seed == null && key == mine);
		} else if (cs.key_seed != null) {
			seed = cs.key_seed;
		} else {
			// The oldest installs kept the seed itself on the interface, which
			// Proton never authorises; the registered certificate is fine.
			seed = key;
			repair = true;
		}
		let derived = repair ? proton_key_of_seed(seed) : null;
		if (repair && !derived)
			abort(target + ': could not derive the WireGuard key from the seed on the interface');
		push(todo, { target, iface, cs, seed, derived });
	}

	// The seeds and the session first: nothing on an interface changes until
	// the seed it comes from is stored.
	let ok = CTX.store_update(L.provider, null, log, function(doc) {
		if (session && doc.provider.session == null)
			doc.provider.session = session;
		for (let t in todo) {
			if (type(doc.instances[t.target]) != 'object')
				doc.instances[t.target] = {};
			if (doc.instances[t.target].key_seed == null)
				doc.instances[t.target].key_seed = t.seed;
		}
	});
	if (!ok)
		abort('the Proton secret store could not be written');

	let repaired = false;
	for (let t in todo)
		if (t.derived) {
			put(uci, 'network', t.iface, 'private_key', t.derived);
			repaired = true;
		}
	if (repaired) {
		save(uci, 'network');
		for (let t in todo)
			if (t.derived)
				log(t.target + ': moved to the correct WireGuard key derivation');
	}

	// The registration records. A certificate Proton knew nothing about —
	// the seed-only entries, or one whose serial and times it never got — is
	// still registered on the account (the key is in use), but when it ends
	// is unknown: its record is due for renewal at once, and the daemon's
	// next tick re-registers the same seed (a renewal keeps the key), so the
	// tunnel never changes key and the certificate's life is known again.
	for (let t in todo) {
		let reg = { addresses: addresses_of(uci, t.iface) };
		if (t.cs.serial != null)
			reg.id = '' + t.cs.serial;
		if (type(t.cs.expires_at) == 'int' && t.cs.expires_at > 0)
			reg.expires_at = t.cs.expires_at;
		if (type(t.cs.refresh_at) == 'int' && t.cs.refresh_at > 0)
			reg.refresh_at = t.cs.refresh_at;
		if (reg.expires_at == null && reg.refresh_at == null)
			reg.refresh_at = time();
		record_in_force(t.target, L.provider, reg);
	}
}

// Nord's key is the account's, assigned and already on the interface; the
// record lets the core use it as it is.
function move_nord_state(uci, L, map) {
	for (let old, target in map) {
		let iface = uci.get('burrow', target, 'interface');
		if (!is_key(uci.get('network', iface, 'private_key')))
			continue;
		let addrs = addresses_of(uci, iface);
		if (!addrs || !length(addrs))
			addrs = [ '10.5.0.2/16' ];
		record_in_force(target, L.provider, { addresses: addrs });
	}
}

// ── 4. rt_tables ─────────────────────────────────────────────────────────

function restamp_rt_tables(L) {
	let data = readfile(paths.rt_tables);
	let old = '# ' + L.pkg + '_managed';
	if (data == null || index(data, old) < 0)
		return true;
	let out = [];
	for (let line in split(data, '\n')) {
		let m = match(line, /^([ \t]*[0-9]+[ \t]+[^ \t#]+[ \t]*)#[ ]*([a-z]+)_managed[ \t]*$/);
		push(out, (m && m[2] == L.pkg) ? m[1] + '# ' + MARK : line);
	}
	return _common.atomic_write(paths.rt_tables, join('\n', out));
}

// ── The run ──────────────────────────────────────────────────────────────

function migrate_one(uci, L) {
	let conf = paths.confdir + '/' + L.pkg;
	if (!stat(conf))
		return { skipped: 'not installed' };
	if (stat(paths.initd + '/' + L.pkg))
		return { deferred: L.pkg + ' is still installed; migrated once it is removed' };
	try {
		// 0. Everything that can refuse the migration, before anything of
		//    burrow's is written: the state files, then the section names
		//    (once the old package's own migrations have run, which may add
		//    its main instance).
		let session = null, certs = {};
		if (L.provider == 'proton') {
			session = proton_session();
			certs = proton_certificates();
		}
		bring_up_to_date(uci, L);
		let map = plan_targets(uci, L);
		import_instances(uci, L, map);
		let stamps = convert_stamps(uci, L);
		attribute_auto_rules(uci, L, map);
		if (L.provider == 'proton')
			move_proton_state(uci, L, map, session, certs);
		else
			move_nord_state(uci, L, map);
		if (!restamp_rt_tables(L))
			abort('rt_tables could not be re-stamped');
		finish_instances(uci, map);
		if (L.provider == 'proton') {
			retire_state('session.json');
			retire_state('certificate.json');
		}
		if (!rename(conf, conf + '.migrated'))
			abort('could not rename ' + conf);
		log(sprintf('%s migrated: %d instance(s), %d stamped section(s)', L.pkg, length(keys(map)), stamps));
		return { ok: true, instances: map };
	} catch (e) {
		return { error: L.pkg + ': ' + e.message + '; its config and state are left in place and the next run ' +
			'tries again' };
	}
}

// Every old package. { ok, results: { pkg: result }, deferred }.
//
// A package that failed stops the run: the ones after it wait for the next
// run, so which package keeps a contested section name never depends on
// where a run was cut short. A package that is still installed does not stop
// it — that can last as long as the user keeps it.
function run(uci) {
	let out = { ok: true, results: {}, deferred: false };
	for (let L in LEGACY) {
		if (!out.ok) {
			out.results[L.pkg] = { waiting: 'after the package before it' };
			continue;
		}
		let r = migrate_one(uci, L);
		out.results[L.pkg] = r;
		if (r.deferred)
			out.deferred = true;
		if (r.error) {
			out.ok = false;
			log(r.error);
		}
	}
	return out;
}

return { paths, run, migrate_one, LEGACY, STAMPS, convert_section, target_of, plan_targets };
