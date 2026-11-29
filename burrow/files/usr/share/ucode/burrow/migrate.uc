// SPDX-License-Identifier: MIT
// Moves a router from the two single-provider packages burrow replaces —
// protonvpn-wireguard and nordvpn-wireguard — to burrow, keeping its tunnels
// up and asking nothing of the user. Run once per old package by
// /usr/bin/burrow-migrate-legacy, from the uci-defaults script, before the
// service starts.
//
// What it does, per old package whose /etc/config/<package> is still there:
//
//   1. Bring the old config up to date with that package's own migrations,
//      ported: Proton's config_version 1..3 (the stamp, block_ipv6 ->
//      ipv6_mode, the sweep of stamped rules whose instance is gone) and
//      Nord's version 1 (settings kept on the interface by its oldest
//      releases). The sweep runs for Nord's rules too: same stamps, same
//      reason.
//   2. Convert its stamps in network, firewall and dhcp to burrow's, so the
//      core recognizes everything the old package owned: <pkg>_managed,
//      _role, _iface, _managed_v6, _managed_routing, _managed_dns,
//      _saved_<option>, _gateway, _country_code, _city_code, _last_applied,
//      _ipv6_unmet, _v6_ra_at, _tunlink; vpn_type <pkg> -> burrow; the
//      no-uplink tunlink value; the firewall rule display names; Proton's
//      feature bitmask -> burrow_ipv6. The kill switch and IPv6 leak block
//      of automatic routing, which named no interface there, get the
//      interface of the instance they protect. An option nobody stamped is
//      never touched. Names (interfaces, zones, routing tables) stay as they
//      are.
//   3. Copy its instances into /etc/config/burrow with `option provider` and
//      a `migrated_from` marker, the interface pointing at the old name.
//   4. Move its state: Proton's session and Ed25519 seeds into the provider's
//      secret store, its certificates into the core's registration store
//      (marked as already in force, so nothing is owed for a tunnel that is
//      up), with the repair of the oldest installs that kept the seed itself
//      on the interface; Nord's assigned key is already on the interface, and
//      a record is made from it. Nord never stored its token: the user signs
//      in once, for new instances and key refreshes only.
//   5. Re-stamp its lines in /etc/iproute2/rt_tables.
//   6. Rename /etc/config/<package> to <package>.migrated — last, so a run
//      cut short does everything again; every step above is idempotent.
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
// Not copied into an instance: the old package's own bookkeeping, or
// converted on the way.
const NOT_COPIED = [ 'config_version', 'block_ipv6', 'use_vpn_dns', 'app_version' ];
const KEY_RE = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

function log(msg) {
	_common.log('migrate: ' + msg);
}

function is_key(k) {
	return type(k) == 'string' && match(k, KEY_RE) != null;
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

// ── 1. The old package's own migrations ──────────────────────────────────

// Nord's version 1: its oldest releases kept everything on the interface.
function nord_v1(uci, L) {
	let legacy = null;
	uci.foreach('network', 'interface', function(s) {
		if (legacy == null && s.vpn_type == 'nordvpn')
			legacy = s;
	});
	if (uci.get(L.pkg, 'main') == null)
		uci.set(L.pkg, 'main', 'instance');
	if (legacy) {
		let name = legacy['.name'];
		uci.set(L.pkg, 'main', 'interface', name);
		uci.set(L.pkg, 'main', 'auto_routing', '0');
		for (let pair in [ [ 'nordvpn_hop_mode', 'hop_mode' ], [ 'nordvpn_country_code', 'country_code' ],
		    [ 'nordvpn_city_code', 'city_code' ], [ 'nordvpn_rotation_enabled', 'rotation_enabled' ],
		    [ 'nordvpn_rotation_mode', 'rotation_mode' ], [ 'nordvpn_rotation_interval', 'rotation_interval' ],
		    [ 'nordvpn_rotation_time', 'rotation_time' ], [ 'nordvpn_max_retries', 'max_retries' ],
		    [ 'ip4table', 'routing_table' ] ])
			if (legacy[pair[0]] != null && legacy[pair[0]] != '')
				uci.set(L.pkg, 'main', pair[1], legacy[pair[0]]);
		if (legacy.nordvpn_fixed_server == '1' && legacy.nordvpn_server_hostname)
			uci.set(L.pkg, 'main', 'fixed_server', legacy.nordvpn_server_hostname);
		if (type(legacy.nordvpn_cache_dir) == 'string' && substr(legacy.nordvpn_cache_dir, 0, 1) == '/')
			uci.set(L.pkg, 'main', 'cache_dir', legacy.nordvpn_cache_dir);
		if (is_key(legacy.private_key))
			uci.set(L.pkg, 'main', 'enabled', '1');
		// The token, once kept here in the clear.
		if (legacy.nordvpn_token != null)
			uci.delete('network', name, 'nordvpn_token');
	}
	let old = uci.get_all(L.pkg, 'settings');
	if (type(old) == 'object') {
		if (type(old.cache_dir) == 'string' && substr(old.cache_dir, 0, 1) == '/' && !uci.get(L.pkg, 'main', 'cache_dir'))
			uci.set(L.pkg, 'main', 'cache_dir', old.cache_dir);
		if (old.cache_refresh_interval)
			uci.set(L.pkg, 'main', 'cache_refresh_interval', old.cache_refresh_interval);
	}
	uci.set(L.pkg, 'main', 'config_version', '1');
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
			uci.delete('network', p[0]);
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
			if (mode)
				uci.set(L.pkg, p[0], 'ipv6_mode', mode);
			uci.delete(L.pkg, p[0], 'block_ipv6');
		}
	let live = {};
	for (let p in sections(uci, L.pkg, 'instance'))
		live[old_iface(L, p[1])] = true;
	let swept = sweep(uci, L, live);
	if (swept)
		log(sprintf('%s: removed %d rule(s) left by instances that no longer exist', L.pkg, swept));
	uci.commit(L.pkg);
	uci.commit('network');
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
// The old packages' kill switch and IPv6 leak block of automatic routing
// named no interface: one global rule each. burrow stamps them with the
// instance they protect, so they go to the package's instance in automatic
// mode that wants them — the one whose enforcement put them there. `main`
// first, then by name, as burrow lists instances. With no such instance the
// rule stays unattributed and the core removes it on its next enforcement
// (burrow.routing reconcile_auto_rule).
function auto_owners(uci, L) {
	let olds = sections(uci, L.pkg, 'instance');
	olds = [ ...filter(olds, (o) => o[0] == 'main'), ...sort(filter(olds, (o) => o[0] != 'main'),
		(a, b) => (a[0] < b[0]) ? -1 : (a[0] > b[0]) ? 1 : 0) ];
	let out = {};
	for (let o in olds) {
		let s = o[1];
		if (s.auto_routing != '1' || s.enabled != '1')
			continue;
		if (out.killswitch == null && s.killswitch == '1')
			out.killswitch = old_iface(L, s);
		if (out.ipv6block == null && (ipv6_mode_of(s) || 'block') != 'off')
			out.ipv6block = old_iface(L, s);
	}
	return out;
}

function convert_section(uci, config, name, s, L, owners) {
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
				uci.set(config, name, 'burrow_ipv6', (int(v) & 16) ? '1' : '0');
			uci.delete(config, name, k);
			changed = true;
			continue;
		} else if (rest == 'location' || rest == 'token') {
			// Nord's location stamp (burrow has none) and the token its
			// oldest releases kept on the interface.
			uci.delete(config, name, k);
			changed = true;
			continue;
		}
		if (to == null)
			continue;
		// A run cut short may have written the new stamp already: it wins.
		if (s[to] == null)
			uci.set(config, name, to, (to == 'burrow_tunlink' && v == L.pkg + '-no-uplink') ? NO_UPLINK :
				(to == 'burrow_managed_dns') ? dns_stamp(L, v) : v);
		uci.delete(config, name, k);
		changed = true;
	}
	if (config == 'network' && s.vpn_type == L.pkg) {
		uci.set(config, name, 'vpn_type', 'burrow');
		changed = true;
	}
	if (config == 'network' && s.tunlink == L.pkg + '-no-uplink') {
		uci.set(config, name, 'tunlink', NO_UPLINK);
		changed = true;
	}
	if (owned && config == 'firewall' && type(s.name) == 'string' && index(s.name, L.label + ' ') == 0) {
		uci.set(config, name, 'name', 'burrow ' + substr(s.name, length(L.label) + 1));
		changed = true;
	}
	let role = s[p + 'role'];
	if (config == 'firewall' && s[p + 'managed'] == '1' && (role == 'killswitch' || role == 'ipv6block') &&
	    !s[p + 'iface'] && !s.burrow_iface && type(owners) == 'object' && owners[role]) {
		uci.set(config, name, 'burrow_iface', owners[role]);
		changed = true;
	}
	return changed;
}

function convert_stamps(uci, L) {
	let n = 0;
	let owners = auto_owners(uci, L);
	for (let config in [ 'network', 'firewall', 'dhcp' ]) {
		let touched = false;
		for (let p in sections(uci, config))
			if (convert_section(uci, config, p[0], p[1], L, owners)) {
				touched = true;
				n++;
			}
		if (touched)
			uci.commit(config);
	}
	return n;
}

// ── 3. Instances ─────────────────────────────────────────────────────────

// Whether burrow's section `name` may be taken over: the shipped `main` that
// nobody has given a provider yet.
function unclaimed(uci, name) {
	let t = uci.get('burrow', name);
	if (t == null)
		return true;
	return t == 'instance' && name == 'main' && !uci.get('burrow', name, 'provider') &&
		!uci.get('burrow', name, 'migrated_from');
}

// The burrow section an old instance lands in: the one an earlier run made
// for it, else its own name when free, else <name>_<provider>[N].
function target_of(uci, L, name) {
	let marker = L.pkg + '.' + name;
	let found = null;
	uci.foreach('burrow', 'instance', function(s) {
		if (found == null && s.migrated_from == marker)
			found = s['.name'];
	});
	if (found)
		return found;
	if (unclaimed(uci, name))
		return name;
	for (let i = 1; i < 100; i++) {
		let n = name + '_' + L.provider + ((i > 1) ? i : '');
		if (length(n) <= 32 && uci.get('burrow', n) == null)
			return n;
	}
	return null;
}

function copy_instance(uci, L, name, s, target) {
	let marker = L.pkg + '.' + name;
	let fresh = (uci.get('burrow', target, 'migrated_from') != marker);
	if (fresh) {
		let keep_cv = uci.get('burrow', target, 'config_version');
		if (uci.get('burrow', target) != null)
			uci.delete('burrow', target);
		uci.set('burrow', target, 'instance');
		if (keep_cv)
			uci.set('burrow', target, 'config_version', keep_cv);
		for (let k, v in own_options(s))
			if (index(NOT_COPIED, k) < 0)
				uci.set('burrow', target, k, v);
		uci.set('burrow', target, 'provider', L.provider);
		// The old default interface name is not burrow's: say it.
		uci.set('burrow', target, 'interface', old_iface(L, s));
		let mode = ipv6_mode_of(s);
		if (mode)
			uci.set('burrow', target, 'ipv6_mode', mode);
		if (!s.vpn_dns && s.use_vpn_dns == '1')
			uci.set('burrow', target, 'vpn_dns', 'standard');
		uci.set('burrow', target, 'migrated_from', marker);
	}
	return fresh;
}

// Shared options into burrow's globals section: one already set there wins;
// else the first old package that sets it; two refresh intervals give the
// shorter one, so both lists stay as fresh as either package kept them.
function merge_shared(uci, L, olds) {
	let g = _common.globals_section(uci);
	if (uci.get('burrow', g) == null)
		uci.set('burrow', g, (g == 'globals') ? 'globals' : 'instance');
	for (let s in olds) {
		let dir = s.cache_dir;
		if (type(dir) == 'string' && dir != '' && !uci.get('burrow', g, 'cache_dir'))
			uci.set('burrow', g, 'cache_dir', dir);
		let ri = match('' + (s.cache_refresh_interval || ''), /^[0-9]+$/) ? int(s.cache_refresh_interval) : null;
		let cur = uci.get('burrow', g, 'cache_refresh_interval');
		cur = match('' + (cur || ''), /^[0-9]+$/) ? int(cur) : null;
		if (ri != null && (cur == null || ri < cur))
			uci.set('burrow', g, 'cache_refresh_interval', '' + ri);
		if (L.provider == 'proton' && s.app_version && !uci.get('burrow', g, 'proton_app_version'))
			uci.set('burrow', g, 'proton_app_version', s.app_version);
	}
}

// Every instance, copied. Returns { map: { old name: burrow name } } or
// { error }.
function import_instances(uci, L) {
	let map = {};
	let olds = [];
	for (let p in sections(uci, L.pkg, 'instance')) {
		let target = target_of(uci, L, p[0]);
		if (!target)
			return { error: 'no free section name for ' + L.pkg + '.' + p[0] };
		if (copy_instance(uci, L, p[0], p[1], target))
			log(sprintf('%s.%s -> burrow.%s (provider %s)', L.pkg, p[0], target, L.provider));
		map[p[0]] = target;
		push(olds, p[1]);
	}
	// Proton reads its shared options from a globals section when it has one.
	let pg = uci.get_all(L.pkg, 'globals');
	if (type(pg) == 'object')
		push(olds, pg);
	merge_shared(uci, L, olds);
	uci.commit('burrow');
	return { map: map };
}

// ── 4. State ─────────────────────────────────────────────────────────────

// A file of the old state directory, or its renamed copy when an earlier run
// got as far as renaming it.
function old_state(name) {
	let path = paths.proton_state + '/' + name;
	let raw = readfile(path);
	if (raw == null)
		raw = readfile(path + '.migrated');
	if (raw == null)
		return null;
	try {
		return json(raw);
	} catch (e) {
		return null;
	}
}

function retire_state(name) {
	let path = paths.proton_state + '/' + name;
	if (stat(path))
		rename(path, path + '.migrated');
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

// A registration record for an instance whose key is on its interface, in
// force already (gen = active_gen), unless one exists.
function record_in_force(target, provider, reg) {
	if (_registration.read(target) != null)
		return false;
	if (!_registration.record(target, provider, reg, null, null, 1))
		return null;
	return _registration.mark_active(target, 1);
}

function move_proton_state(uci, L, map) {
	let failed = false;
	let session = old_state('session.json');
	let certs = old_state('certificate.json');
	let seeds = {};

	for (let old, target in map) {
		let iface = uci.get('burrow', target, 'interface');
		let key = uci.get('network', iface, 'private_key');
		let cs = (type(certs) == 'object' && type(certs[old]) == 'object') ? certs[old] : null;
		if (!cs || !is_key(key))
			continue;
		let seed = is_key(cs.key_seed) ? cs.key_seed : null;
		if (!seed) {
			// The oldest installs kept the seed itself on the interface, which
			// Proton never authorises; the registered certificate is fine.
			let derived = proton_key_of_seed(key);
			if (!derived) {
				log(target + ': could not derive the WireGuard key from the seed on the interface');
				failed = true;
				continue;
			}
			seed = key;
			uci.set('network', iface, 'private_key', derived);
			uci.commit('network');
			log(target + ': moved to the correct WireGuard key derivation');
		}
		seeds[target] = seed;
		let reg = { addresses: uci.get('network', iface, 'addresses') };
		if (type(reg.addresses) == 'string')
			reg.addresses = [ reg.addresses ];
		if (cs.serial != null)
			reg.id = '' + cs.serial;
		if (type(cs.expires_at) == 'int' && cs.expires_at > 0)
			reg.expires_at = cs.expires_at;
		if (type(cs.refresh_at) == 'int' && cs.refresh_at > 0)
			reg.refresh_at = cs.refresh_at;
		if (record_in_force(target, L.provider, reg) === null)
			failed = true;
	}

	let ok = CTX.store_update(L.provider, null, log, function(doc) {
		if (type(session) == 'object' && session.uid && session.access_token && session.refresh_token &&
		    doc.provider.session == null)
			doc.provider.session = session;
		for (let target, seed in seeds) {
			if (type(doc.instances[target]) != 'object')
				doc.instances[target] = {};
			if (doc.instances[target].key_seed == null)
				doc.instances[target].key_seed = seed;
		}
	});
	if (!ok || failed)
		return false;
	retire_state('session.json');
	retire_state('certificate.json');
	return true;
}

// Nord's key is the account's, assigned and already on the interface; the
// record lets the core use it as it is.
function move_nord_state(uci, L, map) {
	let failed = false;
	for (let old, target in map) {
		let iface = uci.get('burrow', target, 'interface');
		if (!is_key(uci.get('network', iface, 'private_key')))
			continue;
		let addrs = uci.get('network', iface, 'addresses');
		if (type(addrs) == 'string')
			addrs = [ addrs ];
		if (type(addrs) != 'array' || !length(addrs))
			addrs = [ '10.5.0.2/16' ];
		if (record_in_force(target, L.provider, { addresses: addrs }) === null)
			failed = true;
	}
	return !failed;
}

// ── 5. rt_tables ─────────────────────────────────────────────────────────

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
	bring_up_to_date(uci, L);
	let stamps = convert_stamps(uci, L);
	let imp = import_instances(uci, L);
	if (imp.error)
		return { error: imp.error };
	let moved = (L.provider == 'proton') ? move_proton_state(uci, L, imp.map) : move_nord_state(uci, L, imp.map);
	if (!moved)
		return { error: 'the state of ' + L.pkg + ' could not be moved; tried again on the next run' };
	if (!restamp_rt_tables(L))
		return { error: 'rt_tables could not be re-stamped; tried again on the next run' };
	if (!rename(conf, conf + '.migrated'))
		return { error: 'could not rename ' + conf };
	log(sprintf('%s migrated: %d instance(s), %d stamped section(s)', L.pkg, length(keys(imp.map)), stamps));
	return { ok: true, instances: imp.map };
}

// Every old package. { ok, results: { pkg: result }, deferred, error }.
function run(uci) {
	let out = { ok: true, results: {}, deferred: false };
	for (let L in LEGACY) {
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

return { paths, run, migrate_one, LEGACY, STAMPS, convert_section, target_of };
