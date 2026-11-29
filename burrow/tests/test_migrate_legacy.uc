#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Moving a router from the single-provider packages burrow replaces —
// protonvpn-wireguard (every config_version its own migrations knew) and
// nordvpn-wireguard 1.5.1, side by side or alone — to burrow
// (burrow.migrate). Those package names, their stamp prefixes and their rule
// labels are what the migration has to recognize, so they appear here.
//
// The routers are built the way the old packages left them: the core's own
// routing enforcement sets an instance up, and the result is rewritten into
// the old package's stamps (the core's routing was the old packages',
// renamed). After the migration the router must be exactly what the core
// would have built itself, the core must see every object as its own and
// change nothing, and nothing a user wrote may have moved.

'use strict';

import { readfile, writefile, unlink, mkdir, stat, rename } from 'fs';
import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../..';
// The provider packages, as on a router that has them installed.
push(REQUIRE_SEARCH_PATH, ROOT + '/providers/proton/files/usr/share/ucode/*.uc');
push(REQUIRE_SEARCH_PATH, ROOT + '/providers/nord/files/usr/share/ucode/*.uc');

const M = require('burrow.migrate');
const RT = require('burrow.routing');
const R = require('burrow.registration');
const UL = require('burrow.underlay');
const I = require('burrow.instance');
const A = require('burrow.apply');
const CMN = require('burrow.common');
const CTX = require('burrow.ctx');

const STATE = getenv('BURROW_STATE_DIR');
const WORK = STATE + '/legacy';
const RT_TABLES = getenv('BURROW_RT_TABLES');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function eq(label, got, want) {
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
// Where two config trees differ, as config.section.option paths.
function diff(got, want, at, out) {
	out = out || [];
	at = at || '';
	if (type(got) == 'object' && type(want) == 'object') {
		let ks = {};
		for (let k in keys(got))
			ks[k] = true;
		for (let k in keys(want))
			ks[k] = true;
		for (let k in sort(keys(ks)))
			diff(got[k], want[k], at ? at + '.' + k : k, out);
	} else if (sprintf('%J', got) != sprintf('%J', want)) {
		push(out, sprintf('%s: got %J, want %J', at, got, want));
	}
	return out;
}
function same(label, got, want) {
	let d = diff(got, want);
	ok(label, length(d) == 0, join('\n         ', slice(d, 0, 12)));
}
function clone(v) {
	return json(sprintf('%J', v));
}

// Key material. Distinct, valid WireGuard keys; the seeds are 32 bytes.
const K = {
	proton: 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE=',
	media: 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDI=',
	nord: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=',
	peer: 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM=',
	seed_main: 'c2VlZC1tYWluLXNlZWQtbWFpbi1zZWVkLW1haW4tMDE=',
	seed_media: 'c2VlZC1tZWRpYS1zZWVkLW1lZGlhLXNlZWQtbWVkaWE=',
	session: { uid: 'uid-Zr8Kq3Wm5Xn1', access_token: 'access-Pd7Lc2Vb9Ny4Tq6', refresh_token: 'refresh-Hs3Jf8Gk1Rw5Ye2',
		access_expires_at: 0, session_expires_at: 0, scope: 'vpn' }
};
const NOW = time();

// ── The router as burrow would have built it ─────────────────────────────

// The instances on the router, as the core sees them once migrated.
function core_settings(which) {
	let caps = function(id) { return I.provider(id).provider.capabilities; };
	let out = [];
	if (which.proton && which.auto) {
		// Automatic routing for the whole LAN, with its kill switch and IPv6
		// leak block, beside the steered instances.
		push(out, { pkg: 'protonvpn', name: 'main', s: { name: 'main', interface: 'protonvpn', routing_table: '',
			auto_routing: true, killswitch: true, ipv6_mode: 'block', vpn_dns: 'standard', enabled: true,
			dns_servers: I.dns_addresses(caps('proton'), 'standard', null) } });
	} else if (which.proton) {
		push(out, { pkg: 'protonvpn', name: 'main', s: { name: 'main', interface: 'protonvpn', routing_table: 'pv_main',
			auto_routing: false, killswitch: true, ipv6_mode: 'block', vpn_dns: 'standard', enabled: true,
			source_networks: [ 'guest' ], dns_servers: I.dns_addresses(caps('proton'), 'standard', null) } });
	}
	if (which.proton) {
		push(out, { pkg: 'protonvpn', name: 'media', s: { name: 'media', interface: 'pv_media', routing_table: 'pv_media',
			auto_routing: false, killswitch: true, ipv6_mode: 'auto', vpn_dns: 'off', enabled: true,
			source_networks: [ 'iot' ] } });
	}
	if (which.nord)
		push(out, { pkg: 'nordvpn', name: 'main', s: { name: which.proton ? 'main_nord' : 'main', interface: 'nordvpn',
			routing_table: 'nordtbl', auto_routing: false, killswitch: true, ipv6_mode: 'block', vpn_dns: 'threat',
			enabled: true, source_networks: [ 'media' ], dns_servers: I.dns_addresses(caps('nord'), 'threat', null) } });
	return out;
}

// network/firewall/dhcp of a router with the given old packages, in burrow's
// form: interfaces, peers, user objects, then the core's enforcement.
const BUILT = {};
function burrow_router(which) {
	let key = sprintf('%J', which);
	if (BUILT[key]) {
		writefile(RT_TABLES, BUILT[key].rt);
		return clone(BUILT[key].snap);
	}
	let net = {
		lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
		guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24' },
		media: { '.type': 'interface', proto: 'static', ipaddr: '10.9.1.1/24' },
		iot: { '.type': 'interface', proto: 'static', ipaddr: '10.9.3.1/24' },
		// The user's own: never touched.
		userroute: { '.type': 'route', interface: 'lan', target: '172.16.0.0/12', gateway: '192.168.1.254' },
		userrule: { '.type': 'rule', src: '192.168.1.50/32', lookup: 'main', priority: '900' }
	};
	if (which.proton) {
		net.protonvpn = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: K.proton,
			addresses: [ '10.2.0.2/32', 'fd54:20a4:d33b:b10c:0:2:0:2/128' ], burrow_country_code: 'ch',
			burrow_city_code: 'ch-zurich', burrow_ipv6: '1', burrow_last_applied: '2000-01-01T00:00:00Z',
			tunlink: 'burrow-no-uplink', burrow_tunlink: 'burrow-no-uplink' };
		if (!which.auto) {
			net.protonvpn.ip4table = 'pv_main';
			net.protonvpn.ip6table = 'pv_main';
		}
		net.peer_p = { '.type': 'wireguard_protonvpn', interface: 'protonvpn', public_key: K.peer,
			endpoint_host: '185.159.157.10', endpoint_port: '51820', persistent_keepalive: '25',
			allowed_ips: [ '0.0.0.0/0', '::/0' ], burrow_gateway: 'CH#10' };
		net.pv_media = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: K.media,
			addresses: [ '10.2.0.2/32', 'fd54:20a4:d33b:b10c:0:2:0:2/128' ], ip4table: 'pv_media', ip6table: 'pv_media',
			burrow_ipv6: '0' };
		net.peer_m = { '.type': 'wireguard_pv_media', interface: 'pv_media', public_key: K.peer,
			endpoint_host: '185.159.157.20', endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ],
			burrow_gateway: 'NL#85' };
	}
	if (which.nord) {
		net.nordvpn = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: K.nord,
			addresses: [ '10.5.0.2/16' ], ip4table: 'nordtbl', burrow_country_code: 'de', burrow_city_code: 'de-frankfurt' };
		net.peer_n = { '.type': 'wireguard_nordvpn', interface: 'nordvpn', public_key: K.peer,
			endpoint_host: '194.31.54.10', endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ],
			burrow_gateway: 'de123.nordvpn.com' };
	}
	global.MOCK_UCI = {
		network: net,
		firewall: {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
			zguest: { '.type': 'zone', name: 'guest', network: [ 'guest' ] },
			zmedia: { '.type': 'zone', name: 'media', network: [ 'media' ] },
			ziot: { '.type': 'zone', name: 'iot', network: [ 'iot' ] },
			ssh: { '.type': 'rule', name: 'Allow-SSH', src: 'wan', dest_port: '22', target: 'ACCEPT' },
			// Named like the old package's rules, but the user's.
			usernote: { '.type': 'rule', name: 'ProtonVPN note', src: 'lan', target: 'ACCEPT' }
		},
		dhcp: { guest: { '.type': 'dhcp', interface: 'guest', start: '100', limit: '50' },
			iot: { '.type': 'dhcp', interface: 'iot', start: '100', limit: '50' } }
	};
	writefile(RT_TABLES, '255\tlocal\n254\tmain\n200\tusertbl\n');
	let uci = cursor();
	for (let i in core_settings(which))
		RT.enforce(uci, i.s);
	BUILT[key] = { snap: clone(global.MOCK_UCI), rt: readfile(RT_TABLES) };
	return clone(global.MOCK_UCI);
}

// ── The same router as the old packages left it ──────────────────────────

const LABEL = { protonvpn: 'ProtonVPN', nordvpn: 'NordVPN' };
const DNS_NAME = {};

// Which old package owned a section, by the interface it belongs to.
function owner_of(sname, sec, owners) {
	for (let k in [ 'burrow_iface', 'burrow_managed_v6', 'interface' ])
		if (sec[k] != null && owners[sec[k]])
			return owners[sec[k]];
	return owners[sname];
}

function to_legacy(snap, which) {
	let owners = {};
	if (which.proton)
		owners.protonvpn = owners.pv_media = 'protonvpn';
	if (which.nord)
		owners.nordvpn = 'nordvpn';
	let out = clone(snap);
	for (let config in [ 'network', 'firewall', 'dhcp' ])
		for (let sname, sec in out[config]) {
			let pkg = owner_of(sname, sec, owners);
			if (!pkg)
				continue;
			// The old packages' kill switch and IPv6 leak block were one global
			// rule each, naming no interface.
			if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
				delete sec.burrow_iface;
			for (let k, v in clone(sec)) {
				if (substr(k, 0, 7) != 'burrow_')
					continue;
				let rest = substr(k, 7);
				delete sec[k];
				if (rest == 'ipv6') {
					// Proton's raw feature bitmask (bit 16: forwards IPv6);
					// the other package never stamped one.
					if (pkg == 'protonvpn')
						sec.protonvpn_features = (v == '1') ? '17' : '1';
				} else if (rest == 'managed_dns') {
					sec[pkg + '_' + rest] = DNS_NAME[v] || v;
				} else {
					sec[pkg + '_' + rest] = (rest == 'tunlink' && v == 'burrow-no-uplink') ? pkg + '-no-uplink' : v;
				}
			}
			if (sec.vpn_type == 'burrow')
				sec.vpn_type = pkg;
			if (sec.tunlink == 'burrow-no-uplink')
				sec.tunlink = pkg + '-no-uplink';
			if (config == 'firewall' && type(sec.name) == 'string' && index(sec.name, 'burrow ') == 0)
				sec.name = LABEL[pkg] + ' ' + substr(sec.name, 7);
		}
	// A rule of a Proton instance deleted long ago: swept.
	if (which.proton)
		out.network.stale6 = { '.type': 'rule6', 'in': 'guest', action: 'prohibit', priority: '21000',
			protonvpn_managed: '1', protonvpn_role: 'v6block', protonvpn_iface: 'pv_gone' };
	return out;
}

// What rt_tables looks like with the old stamps.
function legacy_rt_tables(data, which) {
	let out = [];
	for (let line in split(data, '\n')) {
		let m = match(line, /^([0-9]+\t([^ \t#]+) )# burrow_managed$/);
		if (m)
			line = m[1] + '# ' + ((m[2] == 'nordtbl') ? 'nordvpn' : 'protonvpn') + '_managed';
		push(out, line);
	}
	return join('\n', out);
}

// ── The old packages' configs and state ──────────────────────────────────

function proton_config(version, auto) {
	let main = { '.type': 'instance', enabled: '1', interface: 'protonvpn', routing_table: auto ? '' : 'pv_main', mtu: '',
		hop_mode: 'standard', country_code: 'ch', city_code: '', fixed_server: '', rotation_enabled: '1',
		rotation_mode: 'interval', rotation_interval: '360', rotation_time: '04:30', locations: [ 'ch', 'nl-amsterdam' ],
		verify_timeout: '8', max_retries: '10', auto_routing: auto ? '1' : '0', killswitch: '1', ipv6_mode: 'block',
		require_ipv6: '0', vpn_dns: 'standard', cache_dir: '', cache_refresh_interval: '21600',
		app_version: 'linux-vpn-gtk@4.9.0', config_version: '3' };
	if (!auto)
		main.source_network = [ 'guest' ];
	let media = { '.type': 'instance', enabled: '1', interface: 'pv_media', routing_table: 'pv_media',
		hop_mode: 'standard', auto_routing: '0', source_network: [ 'iot' ], killswitch: '1', ipv6_mode: 'auto',
		require_ipv6: '1', vpn_dns: 'off' };
	if (version == 0) {
		delete main.config_version;
		delete main.ipv6_mode;
		main.block_ipv6 = '1';
		delete media.ipv6_mode;
		media.block_ipv6 = '0';
	} else if (version == 1) {
		main.config_version = '1';
		delete main.ipv6_mode;
		main.block_ipv6 = '1';
	} else if (version == 2) {
		main.config_version = '2';
	}
	return { main: main, media: media };
}

function nord_config() {
	return { main: { '.type': 'instance', enabled: '1', interface: 'nordvpn', routing_table: 'nordtbl', mtu: '',
		hop_mode: 'single', country_code: 'de', city_code: 'de-frankfurt', fixed_server: '', rotation_enabled: '0',
		rotation_mode: 'interval', rotation_interval: '360', rotation_time: '04:30', verify_timeout: '8',
		max_retries: '10', auto_routing: '0', source_network: [ 'media' ], killswitch: '1', block_ipv6: '1',
		vpn_dns: 'threat', cache_dir: '', cache_refresh_interval: '3600', config_version: '1' } };
}

function burrow_default() {
	return { main: { '.type': 'instance', provider: '', enabled: '0', interface: 'burrow', hop_mode: '',
		auto_routing: '1', killswitch: '0', ipv6_mode: 'block', vpn_dns: 'off', cache_dir: '',
		cache_refresh_interval: '21600', config_version: '3' } };
}

// Lay out a router: the configs, the old state, the routing, rt_tables.
// Returns { expected, uci }.
function router(which, opts) {
	opts = opts || {};
	system([ 'rm', '-rf', WORK ]);
	mkdir(WORK);
	for (let d in [ 'config', 'init.d', 'protonvpn' ])
		mkdir(WORK + '/' + d);
	M.paths.confdir = WORK + '/config';
	M.paths.initd = WORK + '/init.d';
	M.paths.proton_state = WORK + '/protonvpn';
	M.paths.rt_tables = RT_TABLES;
	unlink(R.STORE);
	unlink(STATE + '/proton.json');
	unlink(STATE + '/nord.json');

	let expected = burrow_router(which);
	let rt_expected = readfile(RT_TABLES);
	let legacy = to_legacy(expected, which);
	writefile(RT_TABLES, legacy_rt_tables(rt_expected, which));

	global.MOCK_UCI = legacy;
	global.MOCK_UCI.burrow = opts.burrow || burrow_default();
	if (which.proton) {
		global.MOCK_UCI.protonvpn = proton_config(opts.version != null ? opts.version : 3, which.auto);
		writefile(WORK + '/config/protonvpn', '');
		writefile(WORK + '/protonvpn/session.json', sprintf('%J', K.session));
		let certs = {
			main: { serial: '4096', expires_at: NOW + 300 * 86400, refresh_at: NOW + 200 * 86400,
				key_seed: K.seed_main, created_at: NOW - 86400 },
			media: { serial: '4097', expires_at: NOW + 300 * 86400, refresh_at: NOW + 200 * 86400,
				key_seed: K.seed_media, created_at: NOW - 86400 }
		};
		if (opts.legacy_seed) {
			// The oldest installs: the seed itself on the interface, none kept.
			delete certs.main.key_seed;
			global.MOCK_UCI.network.protonvpn.private_key = K.seed_main;
		}
		writefile(WORK + '/protonvpn/certificate.json', sprintf('%J', certs));
	}
	if (which.nord) {
		global.MOCK_UCI.nordvpn = nord_config();
		writefile(WORK + '/config/nordvpn', '');
	}
	return { expected: expected, rt_expected: rt_expected, uci: cursor() };
}

// ── What survives a reboot ───────────────────────────────────────────────
//
// The mock applies a uci change at once; on a router it is only staged until
// its config is committed, and a crash or a failed commit loses it. DURABLE
// is what a reboot finds: each config as last committed. Files (the old
// configs, the state, the stores, rt_tables) are durable as written.
let DURABLE = null;
function boot() {
	DURABLE = clone(global.MOCK_UCI);
}
function reboot() {
	global.MOCK_UCI = clone(DURABLE);
	// A renamed config is no longer read.
	for (let pkg in [ 'protonvpn', 'nordvpn' ])
		if (!stat(WORK + '/config/' + pkg))
			delete global.MOCK_UCI[pkg];
	DURABLE = clone(global.MOCK_UCI);
}

// A cursor whose commits make a config durable. `fault`, when given, makes
// the `at`-th call of `on` ('set', 'delete' or 'commit') fail ('fail': it
// answers as libuci does when it refuses) or the run stop there ('die').
// `calls` counts the calls of each kind.
function tracked(fault, calls) {
	let c = cursor();
	calls = calls || {};
	let hit = function(op) {
		calls[op] = (calls[op] || 0) + 1;
		if (fault && fault.on == op && fault.at == calls[op]) {
			if (fault.kind == 'die')
				die('power lost');
			return true;
		}
		return false;
	};
	return { ...c,
		set: function(a, b, o, v) {
			if (hit('set'))
				return null;
			return (v == null) ? c.set(a, b, o) : c.set(a, b, o, v);
		},
		delete: function(a, b, o) {
			if (hit('delete'))
				return null;
			return (o == null) ? c.delete(a, b) : c.delete(a, b, o);
		},
		commit: function(cfg) {
			if (hit('commit'))
				return null;
			let r = c.commit(cfg);
			if (r)
				DURABLE[cfg] = clone(global.MOCK_UCI[cfg]);
			return r;
		}
	};
}

// A config with its anonymous sections compared by content: their generated
// names differ from one build of a router to the next.
function norm(cfgs) {
	let out = {};
	for (let c, secs in cfgs) {
		if (type(secs) != 'object') {
			out[c] = secs;
			continue;
		}
		let named = {}, anon = [];
		for (let n, sec in secs) {
			if (sec['.anonymous']) {
				// By content, whatever order the options were written in.
				let x = {};
				for (let k in sort(keys(sec)))
					if (k != '.name' && k != '.index')
						x[k] = sec[k];
				push(anon, sprintf('%J', x));
			} else {
				named[n] = sec;
			}
		}
		named['(anonymous)'] = sort(anon);
		out[c] = named;
	}
	return out;
}

// Everything the migration may change, for comparing runs.
function snapshot() {
	let regs = json(readfile(R.STORE) || '{}');
	for (let n, r in regs)
		delete r.registered_at;
	let files = {};
	for (let f in [ 'config/protonvpn', 'config/nordvpn', 'protonvpn/session.json', 'protonvpn/certificate.json' ])
		files[f] = (stat(WORK + '/' + f) != null) ? 'there' : (stat(WORK + '/' + f + '.migrated') != null) ?
			'renamed' : 'absent';
	return clone({ uci: norm(global.MOCK_UCI), rt_tables: readfile(RT_TABLES), secrets: json(readfile(STATE + '/proton.json') || '{}'),
		registrations: regs, files: files });
}
function routing_of(m) {
	return { network: m.network, firewall: m.firewall, dhcp: m.dhcp };
}
function legacy_options_left() {
	let left = [];
	for (let config in [ 'network', 'firewall', 'dhcp' ])
		for (let sname, sec in global.MOCK_UCI[config])
			for (let k, v in sec)
				if (match(k, /^(protonvpn|nordvpn)_/) || v == 'protonvpn' && k == 'vpn_type' ||
				    v == 'nordvpn' && k == 'vpn_type')
					push(left, config + '.' + sname + '.' + k);
	return left;
}

for (let id in [ 'proton', 'nord' ])
	for (let d in I.provider(id).provider.capabilities.dns)
		DNS_NAME[join(' ', [ ...(d.v4 || []), ...(d.v6 || []) ])] = d.id;

// ── Both packages, side by side, Proton at config_version 3 ──────────────
{
	let w = router({ proton: true, nord: true, auto: true });
	let uci = cursor();

	let r = M.run(uci);
	ok('the migration of both packages succeeds', r.ok === true && r.results.protonvpn.ok && r.results.nordvpn.ok,
		sprintf('%J', r));
	let b = global.MOCK_UCI.burrow;

	// Instances: Proton keeps its names (and takes over the shipped main),
	// Nord's main is taken and gets the provider suffix.
	eq('Proton\'s instances keep their names, Nord\'s clashing main is main_nord', sort(keys(b)),
		[ 'main', 'main_nord', 'media' ]);
	eq('each instance names its provider', [ b.main.provider, b.media.provider, b.main_nord.provider ],
		[ 'proton', 'proton', 'nord' ]);
	eq('and points at its old interface', [ b.main.interface, b.media.interface, b.main_nord.interface ],
		[ 'protonvpn', 'pv_media', 'nordvpn' ]);
	eq('and says where it came from', [ b.main.migrated_from, b.media.migrated_from, b.main_nord.migrated_from ],
		[ 'protonvpn.main', 'protonvpn.media', 'nordvpn.main' ]);
	eq('settings come across as they were', [ b.main.locations, b.main.hop_mode, b.main.rotation_enabled,
		b.media.source_network, b.media.require_ipv6, b.main_nord.vpn_dns, b.main_nord.hop_mode ],
		[ [ 'ch', 'nl-amsterdam' ], 'standard', '1', [ 'iot' ], '1', 'threat', 'single' ]);
	eq('Nord\'s block_ipv6 becomes ipv6_mode', [ b.main_nord.ipv6_mode, b.main_nord.block_ipv6 ], [ 'block', null ]);
	eq('burrow\'s own schema stamp stays on main', b.main.config_version, '3');
	eq('the shorter refresh interval of the two wins, shared from main', b.main.cache_refresh_interval, '3600');
	eq('Proton\'s client version becomes its provider option', b.main.proton_app_version, 'linux-vpn-gtk@4.9.0');
	ok('the old bookkeeping is not copied', b.main.app_version == null && b.main_nord.config_version == null);

	// Stamps: the router is exactly what the core would have built.
	eq('no old stamp is left anywhere', legacy_options_left(), []);
	let got = routing_of(global.MOCK_UCI);
	got.network = clone(got.network);
	ok('the stale rule of an instance that no longer exists is swept', got.network.stale6 == null);
	same('network, firewall and dhcp are what burrow itself would have written', got, routing_of(w.expected));
	eq('rt_tables lines carry burrow\'s stamp', readfile(RT_TABLES), w.rt_expected);

	// The core owns it all: nothing to change, nothing to duplicate.
	uci = cursor();
	for (let i in core_settings({ proton: true, nord: true, auto: true })) {
		let det = RT.detect(uci, i.s, false);
		ok(i.s.name + ': the core sees its routing as its own', det.mode != 'manual' && det.mode != 'none', det.mode);
		let res = RT.enforce(uci, i.s);
		ok(i.s.name + ': and its enforcement changes nothing', !res.changed_network && !res.changed_firewall &&
			!res.changed_dhcp, sprintf('%J', res));
	}
	same('so nothing was duplicated', routing_of(global.MOCK_UCI), routing_of(w.expected));
	eq('the uplink pin is the core\'s', UL.pin_owner(cursor(), 'protonvpn'), 'managed');
	eq('the user\'s objects are untouched', [ global.MOCK_UCI.network.userroute, global.MOCK_UCI.network.userrule,
		global.MOCK_UCI.firewall.ssh, global.MOCK_UCI.firewall.usernote ],
		[ w.expected.network.userroute, w.expected.network.userrule, w.expected.firewall.ssh,
		  w.expected.firewall.usernote ]);

	// State.
	let secrets = json(readfile(STATE + '/proton.json') || '{}');
	eq('Proton\'s session is the provider\'s', secrets.provider.session, K.session);
	eq('each instance\'s seed is in its secret scope', [ secrets.instances.main.key_seed,
		secrets.instances.media.key_seed ], [ K.seed_main, K.seed_media ]);
	ok('the secret store is root-only', (stat(STATE + '/proton.json').mode & 0o777) == 0o600);
	let rm = R.read('main'), rn = R.read('main_nord');
	ok('the certificate is the core\'s registration record', rm.provider == 'proton' && rm.registration.id == '4096' &&
		rm.registration.refresh_at == NOW + 200 * 86400 && sprintf('%J', rm.registration.addresses) ==
		sprintf('%J', global.MOCK_UCI.network.protonvpn.addresses), sprintf('%J', rm));
	ok('in force already: nothing owed for a tunnel that is up', rm.gen === 1 && rm.active_gen === 1 && !R.owed(rm) &&
		A.owes_activation(cursor(), 'main') === false);
	ok('and not due for renewal before its time', !R.due(rm, NOW));
	ok('Nord\'s assigned key gets a record from its interface', rn.provider == 'nord' &&
		sprintf('%J', rn.registration.addresses) == '[ "10.5.0.2/16" ]' && rn.gen === 1 && rn.active_gen === 1);
	ok('no private key reached the registration store', index(readfile(R.STORE), K.proton) < 0 &&
		index(readfile(R.STORE), K.nord) < 0);
	ok('the keys stay on the interfaces', global.MOCK_UCI.network.protonvpn.private_key == K.proton &&
		global.MOCK_UCI.network.nordvpn.private_key == K.nord);
	ok('Nord has no stored token to move', stat(STATE + '/nord.json') == null);
	ok('the old configs and state are renamed, not deleted', stat(WORK + '/config/protonvpn.migrated') != null &&
		stat(WORK + '/config/nordvpn.migrated') != null && stat(WORK + '/config/protonvpn') == null &&
		stat(WORK + '/protonvpn/session.json.migrated') != null &&
		stat(WORK + '/protonvpn/certificate.json.migrated') != null);
	let res = I.resolve(cursor(), 'main');
	ok('the migrated instance resolves to its provider', res.ok === true && res.provider.id == 'proton' &&
		res.s.interface == 'protonvpn', sprintf('%J', res.error));

	// Idempotent. (The old configs are renamed away on a router: the cursor
	// no longer sees them.)
	delete global.MOCK_UCI.protonvpn;
	delete global.MOCK_UCI.nordvpn;
	let after = snapshot();
	let again = M.run(cursor());
	ok('a second run has nothing to do', again.ok === true && again.results.protonvpn.skipped != null &&
		again.results.nordvpn.skipped != null, sprintf('%J', again));
	same('and changes nothing', snapshot(), after);

	// A run that died before renaming the old config does it all again,
	// without duplicating anything.
	rename(WORK + '/config/protonvpn.migrated', WORK + '/config/protonvpn');
	rename(WORK + '/config/nordvpn.migrated', WORK + '/config/nordvpn');
	rename(WORK + '/protonvpn/session.json.migrated', WORK + '/protonvpn/session.json');
	global.MOCK_UCI.protonvpn = proton_config(3);
	global.MOCK_UCI.nordvpn = nord_config();
	let redo = M.run(cursor());
	delete global.MOCK_UCI.protonvpn;
	delete global.MOCK_UCI.nordvpn;
	let s2 = snapshot();
	ok('a run repeated over a finished one succeeds', redo.ok === true, sprintf('%J', redo));
	same('and ends where the first one did', s2, after);
}

// ── Cut short or refused anywhere: nothing lost, the next run finishes ───
//
// Every uci write and commit of a whole run, in turn, either stops the run
// there (a crash: staged changes are lost) or is refused. Either way the run
// does not succeed, the package it was on keeps its old config and state for
// the next run, nothing staged survives the reboot, and the run after the
// reboot ends exactly where an uninterrupted one does.
function fault_sweep(label, which, opts, ops) {
	let w = router(which, opts);
	boot();
	let calls = {};
	M.run(tracked(null, calls));
	reboot();
	let reference = snapshot();
	if (!(opts || {}).legacy_seed)
		same(label + ': after a reboot, network, firewall and dhcp are what burrow itself would have written',
			routing_of(norm(global.MOCK_UCI)), routing_of(norm(w.expected)));
	let bad = [], total = 0;
	for (let op in ops)
		for (let kind in [ 'die', 'fail' ])
			for (let k = 1; k <= (calls[op] || 0); k++) {
				total++;
				router(which, opts);
				boot();
				let r = M.run(tracked({ kind: kind, on: op, at: k }));
				let failed = null;
				for (let pkg, res in r.results)
					if (res.error)
						failed = pkg;
				let why = [];
				if (r.ok || failed == null)
					push(why, 'the run succeeded');
				else if (!stat(WORK + '/config/' + failed))
					push(why, 'the old config of ' + failed + ' was retired');
				else if (failed == 'protonvpn' && !stat(WORK + '/protonvpn/certificate.json'))
					push(why, 'the old Proton state was retired');
				reboot();
				let again = M.run(tracked());
				reboot();
				let d = diff(snapshot(), reference);
				if (!again.ok)
					push(why, sprintf('the next run failed: %J', again.results));
				if (length(d))
					push(why, join('; ', slice(d, 0, 3)));
				if (length(why))
					push(bad, sprintf('%s %s #%d: %s', kind, op, k, join(' / ', why)));
			}
	ok(sprintf('%s: each of %d writes and commits, failing or cut short, keeps the old config for the next run, ' +
		'which ends as if nothing happened', label, total), total > 20 && !length(bad), join('\n         ', slice(bad, 0, 6)));
}
fault_sweep('both packages', { proton: true, nord: true, auto: true }, null, [ 'commit', 'set', 'delete' ]);
fault_sweep('the oldest Proton install', { proton: true }, { legacy_seed: true }, [ 'commit', 'set' ]);

// Between a move that failed part way and its retry, the router runs: the
// instances burrow already had are enforced as usual. Whatever the move made
// burrow's must have an instance behind it by then, or that enforcement
// takes it for an orphan — the kill switch of the old automatic instance
// first. Here burrow already has a Nord instance (steered, so it puts no
// LAN-wide rule of its own in), and every commit of the move fails or is cut
// short in turn.
function lan_rejects() {
	let v4 = false, v6 = false;
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec['.type'] == 'rule' && sec.src == 'lan' && sec.dest == 'wan' && sec.target == 'REJECT') {
			if (sec.family == 'ipv6')
				v6 = true;
			else
				v4 = true;
		}
	return v4 && v6;
}
function with_nord_instance() {
	let mine = burrow_default();
	mine.main = { '.type': 'instance', provider: 'nord', enabled: '1', interface: 'wgn', auto_routing: '0',
		routing_table: 'tn', source_network: [ 'guest' ], killswitch: '1', ipv6_mode: 'block', config_version: '3' };
	router({ proton: true, auto: true }, { burrow: mine });
	global.MOCK_UCI.network.wgn = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: K.nord,
		addresses: [ '10.5.0.2/16' ] };
	global.MOCK_UCI.network.peer_wgn = { '.type': 'wireguard_wgn', interface: 'wgn', public_key: K.peer,
		endpoint_host: '192.0.2.7', endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ] };
	// The burrow instance as it already runs on the router.
	RT.enforce(cursor(), CMN.load_settings(cursor(), 'main'));
}
{
	with_nord_instance();
	boot();
	let calls = {};
	M.run(tracked(null, calls));
	let bad = [], total = 0;
	for (let kind in [ 'fail', 'die' ])
		for (let k = 1; k <= calls.commit; k++) {
			total++;
			with_nord_instance();
			boot();
			let r = M.run(tracked({ kind: kind, on: 'commit', at: k }));
			reboot();
			let pending = global.MOCK_UCI.burrow.main_proton;
			if (pending && pending.migrating == null && stat(WORK + '/config/protonvpn'))
				push(bad, sprintf('%s #%d: an instance not yet moved is not marked as moving', kind, k));
			if (pending && I.resolve(cursor(), 'main_proton').ok)
				push(bad, sprintf('%s #%d: an instance still moving is runnable', kind, k));
			// The router runs meanwhile.
			RT.enforce(cursor(), CMN.load_settings(cursor(), 'main'));
			if (pending)
				RT.enforce(cursor(), CMN.load_settings(cursor(), 'main_proton'));
			if (!lan_rejects())
				push(bad, sprintf('%s #%d: the LAN lost its kill switch before the retry', kind, k));
			let again = M.run(tracked());
			reboot();
			RT.enforce(cursor(), CMN.load_settings(cursor(), 'main'));
			RT.enforce(cursor(), CMN.load_settings(cursor(), 'main_proton'));
			let rules = [];
			for (let n, sec in global.MOCK_UCI.firewall)
				if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
					push(rules, sec.burrow_role + '@' + sec.burrow_iface);
			if (!again.ok || sprintf('%J', sort(rules)) != '[ "ipv6block@protonvpn", "killswitch@protonvpn" ]' ||
			    global.MOCK_UCI.burrow.main_proton.migrating != null || !lan_rejects())
				push(bad, sprintf('%s #%d: the retry ended with %J %J', kind, k, again.results, rules));
		}
	ok(sprintf('a move failing or cut short at any of its %d commits leaves the LAN protected while burrow ' +
		'runs until the retry, which completes it', calls.commit), total >= 10 && !length(bad),
		join('\n         ', slice(bad, 0, 6)));

	// The instance being moved: configured, owning its objects, left alone.
	with_nord_instance();
	boot();
	let t = tracked();
	let imported = false;
	let real_commit = t.commit;
	t.commit = function(cfg) {
		// Refuse everything after the instances were committed.
		if (imported)
			return null;
		let r = real_commit(cfg);
		if (cfg == 'burrow')
			imported = true;
		return r;
	};
	M.run(t);
	reboot();
	let p = global.MOCK_UCI.burrow.main_proton || {};
	eq('an instance the move has not finished is configured and marked as moving', [ p.migrated_from, p.migrating ],
		[ 'protonvpn.main', 'protonvpn' ]);
	let res = I.resolve(cursor(), 'main_proton');
	ok('the core does not run it', res.ok === false && index(res.error, 'being moved') >= 0, res.error);
	let e = RT.enforce(cursor(), CMN.load_settings(cursor(), 'main_proton'));
	ok('nor enforce its routing', !e.changed_network && !e.changed_firewall && !e.changed_dhcp);
}

{
	// Commits that all fail: nothing of the migration is durable.
	router({ proton: true, nord: true, auto: true });
	boot();
	let initial = clone(DURABLE);
	let t = tracked();
	t.commit = function() { return null; };
	let r = M.run(t);
	ok('with every commit refused, the migration fails', r.ok === false && r.results.protonvpn.error != null,
		sprintf('%J', r.results));
	same('and nothing it staged became durable', DURABLE, initial);
	ok('and both old configs and the old state are where they were', stat(WORK + '/config/protonvpn') != null &&
		stat(WORK + '/config/nordvpn') != null && stat(WORK + '/protonvpn/session.json') != null &&
		stat(WORK + '/protonvpn/certificate.json') != null);
	ok('the package after the failed one waits for the next run', r.results.nordvpn.waiting != null);
	ok('the diagnostic says what failed and never a key', index(r.results.protonvpn.error, 'could not commit') >= 0 &&
		index(r.results.protonvpn.error, K.proton) < 0, r.results.protonvpn.error);
}

// ── The oldest Proton installs: the seed is stored before the key changes ─
function derive(seed) {
	let d = CTX.run_tool([ 'openssl', 'dgst', '-sha512', '-binary' ], b64dec(seed));
	return b64enc(substr(d.stdout, 0, 32));
}
function stored_seed(inst) {
	let d = json(readfile(STATE + '/proton.json') || '{}');
	return (d.instances && d.instances[inst]) ? d.instances[inst].key_seed : null;
}
{
	let want = derive(K.seed_main);
	let real = CTX.store_update;

	router({ proton: true }, { legacy_seed: true });
	boot();
	CTX.store_update = function() { return false; };
	let r = M.run(tracked());
	CTX.store_update = real;
	reboot();
	ok('a secret store that cannot be written fails the migration', r.ok === false &&
		index(r.results.protonvpn.error, 'secret store') >= 0, sprintf('%J', r.results));
	eq('and the interface still holds the seed: nothing was derived from it', global.MOCK_UCI.network.protonvpn.private_key,
		K.seed_main);
	ok('the old config and certificate are kept for the next run', stat(WORK + '/config/protonvpn') != null &&
		stat(WORK + '/protonvpn/certificate.json') != null);
	r = M.run(tracked());
	reboot();
	ok('the next run succeeds', r.ok === true, sprintf('%J', r.results));
	eq('with the key derived once', global.MOCK_UCI.network.protonvpn.private_key, want);
	eq('and the original seed stored', stored_seed('main'), K.seed_main);

	// Cut short right after the seed was stored, before the interface changed.
	router({ proton: true }, { legacy_seed: true });
	boot();
	CTX.store_update = function(id, opts, say, fn) {
		real(id, opts, say, fn);
		die('power lost');
	};
	M.run(tracked());
	CTX.store_update = real;
	reboot();
	eq('cut short after storing the seed, the interface still holds it', global.MOCK_UCI.network.protonvpn.private_key,
		K.seed_main);
	r = M.run(tracked());
	reboot();
	eq('and the next run derives the key from the stored seed, once', [ r.ok, global.MOCK_UCI.network.protonvpn.private_key,
		stored_seed('main') ], [ true, want, K.seed_main ]);

	// Cut short after the derived key was committed, before anything was
	// renamed: the certificate still has no seed and the interface holds the
	// derived key. The stored seed wins; the derived key is not hashed again.
	router({ proton: true }, { legacy_seed: true });
	boot();
	let real_record = R.record;
	R.record = function() { die('power lost'); };
	M.run(tracked());
	R.record = real_record;
	reboot();
	eq('cut short after the key was replaced, the interface holds the derived key',
		global.MOCK_UCI.network.protonvpn.private_key, want);
	ok('with the old config and certificate still there', stat(WORK + '/config/protonvpn') != null &&
		stat(WORK + '/protonvpn/certificate.json') != null);
	r = M.run(tracked());
	reboot();
	eq('a second run does not change the key again', [ r.ok, global.MOCK_UCI.network.protonvpn.private_key,
		stored_seed('main') ], [ true, want, K.seed_main ]);
	ok('and its registration is in force', (R.read('main') || {}).active_gen === 1 && !R.owed(R.read('main')));
}

// ── A registration is marked in force, or the migration fails ────────────
{
	let real = R.mark_active;

	router({ proton: true });
	boot();
	R.mark_active = function() { die('power lost'); };
	M.run(tracked());
	R.mark_active = real;
	reboot();
	let rec = R.read('main');
	ok('cut short between the record and its mark, the record is there unmarked', rec != null && rec.active_gen == null &&
		R.owed(rec), sprintf('%J', rec));
	let r = M.run(tracked());
	reboot();
	rec = R.read('main');
	ok('the next run marks it: nothing is owed', r.ok === true && rec.active_gen === 1 && rec.gen === 1 && !R.owed(rec),
		sprintf('%J', rec));

	for (let how in [ 'refused', 'silent' ]) {
		router({ nord: true });
		boot();
		R.mark_active = (how == 'refused') ? function() { return false; } : function() { return true; };
		r = M.run(tracked());
		R.mark_active = real;
		ok(sprintf('a mark that is %s fails the migration and keeps the old config', how), r.ok === false &&
			stat(WORK + '/config/nordvpn') != null, sprintf('%J', r.results));
	}

	// A record that is not the migration's (another provider's, or a newer
	// generation) is left as it is.
	router({ nord: true });
	R.record('main', 'proton', { id: '77', addresses: [ '10.2.0.2/32' ] }, null, null, 3);
	R.mark_active('main', 3);
	let before = R.read('main');
	r = M.run(tracked());
	let after = R.read('main');
	ok('a record that is not the migration\'s is left alone', r.ok === true && after.gen === 3 &&
		after.provider == 'proton' && after.registered_at == before.registered_at, sprintf('%J', after));
}

// ── Old state that is there but cannot be used ───────────────────────────
{
	let cases = [
		[ 'certificate.json', 'not JSON', '{"main":' ],
		[ 'certificate.json', 'not an object', '[ 1 ]' ],
		[ 'certificate.json', 'an entry that is no object', '{ "main": "4096" }' ],
		[ 'certificate.json', 'an entry with neither a serial nor a seed', '{ "main": { "expires_at": 1 } }' ],
		[ 'certificate.json', 'a serial that is no serial', sprintf('{ "main": { "serial": true, "key_seed": "%s" } }',
			K.seed_main) ],
		[ 'certificate.json', 'a seed that is no seed', '{ "main": { "serial": "4096", "key_seed": "short" } }' ],
		[ 'certificate.json', 'an expiry that is no time', '{ "main": { "serial": "4096", "expires_at": "soon" } }' ],
		[ 'certificate.json', 'a directory', null ],
		[ 'session.json', 'not JSON', '{"uid":' ],
		[ 'session.json', 'not an object', '[ ]' ],
		[ 'session.json', 'a session without its refresh token', '{ "uid": "u", "access_token": "a" }' ],
		[ 'session.json', 'an expiry that is no time', sprintf('%J', { ...K.session, access_expires_at: 'later' }) ],
		[ 'certificate.json', 'a bad entry beside a seed', sprintf('%J', { media: { serial: 1, key_seed: K.seed_media },
			main: { serial: '4096', key_seed: K.seed_main, refresh_at: 'x' } }) ]
	];
	let errs = [];
	for (let c in cases) {
		router({ proton: true });
		let path = WORK + '/protonvpn/' + c[0];
		unlink(path);
		if (c[2] == null)
			mkdir(path);
		else
			writefile(path, c[2]);
		boot();
		let initial = clone(DURABLE);
		let r = M.run(tracked());
		let err = r.results.protonvpn.error || '';
		push(errs, err);
		ok(sprintf('%s holding %s fails the migration, naming the file', c[0], c[1]), r.ok === false &&
			index(err, c[0]) >= 0, err);
		ok(sprintf('%s holding %s: nothing is converted, and config and state stay for the next run', c[0], c[1]),
			sprintf('%J', DURABLE) == sprintf('%J', initial) && stat(WORK + '/config/protonvpn') != null &&
			stat(path) != null && stat(path + '.migrated') == null && stat(STATE + '/proton.json') == null);
	}
	let leaked = filter([ K.session.uid, K.session.access_token, K.session.refresh_token, K.seed_main, K.seed_media ],
		(v) => index(join('\n', errs), v) >= 0);
	ok('no diagnostic carries a token or a seed', length(errs) == length(cases) && !length(leaked), sprintf('%J', leaked));

	// An install that never signed in has no state at all: that is fine.
	router({ proton: true });
	unlink(WORK + '/protonvpn/session.json');
	unlink(WORK + '/protonvpn/certificate.json');
	let r = M.run(tracked());
	ok('an install without state migrates', r.ok === true && global.MOCK_UCI.burrow.main.provider == 'proton',
		sprintf('%J', r.results));
	ok('with no registration and no session to move', R.read('main') == null && stored_seed('main') == null &&
		(json(readfile(STATE + '/proton.json') || '{}').provider || {}).session == null);
}

// ── Certificates Proton knew no metadata of ──────────────────────────────
// Proton's repair of the oldest installs wrote only { key_seed } for an
// instance, and a certificate whose serial and times the API left out was
// written as serial null, times 0. Both migrate: the seed to the instance's
// secrets, and a record in force that is due for renewal at once, so the
// daemon re-registers the same seed and the key never changes.
for (let shape in [ 'seed only', 'serial and times unknown' ]) {
	router({ proton: true });
	let certs = json(readfile(WORK + '/protonvpn/certificate.json'));
	certs.main = (shape == 'seed only') ? { key_seed: K.seed_main } :
		{ serial: null, expires_at: 0, refresh_at: 0, key_seed: K.seed_main, created_at: NOW - 86400 };
	writefile(WORK + '/protonvpn/certificate.json', sprintf('%J', certs));
	let r = M.run(tracked());
	let rec = R.read('main');
	ok(sprintf('a certificate entry with %s migrates', shape), r.ok === true, sprintf('%J', r.results));
	eq(sprintf('%s: the seed is the instance\'s, the key on the interface unchanged', shape),
		[ stored_seed('main'), global.MOCK_UCI.network.protonvpn.private_key ], [ K.seed_main, K.proton ]);
	ok(sprintf('%s: its record is in force, without a certificate id', shape), rec != null && rec.provider == 'proton' &&
		rec.registration.id == null && rec.gen === 1 && rec.active_gen === 1 && !R.owed(rec), sprintf('%J', rec));
	ok(sprintf('%s: and due for renewal at once, which re-registers the same seed', shape), R.due(rec, time()) &&
		!R.due(R.read('media'), time()));
	// A repeated run over it changes nothing.
	delete global.MOCK_UCI.protonvpn;
	let before = snapshot();
	rename(WORK + '/config/protonvpn.migrated', WORK + '/config/protonvpn');
	global.MOCK_UCI.protonvpn = proton_config(3);
	r = M.run(tracked());
	delete global.MOCK_UCI.protonvpn;
	let d = diff(snapshot(), before);
	ok(sprintf('%s: a repeated run ends where the first one did', shape), r.ok === true && !length(d), join('; ', d));
}

// ── Section names: decided before anything is converted ──────────────────
{
	// burrow already has an instance with a 32-character name that an old
	// instance shares: the alternate is cut to fit.
	let long = 'abcdefghij_klmnopqrst_uvwxyz_123';
	let mine = burrow_default();
	mine[long] = { '.type': 'instance', provider: 'nord', interface: 'wgmine' };
	router({ proton: true }, { burrow: mine });
	global.MOCK_UCI.protonvpn[long] = { '.type': 'instance', enabled: '0', interface: 'pv_long' };
	let r = M.run(tracked());
	let want = substr(long, 0, 32 - length('_proton')) + '_proton';
	ok('a 32-character name that is taken gets an alternate cut to 32 characters', r.ok === true &&
		length(want) == 32 && (global.MOCK_UCI.burrow[want] || {}).migrated_from == 'protonvpn.' + long,
		sprintf('%J', r.results));
	ok('and the instance already there is untouched', global.MOCK_UCI.burrow[long].interface == 'wgmine');

	// Names given to one instance are not given to another.
	mine = burrow_default();
	mine.x = { '.type': 'instance', provider: 'nord', interface: 'wgx' };
	router({ proton: true }, { burrow: mine });
	global.MOCK_UCI.protonvpn.x = { '.type': 'instance', enabled: '0', interface: 'pv_x' };
	global.MOCK_UCI.protonvpn.x_proton = { '.type': 'instance', enabled: '0', interface: 'pv_xp' };
	r = M.run(tracked());
	let b = global.MOCK_UCI.burrow;
	eq('two old instances never land in one section', [ r.ok, (b.x_proton || {}).migrated_from,
		(b.x_proton_proton || {}).migrated_from, b.x.interface ],
		[ true, 'protonvpn.x', 'protonvpn.x_proton', 'wgx' ]);

	// No name to be found: nothing is converted at all.
	mine = burrow_default();
	mine.main.provider = 'nord';
	mine.main.interface = 'wgmine';
	for (let n in [ 'main_proton', ...map([ 2, 3, 4, 5, 6, 7, 8, 9 ], (i) => 'main_proton' + i) ])
		mine[n] = { '.type': 'instance', provider: 'nord', interface: 'wg' + n };
	for (let i = 10; i <= 99; i++)
		mine['main_proton' + i] = { '.type': 'instance', provider: 'nord', interface: 'wgp' + i };
	router({ proton: true }, { burrow: mine });
	boot();
	let initial = clone(DURABLE);
	r = M.run(tracked());
	ok('when no section name is free, the migration fails before converting anything', r.ok === false &&
		index(r.results.protonvpn.error, 'no free section name') >= 0, sprintf('%J', r.results));
	delete initial.network.stale6;
	same('the stamps are all still the old package\'s', { network: DURABLE.network, firewall: DURABLE.firewall,
		dhcp: DURABLE.dhcp, burrow: DURABLE.burrow }, { network: initial.network, firewall: initial.firewall,
		dhcp: initial.dhcp, burrow: initial.burrow });
	ok('and the old config, state and registrations are where they were', stat(WORK + '/config/protonvpn') != null &&
		stat(WORK + '/protonvpn/certificate.json') != null && R.read('main') == null);
}

// ── Shared options: what the old package actually ran with ───────────────
{
	// Proton read its shared options from 'globals' when it had one.
	router({ proton: true });
	let pv = global.MOCK_UCI.protonvpn;
	pv.globals = { '.type': 'globals', cache_dir: '/tmp/actual-cache', cache_refresh_interval: '7200',
		app_version: 'linux-vpn-gtk@4.9.9' };
	pv.main.cache_dir = '/tmp/stale-main-cache';
	pv.media.cache_dir = '/tmp/media-cache';
	M.run(tracked());
	let b = global.MOCK_UCI.burrow;
	eq('the old globals section is what counts, not a stale value on main', [ b.main.cache_dir,
		b.main.cache_refresh_interval, b.main.proton_app_version ], [ '/tmp/actual-cache', '7200', 'linux-vpn-gtk@4.9.9' ]);
	ok('and no instance carries a copy of a shared option', b.media.cache_dir == null &&
		b.media.cache_refresh_interval == null);

	// A globals section without a cache directory: the old package used none.
	router({ proton: true });
	pv = global.MOCK_UCI.protonvpn;
	pv.globals = { '.type': 'globals', cache_refresh_interval: '7200' };
	pv.main.cache_dir = '/tmp/stale-main-cache';
	M.run(tracked());
	eq('a value the old package never read is not taken', global.MOCK_UCI.burrow.main.cache_dir || '', '');

	// burrow set up before: its own values win.
	let mine = burrow_default();
	mine.main.provider = 'nord';
	mine.main.interface = 'wgmine';
	mine.main.cache_dir = '/srv/mine';
	mine.main.cache_refresh_interval = '1800';
	router({ proton: true }, { burrow: mine });
	global.MOCK_UCI.protonvpn.globals = { '.type': 'globals', cache_dir: '/tmp/actual-cache',
		cache_refresh_interval: '43200' };
	M.run(tracked());
	b = global.MOCK_UCI.burrow;
	eq('values burrow was already set up with win', [ b.main.cache_dir, b.main.cache_refresh_interval ],
		[ '/srv/mine', '1800' ]);

	// Two old packages: the first one's cache directory stays, and the
	// shorter refresh interval.
	router({ proton: true, nord: true, auto: true });
	global.MOCK_UCI.protonvpn.main.cache_dir = '/tmp/pv-cache';
	global.MOCK_UCI.nordvpn.main.cache_dir = '/tmp/nord-cache';
	global.MOCK_UCI.protonvpn.main.cache_refresh_interval = '600';
	M.run(tracked());
	b = global.MOCK_UCI.burrow;
	eq('of two old packages, the first one\'s cache directory and the shorter interval', [ b.main.cache_dir,
		b.main.cache_refresh_interval ], [ '/tmp/pv-cache', '600' ]);
	ok('a shared option copied out of one is never mistaken for burrow\'s own', b.main_nord.cache_dir == null);
}

// ── Every Proton schema version, and the oldest key derivation ───────────
for (let v in [ 0, 1, 2, 3 ]) {
	router({ proton: true }, { version: v });
	let r = M.run(cursor());
	let b = global.MOCK_UCI.burrow;
	ok(sprintf('Proton config_version %d migrates', v), r.ok === true && b.main.provider == 'proton', sprintf('%J', r));
	eq(sprintf('config_version %d: ipv6_mode as Proton\'s own migration would set it', v),
		[ b.main.ipv6_mode, b.media.ipv6_mode, b.main.block_ipv6 ],
		(v == 0) ? [ 'block', 'off', null ] : (v == 1) ? [ 'block', 'auto', null ] : [ 'block', 'auto', null ]);
	ok(sprintf('config_version %d: the stale rule is swept', v), global.MOCK_UCI.network.stale6 == null);
	eq(sprintf('config_version %d: no old stamp is left', v), legacy_options_left(), []);
}
{
	router({ proton: true }, { legacy_seed: true });
	let r = M.run(cursor());
	let want = CTX.run_tool([ 'openssl', 'dgst', '-sha512', '-binary' ], b64dec(K.seed_main));
	let derived = b64enc(substr(want.stdout, 0, 32));
	ok('an install that kept the seed on the interface migrates', r.ok === true, sprintf('%J', r));
	eq('the interface gets the key derived from it', global.MOCK_UCI.network.protonvpn.private_key, derived);
	eq('and the seed moves to the secret store', json(readfile(STATE + '/proton.json')).instances.main.key_seed,
		K.seed_main);
}

// ── One package alone ────────────────────────────────────────────────────
{
	let w = router({ nord: true });
	let r = M.run(cursor());
	let b = global.MOCK_UCI.burrow;
	ok('Nord alone migrates into main', r.ok === true && r.results.protonvpn.skipped != null &&
		b.main.provider == 'nord' && b.main.migrated_from == 'nordvpn.main', sprintf('%J', b));
	same('its routing is what burrow would have written', routing_of(global.MOCK_UCI), routing_of(w.expected));
	w = router({ proton: true, auto: true });
	// The fixture's teeth: before the migration the core does not recognize
	// the old package's objects as its own and builds its own beside them.
	let probe = clone(global.MOCK_UCI);
	let main_s = core_settings({ proton: true, auto: true })[0].s;
	let det0 = RT.detect(cursor(), main_s, false);
	RT.enforce(cursor(), main_s);
	let ks = 0;
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_role == 'killswitch' || sec.protonvpn_role == 'killswitch')
			ks++;
	ok('unmigrated, the core does not see the old objects as its own (it takes them for a manual scheme, ' +
		'or builds its own beside them)', det0.mode == 'manual' || ks >= 2, sprintf('%J', [ det0.mode, ks ]));
	global.MOCK_UCI = probe;
	r = M.run(cursor());
	ok('Proton alone, with automatic routing for the whole LAN beside a steered instance, migrates', r.ok === true &&
		r.results.nordvpn.skipped != null && sprintf('%J', sort(keys(global.MOCK_UCI.burrow))) == '[ "main", "media" ]',
		sprintf('%J', r));
	let auto_rules = function() {
		let out = [];
		for (let n, sec in global.MOCK_UCI.firewall)
			if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
				push(out, sec.burrow_role + '@' + sec.burrow_iface);
		return sort(out);
	};
	eq('the global kill switch and IPv6 block go to the automatic instance', auto_rules(),
		[ 'ipv6block@protonvpn', 'killswitch@protonvpn' ]);
	// The steered instance first: it must leave them be.
	let settings = core_settings({ proton: true, auto: true });
	let changed = false;
	for (let i in [ settings[1], settings[0], settings[1] ]) {
		let res = RT.enforce(cursor(), i.s);
		if (res.changed_network || res.changed_firewall)
			changed = true;
	}
	ok('and the core sees them as the automatic instance\'s: enforcement in any order changes nothing', !changed &&
		RT.detect(cursor(), main_s, false).killswitch);
	same('and its routing is what burrow would have written', routing_of(global.MOCK_UCI), routing_of(w.expected));

	// An old package's rule no instance of it wants any more (its automatic
	// instance switched the kill switch off and the rule outlived it): left
	// without an owner, and the core's next enforcement removes it.
	router({ proton: true, auto: true });
	global.MOCK_UCI.protonvpn.main.killswitch = '0';
	r = M.run(cursor());
	eq('a rule no old instance wants is left unattributed', auto_rules(), [ 'ipv6block@protonvpn', 'killswitch@null' ]);
	let off = { ...main_s, killswitch: false };
	RT.enforce(cursor(), settings[1].s);
	eq('and the next enforcement removes it, as the old package would have', auto_rules(),
		[ 'ipv6block@protonvpn' ]);
	RT.enforce(cursor(), off);
	eq('while the automatic instance keeps the IPv6 block it still wants', auto_rules(), [ 'ipv6block@protonvpn' ]);

	// A disabled automatic instance wants neither.
	router({ proton: true, auto: true });
	global.MOCK_UCI.protonvpn.main.enabled = '0';
	M.run(cursor());
	eq('a disabled old instance is given neither rule', auto_rules(), [ 'ipv6block@null', 'killswitch@null' ]);
	RT.enforce(cursor(), settings[1].s);
	eq('and the next enforcement removes both', auto_rules(), []);

	// `auto_routing` set is not automatic routing: an instance with a route
	// of its own is manual (as the core decides it). Here Proton's main has
	// one, and media is the instance in effective automatic mode that wants
	// both rules. Given to main, they would go on main's first enforcement
	// and the LAN would be without them until media's.
	let lan_blocked = function() {
		let v4 = false, v6 = false;
		for (let n, sec in global.MOCK_UCI.firewall)
			if (sec['.type'] == 'rule' && sec.src == 'lan' && sec.dest == 'wan' && sec.target == 'REJECT') {
				if (sec.family == 'ipv6')
					v6 = true;
				else
					v4 = true;
			}
		return v4 && v6;
	};
	let manual_main = function(media_auto) {
		router({ proton: true, auto: true });
		global.MOCK_UCI.network.pv_userroute = { '.type': 'route', interface: 'protonvpn', target: '10.99.0.0/16' };
		if (media_auto)
			global.MOCK_UCI.protonvpn.media.auto_routing = '1';
		return M.run(cursor());
	};
	let modes = function() {
		let c = cursor();
		return map([ 'main', 'media' ], (n) => RT.detect(c, CMN.load_settings(c, n), false).mode);
	};
	r = manual_main(true);
	eq('a manual main beside an automatic media migrates, the modes as the core sees them', [ r.ok, ...modes() ],
		[ true, 'manual', 'auto' ]);
	eq('and the rules go to the instance that is provably automatic', auto_rules(),
		[ 'ipv6block@pv_media', 'killswitch@pv_media' ]);
	let gaps = [];
	for (let order in [ [ 'main' ], [ 'main', 'media', 'main' ], [ 'media', 'main', 'media' ],
	                    [ 'main', 'main', 'media', 'media' ] ]) {
		manual_main(true);
		for (let i = 0; i < length(order); i++) {
			RT.enforce(cursor(), CMN.load_settings(cursor(), order[i]));
			if (!lan_blocked())
				push(gaps, join(',', slice(order, 0, i + 1)));
		}
		if (sprintf('%J', auto_rules()) != '[ "ipv6block@pv_media", "killswitch@pv_media" ]')
			push(gaps, join(',', order) + ': ' + sprintf('%J', auto_rules()));
	}
	ok('in any enforcement order the LAN is never without its kill switch and IPv6 block', !length(gaps),
		join('; ', gaps));

	// No migrated instance is provably the owner: the rules stay without one,
	// and the core removes them, as no instance in automatic mode wants them.
	r = manual_main(false);
	eq('with no provable owner the rules are left unattributed', [ r.ok, ...modes(), ...auto_rules() ],
		[ true, 'manual', 'steered', 'ipv6block@null', 'killswitch@null' ]);
	RT.enforce(cursor(), CMN.load_settings(cursor(), 'main'));
	eq('and the first enforcement removes them', auto_rules(), []);
}

// ── burrow already configured: the old main gets the suffix ──────────────
{
	let mine = { main: { '.type': 'instance', provider: 'nord', enabled: '1', interface: 'wgmine',
		config_version: '3' } };
	router({ proton: true }, { burrow: mine });
	let r = M.run(cursor());
	let b = global.MOCK_UCI.burrow;
	ok('an instance already configured in burrow keeps its section', r.ok === true && b.main.interface == 'wgmine' &&
		b.main.provider == 'nord');
	ok('and the old main lands beside it', b.main_proton != null && b.main_proton.interface == 'protonvpn' &&
		b.main_proton.migrated_from == 'protonvpn.main');
	ok('with its registration under its new name', R.read('main_proton') != null && R.read('main') == null &&
		json(readfile(STATE + '/proton.json')).instances.main_proton.key_seed == K.seed_main);
}

// ── An old package still installed is left for a later run ───────────────
{
	router({ proton: true, nord: true, auto: true });
	writefile(WORK + '/init.d/protonvpn', '#!/bin/sh\n');
	let before = snapshot();
	let r = M.run(cursor());
	ok('a package still installed is not migrated yet, and the run says so', r.deferred === true &&
		r.results.protonvpn.deferred != null, sprintf('%J', r));
	ok('its config and stamps are left as they are', stat(WORK + '/config/protonvpn') != null &&
		global.MOCK_UCI.network.protonvpn.vpn_type == 'protonvpn');
	ok('the other package is migrated meanwhile', r.results.nordvpn.ok === true &&
		global.MOCK_UCI.network.nordvpn.vpn_type == 'burrow');
}

// ── Nord before its own config_version: settings on the interface ────────
{
	router({ nord: true });
	global.MOCK_UCI.nordvpn = { settings: { '.type': 'settings', cache_refresh_interval: '7200' } };
	let net = global.MOCK_UCI.network.nordvpn;
	net.nordvpn_hop_mode = 'multihop';
	net.nordvpn_country_code = 'nl';
	net.nordvpn_token = 'aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44';
	let r = M.run(cursor());
	let b = global.MOCK_UCI.burrow;
	ok('Nord\'s oldest layout migrates', r.ok === true && b.main.provider == 'nord', sprintf('%J', r));
	eq('its interface settings become the instance\'s', [ b.main.interface, b.main.hop_mode, b.main.country_code,
		b.main.auto_routing, b.main.enabled, b.main.cache_refresh_interval ],
		[ 'nordvpn', 'multihop', 'nl', '0', '1', '7200' ]);
	ok('and the token it kept on the interface is gone', global.MOCK_UCI.network.nordvpn.nordvpn_token == null);
}

system([ 'rm', '-rf', WORK ]);
unlink(R.STORE);
unlink(STATE + '/proton.json');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL LEGACY MIGRATION TESTS PASSED');
exit(fails ? 1 : 0);
