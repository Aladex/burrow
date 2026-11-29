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
function burrow_router(which) {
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
				let x = clone(sec);
				delete x['.name'];
				delete x['.index'];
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
	return clone({ uci: norm(global.MOCK_UCI), rt_tables: readfile(RT_TABLES), secrets: json(readfile(STATE + '/proton.json') || '{}'),
		registrations: regs, old_proton: stat(WORK + '/config/protonvpn') != null,
		old_nord: stat(WORK + '/config/nordvpn') != null });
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

// ── Crash at every step: the next run finishes the job ───────────────────
{
	let w = router({ proton: true, nord: true, auto: true });
	M.run(cursor());
	delete global.MOCK_UCI.protonvpn;
	delete global.MOCK_UCI.nordvpn;
	let reference = snapshot();
	let commits = 0;
	// Count the commits of a whole run.
	w = router({ proton: true, nord: true, auto: true });
	let c0 = cursor();
	let counting = { ...c0, commit: function(cfg) { commits++; return c0.commit(cfg); } };
	M.run(counting);
	let survived = 0;
	for (let k = 1; k <= commits; k++) {
		router({ proton: true, nord: true, auto: true });
		let c = cursor(), n = 0;
		let crashing = { ...c, commit: function(cfg) {
			if (++n == k)
				die('power lost');
			return c.commit(cfg);
		} };
		try {
			M.run(crashing);
		} catch (e) {
		}
		let r = M.run(cursor());
		delete global.MOCK_UCI.protonvpn;
		delete global.MOCK_UCI.nordvpn;
		let d = diff(snapshot(), reference);
		if (r.ok && !length(d))
			survived++;
		else
			printf('       - crash at commit %d: %J %s\n', k, r.ok, join('; ', slice(d, 0, 4)));
	}
	ok(sprintf('a migration cut short at any of its %d commits is finished by the next run, as if never cut', commits),
		commits > 5 && survived == commits);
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
