#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Integration test for the rpcd ubus object. loadfile()s the object and calls
// its methods against the mock uci/ubus and a fixture-built cache. This is the
// only layer the LuCI view ever talks to, so a method that silently disappears
// or stops validating its arguments breaks the UI without breaking any unit
// test. Globals `RPCD` and `KEY` are supplied by run.sh.
//
// Everything runs offline: the providers behind the methods are the test
// providers in fixtures/loader, which answer without a network, and every
// path that would start a download is taken on its refusal branch or
// detached into a program the test machine does not have.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

// Runtime scratch dir of THIS run (tests/run.sh gives each run its own, so
// two suites can execute concurrently); never the shared /tmp.
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';

import { readfile, mkdir, unlink, open } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const _cache = require('burrow.cache');
const _apply_mod = require('burrow.apply');
const _registration = require('burrow.registration');
const _instance = require('burrow.instance');
const CTX = require('burrow.ctx');

// The offline test providers: 'local' (no sign-in, no rpc table) and
// 'rpcauth' (a sign-in with a second factor, an account card, a device limit and rpc
// methods of both access classes).
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');
const SV = loadfile(HERE + '/fixtures/servers.uc')();

// Our own pid: the one process guaranteed to be alive when a 'running' apply
// record has to look live to the liveness check.
let self_pid = null;
{
	let raw = readfile('/proc/self/stat');
	if (raw)
		self_pid = int(split(trim(raw), ' ')[0]);
}

let fails = 0;
function ok(l, c) { if (c) printf('ok   %s\n', l); else { fails++; printf('FAIL %s\n', l); } }
function eq(l, g, w) {
	let gs = sprintf('%J', g), ws = sprintf('%J', w);
	ok(l, gs == ws);
	if (gs != ws)
		printf('       got:  %s\n       want: %s\n', gs, ws);
}

// The calls a provider counted in its own store (both test providers keep
// them under 'calls').
function calls(id) {
	// Kept by the provider's account (<provider>1, mocks/uci.uc adoption).
	let r = _instance.provider(id);
	return CTX.make({ provider: r.provider, scope: { kind: 'account', id: id + '1' } }).secrets.get('calls') || {};
}

// The suite shares /tmp and the state dir with the other test programs; start
// from a known-empty credential state so the "not logged in" branches are the
// ones actually taken.
for (let id in [ 'local', 'rpcauth' ]) {
	unlink(CTX.store_path(id));
	unlink(_common.fetch_status_path(id));
}
unlink(_common.APPLY_STATUS_FILE);
unlink(_common.APPLY_LOCK_FILE);
unlink(RUN + '/burrow_rotate_state_main.json');
for (let n in [ 'main', 'extra', 'bare' ])
	_registration.forget(n);

// Load the rpcd program; its top-level return is { burrow: methods }.
let obj = loadfile(RPCD)();
let m = obj ? obj.burrow : null;
ok('rpcd object present', m != null);

// 1. The method table is the ubus contract. The LuCI view calls these by name,
//    so a rename is a silent 404 in the browser rather than a build error.
{
	let expected = [
		'status', 'instances', 'providers', 'session_state', 'locations', 'servers',
		'external_ip', 'refresh_status', 'apply_status', 'account', 'devices',
		'provider_rpc',
		'login', 'refresh_session', 'logout', 'remove_device', 'provider_rpc_write',
		'key_renew', 'apply', 'apply_start', 'rotate_now', 'disconnect',
		'clear_credentials', 'create_instance', 'delete_instance', 'refresh_locations',
		'set_provider_options'
	];
	let missing = [];
	for (let name in expected)
		if (!m[name] || type(m[name].call) != 'function')
			push(missing, name);
	eq('every documented method is callable', missing, []);

	// The LuCI ACL is the other half of the contract: a method rpcd exports but
	// the ACL does not list is invisible to the browser (Permission denied),
	// and an ACL entry with no method behind it is dead configuration. Neither
	// shows up as an error anywhere else, so compare the two sets directly.
	let acl_path = HERE + '/../../luci-app-burrow/root/usr/share/rpcd/acl.d/luci-app-burrow.json';
	let acl_raw = readfile(acl_path);
	ok('the LuCI ACL file is readable', acl_raw != null);
	if (acl_raw) {
		let acl = json(acl_raw)['luci-app-burrow'];
		let granted = {};
		for (let scope in [ 'read', 'write' ])
			for (let name in acl[scope].ubus.burrow)
				granted[name] = true;
		let ungranted = [], orphaned = [];
		for (let name in keys(m))
			if (!granted[name])
				push(ungranted, name);
		for (let name in keys(granted))
			if (!m[name])
				push(orphaned, name);
		eq('every rpcd method is granted by the ACL', sort(ungranted), []);
		eq('every ACL entry has a method behind it', sort(orphaned), []);
		// A provider's own calls are split by access class: the read half
		// reaches only the read relay, so a read-only user cannot sign in,
		// sign out or run a provider's write method.
		let read_half = acl.read.ubus.burrow;
		eq('the read half of the ACL holds no write relay',
			filter([ 'provider_rpc_write', 'login', 'logout', 'remove_device', 'key_renew' ],
				(n) => index(read_half, n) >= 0), []);
		ok('and grants the read relay', index(read_half, 'provider_rpc') >= 0);
	}

	// rpcd derives the accepted argument names from the `args` template; a
	// method that takes arguments without declaring them gets them stripped.
	let undeclared = [];
	for (let name in [ 'status', 'session_state', 'locations', 'servers', 'external_ip',
	                   'refresh_status', 'account', 'devices', 'provider_rpc',
	                   'login', 'refresh_session', 'logout', 'remove_device',
	                   'provider_rpc_write', 'key_renew', 'apply', 'apply_start',
	                   'rotate_now', 'disconnect', 'clear_credentials',
	                   'create_instance', 'delete_instance', 'refresh_locations', 'create_account',
	                   'rename_account', 'delete_account', 'set_instance_account', 'set_provider_options' ])
		if (type(m[name].args) != 'object')
			push(undeclared, name);
	eq('argument-taking methods declare their schema', undeclared, []);
	eq('servers declares the location set', type(m.servers.args.locations), 'array');
	// Without these declared, rpcd strips them and every call falls back to
	// the instance's provider or arrives without its payload.
	eq('provider-scoped methods declare provider and instance',
		filter([ 'session_state', 'locations', 'servers', 'refresh_status', 'account', 'devices',
		         'provider_rpc', 'login', 'refresh_session', 'logout', 'remove_device',
		         'provider_rpc_write', 'refresh_locations' ],
			(n) => !exists(m[n].args, 'provider') || !exists(m[n].args, 'instance')), []);
	// Every method that acts on an account takes it by name.
	eq('account-scoped methods declare the account',
		filter([ 'session_state', 'locations', 'servers', 'refresh_status', 'account', 'devices',
		         'provider_rpc', 'login', 'refresh_session', 'logout', 'remove_device',
		         'provider_rpc_write', 'refresh_locations', 'create_instance', 'rename_account',
		         'delete_account', 'set_instance_account', 'set_provider_options' ],
			(n) => !exists(m[n].args, 'account')), []);
	eq('set_instance_account declares the instance, the confirmation and the preview',
		[ exists(m.set_instance_account.args, 'instance'), exists(m.set_instance_account.args, 'confirm'),
		  exists(m.set_instance_account.args, 'preview') ], [ true, true, true ]);
	eq('login declares its payload as an object', type(m.login.args.payload), 'object');
	eq('the rpc relays declare method and args',
		[ type(m.provider_rpc.args.args), type(m.provider_rpc_write.args.args),
		  exists(m.provider_rpc.args, 'method') ], [ 'object', 'object', true ]);
	ok('create_instance declares the provider', exists(m.create_instance.args, 'provider'));
}

// 1b. While the package is being removed, and while another write holds the
//     rpc write lock, every write method of the ACL refuses before it does
//     anything. The list comes from the ACL, not from the code, so a write
//     method added later and left out of the barrier fails here.
{
	let acl = json(readfile(HERE + '/../../luci-app-burrow/root/usr/share/rpcd/acl.d/luci-app-burrow.json'))['luci-app-burrow'];
	let writes = acl.write.ubus.burrow;
	ok('the ACL names write methods', length(writes) > 0);
	// Arguments a write would act on, for every method: none is let through.
	let args = { instance: 'main', provider: 'rpcauth', values: { region: 'north' }, method: 'bump', args: {},
		payload: { token: 't' }, id: 'dev-1', account: 'rpcauth1', label: 'Renamed', confirm: true };
	let seed = () => ({ burrow: { globals: { '.type': 'globals' },
		main: { '.type': 'instance', interface: 'burrow', provider: 'rpcauth', enabled: '1' } },
		network: { burrow: { '.type': 'interface', auto: '1' } }, firewall: {} });
	let refused = (why) => {
		let out = [];
		for (let name in writes) {
			global.MOCK_UCI = seed();
			let before = sprintf('%J', global.MOCK_UCI);
			let r = m[name].call({ args: args });
			if (type(r) != 'object' || r.code != 'busy' || index('' + r.error, why) < 0 ||
			    sprintf('%J', global.MOCK_UCI) != before)
				push(out, name);
		}
		return out;
	};
	_common.hold_for_uninstall();
	eq('under the removal\'s hold every write method refuses and changes nothing', refused('being removed'), []);
	unlink(_common.UNINSTALL_MARK);
	let l = _common.acquire_owned_lock(_common.RPC_WRITE_LOCK);
	ok('precondition: the rpc write lock is held', l != null);
	eq('while another write holds the rpc write lock every write method refuses', refused('another change'), []);
	_common.release_owned_lock(l);
	eq('the account write methods are among them', filter([ 'set_provider_options', 'create_account',
		'rename_account', 'delete_account', 'set_instance_account' ], (n) => index(writes, n) < 0), []);
	unlink(CTX.store_path('rpcauth'));
}

// Build a cache on disk for the read methods: seven countries, the three
// hop modes of the 'local' provider, one city with two standard servers.
let fixture_servers = [
	SV.server('NL#1', { country: 'nl', city: 'Amsterdam', ipv6: true }),
	SV.server('NL#2', { country: 'nl', city: 'Amsterdam' }),
	SV.server('JP#1', { country: 'jp', city: 'Tokyo', ipv6: true }),
	SV.server('JP#2', { country: 'jp', city: 'Osaka' }),
	SV.server('JP-DB#1', { country: 'jp', city: 'Tokyo', hop_modes: [ 'double' ], entry_country: 'ch' }),
	SV.server('FR#1', { country: 'fr', city: 'Paris' }),
	SV.server('FR-MH#1', { country: 'fr', city: 'Paris', hop_modes: [ 'multi' ], hop_port: 51821 }),
	SV.server('US#1', { country: 'us', city: 'Chicago' }),
	SV.server('CH#1', { country: 'ch', city: 'Zurich', hop_modes: [ 'standard', 'multi' ], hop_port: 51821 }),
	SV.server('SE#1', { country: 'se', city: 'Stockholm' }),
	SV.server('DE#1', { country: 'de', city: 'Berlin', ipv6: true })
];
let cache = SV.doc(fixture_servers);
let cdir = RUN + '/pvrpcd_' + time();
mkdir(cdir);
// One cache file per provider; nothing ever reads a shared one.
ok('fixture cache written', _cache.write_cache(cache, _common.cache_file_path({ cache_dir: cdir }, 'local')) == true);
eq('the cache file is named after its provider', _common.cache_file_path({ cache_dir: cdir }, 'local'),
	cdir + '/burrow_servers_local.json');

// 2. status / instances against an unconfigured instance.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir },
		main: { '.type': 'instance', interface: 'burrow', provider: 'local' },
		rpcauth1: { '.type': 'account', provider: 'rpcauth', label: 'Auth', n: '1' } },
		network: {} };
	global.MOCK_UBUS = {};

	eq('status not_configured', m.status.call({ args: { instance: 'main' } }).state, 'not_configured');
	// An unknown instance must be rejected rather than silently defaulted to
	// 'main' — the UI would otherwise show another tunnel's state.
	eq('status rejects an unknown instance',
		m.status.call({ args: { instance: 'nope' } }).error, 'no such instance');
	// A name that cannot be a section at all fails the same way.
	eq('status rejects an invalid instance name',
		m.status.call({ args: { instance: 'no way' } }).error, 'no such instance');
	// There is no default instance: an empty argument is refused, and says
	// what is missing.
	eq('status without an instance is refused', m.status.call({ args: { instance: '' } }).code, 'invalid_input');

	// build_status() is what the UI polls; it must always carry the rotation
	// block with a resolved next_run, which plain status() leaves null.
	let st = m.status.call({ args: { instance: 'main' } });
	eq('status carries the rotation block', type(st.rotation), 'object');
	eq('status resolves next_run for the UI', st.rotation.next_run, null); // rotation off
	eq('status carries routing detection', type(st.routing), 'object');
	// What an empty MTU comes to, for the page to show as it is.
	eq('status says the automatic MTU: netifd\'s default while no WAN MTU was ever read',
		[ st.routing.wan_mtu, st.routing.auto_mtu ], [ null, 1420 ]);
	global.MOCK_UCI.network.burrow = { '.type': 'interface', burrow_wan_mtu: '1460', mtu: '1500' };
	global.MOCK_UCI.burrow.main.mtu = '1500';
	eq('status says the automatic MTU: by the last WAN MTU, whatever the instance has set',
		m.status.call({ args: { instance: 'main' } }).routing.auto_mtu, 1380);
	let bounded = _instance.provider('local').provider.capabilities;
	bounded.mtu = 1320;
	eq('status says the automatic MTU: bounded by what the provider expects',
		m.status.call({ args: { instance: 'main' } }).routing.auto_mtu, 1320);
	delete bounded.mtu;
	delete global.MOCK_UCI.burrow.main.mtu;
	global.MOCK_UCI.network = {};
	eq('status names the provider', [ st.provider, st.runnable ], [ 'local', true ]);
	ok('status never leaks the private key',
		index(sprintf('%J', st), KEY) < 0);

	eq('instances lists main', length(m.instances.call().instances), 1);

	// The installed providers, for the instance form and the sign-in card.
	let pl = {};
	for (let p in m.providers.call().providers)
		pl[p.id] = p;
	ok('providers lists the installed ones',
		pl.local && pl.local.name != null && pl.local.capabilities.login == 'none' &&
		pl.rpcauth && pl.rpcauth.capabilities.device_limit == 1);
	eq('a provider\'s rpc methods carry their access',
		sort(pl.rpcauth.rpc, (a, b) => (a.name < b.name) ? -1 : 1),
		[ { name: 'bump', access: 'write' }, { name: 'echo', access: 'read' } ]);
	eq('a provider without rpc methods lists none', pl.local.rpc, []);
	ok('a provider that does not load is listed as unavailable, with why',
		pl.broken && pl.broken.unavailable === true && length(pl.broken.problems) > 0);
}

// 3. locations / servers read straight from the provider's cache document.
{
	let loc = m.locations.call({ args: { instance: 'main' } });
	eq('locations available', loc.available, true);
	eq('locations ready', loc.state, 'ready');
	eq('locations name the provider they come from', loc.provider, 'local');
	eq('locations country count', length(loc.countries), 7);
	ok('locations carry the per-mode counts for the UI',
		loc.countries[0].modes.standard != null &&
		loc.countries[0].modes.double != null &&
		loc.countries[0].modes.multi != null &&
		loc.countries[0].ipv6_count != null);
	let jp = filter(loc.countries, (c) => c.code == 'jp')[0];
	eq('the per-mode counts are the cache\'s',
		[ jp.modes.standard.count, jp.modes.double.count, jp.modes.multi.count, jp.ipv6_count ],
		[ 2, 1, 0, 1 ]);
	// The provider can be named instead of taken from the instance.
	eq('locations of a named provider', m.locations.call({ args: { provider: 'local' } }).state, 'ready');
	// Per-provider caches: another provider's list is not this one.
	eq('another account\'s provider has its own cache',
		m.locations.call({ args: { account: 'rpcauth1' } }).state, 'missing');
	eq('a provider with one account stands for it',
		m.locations.call({ args: { provider: 'rpcauth' } }).state, 'missing');
	ok('locations refuse a malformed provider id',
		m.locations.call({ args: { provider: 'Not_An_Id' } }).error != null);
	ok('locations refuse a provider that is not installed',
		index(m.locations.call({ args: { provider: 'nosuch' } }).error || '', 'not installed') >= 0);

	// Legacy single country/city call.
	eq('servers legacy city call',
		length(m.servers.call({ args: { instance: 'main', country: 'nl', city: 'nl-amsterdam',
			hop_mode: 'standard' } }).relays), 2);
	// A location set wins over country/city, mirroring how the backend selects.
	eq('servers union of two countries',
		length(m.servers.call({ args: { instance: 'main', locations: [ 'nl', 'jp' ], country: 'fr',
			hop_mode: 'standard' } }).relays), 4);
	// A city inside an already-requested country must not be counted twice.
	eq('servers union dedups a city inside its country',
		length(m.servers.call({ args: { instance: 'main', locations: [ 'nl', 'nl-amsterdam' ],
			hop_mode: 'standard' } }).relays), 2);
	// Hop mode is a hard filter: picking a server of another mode would build
	// a peer the instance cannot actually use.
	eq('servers filter the fixed-entry hop mode',
		length(m.servers.call({ args: { instance: 'main', locations: [ 'jp' ],
			hop_mode: 'double' } }).relays), 1);
	eq('servers filter the selected-entry hop mode',
		length(m.servers.call({ args: { instance: 'main', locations: [ 'fr' ], hop_mode: 'multi' } }).relays), 1);
	// Garbage entries in the set are dropped, not passed through to the cache.
	eq('servers ignore malformed location entries',
		length(m.servers.call({ args: { instance: 'main', locations: [ 'nl', 'not a code', 42 ],
			hop_mode: 'standard' } }).relays), 2);
	eq('servers with no selection return nothing',
		length(m.servers.call({ args: { instance: 'main', hop_mode: 'standard' } }).relays), 0);
	// The endpoints stay in the cache: the browser has no use for them and
	// they are what would let a compromised view build a tunnel.
	let rel = m.servers.call({ args: { instance: 'main', locations: [ 'nl' ], hop_mode: 'standard' } }).relays;
	ok('servers never expose the endpoints or the public key',
		rel[0].endpoints == null && index(sprintf('%J', rel), SV.KEY) < 0);
	ok('servers carry the grouping fields the UI needs',
		rel[0].id != null && rel[0].country != null && rel[0].city_code != null && rel[0].name != null);
	eq('servers of another provider come from its own cache',
		m.servers.call({ args: { account: 'rpcauth1', locations: [ 'nl' ] } }).available, false);

	// With no cache on disk the UI must be told to fetch, not shown an empty list.
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: RUN + '/pvrpcd_absent' };
	let none = m.locations.call({ args: { instance: 'main' } });
	eq('locations missing without a cache', none.state, 'missing');
	eq('locations unavailable without a cache', none.available, false);
	eq('servers unavailable without a cache',
		m.servers.call({ args: { instance: 'main', locations: [ 'nl' ] } }).available, false);
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: cdir };

	// Without an account there is no list to read.
	global.MOCK_UCI.burrow.main.account = null;
	ok('locations need an account or an instance that has one', m.locations.call().error != null);
	eq('servers need one too', m.servers.call({ args: { instance: 'main', locations: [ 'nl' ] } }).available, false);
	global.MOCK_UCI.burrow.main.account = 'local1';
}

// 3b. A servers reply has to fit in ONE ubus message. ubusd drops a
//     client that sends a frame larger than UBUS_MAX_MSGLEN (ubusd_main.c,
//     client_cb), and rpcd, having lost its bus connection, leaves uloop and
//     exits: every LuCI session dies with it and procd reports a crash loop.
//     The United States alone has more gateways than one message can carry,
//     so the reply is paged, and walking the pages must yield the same set
//     the unpaged selection would have.
//
//     The size is computed the way rpcd encodes the reply (ucode.c,
//     rpc_ucode_ucv_to_blob) using libubox's blobmsg layout, not estimated
//     from the JSON text: that is the number ubusd compares.
{
	const UBUS_MAX_MSGLEN = 1048576;
	let align4 = (n) => (n + 3) & ~3;
	// Padded length of one blobmsg attribute: blob_attr header, blobmsg_hdr
	// (u16 name length + name + NUL, aligned) and the payload.
	function blob_len(name, v) {
		let payload = 0, t = type(v);
		if (t == 'bool')
			payload = 1;
		else if (t == 'int')
			payload = (v >= -2147483648 && v <= 2147483647) ? 4 : 8;
		else if (t == 'double')
			payload = 8;
		else if (t == 'string')
			payload = length(v) + 1;
		else if (t == 'array')
			for (let e in v)
				payload += blob_len('', e);
		else if (t == 'object')
			for (let k, e in v)
				payload += blob_len(k, e);
		return align4(4 + align4(2 + length(name) + 1) + payload);
	}
	// ubus_send_reply(): message root + UBUS_ATTR_OBJID + UBUS_ATTR_DATA
	// headers around the fields rpcd put in its blob_buf.
	function ubus_reply_len(reply) {
		let n = 4 + 8 + 4;
		for (let k, v in reply)
			n += blob_len(k, v);
		return n;
	}
	// The model pinned on values worked out by hand from libubox's layout.
	eq('blob model: one u32 field', ubus_reply_len({ a: 1 }), 16 + 12);
	eq('blob model: an array of one short string', ubus_reply_len({ relays: [ 'x' ] }), 16 + 28);

	// A fleet the size of the largest real country: thousands of servers,
	// spread over a dozen cities, plus a small neighbour for set unions.
	let cities = [ 'New York City', 'Los Angeles', 'Chicago', 'Dallas', 'Miami',
		'Seattle', 'Atlanta', 'Denver', 'Phoenix', 'Secaucus', 'Ashburn', 'San Jose' ];
	function server_of(cc, i, city) {
		return SV.server(sprintf('%s-%s#%d', uc(cc), uc(substr(city, 0, 2)), i), {
			name: sprintf('%s %s #%d', uc(cc), city, i), country: cc, city: city,
			ipv6: (i % 3) == 0, load: i % 100, score: 1.0 + i / 10000.0,
			features: (i % 10) ? [ 'p2p', 'streaming' ] : [ 'free' ],
			host: sprintf('10.%d.%d.1', (i >> 8) & 255, i & 255) });
	}
	let fleet = [];
	for (let i = 1; i <= 5000; i++)
		push(fleet, server_of('us', i, cities[i % length(cities)]));
	for (let i = 1; i <= 400; i++)
		push(fleet, server_of('ca', i, 'Toronto'));
	let big = SV.doc(fleet);
	let bdir = RUN + '/pvrpcd_big_' + time();
	mkdir(bdir);
	ok('large fixture cache written',
		_cache.write_cache(big, bdir + '/burrow_servers_local.json') == true);
	big = _cache.read_cache(bdir + '/burrow_servers_local.json');
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: bdir };

	// What the old single reply would have weighed: the reason for the paging.
	let unpaged = [];
	for (let r in _cache.pool_relays(big, [ 'us' ], 'standard'))
		push(unpaged, _cache.trim_relay(r));
	ok('the unpaged US selection does not fit one ubus message',
		ubus_reply_len({ relays: unpaged, available: true }) > UBUS_MAX_MSGLEN);

	// Walk the pages the way the view does. Returns the collected names and
	// what went wrong, if anything.
	function walk(args) {
		let names = [], pages = 0, offset = 0, oversized = 0, stamps = {}, bad = null;
		while (pages < 1000) {
			let a = { instance: 'main' };
			for (let k, v in args)
				a[k] = v;
			a.offset = offset;
			let rep = m.servers.call({ args: a });
			pages++;
			if (ubus_reply_len(rep) > UBUS_MAX_MSGLEN)
				oversized++;
			stamps['' + rep.generation] = true;
			for (let r in rep.relays)
				push(names, r.id + '@' + r.city_code);
			if (rep.next == null)
				break;
			if (type(rep.next) != 'int' || rep.next <= offset) {
				bad = sprintf('next %J after offset %d', rep.next, offset);
				break;
			}
			offset = rep.next;
		}
		return { names, pages, oversized, stamps: length(keys(stamps)), bad };
	}
	function names_of(list) {
		let out = [];
		for (let r in list)
			push(out, r.id + '@' + r.city_code);
		return out;
	}
	let cases = [
		[ 'country us', { country: 'us' },
			names_of(_cache.city_relays(big, 'us', '', '')) ],
		[ 'locations us', { locations: [ 'us' ], hop_mode: 'standard' },
			names_of(_cache.pool_relays(big, [ 'us' ], 'standard')) ],
		[ 'locations us+ca', { locations: [ 'us', 'ca' ], hop_mode: 'standard' },
			names_of(_cache.pool_relays(big, [ 'us', 'ca' ], 'standard')) ]
	];
	for (let c in cases) {
		let w = walk(c[1]);
		eq(`servers ${c[0]}: every page fits one ubus message`, w.oversized, 0);
		ok(`servers ${c[0]}: the selection is split over several pages`, w.pages > 1);
		eq(`servers ${c[0]}: pages advance`, w.bad, null);
		eq(`servers ${c[0]}: the pages together are exactly the selection`, w.names, c[2]);
		eq(`servers ${c[0]}: every page names the same cache`, w.stamps, 1);
	}

	let first = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], hop_mode: 'standard', offset: 0 } });
	eq('servers report the size of the whole selection', first.total, 5000);
	eq('servers at offset 0 start at the beginning', first.offset, 0);
	let past = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 6000 } });
	eq('servers past the end are an empty last page',
		[ past.relays, past.total, past.offset, past.next, past.available ],
		[ [], 5000, 5000, null, true ]);
	eq('servers treat a negative offset as the beginning',
		m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: -5 } }).offset, 0);
	eq('servers treat a non-numeric offset as the beginning',
		m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 'x' } }).offset, 0);

	// Paging is opt-in. A caller that sends no offset is a client written
	// before it existed — an already-open LuCI page, a script — and reads
	// `relays` as the whole list. Handing it the first page would be read as
	// "these are all the servers", and the view drops a pin it cannot find in
	// the list. So it gets an explicit error it can act on instead, small
	// enough to cross the bus.
	let legacy_big = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], hop_mode: 'standard' } });
	ok('servers without an offset refuse a selection too large for one reply',
		type(legacy_big.error) == 'string' && length(legacy_big.error) > 0);
	eq('servers without an offset never send a partial list', legacy_big.relays, null);
	eq('servers without an offset say the list is available in pages', legacy_big.paged, true);
	ok('the refusal is small', ubus_reply_len(legacy_big) < 4096);
	ok('the refusal says what to do',
		index(legacy_big.error, 'reload') >= 0 || index(legacy_big.error, 'Reload') >= 0);
	let legacy_cc = m.servers.call({ args: { instance: 'main', country: 'us' } });
	eq('servers country call without an offset refuses too', legacy_cc.paged, true);

	// The page budget is not the last line of defence: whatever a page ends up
	// weighing, the reply is measured once more before it is sent. Shown by
	// raising the budget past the bus limit — the module object is shared with
	// the rpcd program, so it pages with the raised value.
	let saved_budget = _cache.SERVERS_PAGE_BUDGET;
	_cache.SERVERS_PAGE_BUDGET = 4 * UBUS_MAX_MSGLEN;
	let unguarded = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 0 } });
	_cache.SERVERS_PAGE_BUDGET = saved_budget;
	ok('an oversized page is never sent, whatever the budget',
		ubus_reply_len(unguarded) <= UBUS_MAX_MSGLEN);
	ok('an oversized page becomes an explicit error',
		type(unguarded.error) == 'string' && unguarded.relays == null);

	// The same race the view guards against, at its source: two caches
	// published within one second must not look like one. Replace the cache
	// with another list, then give it the timestamp of the old one — the walk
	// has to see a different generation all the same.
	let gen1 = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 0 } }).generation;
	let again = SV.doc([ server_of('us', 9001, 'Austin') ]);
	ok('replacement cache written',
		_cache.write_cache(again, bdir + '/burrow_servers_local.json') == true);
	// The timestamps live on the list's header line (burrow.cachefile).
	let text = readfile(bdir + '/burrow_servers_local.json');
	let nl = index(text, '\n');
	let header = json(substr(text, 0, nl));
	header.cached_at_epoch = big.cached_at_epoch;
	header.cached_at = big.cached_at;
	let raw = sprintf('%J', header) + substr(text, nl);
	_common.atomic_write(bdir + '/burrow_servers_local.json', raw);
	let gen2 = m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 0 } }).generation;
	ok('a generation is a non-empty string', type(gen1) == 'string' && length(gen1) > 0);
	ok('a cache replaced within the same second has another generation', gen1 != gen2);
	// The same document published at another path is another cache: the
	// setting that picks the directory can change between two pages.
	let bdir2 = bdir + '_copy';
	mkdir(bdir2);
	_common.atomic_write(bdir2 + '/burrow_servers_local.json', raw);
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: bdir2 };
	ok('the same cache at another path has another generation',
		m.servers.call({ args: { instance: 'main', locations: [ 'us' ], offset: 0 } }).generation != gen2);

	// A selection that fits is answered as before: the whole list, nothing
	// added, which is exactly what a client from before the paging expects.
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: cdir };
	let small = m.servers.call({ args: { instance: 'main', locations: [ 'nl' ], hop_mode: 'standard' } });
	let small_list = [];
	for (let r in _cache.pool_relays(cache, [ 'nl' ], 'standard'))
		push(small_list, _cache.trim_relay(r));
	eq('servers without an offset answer a small selection in the old shape',
		small, { relays: small_list, available: true });
	let small_paged = m.servers.call({ args: { instance: 'main', locations: [ 'nl' ], hop_mode: 'standard', offset: 0 } });
	eq('servers fitting one page carry no continuation', small_paged.next, null);
	eq('servers fitting one page carry the whole selection',
		length(small_paged.relays), small_paged.total);

	// 3c. Nothing that reaches the bus may exceed it, whatever the cache holds.
	//     A cache on disk is not necessarily one this version normalized (an
	//     older package wrote it, or it was edited by hand), so the reply path
	//     cannot rely on validation alone. Both records below are
	//     hostile: one field of 1.1 million characters, and one field that
	//     is an array of 90 000 zeros — 270 KB as JSON but over 1 MB as blob.
	let long_name = 'x';
	for (let i = 0; i < 21; i++)
		long_name += long_name;
	long_name = substr(long_name, 0, 1100000);
	let zeros = [];
	for (let i = 0; i < 90000; i++)
		push(zeros, 0);
	// A server record as the cache stores it.
	let cached_relay = (id, name) => ({ id: id, name: name, country: 'us', city: 'Chicago',
		city_code: 'us-chicago', load: 10, score: 1.5, hop_modes: [ 'standard' ], ipv6: false,
		features: [], endpoints: [ { host: '10.0.0.1', port: 51820, public_key: SV.KEY } ] });
	for (let bad in [ [ 'an oversized name', long_name ], [ 'a nested name', zeros ] ]) {
		let doc = { provider: 'local', countries: [ { code: 'us', name: 'US', display_name: 'US',
			gateway_count: 2, cities: [ { code: 'us-chicago', name: 'Chicago',
				country: 'US', country_code: 'us', gateway_count: 2,
				relays: [ cached_relay('US#1', 'US#1'), cached_relay('US#2', bad[1]) ] } ] } ],
			stats: { countries: 1, cities: 1, gateways: 2, endpoints: 2, servers_seen: 2 } };
		let hdir = sprintf('%s/pvrpcd_hostile_%d_%d', RUN, time(), length(bad[0]));
		mkdir(hdir);
		_cache.write_cache(doc, hdir + '/burrow_servers_local.json');
		global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: hdir };
		for (let args in [ { country: 'us' }, { country: 'us', offset: 0 },
		                   { locations: [ 'us' ] }, { locations: [ 'us' ], offset: 0 },
		                   { locations: [ 'us' ], offset: 1 } ]) {
			let rep = m.servers.call({ args: { instance: 'main', ...args } });
			let what = sprintf('%s, %J', bad[0], keys(args));
			ok(`servers with ${what}: the reply fits one ubus message`,
				ubus_reply_len(rep) <= UBUS_MAX_MSGLEN);
			ok(`servers with ${what}: an unsendable record is an explicit error`,
				type(rep.error) == 'string' && rep.relays == null);
		}
	}
	global.MOCK_UCI.burrow.globals = { '.type': 'globals', cache_dir: cdir };
}

// 4. refresh_status: the UI polls this while a fetch runs, so the idle answer
//    must be a state object rather than null. One status per provider.
{
	eq('refresh_status idle without a job file', m.refresh_status.call({ args: { instance: 'main' } }).state, 'idle');
	_cache.write_fetch_status('local', { state: 'running', progress: 10 });
	eq('refresh_status reports a running job', m.refresh_status.call({ args: { instance: 'main' } }).state, 'running');
	eq('refresh_status is per provider',
		m.refresh_status.call({ args: { account: 'rpcauth1' } }).state, 'idle');
	// A refresh cannot even be started while one is in flight.
	eq('refresh_locations refuses to stack jobs',
		m.refresh_locations.call({ args: { instance: 'main' } }).already_running, true);
	unlink(_common.fetch_status_path('local'));
	eq('refresh_status idle again', m.refresh_status.call({ args: { instance: 'main' } }).state, 'idle');
}

// 4b. apply_start / apply_status: the pair the UI uses instead of the blocking
//     `apply`. The synchronous method stays, but the page must be able to
//     start an apply and poll it, and a poll must never come back null.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance',
		interface: 'burrow', provider: 'local' }, rpcauth1: { '.type': 'account', provider: 'rpcauth', label: 'Auth', n: '1' } }, network: {} };

	eq('apply_status idle without a job file', m.apply_status.call({}).state, 'idle');
	eq('apply_start rejects an unknown instance',
		m.apply_start.call({ args: { instance: 'nope' } }).error, 'no such instance');

	// A running apply is visible to the poller and blocks a second start —
	// two applies would rewrite the same interface and commit the same config.
	let now = time();
	_apply_mod.write_apply_status({ instance: 'main', state: 'running',
		pid: self_pid, started_at: _common.iso_ts(now), started_at_epoch: now,
		finished_at: null, result: null, error: null });
	eq('apply_status reports a running apply', m.apply_status.call({}).state, 'running');
	let busy = m.apply_start.call({ args: { instance: 'main' } });
	eq('apply_start refuses to stack applies', busy.already_running, true);
	eq('apply_start names the instance holding it', busy.apply.instance, 'main');

	// The finished record is what the UI turns into its result banner, so the
	// full apply() result has to survive the round trip through the file.
	_apply_mod.write_apply_status({ instance: 'main', state: 'failed',
		started_at: _common.iso_ts(now), started_at_epoch: now,
		finished_at: _common.iso_ts(now), pid: null,
		result: { state: 'failure', error: 'not logged in' },
		error: 'not logged in' });
	let done = m.apply_status.call({});
	eq('apply_status reports the terminal state', done.state, 'failed');
	eq('apply_status carries the apply result', done.result.state, 'failure');
	eq('apply_status carries the error', done.error, 'not logged in');

	unlink(_common.APPLY_STATUS_FILE);
	eq('apply_status idle again', m.apply_status.call({}).state, 'idle');
}

// 5. Credential-facing methods. Sign-in is one generic relay: the payload
//    goes to the provider unchanged, its answer (including a `next` prompt)
//    comes back unchanged, and no secret is ever echoed to the browser.
{
	let P = { args: { account: 'rpcauth1' } };
	let with_args = (a) => { let o = { account: 'rpcauth1' }; for (let k, v in a) o[k] = v; return { args: o }; };

	let ss = m.session_state.call(P);
	eq('session_state without a session', [ ss.logged_in, ss.provider ], [ false, 'rpcauth' ]);
	eq('session_state asks for a login', ss.action, 'login');
	eq('account without a session', [ m.account.call(P).error, m.account.call(P).code ],
		[ 'not logged in', 'not_logged_in' ]);
	// A list that needs a session is not even started without one.
	eq('refresh_locations without a session', [ m.refresh_locations.call(P).error,
		m.refresh_locations.call(P).code ], [ 'not logged in', 'not_logged_in' ]);

	// The payload is checked for shape only; what it holds is the provider's.
	eq('login rejects a payload that is not an object',
		m.login.call(with_args({ payload: 'token' })).code, 'invalid_input');
	eq('login relays the provider\'s refusal with its code',
		m.login.call(with_args({ payload: { token: 'wrong' } })),
		{ ok: false, error: 'token refused', code: 'bad_credentials', retry_after: null });
	let r = m.login.call(with_args({ payload: { token: 'twofa' } }));
	eq('login relays the next prompt unchanged', r, { ok: false, next: { step: 'totp', data: { digits: 6 } } });
	eq('session_state reports the pending second factor',
		[ m.session_state.call(P).logged_in, m.session_state.call(P).action ], [ false, 'second_factor' ]);
	eq('a wrong code comes back as second_factor',
		m.login.call(with_args({ payload: { step: 'totp', code: '000000' } })).code, 'second_factor');
	eq('and the sign-in is still pending', m.session_state.call(P).action, 'second_factor');
	eq('the right code completes the sign-in',
		m.login.call(with_args({ payload: { step: 'totp', code: '123456' } })), { ok: true });
	ss = m.session_state.call(P);
	eq('session_state reports the session', [ ss.logged_in, ss.account ], [ true, 'tester' ]);
	ok('session_state never returns the session token', index(sprintf('%J', ss), 'sess-') < 0);
	eq('login of a provider without sign-in is a no-op success',
		m.login.call({ args: { provider: 'local', payload: {} } }), { ok: true });

	// The account card and the device list, where the provider has them.
	eq('account relays the provider\'s card', m.account.call(P).account.tier, 'test');
	eq('account of a provider without a card is unsupported',
		m.account.call({ args: { provider: 'local' } }).code, 'unsupported');
	eq('devices lists the account\'s devices', m.devices.call(P).devices, [ { id: 'dev-1', name: 'router' } ]);
	eq('devices of a provider without a limit is unsupported',
		m.devices.call({ args: { provider: 'local' } }).code, 'unsupported');
	eq('remove_device rejects an empty id', m.remove_device.call(with_args({ id: '' })).code, 'invalid_input');
	eq('remove_device rejects a multi-line id',
		m.remove_device.call(with_args({ id: 'dev-1\nx' })).code, 'invalid_input');
	eq('remove_device relays the provider\'s refusal',
		m.remove_device.call(with_args({ id: 'dev-9' })).code, 'invalid_input');
	eq('remove_device frees a slot', [ m.remove_device.call(with_args({ id: 'dev-1' })).ok,
		calls('rpcauth').remove_device ], [ true, 1 ]);
	eq('remove_device of a provider without a limit is unsupported',
		m.remove_device.call({ args: { provider: 'local', id: 'dev-1' } }).code, 'unsupported');

	// A provider's own calls, each through the relay of its access class.
	eq('provider_rpc relays a read method',
		m.provider_rpc.call(with_args({ method: 'echo', args: { a: 1 } })), { ok: true, echo: { a: 1 } });
	eq('provider_rpc refuses a write method',
		m.provider_rpc.call(with_args({ method: 'bump', args: {} })).code, 'invalid_input');
	eq('and it did not run', calls('rpcauth').bump, null);
	eq('provider_rpc_write relays a write method',
		m.provider_rpc_write.call(with_args({ method: 'bump', args: {} })), { ok: true, count: 1 });
	eq('provider_rpc_write refuses a read method',
		m.provider_rpc_write.call(with_args({ method: 'echo', args: {} })).code, 'invalid_input');
	eq('an unknown rpc method is unsupported',
		m.provider_rpc.call(with_args({ method: 'nosuch', args: {} })).code, 'unsupported');
	eq('a provider without an rpc table has no methods',
		m.provider_rpc.call({ args: { provider: 'local', method: 'echo', args: {} } }).code, 'unsupported');
	eq('rpc arguments that are not an object arrive as an empty one',
		m.provider_rpc.call(with_args({ method: 'echo', args: 'x' })).echo, {});

	// An account's own options: written by the backend on the account's
	// section, the account-wide ones only, each checked, nothing else of the
	// config touched.
	{
		let spo = (values, account) => m.set_provider_options.call({ args: {
			account: (account != null) ? account : 'rpcauth1', values: values } });
		let base = () => ({ burrow: {
			globals: { '.type': 'globals', rpcauth_tier: '2', other_option: 'kept' },
			rpcauth1: { '.type': 'account', provider: 'rpcauth', label: 'Auth', n: '1' },
			rpcauth2: { '.type': 'account', provider: 'rpcauth', label: 'Auth 2', n: '2', rpcauth_region: 'east' },
			main: { '.type': 'instance', interface: 'burrow', account: 'rpcauth1', mtu: '1400',
				rpcauth_port: '51820' } }, network: {} });
		global.MOCK_UCI = base();
		let before = json(sprintf('%J', global.MOCK_UCI));
		eq('set_provider_options declares account and values',
			[ exists(m.set_provider_options.args, 'account'), type(m.set_provider_options.args.values) ],
			[ true, 'object' ]);
		let r = spo({ region: 'north' });
		eq('an account option is written on the account and committed', [ r.ok, r.options,
			global.MOCK_UCI.burrow.rpcauth1.rpcauth_region ], [ true, { region: 'north' }, 'north' ]);
		let after = json(sprintf('%J', global.MOCK_UCI));
		delete after.burrow.rpcauth1.rpcauth_region;
		eq('and nothing else of the configuration changed, the other account\'s neither', after, before);
		eq('the account\'s instances read it', CTX.read_options(cursor(), _instance.provider('rpcauth').provider,
			'main', 'rpcauth1').region, 'north');
		eq('an empty value removes the option', [ spo({ region: '' }).ok,
			global.MOCK_UCI.burrow.rpcauth1.rpcauth_region ], [ true, null ]);
		eq('a provider with two accounts does not stand for either',
			m.set_provider_options.call({ args: { provider: 'rpcauth', values: { region: 'north' } } }).code,
			'invalid_input');

		global.MOCK_UCI = base();
		before = sprintf('%J', global.MOCK_UCI);
		r = spo({ colour: 'red' });
		eq('an option the provider does not declare is refused, by name',
			[ r.ok, r.code, r.option ], [ false, 'invalid_input', 'colour' ]);
		r = spo({ port: '53' });
		eq('an instance option is refused here, by name', [ r.ok, r.code, r.option ],
			[ false, 'invalid_input', 'port' ]);
		ok('and says where it belongs', index(r.error, 'each instance') >= 0);
		r = spo({ region: 'North 1' });
		eq('a value its declaration refuses is refused, by name', [ r.ok, r.code, r.option ],
			[ false, 'invalid_input', 'region' ]);
		r = spo({ tier: '9' });
		eq('and a number out of range', [ r.ok, r.option ], [ false, 'tier' ]);
		r = spo({ tier: 2 });
		eq('a value that is not text is refused', [ r.ok, r.option ], [ false, 'tier' ]);
		ok('and says it has to be text', index(r.error, 'has to be text') >= 0);
		r = spo({ region: 'nowhere' });
		eq('the provider\'s own check refuses, naming the option',
			[ r.ok, r.code, r.option, r.error ], [ false, 'invalid_input', 'region', 'region nowhere is not served' ]);
		r = spo({ tier: '3' });
		eq('a refusal that names no option is still a refusal', [ r.ok, r.code, r.option ],
			[ false, 'invalid_input', null ]);
		r = spo({ region: 'north', colour: 'red' });
		eq('one refused option refuses the whole write', r.ok, false);
		eq('and nothing of a refused write is written', sprintf('%J', global.MOCK_UCI), before);
		eq('no option at all is refused', spo({}).code, 'invalid_input');
		eq('values that are not an object are refused',
			m.set_provider_options.call({ args: { provider: 'rpcauth', values: 'region=north' } }).ok, false);
		eq('the account has to be named, not taken from an instance', m.set_provider_options.call({ args: {
			instance: 'main', values: { region: 'north' } } }).code, 'invalid_input');
		eq('an unknown account is refused', spo({ region: 'north' }, 'nosuch1').ok, false);
		eq('and nothing of either is written', sprintf('%J', global.MOCK_UCI), before);

		global.MOCK_UCI_REFUSE = [ 'burrow' ];
		r = spo({ region: 'north' });
		global.MOCK_UCI_REFUSE = [];
		eq('a commit that fails is reported', [ r.ok, r.code ], [ false, 'config_write' ]);
		ok('with the reason', index(r.error, 'I/O error') >= 0);

		// Every change the write makes is checked. A cursor the way libuci
		// keeps one: changes are staged in it until commit writes them, and
		// revert drops them; `fault(op, option)` refuses one operation.
		let staging = function(store, fault) {
			let delta = {}, err = null;
			let k = (s, o) => s + '|' + o;
			let has = (c, s) => store[c] != null && store[c][s] != null;
			return {
				get: function(c, s, o) {
					if (o == null)
						return has(c, s) ? store[c][s]['.type'] : null;
					if (exists(delta, k(s, o)))
						return delta[k(s, o)];
					return has(c, s) ? store[c][s][o] : null;
				},
				set: function(c, s, o, v) {
					if ((fault && fault('set', o)) || !has(c, s)) {
						err = has(c, s) ? 'Permission denied' : 'Entry not found';
						return null;
					}
					delta[k(s, o)] = v;
					return true;
				},
				delete: function(c, s, o) {
					if ((fault && fault('delete', o)) || !has(c, s)) {
						err = 'Permission denied';
						return null;
					}
					delta[k(s, o)] = null;
					return true;
				},
				commit: function(c) {
					for (let key in delta) {
						let p = split(key, '|');
						if (delta[key] == null)
							delete store[c][p[0]][p[1]];
						else
							store[c][p[0]][p[1]] = delta[key];
					}
					delta = {};
					return true;
				},
				revert: function() { delta = {}; return true; },
				error: function() { return err; }
			};
		};
		let rp = _instance.provider('rpcauth').provider;
		let stored = () => ({ burrow: { globals: { '.type': 'globals' },
			rpcauth7: { '.type': 'account', provider: 'rpcauth', rpcauth_region: 'east', rpcauth_tier: '2' },
			main: { '.type': 'instance', account: 'rpcauth7' } } });
		let st = stored(), want = sprintf('%J', st);
		let cur = staging(st);
		eq('a write through a staging cursor lands', [ _instance.set_provider_options(cur, rp,
			{ region: 'north', tier: '' }, 'rpcauth7').ok, st.burrow.rpcauth7.rpcauth_region, st.burrow.rpcauth7.rpcauth_tier ],
			[ true, 'north', null ]);
		st = stored();
		cur = staging(st, (op, o) => op == 'set');
		r = _instance.set_provider_options(cur, rp, { region: 'north' }, 'rpcauth7');
		eq('a refused set is a failure, not a save', [ r.ok, (r.error || {}).code ], [ false, 'config_write' ]);
		ok('naming what failed', index((r.error || {}).message || '', 'setting rpcauth_region') >= 0);
		eq('and nothing is written', sprintf('%J', st), want);
		st = stored();
		cur = staging(st, (op, o) => op == 'delete');
		r = _instance.set_provider_options(cur, rp, { region: '' }, 'rpcauth7');
		eq('a refused delete is a failure too', [ r.ok, (r.error || {}).code ], [ false, 'config_write' ]);
		eq('and the option stays', st.burrow.rpcauth7.rpcauth_region, 'east');
		st = stored();
		cur = staging(st, (op, o) => op == 'set' && o == 'rpcauth_tier');
		r = _instance.set_provider_options(cur, rp, { region: 'north', tier: '3' }, 'rpcauth7');
		eq('a failure after an earlier option was staged fails the whole write', [ r.ok, (r.error || {}).code ],
			[ false, 'config_write' ]);
		eq('and nothing of it is written', sprintf('%J', st), want);
		eq('the staged option is taken back in the cursor too', cur.get('burrow', 'rpcauth7', 'rpcauth_region'), 'east');
		st = { burrow: { other: { '.type': 'instance' }, rpcauth7: { '.type': 'account', provider: 'other' } } };
		want = sprintf('%J', st);
		r = _instance.set_provider_options(staging(st), rp, { region: 'north' }, 'rpcauth7');
		eq('an account of another provider is not written to', [ r.ok, (r.error || {}).code ],
			[ false, 'invalid_input' ]);
		ok('saying so', index((r.error || {}).message || '', 'no such account of rpcauth') >= 0);
		eq('and is left as it was', sprintf('%J', st), want);
		r = _instance.set_provider_options(staging(st), rp, { region: 'north' }, 'rpcauth9');
		eq('nor an account that is not there', [ r.ok, (r.error || {}).code, sprintf('%J', st) ],
			[ false, 'invalid_input', want ]);
		global.MOCK_UCI = { burrow: {}, network: {} };
		r = spo({ region: 'north' });
		eq('the same through rpcd', [ r.ok, r.code, global.MOCK_UCI.burrow ], [ false, 'invalid_input', {} ]);
		global.MOCK_UCI = base();

		let lock = _common.acquire_owned_lock(_common.ACCOUNTS_LOCK);
		r = spo({ region: 'north' });
		_common.release_owned_lock(lock);
		eq('a write already running answers busy at once', [ r.ok, r.code ], [ false, 'busy' ]);
		eq('and the lock is released after a write', spo({ region: 'south' }).ok, true);
	}

	// Refresh the session on demand: maintain() with force.
	eq('refresh_session runs a forced maintain', [ m.refresh_session.call(P).ok,
		calls('rpcauth').maintain_forced ], [ true, 1 ]);
	eq('refresh_locations with a session starts', m.refresh_locations.call(P).started, true);

	// Signing out takes the provider's tunnels down first, and only those.
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir },
		main: { '.type': 'instance', interface: 'burrow', provider: 'local', enabled: '1' },
		extra: { '.type': 'instance', interface: 'pv_extra', provider: 'rpcauth', enabled: '1' } },
		network: { burrow: { '.type': 'interface', auto: '1' }, pv_extra: { '.type': 'interface', auto: '1' } },
		firewall: {} };
	eq('logout ok', m.logout.call(P).ok, true);
	eq('logout takes the provider\'s instances down',
		[ global.MOCK_UCI.burrow.extra.enabled, global.MOCK_UCI.network.pv_extra.auto ], [ '0', '0' ]);
	eq('and leaves other providers\' instances alone',
		[ global.MOCK_UCI.burrow.main.enabled, global.MOCK_UCI.network.burrow.auto ], [ '1', '1' ]);
	eq('session_state after logout', m.session_state.call(P).logged_in, false);
	eq('refresh_session without a session relays not_logged_in', m.refresh_session.call(P).code,
		'not_logged_in');
	// The provider follows the instance when none is named.
	eq('the instance\'s provider is used when none is named',
		m.session_state.call({ args: { instance: 'extra' } }).provider, 'rpcauth');
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local' } }, network: {} };
	unlink(CTX.store_path('rpcauth'));
}

// 6. Instance-scoped write methods reject an unknown instance before doing any
//    work — this is the guard that keeps a typo from acting on 'main'.
{
	for (let name in [ 'apply', 'apply_start', 'rotate_now', 'disconnect',
	                   'key_renew', 'clear_credentials', 'external_ip' ])
		eq(name + ' rejects an unknown instance',
			m[name].call({ args: { instance: 'nope' } }).error, 'no such instance');
	// Provider-scoped methods have nothing to act on without a provider.
	for (let name in [ 'session_state', 'login', 'logout', 'account', 'devices', 'provider_rpc',
	                   'provider_rpc_write', 'refresh_session', 'refresh_locations', 'refresh_status' ])
		ok(name + ' needs a provider or a known instance',
			type(m[name].call({ args: { instance: 'nope', payload: {} } }).error) == 'string');
}

// 7. apply / rotate_now on a configured-but-logged-out instance.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'rpcauth', country_code: 'nl', hop_mode: 'standard' } },
		network: {} };
	// Without a session there is no key to register, so apply must fail
	// loudly with the actionable error rather than half-configure the interface.
	let ap = m.apply.call({ args: { instance: 'main' } });
	eq('apply fails without a session', ap.state, 'failure');
	eq('apply names the missing session', [ ap.error, ap.code ], [ 'not logged in', 'not_logged_in' ]);
	ok('apply wrote no interface', global.MOCK_UCI.network.burrow == null);
	eq('apply recorded no registration', _registration.read('main'), null);

	// An instance without an account is not runnable, and says so.
	global.MOCK_UCI.burrow.main.account = null;
	ap = m.apply.call({ args: { instance: 'main' } });
	eq('apply refuses an instance without an account', [ ap.state, ap.runnable ], [ 'failure', false ]);

	// A pinned server turns rotation into a no-op instead of an error.
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local', fixed_server: 'NL#1' } },
		network: { burrow: { '.type': 'interface', private_key: KEY } } };
	let rn = m.rotate_now.call({ args: { instance: 'main' } });
	eq('rotate_now skipped with a pinned server', rn.skipped, true);
	eq('rotate_now explains the skip', rn.reason, 'fixed server configured');

	// Without a key there is nothing to rotate; say so instead of burning
	// max_retries on candidates that cannot possibly hand shake.
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local' } }, network: {} };
	eq('rotate_now skipped without a keypair',
		m.rotate_now.call({ args: { instance: 'main' } }).reason, 'instance has no keypair yet; apply first');
}

// 7b. key_renew: renew the instance's registration in place, through its
//     provider. Never a new slot: without a registration there is nothing
//     to renew.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local' } }, network: {} };
	let kr = m.key_renew.call({ args: { instance: 'main' } });
	eq('key_renew without a registration says to apply first',
		[ kr.ok, kr.code, index(kr.error || '', 'apply first') >= 0 ], [ false, 'invalid_input', true ]);
	let res = _instance.resolve(cursor(), 'main');
	let reg = _apply_mod.ensure_registration(cursor(), res);
	ok('a registration to renew', reg.ok === true && reg.registration.id != null);
	let before = calls('local');
	kr = m.key_renew.call({ args: { instance: 'main' } });
	eq('key_renew renews it in place', [ kr.ok, kr.registration.id, kr.key_changed ],
		[ true, reg.registration.id, false ]);
	eq('through the provider', calls('local').renew, (before.renew || 0) + 1);
	ok('key_renew never returns the private key',
		index(sprintf('%J', kr), global.MOCK_UCI.network.burrow.private_key) < 0);
}

// 8. disconnect must take the tunnel down AND release the managed routing
//    objects; leaving a steering rule behind sends LAN traffic into a dead
//    table, which looks like a total loss of internet.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local', enabled: '1', routing_table: 'pvx', source_network: 'lan' } },
		network: {
			burrow: { '.type': 'interface', private_key: KEY, auto: '1',
				burrow_managed_routing: '1' },
			steerrule: { '.type': 'rule', 'in': 'lan', lookup: 'pvx',
				burrow_managed: '1', burrow_role: 'steer_lookup',
				burrow_iface: 'burrow' }
		}, firewall: {} };
	let dc = m.disconnect.call({ args: { instance: 'main' } });
	eq('disconnect ok', dc.ok, true);
	eq('disconnect flips the master switch off', global.MOCK_UCI.burrow.main.enabled, '0');
	eq('disconnect keeps the interface down', global.MOCK_UCI.network.burrow.auto, '0');
	ok('disconnect releases the steering rule', global.MOCK_UCI.network.steerrule == null);
	ok('disconnect keeps the registration', _registration.read('main') != null);

	// clear_credentials goes one further than disconnect: it drops the identity so
	// the instance reports 'not_configured' again, but must keep the interface
	// section and the settings — otherwise "log out" would silently destroy a
	// configured tunnel the user only wanted to re-key.
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local', country_code: 'nl' } },
		network: {
			burrow: { '.type': 'interface', private_key: KEY, auto: '1' },
			pvpeer: { '.type': 'wireguard_burrow', interface: 'burrow',
				endpoint_host: '1.2.3.4' }
		} };
	let unreg0 = calls('local').unregister || 0;
	eq('clear_credentials ok', m.clear_credentials.call({ args: { instance: 'main' } }).ok, true);
	ok('clear_credentials removes the key',
		global.MOCK_UCI.network.burrow.private_key == null);
	ok('clear_credentials removes the peer', global.MOCK_UCI.network.pvpeer == null);
	ok('clear_credentials keeps the interface section',
		global.MOCK_UCI.network.burrow != null);
	eq('clear_credentials keeps the interface down',
		global.MOCK_UCI.network.burrow.auto, '0');
	ok('clear_credentials keeps the settings',
		global.MOCK_UCI.burrow.main.country_code == 'nl');
	// The registration goes too, or the dropped key keeps a device slot.
	eq('clear_credentials unregisters the key through the provider',
		[ _registration.read('main'), calls('local').unregister ], [ null, unreg0 + 1 ]);
	eq('the instance is back to not_configured', m.status.call({ args: { instance: 'main' } }).state, 'not_configured');
}

// 9. Instance lifecycle. create/delete deliberately do NOT default to 'main',
//    because deleting 'main' resets every one of its settings.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'rpcauth' },
		local1: { '.type': 'account', provider: 'local', label: 'Local', n: '1' },
		nosuch1: { '.type': 'account', provider: 'nosuch', label: 'Gone', n: '1' } }, network: {} };

	eq('create rejects a missing name', m.create_instance.call({ args: {} }).error,
		'invalid instance name');
	eq('create rejects an empty name',
		m.create_instance.call({ args: { instance: '' } }).error, 'invalid instance name');
	eq('create rejects a name with a space',
		m.create_instance.call({ args: { instance: 'no way' } }).error, 'invalid instance name');
	// 'globals' anchors the shared cache options; an instance by that name
	// would shadow them.
	eq('create rejects the reserved globals name',
		m.create_instance.call({ args: { instance: 'globals' } }).error, 'this name is reserved');

	eq('create rejects the reserved accounts name',
		m.create_instance.call({ args: { instance: 'accounts', account: 'local1' } }).error, 'this name is reserved');

	let cr = m.create_instance.call({ args: { instance: 'extra', account: 'local1' } });
	eq('create ok', cr.ok, true);
	eq('create derives the interface name', cr.interface, 'pv_extra');
	eq('create sets the account, and no provider', [ cr.account, cr.provider, global.MOCK_UCI.burrow.extra.account,
		global.MOCK_UCI.burrow.extra.provider, global.MOCK_UCI.burrow.extra.enabled ],
		[ 'local1', 'local', 'local1', null, '1' ]);
	ok('create rejects a duplicate',
		m.create_instance.call({ args: { instance: 'extra' } }).error != null);
	eq('instances lists both', length(m.instances.call().instances), 2);

	// Every instance takes a device slot of its provider's account.
	let lim = m.create_instance.call({ args: { instance: 'third', account: 'rpcauth1' } });
	eq('create refuses past the account\'s device limit',
		[ lim.code, global.MOCK_UCI.burrow.third ], [ 'device_limit', null ]);
	eq('a provider with one account stands for it',
		m.create_instance.call({ args: { instance: 'third', provider: 'rpcauth' } }).code, 'device_limit');
	ok('create refuses an account whose provider is not installed',
		index(m.create_instance.call({ args: { instance: 'third', account: 'nosuch1' } }).error || '',
			'not installed') >= 0 && global.MOCK_UCI.burrow.third == null);
	eq('and an account that is not there', [ m.create_instance.call({ args: { instance: 'third',
		account: 'local7' } }).code, global.MOCK_UCI.burrow.third ], [ 'invalid_input', null ]);
	let bare = m.create_instance.call({ args: { instance: 'bare' } });
	eq('create without an account makes an instance that is not runnable yet',
		[ bare.ok, bare.account, global.MOCK_UCI.burrow.bare.enabled ], [ true, null, '0' ]);
	eq('which status reports', m.status.call({ args: { instance: 'bare' } }).action_required, 'set_account');
	m.delete_instance.call({ args: { instance: 'bare' } });

	eq('delete rejects a missing name', m.delete_instance.call({ args: {} }).error,
		'invalid instance name');
	eq('delete rejects an unknown instance',
		m.delete_instance.call({ args: { instance: 'ghost' } }).error, 'no such instance');
	_registration.record('extra', 'local', { id: 'dev-extra-1', addresses: [ '10.64.9.2/32' ],
		expires_at: time() + 86400 }, null, null, null, 'local1');
	let unreg0 = calls('local').unregister || 0;
	eq('delete ok', m.delete_instance.call({ args: { instance: 'extra' } }).ok, true);
	eq('delete unregisters the key through the provider',
		[ _registration.read('extra'), calls('local').unregister ], [ null, unreg0 + 1 ]);
	eq('instances back to one', length(m.instances.call().instances), 1);
}

// 10. Deleting 'main' deletes it like any other instance; the schema stamp
//     lives in globals and stays.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir, config_version: '4' },
		main: { '.type': 'instance', interface: 'burrow', provider: 'local', country_code: 'nl',
		rotation_enabled: '1' } },
		network: { burrow: { '.type': 'interface', private_key: KEY,
			vpn_type: 'burrow' } } };
	let rr = m.delete_instance.call({ args: { instance: 'main' } });
	ok('main deleted', rr.ok == true && rr.deleted == 'main' && rr.reset == null);
	ok('main section gone', global.MOCK_UCI.burrow.main == null);
	eq('migration stamp kept', global.MOCK_UCI.burrow.globals.config_version, '4');
	ok('main network interface removed', global.MOCK_UCI.network.burrow == null);
	eq('no instance is left', m.instances.call().instances, []);
}

// The rpcd object opens ubus connections through status(); none may survive the
// call, or a polling UI exhausts ubusd's descriptors.
{
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance', interface: 'burrow',
		provider: 'local' } },
		network: { burrow: { '.type': 'interface', private_key: KEY } } };
	global.MOCK_UBUS = { 'network.interface.burrow~status': { up: true, l3_device: 'burrow' } };
	global.MOCK_UBUS_OPEN = 0;
	for (let i = 0; i < 10; i++)
		m.status.call({ args: { instance: 'main' } });
	eq('rpcd status leaves no ubus connection open', global.MOCK_UBUS_OPEN, 0);
}

// ── the external-IP probe reads a third party's HTTP response ───────────
//
// This is the one input in the package an outsider controls, and its shape
// test is all that stands between the response and the page. Anchored, `^`
// and `$` match a LINE under REG_NEWLINE, so anything at all was accepted as
// long as the FIRST line looked like an address — the probe would then report
// that whole string as the router's external IP.
{
	const resp = RUN + '/curl-response';
	function probe(body) {
		let f = open(resp, 'w');
		// The probe calls curl without -w, so the stub answers with the body
		// alone, exactly as the real curl does.
		f.write('200\n' + body + '\n');
		f.close();
		let r = m.external_ip.call({ args: { instance: 'main' } });
		unlink(resp);
		return r;
	}

	eq('a plain address is reported', probe('203.0.113.7').ip, '203.0.113.7');
	eq('and an IPv6 one', probe('2001:db8::1').ip, '2001:db8::1');
	ok('an address with anything after it is refused',
		probe('203.0.113.7\n<script>alert(1)</script>').ip == null);
	ok('and the refusal is reported as one',
		index(probe('203.0.113.7\nrubbish').error || '', 'could not determine') >= 0);
	ok('a response that is not an address at all is refused',
		probe('not an address').ip == null);
}

// ── the external IP of a process instance: the trace through its TUN ────
{
	const resp = RUN + '/curl-response';
	global.MOCK_UCI = { burrow: { globals: { '.type': 'globals', cache_dir: cdir }, main: { '.type': 'instance',
		interface: 'pv_main', tunnel: 'process', provider: 'local' } },
		network: { pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', addresses: [ '172.16.219.2/32' ] } } };
	let trace = function(code, body) {
		let f = open(resp, 'w');
		f.write(code + '\n' + body);
		f.close();
		let r = m.external_ip.call({ args: { instance: 'main' } });
		unlink(resp);
		return r;
	};
	let r = trace('200', readfile(HERE + '/fixtures/trace/full.txt'));
	let argv = split(trim(readfile(RUN + '/curl-argv') || ''), '\n');
	ok('a process instance: the ip= line of the trace through its TUN', r.ip == '203.0.113.7' &&
		r.interface == 'pv_main' && index(argv, '--interface') >= 0 && argv[index(argv, '--interface') + 1] == 'pv_main' &&
		argv[length(argv) - 1] == 'https://1.1.1.1/cdn-cgi/trace');
	ok('two ip= lines: refused', index(trace('200', readfile(HERE + '/fixtures/trace/two_ip.txt')).error || '',
		'could not determine') >= 0);
	ok('a status other than 200: refused', trace('503', readfile(HERE + '/fixtures/trace/full.txt')).ip == null);
	ok('a bare address, as the WireGuard path takes it: refused here', trace('200', '203.0.113.7\n').ip == null);
}

unlink(RUN + '/burrow_rotate_state_main.json');
for (let id in [ 'local', 'rpcauth' ])
	unlink(CTX.store_path(id));
for (let n in [ 'main', 'extra', 'bare' ])
	_registration.forget(n);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RPCD TESTS PASSED');
exit(fails ? 1 : 0);
