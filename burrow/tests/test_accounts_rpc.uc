#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Accounts through rpcd, from a fresh install: adding accounts, signing each
// in on its own, creating instances on them, the list shared by a
// provider's accounts and fetched with the best of them, each account
// offered only what its plan includes, connecting, moving an instance to
// another account, renaming and deleting. The provider is the offline
// 'planned' fixture (tests/fixtures/loader), whose plans differ.
// Run via tests/run.sh.

'use strict';

import { readfile, writefile, unlink, stat } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const _cache = require('burrow.cache');
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _service = require('burrow.service');
const _account = require('burrow.account');
const CTX = require('burrow.ctx');
const RT = require('burrow.routing');

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');
const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');

let fails = 0;
function ok(l, c, detail) {
	if (c) {
		printf('ok   %s\n', l);
	} else {
		fails++;
		printf('FAIL %s\n', l);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function eq(l, got, want) {
	ok(l, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}

// run.sh shares one state directory between its tests: what this one
// leaves there is put back as it was at the end.
const DELETED = STATE + '/accounts/deleted';
const deleted_before = readfile(DELETED);
_registration.forget('main');
_registration.forget('media');

// The configuration a fresh install ships: the 'main' instance, no account.
global.MOCK_UCI = {
	burrow: { main: { '.type': 'instance', account: '', enabled: '0', interface: 'burrow', auto_routing: '1',
		ipv6_mode: 'block', vpn_dns: 'off', cache_dir: RUN, cache_refresh_interval: '21600' } },
	network: { burrow: { '.type': 'interface', nohostroute: '1', auto: '1' } },
	firewall: {}, dhcp: {}
};
writefile(STATE + '/ifup-ok', '');
writefile(STATE + '/ubus-reload-ok', '');
RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' } ] }; };
global.MOCK_UBUS = {};

const m = loadfile(HERE + '/../files/usr/share/rpcd/ucode/burrow.uc')().burrow;
const LIST = RUN + '/burrow_servers_planned.json';
const calls = (id) => CTX.make({ provider: _instance.provider('planned').provider,
	scope: { kind: 'account', id: id } }).secrets.get('calls') || {};
const tier_of = (id) => (_common.account_tier(id) || {}).tier;
const codes = (r) => map(r.countries || [], (c) => [ c.code, c.gateway_count ]);

// ── a fresh install: no account yet ──────────────────────────────────────
eq('a fresh install has no account', m.accounts.call({}).accounts, []);
let st = m.status.call({ args: { instance: 'main' } });
eq('and its instance asks for one', [ st.runnable, st.action_required ], [ false, 'set_account' ]);
eq('an account-scoped call says there is none yet', m.session_state.call({ args: { provider: 'planned' } }).code,
	'no_account');

// ── adding accounts ──────────────────────────────────────────────────────
let a1 = m.create_account.call({ args: { provider: 'planned', label: 'Home' } });
ok('an account is added', a1.ok === true && a1.account.id == 'planned1' && a1.account.label == 'Home',
	sprintf('%J', a1));
let a2 = m.create_account.call({ args: { provider: 'planned', label: 'Work' } });
ok('a second account of the same provider gets the next id', a2.ok === true && a2.account.id == 'planned2',
	sprintf('%J', a2));
ok('a provider that is not installed gets none',
	m.create_account.call({ args: { provider: 'nosuch', label: 'X' } }).ok !== true &&
	global.MOCK_UCI.burrow.nosuch1 == null);
ok('nor a label that is not one line', m.create_account.call({ args: { provider: 'planned', label: 'a\nb' } }).ok !== true);
let rows = m.accounts.call({}).accounts;
eq('accounts lists both, with what the page shows of them',
	map(rows, (r) => [ r.id, r.label, r.provider, r.provider_name, r.available, r.tiered, r.servers_scope,
		r.instances, r.tier ]),
	[ [ 'planned1', 'Home', 'planned', 'Plan test provider', true, true, 'provider', [], null ],
	  [ 'planned2', 'Work', 'planned', 'Plan test provider', true, true, 'provider', [], null ] ]);
eq('two accounts of a provider: the provider alone names neither',
	m.session_state.call({ args: { provider: 'planned' } }).code, 'invalid_input');

// ── each signs in on its own ─────────────────────────────────────────────
let l1 = m.login.call({ args: { account: 'planned1', payload: { token: 'free' } } });
ok('the first account signs in', l1.ok === true, sprintf('%J', l1));
eq('and its plan\'s tier is recorded', tier_of('planned1'), 0);
eq('the other is not signed in by it', m.session_state.call({ args: { account: 'planned2' } }).logged_in, false);
let l2 = m.login.call({ args: { account: 'planned2', payload: { token: 'plus' } } });
ok('the second signs in on another plan', l2.ok === true && tier_of('planned2') == 2, sprintf('%J', l2));
let s1 = m.session_state.call({ args: { account: 'planned1' } });
let s2 = m.session_state.call({ args: { account: 'planned2' } });
eq('each has its own session', [ s1.logged_in, s1.account, s1.account_id, s2.logged_in, s2.account, s2.account_id ],
	[ true, 'free-user', 'planned1', true, 'plus-user', 'planned2' ]);
ok('in its own store', index(readfile(STATE + '/accounts/planned1.json') || '', 'free-user') >= 0 &&
	index(readfile(STATE + '/accounts/planned1.json') || '', 'plus-user') < 0 &&
	index(readfile(STATE + '/accounts/planned2.json') || '', 'plus-user') >= 0);
ok('and nothing in the provider\'s', stat(STATE + '/planned.json') == null);

// ── instances on accounts ────────────────────────────────────────────────
let mv = m.set_instance_account.call({ args: { instance: 'main', account: 'planned1' } });
ok('the shipped instance is given the first account', mv.ok === true &&
	global.MOCK_UCI.burrow.main.account == 'planned1', sprintf('%J', mv));
let ci = m.create_instance.call({ args: { instance: 'media', account: 'planned2' } });
ok('an instance is created on the second', ci.ok === true && ci.account == 'planned2' &&
	global.MOCK_UCI.burrow.media.account == 'planned2' && global.MOCK_UCI.burrow.media.enabled == '1',
	sprintf('%J', ci));
eq('accounts says which instances use each', map(m.accounts.call({}).accounts, (r) => r.instances),
	[ [ 'main' ], [ 'media' ] ]);

// ── one list for the provider, fetched with the best plan ────────────────
eq('the lists in use: one, the provider\'s', _instance.lists_in_use(cursor()), [ 'planned' ]);
eq('it is fetched with the account of the highest plan', _cache.fetch_account(cursor(),
	_instance.provider('planned').provider), { id: 'planned2', tier: 2 });
let rf = _cache.refresh(cursor(), 'planned');
ok('the list is refreshed', rf.ok === true && rf.path == LIST, sprintf('%J', rf));
eq('in that account\'s context, not the other\'s', [ calls('planned2').fetch_servers, calls('planned1').fetch_servers ],
	[ 1, null ]);
eq('and says which plan it was fetched with', _cache.cache_head(LIST).fetched_tier, 2);
eq('a server without a tier is no use to any plan: dropped, and counted as seen',
	[ _cache.cache_head(LIST).stats.gateways, _cache.cache_head(LIST).stats.servers_seen ], [ 5, 6 ]);
eq('the first account is offered what its plan includes, and no country it has nothing in',
	codes(m.locations.call({ args: { account: 'planned1' } })), [ [ 'nl', 1 ], [ 'se', 1 ] ]);
eq('the second, all of it', codes(m.locations.call({ args: { account: 'planned2' } })),
	[ [ 'de', 1 ], [ 'nl', 2 ], [ 'se', 2 ] ]);
eq('an instance is offered its account\'s', codes(m.locations.call({ args: { instance: 'main' } })), [ [ 'nl', 1 ], [ 'se', 1 ] ]);
eq('the counts per hop mode are the plan\'s too', map(m.locations.call({ args: { account: 'planned1' } }).countries,
	(c) => [ c.code, c.modes.standard.count, c.modes.multi.count ]), [ [ 'nl', 1, 1 ], [ 'se', 1, 1 ] ]);
eq('a server without a tier is no plan\'s, the highest neither',
	[ require('burrow.select').eligible({ id: 'XX#1' }, 99), require('burrow.select').eligible({ id: 'NL#1', tier: 0 }, 0) ],
	[ false, true ]);
eq('the status says the plan, with nothing to add', m.status.call({ args: { instance: 'main' } }).plan,
	{ tier: 0, known: true, note: null });
eq('the servers likewise', map(m.servers.call({ args: { account: 'planned1', locations: [ 'nl' ] } }).relays,
	(r) => r.id), [ 'NL#1' ]);
eq('and the other account\'s', sort(map(m.servers.call({ args: { account: 'planned2', locations: [ 'nl' ] } }).relays,
	(r) => r.id)), [ 'NL#1', 'NL#9' ]);
eq('a server outside the plan is not offered by location either',
	m.servers.call({ args: { account: 'planned1', locations: [ 'de' ] } }).relays, []);

// ── connecting ───────────────────────────────────────────────────────────
global.MOCK_UCI.burrow.main.enabled = '1';
global.MOCK_UCI.burrow.main.locations = [ 'nl' ];
let ap = m.apply.call({ args: { instance: 'main' } });
ok('the first account\'s instance connects, to the one server its plan has there', ap.state == 'success' &&
	ap.gateway == 'NL#1', sprintf('%J', ap));
let rec = _registration.read('main');
ok('its key is registered with that account', rec != null && rec.account == 'planned1' && rec.provider == 'planned' &&
	calls('planned1').register == 1 && calls('planned2').register == null, sprintf('%J', rec));
global.MOCK_UCI.burrow.main.fixed_server = 'DE#1';
ap = m.apply.call({ args: { instance: 'main' } });
ok('a server pinned outside the plan is refused, saying why', ap.state == 'failure' &&
	index(ap.error || '', 'not in this account\'s plan') >= 0, sprintf('%J', ap));
global.MOCK_UCI.burrow.main.fixed_server = 'nl-fast';
ap = m.apply.call({ args: { instance: 'main' } });
ok('so is one pinned by an alias', ap.state == 'failure' && index(ap.error || '', 'not in this account\'s plan') >= 0,
	sprintf('%J', ap));
delete global.MOCK_UCI.burrow.main.fixed_server;
// Entered through another server: the entry is drawn from the plan too.
global.MOCK_UCI.burrow.main.hop_mode = 'multi';
global.MOCK_UCI.burrow.main.entry_locations = [ 'de' ];
ap = m.apply.call({ args: { instance: 'main' } });
ok('an entry only outside the plan is never drawn: nothing connects, the previous connection stays',
	ap.state == 'failure' && ap.restored === true && m.status.call({ args: { instance: 'main' } }).entry != 'DE#1',
	sprintf('%J', ap));
global.MOCK_UCI.burrow.main.entry_locations = [ 'de', 'se' ];
let entries = {};
for (let i = 0; i < 6; i++) {
	ap = m.apply.call({ args: { instance: 'main' } });
	entries[(ap.state == 'success') ? m.status.call({ args: { instance: 'main' } }).entry : ap.state] = true;
}
eq('with one the plan has beside it, that one is', keys(entries), [ 'SE#0' ]);
delete global.MOCK_UCI.burrow.main.hop_mode;
delete global.MOCK_UCI.burrow.main.entry_locations;
ap = m.apply.call({ args: { instance: 'main' } });
global.MOCK_UCI.burrow.media.locations = [ 'de' ];
global.MOCK_UCI.burrow.media.interface = 'pv_media';
global.MOCK_UCI.network.pv_media = { '.type': 'interface', nohostroute: '1', auto: '1' };
RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: true, proto: 'wireguard' },
	{ interface: 'pv_media', up: true, proto: 'wireguard' } ] }; };
ap = m.apply.call({ args: { instance: 'media' } });
ok('the second account\'s instance connects where only its plan goes', ap.state == 'success' &&
	ap.gateway == 'DE#1', sprintf('%J', ap));
eq('with its own key registration', [ _registration.read('media').account, calls('planned2').register ],
	[ 'planned2', 1 ]);
eq('the instances say which account each device is on', map(m.instances.call({}).instances,
	(i) => [ i.instance, i.account, i.registration.provider, i.registration.account ]),
	[ [ 'main', 'planned1', 'planned', 'planned1' ], [ 'media', 'planned2', 'planned', 'planned2' ] ]);

// ── a plan read that fails or answers nonsense never widens it ───────────
ok('the outage switch is a write of the provider', m.provider_rpc_write.call({ args: { account: 'planned1',
	method: 'outage', args: { on: true } } }).ok === true);
eq('account_info failing leaves the tier as it was', [ _account.read_tier(cursor(), 'planned1'), tier_of('planned1') ],
	[ null, 0 ]);
m.provider_rpc_write.call({ args: { account: 'planned1', method: 'outage', args: { on: false } } });
for (let t in [ 'huge', 'odd', 'none' ]) {
	m.login.call({ args: { account: 'planned1', payload: { token: t } } });
	eq(sprintf('a tier answered as %s is not taken', t), [ _account.read_tier(cursor(), 'planned1'), tier_of('planned1') ],
		[ null, 0 ]);
}
eq('so the account is still offered its own plan', codes(m.locations.call({ args: { account: 'planned1' } })),
	[ [ 'nl', 1 ], [ 'se', 1 ] ]);
m.login.call({ args: { account: 'planned1', payload: { token: 'free' } } });

// An account whose plan was never read is offered what every plan has.
let a3 = m.create_account.call({ args: { provider: 'planned', label: 'Spare' } });
eq('an account whose tier is unknown counts as the lowest plan',
	[ a3.account.id, codes(m.locations.call({ args: { account: 'planned3' } })) ], [ 'planned3', [ [ 'nl', 1 ], [ 'se', 1 ] ] ]);
let res3 = _instance.resolve(cursor(), 'main');
eq('an instance resolves with its account\'s tier', [ res3.s.tier, res3.s.tier_known ], [ 0, true ]);
global.MOCK_UCI.burrow.spare = { '.type': 'instance', account: 'planned3', interface: 'pv_spare', enabled: '0' };
eq('and its status says the plan is not known yet', m.status.call({ args: { instance: 'spare' } }).plan,
	{ tier: 0, known: false, note: 'plan not known yet: free servers only' });
delete global.MOCK_UCI.burrow.spare;

// Signing out forgets the plan: the next sign-in may be another one.
let lo = m.logout.call({ args: { account: 'planned2' } });
ok('signing out of the second account works', lo.ok === true, sprintf('%J', lo));
eq('its tier goes with the session', _common.account_tier('planned2'), null);
eq('its instance is stopped, the other account\'s is not',
	[ global.MOCK_UCI.network.pv_media.auto, global.MOCK_UCI.network.burrow.auto ], [ '0', '1' ]);
eq('the other account is still signed in', m.session_state.call({ args: { account: 'planned1' } }).logged_in, true);
eq('the list is now fetched with the one signed in', _cache.fetch_account(cursor(),
	_instance.provider('planned').provider), { id: 'planned1', tier: 0 });
m.login.call({ args: { account: 'planned2', payload: { token: 'plus' } } });
// A session the service ended keeps the plan recorded; the list is still
// fetched only with an account that is signed in.
let p2 = CTX.make({ provider: _instance.provider('planned').provider, scope: { kind: 'account', id: 'planned2' } });
let kept = p2.secrets.get('session');
p2.secrets.delete('session');
eq('an account whose session ended is not fetched with, whatever its plan', [ tier_of('planned2'),
	_cache.fetch_account(cursor(), _instance.provider('planned').provider) ], [ 2, { id: 'planned1', tier: 0 } ]);
p2.secrets.set('session', kept);

// ── the plan is read again when the list is fetched with the account ─────
{
	m.logout.call({ args: { account: 'planned2' } });
	let p1 = CTX.make({ provider: _instance.provider('planned').provider, scope: { kind: 'account', id: 'planned1' } });
	let sess = p1.secrets.get('session');
	// The plan changed at the service since the sign-in.
	p1.secrets.set('session', { ...sess, plan: 'basic' });
	_cache.refresh(cursor(), 'planned');
	eq('a refresh fetched with an account reads its plan first', [ tier_of('planned1'),
		_cache.cache_head(LIST).fetched_tier ], [ 1, 1 ]);
	p1.secrets.set('session', sess);
	_account.read_tier(cursor(), 'planned1');
}

// ── a paid sign-in while a free account's fetch runs ─────────────────────
{
	// Only the free account signed in: the list is fetched with it.
	m.logout.call({ args: { account: 'planned2' } });
	let prov = _instance.provider('planned').provider;
	let real = prov.fetch_servers;
	// The paid account signs in while that fetch is under way.
	prov.fetch_servers = function(ctx) {
		prov.fetch_servers = real;
		m.login.call({ args: { account: 'planned2', payload: { token: 'plus' } } });
		return real(ctx);
	};
	let r = _cache.refresh(cursor(), 'planned');
	prov.fetch_servers = real;
	ok('the fetch started with the free account publishes', r.ok === true, sprintf('%J', r));
	eq('saying the plan it was fetched with', _cache.cache_head(LIST).fetched_tier, 0);
	eq('the paid account sees the list as being completed', m.status.call({ args: { instance: 'media' } }).plan,
		{ tier: 2, known: true, note: 'the server list is being completed for this plan' });
	let want = _cache.fetch_account(cursor(), prov);
	eq('the list is due at once, with the paid account', [ want, _service.due_lists({}, [ 'planned' ],
		{ cache_refresh_interval: 21600 }, time(), (id) => _cache.cache_head(LIST), false, (id) => want.tier) ],
		[ { id: 'planned2', tier: 2 }, [ 'planned' ] ]);
	_cache.refresh(cursor(), 'planned');
	eq('and once fetched, the paid account has the full view', [ _cache.cache_head(LIST).fetched_tier,
		codes(m.locations.call({ args: { account: 'planned2' } })), m.status.call({ args: { instance: 'media' } }).plan.note ],
		[ 2, [ [ 'de', 1 ], [ 'nl', 2 ], [ 'se', 2 ] ], null ]);
}

// ── a list fetched with a lower plan than an account has is due ─────────
{
	let now = time();
	let head = (h) => (id) => h;
	let want = (t) => (id) => t;
	let fresh = { cached_at_epoch: now, schema_version: _common.CACHE_SCHEMA_VERSION };
	let settings = { cache_refresh_interval: 21600 };
	let h = { ...fresh, fetched_tier: 2 };
	eq('a list fetched with the best plan is not due before its time',
		_service.due_lists({}, [ 'planned' ], settings, now, head(h), false, want(2)), []);
	h = { ...fresh, fetched_tier: 0 };
	eq('one fetched with a lower plan than a signed-in account has is due at once',
		_service.due_lists({}, [ 'planned' ], settings, now, head(h), false, want(2)), [ 'planned' ]);
	h = { ...fresh };
	eq('so is one that does not say (a list of an older version)',
		_service.due_lists({}, [ 'planned' ], settings, now, head(h), false, want(0)), [ 'planned' ]);
	let seen = { planned: now - 10 };
	eq('but not again before COVERAGE_RETRY when the fetch keeps falling short',
		_service.due_lists(seen, [ 'planned' ], settings, now, head({ ...fresh, fetched_tier: 0 }), false, want(2)), []);
	eq('and again after it', _service.due_lists({ planned: now - _service.COVERAGE_RETRY },
		[ 'planned' ], settings, now, head({ ...fresh, fetched_tier: 0 }), false, want(2)), [ 'planned' ]);
	eq('an untiered list is due on its schedule only',
		_service.due_lists({}, [ 'local' ], settings, now, head({ ...fresh }), false, want(null)), []);
}

// ── moving an instance to another account ────────────────────────────────
let pv = m.set_instance_account.call({ args: { instance: 'media', account: 'planned1', preview: true } });
ok('a move can be previewed', pv.ok === true && pv.preview === true && type(pv.plan) == 'object' &&
	global.MOCK_UCI.burrow.media.account == 'planned2', sprintf('%J', pv));
let mm = m.set_instance_account.call({ args: { instance: 'media', account: 'planned1',
	confirm: (pv.plan && pv.plan.needs) ? pv.plan.needs : {} } });
if (mm.ok !== true && mm.code == 'confirm')
	mm = m.set_instance_account.call({ args: { instance: 'media', account: 'planned1', confirm: mm.needs } });
ok('and made', mm.ok === true && global.MOCK_UCI.burrow.media.account == 'planned1', sprintf('%J', mm));
ok('its locations are those the new account\'s plan includes',
	index(global.MOCK_UCI.burrow.media.locations || [], 'de') < 0, sprintf('%J', global.MOCK_UCI.burrow.media));
eq('accounts follows', map(m.accounts.call({}).accounts, (r) => [ r.id, r.instances ]),
	[ [ 'planned1', [ 'main', 'media' ] ], [ 'planned2', [] ], [ 'planned3', [] ] ]);

// ── a registration is the account's it was made on ──────────────────────
// The account changed by hand, past set_instance_account: the device
// registered on the old account is not the new one's, so it is neither
// renewed nor reused there; the next connect registers on the new account.
{
	global.MOCK_UCI.burrow.media.locations = [ 'nl' ];
	ap = m.apply.call({ args: { instance: 'media' } });
	ok('the moved instance connects on its new account', ap.state == 'success' &&
		_registration.read('media').account == 'planned1', sprintf('%J', ap));
	let before = calls('planned2').register || 0;
	global.MOCK_UCI.burrow.media.account = 'planned2';
	ok('a renewal is refused for a registration of another account',
		m.key_renew.call({ args: { instance: 'media' } }).ok !== true && calls('planned2').renew == null);
	ap = m.apply.call({ args: { instance: 'media' } });
	ok('the next connect registers on the instance\'s account', ap.state == 'success' &&
		_registration.read('media').account == 'planned2' && calls('planned2').register == before + 1,
		sprintf('%J', [ ap, _registration.read('media') ]));
	global.MOCK_UCI.burrow.media.account = 'planned1';
	_registration.forget('media');
}

// ── renaming and deleting ────────────────────────────────────────────────
eq('an account is renamed', [ m.rename_account.call({ args: { account: 'planned2', label: 'Office' } }).ok,
	global.MOCK_UCI.burrow.planned2.label ], [ true, 'Office' ]);
let busy = m.delete_account.call({ args: { account: 'planned1' } });
ok('an account in use is not deleted, naming who uses it', busy.ok !== true && busy.code == 'in_use' &&
	global.MOCK_UCI.burrow.planned1 != null, sprintf('%J', busy));
let del = m.delete_account.call({ args: { account: 'planned2' } });
ok('an account no instance uses is deleted', del.ok === true && global.MOCK_UCI.burrow.planned2 == null,
	sprintf('%J', del));
ok('with its session and its tier', stat(STATE + '/accounts/planned2.json') == null &&
	_common.account_tier('planned2') == null);
eq('a call naming it is refused', m.session_state.call({ args: { account: 'planned2' } }).code, 'invalid_input');
let a4 = m.create_account.call({ args: { provider: 'planned', label: 'Again' } });
eq('its id is not given out again', a4.account.id, 'planned4');

_registration.forget('main');
_registration.forget('media');
for (let id in [ 'planned1', 'planned2', 'planned3', 'planned4' ]) {
	unlink(STATE + '/accounts/' + id + '.json');
	_common.forget_account_tier(id);
	unlink(_common.account_hold_path(id));
}
if (deleted_before != null)
	writefile(DELETED, deleted_before);
else
	unlink(DELETED);
unlink(LIST);
unlink(STATE + '/ifup-ok');
unlink(STATE + '/ubus-reload-ok');

print(fails ? sprintf('\nFAILURES: %d\n', fails) : '\nALL ACCOUNTS RPC TESTS PASSED\n');
if (fails)
	exit(1);
