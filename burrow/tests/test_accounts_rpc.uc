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

import { readfile, writefile, unlink, stat, mkdir, rmdir } from 'fs';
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

// An instance 'main' with no account yet, next to the shared options.
global.MOCK_UCI = {
	burrow: { globals: { '.type': 'globals', cache_dir: RUN, cache_refresh_interval: '21600' },
		main: { '.type': 'instance', account: '', enabled: '0', interface: 'burrow', auto_routing: '1',
		ipv6_mode: 'block', vpn_dns: 'off' } },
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
// The previous peer is one-hop: it is not put back up for a multi-hop
// instance (nothing was written over it either, so it is left as it was).
ok('an entry only outside the plan is never drawn: nothing connects, nothing one-hop is restored',
	ap.state == 'failure' && ap.restored === false && m.status.call({ args: { instance: 'main' } }).entry != 'DE#1',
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
// A new sign-in is a new session: an earlier one's tier is not its tier, and
// a nonsense answer is no tier either. Until one is read, the lowest plan.
for (let t in [ 'huge', 'odd', 'none' ]) {
	m.login.call({ args: { account: 'planned1', payload: { token: 'plus' } } });
	m.login.call({ args: { account: 'planned1', payload: { token: t } } });
	eq(sprintf('a tier answered as %s is not taken, nor the last sign-in\'s kept', t),
		[ _account.read_tier(cursor(), 'planned1'), tier_of('planned1'), _instance.resolve(cursor(), 'main').s.tier ],
		[ null, null, 0 ]);
}

// An answer that comes back after the session it was asked in has ended.
{
	let prov = _instance.provider('planned').provider;
	let real = prov.account_info;
	m.login.call({ args: { account: 'planned1', payload: { token: 'plus' } } });
	let late = function(between) {
		prov.account_info = function(ctx) {
			let answer = real(ctx);
			between();
			return answer;
		};
		let t = _instance.read_account_tier(cursor(), prov, 'planned1');
		prov.account_info = real;
		return t;
	};
	eq('a paid answer that arrives after a sign-out is dropped', [ late(function() {
		m.logout.call({ args: { account: 'planned1' } });
	}), tier_of('planned1') ], [ null, null ]);
	m.provider_rpc_write.call({ args: { account: 'planned1', method: 'outage', args: { on: true } } });
	m.login.call({ args: { account: 'planned1', payload: { token: 'free' } } });
	eq('so a sign-in whose own plan read fails is not given it', tier_of('planned1'), null);
	m.provider_rpc_write.call({ args: { account: 'planned1', method: 'outage', args: { on: false } } });
	m.login.call({ args: { account: 'planned1', payload: { token: 'plus' } } });
	eq('a paid answer that arrives after another sign-in is dropped', [ late(function() {
		m.login.call({ args: { account: 'planned1', payload: { token: 'free' } } });
	}), tier_of('planned1') ], [ null, 0 ]);
	eq('an answer within the same session is recorded', [ late(function() {}), tier_of('planned1') ], [ 0, 0 ]);
	// The sign-out above took the account's instance down: up again.
	ok('the instance connects again', m.apply.call({ args: { instance: 'main' } }).state == 'success');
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
	eq('the list is due at once, with the paid account', [ want, _service.due_lists({ planned: time() },
		[ 'planned' ], { cache_refresh_interval: 21600 }, time(), (id) => _cache.cache_head(LIST), false,
		(id) => want.tier, {}) ],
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
	// The daemon's own memory: an ordinary refresh started 10 seconds ago,
	// before the paid account signed in.
	let seen = { planned: now - 10 }, cover = {};
	let low = head({ ...fresh, fetched_tier: 0 });
	eq('a tier the list was not fetched for is due on the next tick, however recent the last refresh',
		_service.due_lists(seen, [ 'planned' ], settings, now, low, false, want(2), cover), [ 'planned' ]);
	eq('but not again for that tier before COVERAGE_RETRY when the fetch keeps falling short',
		_service.due_lists(seen, [ 'planned' ], settings, now + 30, low, false, want(2), cover), []);
	eq('and again after it', _service.due_lists(seen, [ 'planned' ], settings, now + _service.COVERAGE_RETRY, low,
		false, want(2), cover), [ 'planned' ]);
	eq('a higher tier still is a new need, due at once', _service.due_lists(seen, [ 'planned' ], settings,
		now + _service.COVERAGE_RETRY + 30, low, false, want(3), cover), [ 'planned' ]);
	_service.due_lists(seen, [ 'planned' ], settings, now + _service.COVERAGE_RETRY + 60,
		head({ ...fresh, fetched_tier: 3 }), false, want(3), cover);
	eq('once the list has it, the need is forgotten', cover, {});
	eq('nothing is due while a refresh runs', _service.due_lists({}, [ 'planned' ], settings, now, low, true, want(2), {}),
		[]);
	eq('an untiered list is due on its schedule only',
		_service.due_lists({}, [ 'local' ], settings, now, head({ ...fresh }), false, want(null), {}), []);

	// The plan read's pacing (burrow.service tier_read_due), on successive
	// ticks of one daemon: an unknown plan and a stale known one alike are
	// asked for once per interval, however often the read fails.
	let iv = 21600, tried = null, asks = 0;
	for (let tick = 0; tick < 4; tick++)
		if (_service.tier_read_due(null, tried, now + tick * 30, iv)) {
			tried = now + tick * 30;
			asks++;
		}
	eq('an unknown plan whose read fails is asked for once per interval, not every tick', asks, 1);
	eq('and again once the interval has passed', _service.tier_read_due(null, tried, tried + iv, iv), true);
	let stale = { tier: 1, at: now - iv - 5 };
	tried = null;
	asks = 0;
	for (let tick = 0; tick < 4; tick++)
		if (_service.tier_read_due(stale, tried, now + tick * 30, iv)) {
			tried = now + tick * 30;
			asks++;
		}
	eq('a stale known plan whose read fails likewise, keeping its tier', [ asks, stale.tier ], [ 1, 1 ]);
	eq('a fresh known plan is not asked for', _service.tier_read_due({ tier: 1, at: now - 60 }, null, now, iv), false);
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

// ── a record of another account is never this account's ─────────────────
// The instance's account changed by hand while its record was unfinished:
// whatever the interface shows, the record is the old account's.
const WGKEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
let lold = m.create_account.call({ args: { provider: 'local', label: 'Old' } }).account.id;
let lnew = m.create_account.call({ args: { provider: 'local', label: 'New' } }).account.id;
{
	global.MOCK_UCI.burrow.side = { '.type': 'instance', account: lnew, interface: 'pv_side', enabled: '1' };
	let foreign = (tag) => {
		let iface = { '.type': 'interface', proto: 'wireguard', private_key: WGKEY, auto: '1' };
		iface[_registration.IFACE_TAG] = 'old-tag';
		global.MOCK_UCI.network.pv_side = iface;
		let prev = { provider: 'local', account: lold, public_key: WGKEY, gen: 1, active_gen: 1,
			registration: { id: 'old-account-device', addresses: [ '10.77.0.2/32' ], expires_at: time() + 86400 } };
		_registration.restore('side', { ...prev, gen: 2, pending: { tag: tag, stage: 'renew', previous: prev,
			since: time() } });
	};
	for (let t in [ [ 'old-tag', 'on the interface' ], [ 'other-tag', 'not on the interface' ] ]) {
		foreign(t[0]);
		let r = m.key_renew.call({ args: { instance: 'side' } });
		ok(sprintf('a renewal of another account\'s unfinished record (%s) is refused', t[1]), r.ok !== true &&
			r.registration == null && r.repaired == null && (_registration.read('side') || {}).account == lold,
			sprintf('%J', r));
	}
	let settled = { provider: 'local', account: lold, public_key: WGKEY, gen: 3, active_gen: 2,
		registration: { id: 'old-account-device', addresses: [ '10.77.0.2/32' ], expires_at: time() + 86400 } };
	_registration.restore('side', settled);
	eq('another account\'s record owes this instance no activation', [ _registration.owed(settled),
		require('burrow.apply').owes_activation(cursor(), 'side') ], [ true, false ]);
	_registration.forget('side');
	delete global.MOCK_UCI.burrow.side;
	delete global.MOCK_UCI.network.pv_side;
}

// ── moving an instance takes a slot of the target account ──────────────
{
	let lim = m.create_account.call({ args: { provider: 'limited', label: 'One device' } }).account.id;
	global.MOCK_UCI.burrow.side = { '.type': 'instance', account: lnew, interface: 'pv_side', enabled: '0' };
	ok('precondition: the target\'s one slot is taken',
		m.create_instance.call({ args: { instance: 'occupied', account: lim } }).ok === true);
	let pv = m.set_instance_account.call({ args: { instance: 'side', account: lim, preview: true } });
	let mv = m.set_instance_account.call({ args: { instance: 'side', account: lim } });
	ok('a move to a full account is refused, the preview says so too', pv.code == 'device_limit' &&
		mv.code == 'device_limit' && global.MOCK_UCI.burrow.side.account == lnew &&
		global.MOCK_UCI.burrow.side.account_pending == null, sprintf('%J / %J', pv, mv));
	m.delete_instance.call({ args: { instance: 'occupied' } });
	// A create that takes the slot while the move is under way: the move
	// checks again where it takes the slot.
	let R2 = require('burrow.routing');
	let real_fw = R2.activate_firewall;
	// (Another process: the rpc write lock this call holds does not stop it.)
	let raced = null;
	R2.activate_firewall = function() {
		R2.activate_firewall = real_fw;
		raced = require('burrow.apply').create_instance(cursor(), 'occupied', lim);
		return real_fw();
	};
	mv = m.set_instance_account.call({ args: { instance: 'side', account: lim } });
	R2.activate_firewall = real_fw;
	ok('a slot taken while the move runs is not taken twice', raced && raced.ok === true && mv.code == 'device_limit' &&
		global.MOCK_UCI.burrow.occupied.account == lim && global.MOCK_UCI.burrow.side.account_pending == null,
		sprintf('%J', mv));
	m.delete_instance.call({ args: { instance: 'occupied' } });
	// An unfinished move holds the slot: nobody else gets it, and the same
	// move asked again is not refused for its own claim.
	global.MOCK_UCI.burrow.side.account_pending = lim;
	eq('an unfinished move holds the slot', m.create_instance.call({ args: { instance: 'occupied', account: lim } }).code,
		'device_limit');
	let again = m.set_instance_account.call({ args: { instance: 'side', account: lim, preview: true } });
	ok('the same move asked again is not refused for its own claim', again.code != 'device_limit', sprintf('%J', again));
	delete global.MOCK_UCI.burrow.side.account_pending;

	// The provider's count decides where the move takes its slot too: it
	// reports one of two devices in use, which the instance here already
	// holds, so there is room though the instances here alone fill the
	// provider's default limit of one.
	global.MOCK_UCI.burrow.holder = { '.type': 'instance', account: lim, interface: 'pv_holder', enabled: '0' };
	_registration.record('holder', 'limited', { id: 'dev-holder', addresses: [ '10.64.0.9/32' ] }, null, null, null, lim);
	global.LIMITED_DEVICES = { used: 1, max: 3 };
	// And an instance waiting on the account goes between the first check and
	// the one under the lock: the count is asked again there, not replaced by
	// the instances here (which fill the declared limit of one).
	global.MOCK_UCI.burrow.idle = { '.type': 'instance', account: lim, interface: 'pv_idle', enabled: '0' };
	let R3 = require('burrow.routing'), real_fw3 = R3.activate_firewall;
	R3.activate_firewall = function() {
		R3.activate_firewall = real_fw3;
		delete global.MOCK_UCI.burrow.idle;
		return real_fw3();
	};
	global.LIMITED_ASKED = 0;
	let roomy = m.set_instance_account.call({ args: { instance: 'side', account: lim } });
	R3.activate_firewall = real_fw3;
	ok('with the provider counting a free slot the move is made, checked again where the slot is taken',
		roomy.code != 'device_limit' && global.MOCK_UCI.burrow.side.account == lim && global.LIMITED_ASKED == 2,
		sprintf('%J asked %d', roomy, global.LIMITED_ASKED));
	delete global.LIMITED_ASKED;
	delete global.LIMITED_DEVICES;
	_registration.forget('holder');
	_registration.forget('side');
	delete global.MOCK_UCI.burrow.holder;
	delete global.MOCK_UCI.burrow.side;
	m.delete_account.call({ args: { account: lim } });
}

// ── a provider names its account only while it has one configured ───────
{
	writefile(_common.account_hold_path(lold), '1\n');
	let calls_of = (id) => CTX.make({ provider: _instance.provider('local').provider,
		scope: { kind: 'account', id: id } }).secrets.get('calls') || {};
	let before = calls_of(lnew).maintain_forced || 0;
	eq('two configured, one being removed: the provider names neither, for a read',
		m.session_state.call({ args: { provider: 'local' } }).code, 'invalid_input');
	eq('nor for a write, and the other account is not touched', [ m.refresh_session.call({ args: { provider: 'local' } }).code,
		calls_of(lnew).maintain_forced || 0 ], [ 'invalid_input', before ]);
	let del = m.delete_account.call({ args: { account: lold } });
	ok('once the removal is done', del.ok === true, sprintf('%J', del));
	eq('the provider names the one left', m.session_state.call({ args: { provider: 'local' } }).account_id, lnew);
}

// ── a plan record that cannot be deleted keeps the deletion unfinished ──
{
	let id = m.create_account.call({ args: { provider: 'local', label: 'Stuck' } }).account.id;
	mkdir(_common.account_tier_path(id));
	writefile(_common.account_tier_path(id) + '/block', 'x');
	let d = m.delete_account.call({ args: { account: id } });
	ok('a plan record left behind fails the deletion, to be retried', d.ok !== true && d.code == 'state' &&
		stat(_common.account_tier_path(id)) != null, sprintf('%J', d));
	unlink(_common.account_tier_path(id) + '/block');
	rmdir(_common.account_tier_path(id));
	d = m.delete_account.call({ args: { account: id } });
	ok('the retry finishes it', d.ok === true && stat(_common.account_tier_path(id)) == null &&
		global.MOCK_UCI.burrow[id] == null, sprintf('%J', d));
}

// ── session counts are never reused ─────────────────────────────────────
{
	let P = _instance.provider('planned').provider, REAL = P.account_info;
	// Sessions are counted on, never from the start again: a sign-out and a
	// sign-in after it are two new sessions, so the first sign-in's count is
	// not met again by the next one's.
	let fresh = m.create_account.call({ args: { provider: 'planned', label: 'Fresh' } }).account.id;
	m.login.call({ args: { account: fresh, payload: { token: 'plus' } } });
	P.account_info = function(ctx) {
		let answer = REAL(ctx);
		m.logout.call({ args: { account: fresh } });
		m.login.call({ args: { account: fresh, payload: { token: 'free' } } });
		return answer;
	};
	let t = _instance.read_account_tier(cursor(), P, fresh);
	P.account_info = REAL;
	eq('a paid answer that arrives after a sign-out and a new sign-in is dropped', [ t, tier_of(fresh) ], [ null, 0 ]);
	m.delete_account.call({ args: { account: fresh } });
}

_registration.forget('main');
_registration.forget('media');
for (let id in [ 'planned1', 'planned2', 'planned3', 'planned4', 'planned5', 'local1', 'local2', 'local3', 'limited1' ]) {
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
