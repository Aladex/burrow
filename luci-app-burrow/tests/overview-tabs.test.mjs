// SPDX-License-Identifier: MIT
// The page's two tabs and the Providers tab, against eight made-up providers
// (fixtures.mjs FLEET): the case the layout is built for, so it is the case
// it is tested with.
//
//  1. Tabs: the theme's own tab menu, which tab opens (address, then this
//     browser's memory, then Instances), the keyboard, and storage that is
//     missing or refuses.
//  2. Providers: one row per provider, in a fixed order (in use, ready, the
//     rest; by name within each), the row's state, count and actions, the
//     detail behind the expander, and the plugin hooks the row reads.
//  3. Instances: no provider rows; a line for each provider an instance uses
//     that needs the user, with the way to its row.
//  4. Adding an instance: the providers' states in the choice, and the
//     sign-in offered when the chosen provider is not signed in.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, El, text, findAllClass, findOneClass, fakeDocument, resetFocus,
	htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.document = globalThis.document || { addEventListener() {} };

const here = dirname(fileURLToPath(import.meta.url));
const EV = { preventDefault() {}, stopPropagation() {} };

// A browser window per test: an address hash, a storage that can refuse,
// and the history call the page writes the hash with.
let win;
function browser(opts) {
	opts = opts || {};
	const store = Object.assign({}, opts.store || {});
	const listeners = {};
	win = {
		navigator: { language: 'en' },
		confirm: () => true,
		location: { hash: opts.hash || '' },
		history: { replaceState(_s, _t, url) { win.location.hash = url; win.replaced.push(url); } },
		replaced: [],
		store,
		listeners,
		addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); }
	};
	if (opts.storage === 'refuses')
		Object.defineProperty(win, 'localStorage', { get() { throw new Error('denied'); } });
	else
		win.localStorage = {
			getItem: (k) => (k in store ? store[k] : null),
			setItem: (k, v) => { store[k] = String(v); }
		};
	globalThis.window = win;
	return win;
}

let savedWindow;
beforeEach(() => { savedWindow = globalThis.window; resetFocus(); });
afterEach(() => { globalThis.window = savedWindow; });

async function fleetPage(opts) {
	opts = opts || {};
	browser(opts.browser);
	const plugins = F.fleetPlugins();
	if (opts.plugins)
		opts.plugins(plugins);
	const L = loadView({ uci: F.fleetUci(), rpc: F.fleetRpc(opts.rpc), plugins });
	if (opts.modalHandlers)
		L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(L.spec);
	const node = ctx.render(await ctx.load());
	await new Promise((r) => setTimeout(r, 0));
	return { L, ctx, node };
}

const has = (n, cls) => String((n && n.attrs && n.attrs.class) || '').split(/\s+/).includes(cls);
const rowsOf = (ctx) => findAllClass(ctx.provListEl, 'bw-prov');
const rowOf = (ctx, pid) => rowsOf(ctx).find((r) => r.attrs['data-provider'] === pid);
const keyIn = (el, key) => {
	let hit = null;
	const walk = (n) => {
		if (hit || !n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.attrs && n.attrs['data-bw-focus'] === key)
			hit = n;
		else
			walk(n.children);
	};
	walk(el);
	return hit;
};
const visible = (ctx, tab) => !has(ctx.tabPanels[tab], 'hidden');

// ── 1. tabs ────────────────────────────────────────────────────────────────

test('the page has two tabs, in the theme\'s own tab menu, and opens on Instances', async () => {
	const { ctx, node } = await fleetPage();
	const menu = findOneClass(node, 'cbi-tabmenu');
	assert.ok(menu, 'no cbi-tabmenu');
	assert.equal(menu.attrs.role, 'tablist');
	const items = menu.children.filter((c) => c && c.tag === 'li');
	assert.deepEqual(items.map(text), [ 'Instances', 'Providers' ]);
	assert.deepEqual(items.map((li) => li.attrs.class), [ 'cbi-tab', 'cbi-tab-disabled' ],
		'the theme marks the open tab cbi-tab and the others cbi-tab-disabled');
	const links = items.map((li) => li.children[0]);
	assert.deepEqual(links.map((a) => a.attrs.href), [ '#instances', '#providers' ]);
	assert.deepEqual(links.map((a) => a.attrs.role), [ 'tab', 'tab' ]);
	assert.deepEqual(links.map((a) => a.attrs['aria-selected']), [ 'true', 'false' ]);
	assert.deepEqual(links.map((a) => a.attrs.tabindex), [ '0', '-1' ]);
	assert.equal(links[1].attrs['aria-controls'], 'bw-panel-providers');
	assert.equal(ctx.tabPanels.providers.attrs.role, 'tabpanel');
	assert.ok(visible(ctx, 'instances') && !visible(ctx, 'providers'));
	assert.deepEqual(htmlAssignments(node), [], 'nothing on the page may go through innerHTML');
});

test('a tab click shows it, and is written to the address and to this browser', async () => {
	const { ctx } = await fleetPage();
	let prevented = false;
	ctx.tabLinks.providers.attrs.click({ preventDefault() { prevented = true; } });
	assert.ok(prevented, 'the link must not jump the page to an anchor');
	assert.ok(visible(ctx, 'providers') && !visible(ctx, 'instances'));
	assert.equal(ctx.tabItems.providers.attrs.class, 'cbi-tab');
	assert.equal(win.store['burrow.tab'], 'providers');
	assert.deepEqual(win.replaced, [ '#providers' ], 'the address names the tab, without a history entry');
});

test('the address opens its tab, before what this browser remembers', async () => {
	const { ctx } = await fleetPage({ browser: { hash: '#providers', store: { 'burrow.tab': 'instances' } } });
	assert.ok(visible(ctx, 'providers'));
	assert.deepEqual(win.replaced, [], 'opening a tab from the address writes nothing');
});

test('without an address, the tab this browser showed last opens', async () => {
	const { ctx } = await fleetPage({ browser: { store: { 'burrow.tab': 'providers' } } });
	assert.ok(visible(ctx, 'providers'));
	const other = await fleetPage({ browser: { store: { 'burrow.tab': 'nonsense' } } });
	assert.ok(visible(other.ctx, 'instances'), 'an unknown stored tab falls back to Instances');
});

test('a storage that refuses leaves the tabs working', async () => {
	const { ctx } = await fleetPage({ browser: { storage: 'refuses' } });
	assert.ok(visible(ctx, 'instances'));
	ctx.tabLinks.providers.attrs.click(EV);
	assert.ok(visible(ctx, 'providers'));
});

test('a changed address switches the tab', async () => {
	const { ctx } = await fleetPage();
	win.location.hash = '#providers';
	win.listeners.hashchange.forEach((fn) => fn());
	assert.ok(visible(ctx, 'providers'));
	win.location.hash = '#elsewhere';
	win.listeners.hashchange.forEach((fn) => fn());
	assert.ok(visible(ctx, 'providers'), 'a hash that is not a tab changes nothing');
});

test('the arrow keys move between the tabs and take the focus along', async () => {
	const { ctx } = await fleetPage();
	ctx.tabLinks.instances.focus();
	let prevented = false;
	ctx.tabLinks.instances.attrs.keydown({ key: 'ArrowRight', preventDefault() { prevented = true; } });
	assert.ok(prevented);
	assert.ok(visible(ctx, 'providers'));
	assert.equal(fakeDocument.activeElement, ctx.tabLinks.providers);
	ctx.tabLinks.providers.attrs.keydown({ key: 'ArrowRight', preventDefault() {} });
	assert.ok(visible(ctx, 'instances'), 'the list wraps around');
	ctx.tabLinks.instances.attrs.keydown({ key: 'End', preventDefault() {} });
	assert.ok(visible(ctx, 'providers'));
	ctx.tabLinks.providers.attrs.keydown({ key: 'Tab', preventDefault() { throw new Error('Tab was taken'); } });
	assert.ok(visible(ctx, 'providers'));
});

test('Save and reconnect belongs to the Instances tab: on Providers it is not there', async () => {
	const { ctx, node } = await fleetPage();
	const footers = findAllClass(node, 'cbi-page-actions');
	assert.equal(footers.length, 1, 'more than one Save and reconnect on the page');
	const footer = footers[0];
	assert.ok(ctx.tabPanels.instances.contains(footer), 'the instance footer is outside the Instances tab');
	assert.ok(footer.contains(ctx.saveBtn), 'the Save and reconnect the page drives is not this one');
	assert.ok(!ctx.tabPanels.providers.contains(footer));
	ctx.tabLinks.providers.attrs.click(EV);
	assert.ok(!footer.isRendered(), 'the instance footer shows on Providers');
});

// ── 2. the Providers tab ───────────────────────────────────────────────────

test('eight providers: in use first, then ready, then the rest, by name within each', async () => {
	const { ctx } = await fleetPage();
	assert.deepEqual(rowsOf(ctx).map((r) => r.attrs['data-provider']),
		[ 'acme', 'delta', 'ember', 'fjord', 'boreal', 'cirrus', 'gale', 'hollow' ]);
});

test('each row: light and name, the state in a few words, the instance count, its actions', async () => {
	const { ctx } = await fleetPage();
	const want = {
		acme: [ /^signed in, session until /, '1 instance', [ 'Update server list', 'Sign out' ], 'bw-led-ok' ],
		delta: [ /^second factor required$/, '1 instance', [ 'Enter code' ], 'bw-led-warn' ],
		ember: [ /^not signed in$/, '2 instances', [ 'Sign in' ], 'bw-led-bad' ],
		fjord: [ /^2 files imported$/, '1 instance', [ 'Import' ], 'bw-led-ok' ],
		boreal: [ /^signed in, session until /, 'no instances', [ 'Update server list', 'Sign out' ], 'bw-led-ok' ],
		cirrus: [ /^not signed in$/, 'no instances', [ 'Sign in' ], 'bw-led-bad' ],
		gale: [ /^session expired$/, 'no instances', [ 'Sign in again' ], 'bw-led-warn' ],
		hollow: [ /^not signed in$/, 'no instances', [ 'Sign in' ], 'bw-led-bad' ]
	};
	for (const f of F.FLEET) {
		const row = rowOf(ctx, f.id);
		const [ state, count, acts, led ] = want[f.id];
		assert.equal(text(findOneClass(row, 'bw-prov-name')), f.label);
		assert.ok(has(findOneClass(row, 'bw-led'), led), f.id + ' light');
		assert.match(text(findOneClass(row, 'bw-prov-state')), state, f.id);
		assert.equal(text(findOneClass(row, 'bw-prov-count')), count, f.id);
		assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-act'), 'cbi-button').map(text), acts, f.id);
	}
	assert.equal(findOneClass(rowOf(ctx, 'ember'), 'bw-prov-count').attrs.title, 'travel and kids');
});

test('every detail is closed until asked for, so an unused provider is one short row', async () => {
	const { ctx } = await fleetPage();
	for (const r of rowsOf(ctx)) {
		assert.ok(has(findOneClass(r, 'bw-prov-detail'), 'hidden'), r.attrs['data-provider']);
		assert.equal(findAllClass(r, 'bw-prov-row').length, 1);
	}
});

test('the expander opens the detail: the explanation, the account, the instances, the settings', async () => {
	const { ctx } = await fleetPage();
	const row = rowOf(ctx, 'acme');
	const exp = keyIn(row, 'exp');
	assert.equal(exp.tag, 'button');
	assert.equal(exp.attrs.type, 'button');
	assert.equal(exp.attrs['aria-expanded'], 'false');
	assert.equal(text(findOneClass(exp, 'bw-prov-chev')), '▸');
	exp.attrs.click(EV);
	const detail = findOneClass(row, 'bw-prov-detail');
	assert.ok(!has(detail, 'hidden'));
	assert.equal(keyIn(row, 'exp').attrs['aria-expanded'], 'true');
	assert.equal(text(findOneClass(keyIn(row, 'exp'), 'bw-prov-chev')), '▾');
	assert.equal(detail.attrs.id, keyIn(row, 'exp').attrs['aria-controls']);
	assert.match(text(detail), /Signing out leaves the devices on the account\./, 'the sign-out note');
	assert.match(text(detail), /Account.*Acme Plus, up to 10 devices/, 'the account line, as the plugin renders it');
	assert.match(text(detail), /Instances.*main/);
	keyIn(row, 'exp').attrs.click(EV);
	assert.ok(has(findOneClass(row, 'bw-prov-detail'), 'hidden'), 'a second press closes it');
});

test('a provider that needs the user explains itself in its detail', async () => {
	const { ctx } = await fleetPage();
	assert.match(text(findOneClass(rowOf(ctx, 'delta'), 'bw-prov-detail')), /Enter the code from your authenticator/);
	assert.match(text(findOneClass(rowOf(ctx, 'gale'), 'bw-prov-detail')), /tunnels keep running/);
	assert.match(text(findOneClass(rowOf(ctx, 'hollow'), 'bw-prov-detail')), /Hollow needs your account/);
});

test('a provider without a sign-in: its summary, its own action, its settings', async () => {
	const { ctx } = await fleetPage({ browser: { hash: '#providers' } });
	const row = rowOf(ctx, 'fjord');
	const pl = ctx.plugin('fjord');
	const imp = findAllClass(findOneClass(row, 'bw-prov-act'), 'cbi-button')[0];
	assert.equal(text(imp), 'Import');
	await imp.attrs.click(EV);
	assert.ok(!has(findOneClass(row, 'bw-prov-detail'), 'hidden'), 'Import opens the detail');
	assert.equal(fakeDocument.activeElement, pl.fileEl, 'and puts the keyboard on the plugin\'s field');
	assert.ok(findOneClass(row, 'bw-prov-detail').contains(pl.fileEl));
});

test('a plugin hook that throws or answers nonsense leaves a usable row', async () => {
	browser();
	const plugins = F.fleetPlugins();
	plugins['burrow.provider.fjord'].summary = () => { throw new Error('boom'); };
	plugins['burrow.provider.fjord'].rowAction = () => ({ label: 'Import' });
	const L = loadView({ uci: F.fleetUci(), rpc: F.fleetRpc(), plugins });
	const ctx = Object.create(L.spec);
	ctx.render(await ctx.load());
	const row = rowOf(ctx, 'fjord');
	assert.equal(text(findOneClass(row, 'bw-prov-state')), 'no sign-in needed');
	assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-act'), 'cbi-button'), [],
		'an action without a handler is not drawn');
});

test('a plugin asks for its row to be redrawn when its summary changes', async () => {
	const { ctx } = await fleetPage();
	const api = ctx.providerApi('fjord');
	ctx.plugin('fjord').summary = () => '3 files imported';
	api.repaintRow();
	assert.equal(text(findOneClass(rowOf(ctx, 'fjord'), 'bw-prov-state')), '3 files imported');
});

test('Sign out on a row asks first, and Update server list is that provider\'s', async () => {
	const { ctx, L } = await fleetPage({ modalHandlers: true });
	const before = L.modals.length;
	await keyIn(rowOf(ctx, 'boreal'), 'sign-out').attrs.click(EV);
	assert.equal(L.rpcCalls.filter((c) => c.method === 'logout').length, 0, 'signed out before confirming');
	assert.equal(L.modals.length, before + 1);
	assert.equal(String(L.modals[L.modals.length - 1].title), 'Sign out of Boreal?');
	ctx.handleRefreshLocations = (pid) => { ctx.refreshed = pid; };
	keyIn(rowOf(ctx, 'boreal'), 'update-list').attrs.click(EV);
	assert.equal(ctx.refreshed, 'boreal');
});

test('a provider that signs in moves up, and the keyboard stays where it was', async () => {
	const { ctx } = await fleetPage({ browser: { hash: '#providers' } });
	ctx.setProviderOpen('hollow', true);
	const exp = keyIn(rowOf(ctx, 'hollow'), 'exp');
	exp.focus();
	ctx.setSession('hollow', F.fleetSession('in'));
	ctx.renderBand();
	assert.deepEqual(rowsOf(ctx).map((r) => r.attrs['data-provider']),
		[ 'acme', 'delta', 'ember', 'fjord', 'boreal', 'hollow', 'cirrus', 'gale' ]);
	assert.equal(fakeDocument.activeElement && fakeDocument.activeElement.attrs['data-bw-focus'], 'exp');
	assert.ok(rowOf(ctx, 'hollow').contains(fakeDocument.activeElement), 'focus moved to another row');
});

test('the providers table stacks on a phone, the way the instances rows wrap', () => {
	const { src } = loadView();
	assert.ok(src.includes('@media (max-width:33.99em){.bw-prov-row{flex-wrap:wrap}'),
		'below 34em a row wraps');
	assert.ok(src.includes('.bw-prov-info{flex-basis:100%}'), 'the state takes a line of its own');
	assert.ok(src.includes('.bw-prov-act{margin-left:0;justify-content:flex-start}'),
		'and so do the actions, on the left edge');
	assert.ok(src.includes('.bw-prov-row{display:flex;'), 'flex rows, never the theme\'s table');
});

test('the core view names no provider: everything provider-specific comes from a plugin', () => {
	const src = readFileSync(join(here, '../htdocs/luci-static/resources/view/burrow/overview.js'), 'utf8')
		// Comments may give an example; code may not depend on one.
		.replace(/\/\/[^\n]*/g, '');
	for (const id of [ 'proton', 'nord', 'mullvad', 'wireguard' ])
		assert.ok(!new RegExp('[\'"]' + id + '[\'"_.]', 'i').test(src), 'the view names ' + id);
});

// ── 3. the Instances tab ───────────────────────────────────────────────────

test('the Instances tab has no provider rows, and a line for each used provider that needs the user', async () => {
	const { ctx } = await fleetPage();
	assert.equal(findAllClass(ctx.tabPanels.instances, 'bw-prov').length, 0);
	const lines = findAllClass(ctx.attnEl, 'bw-attn');
	assert.deepEqual(lines.map((l) => l.attrs['data-provider']), [ 'delta', 'ember' ],
		'unused providers are left to the Providers tab; signed-in ones need nothing');
	assert.ok(has(lines[0], 'alert-message') && has(lines[0], 'warning'), 'the theme\'s own warning');
	assert.equal(text(findOneClass(lines[1], 'bw-attn-text')), 'Ember: not signed in. Used by travel and kids.');
	assert.equal(text(findOneClass(lines[0], 'bw-attn-text')), 'Delta: second factor required. Used by media.');
});

test('the line\'s button opens the provider\'s row, its detail and its first action', async () => {
	const { ctx } = await fleetPage();
	const btn = keyIn(ctx.attnEl, 'attn:ember');
	assert.equal(text(btn), 'Open in Providers');
	btn.focus();
	btn.attrs.click(EV);
	assert.ok(visible(ctx, 'providers'));
	assert.equal(win.location.hash, '#providers');
	assert.ok(!has(findOneClass(rowOf(ctx, 'ember'), 'bw-prov-detail'), 'hidden'));
	assert.equal(fakeDocument.activeElement, keyIn(rowOf(ctx, 'ember'), 'login'));
	assert.equal(text(fakeDocument.activeElement), 'Sign in');
});

test('once every used provider is fine, the lines are gone', async () => {
	const { ctx } = await fleetPage();
	ctx.setSession('delta', F.fleetSession('in'));
	ctx.setSession('ember', F.fleetSession('in'));
	ctx.renderBand();
	assert.equal(findAllClass(ctx.attnEl, 'bw-attn').length, 0);
});

// ── 4. adding an instance ──────────────────────────────────────────────────

test('the provider choice puts used providers first and says each one\'s state', async () => {
	const { ctx, L } = await fleetPage();
	ctx.showAddInstanceModal();
	const sel = findAllClass(L.modals[L.modals.length - 1].children, 'cbi-input-select')[0];
	const opts = sel.children.filter((o) => o && o.tag === 'option');
	assert.deepEqual(opts.map((o) => o.attrs.value),
		[ '', 'acme', 'delta', 'ember', 'fjord', 'boreal', 'cirrus', 'gale', 'hollow' ]);
	assert.equal(text(opts[3]), 'Ember, not signed in');
	assert.equal(text(opts[4]), 'Fjord files, 2 files imported');
	assert.match(text(opts[1]), /^Acme VPN, signed in, session until /);
	assert.equal(text(opts[7]), 'Gale, session expired');
});

async function add(pid, opts) {
	opts = opts || {};
	const r = await fleetPage({ plugins: opts.plugins, rpc: Object.assign({
		create_instance: { ok: true, instance: 'extra', provider: pid }
	}, opts.rpc || {}) });
	const { ctx, L } = r;
	ctx.notice = (t, k) => { (ctx.notes = ctx.notes || []).push(String(t)); return {}; };
	ctx.selectInstance = () => Promise.resolve();
	ctx.refreshStatus = () => Promise.resolve();
	ctx.showLoginModal = (p, step) => { ctx.loginFor = [ p, step ]; };
	const before = L.modals.length;
	await ctx.addInstance(El('input', { value: 'extra' }), El('div', {}), El('select', { value: pid }));
	return Object.assign(r, { offers: L.modals.slice(before) });
}

test('an instance added for a provider not signed in offers the sign-in right there', async () => {
	const { ctx, offers } = await add('hollow');
	assert.equal(offers.length, 1, 'no offer');
	const body = offers[0].children;
	assert.match(text(body), /Hollow: not signed in\. The instance connects once that is settled/);
	const go = keyIn(body, 'offer-go');
	assert.equal(text(go), 'Sign in');
	assert.ok(keyIn(body, 'offer-later'), 'the user can leave it for later');
	go.attrs.click(EV);
	assert.deepEqual(ctx.loginFor, [ 'hollow', '' ]);
});

test('the offer is the row\'s own action: a pending code resumes, an expired session signs in again', async () => {
	let r = await add('delta');
	let go = keyIn(r.offers[0].children, 'offer-go');
	assert.equal(text(go), 'Enter code', 'the second factor was restarted as a new sign-in');
	go.attrs.click(EV);
	assert.deepEqual(r.ctx.loginFor, [ 'delta', 'second_factor' ]);
	assert.equal(text(go), text(keyIn(rowOf(r.ctx, 'delta'), 'login')), 'the offer and the row differ');
	r = await add('gale');
	go = keyIn(r.offers[0].children, 'offer-go');
	assert.equal(text(go), 'Sign in again');
	go.attrs.click(EV);
	assert.deepEqual(r.ctx.loginFor, [ 'gale', '' ]);
});

test('a kept session gets the plugin\'s own action in the offer, not a new sign-in', async () => {
	const seen = [];
	const r = await add('cirrus', {
		plugins: (pl) => {
			pl['burrow.provider.cirrus'].statusAction = (action) => (action === 'expired_plan'
				? { label: 'Check again', detail: 'no time left', handler() { seen.push(this); } } : null);
		},
		rpc: { session_state: (pid) => (pid === 'cirrus' ? { logged_in: false, action: 'expired_plan' }
			: F.fleetSession(F.FLEET.find((f) => f.id === pid).session)) }
	});
	const body = r.offers[0].children;
	assert.match(text(body), /Cirrus Secure Networks International: no time left/);
	const go = keyIn(body, 'offer-go');
	assert.equal(text(go), 'Check again');
	go.attrs.click(EV);
	assert.equal(seen.length, 1, 'the plugin\'s handler did not run');
	assert.equal(seen[0], r.ctx, 'the handler runs with the page as this');
	assert.equal(r.ctx.loginFor, undefined, 'a new sign-in was started instead');
});

test('an instance added for a ready provider needs no offer', async () => {
	for (const pid of [ 'acme', 'fjord' ]) {
		const { ctx, offers } = await add(pid);
		assert.equal(offers.length, 0, pid);
		assert.ok((ctx.notes || []).some((n) => /created/.test(n)), pid);
	}
});
