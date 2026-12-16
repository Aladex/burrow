// SPDX-License-Identifier: MIT
// How messages actually reach the screen.
//
// LuCI's DOM.append() (luci.js) has two branches: an ARRAY member that is not
// an element becomes document.createTextNode(...), while a SCALAR child is
// assigned with `node.innerHTML = ...`. dom.content() delegates to append(),
// and E(tag, attrs, child) calls append() with that child, so `E('p', {}, s)`
// and `dom.content(el, s)` both parse `s` as HTML.
//
// Two consequences, both real:
//
//   * a provider's hint can contain a literal like `linux-vpn-gtk@<version>`,
//     and `<version>` is eaten as a phantom tag, so the user is told to type
//     a string the page does not show;
//   * a provider's error message is remote text, so a sign-in error would be
//     an HTML injection into the admin's LuCI page.
//
// Every one of these paths must hand append() an array (or a text node), and
// these tests read what a browser would render, not what the view passed.
// They run against the made-up provider of fixtures.mjs; the Proton plugin's
// own sinks are covered in providers/proton/tests/luci.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, makeCtx, findOneClass, findAllClass, text,
	htmlAssignments, El } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const EV = { preventDefault: () => {}, stopPropagation: () => {} };

// An opaque value straight from the backend, carrying a tag. Its only job is
// to prove a backend string reaches the page with its tag intact; it is
// deliberately not a date.
const BACKEND_MARKER = 'cache-stamp <from-backend>';

// A provider message with an appended hint that contains a literal
// <version>, the shape the Proton provider builds for Code 5003.
const MSG_5003 = 'This version of the app is no longer supported. (Code 5003, HTTP 422) — ' +
	'the client version this package stamps is what Proton rejects here. ' +
	"Update the Proton provider package; if no update is available yet, set the " +
	"current official client string in the provider settings (option proton_app_version " +
	"'linux-vpn-gtk@<version>' in the burrow globals section). It takes effect immediately.";

// Remote text, straight from a provider's response body.
const MSG_INJECT = 'Bad credentials <img src=x onerror="alert(1)"> and <b>bold</b>.';

const tick = () => new Promise((r) => setTimeout(r, 10));

// The sign-in dialog of the made-up provider, with the plugin's step
// replaced by one that only records the attempt's failure callback, so a
// test can fail it with any message.
function openLogin(opts) {
	opts = opts || {};
	const view = loadView({ rpc: opts.rpc || {}, uci: F.uciWith() });
	const plugin = F.plugin();
	const ctx = F.ctxWith(view.spec, {}, F.record({ plugin }));
	ctx.LOGIN_RETRY_PAUSE_MS = 400;
	ctx.afterLogin = () => Promise.resolve();
	ctx.showLoginModal(F.AID, opts.step || '');
	const modal = view.modals[view.modals.length - 1];
	return { view, ctx, plugin: ctx.accountPlugin(F.AID), modal, btn: findOneClass(modal.children, 'bw-login-go') };
}

// Fail the attempt that is on the wire with `msg`, the way a refused step does.
function failNow(ctx, msg) {
	const lg = ctx.loginRec(F.AID);
	ctx.failLogin(F.AID, lg.inFlight, msg);
}

test('a sign-in error keeps the literal <version> the hint contains', () => {
	const { ctx, plugin, btn } = openLogin();
	plugin.submitLogin = () => new Promise(() => {});
	btn.attrs.click(EV);
	failNow(ctx, MSG_5003);
	// The whole point of the hint is the string the user has to type.
	assert.match(text(ctx.loginErr), /linux-vpn-gtk@<version>/,
		'<version> was eaten as a tag: the user is told to type a value that is not shown');
});

test('a sign-in error is not injected as markup', () => {
	const { ctx, plugin, btn } = openLogin();
	plugin.submitLogin = () => new Promise(() => {});
	btn.attrs.click(EV);
	failNow(ctx, MSG_INJECT);
	assert.equal(htmlAssignments(ctx.loginErr).length, 0,
		"the provider's own error text is assigned to innerHTML");
	assert.match(text(ctx.loginErr), /<img src=x onerror="alert\(1\)">/,
		'the remote text is not shown verbatim');
	assert.match(text(ctx.loginErr), /<b>bold<\/b>/);
});

test('a refused code step renders its error as text too', async () => {
	const { ctx, plugin, btn } = openLogin({ step: 'code',
		rpc: { login: { ok: false, error: MSG_INJECT, code: 'second_factor' } } });
	plugin.codeEl.value = '123456';
	btn.attrs.click(EV);
	await tick();
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /<img src=x/);
});

test('a refused first step renders its error as text too', async () => {
	const { ctx, plugin, btn } = openLogin({
		rpc: { login: { ok: false, error: MSG_INJECT, code: 'bad_credentials' } } });
	plugin.tokenEl.value = 'secret-token';
	btn.attrs.click(EV);
	await tick();
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /<img src=x/);
});

test('a step that rejects with remote text renders it as text', async () => {
	const { ctx, plugin, btn } = openLogin();
	plugin.submitLogin = () => Promise.reject(new Error(MSG_INJECT));
	btn.attrs.click(EV);
	await tick();
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /<img src=x/);
});

test('notice() renders its text rather than parsing it', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	// The real notice(), not makeCtx's recording stand-in.
	view.spec.notice.call(ctx, MSG_5003, 'error');
	const rec = view.notices[view.notices.length - 1];
	assert.ok(rec, 'nothing was notified');
	assert.match(rec.text, /linux-vpn-gtk@<version>/,
		'a 5003 notice loses the very string it tells the user to type');
});

test('notice() does not parse a remote message as markup', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, MSG_INJECT, 'error');
	assert.match(view.notices[view.notices.length - 1].text, /<img src=x/);
});

// ── the add-instance dialog ──────────────────────────────────────────────

function addCtx(rpc) {
	const view = loadView({ rpc: rpc || {}, uci: F.uciWith() });
	const ctx = F.ctxWith(view.spec, { instances: [ { instance: 'main', provider: F.PID, account: F.AID } ] });
	return { view, ctx };
}

const providerSel = (v) => El('select', { value: v === undefined ? F.AID : v });

test('the instance-name error is rendered as text', async () => {
	const { ctx } = addCtx({ create_instance: { error: MSG_INJECT } });
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'work' }), err, providerSel());
	assert.equal(htmlAssignments(err).length, 0,
		'a backend error string is assigned to innerHTML');
	assert.match(text(err), /<img src=x/);
});

test('the local instance-name refusal is rendered as text', () => {
	const { ctx } = addCtx();
	const err = El('div', {});
	ctx.addInstance(El('input', { value: '!!!' }), err, providerSel());
	assert.equal(htmlAssignments(err).length, 0);
	assert.match(text(err), /1 to 12 letters/);
});

test('the missing-account refusal is rendered as text', () => {
	const { ctx, view } = addCtx();
	const err = El('div', {});
	ctx.addInstance(El('input', { value: 'work' }), err, providerSel(''));
	assert.equal(htmlAssignments(err).length, 0);
	assert.match(text(err), /Choose the account/);
	assert.equal(view.rpcCalls.filter((c) => c.method === 'create_instance').length, 0,
		'an instance was created without an account');
});

test('an instance-name rpc rejection is rendered as text', async () => {
	const { ctx } = addCtx({ create_instance: () => Promise.reject(new Error(MSG_INJECT)) });
	const err = El('div', {});
	await ctx.addInstance(El('input', { value: 'work' }), err, providerSel());
	assert.equal(htmlAssignments(err).length, 0);
	assert.match(text(err), /<img src=x/);
});

// ── the sweep ────────────────────────────────────────────────────────────
//
// The list of places that put text on this page is long and it grows, so
// instead of trusting a list, the whole page is loaded and rendered (every
// card and section, and each dialog) and nothing at all may reach innerHTML.
//
// If this fails on a line you just wrote: wrap the child in nodes(), or pass
// an array. It is never correct to hand DOM.append() a bare string here.

function sessionHorizon() {
	return Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
}

async function fullPage(over) {
	const uci = { burrow: {
		[F.AID]: { '.type': 'account', provider: F.PID, label: 'Work <label>' },
		main: { '.type': 'instance', account: F.AID, hop_mode: 'standard',
			locations: [ 'de' ], watchdog: '1', mtu: '1420', fixed_server: 'DE#7 <gw>' },
		work: { '.type': 'instance', account: F.AID },
		globals: { '.type': 'globals' }
	} };
	// Remote-looking values everywhere a name, a city or a message can come
	// from, each carrying a tag, so a scalar assignment loses it.
	const locations = {
		available: true, state: 'ready', provider: F.PID,
		cached_at: BACKEND_MARKER,
		stats: { gateways: 42 },
		countries: [ { code: 'de', name: 'Germany <de>', modes: { standard: { count: 7, load: 30 } },
			ipv6_count: 3, gateway_count: 7,
			cities: [ { code: 'de-berlin', name: 'Berlin <ber>', modes: { standard: { count: 4, load: 20 } },
				ipv6_count: 2 } ] } ]
	};
	const status = {
		instance: 'main', provider: F.PID, account: F.AID, configured: true, enabled: true, state: 'connected',
		gateway: 'DE#7 <gw>', endpoint: '1.2.3.4:51820', latest_handshake_seconds: 12,
		hop_mode: 'onion', location: { country: 'de', city: 'de-berlin' },
		ipv6: { mode: 'auto', active: true, gateway_ipv6: true, require_ipv6: false },
		routing: { mode: 'steered', killswitch: false, recommended_mtu: 1420, wan_mtu: 1500,
			networks: [ 'lan <net>' ] },
		registration: { present: true, days_left: 12 },
		rotation: { enabled: true, next_run: Math.floor(Date.now() / 1000) + 7200 }
	};
	const view = loadView({ uci, plugins: { 'burrow.provider.acme': F.plugin() },
		rpc: Object.assign({
			providers: { providers: [ { id: F.PID, name: 'Acme <vpn>', contract_version: 2,
				capabilities: F.caps(), rpc: [] } ] },
			instances: { instances: [ status, { instance: 'work', provider: F.PID } ] },
			session_state: { logged_in: true, expires_at: sessionHorizon(), account: 'me <acct>' },
			locations,
			servers: { relays: [ { id: 'DE#7 <gw>', name: 'DE#7 <gw>', city: 'Berlin <ber>',
				country: 'de', load: 23, hop_modes: [ 'standard' ], ipv6: true,
				features: [ 'p2p', 'free' ], entry_country: 'ch' } ], available: true },
			account: { ok: true, account: { plan: 'Plan <plan>', devices_max: 10 } },
			status
		}, over || {}) });
	const ctx = Object.create(view.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	const data = await ctx.load();
	const body = ctx.render(data);
	await tick();
	return { view, ctx, body };
}

test('nothing on the rendered page goes through innerHTML', async () => {
	const { body } = await fullPage();
	assert.deepEqual(htmlAssignments(body), [],
		'these children were assigned as HTML instead of appended as text');
});

test('nothing in the opened pickers goes through innerHTML', async () => {
	const { ctx } = await fullPage();
	ctx.poolOpenPanel();
	ctx.poolToggleExpand('de');
	ctx.srvOpenPanel();
	await tick();
	// A search: each server says "Country, City" under it, names from the
	// list.
	ctx._srvFilter = 'DE';
	ctx.srvRenderList();
	assert.deepEqual(htmlAssignments(ctx.poolPanel), []);
	assert.deepEqual(htmlAssignments(ctx.srvPanel), []);
	assert.match(text(ctx.srvPanel), /Berlin <ber>/, 'the server row lost its tagged city');
});

test('nothing in the sign-in dialog goes through innerHTML, either step', async () => {
	const { view, ctx } = await fullPage();
	ctx.showLoginModal(F.PID, '');
	ctx.showLoginModal(F.PID, 'code');
	ctx.showLoginModal(F.PID, 'second_factor');
	assert.equal(view.modals.length, 3);
	assert.deepEqual(htmlAssignments(view.modals.map((m) => m.children)), []);
});

test('nothing in the instance dialogs goes through innerHTML', async () => {
	const { view, ctx } = await fullPage();
	ctx.showAddInstanceModal();
	ctx.showDeleteInstanceModal('main', EV);
	ctx.showDeleteInstanceModal('work', EV);
	assert.deepEqual(htmlAssignments(view.modals.map((m) => m.children)), []);
});

test('nothing in the Advanced panel goes through innerHTML', async () => {
	const { ctx } = await fullPage();
	assert.deepEqual(htmlAssignments(ctx.buildAdvanced()), []);
});

test('nothing in the provider rows goes through innerHTML, in every session state', async () => {
	const states = [
		{ logged_in: true, expires_at: sessionHorizon(), account: 'me <acct>' },
		{ logged_in: false, action: 'second_factor' },
		{ logged_in: false, action: 'login', expires_at: Math.floor(Date.now() / 1000) - 60 },
		{ logged_in: false, action: 'login' }
	];
	for (const st of states) {
		const { ctx } = await fullPage({ session_state: st });
		assert.deepEqual(htmlAssignments(ctx.provListEl), [], JSON.stringify(st));
	}
});

test('a value from the backend still reaches the page intact', async () => {
	const { body, ctx } = await fullPage();
	// The sweep says nothing reached innerHTML; this says the text survived.
	// Dropping the string entirely would also pass the sweep.
	assert.ok(text(body).includes(BACKEND_MARKER),
		'a backend value did not reach the page intact');
	assert.match(text(ctx.provListEl), /me <acct>/, 'the account name lost its tag');
	assert.match(text(ctx.stateEl), /DE#7 <gw>/, 'the server name lost its tag');
});

// ── nodes() has to be total ──────────────────────────────────────────────
//
// A boxed `new String(markup)` is an object and is not an element, so a
// helper that passed every object through would send it to the innerHTML
// branch. Nothing in the view produces one today; the point is that the
// helper is total, so no future caller can find the hole.

test('a boxed string reaching notice() is still rendered as text', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, new String(MSG_INJECT), 'error');
	const rec = view.notices[view.notices.length - 1];
	assert.match(rec.text, /<img src=x/, 'a boxed string was parsed as markup');
});

test('a boxed string reaching the sign-in error is still rendered as text', () => {
	const { ctx } = openLogin();
	const lg = ctx.loginRec(F.AID);
	lg.inFlight = ++lg.attempt;
	ctx.failLogin(F.AID, lg.inFlight, new String('linux-vpn-gtk@<version>'), true);
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /linux-vpn-gtk@<version>/);
});

test('a boxed number is rendered as text too', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, new Number(42), 'info');
	assert.equal(view.notices[view.notices.length - 1].text, '42');
});

test('real elements still pass through untouched', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, El('span', {}, [ 'built <here>' ]), 'info');
	const rec = view.notices[view.notices.length - 1];
	assert.equal(rec.text, 'built <here>',
		'narrowing the passthrough broke the element branch');
});

// DOM.append()'s third branch: a function is called and its return value is
// appended recursively, so a function that returns a scalar lands on
// innerHTML just like a bare string would.

test('a function returning a string is rendered as text', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, () => 'linux-vpn-gtk@<version>', 'info');
	assert.match(view.notices[view.notices.length - 1].text, /linux-vpn-gtk@<version>/,
		'the function result was parsed as markup');
});

test('a function returning remote text is not injected as markup', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, () => MSG_INJECT, 'error');
	assert.match(view.notices[view.notices.length - 1].text, /<img src=x/);
});

test('a function returning an element still works', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, () => El('span', {}, [ 'built <here>' ]), 'info');
	assert.equal(view.notices[view.notices.length - 1].text, 'built <here>');
});

test('a function returning an array still works', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, () => [ 'a <b>', ' and c' ], 'info');
	assert.equal(view.notices[view.notices.length - 1].text, 'a <b> and c');
});

test('a function returning another function is still safe', () => {
	const view = loadView();
	const ctx = makeCtx(view.spec, {});
	view.spec.notice.call(ctx, () => () => 'deep <tag>', 'info');
	assert.match(view.notices[view.notices.length - 1].text, /deep <tag>/);
});

// ── the cache row, rewritten from a button press ─────────────────────────
//
// The page sweep renders everything a page load renders, which is not
// everything the page can render: refreshCache() rewrites the cache summary
// row from a button press, a sink only a user action reaches.

async function drivenCacheRow(opts) {
	const { view, ctx } = await fullPage();
	ctx.buildAdvanced();
	ctx.handleRefreshLocations = opts.refresh;
	ctx.notice = function (t, kind) {
		(this._notices = this._notices || []).push({ kind, text: String(t) });
		return {};
	};
	ctx.locations = Object.assign({}, ctx.locations, opts.locations || {});
	await ctx.refreshCache({ target: El('button', {}) });
	return { view, ctx, row: ctx.cacheRow };
}

test('the refreshed cache row does not go through innerHTML', async () => {
	const { row } = await drivenCacheRow({ refresh: () => Promise.resolve() });
	assert.deepEqual(htmlAssignments(row), []);
	assert.ok(text(row).includes(BACKEND_MARKER),
		'the refreshed summary lost the backend value');
});

test('a failed refresh leaves the row as text and still reports', async () => {
	const { ctx, row } = await drivenCacheRow({
		refresh: () => Promise.reject(new Error(MSG_INJECT))
	});
	assert.deepEqual(htmlAssignments(row), []);
	const said = (ctx._notices || []).map((n) => n.text).join(' ');
	assert.match(said, /Refresh failed/, 'a failed refresh said nothing');
	assert.match(said, /<img src=x/, 'the failure text was mangled on the way');
});

test('a cache row with no server list still renders as text', async () => {
	const { row } = await drivenCacheRow({
		refresh: () => Promise.resolve(),
		locations: { available: false }
	});
	assert.deepEqual(htmlAssignments(row), []);
	assert.match(text(row), /not loaded/);
});

test('the in-progress cache row is text while the refresh runs', async () => {
	// The transient state, which awaiting the refresh skips straight past.
	const { ctx } = await fullPage();
	ctx.buildAdvanced();
	let release;
	ctx.handleRefreshLocations = () => new Promise((r) => { release = r; });
	const running = ctx.refreshCache({ target: El('button', {}) });
	assert.deepEqual(htmlAssignments(ctx.cacheRow), []);
	assert.match(text(ctx.cacheRow), /Refreshing/);
	release();
	await running;
});

test('the refresh asks for the server list of the instance\'s account', async () => {
	const { ctx } = await fullPage();
	ctx.buildAdvanced();
	const asked = [];
	ctx.handleRefreshLocations = (aid) => { asked.push(aid); return Promise.resolve(); };
	await ctx.refreshCache({ target: El('button', {}) });
	assert.deepEqual(asked, [ F.AID ]);
});

// ── the MTU row ─────────────────────────────────────────────────────────
//
// A provider may declare the MTU its service expects (capabilities.mtu). The
// field left empty then means that value, which the core writes to the
// interface, and what the page recommends for the WAN never exceeds it.
// Without the capability the row is what it always was.

const MTU_HINT = { mtu: 1320 };
const LOWER_IT = 'Lower it if sites hang or throughput is poor; LTE and 5G often need less.';

function mtuRow(capsOver, routing, uci) {
	const view = loadView({ uci: F.uciWith(uci || {}) });
	const ctx = F.ctxWith(view.spec, { status: { provider: F.PID, account: F.AID, routing: routing || {} } },
		F.record({ caps: F.caps(capsOver) }));
	const root = ctx.buildAdvanced();
	const row = findAllClass(root, 'cbi-value').find((r) => text(r.children[0]) === 'MTU');
	if (!row)
		throw new Error('the Advanced panel has no MTU row');
	const use = findAllClass(row, 'cbi-button').filter((b) => b.tag === 'button')
		.find((b) => text(b) === 'Use recommended') || null;
	return { ctx, row, input: ctx.refs.mtu, use,
		desc: findAllClass(row, 'cbi-value-description').map(text).join(' ') };
}

test('the MTU row: a provider expecting 1320 on a WAN of 1500', () => {
	const { input, use, desc } = mtuRow(MTU_HINT, { wan_mtu: 1500, recommended_mtu: 1420 });
	assert.equal(input.attrs.placeholder, '1320', 'the placeholder is what an empty field means');
	assert.ok(use, 'the WAN still has a recommendation to offer');
	use.attrs.click(EV);
	assert.equal(input.value, 1320, 'the recommendation does not exceed what the provider expects');
	assert.equal(desc, 'Recommended 1320 for your WAN (MTU 1500). Empty means 1320, the value this provider ' +
		'expects. ' + LOWER_IT);
});

test('the MTU row: a provider expecting 1320 on a WAN of 1380', () => {
	const { input, use, desc } = mtuRow(MTU_HINT, { wan_mtu: 1380, recommended_mtu: 1300 });
	assert.equal(input.attrs.placeholder, '1320', 'an empty field still means the provider\'s value');
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1300, 'a WAN that needs less gets less');
	assert.equal(desc, 'Recommended 1300 for your WAN (MTU 1380). Empty means 1320, the value this provider ' +
		'expects. ' + LOWER_IT);
});

test('the MTU row: a provider expecting more than the WAN\'s recommendation', () => {
	const { input, use, desc } = mtuRow({ mtu: 1500 }, { wan_mtu: 1500, recommended_mtu: 1420 });
	assert.equal(input.attrs.placeholder, '1500');
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1420, 'the recommendation stays the WAN\'s');
	assert.equal(desc, 'Recommended 1420 for your WAN (MTU 1500). Empty means 1500, the value this provider ' +
		'expects. ' + LOWER_IT);
});

// What a hinted provider is recommended is the WAN's own figure: its MTU
// less 80, never below the IPv6 minimum and never more than the hint. The
// core's recommended_mtu stops at 1420, the ceiling of the system default,
// which is no ceiling for a provider that expects more.

test('the MTU row: a provider expecting 1500 on a WAN of 1600', () => {
	const { input, use, desc } = mtuRow({ mtu: 1500 }, { wan_mtu: 1600, recommended_mtu: 1420 });
	assert.equal(input.attrs.placeholder, '1500');
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1500, '1600 less 80 leaves room for the 1500 the provider expects');
	assert.equal(desc, 'Recommended 1500 for your WAN (MTU 1600). Empty means 1500, the value this provider ' +
		'expects. ' + LOWER_IT);
});

test('the MTU row: a provider expecting 1320 on a WAN of 1600', () => {
	const { input, use } = mtuRow(MTU_HINT, { wan_mtu: 1600, recommended_mtu: 1420 });
	assert.equal(input.attrs.placeholder, '1320');
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1320, 'the WAN would allow more than the provider expects');
});

test('the MTU row: what a hinted provider is recommended comes from the WAN MTU, not from the capped figure', () => {
	const { input, use } = mtuRow({ mtu: 1500 }, { wan_mtu: 1600, recommended_mtu: 1300 });
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1500, 'a button press writes the figure derived from the WAN MTU');
});

test('the MTU row: a WAN whose MTU less 80 is below the IPv6 minimum', () => {
	// The floor is the one every provider gets (routing.recommend_mtu): 1280.
	for (const hint of [ 1320, 1500 ]) {
		const r = mtuRow({ mtu: hint }, { wan_mtu: 1300, recommended_mtu: 1280 });
		assert.ok(r.use);
		r.use.attrs.click(EV);
		assert.equal(r.input.value, 1280, 'hint ' + hint);
		assert.equal(r.desc, 'Recommended 1280 for your WAN (MTU 1300). Empty means ' + hint +
			', the value this provider expects. ' + LOWER_IT);
	}
	const plain = mtuRow({}, { wan_mtu: 1300, recommended_mtu: 1280 });
	plain.use.attrs.click(EV);
	assert.equal(plain.input.value, 1280, 'and a provider without a hint gets the same floor');
});

test('the MTU row: a WAN whose figure lies between the floor and the 1420', () => {
	const { input, use } = mtuRow({ mtu: 1500 }, { wan_mtu: 1400, recommended_mtu: 1320 });
	assert.ok(use);
	use.attrs.click(EV);
	assert.equal(input.value, 1320);
});

test('the MTU row: set to what is recommended for the WAN, with a provider that expects the same', () => {
	const { row, input, use, desc } = mtuRow(MTU_HINT, { wan_mtu: 1500, recommended_mtu: 1420 }, { mtu: '1320' });
	assert.equal(use, null, 'nothing left to offer');
	assert.match(text(row), /recommended value/);
	assert.equal(input.attrs.placeholder, '1320');
	assert.equal(desc, 'This is the recommended MTU for your WAN (MTU 1500). Empty means 1320, the value this ' +
		'provider expects.');
});

test('the MTU row: a provider expecting 1320 while the WAN\'s MTU is unknown', () => {
	const { input, use, desc } = mtuRow(MTU_HINT, {});
	assert.equal(input.attrs.placeholder, '1320');
	assert.equal(use, null, 'with no WAN MTU there is no recommendation, as without a hint');
	assert.equal(desc, 'WireGuard interface MTU. Empty means 1320, the value this provider expects.');
});

test('the MTU row: a provider that declares no MTU is as it was', () => {
	let r = mtuRow({}, { wan_mtu: 1500, recommended_mtu: 1420 });
	assert.equal(r.input.attrs.placeholder, '1420');
	assert.ok(r.use);
	r.use.attrs.click(EV);
	assert.equal(r.input.value, 1420);
	assert.equal(r.desc, 'Recommended 1420 for your WAN (MTU 1500). Empty means the default (1420). ' + LOWER_IT);
	r = mtuRow({}, { wan_mtu: 1500, recommended_mtu: 1420 }, { mtu: '1420' });
	assert.equal(r.use, null);
	assert.match(text(r.row), /recommended value/);
	assert.equal(r.desc, 'This is the recommended MTU for your WAN (MTU 1500). Empty means the system default (1420).');
	r = mtuRow({}, {});
	assert.equal(r.input.attrs.placeholder, '1420');
	assert.equal(r.use, null);
	assert.equal(r.desc, 'WireGuard interface MTU. Empty means the system default (1420).');
	assert.doesNotMatch(mtuRow({}, {}).desc, /provider expects/,
		'the page never speaks of a value the provider expects when it declares none');
});

test('the MTU row: a process tunnel keeps its own default, whatever its capabilities say of an MTU', () => {
	const { input, use, desc } = mtuRow({ tunnel: { kind: 'process', engine: 'trusttunnel' }, mtu: 1320 },
		{ wan_mtu: 1500, recommended_mtu: 1420 });
	assert.equal(input.attrs.placeholder, '1280');
	assert.equal(use, null);
	assert.doesNotMatch(desc, /provider expects/);
	assert.match(desc, /1280 by default for this provider/);
});
