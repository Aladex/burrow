// SPDX-License-Identifier: MIT
// Three things a visual redesign breaks quietly.
//
//  1. Rows that act must be operable from the keyboard. A row that selects,
//     expands or removes is a real <button>, and one that toggles says
//     whether it is on with aria-pressed, because the mark drawn in it is
//     never seen by a screen reader. A <div> with a click handler is not
//     reached by Tab, not fired by Enter or Space, and draws no focus ring.
//
//  2. A saved location the server list no longer knows must not vanish from
//     the page. collectIntoUci writes it back on every save, so if it were
//     invisible the set could only be repaired through uci. It is shown,
//     marked and removable.
//
//  3. The five-second status poll rebuilds the cards with dom.content(),
//     which destroys whatever was focused inside them. Focus has to survive
//     that, or the page is unusable without a mouse.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text, findOneClass, findAllClass,
	fakeDocument, resetFocus, El } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

// Country names come from Intl in the browser; give the view a navigator.
globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };

const { spec, src } = loadView();
const EV = { preventDefault: () => {}, stopPropagation: () => {} };

// Two countries with cities, marked available: "available" is what lets the
// page tell a code the cache never heard of from one it is simply not
// offering in this hop mode. Sweden carries only the fixed-entry mode.
function locations() {
	return F.tree([
		F.row('de', 'DE', { standard: { count: 4, load: 30 } }, 0, [
			{ code: 'de-frankfurt', name: 'Frankfurt', modes: { standard: { count: 2, load: 30 } }, ipv6_count: 0 },
			{ code: 'de-berlin', name: 'Berlin', modes: { standard: { count: 2, load: 30 } }, ipv6_count: 0 } ]),
		F.row('nl', 'NL', { standard: { count: 3, load: 20 } }, 0, [
			{ code: 'nl-amsterdam', name: 'Amsterdam', modes: { standard: { count: 3, load: 20 } }, ipv6_count: 0 } ]),
		F.row('se', 'SE', { standard: { count: 0, load: null }, double: { count: 5, load: 10 } }, 0, [])
	]);
}

function pickerCtx(state, view) {
	const ctx = F.ctxWith((view || {}).spec || spec, Object.assign({
		locations: locations(),
		poolChips: El('div', { class: 'bw-pool' }),
		poolCount: El('span', { class: 'bw-pool-count' }),
		poolNote: El('div', { class: 'cbi-value-description' }),
		poolTrigger: El('button', { class: 'cbi-button bw-pool-trigger' }),
		poolPanel: El('div', { class: 'bw-pool-panel bw-pool-acc hidden' })
	}, state));
	ctx.rebuildPoolWidget();
	return ctx;
}

const has = (n, cls) => String((n && n.attrs && n.attrs.class) || '')
	.split(/\s+/).includes(cls);
const rowFor = (el, label) => findAllClass(el, 'bw-acc-row')
	.find((r) => text(r).includes(label));
const cell = (row, cls) => findOneClass(row, cls);
// The hit cell of an accordion row: the button the keyboard reaches.
const box = (row) => cell(row, 'bw-acc-hit');
// What Enter, Space or a click does to it.
function toggle(btn) {
	btn.attrs.click(EV);
}

// A control is keyboard-operable when the browser gives it keyboard
// behaviour for free: a <button type=button>, or a native checkbox.
// Anything else has to carry the role, a tab stop and key handling.
function assertOperable(node, what) {
	assert.ok(node, what + ' is missing');
	if (node.tag === 'button') {
		assert.equal(node.attrs.type, 'button',
			what + ' must be type=button so it never submits the LuCI form');
		return;
	}
	if (node.tag === 'input' && node.attrs.type === 'checkbox')
		return;
	assert.equal(node.attrs.role, 'button', what + ' is not a button and has no role');
	assert.ok(node.attrs.tabindex === 0 || node.attrs.tabindex === '0',
		what + ' has no tab stop');
	assert.equal(typeof node.attrs.keydown, 'function',
		what + ' has a role but no Enter/Space handling');
}

// ── 1. keyboard operability ────────────────────────────────────────────────

test('the country row hit target is a real button', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const row = rowFor(ctx._poolListEl, 'Germany');
	assert.equal(cell(row, 'bw-acc-hit').tag, 'button',
		'the whole hit cell must be the button, so a click anywhere on it toggles');
	assertOperable(box(row), 'the country row');
});

test('the expander is a real button and says whether it is open', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const exp = cell(rowFor(ctx._poolListEl, 'Germany'), 'bw-acc-exp');
	assertOperable(exp, 'the expander');
	assert.equal(exp.attrs['aria-expanded'], 'false');
	exp.attrs.click(EV);
	assert.equal(cell(rowFor(ctx._poolListEl, 'Germany'), 'bw-acc-exp').attrs['aria-expanded'],
		'true', 'the expander must report the state it just entered');
});

test('the city row hit target is a real button, and its spacer stays inert', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	cell(rowFor(ctx._poolListEl, 'Germany'), 'bw-acc-exp').attrs.click(EV);
	const fra = rowFor(ctx._poolListEl, 'Frankfurt');
	assertOperable(box(fra), 'the city row');
	const spacer = cell(fra, 'bw-acc-exp');
	assert.equal(spacer.tag, 'span', 'the city spacer must not become a tab stop');
	assert.ok(!spacer.attrs.click);
});

test('a row that toggles says whether it is on', () => {
	// aria-pressed, not a class: the mark in the box cell is the sighted
	// cue and a screen reader never sees it.
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	assert.equal(box(rowFor(ctx._poolListEl, 'Germany')).attrs['aria-pressed'], 'false');
	toggle(box(rowFor(ctx._poolListEl, 'Germany')));
	assert.equal(box(rowFor(ctx._poolListEl, 'Germany')).attrs['aria-pressed'], 'true');
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'de' ]);
});

test('the edit-mode remove row is a real button', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolOpenCountry('nl', true);
	const rm = findAllClass(ctx._poolListEl, 'bw-acc-row')
		.find((r) => has(r, 'bw-pool-remove'));
	assertOperable(cell(rm, 'bw-acc-hit'), 'the remove row');
});

test('a picked location is reachable and removable from the keyboard', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	assertOperable(findOneClass(row, 'bw-selname'), 'the picked-location name');
	assertOperable(findOneClass(row, 'bw-selx'), 'the remove control');
});

test('activating the picked-location name opens its editor', () => {
	// The row keeps its click for the mouse; the button is what a keyboard
	// reaches, and the two must not both fire.
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	let bubbled = 0;
	findOneClass(row, 'bw-selname').attrs.click(
		{ preventDefault() {}, stopPropagation() { bubbled++; } });
	assert.equal(ctx._poolCountry, 'nl');
	assert.ok(ctx._poolEdit);
	assert.equal(bubbled, 1, 'the name must stop the row handler from firing too');
});

const RELAYS = [
	{ id: 'NL#1', name: 'NL#1', country: 'nl', city: 'Amsterdam', load: 12,
	  hop_modes: [ 'standard' ], ipv6: true, features: [] },
	{ id: 'NL#2', name: 'NL#2', country: 'nl', city: 'Rotterdam', load: 44,
	  hop_modes: [ 'standard' ], ipv6: true, features: [] } ];

test('every row of the server chooser is a native control: branches are buttons, servers radios', () => {
	const ctx = F.ctxWith(spec, {
		srvPanel: El('div', { class: 'bw-pool-panel' }),
		_serverData: { relays: RELAYS },
		_serverChosen: '', poolEntries: [], _srvExp: { nl: true }
	});
	ctx.srvRenderPanel();
	openAll(ctx);
	const branches = findAllClass(ctx._srvListEl, 'bw-tree-exp');
	assert.equal(branches.length, 3, 'the country and its two cities');
	branches.forEach((b, i) => assertOperable(b, 'tree branch ' + i));
	branches.forEach((b) => assert.ok([ 'true', 'false' ].includes(b.attrs['aria-expanded']), 'a branch that does not say whether it is open'));
	const radios = srvRadios(ctx);
	assert.equal(radios.length, 2);
	radios.forEach((r) => assert.ok(r.tag === 'input' && r.attrs.type === 'radio', 'a server that is not a radio'));
	assert.equal(findAllClass(ctx._srvListEl, 'bw-tree-srv').filter((l) => l.tag !== 'label').length, 0,
		'a server row that is not the label of its radio');
});

test('the panel filter, its close control and its view filter are real controls', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	assert.equal(filt.tag, 'input');
	assert.ok(filt.attrs['aria-label'], 'a filter with only a placeholder has no name');
	const close = findOneClass(ctx.poolPanel, 'bw-pool-x');
	assertOperable(close, 'the close control');
	// The cross is the sighted cue; the name is what a screen reader reads.
	assert.equal(text(close), '\u2715');
	assert.equal(close.attrs['aria-label'], 'Close', 'the close control has a name');
	const v6 = findOneClass(ctx.poolPanel, 'bw-pool-v6only');
	assert.equal(v6.tag, 'label');
	assertOperable((v6.children || []).find((c) => c && c.tag === 'input'), 'IPv6 only');
});

test('the focus ring is drawn, and only ever withdrawn for the mouse', () => {
	assert.ok(/:focus\{[^}]*outline:2px solid/.test(src),
		'a focused row must be visibly focused');
	// Withdrawing the ring for pointer focus is what :focus-visible is for;
	// withdrawing it for keyboard focus is the defect.
	for (const rule of src.split('}')) {
		if (!/outline:\s*(none|0)\b/.test(rule))
			continue;
		assert.match(rule, /:focus:not\(:focus-visible\)/,
			'this rule hides the focus ring unconditionally: ' + rule);
	}
});

test('a row button still looks like the row it replaced', () => {
	// The theme styles bare buttons heavily; a row turned into a button has
	// to be reset back to looking like the row.
	const reset = /\.bw-rowbtn\{([^}]*)\}/.exec(src);
	assert.ok(reset, 'the row buttons need their theme styling reset back to a row');
	for (const decl of [ 'border:0', 'background:transparent', 'font:inherit',
		'color:inherit', 'text-align:left' ])
		assert.ok(reset[1].includes(decl), 'the reset is missing ' + decl);
	// A <button> brings the UA's own padding: the name must not indent itself
	// out of its column.
	assert.ok(/button\.bw-selname\{[^}]*padding:0\}/.test(src),
		'the name button must not indent itself out of its column');
});

// ── 2. a location the server list no longer knows ──────────────────────────

test('a saved code the server list does not know is still shown', () => {
	const ctx = pickerCtx({ poolEntries: [
		{ code: 'nl', kind: 'country' }, { code: 'zz', kind: 'country' } ] });
	const names = findAllClass(ctx.poolChips, 'bw-selrow')
		.map((r) => text(findOneClass(r, 'bw-selname')));
	assert.equal(names.length, 2,
		'the unknown entry vanished, so it can only be removed through uci');
	assert.ok(names.some((n) => n.includes('zz')), 'the unknown code must name itself');
});

test('an unknown location is marked as one, and keeps the dashed meaning', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'zz', kind: 'country' } ] });
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	assert.ok(has(row, 'bw-sel-stale'));
	assert.match(text(findOneClass(row, 'bw-seldetail')), /not in the server list/i,
		'the row has to say why it is different');
	assert.ok(/\.bw-selrow\.bw-sel-stale\{[^}]*dashed/.test(src),
		'the dashed style must actually reach the row');
});

test('an unknown location can be removed from the page', () => {
	const ctx = pickerCtx({ poolEntries: [
		{ code: 'nl', kind: 'country' }, { code: 'zz', kind: 'country' } ] });
	const row = findAllClass(ctx.poolChips, 'bw-selrow')
		.find((r) => text(findOneClass(r, 'bw-selname')).includes('zz'));
	findOneClass(row, 'bw-selx').attrs.click(EV);
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'nl' ],
		'removing the unknown entry must leave the valid one alone');
});

test('an unknown city code is removable through its country row too', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'qq-xyz', kind: 'city' } ] });
	const row = findAllClass(ctx.poolChips, 'bw-selrow')[0];
	assert.ok(has(row, 'bw-sel-stale'));
	findOneClass(row, 'bw-selx').attrs.click(EV);
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), []);
});

test('an unknown location is not counted as part of the set', () => {
	// The summary counts what the connection can actually pick from: one
	// location, whose row shows its count already, so no summary at all.
	const ctx = pickerCtx({ poolEntries: [
		{ code: 'nl', kind: 'country' }, { code: 'zz', kind: 'country' } ] });
	assert.equal(text(ctx.poolCount), '', 'got: ' + text(ctx.poolCount));
	const two = pickerCtx({ poolEntries: [
		{ code: 'nl', kind: 'country' }, { code: 'de', kind: 'country' }, { code: 'zz', kind: 'country' } ] });
	assert.match(text(two.poolCount), /^2 locations, about 7 servers$/, 'got: ' + text(two.poolCount));
});

test('a location merely not offered in this hop mode is still hidden, not condemned', () => {
	// Sweden exists, with servers of the fixed-entry mode only. In Standard
	// it is not on offer: a mode filter, not a dead entry.
	const ctx = pickerCtx({ hopValue: 'standard',
		poolEntries: [ { code: 'nl', kind: 'country' }, { code: 'se', kind: 'country' } ] });
	const rows = findAllClass(ctx.poolChips, 'bw-selrow');
	assert.equal(rows.length, 1, 'se must not appear at all in Standard');
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'nl', 'se' ],
		'and it must not be dropped from the set either');
});

test('nothing is condemned while the server list has not loaded', () => {
	const ctx = pickerCtx({ locations: { available: false, countries: [] },
		poolEntries: [ { code: 'nl', kind: 'country' } ] });
	assert.equal(findAllClass(ctx.poolChips, 'bw-sel-stale').length, 0);
});

// ── 3. focus across the five-second repaint ────────────────────────────────

const CONNECTED = {
	provider: F.PID, state: 'connected', configured: true, enabled: true, gateway: 'AC#264',
	latest_handshake_seconds: 62, ipv6: { mode: 'auto', active: true },
	rotation: { enabled: true }, registration: { present: true, days_left: 311 }
};

function stateCard(status) {
	const ctx = F.ctxWith(spec, { status });
	ctx.stateEl = El('div', { class: 'bw-state' });
	ctx.updateStatusBand();
	return ctx;
}

// The Providers tab row of a signed-in provider, optionally with a plugin
// settings block that holds a focusable control.
function accountCard(withSettings) {
	const over = withSettings ? {
		renderSettings() {
			this.sel = El('select', { class: 'cbi-input-select', 'data-bw-focus': 'acme-region' });
			return { node: El('details', { class: 'bw-more' }, [ this.sel ]) };
		}
	} : {};
	const rec = F.record({ plugin: F.plugin(over) });
	const ctx = F.ctxWith(spec, { refs: {} }, rec);
	ctx.provListEl = El('div', { class: 'bw-accounts' });
	ctx.renderBand();
	return { ctx, plugin: ctx.accountPlugin(F.AID) };
}

test('focus inside the state card survives the poll repaint', () => {
	resetFocus();
	const ctx = stateCard(CONNECTED);
	const before = findOneClass(ctx.stateEl, 'bw-kebab');
	before.focus();
	assert.equal(fakeDocument.activeElement, before);
	ctx.updateStatusBand();
	const after = findOneClass(ctx.stateEl, 'bw-kebab');
	assert.notEqual(after, before, 'the repaint really does rebuild the control');
	assert.equal(fakeDocument.activeElement, after,
		'focus was dropped to the document, every five seconds');
});

test('the repaint restores the same control, not merely something', () => {
	resetFocus();
	const ctx = stateCard(CONNECTED);
	const sec = findOneClass(ctx.stateEl, 'bw-sec');
	const rotate = findAllClass(sec, 'cbi-button')
		.find((b) => text(b).includes('Rotate'));
	rotate.focus();
	ctx.updateStatusBand();
	const back = fakeDocument.activeElement;
	assert.ok(back && text(back).includes('Rotate'),
		'focus landed on ' + JSON.stringify(back && text(back)));
});

const byKey = (el, key) => findAllClass(el, 'cbi-button').concat(findAllClass(el, 'bw-rowbtn'))
	.find((b) => b.attrs['data-bw-focus'] === key);

test('focus on a provider row\'s action survives its repaint', () => {
	resetFocus();
	const { ctx } = accountCard();
	const before = byKey(ctx.provListEl, 'sign-out');
	before.focus();
	ctx.renderBand();
	const after = byKey(ctx.provListEl, 'sign-out');
	assert.notEqual(after, before, 'the repaint really does rebuild the row');
	assert.equal(fakeDocument.activeElement, after);
});

test('focus on an account row\'s expander survives its repaint, and the expander says its state', () => {
	resetFocus();
	const { ctx } = accountCard();
	const exp = byKey(ctx.provListEl, 'exp');
	assertOperable(exp, 'the expander');
	assert.equal(exp.attrs['aria-expanded'], 'false');
	assert.equal(exp.attrs['aria-controls'], 'bw-prov-detail-' + F.AID);
	exp.focus();
	exp.attrs.click(EV);
	const back = fakeDocument.activeElement;
	assert.equal(back && back.attrs['data-bw-focus'], 'exp', 'focus left the expander it pressed');
	assert.equal(back.attrs['aria-expanded'], 'true');
});

test('focus on a control of the account settings survives the repaint', () => {
	// The settings block is built once and kept: the poll's repaint never
	// takes it out of the page.
	resetFocus();
	const { ctx, plugin } = accountCard(true);
	ctx.setAccountOpen(F.AID, true);
	plugin.sel.focus();
	assert.equal(fakeDocument.activeElement, plugin.sel, 'precondition: the open detail is focusable');
	ctx.renderBand();
	assert.equal(fakeDocument.activeElement, plugin.sel);
});

test('a closed account detail cannot hold the keyboard', () => {
	resetFocus();
	const { ctx, plugin } = accountCard(true);
	plugin.sel.focus();
	assert.notEqual(fakeDocument.activeElement, plugin.sel, 'a hidden control took focus');
});

test('a repaint does not steal focus from outside the card', () => {
	resetFocus();
	const ctx = stateCard(CONNECTED);
	const elsewhere = El('input', { type: 'text' });
	elsewhere.focus();
	ctx.updateStatusBand();
	assert.equal(fakeDocument.activeElement, elsewhere,
		'the card grabbed focus that was not its to take');
});

test('picking a country in the picker keeps focus on the row that was pressed', () => {
	// Activating a row re-renders the whole list; without carrying focus
	// across, a second country cannot be picked without the mouse.
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const cb = box(rowFor(ctx._poolListEl, 'Germany'));
	cb.focus();
	toggle(cb);
	const back = fakeDocument.activeElement;
	assert.ok(back && back !== cb, 'the list really was rebuilt');
	assert.equal(back && back.attrs['data-bw-focus'], 'cc:de',
		'focus landed on ' + JSON.stringify(back && back.attrs));
});

test('removing the last picked location leaves focus somewhere usable', () => {
	// The row is gone by definition; the control that adds a new one is the
	// answer, <body> is not.
	resetFocus();
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	const x = findOneClass(findAllClass(ctx.poolChips, 'bw-selrow')[0], 'bw-selx');
	x.focus();
	x.attrs.click(EV);
	assert.equal(fakeDocument.activeElement, ctx.poolTrigger);
});

// ── 4. the panel flows keep the keyboard ───────────────────────────────────
//
// Closing a panel hides it, and a browser blurs what it hides, so focus
// would fall to <body>. The panel's own trigger, un-hidden at that moment,
// is where the keyboard comes back to.

function srvCtx(state) {
	const ctx = F.ctxWith(spec, Object.assign({
		srvPanel: El('div', { class: 'bw-pool-panel hidden' }),
		srvTrigger: El('button', { class: 'cbi-button bw-srv-trigger' }),
		_serverChosen: '', poolEntries: [], _srvOpen: false,
		_serverData: { relays: RELAYS }
	}, state));
	// Nothing here exercises rotation gating.
	ctx.updateRotationAvailability = () => {};
	return ctx;
}

// Every branch of the chooser open, its list drawn again.
function openAll(ctx) {
	ctx._srvExp = {};
	for (const c of ctx.skTree(ctx)) {
		ctx._srvExp[c.cc] = true;
		for (const ci of c.cities)
			ctx._srvExp[ci.key] = true;
	}
	ctx.srvRenderList();
}
// The radios of the server rows drawn.
const srvRadios = (ctx) => findAllClass(ctx._srvListEl, 'bw-tree-srv')
	.map((r) => (r.children || []).find((c) => c && c.tag === 'input'));
const radioFor = (ctx, id) => srvRadios(ctx).find((r) => r.attrs.value === id);

// The Connection section as the view builds it, for the controls whose
// wiring lives there (the Clear button beside the server trigger).
async function connectionCtx(fixed) {
	const view = loadView({
		uci: F.uciWith({ locations: [ 'nl' ], fixed_server: fixed || '' }),
		rpc: { servers: { relays: RELAYS, available: true } }
	});
	const ctx = F.ctxWith(view.spec, { locations: locations() });
	ctx.updateRotationAvailability = () => {};
	ctx.buildConnection();
	await new Promise((r) => setTimeout(r, 0));
	return ctx;
}

test('closing the location panel puts focus back on the control that opened it', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	const close = findOneClass(ctx.poolPanel, 'bw-pool-x');
	close.focus();
	close.attrs.click(EV);
	assert.equal(fakeDocument.activeElement, ctx.poolTrigger,
		'focus was left on a hidden panel, which means it was lost');
});

test('closing the server panel puts focus back on its trigger', () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	const close = findOneClass(ctx.srvPanel, 'bw-pool-x');
	close.focus();
	close.attrs.click(EV);
	assert.equal(fakeDocument.activeElement, ctx.srvTrigger);
});

test('picking a server with the keyboard lands back on the trigger', () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	openAll(ctx);
	const radio = radioFor(ctx, 'NL#2');
	radio.focus();
	radio.attrs.change();
	assert.equal(ctx._serverChosen, '', 'choosing a radio pinned it before "Use server"');
	const use = findOneClass(ctx.srvPanel, 'bw-srv-use');
	use.focus();
	use.attrs.click(EV);
	assert.equal(ctx._serverChosen, 'NL#2');
	assert.equal(fakeDocument.activeElement, ctx.srvTrigger,
		'focus ended up on a hidden panel row');
});

test('the closed chooser is one button, with no control nested in it', async () => {
	// A button inside a button is not something a browser or a screen
	// reader can handle.
	const ctx = await connectionCtx('NL#1');
	assertOperable(ctx.srvTrigger, 'the chooser');
	const nested = [];
	const walk = (n) => {
		for (const c of (n && n.children) || []) {
			if (c && typeof c === 'object' && [ 'button', 'input', 'select', 'a' ].includes(c.tag))
				nested.push(c.tag);
			walk(c);
		}
	};
	walk(ctx.srvTrigger);
	assert.deepEqual(nested, [], 'a control nested in the chooser');
	assert.match(text(ctx.srvTrigger), /Netherlands, AmsterdamNL#1/);
});

test('Cancel leaves the pin as it was and hands the keyboard back', async () => {
	resetFocus();
	const ctx = await connectionCtx('NL#1');
	assert.equal(ctx._serverChosen, 'NL#1');
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	openAll(ctx);
	assert.equal(radioFor(ctx, 'NL#1').checked, true, 'the chooser does not start on the pinned server');
	radioFor(ctx, 'NL#2').attrs.change();
	const cancel = findOneClass(ctx.srvPanel, 'bw-srv-cancel');
	cancel.focus();
	cancel.attrs.click(EV);
	assert.equal(ctx._serverChosen, 'NL#1', 'Cancel changed the pin');
	assert.equal(ctx._srvOpen, false);
	assert.equal(fakeDocument.activeElement, ctx.srvTrigger);
});

test('a panel repaint keeps focus on its close button', () => {
	// refreshServerList() repaints an open panel whenever its answer lands,
	// which can be while the user is on Close about to press it.
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	findOneClass(ctx.srvPanel, 'bw-pool-x').focus();
	ctx.srvRenderPanel();
	assert.equal(fakeDocument.activeElement.attrs['data-bw-focus'],
		'srv-panel-close', 'Close lost focus to the repaint');
});

test('the location panel keeps focus on its close button too', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	findOneClass(ctx.poolPanel, 'bw-pool-x').focus();
	ctx.poolRenderPanel();
	assert.equal(fakeDocument.activeElement.attrs['data-bw-focus'], 'panel-close');
});

test('a panel closing does not yank focus from somewhere else on the page', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const elsewhere = El('input', { type: 'text' });
	elsewhere.focus();
	ctx.poolClosePanel();
	assert.equal(fakeDocument.activeElement, elsewhere);
});

// Both panels focus their filter on a deferred tick, because the click that
// opened them is still settling.
const tick = () => new Promise((r) => setTimeout(r, 0));

test('opening the server panel puts focus in its filter', async () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	await tick();
	assert.equal(fakeDocument.activeElement,
		findOneClass(ctx.srvPanel, 'bw-pool-filter'),
		'a panel opened from the keyboard has to put the keyboard somewhere');
});

test('opening the location panel puts focus in its filter', async () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	await tick();
	assert.equal(fakeDocument.activeElement,
		findOneClass(ctx.poolPanel, 'bw-pool-filter'));
});

test('a repaint of an open panel does not pull focus back to the filter', async () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	await tick();
	box(rowFor(ctx._poolListEl, 'Germany')).focus();
	ctx.poolRenderPanel();
	await tick();
	assert.equal(fakeDocument.activeElement.attrs['data-bw-focus'], 'cc:de',
		'the open-time filter focus fired on a repaint');
});

test('rebuilding the server panel under the user keeps their place', async () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	await tick();
	openAll(ctx);
	const row = radioFor(ctx, 'NL#2');
	row.focus();
	ctx.srvRenderPanel();
	const back = fakeDocument.activeElement;
	assert.ok(back && back.attrs['data-bw-focus'] === 'srv:NL#2',
		'focus landed on ' + JSON.stringify(back && back.attrs && back.attrs['data-bw-focus']));
	assert.notEqual(back, row, 'the rebuild really did replace the row');
	await tick();
	assert.equal(fakeDocument.activeElement.attrs['data-bw-focus'], 'srv:NL#2',
		'the deferred filter focus fired on a repaint');
});

test('the chooser keeps focus when the pin changes under it', async () => {
	resetFocus();
	const ctx = await connectionCtx('NL#1');
	ctx.srvTrigger.focus();
	ctx._serverChosen = 'NL#2';
	ctx.srvRenderTrigger();
	assert.equal(fakeDocument.activeElement, ctx.srvTrigger, 'a repaint of the chooser threw focus out of it');
	assert.match(text(ctx.srvTrigger), /NL#2/);
});

test('filtering the server list keeps focus in the filter box', () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvOpenPanel();
	const filt = findOneClass(ctx.srvPanel, 'bw-pool-filter');
	filt.focus();
	filt.value = 'NL#2';
	filt.listeners.input.forEach((fn) => fn());
	assert.equal(fakeDocument.activeElement, filt,
		'typing in the filter threw focus out of it');
	assert.equal(srvRadios(ctx).length, 1, 'and the search still searched');
});

test('filtering the location list keeps focus in the filter box', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	filt.focus();
	filt.value = 'Neth';
	filt.listeners.input.forEach((fn) => fn());
	assert.equal(fakeDocument.activeElement, filt);
	assert.equal(findAllClass(ctx._poolListEl, 'bw-acc-row').length, 1);
});

test('the IPv6-only toggle keeps focus on itself across a full panel repaint', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	const label = findOneClass(ctx.poolPanel, 'bw-pool-v6only');
	const input = (label.children || []).find((c) => c && c.tag === 'input');
	input.focus();
	input.checked = true;
	input.attrs.change();
	assert.equal(fakeDocument.activeElement, input, 'the list re-render moved focus');
	ctx.poolRenderPanel();
	const after = fakeDocument.activeElement;
	assert.ok(after && after.attrs['data-bw-focus'] === 'panel-v6only',
		'a whole-panel repaint lost the checkbox');
});

test('a repaint never lands focus on the remove row it was not on', () => {
	// Edit mode appends "Remove this country". Restoring focus by position
	// could put a keyboard user on it, one Enter away from dropping it.
	resetFocus();
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolOpenCountry('nl', true);
	box(rowFor(ctx._poolListEl, 'Germany')).focus();
	ctx.poolRenderPanel();
	const back = fakeDocument.activeElement;
	assert.ok(back, 'focus was dropped entirely');
	assert.ok(!String(back.attrs['data-bw-focus'] || '').startsWith('rm:'),
		'focus jumped onto the destructive row');
	assert.equal(back.attrs['data-bw-focus'], 'cc:de');
});

// ── 5. a dead code survives a save, on purpose ─────────────────────────────
//
// collectIntoUci writes every saved code back, including ones the server
// list cannot resolve. Dropping them would silently destroy a set whenever
// the list is stale, partial or still loading. They are shown and removable,
// so the write is honest.

function saveCtx(entries) {
	const view = loadView({ uci: F.uciWith({}) });
	const ctx = pickerCtx({ refs: {}, poolEntries: entries }, view);
	return { view, ctx };
}

test('a code the server list does not know survives a save', () => {
	const { view, ctx } = saveCtx([
		{ code: 'nl', kind: 'country' }, { code: 'zz', kind: 'country' } ]);
	ctx.collectIntoUci();
	assert.deepEqual(view.uciData.burrow.main.locations, [ 'nl', 'zz' ],
		'a stale server list must never silently delete a saved location');
});

test('and it is still shown and removable after that save', () => {
	const { view, ctx } = saveCtx([
		{ code: 'nl', kind: 'country' }, { code: 'zz', kind: 'country' } ]);
	ctx.collectIntoUci();
	ctx.rebuildPoolWidget();
	const row = findAllClass(ctx.poolChips, 'bw-selrow')
		.find((r) => text(findOneClass(r, 'bw-selname')).includes('zz'));
	assert.ok(row, 'the round trip through uci must not hide it again');
	assert.ok(has(row, 'bw-sel-stale'));
	findOneClass(row, 'bw-selx').attrs.click(EV);
	ctx.collectIntoUci();
	assert.deepEqual(view.uciData.burrow.main.locations, [ 'nl' ],
		'removing it on the page must be what finally takes it out of uci');
});

test('a code hidden only by the hop mode survives a save too', () => {
	const { view, ctx } = saveCtx([
		{ code: 'nl', kind: 'country' }, { code: 'se', kind: 'country' } ]);
	assert.equal(findAllClass(ctx.poolChips, 'bw-selrow').length, 1);
	ctx.collectIntoUci();
	assert.deepEqual(view.uciData.burrow.main.locations, [ 'nl', 'se' ]);
});

test('the write site says why it filters nothing', () => {
	// Someone reading the write on its own sees codes going to uci that the
	// page could not resolve, and "fixes" it; the reason has to sit there.
	const write = /var codes = \(this\.poolEntries[\s\S]{0,900}?uci\.unset\('burrow', inst, 'country_code'\)/
		.exec(src);
	assert.ok(write, 'the locations write site moved; this test needs updating');
	const before = src.slice(Math.max(0, write.index - 1400), write.index);
	assert.match(before, /hop mode/i,
		'the comment must name the kept-across-modes case');
	assert.match(before, /server list/i,
		'and the absent-from-the-list case');
	assert.match(before, /rebuildPool(Widget|Rows)|shown|display/i,
		'and point at where those entries are made visible and removable');
});

// ── 6. dismissing a picker from the keyboard ───────────────────────────────

function press(el, key) {
	const ev = { key: key, preventDefault() {}, stopPropagation() {} };
	(((el.listeners || {}).keydown) || []).forEach((fn) => fn(ev));
	return ev;
}

test('Escape closes the location panel and hands the keyboard back', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	box(rowFor(ctx._poolListEl, 'Germany')).focus();
	press(ctx.poolPanel, 'Escape');
	assert.equal(ctx._poolOpen, false, 'Escape did not close the panel');
	assert.ok(ctx.poolPanel.classList.contains('hidden'));
	assert.equal(fakeDocument.activeElement, ctx.poolTrigger,
		'the same hand-back Close already does');
});

test('Escape closes the server panel and hands the keyboard back', () => {
	resetFocus();
	const ctx = srvCtx();
	ctx.srvTrigger.focus();
	ctx.srvOpenPanel();
	findAllClass(ctx._srvListEl, 'bw-tree-exp')[0].focus();
	press(ctx.srvPanel, 'Escape');
	assert.equal(ctx._srvOpen, false);
	assert.equal(fakeDocument.activeElement, ctx.srvTrigger);
});

test('Escape inside the filter closes the panel rather than clearing the field', async () => {
	// One rule, wherever focus is.
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	await tick();
	const filt = findOneClass(ctx.poolPanel, 'bw-pool-filter');
	assert.equal(fakeDocument.activeElement, filt, 'precondition: the filter has focus');
	filt.value = 'Ger';
	filt.listeners.input.forEach((fn) => fn());
	press(ctx.poolPanel, 'Escape');
	assert.equal(ctx._poolOpen, false,
		'Escape in the filter must close, not merely clear');
	assert.equal(fakeDocument.activeElement, ctx.poolTrigger);
});

test('Escape works on the panel opened from a picked-location row too', () => {
	resetFocus();
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolTrigger.focus();
	ctx.poolOpenCountry('nl', true);
	box(rowFor(ctx._poolListEl, 'Netherlands')).focus();
	press(ctx.poolPanel, 'Escape');
	assert.equal(ctx._poolOpen, false);
	assert.equal(fakeDocument.activeElement, ctx.poolTrigger);
});

test('a key that is not Escape leaves the panel alone', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	for (const key of [ 'Enter', 'Tab', 'a', 'ArrowDown', 'Esc' ])
		press(ctx.poolPanel, key);
	assert.equal(ctx._poolOpen, true, 'something other than Escape closed it');
});

test('Escape swallows the event so it cannot also reach the page behind', () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	let stopped = 0, defaulted = 0;
	const ev = { key: 'Escape',
		preventDefault() { defaulted++; }, stopPropagation() { stopped++; } };
	ctx.poolPanel.listeners.keydown.forEach((fn) => fn(ev));
	assert.ok(stopped > 0 && defaulted > 0,
		'an Escape that closes a panel must not also reach whatever is behind it');
});

// ── 7. the trigger model ───────────────────────────────────────────────────
//
// The trigger stays hidden while its panel is open, so opening is not a
// toggle. Escape, Close and a click outside are the three ways out.

test('the trigger is hidden while its panel is open, and back when it closes', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	assert.ok(ctx.poolTrigger.classList.contains('hidden'),
		'the panel opens in the trigger\'s place');
	ctx.poolClosePanel();
	assert.ok(!ctx.poolTrigger.classList.contains('hidden'));
});

test('opening a panel is not a toggle, because the trigger is not there to press', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	ctx.poolOpenPanel();
	assert.equal(ctx._poolOpen, true);
	const srv = srvCtx();
	srv.srvOpenPanel();
	srv.srvOpenPanel();
	assert.equal(srv._srvOpen, true);
});

test('opening from the keyboard does not leave focus on the hidden trigger', async () => {
	resetFocus();
	const ctx = pickerCtx();
	ctx.poolTrigger.focus();
	ctx.poolOpenPanel();
	await tick();
	assert.notEqual(fakeDocument.activeElement, ctx.poolTrigger);
	assert.equal(fakeDocument.activeElement,
		findOneClass(ctx.poolPanel, 'bw-pool-filter'));
});

// ── 8. the partial-selection state ─────────────────────────────────────────

test('a country with some of its cities picked reports itself as mixed', () => {
	// aria-pressed has exactly this value for exactly this case. The small
	// square in the box cell is the sighted cue and a screen reader never
	// sees it, the same argument that put aria-pressed on the row at all.
	const ctx = pickerCtx({ poolEntries: [ { code: 'de-frankfurt', kind: 'city' } ] });
	ctx.poolOpenPanel();
	const de = box(rowFor(ctx._poolListEl, 'Germany'));
	assert.equal(text(findOneClass(de, 'box')), '\u25AA', 'precondition: the partial mark');
	assert.equal(de.attrs['aria-pressed'], 'mixed');
});

test('whole and empty countries still report true and false', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'nl', kind: 'country' } ] });
	ctx.poolOpenPanel();
	assert.equal(box(rowFor(ctx._poolListEl, 'Netherlands')).attrs['aria-pressed'], 'true');
	assert.equal(box(rowFor(ctx._poolListEl, 'Germany')).attrs['aria-pressed'], 'false');
});

test('pressing a mixed country takes the whole country', () => {
	const ctx = pickerCtx({ poolEntries: [ { code: 'de-frankfurt', kind: 'city' } ] });
	ctx.poolOpenPanel();
	toggle(box(rowFor(ctx._poolListEl, 'Germany')));
	assert.deepEqual(ctx.poolEntries.map((e) => e.code), [ 'de' ]);
});

// ── 9. the Escape handler is bound once, not once per open ────────────────

test('opening a panel repeatedly does not stack Escape handlers', () => {
	const ctx = pickerCtx();
	ctx.poolOpenPanel();
	ctx.poolClosePanel();
	ctx.poolOpenPanel();
	ctx.poolClosePanel();
	ctx.poolOpenCountry('nl', true);
	assert.equal(ctx.poolPanel.listeners.keydown.length, 1,
		'one panel, one Escape handler');
	assert.equal(ctx.poolPanel._bwEscapeBound, true);
});

test('each panel gets its own handler', () => {
	const pool = pickerCtx();
	pool.poolOpenPanel();
	const srv = srvCtx();
	srv.srvOpenPanel();
	assert.equal(pool.poolPanel.listeners.keydown.length, 1);
	assert.equal(srv.srvPanel.listeners.keydown.length, 1);
});
