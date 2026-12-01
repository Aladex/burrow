// SPDX-License-Identifier: MIT
// What the page says about itself, so a user cannot act on the wrong thing:
// which instance the form edits, what each destructive button does and
// what it stops, values that are never cut, a partly picked country that
// looks partly picked, a chosen server that looks chosen, times in the
// reader's locale, and the scope of the routing controls in words.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, text, findAllClass, findOneClass, fakeDocument } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const tick = () => new Promise((r) => setTimeout(r, 0));
const NOW = Math.floor(Date.now() / 1000);
const EV = { preventDefault: () => {}, stopPropagation: () => {} };

// Every element of a tree, depth first.
function all(n, out) {
	out = out || [];
	if (!n || typeof n !== 'object')
		return out;
	if (Array.isArray(n)) {
		n.forEach((c) => all(c, out));
		return out;
	}
	out.push(n);
	all(n.children, out);
	return out;
}
const byFocus = (n, key) => all(n).find((e) => e.attrs && e.attrs['data-bw-focus'] === key);
const has = (n, cls) => ((n && n.attrs && n.attrs.class) || '').split(/\s+/).indexOf(cls) >= 0;

// Three instances: main (connected, steering lan and guest), media
// (connected, steering iot) and travel (disabled), all on the one account
// unless `over` says otherwise; and an account of a second provider when
// asked.
async function page(over) {
	over = over || {};
	const mediaAccount = over.mediaProvider ? over.mediaProvider + '1' : F.AID;
	const uci = { burrow: {
		[F.AID]: { '.type': 'account', provider: F.PID, label: 'Acme VPN' },
		main: { '.type': 'instance', account: F.AID, hop_mode: 'standard', locations: [ 'de' ],
			source_network: [ 'lan', 'guest' ], killswitch: '1' },
		media: { '.type': 'instance', account: mediaAccount, source_network: [ 'iot' ] },
		travel: { '.type': 'instance', account: F.AID, enabled: '0' },
		globals: { '.type': 'globals' }
	} };
	if (over.mediaProvider)
		uci.burrow[mediaAccount] = { '.type': 'account', provider: over.mediaProvider, label: 'Zeta' };
	const status = Object.assign({
		instance: 'main', provider: F.PID, account: F.AID, configured: true, enabled: true, state: 'connected',
		gateway: 'DE#7', endpoint: '1.2.3.4:51820', latest_handshake_seconds: 12,
		routing: { mode: 'steered', networks: [ 'lan', 'guest', 'iot' ], killswitch: true },
		registration: { present: true, days_left: 40 },
		rotation: { enabled: true, next_run: NOW + 7200 }
	}, over.status || {});
	const providers = [ { id: F.PID, name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] } ];
	const plugins = { 'burrow.provider.acme': F.plugin() };
	if (over.mediaProvider) {
		providers.push({ id: over.mediaProvider, name: 'Zeta', contract_version: 2, capabilities: F.caps(), rpc: [] });
		plugins['burrow.provider.' + over.mediaProvider] = F.plugin({ id: over.mediaProvider, label: 'Zeta' });
	}
	const view = loadView({ uci, plugins, rpc: Object.assign({
		providers: { providers },
		instances: { instances: [ status,
			{ instance: 'media', provider: over.mediaProvider || F.PID, account: mediaAccount, configured: true,
				enabled: true, state: 'connected' },
			{ instance: 'travel', provider: F.PID, account: F.AID, configured: true, enabled: false,
				state: 'disconnected' } ] },
		session_state: { logged_in: true, expires_at: NOW + 20 * 86400 },
		locations: F.tree([
			F.row('de', 'DE', { standard: { count: 7, load: 30 } }, 3, [
				{ code: 'de-ber', name: 'Berlin', modes: { standard: { count: 4, load: 20 } }, ipv6_count: 2 },
				{ code: 'de-fra', name: 'Frankfurt', modes: { standard: { count: 3, load: 40 } }, ipv6_count: 1 } ]),
			F.row('nl', 'NL', { standard: { count: 9, load: 25 } }, 5)
		]),
		servers: { available: true, relays: [
			{ id: 'DE#7', name: 'DE#7', city: 'Berlin', country: 'de', load: 23, hop_modes: [ 'standard' ],
				ipv6: true, features: [ 'p2p', 'free' ] },
			{ id: 'DE#8', name: 'DE#8', city: 'Berlin', country: 'de', load: 50, hop_modes: [ 'standard' ],
				ipv6: true, features: [] } ] },
		account: { ok: false },
		logout: { ok: true },
		status
	}, over.rpc || {}) });
	view.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(view.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx._notes = [];
	const body = ctx.render(await ctx.load());
	ctx.notice = function (t, kind) { this._notes.push({ kind, text: String(t) }); return {}; };
	ctx.dismiss = () => {};
	await tick();
	return { view, ctx, body };
}

const instRow = (ctx, name) => findAllClass(ctx.instancesNode, 'bw-inst-row')
	.find((r) => text(findOneClass(r, 'bw-inst-name')) === name);
const lastModal = (view) => view.modals[view.modals.length - 1];

// ── 1. which instance is being edited ────────────────────────────────────

test('the form is headed with the instance it edits and its provider', async () => {
	const { ctx } = await page();
	const head = findOneClass(ctx.formNode, 'bw-form-head');
	assert.ok(head, 'no heading above the form');
	assert.equal(head.tag, 'h3');
	assert.equal(text(head), 'Settings of main (Acme VPN)');
});

test('the selected row says Editing, and every other row offers Edit', async () => {
	const { ctx } = await page();
	const main = instRow(ctx, 'main');
	assert.ok(has(main, 'bw-inst-sel'));
	assert.equal(text(findOneClass(main, 'bw-inst-editing')), 'Editing');
	assert.equal(findAllClass(main, 'cbi-button-edit').length, 0, 'the edited row offers to edit itself');
	for (const name of [ 'media', 'travel' ]) {
		const edit = findAllClass(instRow(ctx, name), 'cbi-button-edit');
		assert.equal(edit.length, 1, name + ' has no Edit button');
		assert.equal(text(edit[0]), 'Edit');
		assert.equal(findAllClass(instRow(ctx, name), 'bw-inst-editing').length, 0);
	}
});

test('Edit selects its row, and the heading follows', async () => {
	const { ctx } = await page();
	let stopped = false;
	await findAllClass(instRow(ctx, 'media'), 'cbi-button-edit')[0].attrs.click(
		{ stopPropagation: () => { stopped = true; } });
	await tick();
	assert.ok(stopped, 'the click also reached the row');
	assert.equal(ctx.instance, 'media');
	assert.ok(has(instRow(ctx, 'media'), 'bw-inst-sel'));
	assert.equal(text(findOneClass(instRow(ctx, 'media'), 'bw-inst-editing')), 'Editing');
	assert.equal(text(findOneClass(ctx.formNode, 'bw-form-head')), 'Settings of media (Acme VPN)');
});

test('the selected row is tinted enough to see, not a 1% wash', () => {
	const { src } = loadView();
	assert.ok(src.includes('.bw-inst-row.bw-inst-sel{background:rgba(0,105,214,.14)}'));
});

// ── 2. destructive buttons that say what they do ─────────────────────────

test('every instance offers Delete, main included, with what it does', async () => {
	const { ctx } = await page();
	const rm = (name) => findAllClass(instRow(ctx, name), 'cbi-button-remove')[0];
	for (const name of [ 'main', 'media' ]) {
		assert.equal(text(rm(name)), 'Delete');
		assert.match(rm(name).attrs.title, /Deletes the instance/);
	}
});

test('deleting a running instance names the networks that lose the VPN', async () => {
	const { view, ctx } = await page();
	ctx.showDeleteInstanceModal('media', EV);
	assert.match(text(lastModal(view).children), /iot goes back to your internet connection without the VPN/);
	ctx.showDeleteInstanceModal('travel', EV);
	assert.doesNotMatch(text(lastModal(view).children), /goes back to your internet connection/,
		'a disabled instance takes nothing down');
});

test('deleting main is a delete like any other, and says what stops', async () => {
	const { view, ctx } = await page();
	ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(view);
	assert.equal(m.title, 'Delete instance "main"?');
	assert.match(text(m.children), /its interface, firewall objects and settings are removed/);
	assert.match(text(m.children), /lan and guest go back to your internet connection/);
	const confirm = findAllClass(m.children, 'cbi-button-negative')[0];
	assert.equal(text(confirm), 'Delete');
});

test('Disable is not drawn like Delete, and says it can be undone', async () => {
	const { ctx } = await page();
	const dis = byFocus(ctx.stateEl, 'disable');
	assert.ok(dis);
	assert.ok(!has(dis, 'cbi-button-remove') && !has(dis, 'cbi-button-negative'));
	assert.match(dis.attrs.title, /the settings stay, and Enable brings it back/);
});

test('after Disable the notice points at the button that is there: Enable', async () => {
	const { ctx } = await page({ rpc: { disconnect: { ok: true } } });
	await ctx.handleDisconnect();
	assert.ok(ctx._notes.some((n) => /Enable restores the VPN/.test(n.text)), JSON.stringify(ctx._notes));
	assert.ok(!ctx._notes.some((n) => /Reconnect restores/.test(n.text)));
});

test('Sign out asks first, naming the running instances of that account only', async () => {
	const { view, ctx } = await page({ mediaProvider: 'zeta' });
	const card = ctx._provRows[F.AID].wrap;
	await byFocus(card, 'sign-out').attrs.click(EV);
	const m = lastModal(view);
	assert.equal(m.title, 'Sign out of Acme VPN?');
	// Disabled, not merely stopped: a new sign-in does not bring it back.
	assert.match(text(m.children), /main is disabled, and its networks go back to your internet connection without the VPN/);
	assert.match(text(m.children), /It stays disabled after you sign in again, until you select it and press Enable/);
	assert.doesNotMatch(text(m.children), /until you sign in again\./, 'promises that a sign-in restores it');
	assert.doesNotMatch(text(m.children), /media/, 'another account\'s instance is not stopped');
	assert.doesNotMatch(text(m.children), /travel/, 'a disabled instance is not stopped');
	assert.equal(view.rpcCalls.filter((c) => c.method === 'logout').length, 0, 'signed out before confirming');
	await byFocus(m.children, 'sign-out-confirm').attrs.click(EV);
	assert.deepEqual(view.rpcCalls.filter((c) => c.method === 'logout').map((c) => c.args), [ [ F.AID ] ]);
});

test('Sign out with two running instances names both', async () => {
	const { view, ctx } = await page();
	await byFocus(ctx._provRows[F.AID].wrap, 'sign-out').attrs.click(EV);
	assert.match(text(lastModal(view).children), /main and media are disabled/);
	assert.match(text(lastModal(view).children), /They stay disabled after you sign in again, until you select each one and press Enable/);
});

test('after signing out the notice says the instances stay disabled until Enable', async () => {
	const { ctx } = await page();
	await ctx.handleLogout(F.AID);
	const note = ctx._notes.find((n) => /Signed out of Acme VPN/.test(n.text));
	assert.ok(note, JSON.stringify(ctx._notes));
	assert.match(note.text, /Its instances were disabled/);
	assert.match(note.text, /After you sign in again, select each one and press Enable/);
	assert.doesNotMatch(note.text, /Sign in again to restore/, 'a sign-in restores nothing by itself');
});

// ── the keyboard across the status poll and the Edit button ──────────────

test('focus on an Edit button survives the status poll rebuilding the table', async () => {
	const { ctx } = await page();
	const edit = byFocus(ctx.instancesNode, 'edit:media');
	edit.focus();
	assert.equal(fakeDocument.activeElement, edit);
	await ctx.refreshStatus();
	const again = byFocus(ctx.instancesNode, 'edit:media');
	assert.notEqual(again, edit, 'the poll really does rebuild the table');
	assert.equal(fakeDocument.activeElement, again, 'focus was dropped to the document by the poll');
});

test('focus on Add instance survives the poll too', async () => {
	const { ctx } = await page();
	byFocus(ctx.instancesNode, 'add-instance').focus();
	ctx.updateInstancesTable();
	assert.equal(fakeDocument.activeElement, byFocus(ctx.instancesNode, 'add-instance'));
});

test('Edit hands the keyboard to the heading of the form it opened', async () => {
	const { ctx } = await page();
	const edit = byFocus(ctx.instancesNode, 'edit:media');
	edit.focus();
	await edit.attrs.click(EV);
	await tick();
	const head = findOneClass(ctx.formNode, 'bw-form-head');
	assert.equal(text(head), 'Settings of media (Acme VPN)');
	assert.equal(head.attrs.tabindex, '-1', 'the heading must take focus without becoming a tab stop');
	assert.equal(fakeDocument.activeElement, head,
		'focus is left on nothing: the Edit button it was on is gone');
});

test('Edit cancelled by the unsaved-changes question leaves focus alone', async () => {
	const { ctx } = await page();
	ctx._dirty = true;
	const real = globalThis.window.confirm;
	globalThis.window.confirm = () => false;
	try {
		const edit = byFocus(ctx.instancesNode, 'edit:media');
		edit.focus();
		await edit.attrs.click(EV);
		assert.equal(ctx.instance, 'main');
		assert.equal(fakeDocument.activeElement, edit, 'focus jumped to the heading of the form not left');
	} finally {
		globalThis.window.confirm = real;
	}
});

// ── 3. nothing cut ───────────────────────────────────────────────────────

test('on a phone the card detail takes a line of its own instead of being cut', () => {
	const { src } = loadView();
	assert.ok(src.includes('@media (max-width:33.99em){.bw-line .bw-grow{grid-row:2;grid-column:1/-1}}'));
});

test('the IPv6 choices are short names, explained below the select', async () => {
	const { ctx } = await page();
	const opts = ctx.v6Sel.children.filter((o) => o && o.tag === 'option').map(text);
	assert.deepEqual(opts, [ 'Block', 'Automatic', 'Off' ]);
	assert.ok(has(ctx.v6Sel, 'bw-fit'), 'the select is cut at the theme width');
	const desc = findAllClass(ctx.v6Row, 'cbi-value-description').map(text).join(' ');
	for (const word of [ /Block, the default/, /Automatic sends IPv6 through the tunnel/, /Off leaves IPv6 alone/ ])
		assert.match(desc, word);
});

test('a DNS option is the resolver\'s name; its addresses are on the line below', async () => {
	const { ctx } = await page();
	const opts = ctx.dnsSel.children.filter((o) => o && o.tag === 'option').map(text);
	assert.deepEqual(opts, [ 'Off: use the system resolver', 'Acme resolver' ]);
	ctx.dnsSel.value = 'plain';
	ctx.dnsSel.attrs.change();
	assert.equal(text(ctx.dnsAddrs), 'Addresses: 10.9.0.1, fd00::1');
	assert.ok(!ctx.dnsAddrs.classList.contains('hidden'));
});

// Every branch of the exit's chooser open, its list drawn again.
function openAll(ctx) {
	ctx._srvExp = {};
	for (const c of ctx.skTree(ctx)) {
		ctx._srvExp[c.cc] = true;
		for (const ci of c.cities)
			ctx._srvExp[ci.key] = true;
	}
	ctx.srvRenderList();
}
// The row (the label) of server `id` in an open chooser.
const srvRow = (ctx, id) => findAllClass(ctx.srvPanel, 'bw-tree-srv').find((l) =>
	(l.children || []).some((c) => c && c.attrs && c.attrs['data-bw-focus'] === 'srv:' + id));

test('a server row keeps its whole name and gives each tag its own place', async () => {
	const { ctx } = await page();
	ctx.srvOpenPanel();
	openAll(ctx);
	const row = srvRow(ctx, 'DE#7');
	assert.ok(row && row.tag === 'label', 'the server row is not the label of its radio');
	assert.equal(text(findOneClass(row, 'bw-srv-name')), 'DE#7');
	const meta = findOneClass(row, 'bw-srv-meta');
	const tags = findAllClass(meta, 'bw-feat-badge').map(text);
	assert.deepEqual(tags, [ 'P2P', 'free' ]);
	assert.ok(meta.children.filter((c) => has(c, 'bw-feat-badge')).length === 2,
		'the tags must be separate items of the line, not one run of text');
	const { src } = loadView();
	assert.ok(src.includes('.bw-srv-name{min-width:0;overflow-wrap:anywhere}'));
	assert.ok(!/\.bw-srv-name\{[^}]*ellipsis/.test(src), 'the server name must never be ellipsised');
	assert.ok(src.includes('.bw-srv-meta{display:flex;flex-wrap:wrap;align-items:center;gap:.1em .6em}'),
		'the tags need a gap between them');
	// The name and its tags share a line while they fit, and the tags wrap
	// under the name as one group when they do not.
	assert.ok(src.includes('.bw-srv-main{flex:1;min-width:0;display:flex;flex-wrap:wrap;'));
});

// ── 4. location picker ───────────────────────────────────────────────────

test('a partly picked country shows the partial mark and reports mixed', async () => {
	const { ctx } = await page();
	ctx.poolEntries = [ { code: 'de-ber', kind: 'city', name: 'Berlin', count: 4 } ];
	ctx.poolOpenPanel();
	const hit = byFocus(ctx.poolPanel, 'cc:de');
	assert.equal(text(findOneClass(hit, 'box')), '\u25AA');
	assert.equal(hit.attrs['aria-pressed'], 'mixed');
});

test('the picked list counts servers in every row, and calls a narrowed country a location', async () => {
	const { ctx } = await page();
	ctx.poolEntries = [ { code: 'de-ber', kind: 'city', name: 'Berlin', count: 4 },
		{ code: 'de-fra', kind: 'city', name: 'Frankfurt', count: 3 },
		{ code: 'nl', kind: 'country', count: 9 } ];
	ctx.rebuildPoolRows();
	const details = findAllClass(ctx.poolChips, 'bw-seldetail').map(text);
	assert.deepEqual(details, [ '7 servers', '9 servers' ]);
	assert.equal(text(ctx.poolCount), '2 locations, about 16 servers');
	ctx.poolEntries = [ { code: 'nl', kind: 'country', count: 9 }, { code: 'de', kind: 'country', count: 7 } ];
	ctx.rebuildPoolRows();
	assert.equal(text(ctx.poolCount), '2 locations, about 16 servers');
	ctx.poolEntries = [ { code: 'nl', kind: 'country', count: 9 } ];
	ctx.rebuildPoolRows();
	assert.equal(text(ctx.poolCount), '', 'one location repeats its own count as a total');
});

test('removing a location names it for a screen reader', async () => {
	const { ctx } = await page();
	ctx.poolEntries = [ { code: 'de-fra', kind: 'city', name: 'Frankfurt', count: 3 } ];
	ctx.rebuildPoolRows();
	const x = findOneClass(ctx.poolChips, 'bw-selx');
	assert.equal(x.attrs['aria-label'], 'Remove Germany: Frankfurt');
});

test('the picker says what its figures are', async () => {
	const { ctx } = await page();
	ctx.poolOpenPanel();
	assert.equal(text(findOneClass(ctx.poolPanel, 'bw-pool-legend')),
		'Average server load, and the number of servers in brackets.');
});

// ── 5. server picker ─────────────────────────────────────────────────────

test('with nothing pinned the chooser opens collapsed, nothing selected, Use server off', async () => {
	const { ctx } = await page();
	ctx.srvOpenPanel();
	assert.equal(findAllClass(ctx.srvPanel, 'bw-tree-srv').length, 0, 'a branch opened by itself');
	assert.ok(findAllClass(ctx.srvPanel, 'bw-tree-exp').every((b) => b.attrs['aria-expanded'] === 'false'));
	assert.equal(text(findOneClass(ctx.srvPanel, 'bw-srv-sel')), 'Nothing selected yet');
	assert.equal(findOneClass(ctx.srvPanel, 'bw-srv-use').disabled, true);
});

test('a pinned server opens with its path expanded, its radio on and its id in the footer', async () => {
	const { ctx } = await page();
	ctx._serverChosen = 'DE#8';
	ctx.srvOpenPanel();
	const pin = srvRow(ctx, 'DE#8');
	assert.ok(pin, 'the path to the pinned server is not expanded');
	assert.equal(pin.children.find((c) => c.tag === 'input').checked, true);
	assert.equal(text(findOneClass(ctx.srvPanel, 'bw-srv-sel')), 'Selected: DE#8');
	assert.equal(findOneClass(ctx.srvPanel, 'bw-srv-use').disabled, false);
	// Choosing another only selects it: the footer follows, the pin waits
	// for "Use server".
	srvRow(ctx, 'DE#7').children.find((c) => c.tag === 'input').attrs.change();
	assert.equal(text(findOneClass(ctx.srvPanel, 'bw-srv-sel')), 'Selected: DE#7');
	assert.equal(ctx._serverChosen, 'DE#8');
});

test('the server the tunnel uses says so apart from the one selected', async () => {
	const { ctx } = await page();
	ctx.srvOpenPanel();
	openAll(ctx);
	const cur = srvRow(ctx, 'DE#7');
	assert.equal(text(findOneClass(cur, 'bw-srv-cur')), '\u25CF Connected now');
	assert.equal(cur.children.find((c) => c.tag === 'input').checked, false);
});

test('the feature filters sit on a line of their own, under the filter box', async () => {
	const { ctx } = await page();
	ctx.srvOpenPanel();
	const filterRow = findOneClass(ctx.srvPanel, 'bw-pool-filterrow');
	assert.equal(findAllClass(filterRow, 'bw-feat').length, 0, 'a filter shares the row with the box');
	const feats = findOneClass(ctx.srvPanel, 'bw-feat-row');
	assert.deepEqual(findAllClass(feats, 'bw-feat').map(text), [ 'P2P only', 'Free only' ]);
});

test('both pickers close with the cross, named Close for a screen reader', async () => {
	const { ctx } = await page();
	ctx.srvOpenPanel();
	for (const x of [ byFocus(ctx.srvPanel, 'srv-panel-close'), (ctx.poolOpenPanel(), byFocus(ctx.poolPanel, 'panel-close')) ]) {
		assert.equal(x.tag, 'button');
		assert.equal(x.attrs.type, 'button');
		assert.equal(text(x), '\u2715');
		assert.equal(x.attrs['aria-label'], 'Close');
		assert.equal(x.attrs.title, 'Close');
	}
});

// ── 6. times in the reader's locale ──────────────────────────────────────

test('the server list stamp is a local date and time, never a raw ISO string', async () => {
	const { ctx } = await page();
	const iso = new Date((NOW - 3 * 3600) * 1000).toISOString();
	ctx.locations = Object.assign({}, ctx.locations, { cached_at: iso });
	const line = ctx.cacheSummary();
	assert.ok(!line.includes(iso), line);
	assert.doesNotMatch(line, /\d{4}-\d\d-\d\dT/, line);
	const want = new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
	assert.ok(line.includes(want), line + ' / ' + want);
});

test('rotation times carry no seconds', async () => {
	const { ctx } = await page();
	const at = new Date((NOW + 7200) * 1000);
	const secs = at.toLocaleTimeString();
	assert.ok(!text(ctx.rotNextSpan).includes(secs), text(ctx.rotNextSpan));
	assert.ok(text(ctx.rotNextSpan).includes(at.toLocaleString(undefined,
		{ dateStyle: 'medium', timeStyle: 'short' })), text(ctx.rotNextSpan));
	assert.ok(!text(instRow(ctx, 'main')).includes(secs), text(instRow(ctx, 'main')));
});

// ── 7. the routing controls in words ─────────────────────────────────────

test('the two routing controls say how they relate', async () => {
	const { ctx } = await page();
	const descOf = (title) => {
		const row = findAllClass(ctx.formNode, 'cbi-value').find((r) =>
			text(findOneClass(r, 'cbi-value-title')) === title);
		return findAllClass(row, 'cbi-value-description').map(text).join(' ');
	};
	assert.match(descOf('Traffic routing'), /While it is on, Steered networks does not apply/);
	assert.match(descOf('Steered networks'), /Without "Route all LAN traffic", only the networks ticked here/);
});

test('the kill switch names the networks it covers, and only this instance\'s', async () => {
	const { ctx } = await page();
	assert.equal(text(ctx.ksLabel), 'Block internet access for lan and guest while this VPN is down');
	const desc = findAllClass(ctx.ksRow, 'cbi-value-description').map(text).join(' ');
	assert.match(desc, /Networks of other instances, and the router itself, are not affected/);
	ctx.steerBoxes.guest.checked = false;
	ctx.onRoutingToggle();
	assert.equal(text(ctx.ksLabel), 'Block internet access for lan while this VPN is down');
	ctx.autoRouting.checked = true;
	ctx.onRoutingToggle();
	assert.equal(text(ctx.ksLabel), 'Block internet access for the LAN zone while this VPN is down');
});

test('a Selection has one line of help, the rest behind a "?" a keyboard can open', async () => {
	const { ctx } = await page();
	const g = ctx.exitGroup;
	assert.equal(text(g.helpText), 'The server is picked from these places. Rotation: off.');
	ctx.rotEnable.checked = true;
	ctx.onRotationToggle();
	assert.equal(text(g.helpText), 'The server is picked from these places. Rotation: every 6 hours.',
		'the help does not follow the rotation settings');
	assert.equal(g.q.tag, 'button');
	assert.equal(g.q.attrs.type, 'button');
	assert.equal(g.q.attrs['aria-label'], 'More about the server selection');
	assert.equal(g.q.attrs['aria-expanded'], 'false');
	assert.ok(g.more.classList.contains('hidden'));
	g.q.attrs.click(EV);
	assert.equal(g.q.attrs['aria-expanded'], 'true');
	assert.ok(!g.more.classList.contains('hidden'));
	assert.match(text(g.more), /Specific server: every connection uses this one server/);
	g.q.attrs.click(EV);
	assert.ok(g.more.classList.contains('hidden'));
	// No long paragraph under the rows of the section any more.
	assert.deepEqual(findAllClass(ctx.poolRow, 'cbi-value-description').map(text).filter((t) => t.length > 120), []);
});

// ── 8. the status card ───────────────────────────────────────────────────

test('the status card says whose traffic the tunnel carries', async () => {
	const { ctx } = await page();
	const facts = findAllClass(ctx.stateEl, 'bw-fact');
	const nets = facts.find((f) => text(f.children[0]) === 'Networks');
	assert.ok(nets, 'no Networks fact');
	assert.equal(text(nets.children[1]), 'lan and guest');
	assert.equal(text(byFocus(ctx.stateEl, 'refresh')), 'Refresh status');
});

test('an instance routing nothing yet says so on the card', async () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', provider: F.PID } } } });
	const ctx = F.ctxWith(L.spec, { instance: 'main',
		status: { provider: F.PID, configured: true, enabled: true, state: 'connected' } });
	ctx.stateEl = El('div', {});
	ctx.updateStatusBand();
	const nets = findAllClass(ctx.stateEl, 'bw-fact').find((f) => text(f.children[0]) === 'Networks');
	assert.equal(text(nets.children[1]), 'none yet');
});

test('the server list is updated by one name everywhere', async () => {
	const { ctx } = await page();
	const adv = findOneClass(ctx.formNode, 'bw-advanced');
	assert.match(text(adv), /Update server list/);
	assert.doesNotMatch(text(adv), /Refresh server list/);
});
