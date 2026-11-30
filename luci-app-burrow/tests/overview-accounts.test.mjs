// SPDX-License-Identifier: MIT
// The accounts the user adds on the Providers tab, against the real
// overview.js and the harness's stand-ins for burrow's account methods:
//
//  1. Add: the provider, a suggested label, then the sign-in at once (or the
//     row's own action for a provider without one).
//  2. Rename and Remove: a removal asks first, is refused while instances use
//     the account (and names them, each with the way to its form), and a
//     removal that stopped leaves a row that only offers to finish it.
//  3. Moving an instance to another account: a preview first, said in plain
//     sentences, then the change with the confirmations the plan asked for;
//     a change that stopped is finished from the state card.
//  4. The state card's account warnings, and answers for an account that is
//     no longer listed.
//  5. Two accounts of one provider: their own settings, saved to their own
//     section.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, text, findAllClass, findOneClass, fakeDocument, resetFocus,
	htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const EV = { preventDefault() {}, stopPropagation() {} };
const tick = () => new Promise((r) => setTimeout(r, 0));
const NOW = Math.floor(Date.now() / 1000);

beforeEach(() => resetFocus());

const byKey = (el, key) => {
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
// An event on a harness element: the handler given at creation and the ones
// added since.
const fire = (el, ev) => {
	if (el.attrs && typeof el.attrs[ev] === 'function')
		el.attrs[ev]({ target: el });
	((el.listeners || {})[ev] || []).forEach((fn) => fn({ target: el }));
};
const has = (n, cls) => String((n && n.attrs && n.attrs.class) || '').split(/\s+/).includes(cls);
const lastModal = (L) => L.modals[L.modals.length - 1];
const rowOf = (ctx, aid) => findAllClass(ctx.provListEl, 'bw-prov').find((r) => r.attrs['data-account'] === aid);
const calls = (L, m) => L.rpcCalls.filter((c) => c.method === m).map((c) => c.args);

// A provider without a sign-in: its settings block is its import field.
function filesPlugin() {
	return F.plugin({ id: 'files', label: 'Files',
		summary: () => 'nothing imported yet',
		renderSettings() {
			this.fileEl = El('input', { type: 'file', class: 'files-file' });
			return { node: El('div', {}, [ this.fileEl ]) };
		},
		rowAction(api) {
			return { label: 'Import', handler: () => { api.openDetails(); this.fileEl.focus(); } };
		}
	});
}

// Two Acme accounts (Work signed in, Family not) and one of a provider
// without a sign-in. main is on Work: enabled, kill switch on, two
// locations, a pinned server and the double hop mode; media is on Family.
async function page(opts) {
	opts = opts || {};
	const uci = { burrow: Object.assign({
		acme1: { '.type': 'account', provider: 'acme', label: 'Work' },
		acme2: { '.type': 'account', provider: 'acme', label: 'Family' },
		files1: { '.type': 'account', provider: 'files', label: 'Files' },
		main: { '.type': 'instance', account: 'acme1', enabled: '1', killswitch: '1', hop_mode: 'double',
			locations: [ 'nl', 'de' ], fixed_server: 'NL#1', auto_routing: '1' },
		media: { '.type': 'instance', account: 'acme2', enabled: '0' },
		globals: { '.type': 'globals' }
	}, opts.uci || {}) };
	const sessions = Object.assign({
		acme1: { logged_in: true, expires_at: NOW + 20 * 86400 },
		acme2: { logged_in: false, action: 'login' },
		files1: { logged_in: false }
	}, opts.sessions || {});
	const L = loadView({ uci, plugins: Object.assign({ 'burrow.provider.acme': F.plugin(),
		'burrow.provider.files': filesPlugin() }, opts.plugins || {}), rpc: Object.assign({
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] },
			{ id: 'files', name: 'Files', contract_version: 2,
				capabilities: F.caps({ login: 'none', servers_need_login: false }), rpc: [] } ] },
		instances: () => ({ instances: [
			{ instance: 'main', provider: 'acme', account: uci.burrow.main.account, configured: true, enabled: true,
				state: 'connected', registration: { present: true, days_left: 30 } },
			{ instance: 'media', provider: 'acme', account: uci.burrow.media.account, configured: true,
				enabled: false, state: 'disabled' } ] }),
		status: (inst) => ({ instance: inst, provider: 'acme', account: uci.burrow[inst].account,
			configured: true, enabled: inst === 'main', state: 'connected',
			registration: { present: true, days_left: 30 } }),
		session_state: (aid) => sessions[aid] || { logged_in: false, action: 'login' },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1),
			F.row('de', 'DE', { standard: { count: 2, load: 30 } }, 0) ]),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' }
	}, opts.rpc || {}) });
	L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(L.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx.render(await ctx.load());
	ctx._notes = [];
	ctx.notice = function (t, kind) { this._notes.push({ kind, text: String(t) }); return {}; };
	ctx.dismiss = () => {};
	ctx.applied = [];
	ctx.applyAsync = (inst) => { ctx.applied.push(inst); return Promise.resolve({ state: 'success', gateway: 'X#1' }); };
	await tick();
	return { L, ctx, uci };
}

// ── 1. adding an account ──────────────────────────────────────────────────

test('Add account sits under the rows; its dialog suggests a label that is not taken', async () => {
	const { L, ctx } = await page();
	assert.ok(ctx.tabPanels.providers.contains(ctx.addAcctBtn));
	assert.equal(text(ctx.addAcctBtn), '+ Add account');
	await ctx.addAcctBtn.attrs.click(EV);
	const m = lastModal(L);
	assert.equal(m.title, 'Add account');
	const sel = findAllClass(m.children, 'cbi-input-select')[0];
	assert.deepEqual(sel.children.filter((o) => o && o.tag === 'option').map((o) => o.attrs.value),
		[ '', 'acme', 'files' ], 'the installed providers, by name');
	const input = byKey(m.children, 'add-acct-label');
	assert.equal(input.value, '', 'a label before a provider');
	sel.value = 'acme';
	fire(sel, 'change');
	assert.equal(input.value, 'Acme VPN');
	sel.value = 'files';
	fire(sel, 'change');
	assert.equal(input.value, 'Files 2', 'a taken label was suggested');
	input.value = 'Home';
	fire(input, 'input');
	sel.value = 'acme';
	fire(sel, 'change');
	assert.equal(input.value, 'Home', 'the suggestion overwrote what the user typed');
	assert.deepEqual(htmlAssignments(m.children), []);
});

test('with one provider installed it is chosen already; with none the dialog says what to install', async () => {
	const one = await page({ plugins: { 'burrow.provider.files': undefined } });
	delete one.ctx.providers.files;
	one.ctx.providerIds = [ 'acme' ];
	one.ctx.showAddAccountModal();
	const sel = findAllClass(lastModal(one.L).children, 'cbi-input-select')[0];
	assert.equal(sel.value, 'acme');
	assert.equal(byKey(lastModal(one.L).children, 'add-acct-label').value, 'Acme VPN',
		'the service\'s name is free: no account is labelled with it');
	one.ctx.acct('acme1').label = 'Acme VPN';
	one.ctx.showAddAccountModal();
	assert.equal(byKey(lastModal(one.L).children, 'add-acct-label').value, 'Acme VPN 2');
	one.ctx.providerIds = [];
	one.ctx.providers = {};
	one.ctx.showAddAccountModal();
	assert.match(text(lastModal(one.L).children), /No provider package is installed/);
	assert.equal(findAllClass(lastModal(one.L).children, 'cbi-input-select').length, 0);
});

test('a label is checked before it is sent: empty, too long, or another account\'s', async () => {
	const { L, ctx } = await page();
	ctx.showAddAccountModal();
	const m = lastModal(L);
	const sel = findAllClass(m.children, 'cbi-input-select')[0];
	const input = byKey(m.children, 'add-acct-label');
	const go = byKey(m.children, 'add-acct-go');
	const err = findAllClass(m.children, 'bw-err')[0];
	await go.attrs.click(EV);
	assert.match(text(err), /Choose the provider/);
	sel.value = 'acme';
	for (const [ v, want ] of [ [ '   ', /1 to 32 characters/ ], [ 'x'.repeat(33), /1 to 32 characters/ ],
		[ 'Family', /Another account already has exactly this name/ ], [ ' Work ', /exactly this name/ ] ]) {
		input.value = v;
		await go.attrs.click(EV);
		assert.match(text(err), want, JSON.stringify(v));
	}
	// Counted as a person counts: 32 Cyrillic letters are 32, not 64.
	input.value = 'Ж'.repeat(32);
	assert.equal(ctx.labelProblem(input.value), null);
	// Case is not folded: another alphabet's case is not this page's to guess.
	assert.equal(ctx.labelProblem('work'), null);
	assert.equal(calls(L, 'create_account').length, 0);
});

test('adding an account of a provider with a sign-in opens its row and its sign-in at once', async () => {
	const { L, ctx } = await page();
	let login = null;
	ctx.showLoginModal = (aid, step) => { login = [ aid, step ]; };
	ctx.showAddAccountModal();
	const m = lastModal(L);
	findAllClass(m.children, 'cbi-input-select')[0].value = 'acme';
	byKey(m.children, 'add-acct-label').value = '  Travel ';
	await byKey(m.children, 'add-acct-go').attrs.click(EV);
	assert.deepEqual(calls(L, 'create_account'), [ [ 'acme', 'Travel' ] ]);
	assert.equal(m.open, false);
	assert.ok(rowOf(ctx, 'acme3'), 'the new account has no row');
	assert.equal(text(findOneClass(rowOf(ctx, 'acme3'), 'bw-prov-name')), 'Travel');
	assert.ok(!has(findOneClass(rowOf(ctx, 'acme3'), 'bw-prov-detail'), 'hidden'), 'its row is not open');
	assert.deepEqual(login, [ 'acme3', '' ], 'the sign-in did not follow');
	assert.ok(calls(L, 'session_state').some((a) => a[0] === 'acme3'), 'the new account\'s session was not read');
	assert.ok(ctx._notes.some((n) => /Account Travel \(Acme VPN\) added/.test(n.text)));
});

test('adding an account of a provider without a sign-in opens its row on its own action', async () => {
	const { L, ctx } = await page();
	let login = null;
	ctx.showLoginModal = (aid) => { login = aid; };
	ctx.showAddAccountModal();
	const m = lastModal(L);
	findAllClass(m.children, 'cbi-input-select')[0].value = 'files';
	byKey(m.children, 'add-acct-label').value = 'Office';
	await byKey(m.children, 'add-acct-go').attrs.click(EV);
	assert.equal(login, null, 'a sign-in was opened for a provider without one');
	assert.equal(ctx.tab, 'providers');
	assert.equal(fakeDocument.activeElement, byKey(rowOf(ctx, 'files2'), 'row-action'),
		'the keyboard is not on the row\'s Import');
});

test('a refused add says why in the dialog and keeps it open', async () => {
	for (const [ res, want ] of [
		[ { ok: false, code: 'limit', error: 'at most 8 accounts can be added' }, /at most 8 accounts/ ],
		[ { ok: false, code: 'label_taken', error: 'another account already has exactly this name' }, /exactly this name/ ],
		[ 6, /refused the call \(status 6\)/ ],
		[ { ok: true, account: { id: 'not an id' } }, /no response/ ]
	]) {
		const { L, ctx } = await page({ rpc: { create_account: res } });
		ctx.showAddAccountModal();
		const m = lastModal(L);
		findAllClass(m.children, 'cbi-input-select')[0].value = 'acme';
		byKey(m.children, 'add-acct-label').value = 'Spare';
		await byKey(m.children, 'add-acct-go').attrs.click(EV);
		assert.equal(m.open, true);
		assert.match(text(findAllClass(m.children, 'bw-err')[0]), want);
		assert.equal(byKey(m.children, 'add-acct-go').disabled, false, 'Add stayed disabled after a refusal');
	}
});

// ── 2. rename and remove ──────────────────────────────────────────────────

test('Rename changes the label only, and every place that shows it follows', async () => {
	const { L, ctx, uci } = await page();
	ctx.setAccountOpen('acme1', true);
	await byKey(rowOf(ctx, 'acme1'), 'rename').attrs.click(EV);
	const m = lastModal(L);
	assert.equal(m.title, 'Rename Work (Acme VPN)');
	const input = byKey(m.children, 'rename-label');
	assert.equal(input.value, 'Work');
	input.value = 'Office';
	await byKey(m.children, 'rename-go').attrs.click(EV);
	assert.deepEqual(calls(L, 'rename_account'), [ [ 'acme1', 'Office' ] ]);
	assert.equal(uci.burrow.acme1.provider, 'acme');
	assert.equal(text(findOneClass(rowOf(ctx, 'acme1'), 'bw-prov-name')), 'Office');
	assert.equal(text(ctx.formHead), 'Settings of main (Office (Acme VPN))');
	assert.match(text(ctx.accountSel), /Office \(Acme VPN\)/);
});

test('Rename to the same label sends nothing; a taken one is refused before it is sent', async () => {
	const { L, ctx } = await page();
	ctx.showRenameAccountModal('acme1');
	let m = lastModal(L);
	await byKey(m.children, 'rename-go').attrs.click(EV);
	assert.equal(m.open, false);
	ctx.showRenameAccountModal('acme1');
	m = lastModal(L);
	byKey(m.children, 'rename-label').value = 'Family';
	await byKey(m.children, 'rename-go').attrs.click(EV);
	assert.match(text(findAllClass(m.children, 'bw-err')[0]), /exactly this name/);
	assert.equal(calls(L, 'rename_account').length, 0);
});

test('Remove of an account instances use names them, each a way to its form, and removes nothing', async () => {
	const { L, ctx } = await page();
	ctx.setAccountOpen('acme2', true);
	await byKey(rowOf(ctx, 'acme2'), 'remove').attrs.click(EV);
	const m = lastModal(L);
	assert.equal(m.title, 'Family (Acme VPN) is in use');
	assert.match(text(m.children), /media uses this account\. Give it another account in its settings, or delete it/);
	assert.equal(calls(L, 'delete_account').length, 0);
	const open = byKey(m.children, 'inuse:media');
	assert.equal(text(open), 'Open media');
	await open.attrs.click(EV);
	assert.equal(m.open, false);
	assert.equal(ctx.tab, 'instances');
	assert.equal(ctx.instance, 'media');
	assert.equal(fakeDocument.activeElement, ctx.formHead, 'the keyboard is not on the form it opened');
});

test('Remove asks first, then removes, and the row goes', async () => {
	const { L, ctx, uci } = await page();
	ctx.setAccountOpen('files1', true);
	await byKey(rowOf(ctx, 'files1'), 'remove').attrs.click(EV);
	const m = lastModal(L);
	assert.equal(m.title, 'Remove Files?');
	assert.match(text(m.children), /what was imported into it\. This cannot be undone/);
	assert.equal(calls(L, 'delete_account').length, 0, 'removed before confirming');
	await byKey(m.children, 'remove-confirm').attrs.click(EV);
	assert.deepEqual(calls(L, 'delete_account'), [ [ 'files1' ] ]);
	assert.equal(uci.burrow.files1, undefined);
	assert.equal(rowOf(ctx, 'files1'), undefined, 'the removed account still has a row');
	assert.equal(ctx.acct('files1'), null);
	assert.ok(ctx._notes.some((n) => /Files is removed/.test(n.text)));
});

test('a removal the core refuses as in use shows the instances it names', async () => {
	const { L, ctx } = await page({ rpc: { delete_account: { ok: false, code: 'in_use', stage: 2,
		error: 'in use', instances: [ 'spare' ] } } });
	await ctx.handleRemoveAccount('files1');
	assert.equal(lastModal(L).title, 'Files is in use');
	assert.ok(byKey(lastModal(L).children, 'inuse:spare'));
});

test('a removal that stopped leaves a held row that only offers to finish it', async () => {
	const held = { accounts: [
		{ id: 'acme1', label: 'Work', provider: 'acme', available: true, held: false, instances: [ 'main' ] },
		{ id: 'acme2', label: 'Family', provider: 'acme', available: true, held: false, instances: [ 'media' ] },
		{ id: 'files1', label: 'Files', provider: 'files', available: true, held: true, removal_stage: 4,
			instances: [] } ] };
	let answer = { ok: false, code: 'busy', stage: 4, error: 'the account\'s server list is still being refreshed; the removal is retried' };
	const { L, ctx } = await page({ rpc: { accounts: () => held, delete_account: () => answer } });
	const row = rowOf(ctx, 'files1');
	assert.equal(text(findOneClass(row, 'bw-prov-state')), 'removal did not finish');
	assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-act'), 'cbi-button').map(text), [ 'Retry removal' ]);
	assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-manage'), 'cbi-button'), [], 'Rename on an account being removed');
	assert.equal(ctx.accountUsable('files1'), false);
	assert.deepEqual(ctx.creatableAccounts().indexOf('files1'), -1);
	await byKey(row, 'retry-remove').attrs.click(EV);
	assert.deepEqual(calls(L, 'delete_account'), [ [ 'files1' ] ], 'a retry asks again, or did not run');
	assert.ok(ctx._notes.some((n) => n.kind === 'error' && /The removal of Files did not finish: .*retried/.test(n.text)));
	answer = { ok: true, notes: [] };
	held.accounts.pop();
	await byKey(rowOf(ctx, 'files1'), 'retry-remove').attrs.click(EV);
	assert.equal(rowOf(ctx, 'files1'), undefined);
});

test('a held account used by an instance is a line on the Instances tab', async () => {
	const { ctx } = await page({ rpc: { accounts: { accounts: [
		{ id: 'acme1', label: 'Work', provider: 'acme', available: true, held: true, instances: [ 'main' ] } ] } } });
	assert.equal(text(findOneClass(ctx.attnEl, 'bw-attn-text')), 'Work: removal did not finish. Used by main.');
});

test('an account whose package is gone offers Remove on its row, and Rename only in its detail', async () => {
	const { ctx } = await page({ rpc: { accounts: { accounts: [
		{ id: 'acme1', label: 'Work', provider: 'acme', available: true, held: false, instances: [ 'main' ] },
		{ id: 'nord1', label: 'Old', provider: 'nord', available: false, reason: 'no such provider is installed',
			held: false, instances: [] } ] } } });
	const row = rowOf(ctx, 'nord1');
	assert.equal(text(findOneClass(row, 'bw-prov-state')), 'provider not installed');
	assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-act'), 'cbi-button').map(text), [ 'Remove' ]);
	assert.deepEqual(findAllClass(findOneClass(row, 'bw-prov-manage'), 'cbi-button').map(text), [ 'Rename' ]);
	assert.match(text(findOneClass(row, 'bw-prov-detail')), /\(nord\) is not installed or cannot be loaded: no such provider is installed/);
});

// ── 3. moving an instance to another account ─────────────────────────────

function plan(over) {
	return Object.assign({ set: {}, unset: [], notes: [], needs: [] }, over || {});
}

test('choosing another account previews first: nothing changes, and the select stays', async () => {
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) =>
		(preview ? { ok: true, preview: true, plan: plan({ unset: [ 'fixed_server' ] }) } : { ok: true }) } });
	ctx.accountSel.value = 'acme2';
	await ctx.accountSel.attrs.change();
	assert.deepEqual(calls(L, 'set_instance_account'), [ [ 'main', 'acme2', {}, true ] ]);
	assert.equal(ctx.accountSel.value, 'acme1', 'the select showed a change not made yet');
	assert.equal(uci.burrow.main.account, 'acme1');
	const m = lastModal(L);
	assert.equal(m.title, 'Move main to Family (Acme VPN)?');
	assert.match(text(m.children), /main moves from Work \(Acme VPN\) to Family \(Acme VPN\)\./);
	await byKey(m.children, 'change-cancel').attrs.click(EV);
	assert.equal(calls(L, 'set_instance_account').length, 1, 'Cancel changed the account');
	assert.equal(uci.burrow.main.account, 'acme1');
});

test('the preview says what is kept, dropped and changed, in sentences, with the instance\'s own values', async () => {
	const { L, ctx } = await page({ rpc: { set_instance_account: { ok: true, preview: true, plan: plan({
		set: { locations: [ 'nl' ], vpn_dns: 'plain' },
		unset: [ 'fixed_server', 'acme_port' ] }) } } });
	ctx.status.registration = { present: true };
	await ctx.changeAccount('main', 'acme2');
	const t = text(lastModal(L).children);
	assert.match(t, /The pinned server NL#1 is dropped: a server belongs to one account's list\./);
	assert.match(t, /The locations keep Netherlands and drop Germany, which Family \(Acme VPN\) does not offer\./);
	assert.match(t, /The VPN DNS becomes the resolver Family \(Acme VPN\) offers\./);
	assert.match(t, /Its key is taken off the old account and registered with Family \(Acme VPN\) at the next connection\./);
	assert.match(t, /Until Family \(Acme VPN\) connects, the kill switch keeps this instance's networks offline\./);
	assert.match(t, /Family \(Acme VPN\): not signed in\. Settle that on the Providers tab/);
	assert.doesNotMatch(t, /own settings for/, 'within one provider its instance options stay');
	assert.deepEqual(htmlAssignments(lastModal(L).children), []);
});

test('a pinned entry server is dropped by a move, and the preview says so', async () => {
	const { L, ctx } = await page({ uci: { main: { '.type': 'instance', account: 'acme1', enabled: '1',
		hop_mode: 'double', locations: [ 'nl' ], entry_fixed_server: 'SE#4', auto_routing: '1' } },
		rpc: { set_instance_account: { ok: true, preview: true, plan: plan({ unset: [ 'entry_fixed_server' ] }) } } });
	await ctx.changeAccount('main', 'acme2');
	assert.match(text(lastModal(L).children), /The pinned entry server SE#4 is dropped: a server belongs to one account's list\./);
});

test('a move that leaves the entry nothing to enter by says the entry goes back to Automatic', async () => {
	const { L, ctx } = await page({ uci: { main: { '.type': 'instance', account: 'acme1', enabled: '1',
		hop_mode: 'double', locations: [ 'nl' ], entry_mode: 'server', entry_fixed_server: 'SE#4', auto_routing: '1' } },
		rpc: { set_instance_account: { ok: true, preview: true, plan: plan({ set: { entry_mode: 'auto' },
			unset: [ 'entry_fixed_server' ] }) } } });
	await ctx.changeAccount('main', 'acme2');
	assert.match(text(lastModal(L).children), /The entry goes back to Automatic\./);
});

test('dropped locations and entry locations each say what takes their place', async () => {
	const { L, ctx } = await page({ uci: { main: { '.type': 'instance', account: 'acme1', enabled: '1',
		hop_mode: 'double', locations: [ 'de' ], entry_locations: [ 'de' ], auto_routing: '1' } },
		rpc: { set_instance_account: { ok: true, preview: true, plan: plan({
			unset: [ 'locations', 'entry_locations' ] }) } } });
	await ctx.changeAccount('main', 'acme2');
	const t = text(lastModal(L).children);
	assert.match(t, /The locations \(Germany\) are dropped: .* Until you pick new ones, any of its servers may be used\./);
	assert.match(t, /The entry locations \(Germany\) are dropped: .* Until you pick new ones, the entry is chosen automatically, near this router\./);
});

test('what needs a yes is said apart, and Change account sends exactly those answers', async () => {
	const needs = [ { what: 'hop_mode', current: 'double', proposed: 'standard' },
		{ what: 'require_ipv6', current: true, proposed: false },
		{ what: 'vpn_dns', current: 'plain', proposed: 'off' } ];
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => (preview
		? { ok: false, code: 'confirm', stage: 0, needs, plan: plan({ needs }) }
		: (uci.burrow.main.account = aid, { ok: true, notes: [] })) } });
	await ctx.changeAccount('main', 'files1');
	const m = lastModal(L);
	const warn = findOneClass(m.children, 'bw-plan-confirm');
	assert.ok(has(warn, 'alert-message'), 'the confirmations are not the theme\'s warning');
	assert.match(text(warn), /Files does not offer the connection type Double\. It becomes Standard\./);
	assert.match(text(warn), /Files cannot carry IPv6 in this connection type, so servers with IPv6 are no longer required\./);
	assert.match(text(warn), /Files offers no VPN DNS, so it is turned off/);
	await byKey(m.children, 'change-go').attrs.click(EV);
	await tick();
	assert.deepEqual(calls(L, 'set_instance_account')[1],
		[ 'main', 'files1', { hop_mode: 'standard', require_ipv6: false, vpn_dns: 'off' }, false ]);
	assert.equal(uci.burrow.main.account, 'files1');
});

test('a done change rebuilds the form from what the core wrote, and an enabled instance reconnects', async () => {
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => {
		if (preview)
			return { ok: true, preview: true, plan: plan({ unset: [ 'fixed_server' ] }) };
		uci.burrow.main.account = aid;
		delete uci.burrow.main.fixed_server;
		return { ok: true, notes: [] };
	} } });
	ctx.markDirty();
	await ctx.changeAccount('main', 'acme2');
	assert.match(text(lastModal(L).children), /Your unsaved changes in this form are discarded\./);
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.equal(ctx.accountSel.value, 'acme2');
	assert.equal(ctx._serverChosen, '', 'the form still shows the dropped pin');
	assert.equal(ctx._dirty, false);
	assert.deepEqual(ctx.applied, [ 'main' ], 'an enabled instance was not reconnected on its new account');
	assert.ok(ctx._notes.some((n) => /main now uses Family \(Acme VPN\)\. Connecting…/.test(n.text)));
	assert.ok(calls(L, 'locations').some((a) => a[0] === 'acme2'), 'the form kept the old account\'s locations');
});

test('a disabled instance moves without connecting', async () => {
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => (preview
		? { ok: true, preview: true, plan: plan() } : (uci.burrow.media.account = aid, { ok: true })) } });
	await ctx.selectInstance('media');
	await ctx.changeAccount('media', 'acme1');
	const m = lastModal(L);
	assert.doesNotMatch(text(m.children), /Until .* connects/, 'a disabled instance has nothing to keep offline');
	await byKey(m.children, 'change-go').attrs.click(EV);
	await tick();
	assert.equal(uci.burrow.media.account, 'acme1');
	assert.deepEqual(ctx.applied, []);
	assert.ok(ctx._notes.some((n) => n.text === 'media now uses Work (Acme VPN).'));
});

test('a change that stops part of the way says so, and the state card finishes it', async () => {
	let n = 0;
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => {
		if (preview)
			return { ok: true, preview: true, plan: plan() };
		if (n++ === 0) {
			uci.burrow.main.account_pending = aid;
			return { ok: false, stage: 3, code: 'state', error: 'the old registration could not be forgotten; the change is retried' };
		}
		uci.burrow.main.account = aid;
		delete uci.burrow.main.account_pending;
		return { ok: true };
	}, status: (inst) => ({ instance: inst, provider: 'acme', account: uci.burrow[inst].account,
		account_pending: uci.burrow[inst].account_pending, configured: true, enabled: true, state: 'disconnected',
		action_required: uci.burrow[inst].account_pending ? 'account_change' : null }) } });
	await ctx.changeAccount('main', 'acme2');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.ok(ctx._notes.some((n) => n.kind === 'error' &&
		/The change of account did not finish: the old registration could not be forgotten/.test(n.text)));
	assert.deepEqual(ctx.applied, [], 'an unfinished change was applied');
	assert.match(text(ctx.stateEl), /The change to Family \(Acme VPN\) did not finish\./);
	const finish = byKey(ctx.stateEl, 'finish-change');
	assert.equal(text(finish), 'Finish');
	await finish.attrs.click(EV);
	assert.deepEqual(calls(L, 'set_instance_account').slice(-1)[0], [ 'main', 'acme2', {}, true ],
		'Finish does not go to the account the change was for');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.equal(uci.burrow.main.account, 'acme2');
	assert.doesNotMatch(text(ctx.stateEl), /did not finish/);
});

test('a plan that changed between the preview and the change is shown again, not confirmed blindly', async () => {
	let n = 0;
	const needs = [ { what: 'vpn_dns', current: 'plain', proposed: 'off' } ];
	const { L, ctx } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => {
		if (preview)
			return { ok: true, preview: true, plan: plan() };
		return n++ === 0 ? { ok: false, code: 'confirm', stage: 0, needs, plan: plan({ needs }) } : { ok: true };
	} } });
	await ctx.changeAccount('main', 'acme2');
	const first = lastModal(L);
	await byKey(first.children, 'change-go').attrs.click(EV);
	await tick();
	const again = lastModal(L);
	assert.notEqual(again, first);
	assert.match(text(again.children), /offers no VPN DNS/);
	assert.equal(calls(L, 'set_instance_account').length, 2, 'the new plan was confirmed without the user');
});

test('the same account, or a refused preview, opens nothing', async () => {
	const { L, ctx } = await page({ rpc: { set_instance_account: (inst, aid) => (aid === 'acme1'
		? { ok: true, unchanged: true } : { ok: false, code: 'account_removed', error: 'no such account' }) } });
	const before = L.modals.length;
	await ctx.changeAccount('main', 'acme1');
	await ctx.changeAccount('main', 'files1');
	assert.equal(L.modals.length, before);
	assert.ok(ctx._notes.some((n) => /The change of account was not started: no such account/.test(n.text)));
});

// ── 4. the state card, and answers for accounts no longer listed ──────────

for (const [ action, extra, want ] of [
	[ 'set_account', {}, /This instance has no account\. Choose one below and save\./ ],
	[ 'account_unavailable', { session: { error: 'no such provider is installed' } },
		/This instance's account cannot be used: no such provider is installed\./ ]
]) {
	test(`the state card says ${action} in words`, async () => {
		const { ctx } = await page();
		ctx.status = Object.assign({ instance: 'main', account: 'acme1', configured: false, action_required: action }, extra);
		ctx.updateStatusBand();
		assert.match(text(ctx.stateEl), want);
	});
}

test('a session or plan answer for an account removed meanwhile lands nowhere', async () => {
	let release;
	const { ctx } = await page({ rpc: { account: () => new Promise((r) => { release = r; }) } });
	const plan_ = ctx.loadAccount('acme1');
	ctx.setAccounts(ctx.accountRecords({ accounts: [ { id: 'acme2', label: 'Family', provider: 'acme' } ] }));
	release({ ok: true, account: { plan: 'Plus' } });
	await plan_;
	assert.equal((ctx._acctInfo || {}).acme1, undefined, 'a removed account\'s plan was kept');
	ctx.setSession('acme1', { logged_in: true });
	assert.equal(ctx.acct('acme1'), null);
	assert.equal(ctx._provRows.acme1, undefined, 'a removed account kept its row');
});

test('the poll picks up an account added elsewhere, with its session', async () => {
	const { ctx, uci } = await page();
	uci.burrow.acme3 = { '.type': 'account', provider: 'acme', label: 'Travel' };
	await ctx.refreshStatus();
	assert.ok(rowOf(ctx, 'acme3'));
	assert.equal(ctx.acct('acme3').session.logged_in, false);
	assert.equal(text(findOneClass(rowOf(ctx, 'acme3'), 'bw-prov-state')), 'not signed in');
});

test('an accounts answer that is not one keeps the accounts as they are', async () => {
	const { ctx } = await page({ rpc: { accounts: () => null } });
	const before = ctx.accountOrder();
	await ctx.refreshStatus();
	assert.deepEqual(ctx.accountOrder(), before);
	assert.deepEqual(ctx.accountRecords({ accounts: [ { id: 'BAD' }, { id: 'acme1' }, { id: 'acme1' }, null ] })
		.map((a) => a.id), [ 'acme1' ], 'an id the core never gives out, or a duplicate, was kept');
});

// ── 5. two accounts of one provider ───────────────────────────────────────

test('each account of one provider has its own settings, saved to its own section', async () => {
	const caps = F.caps();
	const settings = F.plugin({
		renderSettings(api) {
			const input = El('input', { type: 'text', class: 'acme-region' });
			input.value = api.get('region') || '';
			this.input = input;
			return { node: El('div', {}, [ input ]), collect: () => api.set('region', input.value),
				reset: () => { input.value = api.get('region') || ''; } };
		}
	});
	const { L, ctx, uci } = await page({ plugins: { 'burrow.provider.acme': settings },
		uci: { acme1: { '.type': 'account', provider: 'acme', label: 'Work', acme_region: 'north' } } });
	void caps;
	const work = ctx.accountPlugin('acme1');
	const family = ctx.accountPlugin('acme2');
	assert.equal(work.input.value, 'north');
	assert.equal(family.input.value, '', 'one account\'s option showed in the other\'s block');
	family.input.value = 'south';
	ctx.markProviderDirty('acme2', 'region');
	assert.ok(ctx._provRows.acme1.saveEl.classList.contains('hidden'), 'the other account\'s row offered Save');
	await ctx.saveProviderSettings('acme2');
	assert.deepEqual(calls(L, 'set_provider_options'), [ [ 'acme2', { region: 'south' } ] ]);
	assert.equal(uci.burrow.acme2.acme_region, 'south');
	assert.equal(uci.burrow.acme1.acme_region, 'north');
	assert.equal(text(findOneClass(ctx._provRows.acme2.saveEl, 'cbi-button-save')), 'Save settings of Family');
});

test('the account choice names the account and its state, not who is signed in to it', async () => {
	const { ctx } = await page({ sessions: { acme1: { logged_in: true, account: 'me@example.org' } } });
	const opt = ctx.accountSel.children.find((o) => o.attrs.value === 'acme1');
	assert.equal(text(opt), 'Work (Acme VPN), signed in');
	assert.equal(text(findOneClass(rowOf(ctx, 'acme1'), 'bw-prov-state')), 'me@example.org, signed in',
		'the row stopped saying who is signed in');
});

test('a plugin\'s calls go to the account its row is for', async () => {
	const { L, ctx } = await page();
	const api = ctx.accountApi('acme2');
	await api.rpc('ping', {});
	await api.rpcWrite('poke');
	await api.devices();
	await api.removeDevice('d1');
	await api.refreshSession();
	assert.deepEqual(calls(L, 'provider_rpc'), [ [ 'acme2', 'ping', {} ] ]);
	assert.deepEqual(calls(L, 'provider_rpc_write'), [ [ 'acme2', 'poke', {} ] ]);
	assert.deepEqual(calls(L, 'devices'), [ [ 'acme2' ] ]);
	assert.deepEqual(calls(L, 'remove_device'), [ [ 'acme2', 'd1' ] ]);
	assert.deepEqual(calls(L, 'refresh_session'), [ [ 'acme2' ] ]);
	assert.deepEqual(ctx.instanceApi('acme1').account, { id: 'acme1', label: 'Work' });
});

test('a move the core refuses before it starts (a device limit) says nothing changed', async () => {
	const { L, ctx, uci } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => (preview
		? { ok: true, preview: true, plan: plan() }
		: { ok: false, code: 'device_limit', stage: 0, error: 'Family allows 1 device(s) and 1 instance(s) already use them' }) } });
	await ctx.changeAccount('main', 'acme2');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.ok(ctx._notes.some((n) => n.kind === 'error' &&
		/^The account of main was not changed: Family allows 1 device/.test(n.text)));
	assert.ok(!ctx._notes.some((n) => /did not finish/.test(n.text)));
	assert.equal(uci.burrow.main.account, 'acme1');
	assert.equal(ctx.accountSel.value, 'acme1');
	assert.deepEqual(ctx.applied, []);
});

test('a device limit on the preview is said, and nothing opens', async () => {
	const { L, ctx } = await page({ rpc: { set_instance_account: { ok: false, code: 'device_limit', stage: 0,
		error: 'Family allows 1 device(s)' } } });
	const before = L.modals.length;
	await ctx.changeAccount('main', 'acme2');
	assert.equal(L.modals.length, before);
	assert.ok(ctx._notes.some((n) => /was not started: Family allows 1 device/.test(n.text)));
});

test('the move preview says how many of the target\'s devices are in use', async () => {
	const { L, ctx } = await page({ rpc: { set_instance_account: { ok: true, preview: true,
		plan: plan({ devices: { used: 4, max: 5, source: 'provider' } }) } } });
	await ctx.changeAccount('main', 'acme2');
	const lines = findAllClass(lastModal(L).children, 'bw-move-devices').map(text);
	assert.deepEqual(lines, [ 'Family (Acme VPN): 4 of 5 devices in use.' ]);
});

test('a full target, refused at the preview or at the move, leads to its devices', async () => {
	for (const atPreview of [ true, false ]) {
		const full = { ok: false, code: 'device_limit', stage: 0,
			error: '5 of 5 devices are in use on this Acme VPN account; remove a device or an instance first' };
		const { L, ctx } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) =>
			((preview && !atPreview) ? { ok: true, preview: true, plan: plan() } : full) } });
		const raw = [];
		ctx.notice = function (t, kind) { raw.push({ kind, t }); return {}; };
		let opened = null;
		ctx.openAccount = (aid) => { opened = aid; };
		await ctx.changeAccount('main', 'acme2');
		if (!atPreview) {
			await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
			await tick();
		}
		const n = raw.find((x) => x.kind === 'error');
		assert.ok(n && Array.isArray(n.t), 'the refusal came without a way to the devices');
		assert.match(String(n.t[0]), /5 of 5 devices are in use/);
		const lead = n.t.find((x) => x && x.attrs && x.attrs['data-bw-focus'] === 'devices-lead');
		assert.ok(lead);
		lead.attrs.click({ preventDefault() {} });
		assert.equal(opened, 'acme2');
	}
});

// ── names for assistive technology ────────────────────────────────────────

test('every field of the account dialogs is named by its label, and the account select by its row', async () => {
	const { L, ctx } = await page();
	const named = (body, id) => {
		const labels = [];
		const walk = (n) => {
			if (!n || typeof n !== 'object')
				return;
			if (Array.isArray(n))
				return n.forEach(walk);
			if (n.tag === 'label' && n.attrs && n.attrs.for === id)
				labels.push(n);
			walk(n.children);
		};
		walk(body);
		return labels.length === 1 ? text(labels[0]) : null;
	};
	ctx.showAddAccountModal();
	let body = lastModal(L).children;
	assert.equal(named(body, 'bw-add-acct-provider'), 'Provider');
	assert.equal(named(body, 'bw-add-acct-label'), 'Name');
	assert.equal(byKey(body, 'add-acct-label').attrs['aria-describedby'], 'bw-add-acct-hint');
	ctx.showRenameAccountModal('acme1');
	assert.equal(named(lastModal(L).children, 'bw-rename-label'), 'Name');
	ctx.showAddInstanceModal();
	body = lastModal(L).children;
	assert.equal(named(body, 'bw-add-inst-name'), 'Name');
	assert.equal(named(body, 'bw-add-inst-account'), 'Account');
	assert.equal(ctx.accountSel.attrs.id, 'bw-form-account');
	assert.equal(named(ctx.formNode, 'bw-form-account'), 'Account');
});

test('focus on Rename survives the poll repainting its row', async () => {
	const { ctx } = await page();
	ctx.showTab('providers');
	ctx.setAccountOpen('acme1', true);
	const before = byKey(rowOf(ctx, 'acme1'), 'rename');
	before.focus();
	assert.equal(fakeDocument.activeElement, before, 'precondition: Rename takes the focus');
	await ctx.refreshStatus();
	const after = byKey(rowOf(ctx, 'acme1'), 'rename');
	assert.notEqual(after, before, 'the repaint really does rebuild the row');
	assert.equal(fakeDocument.activeElement, after);
});

// ── 6. the accounts as they change under the page ─────────────────────────

test('the first account added becomes the choice of the form that had none', async () => {
	const accounts = [];
	const { L, ctx, uci } = await page({ uci: { acme1: undefined, acme2: undefined, files1: undefined,
		main: { '.type': 'instance', account: '', enabled: '0' }, media: { '.type': 'instance', account: '' } },
	rpc: {
		accounts: () => ({ accounts: structuredClone(accounts) }),
		instances: { instances: [ { instance: 'main', account: '', configured: false, enabled: false,
			state: 'not_configured' } ] },
		status: { instance: 'main', account: '', configured: false, enabled: false, state: 'not_configured' },
		create_account: (provider, label) => {
			const a = { id: 'files2', provider, label, available: true, held: false, instances: [] };
			accounts.push(a);
			return { ok: true, account: a };
		}
	} });
	void uci;
	assert.equal(ctx.accountSel, null);
	assert.match(text(ctx.formNode), /Add a provider account first/);
	ctx.showAddAccountModal();
	const m = lastModal(L);
	findAllClass(m.children, 'cbi-input-select')[0].value = 'files';
	byKey(m.children, 'add-acct-label').value = 'First';
	await byKey(m.children, 'add-acct-go').attrs.click(EV);
	await tick();
	assert.ok(ctx.accountSel, 'main still has no account choice after the first account was added');
	assert.equal(ctx.accountSel.value, 'files2');
	assert.equal(ctx.accountId(), 'files2', 'the choice the select shows is not the form\'s');
	assert.doesNotMatch(text(ctx.formNode), /Add a provider account first/);
	assert.ok(calls(L, 'locations').some((a) => a[0] === 'files2'), 'the new account\'s locations were not loaded');
	assert.equal(ctx.saveProblem() === 'Choose the account of this instance first.', false);
});

test('with two accounts to choose from, an added one is offered but not chosen for the user', async () => {
	const { ctx } = await page({ uci: { main: { '.type': 'instance', account: '', enabled: '0' } },
		rpc: { status: { instance: 'main', account: '', configured: false, enabled: false } } });
	await ctx.selectInstance('media');
	await ctx.selectInstance('main');
	assert.equal(ctx.formAccount, '');
	const before = ctx.formNode.children;
	await ctx.reloadAccounts();
	assert.equal(ctx.formNode.children, before, 'the form was rebuilt with nothing to change');
	assert.equal(ctx.accountSel.value, '');
});

test('a picked account that stops being usable is no longer the form\'s choice', async () => {
	let held = false;
	const { ctx } = await page({ uci: { main: { '.type': 'instance', account: '', enabled: '0' } },
		rpc: { status: { instance: 'main', account: '', configured: false, enabled: false },
			accounts: () => ({ accounts: [
				{ id: 'acme1', provider: 'acme', label: 'Work', available: true },
				{ id: 'acme2', provider: 'acme', label: 'Family', available: true, held } ] }) } });
	await ctx.onAccountChoice('acme2');
	assert.equal(ctx.accountId(), 'acme2');
	held = true;
	await ctx.refreshStatus();
	await tick();
	assert.equal(ctx.formAccount, 'acme1', 'the form kept an account being removed, or did not take the only one left');
	assert.equal(ctx.accountSel.value, 'acme1');
});

test('the poll refreshes the account choice: states, held accounts, accounts added elsewhere', async () => {
	let held = false, signed = false, third = false;
	const { ctx } = await page({ rpc: {
		accounts: () => ({ accounts: [ { id: 'acme1', provider: 'acme', label: 'Work', available: true },
			{ id: 'acme2', provider: 'acme', label: 'Family', available: true, held } ]
			.concat(third ? [ { id: 'acme3', provider: 'acme', label: 'Travel', available: true } ] : []) }),
		session_state: (aid) => ({ logged_in: aid === 'acme1' || signed, action: 'login' })
	} });
	ctx.showTab('instances');
	ctx.accountSel.focus();
	assert.equal(fakeDocument.activeElement, ctx.accountSel, 'precondition: the choice takes the keyboard');
	signed = true;
	await ctx.refreshStatus();
	assert.match(text(ctx.accountSel), /Family \(Acme VPN\), signed in/);
	assert.equal(fakeDocument.activeElement, ctx.accountSel, 'the refill took the keyboard away');
	assert.equal(ctx.accountSel.value, 'acme1');
	held = true;
	third = true;
	await ctx.refreshStatus();
	await ctx.refreshStatus();
	const offered = ctx.accountSel.children.map((o) => o.attrs.value);
	assert.ok(!offered.includes('acme2'), 'an account being removed is still offered');
	assert.ok(offered.includes('acme3'), 'an account added elsewhere is not offered');
});

test('the poll leaves an unchanged choice alone', async () => {
	const { ctx } = await page();
	const kids = ctx.accountSel.children;
	await ctx.refreshStatus();
	assert.equal(ctx.accountSel.children, kids, 'the options were rebuilt with nothing new to say');
});

test('an accounts list asked for before a removal cannot bring the account back', async () => {
	let delay = false, release;
	let accounts = [ { id: 'acme1', provider: 'acme', label: 'Work', available: true },
		{ id: 'files1', provider: 'files', label: 'Files', available: true } ];
	const { ctx } = await page({ rpc: {
		accounts: () => {
			const snapshot = structuredClone(accounts);
			if (delay) {
				delay = false;
				return new Promise((r) => { release = () => r({ accounts: snapshot }); });
			}
			return { accounts: snapshot };
		},
		delete_account: () => { accounts = accounts.filter((a) => a.id !== 'files1'); return { ok: true }; }
	} });
	delay = true;
	const poll = ctx.refreshStatus();
	await ctx.handleRemoveAccount('files1');
	assert.equal(ctx.acct('files1'), null);
	release();
	await poll;
	assert.equal(ctx.acct('files1'), null, 'the older list brought the removed account back');
	assert.equal(rowOf(ctx, 'files1'), undefined);
	assert.equal((ctx._plugins || {}).files1, undefined);
});

test('a list asked for while an account was being added is not the one kept', async () => {
	let delay = false, release;
	const accounts = [ { id: 'acme1', provider: 'acme', label: 'Work', available: true } ];
	const { L, ctx } = await page({ rpc: {
		accounts: () => {
			const snapshot = structuredClone(accounts);
			if (delay) {
				delay = false;
				return new Promise((r) => { release = () => r({ accounts: snapshot }); });
			}
			return { accounts: snapshot };
		},
		create_account: (provider, label) => {
			accounts.push({ id: 'acme3', provider, label, available: true });
			return { ok: true, account: { id: 'acme3', provider, label } };
		}
	} });
	ctx.showLoginModal = () => {};
	ctx.showAddAccountModal();
	const m = lastModal(L);
	findAllClass(m.children, 'cbi-input-select')[0].value = 'acme';
	byKey(m.children, 'add-acct-label').value = 'Travel';
	delay = true;
	const poll = ctx.refreshStatus();
	await byKey(m.children, 'add-acct-go').attrs.click(EV);
	release();
	await poll;
	assert.ok(ctx.acct('acme3'), 'a list from before the add took the new account away');
});

for (const [ what, list ] of [
	[ 'being removed', { id: 'files1', provider: 'files', label: 'Files', available: true, held: true } ],
	[ 'without its provider', { id: 'files1', provider: 'files', label: 'Files', available: false,
		reason: 'no such provider is installed' } ]
]) {
	test(`an account ${what} hides its settings and their Save`, async () => {
		let now = { id: 'files1', provider: 'files', label: 'Files', available: true };
		const { L, ctx } = await page({ rpc: { accounts: () => ({ accounts: [
			{ id: 'acme1', provider: 'acme', label: 'Work', available: true }, now ] }) } });
		ctx.setAccountOpen('files1', true);
		ctx.markProviderDirty('files1');
		const r = ctx._provRows.files1;
		assert.ok(!r.settingsEl.classList.contains('hidden'));
		assert.ok(!r.saveEl.classList.contains('hidden'));
		now = list;
		await ctx.refreshStatus();
		assert.ok(r.settingsEl.classList.contains('hidden'), 'the settings stay offered');
		assert.ok(r.saveEl.classList.contains('hidden'), 'Save stays offered');
		ctx._provDraft = {};
		const block = ctx._settings.files1;
		block.collect = () => ctx.accountApi('files1').set('region', 'x');
		await ctx.saveProviderSettings('files1');
		assert.equal(calls(L, 'set_provider_options').length, 0, 'a Save reached the router for an unusable account');
	});
}

test('a failed removal hides the settings of the now held account', async () => {
	let held = false;
	const { ctx } = await page({ rpc: {
		accounts: () => ({ accounts: [ { id: 'acme1', provider: 'acme', label: 'Work', available: true },
			{ id: 'files1', provider: 'files', label: 'Files', available: true, held } ] }),
		delete_account: () => { held = true; return { ok: false, code: 'state', stage: 4, error: 'retry removal' }; }
	} });
	ctx.setAccountOpen('files1', true);
	await ctx.handleRemoveAccount('files1');
	assert.ok(ctx.acct('files1').held);
	assert.ok(ctx._provRows.files1.settingsEl.classList.contains('hidden'), 'a held account offers its import');
});

test('a move that leaves the old device behind says so', async () => {
	const { ctx, uci, L } = await page({ rpc: { set_instance_account: (inst, aid, confirm, preview) => {
		if (preview)
			return { ok: true, preview: true, plan: plan({ unset: [ 'fixed_server' ],
				notes: [ 'the pinned server was dropped: a server id belongs to one account\'s list' ] }) };
		uci.burrow.main.account = aid;
		return { ok: true, notes: [ 'the pinned server was dropped: a server id belongs to one account\'s list',
			'the device could not be removed from the old account: request failed' ] };
	} } });
	await ctx.changeAccount('main', 'acme2');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	const warn = ctx._notes.filter((n) => n.kind === 'warning');
	assert.equal(warn.length, 1, JSON.stringify(ctx._notes));
	assert.equal(warn[0].text, 'main now uses Family (Acme VPN), but: the device could not be removed from the old account: request failed.');
});

test('a removal that could not end the session at the service says so', async () => {
	const { ctx } = await page({ rpc: { delete_account: { ok: true,
		notes: [ 'signing out at the service failed: timeout' ] } } });
	await ctx.handleRemoveAccount('files1');
	assert.ok(ctx._notes.some((n) => n.kind === 'warning' &&
		n.text === 'Files is removed, but: signing out at the service failed: timeout.'));
});

test('a long label wraps inside its row on a phone instead of widening the page', () => {
	const { src } = loadView();
	assert.match(src, /\.bw-prov-exp\{[^}]*flex-wrap:wrap[^}]*flex:0 1 auto;min-width:0;[^}]*max-width:100%;white-space:normal/);
	assert.match(src, /\.bw-prov-name,\.bw-prov-svc\{min-width:0;overflow-wrap:anywhere\}/);
	assert.doesNotMatch(src, /\.bw-prov-exp\{[^}]*flex:none/, 'the expander may not keep its full width');
});

test('a list asked for while the removal was still running is not kept either', async () => {
	let finish;
	let accounts = [ { id: 'acme1', provider: 'acme', label: 'Work', available: true },
		{ id: 'files1', provider: 'files', label: 'Files', available: true } ];
	let delay = false, release;
	const { ctx } = await page({ rpc: {
		accounts: () => {
			const snapshot = structuredClone(accounts);
			if (delay) {
				delay = false;
				return new Promise((r) => { release = () => r({ accounts: snapshot }); });
			}
			return { accounts: snapshot };
		},
		delete_account: () => new Promise((r) => { finish = () => {
			accounts = accounts.filter((a) => a.id !== 'files1');
			r({ ok: true });
		}; })
	} });
	const removing = ctx.handleRemoveAccount('files1');
	delay = true;
	const poll = ctx.refreshStatus();        // asked while the removal runs
	finish();
	await removing;
	release();
	await poll;
	assert.equal(ctx.acct('files1'), null, 'a list from the middle of the removal brought the account back');
});

test('of two lists, the one asked for last is kept, whichever answers last', async () => {
	const pending = [];
	let hold = false;
	const { ctx } = await page({ rpc: { accounts: () => (hold ? new Promise((r) => pending.push(r))
		: { accounts: [ { id: 'acme1', provider: 'acme', label: 'Work', available: true } ] }) } });
	hold = true;
	const first = ctx.refreshStatus();
	const second = ctx.refreshStatus();
	pending[1]({ accounts: [ { id: 'acme1', provider: 'acme', label: 'Newer', available: true } ] });
	await second;
	pending[0]({ accounts: [ { id: 'acme1', provider: 'acme', label: 'Older', available: true } ] });
	await first;
	assert.equal(ctx.accountLabel('acme1'), 'Newer');
});

test('a list asked for before a rename cannot put the old name back while the reload is on its way', async () => {
	let label = 'Work';
	const held = [];
	let hold = false;
	const { L, ctx } = await page({ rpc: {
		accounts: () => {
			const snapshot = { accounts: [ { id: 'acme1', provider: 'acme', label, available: true },
				{ id: 'acme2', provider: 'acme', label: 'Family', available: true } ] };
			return hold ? new Promise((r) => held.push(() => r(snapshot))) : snapshot;
		},
		rename_account: (aid, l) => { label = l; return { ok: true, account: { id: aid, label: l } }; }
	} });
	hold = true;
	const poll = ctx.refreshStatus();                 // asked with the old name
	ctx.showRenameAccountModal('acme1');
	const m = lastModal(L);
	byKey(m.children, 'rename-label').value = 'Office';
	const renaming = byKey(m.children, 'rename-go').attrs.click(EV);
	await tick();
	assert.equal(ctx.accountLabel('acme1'), 'Office');
	held[0]();                                        // the old list arrives first
	await poll;
	assert.equal(ctx.accountLabel('acme1'), 'Office', 'a list from before the rename put the old name back');
	held[1]();
	await renaming;
	assert.equal(ctx.accountLabel('acme1'), 'Office');
});

// ── the device count after a registration came or went ───────────────────
// The plan line of an account (devices used of the plan's) is a live call,
// asked again for the account whose registration changed and for it alone,
// the way a sign-in does: a connect or a key renewal registers, a delete or
// a device removed releases, a move does both on the two accounts.

async function counted(rpc, uci) {
	const used = { acme1: 1, acme2: 1 };
	const r = await page({
		uci,
		sessions: { acme2: { logged_in: true } },
		rpc: Object.assign({
			account: (aid) => ({ ok: true, account: { plan: 'Plus', devices_max: 5, devices_used: used[aid] } }),
			key_renew: { ok: true },
			delete_instance: { ok: true }
		}, rpc || {})
	});
	await r.ctx.loadAccount('acme1');
	await r.ctx.loadAccount('acme2');
	r.used = used;
	r.asked = () => calls(r.L, 'account').map((a) => a[0]);
	return r;
}
const fact = (ctx, aid) => ctx.accountFact(aid) || '';

test('a connect asks the instance\'s account again, and only it', async () => {
	const r = await counted();
	assert.match(fact(r.ctx, 'acme1'), /Plus, up to 5 devices/);
	const before = r.asked().length;
	r.used.acme1 = 2;
	await r.ctx.handleConnect();
	assert.deepEqual(r.asked().slice(before), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 2);
	assert.equal(r.ctx._acctInfo.acme2.devices_used, 1);
});

test('the account asked after a connect is the instance\'s, even when the form moved on meanwhile', async () => {
	const r = await counted();
	const before = r.asked().length;
	r.used.acme1 = 3;
	r.ctx.applyAsync = () => { r.ctx.instance = 'media'; return Promise.resolve({ state: 'success', gateway: 'X#1' }); };
	await r.ctx.handleConnect();
	assert.deepEqual(r.asked().slice(before), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 3);
});

test('a key renewal asks the instance\'s account again', async () => {
	const r = await counted();
	const before = r.asked().length;
	r.used.acme1 = 2;
	await r.ctx.handleRenewKey();
	assert.deepEqual(r.asked().slice(before), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 2);
});

test('a move asks both accounts again: the one left and the one joined', async () => {
	const r = await counted();
	const before = r.asked().length;
	r.used.acme1 = 0;
	r.used.acme2 = 2;
	await r.ctx.doAccountChange('main', 'acme2', {}, []);
	assert.deepEqual(r.asked().slice(before).sort(), [ 'acme1', 'acme2' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 0);
	assert.equal(r.ctx._acctInfo.acme2.devices_used, 2);
	assert.match(text(rowOf(r.ctx, 'acme2')), /Plus/);
});

test('deleting an instance asks the account it used again', async () => {
	const r = await counted();
	const before = r.asked().length;
	r.used.acme2 = 0;
	await r.ctx.deleteInstance('media');
	assert.deepEqual(r.asked().slice(before), [ 'acme2' ]);
	assert.equal(r.ctx._acctInfo.acme2.devices_used, 0);
});

test('a device removed through the plugin asks that account again', async () => {
	const r = await counted();
	const before = r.asked().length;
	r.used.acme2 = 0;
	await r.ctx.accountApi('acme2').removeDevice('d1');
	await tick();
	assert.deepEqual(r.asked().slice(before), [ 'acme2' ]);
	assert.equal(r.ctx._acctInfo.acme2.devices_used, 0);
});

test('a move the core answers with a new plan to confirm changed nothing, and asks no account again', async () => {
	const r = await counted({ set_instance_account: () => ({ code: 'confirm', needs: [], plan: plan() }) });
	let shown = 0;
	r.ctx.showAccountChangeModal = () => { shown++; return Promise.resolve(null); };
	const before = r.asked().length;
	await r.ctx.doAccountChange('main', 'acme2', {}, []);
	assert.equal(shown, 1, 'the new plan was not shown');
	assert.deepEqual(r.asked().slice(before), []);
	assert.equal(r.L.uciData.burrow.main.account, 'acme1');
});

test('the same account named twice is asked once', async () => {
	const r = await counted();
	const before = r.asked().length;
	await r.ctx.registrationChanged([ 'acme1', 'acme1', 'acme2', 'acme2', '', 'gone1' ]);
	assert.deepEqual(r.asked().slice(before).sort(), [ 'acme1', 'acme2' ]);
});

// Save and reconnect: the form is written, then applied, and the apply may
// register a key. A main that saves cleanly: one mode, no pinned server.
const SAVABLE = { main: { '.type': 'instance', account: 'acme1', enabled: '1', hop_mode: 'standard',
	locations: [ 'nl' ] } };

test('Save and reconnect asks the instance\'s account again once the apply is done', async () => {
	const r = await counted(null, SAVABLE);
	assert.equal(r.ctx.saveProblem(), null);
	const before = r.asked().length;
	r.ctx.applyAsync = () => { r.used.acme1 = 2; return Promise.resolve({ state: 'success', gateway: 'X#1' }); };
	await r.ctx.save();
	assert.deepEqual(r.asked().slice(before), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 2);
});

test('also when the key was registered but the tunnel did not come up', async () => {
	const r = await counted(null, SAVABLE);
	const before = r.asked().length;
	r.ctx.applyAsync = () => { r.used.acme1 = 2; return Promise.resolve({ state: 'failure', error: 'no handshake' }); };
	await r.ctx.save();
	assert.deepEqual(r.asked().slice(before), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 2);
});

test('the account asked after a save is the saved instance\'s, not the form\'s the user moved to', async () => {
	const r = await counted(null, SAVABLE);
	const before = r.asked().length;
	r.ctx.applyAsync = () => {
		r.used.acme1 = 2;
		return r.ctx.selectInstance('media').then(() => ({ state: 'success', gateway: 'X#1' }));
	};
	await r.ctx.save();
	assert.equal(r.ctx.instance, 'media');
	assert.deepEqual(r.asked().slice(before).filter((a) => a !== 'acme2'), [ 'acme1' ]);
	assert.equal(r.ctx._acctInfo.acme1.devices_used, 2);
});

test('an instance that takes its account with this save has that account asked', async () => {
	const r = await counted(null, { main: { '.type': 'instance', account: '', enabled: '1', hop_mode: 'standard',
		locations: [ 'nl' ] } });
	await r.ctx.onAccountChoice('acme2');
	await tick();
	assert.equal(r.ctx.saveProblem(), null);
	const before = r.asked().length;
	r.ctx.applyAsync = () => { r.used.acme2 = 2; return Promise.resolve({ state: 'success', gateway: 'X#1' }); };
	await r.ctx.save();
	assert.equal(r.L.uciData.burrow.main.account, 'acme2');
	assert.deepEqual(r.asked().slice(before), [ 'acme2' ]);
	assert.equal(r.ctx._acctInfo.acme2.devices_used, 2);
});
