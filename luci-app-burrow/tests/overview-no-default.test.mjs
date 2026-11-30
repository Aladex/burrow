// SPDX-License-Identifier: MIT
// No instance is special and none ships. The page opens on a config with no
// instance at all and says how to add one; every instance offers the same
// Delete; the shared options are saved to `globals`; an instance's default
// interface follows its name; and the selection after a delete lands on a
// neighbour of the deleted row, or on nothing when it was the last one.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, text, findAllClass, findOneClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const tick = () => new Promise((r) => setTimeout(r, 0));
const NOW = Math.floor(Date.now() / 1000);
const EV = { preventDefault: () => {}, stopPropagation: () => {} };

function st(name, extra) {
	return Object.assign({ instance: name, provider: F.PID, account: F.AID, configured: true, enabled: true,
		state: 'connected', rotation: {}, routing: { mode: 'off', networks: [ 'lan', 'guest' ] } }, extra || {});
}

// A page on `names` (in that order), each an instance of the one account.
// `after` is the instance list the backend reports once a delete went through.
async function page(names, after, gate) {
	const burrow = {
		globals: { '.type': 'globals' },
		[F.AID]: { '.type': 'account', provider: F.PID, label: 'Acme VPN' }
	};
	for (const n of names)
		burrow[n] = { '.type': 'instance', account: F.AID };
	let deleted = false;
	const view = loadView({ uci: { burrow }, plugins: { 'burrow.provider.acme': F.plugin() }, rpc: {
		providers: { providers: [ { id: F.PID, name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] } ] },
		instances: () => {
			const list = { instances: (deleted ? after : names).map((n) => st(n)) };
			// `gate` holds the first list after the delete back until the test
			// releases it.
			return (deleted && gate && !gate.done) ? gate.p.then(() => { gate.done = true; return list; }) : list;
		},
		status: (name) => st(name),
		// As the backend does: the section is gone when the page reloads uci.
		delete_instance: (name) => { deleted = true; delete burrow[name]; return { ok: true, deleted: name }; },
		session_state: { logged_in: true, expires_at: NOW + 20 * 86400 },
		locations: { available: false, state: 'missing' },
		accounts: { accounts: [ F.account() ] }
	} });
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

test('with no instance the page says so and points to Add instance', async () => {
	const { ctx } = await page([]);
	assert.equal(ctx.instance, null, 'the page made up an instance to edit');
	const none = findOneClass(ctx.instancesNode, 'bw-inst-none');
	assert.ok(none, 'no empty state in the instances list');
	assert.match(text(none), /No VPN instance yet/);
	assert.match(text(none), /Add instance/);
	const add = findAllClass(ctx.instancesNode, 'cbi-button-add');
	assert.equal(add.length, 1);
	assert.equal(text(add[0]), 'Add instance');
	assert.equal(findAllClass(ctx.formNode, 'bw-form-head').length, 0, 'a form is shown for no instance');
	assert.equal(text(ctx.stateEl), '', 'a state card is shown for no instance');
	assert.ok(ctx.saveBtn.disabled === true || (ctx.saveBtn.disabled == null && ctx.saveBtn.attrs.disabled === true),
		'Save is offered with nothing to save');
});

test('the first instance is the first in the list, whatever it is called', async () => {
	const { ctx } = await page([ 'alpha', 'main', 'zeta' ]);
	assert.equal(ctx.instance, 'alpha');
	assert.equal(findAllClass(ctx.instancesNode, 'bw-inst-none').length, 0);
});

test('every instance offers Delete, main included', async () => {
	const { view, ctx } = await page([ 'main', 'media' ]);
	const rows = findAllClass(ctx.instancesNode, 'bw-inst-row');
	for (const r of rows) {
		const rm = findAllClass(r, 'cbi-button-remove')[0];
		assert.equal(text(rm), 'Delete');
		assert.match(rm.attrs.title, /Deletes the instance/);
	}
	ctx.showDeleteInstanceModal('main', EV);
	const m = view.modals[view.modals.length - 1];
	assert.equal(m.title, 'Delete instance "main"?');
	assert.equal(text(findAllClass(m.children, 'cbi-button-negative')[0]), 'Delete');
});

test('deleting the last instance in the list selects the one before it', async () => {
	const { ctx } = await page([ 'alpha', 'beta', 'gamma' ], [ 'alpha', 'beta' ]);
	await ctx.selectInstance('gamma');
	await ctx.deleteInstance('gamma');
	await tick();
	assert.equal(ctx.instance, 'beta');
	assert.equal(text(findOneClass(ctx.formNode, 'bw-form-head')), 'Settings of beta (Acme VPN)');
});

test('deleting the first instance selects the one that is first now', async () => {
	const { ctx } = await page([ 'alpha', 'beta', 'gamma' ], [ 'beta', 'gamma' ]);
	assert.equal(ctx.instance, 'alpha');
	await ctx.deleteInstance('alpha');
	await tick();
	assert.equal(ctx.instance, 'beta');
	assert.equal(text(findOneClass(ctx.formNode, 'bw-form-head')), 'Settings of beta (Acme VPN)');
});

test('a selection made while the delete is still settling is left alone, edits and all', async () => {
	let release;
	const gate = { p: new Promise((r) => { release = r; }) };
	const { ctx } = await page([ 'alpha', 'beta', 'gamma' ], [ 'beta', 'gamma' ], gate);
	const del = ctx.deleteInstance('alpha');
	await tick();
	// The page moved to beta and is waiting for the status; the user goes on.
	await ctx.selectInstance('gamma');
	ctx.markDirty();
	const form = ctx.formNode.children;
	release();
	await del;
	await tick();
	assert.equal(ctx.instance, 'gamma');
	assert.equal(ctx._dirty, true, 'the edits made meanwhile were thrown away');
	assert.equal(ctx.formNode.children, form, 'the form the user moved to was rebuilt');
});

// The form of the instance left behind must not save into the one selected:
// edited and saved while the page waits, it writes nothing.
test('after a delete the old form cannot save into the newly selected instance', async () => {
	let release;
	const gate = { p: new Promise((r) => { release = r; }) };
	const { view, ctx } = await page([ 'alpha', 'beta', 'gamma' ], [ 'beta', 'gamma' ], gate);
	const old = ctx.refs.interface;
	assert.equal(old.value, 'pv_alpha');
	const del = ctx.deleteInstance('alpha');
	await tick();
	assert.equal(ctx.instance, 'beta');
	assert.equal(findAllClass(ctx.formNode, 'bw-form-head').length, 0, 'alpha\'s form is still on screen');
	assert.ok(ctx.saveProblem(), 'a Save would be accepted while beta\'s form is not built');
	old.value = 'pv_alpha_edit';
	ctx.markDirty();
	await ctx.save();
	assert.notEqual(view.uciData.burrow.beta.interface, 'pv_alpha_edit', 'alpha\'s widgets were saved into beta');
	release();
	await del;
	await tick();
	assert.equal(text(findOneClass(ctx.formNode, 'bw-form-head')), 'Settings of beta (Acme VPN)');
	assert.doesNotMatch(String(ctx.saveProblem()), /still loading/, 'beta\'s own form stays locked once built');
});

test('Edit and an account pick retarget the form the same way: the old one cannot save', async () => {
	const { view, ctx } = await page([ 'alpha', 'beta' ]);
	let old = ctx.refs.interface;
	const sel = ctx.selectInstance('beta');
	assert.ok(ctx.saveProblem(), 'Edit left the old form saveable');
	old.value = 'pv_alpha_edit';
	ctx.markDirty();
	await ctx.save();
	await sel;
	assert.notEqual(view.uciData.burrow.beta.interface, 'pv_alpha_edit');
	old = ctx.refs.interface;
	const pick = ctx.onAccountPick(F.AID);
	assert.ok(ctx.saveProblem(), 'an account pick left the old form saveable');
	await pick;
});

test('a failed status refresh after a delete still builds the selected form', async () => {
	const { ctx } = await page([ 'alpha', 'beta' ], [ 'beta' ]);
	const real = ctx.refreshStatus;
	ctx.refreshStatus = function () {
		ctx.refreshStatus = real;
		return Promise.reject(new Error('rpc gone'));
	};
	await ctx.deleteInstance('alpha');
	await tick();
	assert.equal(ctx.instance, 'beta');
	assert.equal(text(findOneClass(ctx.formNode, 'bw-form-head')), 'Settings of beta (Acme VPN)');
	assert.ok(!ctx._notes.some((n) => /Delete failed/.test(n.text)), 'a failed refresh was reported as a failed delete');
});

test('deleting the only instance leaves the empty state', async () => {
	const { ctx } = await page([ 'main' ], []);
	await ctx.deleteInstance('main');
	await tick();
	assert.equal(ctx.instance, null);
	assert.ok(findOneClass(ctx.instancesNode, 'bw-inst-none'), 'no empty state after the last delete');
	assert.equal(findAllClass(ctx.formNode, 'bw-form-head').length, 0);
	assert.equal(text(ctx.stateEl), '');
	assert.ok(!ctx._notes.some((n) => /reset/i.test(n.text)), 'the delete was reported as a reset');
});

test('the shared options are read from and saved to globals', async () => {
	const { view, ctx } = await page([ 'main' ]);
	view.uciData.burrow.main.cache_dir = '/mnt/old';
	view.uciData.burrow.globals.cache_dir = '/srv/burrow';
	ctx.buildAdvanced();
	assert.equal(ctx.refs.cache_dir.value, '/srv/burrow');
	ctx.refs.cache_dir.value = '/srv/new';
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.globals.cache_dir, '/srv/new');
	assert.equal(view.uciData.burrow.main.cache_dir, '/mnt/old', 'the shared option was written to an instance');
});

test('a config without globals gets one when the shared option is saved', async () => {
	const { view, ctx } = await page([ 'main' ]);
	delete view.uciData.burrow.globals;
	view.uciData.burrow.main.cache_dir = '/mnt/old';
	ctx.buildAdvanced();
	assert.equal(ctx.refs.cache_dir.value, '', 'the shared option was read from an instance');
	ctx.refs.cache_dir.value = '/srv/new';
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.globals['.type'], 'globals');
	assert.equal(view.uciData.burrow.globals.cache_dir, '/srv/new');
	assert.equal(view.uciData.burrow.main.cache_dir, '/mnt/old');
});

test('an instance without an interface option shows pv_<name>', async () => {
	const { ctx } = await page([ 'media' ]);
	ctx.status = {};
	ctx.buildAdvanced();
	assert.equal(ctx.refs.interface.value, 'pv_media');
});

// ── routing is the user's choice, and routing nothing is said plainly ─────

const NOROUTE = /No traffic goes through this instance yet/;
const hidden = (n) => ((n && n.attrs && n.attrs.class) || '').split(/\s+/).indexOf('hidden') >= 0 ||
	(n && n.classList && n.classList.contains && n.classList.contains('hidden'));

test('a new instance routes nothing until the user ticks it', async () => {
	const { ctx } = await page([ 'home' ]);
	ctx.buildRoutingSection();
	assert.equal(ctx.autoRouting.checked, false, 'whole-LAN routing was preselected');
	assert.deepEqual(ctx.steeredNetworks(), []);
});

test('the state card says when an instance routes nothing, connected too, and points to the controls', async () => {
	const { ctx } = await page([ 'home' ]);
	assert.equal(ctx.status.state, 'connected');
	ctx.updateStatusBand();
	const t = text(ctx.stateEl);
	assert.match(t, NOROUTE);
	assert.match(t, /Route all LAN traffic through the VPN/);
	assert.match(t, /Steered networks/);
	const go = findAllClass(ctx.stateEl, 'bw-choose-routing');
	assert.equal(go.length, 1, 'no way from the card to the routing controls');
});

test('Choose routing on the card takes the keyboard to the whole-LAN box', async () => {
	const { ctx } = await page([ 'home' ]);
	let focused = null;
	ctx.autoRouting.focus = () => { focused = ctx.autoRouting; };
	ctx.updateStatusBand();
	let prevented = false;
	findAllClass(ctx.stateEl, 'bw-choose-routing')[0].attrs.click({ preventDefault: () => { prevented = true; } });
	assert.equal(focused, ctx.autoRouting, 'the button does not lead to the routing controls');
	assert.ok(prevented);
});

test('the form says it under the routing controls until one is ticked', async () => {
	const { ctx } = await page([ 'home' ]);
	const sec = ctx.buildRoutingSection();
	const note = findOneClass(sec, 'bw-noroute');
	assert.ok(note, 'the form does not say that nothing is routed');
	assert.match(text(note), NOROUTE);
	assert.ok(!hidden(note), 'the note is hidden while nothing is routed');
	ctx.autoRouting.checked = true;
	ctx.onRoutingToggle();
	assert.ok(hidden(note), 'the note stays after whole-LAN routing was ticked');
	ctx.autoRouting.checked = false;
	ctx.steerBoxes.guest.checked = true;
	ctx.onRoutingToggle();
	assert.ok(hidden(note), 'the note stays after a steered network was ticked');
});

test('an instance that routes something, or is routed by hand, is not told it routes nothing', async () => {
	const { view, ctx } = await page([ 'home' ]);
	view.uciData.burrow.home.auto_routing = '1';
	ctx.updateStatusBand();
	assert.doesNotMatch(text(ctx.stateEl), NOROUTE);
	delete view.uciData.burrow.home.auto_routing;
	view.uciData.burrow.home.source_network = [ 'guest' ];
	ctx.updateStatusBand();
	assert.doesNotMatch(text(ctx.stateEl), NOROUTE);
	delete view.uciData.burrow.home.source_network;
	ctx.status = Object.assign({}, ctx.status, { routing: { mode: 'manual' } });
	ctx.updateStatusBand();
	assert.doesNotMatch(text(ctx.stateEl), NOROUTE);
});
