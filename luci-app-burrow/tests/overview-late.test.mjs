// SPDX-License-Identifier: MIT
// Answers that arrive after the page has moved on. Every one of these is a
// real interleaving: rpcd serves one call at a time, a sign-in or a list
// refresh takes seconds, an apply tens of seconds, and the user keeps
// clicking meanwhile. Each test holds an answer back, changes the page, then
// lets the answer arrive.
//
//  * the locations tree has three producers (switching the form, a finished
//    sign-in, a list refresh); an older answer never replaces a newer tree;
//  * Discard, Save and Delete act on the form they started from, and on no
//    other;
//  * the status poll never hands one instance's status to another.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, findAllClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

function tree(code, count, tag) {
	return Object.assign(F.tree([ F.row(code, code.toUpperCase(), { standard: { count, load: 40 } }, 0) ]),
		{ tag });
}

// An answer the test releases by hand.
function deferred() {
	let release;
	const p = new Promise((r) => { release = r; });
	return { p, release };
}

const flush = () => new Promise((r) => setImmediate(r));

function zetaRecord() {
	return F.record({ id: 'zeta', name: 'Zeta', plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) });
}

// Instances: main and spare on the Acme account, media on the Zeta one.
// `locations` answers from the queue the test fills, in the order the
// requests were made.
function page(opts) {
	opts = opts || {};
	const queue = [];
	const L = loadView({ uci: { burrow: Object.assign(F.uciAccounts([ 'acme', 'zeta' ]), {
		main: { '.type': 'instance', account: 'acme1', locations: [ 'nl' ] },
		spare: { '.type': 'instance', account: 'acme1', locations: [ 'nl' ] },
		media: { '.type': 'instance', account: 'zeta1', locations: [ 'jp' ] }
	}) }, rpc: Object.assign({
		locations: (aid) => {
			const d = deferred();
			queue.push(Object.assign(d, { aid }));
			return d.p;
		},
		servers: { relays: [], available: true },
		session_state: { logged_in: true },
		account: { ok: false, error: 'no' },
		instances: { instances: [
			{ instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'spare', provider: 'acme', account: 'acme1' },
			{ instance: 'media', provider: 'zeta', account: 'zeta1' } ] },
		status: (inst) => ({ instance: inst, provider: inst === 'media' ? 'zeta' : 'acme',
			account: inst === 'media' ? 'zeta1' : 'acme1' })
	}, opts.rpc || {}) });
	const ctx = F.ctxMulti(L.spec, [ F.record(), zetaRecord() ], Object.assign({
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'spare', provider: 'acme', account: 'acme1' },
			{ instance: 'media', provider: 'zeta', account: 'zeta1' } ],
		status: { instance: 'main', provider: 'acme', account: 'acme1' },
		locations: opts.locations || {}, locationsFor: opts.locationsFor || null
	}, opts.state || {}));
	// The real dirty bookkeeping: what these tests are about.
	ctx.markDirty = L.spec.markDirty;
	ctx.formNode = El('div', {});
	ctx.provListEl = El('div', {});
	ctx.instancesNode = El('div', {});
	ctx.buildActions();
	ctx.formNode.children = ctx.buildFormSections();
	return { L, ctx, queue };
}

function locationCalls(L) {
	return L.rpcCalls.filter((c) => c.method === 'locations').length;
}

// ── the locations tree ────────────────────────────────────────────────────

test('a post-sign-in answer older than a newer tree does not replace it', async () => {
	const { ctx, queue } = page();
	const login = ctx.afterLogin('acme1');          // asks first
	await flush();
	await flush();
	const sel = ctx.selectInstance('spare');       // asks second
	await flush();
	assert.equal(queue.length, 2);
	queue[1].release(tree('nl', 5, 'newer'));       // the newer answer lands first
	await sel;
	queue[0].release(tree('nl', 1, 'older'));
	await login;
	assert.equal(ctx.locations.tag, 'newer', 'the older post-sign-in answer replaced the newer tree');
	assert.deepEqual(ctx.poolEntries.map((e) => e.count), [ 5 ]);
});

test('a switch answer older than the post-sign-in one does not replace it, and the form is still built', async () => {
	const { ctx, queue } = page();
	const sel = ctx.selectInstance('spare');       // asks first
	await flush();
	const login = ctx.afterLogin('acme1');          // asks second
	await flush();
	await flush();
	assert.equal(queue.length, 2);
	queue[1].release(tree('nl', 7, 'login'));
	await login;
	queue[0].release(tree('nl', 2, 'switch'));
	await sel;
	assert.equal(ctx.locations.tag, 'login');
	assert.equal(ctx.instance, 'spare');
	assert.deepEqual(ctx.poolEntries.map((e) => e.count), [ 7 ],
		'the form of the selected instance was not built from the tree in place');
});

function withInstantTimers(fn) {
	const real = globalThis.setTimeout;
	globalThis.setTimeout = (cb) => { Promise.resolve().then(cb); return 0; };
	return Promise.resolve().then(fn).finally(() => { globalThis.setTimeout = real; });
}

function refreshRpc() {
	const before = new Date(Date.now() - 600 * 1000).toISOString();
	const after = new Date(Date.now() + 1000).toISOString();
	let n = 0;
	return {
		refresh_locations: { started: true },
		refresh_status: () => (n++ === 0 ? { state: 'done', updated_at: before }
			: { state: 'done', updated_at: after })
	};
}

test('a refreshed list older than a switch answer does not replace it', async () => {
	const { ctx, queue } = page({ rpc: refreshRpc() });
	let refresh;
	await withInstantTimers(async () => {
		refresh = ctx.handleRefreshLocations('acme1');   // its list is asked first
		for (let i = 0; i < 10 && !queue.length; i++)
			await flush();
		const sel = ctx.selectInstance('spare');       // then the switch asks
		await flush();
		assert.equal(queue.length, 2);
		queue[1].release(tree('nl', 9, 'switch'));
		await sel;
		queue[0].release(tree('nl', 3, 'refresh'));
		await refresh;
	});
	assert.equal(ctx.locations.tag, 'switch', 'the older refresh answer replaced the newer tree');
});

test('a switch answer older than a refreshed list does not replace it', async () => {
	const { ctx, queue } = page({ rpc: refreshRpc() });
	await withInstantTimers(async () => {
		const sel = ctx.selectInstance('spare');       // the switch asks first
		await flush();
		const refresh = ctx.handleRefreshLocations('acme1');
		for (let i = 0; i < 10 && queue.length < 2; i++)
			await flush();
		assert.equal(queue.length, 2);
		queue[1].release(tree('nl', 4, 'refresh'));
		await refresh;
		queue[0].release(tree('nl', 1, 'switch'));
		await sel;
	});
	assert.equal(ctx.locations.tag, 'refresh');
	assert.deepEqual(ctx.poolEntries.map((e) => e.count), [ 4 ]);
});

test('a post-sign-in answer for a provider the form has left is not used', async () => {
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	const login = ctx.afterLogin('acme1');
	await flush();
	await flush();
	const sel = ctx.selectInstance('media');
	await flush();
	queue[1].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	queue[0].release(tree('nl', 8, 'acme-late'));
	await login;
	assert.equal(ctx.locationsFor, 'zeta1');
	assert.equal(ctx.locations.tag, 'zeta');
});

// ── Discard ───────────────────────────────────────────────────────────────

test('a Discard that answers after a switch leaves the new form, its edits and its buttons alone', async () => {
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	const reload = deferred();
	L.globals.uci.load = () => reload.p;
	ctx.markDirty();                                // an edit on Acme's form
	const discard = ctx.discard();                 // its reload hangs
	const sel = ctx.selectInstance('media');       // confirmed away from the edit
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	const zetaForm = ctx.formNode.children;
	ctx.markDirty();                                // an edit on Zeta's form
	const asked = locationCalls(L);
	reload.release();
	await discard;
	assert.equal(ctx._dirty, true, 'the late Discard cleared the dirty flag of Zeta\'s edits');
	assert.equal(ctx.saveBtn.disabled, false, 'Save was disabled under Zeta\'s edits');
	assert.equal(ctx.discardBtn.disabled, false);
	assert.equal(ctx.formNode.children, zetaForm, 'the late Discard rebuilt the form');
	assert.equal(ctx.instance, 'media');
	assert.equal(locationCalls(L), asked, 'the late Discard asked for locations');
});

test('a late Discard does not ask for locations and so cannot stall the switch it lost to', async () => {
	// The reload answers while the switch's own locations request is still
	// out: a Discard that went on to ask for locations would make that
	// request look stale, and the new instance's form would never be built.
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	const reload = deferred();
	L.globals.uci.load = () => reload.p;
	ctx.markDirty();
	const discard = ctx.discard();
	const sel = ctx.selectInstance('media');
	await flush();
	reload.release();
	await flush();
	await flush();
	assert.equal(queue.length, 1, 'the late Discard asked for locations');
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	await discard;
	assert.equal(ctx.locationsFor, 'zeta1');
	assert.deepEqual(ctx.poolEntries.map((e) => [ e.code, e.count ]), [ [ 'jp', 2 ] ],
		'the form of the instance switched to was never built');
});

test('a Discard whose locations answer after a Save started leaves the form to the Save', async () => {
	const commit = deferred();
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: () => commit.p, apply_start: { error: 'refused for the test' }, apply_status: { state: 'idle' }
	} });
	ctx.locationsFor = null;                        // the Discard has to ask
	ctx.markDirty();
	const discard = ctx.discard();
	await flush();
	assert.equal(queue.length, 1);
	ctx.markDirty();                                // a new edit, then Save
	const save = ctx.save();
	assert.ok(save, 'the Save refused to start');
	await flush();
	const form = ctx.formNode.children;
	queue[0].release(tree('nl', 3, 'acme'));
	await discard;
	assert.equal(ctx.formNode.children, form, 'the Discard rebuilt the form under a running Save');
	commit.release({});
	await save;
});

test('a Discard on the form still on screen does its work', async () => {
	const { ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	ctx.markDirty();
	const before = ctx.formNode.children;
	await ctx.discard();
	assert.equal(ctx._dirty, false);
	assert.equal(ctx.saveBtn.disabled, true);
	assert.notEqual(ctx.formNode.children, before);
});

// ── Save ──────────────────────────────────────────────────────────────────

test('a Save applies the instance it saved, and leaves a form the user moved to alone', async () => {
	const commit = deferred();
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: () => commit.p,
		apply_start: { error: 'refused for the test' },
		apply_status: { state: 'idle' }
	} });
	ctx.markDirty();
	const save = ctx.save();                       // the commit hangs
	await flush();
	const sel = ctx.selectInstance('media');
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	const zetaForm = ctx.formNode.children;
	ctx.markDirty();
	commit.release({});
	await save;
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'apply_start').args, [ 'main' ],
		'the apply ran for the instance selected at the end, not the one saved');
	assert.equal(ctx._dirty, true, 'the save cleared the dirty flag of the other form');
	assert.equal(ctx.saveBtn.disabled, false);
	assert.equal(ctx.formNode.children, zetaForm, 'the save rebuilt the other instance\'s form');
});

test('a Save on the form still on screen rebuilds it and clears its edits', async () => {
	const { ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: {}, apply_start: { error: 'refused for the test' }, apply_status: { state: 'idle' }
	} });
	ctx.markDirty();
	const before = ctx.formNode.children;
	await ctx.save();
	assert.equal(ctx._dirty, false);
	assert.notEqual(ctx.formNode.children, before);
});

// ── Delete ────────────────────────────────────────────────────────────────

test('a Delete that answers after a switch leaves the new form and its edits alone', async () => {
	const gone = deferred();
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1',
		rpc: { delete_instance: () => gone.p } });
	const del = ctx.deleteInstance('spare');
	const sel = ctx.selectInstance('media');
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	const zetaForm = ctx.formNode.children;
	ctx.markDirty();
	gone.release({ ok: true });
	await del;
	assert.equal(ctx.instance, 'media');
	assert.equal(ctx._dirty, true);
	assert.equal(ctx.formNode.children, zetaForm);
});

test('a Delete that answers after a switch does not rebuild the new form either', async () => {
	const gone = deferred();
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1',
		rpc: { delete_instance: () => gone.p } });
	const del = ctx.deleteInstance('spare');
	const sel = ctx.selectInstance('media');
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	const zetaForm = ctx.formNode.children;   // no edit this time
	gone.release({ ok: true });
	await del;
	assert.equal(ctx.formNode.children, zetaForm, 'the late Delete rebuilt the form it did not start from');
});

test('deleting another instance keeps unsaved edits on the selected one', async () => {
	const { ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1',
		rpc: { delete_instance: { ok: true } } });
	ctx.markDirty();
	const form = ctx.formNode.children;
	await ctx.deleteInstance('spare');
	assert.equal(ctx._dirty, true, 'an unrelated delete threw the edits away');
	assert.equal(ctx.formNode.children, form);
});

// The selection moves to the row that takes the deleted one's place: media,
// on the other account, whose locations the page then asks for.
test('deleting the selected instance moves to another and rebuilds', async () => {
	let deleted = false;
	let uciRef = null;
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		delete_instance: (name) => { deleted = true; delete uciRef.burrow[name]; return { ok: true }; },
		instances: () => ({ instances: [ { instance: 'main', provider: 'acme', account: 'acme1' },
			...(deleted ? [] : [ { instance: 'spare', provider: 'acme', account: 'acme1' } ]),
			{ instance: 'media', provider: 'zeta', account: 'zeta1' } ] })
	} });
	uciRef = L.uciData;
	ctx.instance = 'spare';
	ctx.formNode.children = ctx.buildFormSections();
	ctx.markDirty();
	const form = ctx.formNode.children;
	const del = ctx.deleteInstance('spare');
	await flush();
	assert.equal(queue.length, 1, 'the next instance\'s locations were not asked for');
	assert.equal(queue[0].aid, 'zeta1');
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await del;
	assert.equal(ctx.instance, 'media');
	assert.equal(ctx._dirty, false);
	assert.equal(ctx.saveBtn.disabled, true);
	assert.notEqual(ctx.formNode.children, form, 'the form of the deleted instance stayed on screen');
	assert.ok(L.rpcCalls.some((c) => c.method === 'delete_instance'));
});

// ── the status poll ───────────────────────────────────────────────────────

test('a status answer for the instance just left is not shown for the new one', async () => {
	const held = deferred();
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		status: (inst) => (inst === 'main' ? held.p : { instance: inst, provider: 'zeta', account: 'zeta1' })
	} });
	const poll = ctx.refreshStatus();
	const sel = ctx.selectInstance('media');
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	held.release({ instance: 'main', provider: 'acme', account: 'acme1', gateway: 'AC#1', state: 'connected' });
	await poll;
	assert.notEqual(ctx.status.instance, 'main', 'the card shows the previous instance\'s status');
	assert.equal(ctx.status.instance, 'media');
});

// ── edits made on the same form while a Save or a Discard runs ────────────
//
// The inputs stay usable during an apply, so an edit can land after Save was
// pressed. It is newer than what was saved: the completion reports the
// apply's result and leaves it on the form, dirty, for the next Save.

function edit(input, value) {
	input.value = value;
	(input.listeners.input || []).forEach((fn) => fn());
}

test('an edit made during the apply survives its completion, and the form stays dirty', async () => {
	const started = deferred();
	const { L, ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: {},
		apply_start: () => started.p,
		apply_status: { state: 'idle' }
	} });
	edit(ctx.refs.mtu, '1420');
	const save = ctx.save();
	await flush();
	await flush();
	assert.equal(L.uciData.burrow.main.mtu, '1420', 'the first value was not saved');
	const form = ctx.formNode.children;
	const field = ctx.refs.mtu;
	edit(field, '1460');                             // while the apply runs
	started.release({ error: 'the tunnel did not come up' });
	await save;
	assert.equal(ctx.formNode.children, form, 'the completion rebuilt the form over the newer edit');
	assert.equal(ctx.refs.mtu, field);
	assert.equal(ctx.refs.mtu.value, '1460');
	assert.equal(ctx._dirty, true);
	assert.equal(ctx.saveBtn.disabled, false, 'Save is not offered for the newer edit');
	assert.equal(L.uciData.burrow.main.mtu, '1420', 'the newer edit was written without a Save');
	assert.ok(ctx._notices.some((n) => /Apply failed: the tunnel did not come up/.test(n.text)),
		'the apply\'s result was not reported');
	assert.ok(ctx._notices.some((n) => /not saved yet/.test(n.text)));
});

test('an edit made while the save commits is not marked saved', async () => {
	const commit = deferred();
	const { ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: () => commit.p, apply_start: { error: 'refused for the test' }, apply_status: { state: 'idle' }
	} });
	edit(ctx.refs.mtu, '1420');
	const save = ctx.save();
	await flush();
	edit(ctx.refs.mtu, '1460');
	commit.release({});
	await save;
	assert.equal(ctx._dirty, true);
	assert.equal(ctx.saveBtn.disabled, false);
	assert.equal(ctx.refs.mtu.value, '1460');
});

test('without an edit during the apply the completion rebuilds from what was saved', async () => {
	const { L, ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: {
		apply: {}, apply_start: { error: 'refused for the test' }, apply_status: { state: 'idle' }
	} });
	edit(ctx.refs.mtu, '1420');
	const form = ctx.formNode.children;
	await ctx.save();
	assert.notEqual(ctx.formNode.children, form);
	assert.equal(ctx.refs.mtu.value, '1420');
	assert.equal(ctx._dirty, false);
	assert.equal(L.uciData.burrow.main.mtu, '1420');
	assert.ok(!ctx._notices.some((n) => /not saved yet/.test(n.text)));
});

test('an edit made after Discard was pressed is kept', async () => {
	const { L, ctx } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	const reload = deferred();
	L.globals.uci.load = () => reload.p;
	edit(ctx.refs.mtu, '1420');
	const discard = ctx.discard();
	const field = ctx.refs.mtu;
	edit(field, '1460');
	reload.release();
	await discard;
	assert.equal(ctx.refs.mtu, field, 'the discard rebuilt the form over a newer edit');
	assert.equal(field.value, '1460');
	assert.equal(ctx._dirty, true);
	assert.equal(ctx.saveBtn.disabled, false);
});

test('while a switch loads, the previous form is gone and a Save is refused', async () => {
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	const sel = ctx.selectInstance('media');
	await flush();
	assert.equal(findAllClass(ctx.formNode, 'bw-form-loading').length, 1,
		'the previous instance\'s form stayed editable during the switch');
	ctx.markDirty();                                 // e.g. a provider setting on its card
	const before = JSON.stringify(L.uciData.burrow.media);
	ctx.save();
	assert.equal(JSON.stringify(L.uciData.burrow.media), before, 'a Save during the switch wrote defaults');
	assert.ok(ctx._notices.some((n) => /still loading/.test(n.text)));
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	assert.equal(findAllClass(ctx.formNode, 'bw-form-loading').length, 0);
	assert.equal(ctx.saveProblem(), null);
});

test('an edit made while the Discard waits for its locations is kept too', async () => {
	const { ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	ctx.locationsFor = null;                         // the Discard has to ask
	edit(ctx.refs.mtu, '1420');
	const discard = ctx.discard();
	await flush();
	assert.equal(queue.length, 1);
	const field = ctx.refs.mtu;
	edit(field, '1460');                             // after the reload, before the tree
	queue[0].release(tree('nl', 3, 'acme'));
	await discard;
	assert.equal(ctx.refs.mtu, field, 'the discard rebuilt the form over a newer edit');
	assert.equal(field.value, '1460');
	assert.equal(ctx._dirty, true);
});

test('while a picked account\'s locations load, the previous form is gone', async () => {
	const { L, ctx, queue } = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1' });
	L.uciData.burrow.fresh = { '.type': 'instance', account: '' };
	ctx.instance = 'fresh';
	ctx.formNode.children = ctx.buildFormSections();
	const pick = ctx.onAccountChoice('zeta1');
	await flush();
	assert.equal(findAllClass(ctx.formNode, 'bw-form-loading').length, 1,
		'the previous provider\'s form stayed editable while the new one loads');
	assert.match(ctx.saveProblem(), /still loading/);
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await pick;
	assert.equal(findAllClass(ctx.formNode, 'bw-form-loading').length, 0);
	assert.equal(ctx.providerId(), 'zeta');
	assert.equal(ctx._dirty, true, 'the pick itself is an edit and stays one');
});

// ── a provider's settings and an instance's options ───────────────────────
//
// A provider's own settings (renderSettings) sit in its row on the Providers
// tab and have their own Save and Discard: an edit there marks that row and
// nothing else, its Save writes that provider's globals options and nothing
// else, and nothing about the selected instance (its locations, its
// validation, its tunnel) is involved. The provider's options of an instance
// (renderInstanceSettings) are part of that instance's form: read from it,
// validated, written and discarded with it, built afresh when the form is.

// Both providers declare a globals option `region` and an instance option
// `port`. The row's block edits `region`; the instance block edits `port`.
function mixedCaps() {
	return F.caps({ options: [
		{ name: 'region', scope: 'account', type: 'string', default: '', pattern: '/^[a-z]+$/' },
		{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 }
	] });
}

function splitPlugin(id, label, log) {
	return F.plugin({ id, label,
		renderSettings(api) {
			const region = El('input', { type: 'text', class: id + '-region' });
			region.addEventListener('input', () => api.markDirty('region'));
			const load = () => { region.value = api.get('region') || ''; };
			load();
			log[id] = Object.assign(log[id] || {}, { region, api });
			return {
				node: El('div', {}, [ region ]),
				validate: () => (api.valid('region', region.value) ? null : 'The region is not valid.'),
				collect: () => api.set('region', region.value),
				reset: (keep) => {
					log.resets = (log.resets || 0) + 1;
					if (!(keep || []).includes('region'))
						load();
				}
			};
		},
		renderInstanceSettings(api) {
			const port = El('input', { type: 'text', class: id + '-port' });
			port.addEventListener('input', () => api.markDirty('port'));
			port.value = api.get('port') || '';
			log[id] = Object.assign(log[id] || {}, { port, instApi: api });
			log.builds = (log.builds || 0) + 1;
			return {
				node: El('div', {}, [ port ]),
				validate: () => (api.valid('port', port.value) ? null : 'The port is not valid.'),
				collect: () => api.set('port', port.value)
			};
		}
	});
}

function settingsPage(opts) {
	opts = opts || {};
	const log = {};
	const r = page({ locations: tree('nl', 3, 'acme'), locationsFor: 'acme1', rpc: opts.rpc });
	Object.assign(r.L.uciData.burrow, { globals: { '.type': 'globals' } });
	r.L.uciData.burrow.acme1.acme_region = 'north';
	r.L.uciData.burrow.zeta1.zeta_region = 'east';
	r.L.uciData.burrow.main.acme_port = '1000';
	r.L.uciData.burrow.spare.acme_port = '1500';
	r.L.uciData.burrow.media.zeta_port = '2000';
	r.ctx.providers.acme.caps = mixedCaps();
	r.ctx.providers.zeta.caps = mixedCaps();
	r.ctx.providers.acme.plugin = splitPlugin('acme', 'Acme VPN', log);
	r.ctx.providers.zeta.plugin = splitPlugin('zeta', 'Zeta', log);
	// The page made each account's plugin object from the plugin it had
	// when the form was first built; these are made from the new ones.
	r.ctx._plugins = {};
	if (opts.before)
		opts.before(r);
	r.ctx.renderBand();
	r.ctx.formNode.children = r.ctx.buildFormSections();
	r.applied = [];
	r.ctx.applyAsync = (inst) => { r.applied.push(inst); return Promise.resolve({ state: 'success' }); };
	r.ctx.refreshStatus = () => Promise.resolve();
	r.notes = [];
	r.ctx.notice = (t, k) => { r.notes.push({ t: String(t), k }); return {}; };
	return Object.assign(r, { log });
}

const saveRow = (ctx, pid) => ctx._provRows[pid + '1'].saveEl;

test('an edit of a provider\'s settings marks its row, not the instance form', () => {
	const { ctx, log } = settingsPage();
	assert.ok(saveRow(ctx, 'zeta').classList.contains('hidden'), 'no Save before an edit');
	edit(log.zeta.region, 'west');
	assert.ok(!saveRow(ctx, 'zeta').classList.contains('hidden'), 'the row offers its Save');
	assert.ok(saveRow(ctx, 'acme').classList.contains('hidden'), 'and no other row does');
	assert.ok(!ctx._dirty, 'the instance form was marked');
	assert.notEqual(ctx.saveBtn.disabled, false, 'Save and reconnect was offered for a provider setting');
});

test('a provider setting saves on its own: no instance validation, no reconnect, no instance option', async () => {
	// The selected instance (main, on Acme) cannot be saved: no location of
	// it has servers. A Zeta setting is saved all the same, and only it.
	const { L, ctx, log, applied, notes } = settingsPage();
	ctx.poolEntries = [];
	assert.match(ctx.saveProblem() || '', /Pick at least one location/, 'precondition: main is not savable');
	const before = JSON.parse(JSON.stringify(L.uciData.burrow));
	edit(log.zeta.region, 'west');
	await ctx.saveProviderSettings('zeta1');
	assert.deepEqual(applied, [], 'an instance was reconnected');
	assert.equal(L.uciData.burrow.zeta1.zeta_region, 'west');
	const after = JSON.parse(JSON.stringify(L.uciData.burrow));
	after.zeta1.zeta_region = before.zeta1.zeta_region;
	assert.deepEqual(after, before, 'the save wrote more than the edited setting');
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'set_provider_options').map((c) => c.args),
		[ [ 'zeta1', { region: 'west' } ] ], 'burrow was not asked to write exactly this setting');
	assert.deepEqual(L.rpcCalls.filter((c) => [ 'set', 'delete', 'apply', 'revert' ].includes(c.method)), [],
		'the browser\'s uci session was used');
	assert.ok(saveRow(ctx, 'zeta').classList.contains('hidden'), 'Save stays offered after saving');
	assert.ok(notes.some((n) => /settings of Zeta are saved/.test(n.t)));
	assert.ok(!ctx._dirty);
});

test('an edit the plugin does not name, made while a save runs, keeps the row unsaved', async () => {
	let hold;
	const gate = new Promise((r) => { hold = r; });
	const r = settingsPage({ rpc: { set_provider_options: (...a) => gate.then(() => r.L.burrowRpc.set_provider_options(...a)) } });
	const { L, ctx, log } = r;
	edit(log.zeta.region, 'west');
	const saving = ctx.saveProviderSettings('zeta1');
	await flush();
	log.zeta.region.value = 'south';
	log.zeta.api.markDirty();                       // no option named
	hold();
	await saving;
	assert.equal(L.uciData.burrow.zeta1.zeta_region, 'west');
	assert.equal(log.zeta.region.value, 'south', 'the newer edit was reset to the saved value');
	assert.ok(!saveRow(ctx, 'zeta').classList.contains('hidden'), 'the newer edit looks saved');
});

test('a provider setting the plugin refuses is not saved, and the row says why', async () => {
	const { L, ctx, log } = settingsPage();
	edit(log.zeta.region, 'West 1');
	await ctx.saveProviderSettings('zeta1');
	assert.equal(L.uciData.burrow.zeta1.zeta_region, 'east');
	assert.ok(!L.rpcCalls.some((c) => c.method === 'apply'));
	const err = ctx._provRows.zeta1.saveErr;
	assert.ok(!err.classList.contains('hidden'));
	assert.equal(err.children.join ? err.children.join('') : String(err.children), 'The region is not valid.');
});

test('the row\'s Discard puts the setting back on uci and takes its Save away', () => {
	const { ctx, log } = settingsPage();
	edit(log.zeta.region, 'west');
	ctx.discardProviderSettings('zeta1');
	assert.equal(log.zeta.region.value, 'east');
	assert.ok(saveRow(ctx, 'zeta').classList.contains('hidden'));
	assert.ok(!ctx._dirty, 'the reset marked the instance form');
});

test('switching instances leaves a provider\'s unsaved setting alone', async () => {
	const { ctx, log, queue } = settingsPage();
	edit(log.acme.region, 'south');
	const sel = ctx.selectInstance('media');
	await flush();
	queue[0].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel;
	assert.equal(log.acme.region.value, 'south', 'the form rebuild reset a provider setting');
	assert.equal(log.resets || 0, 0);
	assert.ok(!saveRow(ctx, 'acme').classList.contains('hidden'), 'its Save is still offered');
});

test('the Save and reconnect of an instance writes no provider setting', async () => {
	const { L, ctx, log } = settingsPage();
	edit(log.acme.region, 'south');
	ctx.markDirty();
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.acme1.acme_region, 'north', 'the instance save took the row\'s edit');
});

test('the provider\'s options of an instance are in its form, read from it', () => {
	const { ctx, log } = settingsPage();
	const sec = findAllClass(ctx.formNode.children, 'bw-inst-settings');
	assert.equal(sec.length, 1);
	assert.equal(sec[0].attrs['data-provider'], 'acme');
	assert.equal(log.acme.port.value, '1000', 'main\'s port');
});

test('an instance option is written to the selected instance only, at its Save', () => {
	const { L, ctx, log } = settingsPage();
	edit(log.acme.port, '1234');
	assert.equal(ctx._dirty, true, 'the edit marks the instance form');
	assert.ok(saveRow(ctx, 'acme').classList.contains('hidden'), 'and not the provider row');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.acme_port, '1234');
	assert.equal(L.uciData.burrow.spare.acme_port, '1500');
	assert.equal(L.uciData.burrow.globals.acme_port, undefined);
});

test('an instance option is validated with the instance form', () => {
	const { ctx, log } = settingsPage();
	edit(log.acme.port, '99999');
	assert.equal(ctx.saveProblem(), 'The port is not valid.');
	edit(log.acme.port, '1234');
	assert.equal(ctx.saveProblem(), null);
});

test('switching instances builds the options of the new one, and an edit is not carried', async () => {
	const { ctx, log, queue } = settingsPage();
	edit(log.acme.port, '1234');
	window.confirm = () => true;
	const sel = ctx.selectInstance('spare');
	await sel;
	assert.equal(log.acme.port.value, '1500', 'spare\'s own port');
	const sel2 = ctx.selectInstance('media');
	await flush();
	queue[queue.length - 1].release(Object.assign(tree('jp', 2, 'zeta'), { provider: 'zeta' }));
	await sel2;
	assert.equal(log.zeta.port.value, '2000');
	const sec = findAllClass(ctx.formNode.children, 'bw-inst-settings');
	assert.deepEqual(sec.map((s) => s.attrs['data-provider']), [ 'zeta' ], 'Acme\'s option on a Zeta instance');
});

test('the account level reaches no instance option, and the instance level no account option: loudly', () => {
	const { L, log } = settingsPage();
	const said = [];
	const real = console.error;
	console.error = (m) => said.push(String(m));
	try {
		assert.equal(log.acme.api.get('port'), undefined);
		assert.equal(log.acme.api.set('port', '7'), false, 'a write out of scope was taken');
		assert.equal(L.uciData.burrow.main.acme_port, '1000', 'the account level wrote an instance option');
		assert.equal(log.acme.instApi.get('region'), undefined);
		assert.equal(log.acme.instApi.set('region', 'x'), false, 'a write out of scope was taken');
		assert.equal(L.uciData.burrow.acme1.acme_region, 'north', 'the instance level wrote an account option');
		assert.equal(log.acme.api.set('nonsense', 'x'), false, 'an undeclared option was taken');
	} finally {
		console.error = real;
	}
	assert.equal(said.length, 3, 'a refused write went unsaid');
	assert.match(said[0], /acme option "port" is not this settings block's to write/);
	assert.equal(log.acme.instApi.set('port', '1234'), true, 'a write in scope was refused');
});

test('an instance of another provider gets none of this provider\'s instance options', () => {
	const { L, log, ctx } = settingsPage();
	L.uciData.burrow.media.acme_port = '3000';      // a stray value Zeta never reads
	ctx.formAccount = '';
	ctx.instance = 'media';
	assert.equal(log.acme.instApi.get('port'), undefined, 'Acme\'s option read on a Zeta instance');
	log.acme.instApi.set('port', '9');
	assert.equal(L.uciData.burrow.media.acme_port, '3000', 'Acme\'s option written on a Zeta instance');
});
