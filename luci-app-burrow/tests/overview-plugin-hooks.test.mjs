// SPDX-License-Identifier: MIT
// The page's hooks for a provider whose devices only one instance may use,
// against the made-up provider of fixtures.mjs:
//
//  1. The delete and move questions: a provider without the hook sees them
//     exactly as before; with it, the plugin's line and box are added, and
//     what the box asks for runs only after the core's change went through,
//     for the account and registration read when the question was asked.
//  2. After a save the plugin is told which instance was saved.
//  3. A new registration on changed options: the instance's registration is
//     cleared, then the instance applied in full; a registration that changed
//     meanwhile, a failed clear and unsaved edits stop it.
//  4. Whether a node is on the tab shown.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, El, text, findAllClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };
// The apply is watched on the window's timer; here it answers at once.
globalThis.window.setTimeout = (fn) => setTimeout(fn, 0);

const here = dirname(fileURLToPath(import.meta.url));
const EV = { preventDefault() {}, stopPropagation() {} };
const settle = async () => {
	for (let i = 0; i < 20; i++)
		await new Promise((r) => setImmediate(r));
};
const lastModal = (L) => L.modals[L.modals.length - 1];
const buttons = (node) => {
	const out = [];
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === 'button')
			out.push(n);
		walk(n.children);
	};
	walk(node);
	return out;
};
const inputs = (node, type) => {
	const out = [];
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === 'input' && (!type || n.attrs.type === type))
			out.push(n);
		walk(n.children);
	};
	walk(node);
	return out;
};
const press = (modal, label) => {
	const b = buttons(modal.children).find((x) => text(x) === label);
	assert.ok(b, 'no button "' + label + '" in the question');
	return b.attrs.click(EV);
};

// Two accounts of Acme; main on acme1, registered as device d1 there.
async function page(opts) {
	opts = opts || {};
	const log = [];
	const uci = { burrow: {
		acme1: { '.type': 'account', provider: 'acme', label: 'Work' },
		acme2: { '.type': 'account', provider: 'acme', label: 'Family' },
		main: { '.type': 'instance', account: 'acme1', enabled: '1', locations: [ 'nl' ], acme_region: 'west' },
		globals: { '.type': 'globals' }
	} };
	const reg = { present: true, provider: 'acme', account: 'acme1', id: 'd1', days_left: 30 };
	const instances = [ { instance: 'main', provider: 'acme', account: 'acme1', configured: true, enabled: true,
		state: 'connected', registration: reg } ];
	const record = (name, answer) => (...args) => {
		log.push([ name ].concat(args));
		return (typeof answer === 'function') ? answer(...args) : answer;
	};
	const L = loadView({ uci, plugins: { 'burrow.provider.acme': opts.plugin || F.plugin() }, rpc: Object.assign({
		providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2,
			capabilities: F.caps({ options: [ { name: 'region', scope: 'instance', type: 'string', default: '',
				pattern: '/^[a-z]+$/' } ] }), rpc: [] } ] },
		instances: () => ({ instances }),
		status: record('status', (inst) => opts.status ? opts.status(inst) : instances[0]),
		session_state: { logged_in: true },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' },
		delete_instance: record('delete_instance', opts.deleted || { ok: true }),
		set_instance_account: record('set_instance_account', (inst, aid, confirm, preview) => preview
			? { ok: true, preview: true, plan: { set: {}, unset: [], notes: [] }, needs: [] }
			: (opts.moved || { ok: true, notes: [] })),
		remove_device: record('remove_device', { ok: true, removed: true }),
		clear_credentials: record('clear_credentials', opts.cleared || { ok: true }),
		apply_start: record('apply_start', { started: true }),
		apply_status: { state: 'done', result: { state: 'success', gateway: 'NL#1' } }
	}, opts.rpc || {}) });
	L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(L.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx.render(await ctx.load());
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	await settle();
	return { L, ctx, log, uci, instances, reg };
}

// A plugin with the dialog hook: it records what it was given and when its
// box's work ran, and asks for the removal of the registration's device.
function hooked(state, over) {
	return F.plugin(Object.assign({
		instanceDialog(kind, api, info) {
			state.asked = { kind, account: api.account.id, info: JSON.parse(JSON.stringify(info)) };
			return {
				text: 'The device stays unless the box is ticked.',
				box: { label: 'Also remove the device', checked: state.checked !== false },
				done(checked) {
					state.done = (state.done || []).concat([ checked ]);
					state.order = state.log.map((e) => e[0]);
					if (checked)
						return api.removeDevice(info.registration.id);
				}
			};
		},
		instanceSaved(api, info) {
			state.saved = (state.saved || []).concat([ { account: api.account.id, instance: info.instance } ]);
		}
	}, over || {}));
}

// ── 1. the questions ──────────────────────────────────────────────────────

test('a provider without the hook: the delete question has no box and no extra line', async () => {
	const { L, ctx } = await page();
	ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(L);
	assert.equal(inputs(m.children, 'checkbox').length, 0, 'a box appeared for a provider without the hook');
	assert.deepEqual(m.children.filter((c) => c && c.tag === 'p').map(text), [
		'The tunnel is taken down, its key registration is removed at the provider, and its interface, firewall objects and settings are removed. Networks routed through it fall back to your other routes.'
	]);
	assert.deepEqual(buttons(m.children).map(text), [ 'Cancel', 'Delete' ]);
});

test('a provider without the hook: the move question has no box and no extra line', async () => {
	const { L, ctx } = await page();
	await ctx.changeAccount('main', 'acme2');
	const m = lastModal(L);
	assert.match(m.title, /^Move main to Family \(Acme VPN\)\?$/);
	assert.equal(inputs(m.children, 'checkbox').length, 0, 'a box appeared for a provider without the hook');
	assert.ok(!text(m.children).includes('The device stays'), 'an extra line appeared');
	assert.deepEqual(buttons(m.children).map(text), [ 'Cancel', 'Change account' ]);
});

test('the delete question carries the plugin\'s line and box, asked for the account and registration shown', async () => {
	const state = {};
	const r = await page({ plugin: hooked(state) });
	state.log = r.log;
	r.ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(r.L);
	assert.deepEqual(state.asked, { kind: 'delete', account: 'acme1',
		info: { instance: 'main', registration: r.reg } });
	assert.ok(text(m.children).includes('The device stays unless the box is ticked.'));
	const box = inputs(m.children, 'checkbox');
	assert.equal(box.length, 1);
	assert.equal(box[0].checked, true, 'the plugin asked for the box ticked');
	assert.ok(text(m.children).includes('Also remove the device'));
	const label = findAllClass(m.children, 'bw-dialog-extra')[0];
	assert.ok(label && label.contains(box[0]), 'the box sits with its label');
});

test('the box\'s work runs after the core\'s delete, once, with the box as the user left it', async () => {
	for (const ticked of [ true, false ]) {
		const state = {};
		const r = await page({ plugin: hooked(state) });
		state.log = r.log;
		r.ctx.showDeleteInstanceModal('main', EV);
		const m = lastModal(r.L);
		inputs(m.children, 'checkbox')[0].checked = ticked;
		// The registration changes after the question was asked: what runs is
		// for the one the question named.
		r.instances[0].registration = { present: false };
		await press(m, 'Delete');
		await settle();
		assert.deepEqual(state.done, [ ticked ]);
		assert.equal(state.order.indexOf('delete_instance'), 0, 'the box\'s work ran before the core\'s delete');
		const removals = r.log.filter((e) => e[0] === 'remove_device');
		assert.deepEqual(removals, ticked ? [ [ 'remove_device', 'acme1', 'd1' ] ] : []);
	}
});

test('a failed delete runs nothing of the box', async () => {
	const state = {};
	const r = await page({ plugin: hooked(state), deleted: { error: 'busy', code: 'busy' } });
	state.log = r.log;
	r.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(r.L), 'Delete');
	await settle();
	assert.equal(state.done, undefined, 'the box\'s work ran after a failed delete');
	assert.equal(r.log.filter((e) => e[0] === 'remove_device').length, 0);
});

test('the move question: the box\'s work runs after the move, for the account the instance left', async () => {
	const state = {};
	const r = await page({ plugin: hooked(state) });
	state.log = r.log;
	await r.ctx.changeAccount('main', 'acme2');
	const m = lastModal(r.L);
	assert.equal(state.asked.kind, 'move');
	assert.equal(state.asked.account, 'acme1', 'the hook was not asked for the account left');
	assert.equal(inputs(m.children, 'checkbox').length, 1);
	await press(m, 'Change account');
	await settle();
	assert.deepEqual(state.done, [ true ]);
	assert.ok(state.order.indexOf('set_instance_account') >= 0 &&
		state.order.indexOf('remove_device') < 0, 'the removal went out before the move');
	assert.deepEqual(r.log.filter((e) => e[0] === 'remove_device'), [ [ 'remove_device', 'acme1', 'd1' ] ],
		'the removal did not go to the account the instance left');
});

test('a move that did not go through runs nothing of the box', async () => {
	const state = {};
	const r = await page({ plugin: hooked(state), moved: { ok: false, stage: 0, code: 'busy', error: 'busy' } });
	state.log = r.log;
	await r.ctx.changeAccount('main', 'acme2');
	await press(lastModal(r.L), 'Change account');
	await settle();
	assert.equal(state.done, undefined);
	assert.equal(r.log.filter((e) => e[0] === 'remove_device').length, 0);
});

test('a plugin whose hook throws or answers nothing leaves the questions as they are', async () => {
	for (const fn of [ () => { throw new Error('boom'); }, () => null ]) {
		const r = await page({ plugin: F.plugin({ instanceDialog: fn }) });
		r.ctx.showDeleteInstanceModal('main', EV);
		assert.equal(inputs(lastModal(r.L).children, 'checkbox').length, 0);
		assert.deepEqual(buttons(lastModal(r.L).children).map(text), [ 'Cancel', 'Delete' ]);
	}
});

// ── 2. after a save ───────────────────────────────────────────────────────

test('after a save the plugin of the instance\'s account is told, once the apply is done', async () => {
	const state = {};
	const r = await page({ plugin: hooked(state) });
	state.log = r.log;
	r.ctx.markDirty();
	await r.ctx.save();
	await settle();
	assert.deepEqual(state.saved, [ { account: 'acme1', instance: 'main' } ]);
});

test('a provider without the hook saves as before', async () => {
	const r = await page();
	r.ctx.markDirty();
	await r.ctx.save();
	await settle();
	assert.ok(r.log.some((e) => e[0] === 'apply_start'));
	assert.ok(!r.ctx._notices.some((n) => n.kind === 'error'), JSON.stringify(r.ctx._notices));
});

// ── 3. a new registration on changed options ──────────────────────────────

test('reregister: the option is saved, the registration cleared, then the instance applied', async () => {
	const r = await page();
	const api = r.ctx.instanceApi('acme1');
	assert.deepEqual(api.registration(), r.reg);
	const res = await api.reregister({ region: 'east' });
	await settle();
	const order = r.log.map((e) => e[0]).filter((n) => n !== 'status');
	assert.deepEqual(order.slice(0, 2), [ 'clear_credentials', 'apply_start' ]);
	assert.deepEqual(r.log.find((e) => e[0] === 'clear_credentials'), [ 'clear_credentials', 'main' ]);
	assert.equal(r.uci.burrow.main.acme_region, 'east');
	assert.equal(res.ok, true);
});

test('reregister on a registration that changed in another window changes nothing', async () => {
	const r = await page({ status: () => ({ instance: 'main', registration: { present: true, provider: 'acme',
		account: 'acme1', id: 'd2' } }) });
	const res = await r.ctx.instanceApi('acme1').reregister({ region: 'east' });
	await settle();
	assert.equal(r.log.filter((e) => e[0] === 'clear_credentials' || e[0] === 'apply_start').length, 0);
	assert.equal(r.uci.burrow.main.acme_region, 'west', 'the option was written');
	assert.equal(res.ok, false);
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /another window/.test(n.text)), JSON.stringify(r.ctx._notices));
});

test('reregister whose clear fails puts the option back and applies nothing', async () => {
	const r = await page({ cleared: { error: 'ifdown failed; the registration is kept: clear again', code: 'provider' } });
	const res = await r.ctx.instanceApi('acme1').reregister({ region: 'east' });
	await settle();
	assert.equal(r.log.filter((e) => e[0] === 'apply_start').length, 0, 'an apply ran after a failed clear');
	assert.equal(r.uci.burrow.main.acme_region, 'west', 'the option was not put back');
	assert.equal(res.ok, false);
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /ifdown failed/.test(n.text)));
});

test('reregister with unsaved edits in the form changes nothing', async () => {
	const r = await page();
	r.ctx.markDirty();
	const res = await r.ctx.instanceApi('acme1').reregister({ region: 'east' });
	await settle();
	assert.equal(res.ok, false);
	assert.equal(r.log.filter((e) => e[0] === 'clear_credentials').length, 0);
	assert.equal(r.uci.burrow.main.acme_region, 'west');
});

// ── 4. on the tab shown ───────────────────────────────────────────────────

test('onScreen: a node on the tab shown, not one on the other tab', async () => {
	const r = await page();
	const api = r.ctx.accountApi('acme1');
	const inForm = El('span', {});
	r.ctx.formNode.appendChild(inForm);
	const onProviders = El('span', {});
	r.ctx.provListEl.appendChild(onProviders);
	r.ctx.showTab('instances', false);
	assert.equal(api.onScreen(inForm), true);
	assert.equal(api.onScreen(onProviders), false);
	r.ctx.showTab('providers', false);
	assert.equal(api.onScreen(inForm), false);
	assert.equal(api.onScreen(onProviders), true);
	assert.equal(api.onScreen(El('span', {})), false, 'a node on no tab');
});

// ── the view stays generic ────────────────────────────────────────────────

test('the hooks name no provider: the view has none of the provider ids of this repository', () => {
	const src = readFileSync(join(here, '../htdocs/luci-static/resources/view/burrow/overview.js'), 'utf8')
		.replace(/\/\/[^\n]*/g, '');
	for (const id of [ 'airvpn', 'adguard' ])
		assert.ok(!new RegExp('[\'"]' + id + '[\'"_.]', 'i').test(src) && !new RegExp(id, 'i').test(src),
			'the view names ' + id);
});

test('an apply whose worker stopped says that another apply or a removal may have held the router', async () => {
	const r = await page();
	const t = r.ctx.engineReasonText('the apply worker stopped unexpectedly');
	assert.match(t, /try again in a moment/i);
	assert.match(t, /The router's reason: the apply worker stopped unexpectedly$/);
});

// ── a refused delete, and what the plugin says about its provider ─────────

test('a provider without the hook: a delete refused with a status number is said as failed, not as done', async () => {
	const r = await page({ deleted: 6 });
	r.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(r.L), 'Delete');
	await settle();
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /Delete failed: the router refused the call \(status 6\)/.test(n.text)),
		JSON.stringify(r.ctx._notices));
	assert.ok(!r.ctx._notices.some((n) => /deleted\./.test(n.text)), 'a refused delete was said as done');
});

test('the box\'s work runs only on the core\'s own ok: a status number or an answer without ok runs nothing', async () => {
	for (const answer of [ 6, {} ]) {
		const state = {};
		const r = await page({ plugin: hooked(state), deleted: answer });
		state.log = r.log;
		r.ctx.showDeleteInstanceModal('main', EV);
		await press(lastModal(r.L), 'Delete');
		await settle();
		assert.equal(state.done, undefined, 'the box\'s work ran after ' + JSON.stringify(answer));
		assert.equal(r.log.filter((e) => e[0] === 'remove_device').length, 0);
	}
});

function said(state) {
	return hooked(state, {
		instanceDialog(kind, api, info) {
			const base = hooked(state).instanceDialog(kind, api, info);
			return Object.assign(base, {
				atProvider: 'Nothing is asked of the service.',
				box: Object.assign(base.box, { on: 'It cannot be undone.', off: 'It stays.', confirm: 'Delete both' })
			});
		}
	});
}

test('a plugin may say what happens at its provider in place of the core\'s clause', async () => {
	const r = await page({ plugin: said({}) });
	r.ctx.showDeleteInstanceModal('main', EV);
	const first = lastModal(r.L).children.filter((c) => c && c.tag === 'p').map(text)[0];
	assert.equal(first, 'The tunnel is taken down, and its interface, firewall objects and settings are removed. ' +
		'Networks routed through it fall back to your other routes. Nothing is asked of the service.');
});

test('the line under the box and the confirm button follow the box', async () => {
	const state = {};
	const r = await page({ plugin: said(state) });
	state.log = r.log;
	r.ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(r.L);
	const box = inputs(m.children, 'checkbox')[0];
	const note = () => text(findAllClass(m.children, 'bw-dialog-extra-note')[0]);
	assert.equal(box.checked, true);
	assert.equal(note(), 'It cannot be undone.');
	assert.deepEqual(buttons(m.children).map(text), [ 'Cancel', 'Delete both' ]);
	box.checked = false;
	(box.listeners.change || []).forEach((fn) => fn({ target: box }));
	assert.equal(note(), 'It stays.');
	assert.deepEqual(buttons(m.children).map(text), [ 'Cancel', 'Delete' ]);
	await press(m, 'Delete');
	await settle();
	assert.deepEqual(state.done, [ false ]);
});
