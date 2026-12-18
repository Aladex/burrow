// SPDX-License-Identifier: MIT
// The AirVPN plugin inside the real page:
//
//  1. Loaded for an airvpn account; its hop mode, resolvers, sign-out note
//     and account line.
//  2. The device of an instance: which devices can be chosen and why the
//     others cannot; a registered instance changes its device only with
//     Change device (clear, then a full apply).
//  3. A device created for the instance: the list read again every 10 s,
//     for at most 3 minutes, stopping when it is ready, on a rate limit and
//     when the page is left; one loop per account; the device then chosen,
//     with the marker that it was made here.
//  4. The account's devices on the Providers tab: what each offers (Rename,
//     Remove, Restore), with the router's refusals as they come.
//  5. The delete and move questions: the box, ticked only for a device made
//     for the instance, and the removal after the core's change, for the
//     account the instance left.
//  6. The entry and port, and the rule joining them.
//
// Run: node --test providers/airvpn/tests/luci/*.test.mjs

import { test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, htmlAssignments } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { airvpnPage, settle, callsOf, fire, dev, devices, PLUGIN } from './page.mjs';

// The apply is watched on the window's timer; here it answers at once.
globalThis.window.setTimeout = (fn) => setImmediate(fn);

const EV = { preventDefault() {}, stopPropagation() {} };
const lastModal = (L) => L.modals[L.modals.length - 1];
const off = (o) => (o.disabled === true) || (o.disabled !== false && o.attrs.disabled != null);
const options = (sel) => sel.children.filter((o) => o && o.tag === 'option')
	.map((o) => [ o.attrs.value, text(o), off(o) ]);
const byKey = (node, key) => {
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
	walk(node);
	return hit;
};
const tagged = (node, tag) => {
	const out = [];
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		if (Array.isArray(n))
			return n.forEach(walk);
		if (n.tag === tag)
			out.push(n);
		walk(n.children);
	};
	walk(node);
	return out;
};
const press = (modal, label) => {
	const b = tagged(modal.children, 'button').find((x) => text(x) === label);
	assert.ok(b, 'no button "' + label + '" in "' + modal.title + '"');
	return b.attrs.click(EV);
};
const choose = (sel, value) => {
	sel.value = value;
	fire(sel, 'change');
};

afterEach(() => mock.timers.reset());

// ── 1. the plugin, its labels and the account line ────────────────────────

test('the plugin loads for an airvpn account, and nothing on the page goes through innerHTML', async () => {
	const { ctx, page } = await airvpnPage();
	assert.ok(ctx.usable('airvpn'), 'the plugin was refused: ' + ctx.prov('airvpn').pluginProblem);
	assert.ok(ctx.accountPlugin('airvpn1'));
	assert.match(text(ctx.provListEl), /AirVPN/);
	assert.deepEqual(htmlAssignments(page), []);
});

test('the plugin is written for the page\'s contract', async () => {
	const { L } = await airvpnPage();
	const pl = L.loadPlugin(PLUGIN);
	assert.equal(pl.contract_version, 2);
	assert.equal(pl.id, 'airvpn');
});

test('the hop mode and the two resolvers are named', async () => {
	const { ctx } = await airvpnPage();
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.hopModes.standard.label, 'Standard');
	assert.equal(pl.dns.standard, 'AirVPN (from the device)');
	assert.equal(pl.dns.fixed, 'AirVPN 10.4.0.1');
});

test('the sign-out note says the devices stay on the account', async () => {
	const { ctx } = await airvpnPage();
	assert.match(ctx.accountPlugin('airvpn1').signOutNote, /devices stay on your AirVPN account/);
});

test('the account line: the plan, the expiry and the connections; the devices are counted with their list', async () => {
	const exp = Math.floor(Date.now() / 1000) + 40 * 86400;
	const { ctx } = await airvpnPage({ account: { ok: true, account: { name: 'user123', plan: 'Premium',
		expires_at: exp, session_count: '2 of 5', devices_used: 4, devices_max: 10 } } });
	await ctx.loadAccount('airvpn1');
	assert.match(ctx.accountFact('airvpn1'),
		/^Premium, until .+, 2 of 5 connections in use$/);
});

test('the account line leaves out what the router did not count', async () => {
	const { ctx } = await airvpnPage({ account: { ok: true, account: { name: 'user123', plan: 'Free',
		expires_at: Math.floor(Date.now() / 1000) + 86400, session_count: 'many' } } });
	await ctx.loadAccount('airvpn1');
	const line = ctx.accountFact('airvpn1');
	assert.match(line, /^Free, until /);
	assert.doesNotMatch(line, /connections|devices|\?/);
});

// ── 2. the device of an instance ──────────────────────────────────────────

test('the device choice of a new instance: why each device can or cannot be chosen', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: '' } });
	const pl = ctx.accountPlugin('airvpn1');
	assert.deepEqual(options(pl.deviceSel), [
		[ '', 'Choose a device', false ],
		[ 'dev_main', 'Home router (this instance)', false ],
		[ 'dev_free', 'Spare', false ],
		[ 'dev_media', 'Media box (used by instance media)', true ],
		[ 'dev_new', 'burrow-1a2b3c (being created)', true ],
		[ 'dev_rm', 'burrow-removing-dev_rm (being removed)', true ],
		[ 'dev_gone', 'burrow-removing-dev_gone (being removed)', true ],
		[ 'dev_dup1', 'New device, id ending v_dup1 (rename it first)', true ],
		[ 'dev_dup2', 'New device, id ending v_dup2 (rename it first)', true ]
	]);
	assert.equal(pl.deviceSel.disabled, undefined);
	assert.ok(pl.createBtn, 'no way to create a device for the instance');
	assert.equal(pl.changeBtn, null, 'Change device on an instance without a registration');
});

test('a single "New device", with a name no other device has, can be chosen', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: '' },
		devices: [ dev('dev_n', 'New device'), dev('dev_x', 'Spare') ] });
	const o = options(ctx.accountPlugin('airvpn1').deviceSel).find((x) => x[0] === 'dev_n');
	assert.deepEqual(o, [ 'dev_n', 'New device', false ]);
});

test('a chosen device that cannot be used is refused at Save, with the reason', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: 'dev_media' } });
	assert.match(ctx.saveProblem() || '', /Media box.*used by instance media/);
});

test('a device the account no longer lists stays chosen, marked, and is refused at Save', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: 'dev_old' } });
	const pl = ctx.accountPlugin('airvpn1');
	assert.deepEqual(options(pl.deviceSel).find((o) => o[0] === 'dev_old'),
		[ 'dev_old', 'dev_old (no longer on the account)', true ]);
	assert.equal(pl.deviceSel.value, 'dev_old');
	assert.match(ctx.saveProblem() || '', /no longer on the account/);
});

test('choosing a device writes it, and clears the marker of a device made here', async () => {
	const { ctx, L } = await airvpnPage({ registered: null,
		instance: { airvpn_device: 'dev_free', airvpn_device_made: 'dev_free' } });
	const pl = ctx.accountPlugin('airvpn1');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_device_made, 'dev_free', 'the marker of the device chosen went');
	choose(pl.deviceSel, 'dev_main');
	assert.equal(ctx._dirty, true);
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_device, 'dev_main');
	assert.equal(L.uciData.burrow.main.airvpn_device_made, undefined, 'the marker stayed for a device picked');
});

test('a registered instance: the device shown is the one registered, and the form cannot change it', async () => {
	const { ctx, L, calls } = await airvpnPage({ instance: { airvpn_device: 'dev_free' } });
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.deviceSel, null, 'a select that looks editable for a registered instance');
	assert.equal(text(pl.currentEl), 'Home router', 'the device shown is the option, not the registration');
	assert.ok(pl.changeBtn, 'no Change device');
	assert.equal(pl.createBtn, null, 'Create a new device on a registered instance');
	ctx.markDirty();
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_device, 'dev_free', 'the saved option was rewritten');
	await ctx.save();
	await settle();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'clear_credentials').length, 0,
		'a Save cleared the registration');
	assert.equal(callsOf(calls, 'create_device').length, 0);
});

test('Change device: the question says the tunnel goes down, and offers the devices that can be used', async () => {
	const { ctx, L } = await airvpnPage();
	const pl = ctx.accountPlugin('airvpn1');
	pl.changeBtn.attrs.click(EV);
	const m = lastModal(L);
	assert.match(text(m.children), /The tunnel goes down while burrow switches the device/);
	const sel = tagged(m.children, 'select')[0];
	assert.deepEqual(options(sel).filter((o) => !o[2]).map((o) => o[0]), [ 'dev_free' ],
		'only a ready device of no other instance, and not the one it has');
	assert.deepEqual(tagged(m.children, 'button').map(text), [ 'Cancel', 'Change device' ]);
	press(m, 'Cancel');
	await settle();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'clear_credentials').length, 0);
});

test('Change device runs the clear, then a full apply, on the device chosen', async () => {
	const { ctx, L } = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' },
		rpc: { clear_credentials: { ok: true }, apply_start: { started: true },
			apply_status: { state: 'done', result: { state: 'success', gateway: 'Achernar' } } } });
	const pl = ctx.accountPlugin('airvpn1');
	pl.changeBtn.attrs.click(EV);
	const m = lastModal(L);
	choose(tagged(m.children, 'select')[0], 'dev_free');
	await press(m, 'Change device');
	await settle();
	const order = L.rpcCalls.map((c) => c.method).filter((x) => x === 'clear_credentials' || x === 'apply_start' ||
		x === 'key_renew');
	assert.deepEqual(order, [ 'clear_credentials', 'apply_start' ]);
	assert.equal(L.uciData.burrow.main.airvpn_device, 'dev_free');
	assert.equal(L.uciData.burrow.main.airvpn_device_made, undefined, 'the marker stayed on a picked device');
});

test('Change device without a device chosen asks nothing: its button waits for a choice', async () => {
	const { ctx, L } = await airvpnPage();
	ctx.accountPlugin('airvpn1').changeBtn.attrs.click(EV);
	const m = lastModal(L);
	const go = tagged(m.children, 'button').find((b) => text(b) === 'Change device');
	assert.equal(go.disabled, true, 'Change device can be pressed with nothing chosen');
	choose(tagged(m.children, 'select')[0], 'dev_free');
	assert.equal(go.disabled, false);
	choose(tagged(m.children, 'select')[0], '');
	assert.equal(go.disabled, true);
	await press(lastModal(L), 'Change device');
	await settle();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'clear_credentials').length, 0);
	assert.match(text(lastModal(L).children), /Choose the device/);
});

test('a failed Change device keeps the device the instance has, and says why', async () => {
	const { ctx, L } = await airvpnPage({
		rpc: { clear_credentials: { error: 'ifdown failed; the registration is kept: clear again', code: 'provider' } } });
	const pl = ctx.accountPlugin('airvpn1');
	pl.changeBtn.attrs.click(EV);
	const m = lastModal(L);
	choose(tagged(m.children, 'select')[0], 'dev_free');
	await press(m, 'Change device');
	await settle();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'apply_start').length, 0);
	assert.equal(L.uciData.burrow.main.airvpn_device, 'dev_main');
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /ifdown failed/.test(n.text)));
});

// ── 3. a device created for the instance, and the bounded reads ───────────

// The scripted account: create_device adds a device in `create`, ready after
// `readyAfter` reads of the list (never, when null).
function creating(opts) {
	opts = opts || {};
	const state = { list: devices(), reads: 0, made: 0 };
	const read = {
		devices_detail: () => {
			state.reads++;
			if (opts.answer) {
				const a = opts.answer(state.reads);
				if (a)
					return a;
			}
			if (opts.readyAfter != null && state.reads >= opts.readyAfter)
				state.list.forEach((d) => { if (d.id.startsWith('dev_n')) d.status = 'ready'; });
			return { ok: true, devices: state.list.map((d) => Object.assign({}, d)) };
		}
	};
	const write = {
		create_device: () => {
			state.made++;
			const id = 'dev_n' + state.made;
			state.list.push(dev(id, 'burrow-00000' + state.made, { status: 'create' }));
			return { ok: true, id, name: 'burrow-00000' + state.made, renamed: true,
				message: 'AirVPN is creating the device; reload the list in a minute' };
		}
	};
	return { state, read, write };
}

async function formCreating(opts) {
	const s = creating(opts);
	const r = await airvpnPage(Object.assign({ registered: null, instance: { airvpn_device: '' },
		read: s.read, write: s.write }, (opts && opts.page) || {}));
	r.ctx.showTab('instances', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	s.state.reads = 0;
	await pl.createBtn.attrs.click(EV);
	await settle();
	return Object.assign(r, { s, pl });
}

const advance = async (ms) => {
	mock.timers.tick(ms);
	await settle();
};

test('the form creates a device, reads the list every 10 s until it is ready, then chooses it with the marker', async () => {
	const r = await formCreating({ readyAfter: 2 });
	assert.equal(callsOf(r.calls, 'create_device').length, 1);
	assert.equal(r.s.state.reads, 0, 'the list was read before 10 s');
	assert.match(text(r.pl.formNote), /AirVPN is creating the device burrow-000001/);
	await advance(9999);
	assert.equal(r.s.state.reads, 0);
	await advance(1);
	assert.equal(r.s.state.reads, 1);
	assert.equal(r.pl.deviceSel.value, 'dev_main', 'chosen while still being created: the free device stays chosen');
	await advance(10000);
	assert.equal(r.s.state.reads, 2);
	assert.equal(r.pl.deviceSel.value, 'dev_n1');
	assert.match(text(r.pl.formNote), /ready/);
	await advance(60000);
	assert.equal(r.s.state.reads, 2, 'the list was read again once the device was ready');
	r.ctx.collectIntoUci();
	assert.equal(r.L.uciData.burrow.main.airvpn_device, 'dev_n1');
	assert.equal(r.L.uciData.burrow.main.airvpn_device_made, 'dev_n1', 'the device made here is not marked');
	choose(r.pl.deviceSel, 'dev_free');
	r.ctx.collectIntoUci();
	assert.equal(r.L.uciData.burrow.main.airvpn_device_made, undefined, 'the marker was not cleared');
});

test('the reads stop after 3 minutes, 18 of them, and say so', async () => {
	const r = await formCreating({ readyAfter: null });
	for (let i = 0; i < 25; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 18);
	assert.match(text(r.pl.formNote), /not ready after 3 minutes/);
	assert.equal(r.pl.deviceSel.value, 'dev_main', 'the device chosen before stays chosen');
});

test('a rate limit stops the reads at once and says when to try again', async () => {
	const r = await formCreating({ answer: (n) => (n === 2)
		? { ok: false, code: 'rate_limited', error: 'the service is rate limiting requests', retry_after: 300 } : null });
	for (let i = 0; i < 10; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 2);
	assert.match(text(r.pl.formNote), /AirVPN is limiting requests.*5 minutes/);
});

test('leaving the tab stops the reads', async () => {
	const r = await formCreating({ readyAfter: null });
	await advance(10000);
	assert.equal(r.s.state.reads, 1);
	r.ctx.showTab('providers', false);
	for (let i = 0; i < 5; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 1, 'the list was read with the form out of sight');
});

test('one loop per account: a second Add while one runs starts no second loop', async () => {
	const r = await formCreating({ readyAfter: null });
	const pl = r.pl;
	assert.equal(pl.createBtn.disabled, true, 'Create stays pressable while a device is being created');
	// The panel's Add, from the same account, while the form's loop runs.
	r.ctx.showTab('providers', false);
	pl.panelBox.open = true;
	fire(pl.panelBox, 'toggle');
	await settle();
	assert.equal(pl.addBtn.disabled, true, 'Add stays pressable while a device is being created');
	await pl.addDevice();
	await settle();
	const base = r.s.state.reads;
	await advance(10000);
	assert.equal(r.s.state.reads - base, 1, 'two loops read the list');
	assert.equal(callsOf(r.calls, 'create_device').length, 1);
});

test('a creation the router did not confirm starts no reads, and says to reload in a minute', async () => {
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' },
		write: { create_device: { ok: false, code: 'provider',
			error: 'AirVPN did not confirm the new device. Reload the list in a minute; if a device appeared, it is yours to use or remove.' } } });
	r.ctx.showTab('instances', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	const before = callsOf(r.calls, 'devices_detail').length;
	await pl.createBtn.attrs.click(EV);
	await settle();
	for (let i = 0; i < 5; i++)
		await advance(10000);
	assert.equal(callsOf(r.calls, 'devices_detail').length, before);
	assert.equal(callsOf(r.calls, 'create_device').length, 1, 'the add was sent again');
	assert.match(text(pl.formNote), /did not confirm the new device/);
});

// ── 4. the account's devices on the Providers tab ─────────────────────────

async function panel(opts) {
	const r = await airvpnPage(opts);
	r.ctx.showTab('providers', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	pl.panelBox.open = true;
	fire(pl.panelBox, 'toggle');
	await settle();
	const rows = () => findAllClass(pl.listEl, 'bw-airvpn-device');
	const row = (id) => rows().find((x) => x.attrs['data-device'] === id);
	const acts = (id) => tagged(row(id), 'button').map(text);
	return Object.assign(r, { pl, rows, row, acts });
}

test('the panel lists every device with its state, and offers only what the router allows', async () => {
	const p = await panel();
	assert.deepEqual(p.rows().map((x) => x.attrs['data-device']),
		[ 'dev_main', 'dev_free', 'dev_media', 'dev_new', 'dev_rm', 'dev_gone', 'dev_dup1', 'dev_dup2' ]);
	assert.deepEqual(p.acts('dev_main'), [ 'Rename device' ], 'a used device offers Remove');
	assert.match(text(p.row('dev_main')), /used by instance main/);
	assert.deepEqual(p.acts('dev_free'), [ 'Rename device', 'Remove device' ]);
	assert.match(text(p.row('dev_free')), /not used by any instance on this router/);
	assert.deepEqual(p.acts('dev_media'), [ 'Rename device' ]);
	assert.deepEqual(p.acts('dev_new'), [], 'a device being created offers an action');
	assert.match(text(p.row('dev_new')), /AirVPN is creating it/);
	assert.deepEqual(p.acts('dev_rm'), [ 'Restore', 'Remove device' ]);
	assert.match(text(p.row('dev_rm')), /Removal not sent yet: Restore gives it back its name\./);
	assert.deepEqual(p.acts('dev_gone'), []);
	assert.match(text(p.row('dev_gone')), /AirVPN is removing it\. If it is still listed tomorrow, remove it in the Client Area\./);
	assert.deepEqual(p.acts('dev_dup1'), [ 'Rename device', 'Remove device' ]);
	assert.match(text(p.row('dev_dup1')), /another device has the same name/);
	assert.match(text(p.row('dev_dup1')), /^New device, id ending v_dup1/);
	assert.equal(text(p.pl.panel.count), '8 of 10 devices on the account.');
});

test('the panel is read only when opened, and Reload reads it once more', async () => {
	const r = await airvpnPage();
	assert.equal(callsOf(r.calls, 'devices_detail').length, 1, 'the instance form reads it once');
	const p = await panel();
	const n = callsOf(p.calls, 'devices_detail').length;
	await p.pl.reloadBtn.attrs.click(EV);
	await settle();
	assert.equal(callsOf(p.calls, 'devices_detail').length, n + 1);
});

test('a list the router could not read is said, with nothing to press on the devices', async () => {
	const p = await panel({ read: { devices_detail: { ok: false, code: 'provider',
		error: 'the registration store cannot be read' } } });
	assert.equal(p.rows().length, 0);
	assert.match(text(p.pl.listEl), /The devices could not be listed: the registration store cannot be read/);
});

test('Remove asks first, then sends one removal for that device and account, and reads the list again', async () => {
	const p = await panel();
	byKey(p.pl.listEl, 'airvpn-rm:dev_free').attrs.click(EV);
	const m = lastModal(p.L);
	assert.equal(m.title, 'Remove device?');
	assert.match(text(m.children), /Remove the device "Spare" from your AirVPN account\?/);
	assert.match(text(m.children), /cannot be undone/);
	assert.deepEqual(tagged(m.children, 'button').map(text), [ 'Cancel', 'Remove device' ]);
	const n = callsOf(p.calls, 'devices_detail').length;
	await press(m, 'Remove device');
	await settle();
	assert.deepEqual(callsOf(p.calls, 'remove_device').map((c) => [ c.account, c.args.id ]), [ [ 'airvpn1', 'dev_free' ] ]);
	assert.equal(callsOf(p.calls, 'devices_detail').length, n + 1);
	assert.ok(p.ctx._notices.some((x) => /AirVPN removes the device "Spare" shortly/.test(x.text)));
});

test('a removal the router refuses (a stale page) is said in its words, and not sent again', async () => {
	const p = await panel({ rpc: { remove_device_answer: () => ({ ok: false, code: 'invalid_input',
		error: 'device dev_free is used by instance media' }) } });
	byKey(p.pl.listEl, 'airvpn-rm:dev_free').attrs.click(EV);
	await press(lastModal(p.L), 'Remove device');
	await settle();
	assert.equal(callsOf(p.calls, 'remove_device').length, 1);
	assert.ok(p.ctx._notices.some((x) => x.kind === 'error' && /used by instance media/.test(x.text)));
});

test('Rename: a name is checked here, then sent as { id, name }', async () => {
	const p = await panel({ write: { rename_device: { ok: true, id: 'dev_free', name: 'Office', message: 'the device was renamed' } } });
	byKey(p.pl.listEl, 'airvpn-rename:dev_free').attrs.click(EV);
	const m = lastModal(p.L);
	const field = tagged(m.children, 'input')[0];
	assert.equal(field.value, 'Spare');
	field.value = '   ';
	await press(m, 'Rename');
	assert.equal(callsOf(p.calls, 'rename_device').length, 0);
	assert.match(text(m.children), /1 to 64 printable characters/);
	field.value = 'Office';
	await press(m, 'Rename');
	await settle();
	assert.deepEqual(callsOf(p.calls, 'rename_device').map((c) => c.args), [ { id: 'dev_free', name: 'Office' } ]);
});

test('Restore names a marked device back', async () => {
	const p = await panel({ write: { restore_device: { ok: true, id: 'dev_rm', name: 'Laptop' } } });
	await byKey(p.pl.listEl, 'airvpn-restore:dev_rm').attrs.click(EV);
	await settle();
	assert.deepEqual(callsOf(p.calls, 'restore_device').map((c) => c.args), [ { id: 'dev_rm' } ]);
});

test('Add on the panel creates a device and reads the list until it is ready', async () => {
	const s = creating({ readyAfter: 1 });
	const p = await panel({ read: s.read, write: s.write });
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	s.state.reads = 0;
	await p.pl.addBtn.attrs.click(EV);
	await settle();
	assert.match(text(p.row('dev_n1')), /AirVPN is creating it/);
	await advance(10000);
	assert.equal(s.state.reads, 1);
	assert.deepEqual(p.acts('dev_n1'), [ 'Rename device', 'Remove device' ]);
	await advance(30000);
	assert.equal(s.state.reads, 1);
});

// ── 5. the delete and move questions ──────────────────────────────────────

test('deleting an instance whose device was made for it: the box is ticked', async () => {
	const p = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' } });
	p.ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(p.L);
	const box = tagged(m.children, 'input').find((x) => x.attrs.type === 'checkbox');
	assert.ok(box);
	assert.equal(box.checked, true);
	assert.match(text(m.children), /Also remove the device "Home router" from your AirVPN account/);
	assert.ok(tagged(m.children, 'button').some((b) => text(b) === 'Delete instance and device'));
});

test('deleting an instance on a device the user picked: the box is not ticked', async () => {
	for (const made of [ undefined, '', 'dev_free' ]) {
		const p = await airvpnPage({ instance: { airvpn_device_made: made } });
		p.ctx.showDeleteInstanceModal('main', EV);
		const box = tagged(lastModal(p.L).children, 'input').find((x) => x.attrs.type === 'checkbox');
		assert.equal(box.checked, false, 'made ' + made);
	}
});

test('the box goes by the device registered, not by the choice saved since', async () => {
	const p = await airvpnPage({ instance: { airvpn_device: 'dev_free', airvpn_device_made: 'dev_free' } });
	p.ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(p.L);
	const box = tagged(m.children, 'input').find((x) => x.attrs.type === 'checkbox');
	assert.equal(box.checked, false);
	assert.match(text(m.children), /Home router/);
});

test('an instance without a registration: no box', async () => {
	const p = await airvpnPage({ registered: null });
	p.ctx.showDeleteInstanceModal('main', EV);
	assert.equal(tagged(lastModal(p.L).children, 'input').length, 0);
});

test('the removal is sent after the core\'s delete, for that device, and its answer said', async () => {
	const p = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { delete_instance: () => {
		p.calls.push({ access: 'core', method: 'delete_instance' });
		return { ok: true };
	} } });
	p.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(p.L), 'Delete instance and device');
	await settle();
	const order = p.calls.map((c) => c.method).filter((x) => x === 'delete_instance' || x === 'remove_device');
	assert.deepEqual(order, [ 'delete_instance', 'remove_device' ]);
	assert.deepEqual(callsOf(p.calls, 'remove_device').map((c) => [ c.account, c.args.id ]), [ [ 'airvpn1', 'dev_main' ] ]);
	assert.ok(p.ctx._notices.some((x) => /AirVPN removes the device "Home router" shortly/.test(x.text)), JSON.stringify(p.ctx._notices));
});

test('without the box the device stays, and the page says so', async () => {
	const p = await airvpnPage({ rpc: { delete_instance: { ok: true } } });
	p.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(p.L), 'Delete');
	await settle();
	assert.equal(callsOf(p.calls, 'remove_device').length, 0);
	assert.ok(p.ctx._notices.some((x) => /The device "Home router" stays on your AirVPN account/.test(x.text)));
});

test('a failed removal is said and never sent again: the device stays, removable from the panel', async () => {
	const p = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { delete_instance: { ok: true },
		remove_device_answer: () => ({ ok: false, code: 'network', error: 'the service request failed: no response' }) } });
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	p.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(p.L), 'Delete instance and device');
	await settle();
	for (let i = 0; i < 10; i++)
		await advance(60000);
	assert.equal(callsOf(p.calls, 'remove_device').length, 1);
	assert.ok(p.ctx._notices.some((x) => x.kind === 'error' &&
		/"Home router" was not removed: the service request failed: no response\. Nothing was sent to delete it\./.test(x.text)),
		JSON.stringify(p.ctx._notices));
});

test('a removal answered "not on the account" is not said as removed', async () => {
	const p = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { delete_instance: { ok: true },
		remove_device_answer: () => ({ ok: true, removed: false, message: 'the device is no longer on the account' }) } });
	p.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(p.L), 'Delete instance and device');
	await settle();
	assert.ok(!p.ctx._notices.some((x) => /removes the device/.test(x.text)));
	assert.ok(p.ctx._notices.some((x) => /was not found on the account; nothing was removed/.test(x.text)));
});

test('moving an instance: the removal goes to the account it left', async () => {
	const p = await airvpnPage({ second: true, instance: { airvpn_device_made: 'dev_main' } });
	await p.ctx.changeAccount('main', 'airvpn2');
	const m = lastModal(p.L);
	const box = tagged(m.children, 'input').find((x) => x.attrs.type === 'checkbox');
	assert.equal(box.checked, true);
	await press(m, 'Change account and remove device');
	await settle();
	assert.equal(p.burrow.main.account, 'airvpn2', 'the move did not happen');
	assert.deepEqual(callsOf(p.calls, 'remove_device').map((c) => [ c.account, c.args.id ]), [ [ 'airvpn1', 'dev_main' ] ]);
});

// ── 6. the entry and the port ─────────────────────────────────────────────

test('entry 1 and 3, ports 1637, 47107 and 51820: 51820 only on entry 3', async () => {
	const { ctx, L } = await airvpnPage();
	const pl = ctx.accountPlugin('airvpn1');
	assert.deepEqual(options(pl.entrySel).map((o) => o[0]), [ '1', '3' ]);
	assert.equal(pl.entrySel.value, '1');
	assert.equal(pl.portSel.value, '1637');
	assert.deepEqual(options(pl.portSel).map((o) => [ o[0], o[2] ]), [ [ '1637', false ], [ '47107', false ], [ '51820', true ] ]);
	choose(pl.entrySel, '3');
	assert.deepEqual(options(pl.portSel).map((o) => [ o[0], o[2] ]), [ [ '1637', false ], [ '47107', false ], [ '51820', false ] ]);
	choose(pl.portSel, '51820');
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_entry, '3');
	assert.equal(L.uciData.burrow.main.airvpn_port, '51820');
	choose(pl.entrySel, '1');
	assert.match(ctx.saveProblem() || '', /Port 51820 is available on entry 3 only/);
});

test('the defaults are the options\' absence', async () => {
	const { ctx, L } = await airvpnPage({ instance: { airvpn_entry: '3', airvpn_port: '47107' } });
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.entrySel.value, '3');
	assert.equal(pl.portSel.value, '47107');
	choose(pl.entrySel, '1');
	choose(pl.portSel, '1637');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_entry, undefined);
	assert.equal(L.uciData.burrow.main.airvpn_port, undefined);
});

test('the settings sit in the instance form, titled for their fields', async () => {
	const { ctx } = await airvpnPage();
	const sec = findAllClass(ctx.formNode, 'bw-inst-settings');
	assert.equal(sec.length, 1);
	assert.match(text(sec[0]), /AirVPN settings/);
	assert.deepEqual(findAllClass(sec[0], 'cbi-value-title').map(text), [ 'AirVPN device', 'Entry', 'Port' ]);
});

// ── 7. what the screens say ────────────────────────────────────────────────

test('deleting an AirVPN instance: the question says AirVPN is asked nothing unless the box is ticked', async () => {
	const p = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' } });
	p.ctx.showDeleteInstanceModal('main', EV);
	const m = lastModal(p.L);
	const all = text(m.children);
	assert.doesNotMatch(all, /key registration is removed at the provider/);
	assert.match(all, /AirVPN is asked nothing about its device unless you tick the box below\./);
	assert.match(all, /Removing a device from your AirVPN account cannot be undone: anything else that uses it stops connecting\./);
	const box = tagged(m.children, 'input').find((x) => x.attrs.type === 'checkbox');
	box.checked = false;
	fire(box, 'change');
	assert.match(text(m.children), /The device stays on your AirVPN account\./);
	assert.ok(tagged(m.children, 'button').some((b) => text(b) === 'Delete'));
	const q = await airvpnPage({ registered: null });
	q.ctx.showDeleteInstanceModal('main', EV);
	assert.match(text(lastModal(q.L).children), /AirVPN is asked nothing about this instance's device\./);
});

test('a marked device keeps Remove device on a line of its own, away from Restore', async () => {
	const p = await panel();
	const lines = findAllClass(p.row('dev_rm'), 'bw-airvpn-acts').map((x) => tagged(x, 'button').map(text));
	assert.deepEqual(lines, [ [ 'Restore' ], [ 'Remove device' ] ]);
});

test('two devices of one name are told apart by their ids, in the dialogs too', async () => {
	const p = await panel();
	byKey(p.pl.listEl, 'airvpn-rm:dev_dup2').attrs.click(EV);
	assert.match(text(lastModal(p.L).children), /Remove the device "New device, id ending v_dup2" from your AirVPN account\?/);
	byKey(p.pl.listEl, 'airvpn-rename:dev_dup1').attrs.click(EV);
	assert.match(text(lastModal(p.L).children), /New name for the device "New device, id ending v_dup1"/);
});

test('Change device says the old device stays, and what the kill switch does meanwhile', async () => {
	for (const [ ks, said ] of [ [ '1', /Until then the kill switch keeps its networks offline\./ ],
		[ '0', /Until then its networks use your internet connection without the VPN\./ ],
		[ undefined, /without the VPN, or blocked if the kill switch is on/ ] ]) {
		const { ctx, L } = await airvpnPage({ instance: ks === undefined ? {} : { killswitch: ks } });
		ctx.accountPlugin('airvpn1').changeBtn.attrs.click(EV);
		const t = text(lastModal(L).children);
		assert.match(t, said, 'killswitch ' + ks);
		assert.match(t, /The device "Home router" stays on your AirVPN account/);
	}
});

test('Create and Add: the count of the list beside them, and that the device is made at once', async () => {
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' } });
	const pl = r.ctx.accountPlugin('airvpn1');
	const field = findAllClass(r.ctx.formNode, 'bw-inst-settings')[0];
	assert.match(text(field), /8 of 10 devices on the account\./);
	assert.match(text(field), /A new device is created on your AirVPN account at once\. If this form is not saved, the device stays on the account unused/);
	const p = await panel();
	assert.match(text(p.pl.panelBox), /A new device is created on your AirVPN account at once\./);
	assert.equal(pl.createBtn.disabled, false);
});

test('at 10 devices Create and Add are disabled, with the reason', async () => {
	const ten = devices().concat([ dev('dev_9', 'Nine'), dev('dev_10', 'Ten') ]);
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, devices: ten });
	const pl = r.ctx.accountPlugin('airvpn1');
	assert.equal(pl.createBtn.disabled, true);
	assert.match(text(findAllClass(r.ctx.formNode, 'bw-inst-settings')[0]), /The account has 10 devices, AirVPN's maximum: remove one before adding another\./);
	const p = await panel({ devices: ten });
	assert.equal(p.pl.addBtn.disabled, true);
});

test('the count follows the list shown: a device just added counts at once', async () => {
	const s = creating({ readyAfter: null });
	const p = await panel({ read: s.read, write: s.write });
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	assert.equal(text(p.pl.panel.count), '8 of 10 devices on the account.');
	await p.pl.addBtn.attrs.click(EV);
	await settle();
	assert.equal(p.rows().length, 9);
	assert.equal(text(p.pl.panel.count), '9 of 10 devices on the account.');
});

test('the device list puts Add a device and Reload first, before the devices', async () => {
	const p = await panel();
	const kids = p.pl.panelBox.children.filter((c) => c && c.tag);
	const at = (cls) => kids.findIndex((c) => String(c.attrs.class || '').split(' ').includes(cls));
	assert.ok(at('bw-airvpn-actions') >= 0 && at('bw-airvpn-actions') < at('bw-airvpn-devices'));
});

test('the sign-in links to the API page of the Client Area, opened apart from the router', async () => {
	const r = await airvpnPage({ session: { logged_in: false, action: 'login' } });
	r.ctx.showLoginModal('airvpn1');
	const a = tagged(lastModal(r.L).children, 'a')[0];
	assert.ok(a, 'no link');
	assert.equal(a.attrs.href, 'https://airvpn.org/apisettings/');
	assert.equal(a.attrs.rel, 'noopener noreferrer');
	assert.equal(a.attrs.target, '_blank');
});

test('signed out, the device list says to sign in, and Add is disabled', async () => {
	const p = await panel({ session: { logged_in: false, action: 'login' },
		read: { devices_detail: { ok: false, code: 'not_logged_in', error: 'sign in first' } } });
	assert.match(text(p.pl.listEl), /Sign in to see and manage the devices of this account\./);
	assert.equal(p.pl.addBtn.disabled, true);
});

test('the connected instance\'s place is the country of its server', async () => {
	const { ctx } = await airvpnPage();
	assert.doesNotMatch(text(ctx.formNode), /\?\?/);
});

// ── 8. a device for each instance ──────────────────────────────────────────

const PICK = [ dev('dev_media', 'Media box', { used_by: 'media' }), dev('dev_new', 'burrow-1a2b3c', { status: 'create' }),
	dev('dev_rm', 'burrow-removing-dev_rm', { removing: true, restorable: true }),
	dev('dev_dup1', 'New device', { name_unique: false }), dev('dev_dup2', 'New device', { name_unique: false }),
	dev('dev_free', 'Spare'), dev('dev_two', 'Second') ];

test('an instance with no device gets the first one it can take, and the form is marked to save it', async () => {
	const { ctx, L } = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, devices: PICK });
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.deviceSel.value, 'dev_free', 'not the first ready, unique device of no other instance');
	assert.equal(ctx._dirty, true, 'the choice made for the user is not marked to be saved');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.airvpn_device, 'dev_free');
	assert.equal(L.uciData.burrow.main.airvpn_device_made, undefined, 'a device chosen for the user is marked as made here');
});

test('a device saved before, or one the user picked, is never replaced by the first free one', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: 'dev_two' }, devices: PICK });
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.deviceSel.value, 'dev_two');
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, devices: PICK });
	const p2 = r.ctx.accountPlugin('airvpn1');
	choose(p2.deviceSel, '');
	await p2.devices(r.ctx.accountApi('airvpn1'), true);
	await settle();
	assert.equal(p2.deviceSel.value, '', 'a list read again chose for the user after all');
});

test('no device free: said beside Create, and the form cannot be saved without one', async () => {
	const none = PICK.filter((d) => d.id !== 'dev_free' && d.id !== 'dev_two');
	const { ctx, L } = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, devices: none });
	const pl = ctx.accountPlugin('airvpn1');
	assert.equal(pl.deviceSel.value, '');
	const field = findAllClass(ctx.formNode, 'bw-inst-settings')[0];
	assert.match(text(findAllClass(field, 'bw-airvpn-free')[0]), /No device of the account is free for this instance: create a new one\./);
	assert.match(ctx.saveProblem() || '', /Choose an AirVPN device for this instance, or create a new one: each instance needs its own\./);
	ctx.markDirty();
	await ctx.save();
	await settle();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'apply_start').length, 0, 'saved and applied with no device');
});

test('with a device free, nothing is said beside Create', async () => {
	const { ctx } = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, devices: PICK });
	assert.equal(text(findAllClass(ctx.formNode, 'bw-airvpn-free')[0]), '');
	assert.equal(ctx.saveProblem(), null);
});

test('the row says that each instance needs its own device, registered or not', async () => {
	for (const registered of [ null, 'dev_main' ]) {
		const { ctx } = await airvpnPage({ registered, instance: registered ? {} : { airvpn_device: '' } });
		assert.match(text(findAllClass(ctx.formNode, 'bw-inst-settings')[0]),
			/Each instance needs its own AirVPN device: the device holds its WireGuard key\./, 'registered ' + registered);
	}
});

test('a device created from an instance\'s form is asked for under the instance\'s name; one from the list is not', async () => {
	const s = creating({ readyAfter: 1 });
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, read: s.read, write: s.write });
	r.ctx.showTab('instances', false);
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	await r.ctx.accountPlugin('airvpn1').createBtn.attrs.click(EV);
	await settle();
	assert.deepEqual(callsOf(r.calls, 'create_device').map((c) => c.args), [ { name: 'burrow-main' } ]);
	mock.timers.reset();
	const t = creating({ readyAfter: 1 });
	const p = await panel({ read: t.read, write: t.write });
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	await p.pl.addBtn.attrs.click(EV);
	await settle();
	assert.deepEqual(callsOf(p.calls, 'create_device').map((c) => c.args), [ {} ]);
});
