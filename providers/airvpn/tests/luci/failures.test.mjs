// SPDX-License-Identifier: MIT
// The AirVPN plugin when things go wrong, inside the real page:
//
//  1. A device name with markup stays text, in every dialog's heading too
//     (ui.showModal builds its heading as LuCI does).
//  2. A refused call (rpc.declare() answers it with a status number), an
//     error and a call that never reached the router stop Change device
//     before the apply and a delete before the device's removal.
//  3. The API key leaves the page once the router has answered.
//  4. Rename and Restore whose call did not reach the router are said and
//     not sent again.
//  5. A read of the list that fails ends the wait for a new device with the
//     router's words.
//  6. Leaving the page ends the wait at once; coming back to it, a new wait
//     works.
//
// Run: node --test providers/airvpn/tests/luci/*.test.mjs

import { test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { text, htmlAssignments, findOneClass } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { airvpnPage, settle, callsOf, fire, fireWindow, dev, devices } from './page.mjs';

globalThis.window.setTimeout = (fn) => setImmediate(fn);

const EV = { preventDefault() {}, stopPropagation() {} };
const MARKUP = '<img src=x onerror=alert(1)>';
const KEY = 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6';
const lastModal = (L) => L.modals[L.modals.length - 1];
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
const press = (modal, label) => {
	const b = tagged(modal.children, 'button').find((x) => text(x) === label);
	assert.ok(b, 'no button "' + label + '" in "' + modal.title + '"');
	return b.attrs.click(EV);
};
const choose = (sel, value) => {
	sel.value = value;
	fire(sel, 'change');
};
const advance = async (ms) => {
	mock.timers.tick(ms);
	await settle();
};

afterEach(() => mock.timers.reset());

async function panel(r) {
	r.ctx.showTab('providers', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	pl.panelBox.open = true;
	fire(pl.panelBox, 'toggle');
	await settle();
	return pl;
}

// ── 1. markup in a device's name ──────────────────────────────────────────

test('a device name with markup is text in every dialog and its heading, and nowhere innerHTML', async () => {
	const list = [ dev('dev_x', MARKUP), dev('dev_main', MARKUP + 'main', { used_by: 'main' }),
		dev('dev_rm', 'burrow-removing-dev_rm', { removing: true, restorable: true }) ];
	const r = await airvpnPage({ second: true, devices: list, instance: { airvpn_device_made: 'dev_main' } });
	const pl = await panel(r);
	byKey(pl.listEl, 'airvpn-rename:dev_x').attrs.click(EV);
	byKey(pl.listEl, 'airvpn-rm:dev_x').attrs.click(EV);
	r.ctx.showTab('instances', false);
	pl.changeBtn.attrs.click(EV);
	r.ctx.showDeleteInstanceModal('main', EV);
	await r.ctx.changeAccount('main', 'airvpn2');
	assert.equal(r.L.modals.length, 5, 'a dialog did not open');
	const shown = r.L.modals.map((m) => text(m.children)).join('\n');
	assert.ok(shown.includes(MARKUP), 'the name is not in the dialogs as text');
	const assigned = r.L.modals.flatMap((m) => htmlAssignments(m.heading).concat(htmlAssignments(m.children)))
		.concat(htmlAssignments(r.page));
	assert.deepEqual(assigned.filter((h) => h.includes('<') || h.includes('img')), [],
		'markup reached innerHTML');
	for (const m of r.L.modals)
		assert.ok(!String(m.title).includes(MARKUP), 'a heading carries the device\'s name: ' + m.title);
});

// ── 2. refusals and calls that did not reach the router ───────────────────

async function changeTo(r, id) {
	r.ctx.accountPlugin('airvpn1').changeBtn.attrs.click(EV);
	const m = lastModal(r.L);
	choose(tagged(m.children, 'select')[0], id);
	await press(m, 'Change device');
	await settle();
}

for (const [ what, answer ] of [ [ 'a refused call (status 6)', 6 ], [ 'an error', { error: 'busy', code: 'busy' } ],
	[ 'an answer without ok', {} ], [ 'a call that did not reach the router', () => Promise.reject(new Error('XHR failed')) ] ]) {
	test('Change device stops at ' + what + ' of the clear: no apply, the device as it was, and it is said', async () => {
		const r = await airvpnPage({ rpc: { clear_credentials: answer } });
		await changeTo(r, 'dev_free');
		assert.equal(r.L.rpcCalls.filter((c) => c.method === 'apply_start').length, 0, 'an apply after a failed clear');
		assert.equal(r.burrow.main.airvpn_device, 'dev_main', 'the new device stayed in the options');
		assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /could not be cleared/.test(n.text)),
			JSON.stringify(r.ctx._notices));
		assert.ok(!r.ctx._notices.some((n) => /Connected via/.test(n.text)));
	});
}

test('Change device stops when the status cannot be read: nothing written, nothing cleared', async () => {
	const r = await airvpnPage({ rpc: { status: 6 } });
	await changeTo(r, 'dev_free');
	assert.equal(r.L.rpcCalls.filter((c) => c.method === 'clear_credentials').length, 0);
	assert.equal(r.burrow.main.airvpn_device, 'dev_main');
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /status 6/.test(n.text)), JSON.stringify(r.ctx._notices));
});

for (const [ what, answer ] of [ [ 'a refused call (status 6)', 6 ], [ 'an error', { error: 'busy', code: 'busy' } ],
	[ 'a call that did not reach the router', () => Promise.reject(new Error('XHR failed')) ] ]) {
	test('a delete answered with ' + what + ' sends no removal and is not said as done', async () => {
		const r = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { delete_instance: answer } });
		r.ctx.showDeleteInstanceModal('main', EV);
		await press(lastModal(r.L), 'Delete instance and device');
		await settle();
		assert.equal(callsOf(r.calls, 'remove_device').length, 0, 'the device was removed after a failed delete');
		assert.ok(!r.ctx._notices.some((n) => /deleted\./.test(n.text)), JSON.stringify(r.ctx._notices));
		assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /Delete failed/.test(n.text)), JSON.stringify(r.ctx._notices));
	});
}

test('a delete the core answers without its ok sends no removal', async () => {
	const r = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { delete_instance: {} } });
	r.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(r.L), 'Delete instance and device');
	await settle();
	assert.equal(callsOf(r.calls, 'remove_device').length, 0);
});

test('a move refused with a status number sends no removal', async () => {
	const r = await airvpnPage({ second: true, instance: { airvpn_device_made: 'dev_main' },
		rpc: { set_instance_account: (inst, aid, confirm, preview) => preview
			? { ok: true, preview: true, plan: { set: {}, unset: [], notes: [] }, needs: [] } : 6 } });
	await r.ctx.changeAccount('main', 'airvpn2');
	await press(lastModal(r.L), 'Change account and remove device');
	await settle();
	assert.equal(callsOf(r.calls, 'remove_device').length, 0);
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /status 6/.test(n.text)), JSON.stringify(r.ctx._notices));
});

// ── 3. the API key leaves the page ────────────────────────────────────────

function inputsHolding(r, value) {
	return tagged([ r.page ].concat(r.L.modals.map((m) => m.children)), 'input').filter((i) => i.value === value);
}

for (const [ what, login ] of [ [ 'a sign-in', { ok: true } ],
	[ 'a refused key', { ok: false, error: 'the service refused the API key', code: 'bad_credentials' } ],
	[ 'a call that did not reach the router', () => Promise.reject(new Error('XHR failed')) ] ]) {
	test('after ' + what + ' no field of the page holds the key', async () => {
		const r = await airvpnPage({ session: { logged_in: false, action: 'login' }, rpc: { login } });
		r.ctx.showLoginModal('airvpn1');
		const m = lastModal(r.L);
		const field = tagged(m.children, 'input')[0];
		field.value = KEY;
		await findOneClass(m.children, 'bw-login-go').attrs.click(EV);
		await settle();
		assert.equal(r.L.rpcCalls.filter((c) => c.method === 'login').length, 1);
		assert.deepEqual(inputsHolding(r, KEY), [], 'the key is still in a field');
	});
}

// ── 4. Rename and Restore that did not reach the router ───────────────────

test('a rename whose call did not reach the router is said, and not sent again', async () => {
	const r = await airvpnPage({ write: { rename_device: () => Promise.reject(new Error('XHR failed')) } });
	const pl = await panel(r);
	byKey(pl.listEl, 'airvpn-rename:dev_free').attrs.click(EV);
	const m = lastModal(r.L);
	tagged(m.children, 'input')[0].value = 'Office';
	await press(m, 'Rename');
	await settle();
	assert.equal(callsOf(r.calls, 'rename_device').length, 1);
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /did not answer the rename: XHR failed/.test(n.text)),
		JSON.stringify(r.ctx._notices));
});

test('a restore whose call did not reach the router is said, and not sent again', async () => {
	const r = await airvpnPage({ write: { restore_device: () => Promise.reject(new Error('XHR failed')) } });
	const pl = await panel(r);
	await byKey(pl.listEl, 'airvpn-restore:dev_rm').attrs.click(EV);
	await settle();
	assert.equal(callsOf(r.calls, 'restore_device').length, 1);
	assert.ok(r.ctx._notices.some((n) => n.kind === 'error' && /did not answer the restore: XHR failed/.test(n.text)),
		JSON.stringify(r.ctx._notices));
});

test('a removal whose call did not reach the router is not said as one that left the device alone', async () => {
	const r = await airvpnPage({ rpc: { remove_device: () => Promise.reject(new Error('XHR failed')) } });
	const pl = await panel(r);
	byKey(pl.listEl, 'airvpn-rm:dev_free').attrs.click(EV);
	await press(lastModal(r.L), 'Remove device');
	await settle();
	assert.ok(r.ctx._notices.some((n) => /refused or did not confirm the removal of the device "Spare": XHR failed/.test(n.text) && /shows whether it is still there/.test(n.text)),
		JSON.stringify(r.ctx._notices));
	assert.ok(!r.ctx._notices.some((n) => /Nothing was sent/.test(n.text)));
});

test('a removal whose answer was lost is not said as one that left the device alone', async () => {
	const r = await airvpnPage({ rpc: { remove_device_answer: () => ({ ok: false, code: 'provider',
		error: 'AirVPN did not confirm the removal; reload the list in a minute' }) } });
	const pl = await panel(r);
	byKey(pl.listEl, 'airvpn-rm:dev_free').attrs.click(EV);
	await press(lastModal(r.L), 'Remove device');
	await settle();
	assert.ok(r.ctx._notices.some((n) => /refused or did not confirm the removal of the device "Spare": AirVPN did not confirm the removal/.test(n.text)), JSON.stringify(r.ctx._notices));
	assert.ok(!r.ctx._notices.some((n) => /Nothing was sent/.test(n.text)));
});

// ── 5. a read of the list that fails during the wait ──────────────────────

function creating(answer) {
	const state = { list: devices(), reads: 0 };
	return {
		state,
		read: { devices_detail: () => {
			state.reads++;
			const a = answer(state.reads);
			return a || { ok: true, devices: state.list.map((d) => Object.assign({}, d)) };
		} },
		write: { create_device: () => {
			state.list.push(dev('dev_n1', 'burrow-000001', { status: 'create' }));
			return { ok: true, id: 'dev_n1', name: 'burrow-000001', renamed: true };
		} }
	};
}

async function formCreating(answer) {
	const s = creating(answer);
	const r = await airvpnPage({ registered: null, instance: { airvpn_device: '' }, read: s.read, write: s.write });
	r.ctx.showTab('instances', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	mock.timers.enable({ apis: [ 'setTimeout' ] });
	s.state.reads = 0;
	await pl.createBtn.attrs.click(EV);
	await settle();
	return Object.assign(r, { s, pl });
}

test('a read that fails ends the wait at once, in the router\'s words, not as a timeout', async () => {
	const r = await formCreating((n) => (n >= 2) ? { ok: false, code: 'provider', error: 'the registration store cannot be read' } : null);
	for (let i = 0; i < 20; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 2, 'the list was read on after a failure');
	assert.match(text(r.pl.formNote), /The device list could not be read: the registration store cannot be read/);
	assert.doesNotMatch(text(r.pl.formNote), /3 minutes/);
	assert.equal(r.pl.createBtn.disabled, false, 'Create stays blocked after the wait ended');
});

test('a read whose call did not reach the router ends the wait the same way', async () => {
	const r = await formCreating((n) => (n === 1) ? Promise.reject(new Error('XHR failed')) : null);
	for (let i = 0; i < 5; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 1);
	assert.match(text(r.pl.formNote), /The device list could not be read: XHR failed/);
});

// ── 6. leaving the page, and coming back ──────────────────────────────────

test('leaving the page ends the wait at once: no timer left, no read later', async () => {
	const r = await formCreating(() => null);
	assert.equal(r.pl.createBtn.disabled, true);
	fireWindow('pagehide', { persisted: true });
	assert.equal(r.pl.createBtn.disabled, false, 'the wait did not end with the page');
	assert.match(text(r.pl.formNote), /out of sight/);
	for (let i = 0; i < 20; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 0, 'the list was read after the page was left');
	fireWindow('pageshow', { persisted: false });
});

test('a page shown again from the browser\'s cache waits for a new device as before', async () => {
	const r = await formCreating(() => null);
	fireWindow('pagehide', { persisted: true });
	await advance(10000);
	fireWindow('pageshow', { persisted: true });
	r.s.state.list.forEach((d) => { if (d.id === 'dev_n1') d.status = 'ready'; });
	r.s.state.list.push(dev('dev_n2', 'burrow-000002', { status: 'create' }));
	r.s.write.create_device = () => ({ ok: true, id: 'dev_n2', name: 'burrow-000002', renamed: true });
	await r.pl.createBtn.attrs.click(EV);
	await settle();
	await advance(10000);
	assert.equal(r.s.state.reads, 1, 'no read after the page came back');
	assert.doesNotMatch(text(r.pl.formNote), /out of sight/);
});

test('an answer that comes back after the page was left schedules nothing', async () => {
	let release = null, hold = false;
	const r = await formCreating(() => hold ? new Promise((res) => { hold = false; release = res; }) : null);
	hold = true;
	await advance(10000);
	assert.equal(r.s.state.reads, 1);
	fireWindow('pagehide', { persisted: true });
	release({ ok: true, devices: r.s.state.list.map((d) => Object.assign({}, d)) });
	await settle();
	for (let i = 0; i < 5; i++)
		await advance(10000);
	assert.equal(r.s.state.reads, 1, 'a read after the page was left');
	fireWindow('pageshow', { persisted: true });
});

test('an answer that comes back after the form went out of sight ends the wait then, not a read later', async () => {
	let release = null, hold = false;
	const r = await formCreating(() => hold ? new Promise((res) => { hold = false; release = res; }) : null);
	hold = true;
	await advance(10000);
	assert.equal(r.s.state.reads, 1);
	r.ctx.showTab('providers', false);
	release({ ok: true, devices: r.s.state.list.map((d) => Object.assign({}, d)) });
	await settle();
	assert.equal(r.pl.createBtn.disabled, false, 'the wait went on with nothing on screen');
	assert.match(text(r.pl.formNote), /out of sight/);
});

// The answers of a removal as airvpn/devices.uc gives them, with the stage
// each can come from: a rate limit, an expired session and a changed session
// can be the answer to the deletion itself (the service's 429 is classified
// after the request), so they never say that nothing was sent.
const AFTER_SENT = [
	[ 'a rate limit on the deletion (HTTP 429)', { ok: false, code: 'rate_limited', retry_after: 600,
		error: 'the service is rate limiting requests; wait before trying again' } ],
	[ 'a session refused on the deletion', { ok: false, code: 'session_expired', error: 'the session is no longer valid; sign in again' } ],
	[ 'a session changed during the deletion', { ok: false, code: 'busy', error: 'the session changed while the device action was read; try again' } ]
];
const BEFORE_SENT = [
	[ 'AirVPN not reached before the deletion', { ok: false, code: 'network', error: 'the device list could not be reached' } ],
	[ 'a refusal before any request', { ok: false, code: 'invalid_input', error: 'device dev_free is used by instance media' } ]
];

async function removeAnswered(answer) {
	const r = await airvpnPage({ rpc: { remove_device_answer: () => answer } });
	const pl = await panel(r);
	byKey(pl.listEl, 'airvpn-rm:dev_free').attrs.click(EV);
	await press(lastModal(r.L), 'Remove device');
	await settle();
	return r;
}

for (const [ what, answer ] of AFTER_SENT)
	test('the panel: ' + what + ' is said as AirVPN refusing or not confirming, never as nothing sent', async () => {
		const r = await removeAnswered(answer);
		assert.ok(r.ctx._notices.some((n) => n.kind === 'error' &&
			n.text.includes('AirVPN refused or did not confirm the removal of the device "Spare": ' + answer.error) &&
			/The device list on the Providers tab shows whether it is still there\./.test(n.text)), JSON.stringify(r.ctx._notices));
		assert.ok(!r.ctx._notices.some((n) => /Nothing was sent|stays on the account/.test(n.text)), JSON.stringify(r.ctx._notices));
		assert.equal(callsOf(r.calls, 'remove_device').length, 1);
	});

for (const [ what, answer ] of BEFORE_SENT)
	test('the panel: ' + what + ' is said as nothing sent to delete it', async () => {
		const r = await removeAnswered(answer);
		assert.ok(r.ctx._notices.some((n) => n.kind === 'error' &&
			n.text === 'The device "Spare" was not removed: ' + answer.error + '. Nothing was sent to delete it.'), JSON.stringify(r.ctx._notices));
	});

test('after a delete, a rate limit on the removal is said as AirVPN refusing or not confirming', async () => {
	const r = await airvpnPage({ instance: { airvpn_device_made: 'dev_main' }, rpc: { remove_device_answer: () => AFTER_SENT[0][1] } });
	r.ctx.showDeleteInstanceModal('main', EV);
	await press(lastModal(r.L), 'Delete instance and device');
	await settle();
	assert.ok(r.ctx._notices.some((n) => /AirVPN refused or did not confirm the removal of the device "Home router": the service is rate limiting/.test(n.text)),
		JSON.stringify(r.ctx._notices));
	assert.ok(!r.ctx._notices.some((n) => /Nothing was sent/.test(n.text)));
});

// ── a registered instance whose device list cannot be read ────────────────

const STORE = { ok: false, code: 'provider', error: 'the registration store cannot be read' };

test('a registered instance with a list the router could not give says so under its device', async () => {
	const r = await airvpnPage({ read: { devices_detail: STORE } });
	r.ctx.showTab('instances', false);
	const pl = r.ctx.accountPlugin('airvpn1');
	assert.equal(text(pl.currentEl), 'dev_main');
	assert.equal(text(pl.formNote), 'The devices could not be listed: the registration store cannot be read');
});

test('Change device with no list says why there is nothing to choose, and cannot be pressed', async () => {
	const r = await airvpnPage({ read: { devices_detail: STORE } });
	r.ctx.accountPlugin('airvpn1').changeBtn.attrs.click(EV);
	const m = lastModal(r.L);
	assert.match(text(m.children), /The devices could not be listed: the registration store cannot be read\. Nothing can be chosen until the list is read/);
	const go = tagged(m.children, 'button').find((b) => text(b) === 'Change device');
	assert.equal(go.disabled, true);
	assert.equal(r.L.rpcCalls.filter((c) => c.method === 'clear_credentials').length, 0);
});

test('a list read again after a failure takes the words away', async () => {
	let fail = true;
	const r = await airvpnPage({ read: { devices_detail: () => fail ? STORE : { ok: true, devices: devices() } } });
	const pl = r.ctx.accountPlugin('airvpn1');
	assert.match(text(pl.formNote), /could not be listed/);
	fail = false;
	await pl.devices(r.ctx.accountApi('airvpn1'), true);
	await settle();
	assert.equal(text(pl.formNote), '');
	assert.equal(text(pl.currentEl), 'Home router');
});
