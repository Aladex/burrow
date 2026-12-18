// SPDX-License-Identifier: MIT
// The AirVPN plugin on elements with a browser's surface (native-dom.mjs):
// its instance settings, the account's device list and their dialogs are
// built and used through getAttribute(), value, disabled and children only,
// with LuCI's own E()/dom and ui.showModal(). A name that carries markup
// never reaches innerHTML, in a row, a choice or a dialog's heading.
//
// Run: node --test providers/airvpn/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadNative, nodes, all, htmlLog } from './native-dom.mjs';
import { PLUGIN, dev, devices } from './page.mjs';

const MARKUP = '<img src=x onerror=alert(1)>';
const settle = async () => {
	for (let i = 0; i < 20; i++)
		await new Promise((r) => setImmediate(r));
};
const byId = (root, id) => all(root, (n) => n.getAttribute('id') === id)[0] || null;
const byKey = (root, key) => all(root, (n) => n.getAttribute('data-bw-focus') === key)[0] || null;
const buttons = (root) => all(root, (n) => n.localName === 'button');

// The page's api for account airvpn1 and instance main, as plain functions.
function apiFor(env, opts) {
	opts = opts || {};
	const store = Object.assign({}, opts.options || {});
	const calls = [];
	const notices = [];
	const list = opts.devices || devices();
	const api = {
		provider: 'airvpn',
		account: { id: 'airvpn1', label: 'AirVPN' },
		nodes,
		config: 'burrow',
		uci: { get: (c, s, o) => (opts.uci || {})[o] },
		option: (n) => 'airvpn_' + n,
		section: () => 'main',
		get: (n) => store[n],
		set: (n, v) => { store[n] = (v == null) ? '' : String(v); return true; },
		markDirty: () => {},
		onScreen: () => true,
		registration: () => (opts.registered ? { present: true, provider: 'airvpn', account: 'airvpn1',
			id: opts.registered } : { present: false }),
		reregister: (v) => { calls.push([ 'reregister', v ]); return Promise.resolve({ ok: true }); },
		rpc: (m) => { calls.push([ m ]); return Promise.resolve({ ok: true, devices: list.map((d) => Object.assign({}, d)) }); },
		rpcWrite: (m, a) => { calls.push([ m, a ]); return Promise.resolve((opts.write || {})[m] || { ok: true }); },
		removeDevice: (id) => { calls.push([ 'remove_device', id ]); return Promise.resolve({ ok: true, removed: true }); },
		notice: (t, k) => { notices.push({ kind: k || 'info', text: String(t) }); },
		row: (label, fields, desc, forId) => env.dom.create('div', { class: 'cbi-value' }, [
			env.dom.create('label', { class: 'cbi-value-title', for: forId }, nodes(label)),
			env.dom.create('div', { class: 'cbi-value-field' }, fields.concat([
				env.dom.create('div', { class: 'cbi-value-description' }, nodes(desc)) ]))
		])
	};
	return { api, store, calls, notices };
}

async function form(opts) {
	const env = loadNative(PLUGIN);
	const a = apiFor(env, opts);
	const block = env.plugin.renderInstanceSettings(a.api);
	env.doc.body.appendChild(block.node);
	await settle();
	return Object.assign({ env, block }, a);
}

test('the instance settings build on browser elements, and show every device with its state', async () => {
	htmlLog.length = 0;
	const f = await form({ options: { device: 'dev_free' } });
	const sel = byId(f.block.node, 'bw-airvpn-device');
	assert.ok(sel, 'no device select');
	const opts = sel.options().map((o) => [ o.value, o.textContent, o.disabled ]);
	assert.deepEqual(opts.find((o) => o[0] === 'dev_free'), [ 'dev_free', 'Spare', false ]);
	assert.deepEqual(opts.find((o) => o[0] === 'dev_media'), [ 'dev_media', 'Media box (used by instance media)', true ]);
	assert.deepEqual(opts.find((o) => o[0] === 'dev_main'), [ 'dev_main', 'Home router (this instance)', false ]);
	assert.equal(sel.value, 'dev_free');
	assert.deepEqual(htmlLog, [], 'the form went through innerHTML');
});

test('the port follows the entry on browser elements: 51820 on entry 3 only', async () => {
	const f = await form();
	const entry = byId(f.block.node, 'bw-airvpn-entry');
	const port = byId(f.block.node, 'bw-airvpn-port');
	const p51820 = () => port.options().find((o) => o.value === '51820');
	assert.equal(entry.value, '1');
	assert.equal(p51820().disabled, true);
	entry.value = '3';
	entry.dispatch('change');
	assert.equal(p51820().disabled, false);
	port.value = '51820';
	assert.equal(f.block.validate(), null);
	entry.value = '1';
	entry.dispatch('change');
	assert.match(f.block.validate() || '', /Port 51820 is available on entry 3 only/);
	entry.value = '3';
	f.block.collect();
	assert.equal(f.store.entry, '3');
	assert.equal(f.store.port, '51820');
});

test('a registered instance shows its device as text, with Change device', async () => {
	const f = await form({ registered: 'dev_main' });
	assert.equal(byId(f.block.node, 'bw-airvpn-device'), null, 'a select for a registered instance');
	assert.match(f.block.node.textContent, /Home router/);
	assert.ok(byKey(f.block.node, 'airvpn-change'));
});

test('a device name with markup is text everywhere: rows, choices, dialogs and their headings', async () => {
	htmlLog.length = 0;
	const list = [ dev('dev_x', MARKUP), dev('dev_y', MARKUP + '2', { used_by: 'media' }),
		dev('dev_z', 'burrow-removing-dev_z', { removing: true, restorable: true }) ];
	const f = await form({ devices: list, options: { device: 'dev_x' } });
	const env = f.env;
	const panel = env.plugin.renderSettings(f.api);
	env.doc.body.appendChild(panel.node);
	const box = all(panel.node, (n) => n.localName === 'details')[0];
	box.open = true;
	box.dispatch('toggle');
	await settle();
	assert.ok(panel.node.textContent.includes(MARKUP), 'the name is not shown as text');
	byKey(panel.node, 'airvpn-rename:dev_x').click();
	byKey(panel.node, 'airvpn-rm:dev_x').click();
	const changeForm = await form({ devices: list, registered: 'dev_y' });
	byKey(changeForm.block.node, 'airvpn-change').click();
	const d = env.plugin.instanceDialog('delete', f.api, { instance: 'main',
		registration: { present: true, provider: 'airvpn', account: 'airvpn1', id: 'dev_x' } });
	assert.ok(d.box.label.includes(MARKUP));
	const leaked = htmlLog.concat(changeForm.env ? [] : []).filter((h) => h.includes('<') || h.includes(MARKUP));
	assert.deepEqual(leaked, [], 'markup reached innerHTML');
	assert.ok(env.modals.length >= 2, 'the dialogs did not open');
	for (const m of env.modals.concat(changeForm.env.modals))
		assert.ok(!all(m, (n) => n.localName === 'h4')[0].textContent.includes(MARKUP), 'a heading names the device');
});

test('the dialogs\' buttons work on browser elements', async () => {
	const f = await form();
	const env = f.env;
	const panel = env.plugin.renderSettings(f.api);
	env.doc.body.appendChild(panel.node);
	const box = all(panel.node, (n) => n.localName === 'details')[0];
	box.open = true;
	box.dispatch('toggle');
	await settle();
	byKey(panel.node, 'airvpn-rm:dev_free').click();
	const m = env.modals[env.modals.length - 1];
	const go = buttons(m).find((b) => b.textContent === 'Remove device');
	assert.ok(go, 'no Remove device in the question');
	await go.click();
	await settle();
	assert.deepEqual(f.calls.filter((c) => c[0] === 'remove_device'), [ [ 'remove_device', 'dev_free' ] ]);
});

test('a registered instance with a list the router could not give: the reason under the device and in Change device', async () => {
	const env = loadNative(PLUGIN);
	const a = apiFor(env, { registered: 'dev_main' });
	a.api.rpc = () => Promise.resolve({ ok: false, code: 'provider', error: 'the registration store cannot be read' });
	const block = env.plugin.renderInstanceSettings(a.api);
	env.doc.body.appendChild(block.node);
	await settle();
	const note = all(block.node, (n) => n.className.split(' ').includes('bw-airvpn-note'))[0];
	assert.equal(note.textContent, 'The devices could not be listed: the registration store cannot be read');
	byKey(block.node, 'airvpn-change').click();
	const m = env.modals[env.modals.length - 1];
	assert.match(m.textContent, /The devices could not be listed: the registration store cannot be read\. Nothing can be chosen/);
	assert.equal(buttons(m).find((b) => b.textContent === 'Change device').disabled, true);
});
