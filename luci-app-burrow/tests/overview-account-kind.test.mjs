// SPDX-License-Identifier: MIT
// Moving an instance between a WireGuard account and one whose tunnel is a
// process, against the real overview.js and the core's own answers
// (account-change.json: burrow.account set_instance_account over the files
// and fakes of the process apply suite):
//
//  1. WireGuard → process: the preview says in plain words what the plan
//     sets (the resolver by name, the kill switch, IPv6, the routing table),
//     and after the change the form shows what the core wrote.
//  2. A profile the process tunnel cannot run: the refusal names each thing
//     to change and where, and offers no change.
//  3. Process → WireGuard: the resolver by name, the protection it ran with
//     kept.
//  4. A process tunnel whose network device is not there yet: the card and
//     the Connect notice say so in plain words, the core's own words below.
//
// Run: node --test luci-app-burrow/tests/*.test.mjs

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadView, El, text, findAllClass, resetFocus, htmlAssignments } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const EV = { preventDefault() {}, stopPropagation() {} };
const tick = () => new Promise((r) => setTimeout(r, 0));
const NOW = Math.floor(Date.now() / 1000);
const CORE = JSON.parse(readFileSync(new URL('./account-change.json', import.meta.url), 'utf8'));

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
const lastModal = (L) => L.modals[L.modals.length - 1];
const calls = (L, m) => L.rpcCalls.filter((c) => c.method === m).map((c) => c.args);

// The providers of the core's answers: "local" (WireGuard) is Acme VPN,
// account wgacct2 "Work"; "fakeproc" (a process tunnel) is Pool VPN,
// account acc1 "Home". Their resolvers are the core's.
const WG_CAPS = F.caps({ dns: CORE._caps.local.dns });
const PROC_CAPS = F.caps({ tunnel: CORE._caps.fakeproc.tunnel, hop_modes: CORE._caps.fakeproc.hop_modes,
	ipv6: 'none', dns: CORE._caps.fakeproc.dns });

// A page with the instance of scene `key` as the core had it before, on its
// account; set_instance_account answers what the core answered, and a change
// writes what the core wrote.
async function page(key, opts) {
	opts = opts || {};
	const sc = CORE[key];
	const inst = Object.keys(sc.before).length ? sceneInstance(key) : 'main';
	const uci = { burrow: Object.assign({
		wgacct2: { '.type': 'account', provider: 'acme', label: 'Work' },
		acc1: { '.type': 'account', provider: 'pool', label: 'Home' },
		[inst]: Object.assign({ '.type': 'instance' }, sc.before),
		globals: { '.type': 'globals' }
	}, opts.uci || {}) };
	const provOf = (aid) => uci.burrow[aid] && uci.burrow[aid].provider;
	const L = loadView({ uci, plugins: Object.assign({
		'burrow.provider.acme': F.plugin({ dns: { standard: 'Acme standard resolver', filtered: 'Acme filtering resolver' } }),
		'burrow.provider.pool': F.plugin({ id: 'pool', label: 'Pool VPN', dns: { plain: 'Pool resolver' } })
	}, opts.plugins || {}), rpc: Object.assign({
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: WG_CAPS, rpc: [] },
			{ id: 'pool', name: 'Pool VPN', contract_version: 2, capabilities: PROC_CAPS, rpc: [] } ] },
		instances: () => ({ instances: [ { instance: inst, provider: provOf(uci.burrow[inst].account),
			account: uci.burrow[inst].account, configured: true, enabled: uci.burrow[inst].enabled === '1',
			state: 'disconnected', registration: { present: true, days_left: 30 } } ] }),
		status: () => ({ instance: inst, provider: provOf(uci.burrow[inst].account), account: uci.burrow[inst].account,
			configured: true, enabled: uci.burrow[inst].enabled === '1', state: 'disconnected',
			registration: { present: true, days_left: 30 } }),
		session_state: { logged_in: true, expires_at: NOW + 20 * 86400 },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' },
		set_instance_account: (i, aid, confirm, preview) => {
			if (preview)
				return sc.preview;
			const ans = opts.change ? opts.change() : sc.change;
			if (ans && ans.ok === true) {
				uci.burrow[inst] = Object.assign({ '.type': 'instance' }, sc.after);
			}
			return ans;
		}
	}, opts.rpc || {}) });
	L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	const ctx = Object.create(L.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx.render(await ctx.load());
	ctx._notes = [];
	ctx.notice = function (t, kind) { this._notes.push({ kind, text: text(t) }); return {}; };
	ctx.dismiss = () => {};
	ctx.applied = [];
	ctx.applyAsync = (i) => { ctx.applied.push(i); return Promise.resolve({ state: 'success', gateway: 'X#1' }); };
	await tick();
	return { L, ctx, uci, inst, sc };
}
// The instance a scene is about: its name in the core's run.
function sceneInstance(key) {
	return ({ 'wg-to-process': 'wgk', 'wg-to-process-as-it-runs': 'wgs', 'wg-to-process-variant': 'wgv', 'refused-all-lan': 'wga',
		'refused-no-network': 'wgn', 'refused-system-table': 'wgt', 'refused-shared-table': 'wgu',
		'refused-nohostroute': 'wgh', 'refused-manual-routes': 'wgr', 'process-to-wg': 'main',
		'wg-to-process-confirm': 'wgc', 'refused-system-table-local': 'wgl', 'refused-shared-table-proposed': 'wgp' })[key];
}
const target = (key) => key === 'process-to-wg' ? 'wgacct2' : 'acc1';

// ── 1. WireGuard → process ───────────────────────────────────────────────

test('to a process account: the preview says what the plan sets, the VPN DNS off staying off', async () => {
	const { L, ctx, inst } = await page('wg-to-process');
	await ctx.changeAccount(inst, 'acc1');
	const m = lastModal(L);
	assert.equal(m.title, 'Move wgk to Home (Pool VPN)?');
	const t = text(m.children);
	assert.match(t, /The VPN DNS stays off: burrow does not touch the DNS of this instance's networks, as on WireGuard\./);
	assert.doesNotMatch(t, /The VPN DNS becomes|needs a resolver/);
	assert.match(t, /The kill switch is switched on: the tunnel of Home \(Pool VPN\) runs only with it\./);
	assert.match(t, /IPv6 is blocked: the tunnel of Home \(Pool VPN\) does not carry it\./);
	assert.match(t, /Routing table wg9, the interface's name, is used: the tunnel of Home \(Pool VPN\) needs a table of its own\./);
	// Stored off, the kill switch the change switches on is in force only
	// from the apply that follows the change.
	assert.match(t, /Until the change is applied, this instance's networks use your internet connection without the VPN; from then until Home \(Pool VPN\) connects, the kill switch keeps them offline\./);
	assert.doesNotMatch(t, /Until Home \(Pool VPN\) connects, the kill switch keeps/);
	assert.doesNotMatch(t, /resolver Home \(Pool VPN\) offers/);
	assert.ok(byKey(m.children, 'change-go'), 'no way to make the change');
	assert.deepEqual(htmlAssignments(m.children), []);
});

test('after the change the form shows what the core wrote: the VPN DNS off among it', async () => {
	const { L, ctx, uci, inst } = await page('wg-to-process');
	await ctx.changeAccount(inst, 'acc1');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.equal(uci.burrow[inst].vpn_dns, 'off');
	assert.equal(ctx.accountSel.value, 'acc1');
	assert.equal(ctx.dnsSel.value, 'off');
	assert.deepEqual(ctx.dnsSel.children.filter((o) => o && o.tag === 'option').map((o) => o.attrs.value), [ 'off', 'plain' ],
		'a process tunnel offers Off and its variants');
	assert.equal(ctx.refs.routing_table.value, 'wg9');
	assert.ok(!ctx._notes.some((n) => /, but: /.test(n.text)), 'what the preview said was said again: ' +
		JSON.stringify(ctx._notes));
	assert.ok(ctx._notes.some((n) => /^wgk now uses Home \(Pool VPN\)\. Connecting…$/.test(n.text)), JSON.stringify(ctx._notes));
});

test('an instance already in the shape the tunnel runs in: only the VPN DNS staying off is said', async () => {
	const { L, ctx, inst } = await page('wg-to-process-as-it-runs');
	await ctx.changeAccount(inst, 'acc1');
	const t = text(lastModal(L).children);
	assert.match(t, /The VPN DNS stays off: burrow does not touch the DNS of this instance's networks, as on WireGuard\./);
	assert.doesNotMatch(t, /kill switch is switched on|IPv6 is blocked|Routing table .* is used|The VPN DNS becomes/);
});

test('another provider\'s variant becomes the first of the process provider, by its name', async () => {
	const { L, ctx, uci, inst } = await page('wg-to-process-variant');
	await ctx.changeAccount(inst, 'acc1');
	const t = text(lastModal(L).children);
	assert.match(t, /The VPN DNS becomes Pool resolver \(198\.51\.100\.53\), a resolver Home \(Pool VPN\) offers\./);
	assert.doesNotMatch(t, /stays off|needs a resolver/);
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.equal(uci.burrow[inst].vpn_dns, 'plain');
	assert.equal(ctx.dnsSel.value, 'plain');
});

// ── 2. refusals ──────────────────────────────────────────────────────────

const REFUSALS = {
	'refused-all-lan': [
		/Untick "Route all LAN traffic through the VPN" under Traffic routing: this tunnel carries only the networks ticked under Steered networks\./,
		/Tick at least one network under Steered networks, in Traffic routing\./ ],
	'refused-no-network': [ /Tick at least one network under Steered networks, in Traffic routing\./ ],
	'refused-system-table': [ /^Routing table main is one of the router's own: enter a table of its own under Advanced settings, or leave the field empty to use the interface's name, wg3\./ ],
	'refused-system-table-local': [ /^Routing table local is one of the router's own: enter a table of its own under Advanced settings, or leave the field empty to use the interface's name, wg7\./ ],
	'refused-shared-table': [ /^Routing table 200 is also used by instance other: enter a table of its own under Advanced settings, or leave the field empty to use the interface's name, wg2\./ ],
	'refused-shared-table-proposed': [ /^Routing table wg8, the interface's name, is also used by instance other: enter a table of its own under Advanced settings\.routing table/ ],
	'refused-nohostroute': [ /^Its interface wgh0 has "No Host Routes" set: clear it in that interface's settings under Network → Interfaces\./ ],
	'refused-manual-routes': [ /Interface wgr0 has routes or rules of your own: remove them under Network → Routing\./ ]
};
for (const [ key, says ] of Object.entries(REFUSALS)) {
	test('refused (' + key + '): each thing to change is named with where, the core\'s words below, no change offered', async () => {
		const other = { 'refused-shared-table': '200', 'refused-shared-table-proposed': 'wg8' }[key];
		const { L, ctx, uci, inst, sc } = await page(key, other
			? { uci: { other: { '.type': 'instance', interface: 'wg1', account: 'wgacct2', routing_table: other } } } : {});
		await ctx.changeAccount(inst, 'acc1');
		const m = lastModal(L);
		assert.equal(m.title, inst + ' cannot move to Home (Pool VPN) yet');
		const t = text(m.children);
		assert.match(t, /The tunnel of Home \(Pool VPN\) runs only in one shape, and this instance is set up otherwise\. Nothing was changed\. Change these first, save, then choose the account again:/);
		const items = findAllClass(m.children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
		assert.equal(items.length, says.length, t);
		says.forEach((re, i) => assert.match(text(items[i]), re));
		sc.preview.problems.forEach((p, i) => assert.ok(text(items[i]).endsWith(p), 'the core\'s words: ' + text(items[i])));
		assert.equal(byKey(m.children, 'change-go'), null, 'a change that cannot be made is offered');
		assert.ok(byKey(m.children, 'change-cancel'));
		assert.equal(calls(L, 'set_instance_account').length, 1);
		assert.equal(uci.burrow[inst].account, 'wgacct2');
		assert.ok(!ctx._notes.some((n) => n.kind === 'error'), 'said twice: ' + JSON.stringify(ctx._notes));
		assert.deepEqual(htmlAssignments(m.children), []);
	});
}

test('a profile changed between the preview and the change: the refusal is shown the same way', async () => {
	const refused = CORE['refused-all-lan'].preview;
	const { L, ctx, uci, inst } = await page('wg-to-process', { change: () => refused });
	await ctx.changeAccount(inst, 'acc1');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.equal(lastModal(L).title, 'wgk cannot move to Home (Pool VPN) yet');
	assert.equal(findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li').length, 2);
	assert.equal(uci.burrow[inst].account, 'wgacct2');
	assert.ok(!ctx._notes.some((n) => n.kind === 'error'), JSON.stringify(ctx._notes));
});

test('a refusal without the core\'s list keeps the notice it had', async () => {
	const { ctx, inst } = await page('wg-to-process', { rpc: { set_instance_account: { ok: false, code: 'invalid_input',
		error: 'the account\'s provider is not installed', stage: 0 } } });
	await ctx.changeAccount(inst, 'acc1');
	assert.deepEqual(ctx._notes.map((n) => n.text), [ 'The change of account was not started: the account\'s provider is not installed' ]);
});

test('a refusal with an empty list of problems keeps the notice too', async () => {
	const { L, ctx, inst } = await page('wg-to-process', { rpc: { set_instance_account: { ok: false, code: 'invalid_input',
		error: 'nothing to say', stage: 0, problems: [] } } });
	const before = L.modals.length;
	await ctx.changeAccount(inst, 'acc1');
	assert.equal(L.modals.length, before);
	assert.deepEqual(ctx._notes.map((n) => n.text), [ 'The change of account was not started: nothing to say' ]);
});

test('a problem with no remedy of the page\'s own is said in the core\'s words; a missing table has its own', async () => {
	const problems = [ 'a routing table of its own is needed', 'something the page does not know yet' ];
	const { L, ctx, inst } = await page('wg-to-process', { rpc: { set_instance_account: { ok: false, code: 'invalid_input',
		error: 'x', stage: 0, problems } } });
	await ctx.changeAccount(inst, 'acc1');
	const items = findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
	assert.deepEqual(items.map(text), [ 'Enter a routing table of its own under Advanced settings.a routing table of its own is needed',
		'something the page does not know yet' ]);
});

test('the router has no network to steer: the advice says to add one first', async () => {
	const { L, ctx, inst } = await page('refused-no-network');
	ctx.instances = [ Object.assign({}, ctx.statusOf(inst), { routing: { networks: [] } }) ];
	await ctx.changeAccount(inst, 'acc1');
	const items = findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
	assert.match(text(items[0]), /^This router has no network to steer through it yet: add one under Network → Interfaces, then tick it under Steered networks, in Traffic routing\./);
});

test('an answer that is ok is never a refusal, whatever else it carries', async () => {
	const plan = { set: {}, unset: [], notes: [], needs: [] };
	const { L, ctx, inst } = await page('wg-to-process', { rpc: { set_instance_account: { ok: true, preview: true, plan,
		problems: [ 'automatic routing is not supported' ] } } });
	await ctx.changeAccount(inst, 'acc1');
	assert.equal(lastModal(L).title, 'Move wgk to Home (Pool VPN)?');
});

test('only sentences are listed, and a list with none keeps the notice', async () => {
	let r = await page('wg-to-process', { rpc: { set_instance_account: { ok: false, code: 'invalid_input', error: 'odd',
		stage: 0, problems: [ 42, null, { a: 1 }, 'a routing table of its own is needed' ] } } });
	await r.ctx.changeAccount(r.inst, 'acc1');
	const items = findAllClass(lastModal(r.L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
	assert.deepEqual(items.map(text), [ 'Enter a routing table of its own under Advanced settings.a routing table of its own is needed' ]);
	r = await page('wg-to-process', { rpc: { set_instance_account: { ok: false, code: 'invalid_input', error: 'odd',
		stage: 0, problems: [ 42, null, '' ] } } });
	const before = r.L.modals.length;
	await r.ctx.changeAccount(r.inst, 'acc1');
	assert.equal(r.L.modals.length, before);
	assert.deepEqual(r.ctx._notes.map((n) => n.text), [ 'The change of account was not started: odd' ]);
});

test('a move that also needs a confirmation says, in its one dialog, all the change sets', async () => {
	const { L, ctx, uci, inst } = await page('wg-to-process-confirm');
	await ctx.changeAccount(inst, 'acc1');
	const t = text(lastModal(L).children);
	assert.match(t, /The kill switch is switched on: the tunnel of Home \(Pool VPN\) runs only with it\./);
	assert.match(t, /IPv6 is blocked: the tunnel of Home \(Pool VPN\) does not carry it\./);
	assert.match(t, /Routing table wg9, the interface's name, is used: the tunnel of Home \(Pool VPN\) needs a table of its own\./);
	assert.match(t, /Changing the account also means:/);
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.equal(uci.burrow[inst].account, 'acc1');
	assert.ok(!ctx._notes.some((n) => /kill switch|IPv6|routing table/.test(n.text)), 'said again afterwards: ' +
		JSON.stringify(ctx._notes));
});

test('a process tunnel\'s guards hold its networks through the move, whatever is stored under it', async () => {
	const { L, ctx, inst } = await page('process-to-wg', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: { vpn_dns: 'standard' }, unset: [], notes: [], needs: [] } } },
		uci: { main: Object.assign({ '.type': 'instance' }, CORE['process-to-wg'].before, { killswitch: '0' }) } });
	await ctx.changeAccount(inst, 'wgacct2');
	const t = text(lastModal(L).children);
	assert.match(t, /Until Work \(Acme VPN\) connects, the kill switch keeps this instance's networks offline\./);
	assert.doesNotMatch(t, /without the VPN/);
});

test('the change made, its apply starts even when the form cannot be shown again', async () => {
	const { L, ctx, inst } = await page('wg-to-process');
	await ctx.changeAccount(inst, 'acc1');
	L.globals.uci.load = () => Promise.reject(new Error('gone'));
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	assert.deepEqual(ctx.applied, [ inst ]);
	assert.ok(!ctx._notes.some((n) => /did not finish/.test(n.text)), JSON.stringify(ctx._notes));
	assert.ok(ctx._notes.some((n) => n.text === 'The form could not be shown again: gone'), JSON.stringify(ctx._notes));
});

test('between two process accounts the kill switch and IPv6 stay, as the tunnel ran with them', async () => {
	const { L, ctx, inst } = await page('process-to-wg', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: { killswitch: '1', ipv6_mode: 'block' }, unset: [], notes: [], needs: [] } } },
		uci: { acc9: { '.type': 'account', provider: 'pool', label: 'Office' } } });
	await ctx.changeAccount(inst, 'acc9');
	const t = text(lastModal(L).children);
	assert.match(t, /The kill switch stays on, as the tunnel ran with it\./);
	assert.match(t, /IPv6 stays blocked, as the tunnel ran with it\./);
	assert.doesNotMatch(t, /switched on|IPv6 is blocked/);
});

test('an empty table field is not offered where the interface\'s name is a table of the router\'s own', async () => {
	const problems = [ 'routing table 200 is also used by instance other', 'routing table main is one of the router\'s own tables (main, local, default, unspec): a table of its own is needed' ];
	const { L, ctx, inst } = await page('refused-shared-table', { rpc: { set_instance_account: { ok: false, code: 'invalid_input',
		error: 'x', stage: 0, problems } }, uci: { wgu: { '.type': 'instance', interface: 'main', account: 'wgacct2',
		source_network: [ 'guest' ], routing_table: '200' } } });
	await ctx.changeAccount(inst, 'acc1');
	const items = findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
	assert.match(text(items[0]), /^Routing table 200 is also used by instance other: enter a table of its own under Advanced settings\.routing/);
	assert.match(text(items[1]), /^Routing table main is one of the router's own: enter a table of its own under Advanced settings\.routing/);
});

test('a table of the interface\'s own name that another instance uses: no empty field offered', async () => {
	const { L, ctx, inst } = await page('refused-shared-table', { rpc: { set_instance_account: { ok: false, code: 'invalid_input',
		error: 'x', stage: 0, problems: [ 'routing table wg2 is also used by instance other' ] } },
		uci: { wgu: { '.type': 'instance', interface: 'wg2', account: 'wgacct2', source_network: [ 'guest' ], routing_table: 'wg2' } } });
	await ctx.changeAccount(inst, 'acc1');
	const items = findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
	assert.match(text(items[0]), /^Routing table wg2 is also used by instance other: enter a table of its own under Advanced settings\.routing/);
});

test('a change that went through is never taken for a refusal, whatever else it carries', async () => {
	const { L, ctx, uci, inst } = await page('wg-to-process', { change: () => Object.assign({}, CORE['wg-to-process'].change,
		{ problems: [ 'automatic routing is not supported' ] }) });
	await ctx.changeAccount(inst, 'acc1');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	assert.notEqual(lastModal(L).title, 'wgk cannot move to Home (Pool VPN) yet');
	assert.equal(uci.burrow[inst].account, 'acc1');
	assert.deepEqual(ctx.applied, [ inst ]);
});

// ── 3. process → WireGuard ───────────────────────────────────────────────

test('to a WireGuard account: the resolver by its name, the protection the tunnel ran with kept', async () => {
	const { L, ctx, uci, inst } = await page('process-to-wg', { uci: {} });
	await ctx.changeAccount(inst, 'wgacct2');
	const t = text(lastModal(L).children);
	assert.match(t, /The VPN DNS becomes Acme standard resolver \(10\.64\.0\.1, fd64::1\), a resolver Work \(Acme VPN\) offers\./);
	assert.match(t, /The kill switch stays on, as the tunnel ran with it\./);
	assert.doesNotMatch(t, /IPv6 stays blocked/, 'IPv6 was blocked already');
	assert.match(t, /Until Work \(Acme VPN\) connects, the kill switch keeps this instance's networks offline\./);
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.equal(uci.burrow[inst].account, 'wgacct2');
	assert.equal(ctx.dnsSel.value, 'standard');
	assert.equal(ctx.ksBox.checked, true);
	assert.equal(text(ctx.dnsAddrs), 'Addresses: 10.64.0.1, fd64::1');
});

test('within WireGuard the resolver sentence is the one it was', async () => {
	const { L, ctx, inst } = await page('wg-to-process', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: { vpn_dns: 'filtered' }, unset: [], notes: [ 'the VPN DNS is now "filtered"' ], needs: [] } } },
		uci: { wgacct3: { '.type': 'account', provider: 'acme', label: 'Family' } } });
	await ctx.changeAccount(inst, 'wgacct3');
	assert.match(text(lastModal(L).children), /The VPN DNS becomes the resolver Family \(Acme VPN\) offers\./);
});

// ── 4. the tunnel's network device not there yet ────────────────────────

test('not ready to attach: the card says it in plain words, the core\'s words below', () => {
	const PCORE = JSON.parse(readFileSync(new URL('./process-status.json', import.meta.url), 'utf8'));
	const base = structuredClone(PCORE['enabled-nothing-claimed']);
	delete base._wall;
	for (const why of [ 'not ready to attach: the TUN pv_main does not exist', 'not ready to attach: the TUN pv_main is not up' ]) {
		const st = Object.assign(structuredClone(base), { provider: 'acme', account: 'acme1' });
		st.engine.reason = why;
		const L = loadView({ uci: F.uciWith({ tunnel: 'process', enabled: '1', source_network: [ 'guest' ] }),
			rpc: { status: st, instances: { instances: [ st ] }, session_state: { logged_in: true } } });
		const ctx = F.ctxWith(L.spec, { status: st, instances: [ st ] },
			F.record({ caps: F.caps({ tunnel: { kind: 'process', engine: 'e' }, ipv6: 'none' }) }));
		const n = ctx.processNote(st);
		assert.ok(n, why);
		assert.equal(n.line, 'The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why.');
		assert.equal(n.blocked, false);
		assert.ok(String(n.detail).startsWith(why), n.detail);
	}
	// Where the core holds its networks blocked meanwhile, that is said too.
	const held = Object.assign(structuredClone(PCORE['uplink-unsupported']), { provider: 'acme', account: 'acme1' });
	delete held._wall;
	held.engine.reason = 'not ready to attach: the TUN pv_main does not exist';
	const L = loadView({ uci: F.uciWith({ tunnel: 'process', enabled: '1', source_network: [ 'guest' ] }),
		rpc: { status: held, instances: { instances: [ held ] }, session_state: { logged_in: true } } });
	const ctx = F.ctxWith(L.spec, { status: held, instances: [ held ] },
		F.record({ caps: F.caps({ tunnel: { kind: 'process', engine: 'e' }, ipv6: 'none' }) }));
	const n = ctx.processNote(held);
	assert.equal(n.line, 'The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why. The kill switch is blocking guest.');
	assert.equal(n.blocked, true);
	assert.ok(n.detail.startsWith('not ready to attach: the TUN pv_main does not exist'), n.detail);
});

test('not ready to attach: a Connect that fails on it says it in plain words too', () => {
	const L = loadView({ uci: F.uciWith({}) });
	const ctx = F.ctxWith(L.spec, {});
	assert.equal(ctx.engineReasonText('srv-1: not ready to attach: the TUN pv_main does not exist'),
		'The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why. The router\'s reason: srv-1: not ready to attach: the TUN pv_main does not exist');
	assert.equal(ctx.engineReasonText('the server never answered'), 'the server never answered');
	assert.equal(ctx.engineReasonText(''), '');
});

test('not ready to attach: Connect and Rotate now say it in plain words, the core\'s words after', async () => {
	const why = 'srv-1: not ready to attach: the TUN pv_main does not exist';
	const plain = 'The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why. The router\'s reason: ' + why;
	const make = (rpc) => {
		const L = loadView({ uci: F.uciWith({ tunnel: 'process', enabled: '1', source_network: [ 'guest' ] }),
			rpc: Object.assign({ session_state: { logged_in: true } }, rpc || {}) });
		const ctx = F.ctxWith(L.spec, { status: { instance: 'main', provider: 'acme', account: 'acme1', enabled: true } },
			F.record({ caps: F.caps({ tunnel: { kind: 'process', engine: 'e' }, ipv6: 'none' }) }));
		ctx._notices = [];
		ctx.notice = function (t, kind) { this._notices.push({ kind, text: String(t) }); return {}; };
		ctx.dismiss = () => {};
		ctx.refreshStatus = () => Promise.resolve();
		ctx.registrationChanged = () => Promise.resolve();
		ctx.forgetExternalIp = () => {};
		return ctx;
	};
	for (const res of [ { state: 'failure', error: why } ]) {
		const ctx = make();
		ctx.applyAsync = () => Promise.resolve(res);
		await ctx.handleConnect();
		assert.ok(ctx._notices.some((n) => n.text === plain), JSON.stringify(ctx._notices));
	}
	const ctx = make({ rotate_now: { error: why } });
	await ctx.handleRotateNow();
	assert.ok(ctx._notices.some((n) => n.text === plain), JSON.stringify(ctx._notices));
});

test('not ready to attach: Save and reconnect, and the connection after a move, say it in plain words', async () => {
	const why = 'srv-1: not ready to attach: the TUN wg9 does not exist';
	const plain = 'The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why. The router\'s reason: ' + why;
	let r = await page('wg-to-process');
	r.ctx.applyAsync = () => Promise.resolve({ state: 'failure', error: why });
	await r.ctx.changeAccount(r.inst, 'acc1');
	await byKey(lastModal(r.L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	assert.ok(r.ctx._notes.some((n) => n.text === 'Could not connect: ' + plain), JSON.stringify(r.ctx._notes));

	r = await page('wg-to-process-as-it-runs', { uci: { wgs: Object.assign({ '.type': 'instance' },
		CORE['wg-to-process-as-it-runs'].before, { locations: [ 'nl' ] }) } });
	r.ctx.applyAsync = () => Promise.resolve({ state: 'failure', error: why });
	r.ctx.registrationChanged = () => Promise.resolve();
	await r.ctx.save();
	for (let i = 0; i < 4; i++)
		await tick();
	assert.ok(r.ctx._notes.some((n) => n.text === 'Apply failed: ' + plain), JSON.stringify(r.ctx._notes));
});

test('the connection after a change to a pooled provider is named by its place, not its id', async () => {
	const ID = 'TkwtQU1TLTAx';
	const pooledCaps = Object.assign({}, PROC_CAPS, { pooled: true });
	const placed = (inst, aid) => ({ instance: inst, provider: aid === 'acc1' ? 'pool' : 'acme', account: aid,
		configured: true, enabled: true, state: 'connected', gateway: ID, location: { country: 'nl' },
		registration: { present: true, days_left: 30 } });
	let uciRef = null;
	const { L, ctx, inst, uci } = await page('wg-to-process', { rpc: {
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: WG_CAPS, rpc: [] },
			{ id: 'pool', name: 'Pool VPN', contract_version: 2, capabilities: pooledCaps, rpc: [] } ] },
		status: () => placed('wgk', uciRef.burrow.wgk.account)
	} });
	uciRef = uci;
	ctx.applyAsync = (i) => { ctx.applied.push(i); return Promise.resolve({ state: 'success', gateway: ID }); };
	await ctx.changeAccount(inst, 'acc1');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	await tick();
	await tick();
	assert.ok(ctx._notes.some((n) => n.text === 'Connected via Netherlands.'), JSON.stringify(ctx._notes));
	assert.ok(!ctx._notes.some((n) => n.text.includes(ID)), JSON.stringify(ctx._notes));
});

test('the instances list keeps counting the saved set of the account the page opened on', async () => {
	const pooledWg = Object.assign({}, WG_CAPS, { pooled: true });
	const { ctx, uci } = await page('wg-to-process', { rpc: {
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: pooledWg, rpc: [] },
			{ id: 'pool', name: 'Pool VPN', contract_version: 2, capabilities: PROC_CAPS, rpc: [] } ] },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 1 } }, 0) ])
	} });
	uci.burrow.other = { '.type': 'instance', account: 'wgacct2', locations: [ 'nl' ], rotation_enabled: '1' };
	assert.equal(ctx.locationsFor, 'wgacct2');
	assert.equal(ctx.savedSingleOf('other'), true);
	// The form on another account's tree now: the first one is still known.
	ctx.locations = { countries: [] };
	ctx.locationsFor = 'acc1';
	assert.equal(ctx.savedSingleOf('other'), true);
});

// ── 5. `enabled` as the router has it ────────────────────────────────────
//
// The page's copy of the configuration is what it loaded; Disable, Enable,
// Connect and Save and reconnect change `enabled` on the router (the core's
// disconnect stores 0, its apply 1) and leave the copy as it was. Here the
// two are kept apart, as in LuCI: uci.load copies the router's into the
// page, the core's calls write the router's.

// A move between two WireGuard accounts: nothing to set, nothing to say.
const WG_WG = {
	before: { interface: 'wgw', account: 'wgacct2', killswitch: '0', source_network: [ 'guest' ], enabled: '1' },
	preview: { ok: true, preview: true, plan: { set: {}, unset: [], notes: [], needs: [] } },
	change: { ok: true, notes: [] }
};
const clone = (o) => JSON.parse(JSON.stringify(o));

async function apart(key, on) {
	const wgwg = key === 'wg-to-wg';
	const sc = wgwg ? WG_WG : CORE[key];
	const inst = wgwg ? 'wgw' : sceneInstance(key);
	const after = wgwg ? Object.assign({}, WG_WG.before, { account: 'wgacct3' }) : sc.after;
	const router = { burrow: {
		wgacct2: { '.type': 'account', provider: 'acme', label: 'Work' },
		wgacct3: { '.type': 'account', provider: 'acme', label: 'Spare' },
		acc1: { '.type': 'account', provider: 'pool', label: 'Home' },
		[inst]: Object.assign({ '.type': 'instance' }, sc.before, { enabled: on ? '1' : '0' }),
		globals: { '.type': 'globals' }
	} };
	const copy = clone(router);
	const provOf = (aid) => router.burrow[aid] && router.burrow[aid].provider;
	const stOf = () => ({ instance: inst, provider: provOf(router.burrow[inst].account), account: router.burrow[inst].account,
		configured: true, enabled: router.burrow[inst].enabled === '1', state: 'disconnected',
		registration: { present: true, days_left: 30 } });
	const L = loadView({ uci: copy, plugins: {
		'burrow.provider.acme': F.plugin({ dns: { standard: 'Acme standard resolver', filtered: 'Acme filtering resolver' } }),
		'burrow.provider.pool': F.plugin({ id: 'pool', label: 'Pool VPN', dns: { plain: 'Pool resolver' } })
	}, rpc: {
		providers: { providers: [
			{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: WG_CAPS, rpc: [] },
			{ id: 'pool', name: 'Pool VPN', contract_version: 2, capabilities: PROC_CAPS, rpc: [] } ] },
		instances: () => ({ instances: [ stOf() ] }),
		status: () => stOf(),
		session_state: { logged_in: true, expires_at: NOW + 20 * 86400 },
		locations: F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' },
		disconnect: () => { router.burrow[inst].enabled = '0'; return {}; },
		// The change keeps `enabled` as it is.
		set_instance_account: (i, aid, confirm, preview) => {
			if (preview)
				return sc.preview;
			router.burrow[inst] = Object.assign({ '.type': 'instance' }, after, { enabled: router.burrow[inst].enabled });
			return sc.change;
		}
	} });
	L.globals.ui.createHandlerFn = (c, fn, ...args) => (ev) => c[fn](...args, ev);
	L.globals.uci.load = () => { copy.burrow = clone(router.burrow); return Promise.resolve(); };
	const ctx = Object.create(L.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx.render(await ctx.load());
	ctx._notes = [];
	ctx.notice = function (t, kind) { this._notes.push({ kind, text: text(t) }); return {}; };
	ctx.dismiss = () => {};
	ctx.registrationChanged = () => Promise.resolve();
	ctx.applied = [];
	ctx.applyAsync = (i) => {
		ctx.applied.push(i);
		router.burrow[i].enabled = '1';
		return Promise.resolve({ state: 'success', gateway: 'X#1' });
	};
	await tick();
	return { L, ctx, router, copy, inst, to: wgwg ? 'wgacct3' : target(key) };
}
// The verbs as the page runs them; Enable is Connect on a disabled instance.
const VERB = {
	disable: (ctx) => ctx.handleDisconnect(),
	connect: (ctx) => ctx.handleConnect(),
	// What the form checks before a save is not the point here.
	save: (ctx) => { ctx.saveProblem = () => null; ctx._dirty = true; return ctx.save(); }
};
// The account change after `verb`: the wait line of its dialog and the
// applies it started.
async function moveAfter(key, on, verb) {
	const r = await apart(key, on);
	if (verb)
		await VERB[verb](r.ctx);
	const before = r.ctx.applied.length;
	await r.ctx.changeAccount(r.inst, r.to);
	const dialog = text(lastModal(r.L).children);
	await byKey(lastModal(r.L).children, 'change-go').attrs.click(EV);
	await tick();
	return Object.assign(r, { dialog, applies: r.ctx.applied.length - before });
}
const WAITS = /Until .* connects|Until the change is applied/;

for (const [ key, on, verb, applies ] of [
	[ 'wg-to-process', true, 'disable', 0 ],
	[ 'wg-to-process', false, 'connect', 1 ],
	[ 'wg-to-process', false, 'save', 1 ],
	[ 'process-to-wg', false, 'connect', 1 ],
	[ 'process-to-wg', true, 'disable', 0 ],
	[ 'wg-to-wg', true, 'disable', 0 ],
	[ 'wg-to-wg', false, 'connect', 1 ],
	[ 'wg-to-wg', false, 'save', 1 ],
	[ 'wg-to-process', true, null, 1 ],
	[ 'wg-to-process', false, null, 0 ]
]) {
	const how = (on ? 'enabled' : 'disabled') + ' when the page loaded' + (verb ? ', then ' + verb : '');
	test(`${key}, ${how}: the change ${applies ? 'connects' : 'leaves it off'}, as the router has it`, async () => {
		const r = await moveAfter(key, on, verb);
		assert.equal(r.applies, applies, JSON.stringify(r.ctx._notes));
		assert.equal(r.router.burrow[r.inst].enabled, applies ? '1' : '0');
		assert.equal(r.router.burrow[r.inst].account, r.to);
		const said = r.ctx._notes.map((n) => n.text).join(' | ');
		if (applies)
			assert.match(said, /now uses .*\. Connecting…/);
		else
			assert.doesNotMatch(said, /Connecting…|Connected via/);
		// The dialog said what follows: a wait only where it connects.
		if (applies)
			assert.match(r.dialog, WAITS);
		else
			assert.doesNotMatch(r.dialog, WAITS);
	});
}

test('switched off on the router after the page loaded, the status not yet polled: the change follows the router', async () => {
	const r = await apart('wg-to-wg', true);
	r.router.burrow[r.inst].enabled = '0';
	await r.ctx.changeAccount(r.inst, r.to);
	await byKey(lastModal(r.L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.equal(r.ctx.applied.length, 0, JSON.stringify(r.ctx._notes));
	assert.equal(r.router.burrow[r.inst].enabled, '0');
});

test('the reload after a change fails: the apply still goes by the router, as the status has it', async () => {
	const r = await apart('wg-to-process', true);
	await r.ctx.handleDisconnect();
	r.L.globals.uci.load = () => Promise.reject(new Error('reload refused'));
	await r.ctx.changeAccount(r.inst, r.to);
	await byKey(lastModal(r.L).children, 'change-go').attrs.click(EV);
	await tick();
	assert.equal(r.ctx.applied.length, 0, JSON.stringify(r.ctx._notes));
	assert.match(r.ctx._notes.map((n) => n.text).join(' | '), /The form could not be shown again: reload refused/);
});

// ── 6. the dialog and what follows the change ───────────────────────────

test('the connection type the instance has now is named as its own provider names it', async () => {
	const { L, ctx, inst } = await page('wg-to-process-confirm', { plugins: {
		'burrow.provider.pool': F.plugin({ id: 'pool', label: 'Pool VPN', dns: { plain: 'Pool resolver' },
			hopModes: { standard: { label: 'Usual' } } }) } });
	await ctx.changeAccount(inst, 'acc1');
	const m = lastModal(L);
	assert.match(text(m.children), /Home \(Pool VPN\) does not offer the connection type Double\. It becomes Usual\./);
	// Its list sits inside the warning box, as the list of changes does.
	const box = findAllClass(m.children, 'bw-plan-confirm')[0];
	assert.equal(findAllClass(box, 'bw-plan').length, 1);
});

test('the change made, a status that cannot be read after it does not stop its apply', async () => {
	const { L, ctx, inst } = await page('wg-to-process');
	await ctx.changeAccount(inst, 'acc1');
	const real = ctx.refreshStatus;
	let failed = 0;
	ctx.refreshStatus = function () {
		if (!failed++)
			return Promise.reject(new Error('status gone'));
		return real.apply(this, arguments);
	};
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	assert.equal(failed > 0, true);
	assert.deepEqual(ctx.applied, [ inst ]);
	assert.ok(!ctx._notes.some((n) => /did not finish/.test(n.text)), JSON.stringify(ctx._notes));
});

test('a change that failed and a reload that failed after it: not said to have gone on', async () => {
	const { L, ctx, inst } = await page('wg-to-process', { change: () => ({ ok: false, code: 'apply_failed', stage: 2,
		error: 'the old device could not be removed' }) });
	await ctx.changeAccount(inst, 'acc1');
	L.globals.uci.load = () => Promise.reject(new Error('gone'));
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	const said = ctx._notes.map((n) => n.text);
	assert.ok(said.includes('The change of account did not finish: the old device could not be removed'), JSON.stringify(said));
	assert.ok(!said.some((t) => /could not be shown again|now uses/.test(t)), JSON.stringify(said));
	assert.deepEqual(ctx.applied, []);
});

test('the apply after a change is for the instance moved, not the one in the form', async () => {
	const { L, ctx, inst } = await page('wg-to-process', { uci: {
		other: { '.type': 'instance', interface: 'wg1', account: 'wgacct2', enabled: '1', source_network: [ 'lan' ] } } });
	ctx.instance = 'other';
	await ctx.changeAccount(inst, 'acc1');
	await byKey(lastModal(L).children, 'change-go').attrs.click(EV);
	for (let i = 0; i < 4; i++)
		await tick();
	assert.deepEqual(ctx.applied, [ inst ]);
});

test('without the kill switch in the plan, the wait is one part: the networks use the connection without the VPN', async () => {
	const r = await apart('wg-to-wg', true);
	await r.ctx.changeAccount(r.inst, r.to);
	const t = text(lastModal(r.L).children);
	assert.match(t, /Until Spare \(Acme VPN\) connects, this instance's networks use your internet connection without the VPN\./);
	assert.doesNotMatch(t, /Until the change is applied|kill switch keeps/);
});

test('"stays" goes by the kind of the account left, whatever the instance stores as its tunnel', async () => {
	const before = Object.assign({ '.type': 'instance' }, CORE['process-to-wg'].before);
	delete before.tunnel;
	const { L, ctx, inst } = await page('process-to-wg', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: { killswitch: '1', ipv6_mode: 'block' }, unset: [], notes: [], needs: [] } } },
		uci: { main: before, acc9: { '.type': 'account', provider: 'pool', label: 'Office' } } });
	await ctx.changeAccount(inst, 'acc9');
	const t = text(lastModal(L).children);
	assert.match(t, /The kill switch stays on, as the tunnel ran with it\./);
	assert.match(t, /IPv6 stays blocked, as the tunnel ran with it\./);
});

for (const name of [ 'local', 'default', 'unspec' ]) {
	test(`an interface named ${name}, one of the router's own tables: no empty field offered`, async () => {
		const problems = [ 'routing table 200 is also used by instance other' ];
		const { L, ctx, inst } = await page('refused-shared-table', { rpc: { set_instance_account: { ok: false,
			code: 'invalid_input', error: 'x', stage: 0, problems } }, uci: { wgu: { '.type': 'instance', interface: name,
			account: 'wgacct2', source_network: [ 'guest' ], routing_table: '200' } } });
		await ctx.changeAccount(inst, 'acc1');
		const items = findAllClass(lastModal(L).children, 'bw-plan')[0].children.filter((n) => n && n.tag === 'li');
		assert.match(text(items[0]), /^Routing table 200 is also used by instance other: enter a table of its own under Advanced settings\.routing/);
	});
}

test('"stays off" only for an instance whose VPN DNS is off, moving to a process tunnel from WireGuard', async () => {
	// A variant the process provider offers is kept: nothing said of it.
	let r = await page('wg-to-process', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: {}, unset: [], notes: [], needs: [] } } },
	uci: { wgk: Object.assign({ '.type': 'instance' }, CORE['wg-to-process'].before, { vpn_dns: 'plain' }) } });
	await r.ctx.changeAccount(r.inst, 'acc1');
	assert.doesNotMatch(text(lastModal(r.L).children), /VPN DNS/);
	// Between two process accounts off was off already.
	r = await page('process-to-wg', { rpc: { set_instance_account: { ok: true, preview: true,
		plan: { set: {}, unset: [], notes: [], needs: [] } } },
	uci: { main: Object.assign({ '.type': 'instance' }, CORE['process-to-wg'].before, { vpn_dns: 'off' }),
		acc9: { '.type': 'account', provider: 'pool', label: 'Office' } } });
	await r.ctx.changeAccount(r.inst, 'acc9');
	assert.doesNotMatch(text(lastModal(r.L).children), /VPN DNS/);
});
