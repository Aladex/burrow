// SPDX-License-Identifier: MIT
// The Mullvad plugin inside the real page: its hop modes, resolvers and
// relay tag by name, IPv6 on every relay (Automatic offered, nothing per
// server), the entry-location choice of the multihop mode over Mullvad's
// relay countries, the account line, an account without time left, the
// sign-out note, the per-instance port and the account's devices.
//
// Run: node --test providers/mullvad/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, htmlAssignments } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { mullvadPage } from './page.mjs';

function options(sel) {
	return sel.children.filter((o) => o && o.tag === 'option').map((o) => [ o.attrs.value, text(o) ]);
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test('the plugin loads in the page and the provider is usable', async () => {
	const { ctx, page } = await mullvadPage();
	assert.ok(ctx.usable('mullvad'), 'the Mullvad plugin was refused: ' + ctx.prov('mullvad').pluginProblem);
	assert.match(text(ctx.bandEl), /Mullvad VPN account/);
	assert.deepEqual(htmlAssignments(page), [], 'nothing on the page may go through innerHTML');
});

test('the hop modes are named, multihop with what its locations mean', async () => {
	const { ctx } = await mullvadPage();
	assert.deepEqual(options(ctx.hopSel), [ [ 'standard', 'Standard' ], [ 'multihop', 'Multihop' ] ]);
	ctx.setHopMode('multihop');
	assert.match(text(ctx.hopNote), /enters through one relay and leaves through another/);
});

test('the resolvers are named, with their addresses', async () => {
	const { ctx } = await mullvadPage();
	const o = options(ctx.dnsSel);
	assert.deepEqual(o[1], [ 'standard', 'Mullvad resolver inside the tunnel (10.64.0.1, fc00:bbbb:bbbb:bb01::1)' ]);
	assert.deepEqual(o[2], [ 'block_ads', 'Mullvad resolver, blocking ads (100.64.0.1)' ]);
	assert.deepEqual(o[o.length - 1], [ 'block_all', 'Mullvad resolver, blocking everything it can (100.64.0.63)' ]);
	assert.equal(o.length, 11, 'off, the resolver and nine blocking variants');
	assert.ok(o.every((x) => x[1] !== x[0]), 'a variant without its label');
});

test('IPv6 on every relay: Automatic is offered, and nothing is decided per server', async () => {
	const { ctx } = await mullvadPage({ instance: { auto_routing: '0', source_network: [ 'lan' ], ipv6_mode: 'auto' } });
	assert.deepEqual(options(ctx.v6Sel).map((o) => o[0]), [ 'block', 'auto', 'off' ]);
	assert.equal(ctx.v6Only, null, 'a requirement that filters nothing is offered');
	ctx.poolOpenPanel();
	assert.equal(findAllClass(ctx.poolPanel, 'bw-pool-v6only').length, 0);
	ctx.poolClosePanel();
	ctx.srvOpenPanel();
	await tick();
	assert.equal(findAllClass(ctx.srvPanel, 'bw-srv-v6').length, 0, 'a per-server IPv6 badge where every server has it');
	assert.deepEqual(findAllClass(ctx.srvPanel, 'bw-feat').map(text), [ 'Mullvad-owned' ]);
	assert.ok(findAllClass(ctx.srvPanel, 'bw-feat-badge').map(text).includes('owned'));
});

test('multihop offers the entry locations from Mullvad\'s relay countries, and saves them', async () => {
	const { ctx, L } = await mullvadPage({ instance: { hop_mode: 'multihop', entry_locations: [ 'de' ] } });
	assert.ok(!ctx.entryRow.classList.contains('hidden'), 'no entry choice in a select-entry mode');
	const opts = ctx.entrySel.children.map((o) => [ o.value, o.selected === true ]);
	assert.deepEqual(opts.map((o) => o[0]), [ 'al', 'fr', 'de', 'se' ].sort((a, b) =>
		ctx.countryLabel(a).localeCompare(ctx.countryLabel(b))));
	assert.deepEqual(opts.filter((o) => o[1]).map((o) => o[0]), [ 'de' ]);
	ctx.entrySel.children.forEach((o) => { o.selected = (o.value === 'se'); });
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'se' ]);
	ctx.setHopMode('standard');
	assert.ok(ctx.entryRow.classList.contains('hidden'), 'the entry choice stays in the standard mode');
});

test('the status card says how long the account is paid and how many devices it uses', async () => {
	const until = Math.floor(Date.now() / 1000) + 20 * 86400;
	const { ctx } = await mullvadPage({ rpc: { account: { ok: true, account: { expires_at: until,
		devices_max: 5, devices_used: 2 } } } });
	await ctx.loadAccount('mullvad');
	const fact = findAllClass(ctx.stateEl, 'bw-fact').map(text).find((f) => /^Plan/.test(f));
	assert.ok(fact, 'no account line on the status card');
	assert.match(fact, /paid until .+, 2 of 5 devices/);
});

test('an account without time left says so, and Check again asks Mullvad before reloading', async () => {
	const { ctx, L } = await mullvadPage({ session: { logged_in: false, action: 'account_expired' },
		rpc: { refresh_session: { ok: true } } });
	const card = findAllClass(ctx.bandEl, 'bw-acct').find((c) => c.attrs['data-provider'] === 'mullvad');
	assert.match(text(card), /no time left on the account/);
	assert.match(text(card), /Add time to the account at mullvad\.net/);
	assert.doesNotMatch(text(card), /Sign in/, 'an account without time is not a lost sign-in');
	const btn = findAllClass(card, 'cbi-button-apply')[0];
	assert.equal(text(btn), 'Check again');
	const before = L.rpcCalls.length;
	await btn.attrs.click();
	const after = L.rpcCalls.slice(before).map((c) => c.method);
	assert.equal(after[0], 'refresh_session');
	assert.ok(after.includes('status'), 'the page did not reload the status');
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'refresh_session').args, [ 'mullvad' ]);
});

test('the sign-out note is on the signed-in card and in the notice after signing out', async () => {
	const { ctx } = await mullvadPage({ rpc: { logout: { ok: true } } });
	const card = findAllClass(ctx.bandEl, 'bw-acct').find((c) => c.attrs['data-provider'] === 'mullvad');
	assert.match(text(card), /devices its instances registered stay on the account/);
	await ctx.handleLogout('mullvad');
	assert.ok(ctx._notices.some((n) => /Signed out of Mullvad VPN.*devices its instances registered stay/.test(n.text)));
});

// ── the port, per instance ────────────────────────────────────────────────

function portEl(ctx) {
	return ctx.plugin('mullvad').portEl;
}

test('the port control shows the selected instance\'s port, and follows a switch', async () => {
	const { ctx } = await mullvadPage({ instance: { mullvad_port: '53' }, media: { mullvad_port: '4000' } });
	assert.equal(portEl(ctx).value, '53');
	await ctx.selectInstance('media');
	assert.equal(portEl(ctx).value, '4000', 'the port of the instance just left stayed');
});

test('a port outside Mullvad\'s ranges is refused on save; one inside is written to the instance', async () => {
	const { ctx, L } = await mullvadPage();
	const el = portEl(ctx);
	el.value = '3000';
	(el.listeners.input || []).forEach((fn) => fn());
	assert.equal(ctx._dirty, true);
	assert.match(ctx.saveProblem(), /must be 51820 or one of 53, 123/);
	for (const good of [ '53', '123', '4000', '51820', '60000', '' ]) {
		el.value = good;
		assert.equal(ctx.saveProblem(), null, 'refused ' + JSON.stringify(good));
	}
	el.value = '33565';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.mullvad_port, '33565');
	assert.equal((L.uciData.burrow.globals || {}).mullvad_port, undefined);
	el.value = '';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.mullvad_port, undefined, 'the default is the absence of the option');
});

test('the port control reports its edits by name', async () => {
	const { ctx } = await mullvadPage();
	const rev = ctx._editRev || 0;
	(portEl(ctx).listeners.input || []).forEach((fn) => fn());
	assert.equal(ctx._optEdits.mullvad.port, ctx._editRev);
	assert.ok(ctx._editRev > rev);
});

// ── the account's devices ─────────────────────────────────────────────────

const DEVICES = [
	{ id: 'dev-main', name: 'quiet lynx', created_at: Math.floor(Date.now() / 1000) - 86400 },
	{ id: 'dev-phone', name: 'happy seagull', created_at: Math.floor(Date.now() / 1000) - 10 * 86400 }
];

function devicesPage(rpc) {
	return mullvadPage({ status: { registration: { present: true, provider: 'mullvad', id: 'dev-main' } },
		rpc: Object.assign({ devices: { ok: true, devices: DEVICES } }, rpc || {}) });
}

async function openDevices(ctx) {
	const pl = ctx.plugin('mullvad');
	pl.devicesBox.open = true;
	(pl.devicesBox.listeners.toggle || []).forEach((fn) => fn());
	await tick();
	await tick();
	return pl.devicesEl;
}

test('the devices are listed only when asked for, with the one this router uses marked', async () => {
	const { ctx, L } = await devicesPage();
	assert.equal(L.rpcCalls.filter((c) => c.method === 'devices').length, 0, 'the page asked Mullvad on load');
	const el = await openDevices(ctx);
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'devices').map((c) => c.args), [ [ 'mullvad' ] ]);
	assert.match(text(el), /2 of 5 devices in use\. Deleting an instance removes its device\./);
	const rows = findAllClass(el, 'bw-mullvad-device');
	assert.match(text(rows[0]), /quiet lynx.*instance main on this router/);
	assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 0, 'this router\'s own device can be removed here');
	assert.match(text(rows[1]), /happy seagull.*added /);
	assert.equal(findAllClass(rows[1], 'cbi-button-remove').length, 1);
});

test('removing another device asks, removes it by id and lists again', async () => {
	const { ctx, L } = await devicesPage({ remove_device: { ok: true } });
	const el = await openDevices(ctx);
	const asked = [];
	const real = globalThis.window.confirm;
	globalThis.window.confirm = (q) => { asked.push(q); return true; };
	try {
		await findAllClass(findAllClass(el, 'bw-mullvad-device')[1], 'cbi-button-remove')[0].attrs.click({});
	} finally {
		globalThis.window.confirm = real;
	}
	assert.match(asked[0], /Remove the device "happy seagull" from the Mullvad account/);
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'remove_device').args, [ 'mullvad', 'dev-phone' ]);
	assert.equal(L.rpcCalls.filter((c) => c.method === 'devices').length, 2, 'the list was not read again');
	assert.ok(ctx._notices.some((n) => /"happy seagull" was removed/.test(n.text)));
});

test('a removal that is not confirmed does nothing; a refused one says why', async () => {
	const { ctx, L } = await devicesPage({ remove_device: { ok: false, error: 'not logged in', code: 'not_logged_in' } });
	const el = await openDevices(ctx);
	const btn = () => findAllClass(findAllClass(el, 'bw-mullvad-device')[1], 'cbi-button-remove')[0];
	const real = globalThis.window.confirm;
	globalThis.window.confirm = () => false;
	try {
		await btn().attrs.click({});
	} finally {
		globalThis.window.confirm = real;
	}
	assert.equal(L.rpcCalls.filter((c) => c.method === 'remove_device').length, 0);
	await btn().attrs.click({});
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /could not be removed: not logged in/.test(n.text)));
});

test('a device list Mullvad refuses is said in place', async () => {
	const { ctx } = await devicesPage({ devices: { ok: false, error: 'Mullvad is rate limiting requests', code: 'rate_limited' } });
	const el = await openDevices(ctx);
	assert.match(text(el), /could not be listed: Mullvad is rate limiting requests/);
});
