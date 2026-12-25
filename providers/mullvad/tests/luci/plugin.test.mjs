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
// The segments of the hop-mode control: the mode each one picks, its label.
function segments(seg) {
	return seg.children.filter((b) => b && b.tag === 'button')
		.map((b) => [ b.attrs['data-bw-focus'].replace(/^hop:/, ''), text(b) ]);
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test('the plugin loads in the page and the provider is usable', async () => {
	const { ctx, page } = await mullvadPage();
	assert.ok(ctx.usable('mullvad'), 'the Mullvad plugin was refused: ' + ctx.prov('mullvad').pluginProblem);
	assert.match(text(ctx.provListEl), /Mullvad VPN/);
	assert.deepEqual(htmlAssignments(page), [], 'nothing on the page may go through innerHTML');
});

test('the hop modes are named, multihop with what its locations mean', async () => {
	const { ctx } = await mullvadPage();
	assert.deepEqual(segments(ctx.hopSeg), [ [ 'standard', 'Standard' ], [ 'multihop', 'Multihop' ] ]);
	ctx.setHopMode('multihop');
	assert.match(text(ctx.hopNote), /enters through one relay and leaves through another/);
});

test('the resolvers are named, with their addresses', async () => {
	const { ctx } = await mullvadPage();
	const o = options(ctx.dnsSel);
	assert.deepEqual(o[1], [ 'standard', 'Mullvad resolver inside the tunnel' ]);
	assert.deepEqual(o[2], [ 'block_ads', 'Mullvad resolver, blocking ads' ]);
	assert.deepEqual(o[o.length - 1], [ 'block_all', 'Mullvad resolver, blocking everything it can' ]);
	assert.equal(o.length, 11, 'off, the resolver and nine blocking variants');
	assert.ok(o.every((x) => x[1] !== x[0]), 'a variant without its label');
	// The addresses of the selected one, on the line below the select.
	for (const [ id, addrs ] of [ [ 'standard', '10.64.0.1, fc00:bbbb:bbbb:bb01::1' ],
		[ 'block_ads', '100.64.0.1' ], [ 'block_all', '100.64.0.63' ] ]) {
		ctx.dnsSel.value = id;
		ctx.dnsSel.attrs.change();
		assert.equal(text(ctx.dnsAddrs), 'Addresses: ' + addrs);
	}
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
	// Every branch open, so the server rows are drawn.
	ctx._srvExp = {};
	for (const c of ctx.skTree(ctx)) {
		ctx._srvExp[c.cc] = true;
		for (const ci of c.cities)
			ctx._srvExp[ci.key] = true;
	}
	ctx.srvRenderList();
	assert.equal(findAllClass(ctx.srvPanel, 'bw-srv-v6').length, 0, 'a per-server IPv6 badge where every server has it');
	assert.deepEqual(findAllClass(ctx.srvPanel, 'bw-feat').map(text), [ 'Mullvad-owned only' ]);
	assert.ok(findAllClass(ctx.srvPanel, 'bw-feat-badge').map(text).includes('Mullvad-owned'),
		'the tag is the plain word "owned" rather than what it means');
});

test('multihop offers the entry locations from Mullvad\'s relay countries and cities, and saves them', async () => {
	const { ctx, L } = await mullvadPage({ instance: { hop_mode: 'multihop', entry_locations: [ 'de' ] } });
	assert.ok(!ctx.entryRow.classList.contains('hidden'), 'no entry choice in a select-entry mode');
	assert.equal(ctx.entryMode.value, 'chosen');
	const ep = ctx.entryPool;
	assert.deepEqual(ep.poolEntries.map((e) => e.code), [ 'de' ]);
	const EV = { stopPropagation() {}, preventDefault() {} };
	ep.poolTrigger.attrs.click(EV);
	const keys = [];
	const walk = (n) => {
		if (!n || typeof n !== 'object')
			return;
		const k = n.attrs && n.attrs['data-bw-focus'];
		if (typeof k === 'string' && k.indexOf('entry-cc:') === 0)
			keys.push(k.slice('entry-cc:'.length));
		(n.children || []).forEach(walk);
	};
	walk(ep.poolPanel);
	assert.deepEqual(keys, [ 'al', 'fr', 'de', 'se' ].sort((a, b) =>
		ctx.countryLabel(a).localeCompare(ctx.countryLabel(b))), 'the relay countries are not offered as entries');
	ctx.pkToggleWhole(ep, 'de');
	ctx.pkToggleWhole(ep, 'se');
	ctx.collectIntoUci();
	assert.deepEqual(L.uciData.burrow.main.entry_locations, [ 'se' ]);
	ctx.entryMode.value = 'auto';
	ctx.collectIntoUci();
	assert.deepEqual([ L.uciData.burrow.main.entry_mode, L.uciData.burrow.main.entry_locations ], [ 'auto', [ 'se' ] ],
		'Automatic is not saved as the mode, or the chosen locations were not kept for a switch back');
	ctx.setHopMode('standard');
	assert.ok(ctx.entryRow.classList.contains('hidden'), 'the entry choice stays in the standard mode');
});

test('the status card says how long the account is paid and how many devices it uses', async () => {
	const until = Math.floor(Date.now() / 1000) + 20 * 86400;
	const { ctx } = await mullvadPage({ rpc: { account: { ok: true, account: { expires_at: until,
		devices_max: 5, devices_used: 2 } } } });
	await ctx.loadAccount('mullvad1');
	const fact = findAllClass(ctx.stateEl, 'bw-fact').map(text).find((f) => /^Plan/.test(f));
	assert.ok(fact, 'no account line on the status card');
	assert.match(fact, /paid until .+, 2 of 5 devices/);
});

test('an account without time left says so, and Check again asks Mullvad before reloading', async () => {
	const { ctx, L } = await mullvadPage({ session: { logged_in: false, action: 'account_expired' },
		rpc: { refresh_session: { ok: true } } });
	const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'mullvad');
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
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'refresh_session').args, [ 'mullvad1' ]);
	assert.deepEqual(ctx._notices.filter((n) => n.kind === 'error'), [], 'a check that worked reported a failure');
	const out = findAllClass(findAllClass(card, 'bw-prov-act')[0], 'cbi-button-remove').map(text);
	assert.deepEqual(out, [ 'Sign out' ], 'the expired account cannot be left for another one');
});

for (const [ name, answer, said ] of [
	[ 'a check Mullvad refuses', { ok: false, error: 'Mullvad answered HTTP 503', code: 'network' }, /HTTP 503/ ],
	[ 'a refused check without a reason', { ok: false }, /no response/ ],
	[ 'a check that never reaches the router', () => Promise.reject(new Error('XHR request timed out')), /timed out/ ]
]) {
	test(name + ' says so, and the page still reloads the status', async () => {
		const { ctx, L } = await mullvadPage({ session: { logged_in: false, action: 'account_expired' },
			rpc: { refresh_session: answer } });
		const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'mullvad');
		const before = L.rpcCalls.length;
		await findAllClass(card, 'cbi-button-apply')[0].attrs.click();
		const errs = ctx._notices.filter((n) => n.kind === 'error');
		assert.equal(errs.length, 1, JSON.stringify(ctx._notices));
		assert.match(errs[0].text, /The account could not be checked: /);
		assert.match(errs[0].text, said);
		assert.ok(L.rpcCalls.slice(before).some((c) => c.method === 'status'), 'the status was not reloaded');
	});
}

test('the sign-out note is on the signed-in card and in the notice after signing out', async () => {
	const { ctx } = await mullvadPage({ rpc: { logout: { ok: true } } });
	const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'mullvad');
	assert.match(text(card), /devices its instances registered stay on the account/);
	await ctx.handleLogout('mullvad1');
	assert.ok(ctx._notices.some((n) => /Signed out of Mullvad VPN.*devices its instances registered stay/.test(n.text)));
});

// ── the port, per instance ────────────────────────────────────────────────

function portEl(ctx) {
	return ctx.accountPlugin('mullvad1').portEl;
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

test('the port is in the instance\'s form: an edit marks the form, not the Mullvad row', async () => {
	const { ctx } = await mullvadPage();
	const sec = findAllClass(ctx.formNode, 'bw-inst-settings');
	assert.equal(sec.length, 1, 'no Mullvad section in the instance form');
	assert.ok(sec[0].contains(portEl(ctx)), 'the port is not in the instance form');
	assert.ok(!findAllClass(ctx.provListEl, 'bw-prov-detail')[0].contains(portEl(ctx)),
		'the port is still on the Providers tab');
	(portEl(ctx).listeners.input || []).forEach((fn) => fn());
	assert.equal(ctx._dirty, true);
	assert.ok(ctx._provRows.mullvad1.saveEl.classList.contains('hidden'), 'the row offers a Save for an instance option');
});

test('the port sits on the form\'s grid: a LuCI row, titled and described, its title naming the field', async () => {
	const { ctx } = await mullvadPage();
	const sec = findAllClass(ctx.formNode, 'bw-inst-settings')[0];
	assert.equal(findAllClass(sec, 'bw-field').length, 0, 'the stacked dialog field is back');
	const rows = findAllClass(sec, 'cbi-value');
	assert.equal(rows.length, 1);
	const title = findAllClass(rows[0], 'cbi-value-title')[0];
	const field = findAllClass(rows[0], 'cbi-value-field')[0];
	assert.equal(text(title), 'Port');
	assert.ok(field.contains(portEl(ctx)), 'the port is not in the row\'s field');
	assert.ok(portEl(ctx).attrs.id && title.attrs.for === portEl(ctx).attrs.id, 'the title does not name the port');
	assert.match(text(findAllClass(field, 'cbi-value-description')[0]), /51820/);
	// The same markup as the form's own rows.
	const own = findAllClass(ctx.formNode, 'cbi-value').filter((r) => !sec.contains(r))[0];
	assert.deepEqual(own.children.map((c) => c.attrs.class), rows[0].children.map((c) => c.attrs.class));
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
	const pl = ctx.accountPlugin('mullvad1');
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
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'devices').map((c) => c.args), [ [ 'mullvad1' ] ]);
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
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'remove_device').args, [ 'mullvad1', 'dev-phone' ]);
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

// Which devices are this router's comes from the instances' registrations.
// When that cannot be read the list is still shown, but nothing in it can be
// removed: any row could be the device a tunnel here runs on.
const OWNED = { instances: [ { instance: 'main', provider: 'mullvad', state: 'connected', configured: true,
	enabled: true, registration: { present: true, provider: 'mullvad', id: 'dev-main' } } ] };

// The instances answer: the page's own load gets `first`, later lookups `later`.
function instancesThen(first, later) {
	let n = 0;
	return () => (n++ === 0 ? first : (typeof later === 'function' ? later() : later));
}

// Records that do not say plainly which device an instance holds. None of
// them may pass for "this instance has no device": the list is read-only.
const MALFORMED = [
	[ 'an instance without a registration', { instances: [ { instance: 'main' } ] } ],
	[ 'a registration without a present flag', { instances: [ { instance: 'main',
		registration: { provider: 'mullvad', id: 'dev-main' } } ] } ],
	[ 'a present flag that is 0', { instances: [ { instance: 'main',
		registration: { present: 0, provider: 'mullvad', id: 'dev-main' } } ] } ],
	[ 'a present flag that is "true"', { instances: [ { instance: 'main',
		registration: { present: 'true', provider: 'mullvad', id: 'dev-main' } } ] } ],
	[ 'a registration that is not an object', { instances: [ { instance: 'main', registration: 'none' } ] } ],
	[ 'a registration without an id', { instances: [ { instance: 'main',
		registration: { present: true, provider: 'mullvad' } } ] } ],
	[ 'a registration whose id is not a string', { instances: [ { instance: 'main',
		registration: { present: true, provider: 'mullvad', id: 7 } } ] } ],
	[ 'a registration whose id is empty', { instances: [ { instance: 'main',
		registration: { present: true, provider: 'mullvad', id: '' } } ] } ],
	[ 'a registration without a provider', { instances: [ { instance: 'main',
		registration: { present: true, id: 'dev-main' } } ] } ],
	[ 'a registration whose provider is not a string', { instances: [ { instance: 'main',
		registration: { present: true, provider: 7, id: 'dev-main' } } ] } ],
	[ 'an instance named ""', { instances: [ { instance: '',
		registration: { present: true, provider: 'mullvad', id: 'dev-main' } } ] } ],
	[ 'an instance that is not an object', { instances: [ 'main' ] } ]
];

for (const [ name, later ] of [
	[ 'fails', () => Promise.reject(new Error('XHR request timed out')) ],
	[ 'answers an error', { error: 'Access denied' } ],
	[ 'answers no list', { instances: 'main' } ],
	[ 'answers an instance without a name', { instances: [ { provider: 'mullvad',
		registration: { present: true, provider: 'mullvad', id: 'dev-main' } } ] } ],
	...MALFORMED.map(([ what, answer ]) => [ 'answers ' + what, answer ])
]) {
	test('when the ownership lookup ' + name + ', the devices are shown without Remove, with the reason', async () => {
		const { ctx, L } = await devicesPage({ instances: instancesThen(OWNED, later) });
		const el = await openDevices(ctx);
		const rows = findAllClass(el, 'bw-mullvad-device');
		assert.equal(rows.length, 2, text(el));
		assert.equal(findAllClass(el, 'cbi-button-remove').length, 0, 'a device was offered for removal: ' + text(el));
		assert.match(text(el), /Which of these devices this router uses could not be read \(.+\), so none can be removed here/);
		assert.equal(L.rpcCalls.filter((c) => c.method === 'remove_device').length, 0);
	});
}

test('an instance without a registration, and one of another provider, hold no device here', async () => {
	const OTHER = { instances: OWNED.instances.concat([
		{ instance: 'spare', provider: 'mullvad', registration: { present: false, expires_at: 0, expired: false, days_left: null } },
		{ instance: 'proton', provider: 'proton', registration: { present: true, provider: 'proton', id: 'cert-1' } }
	]) };
	const { ctx, L } = await devicesPage({ instances: OTHER, remove_device: { ok: true } });
	const el = await openDevices(ctx);
	const rows = findAllClass(el, 'bw-mullvad-device');
	assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 0, 'this router\'s own device was offered');
	assert.equal(findAllClass(rows[1], 'cbi-button-remove').length, 1, 'another device was not offered: ' + text(el));
	assert.doesNotMatch(text(el), /could not be read/, 'whole records were taken for a failed lookup');
	await findAllClass(rows[1], 'cbi-button-remove')[0].attrs.click({});
	assert.deepEqual(L.rpcCalls.find((c) => c.method === 'remove_device').args, [ 'mullvad1', 'dev-phone' ]);
});

test('the reason names the instance whose record cannot be read', async () => {
	const malformed = (what) => MALFORMED.find(([ w ]) => w === what)[1];
	const named = await devicesPage({ instances: instancesThen(OWNED, malformed('a registration without an id')) });
	const el = await openDevices(named.ctx);
	assert.match(text(el), /could not be read \(the router sent no usable registration for instance "main"\)/);
	const unnamed = await devicesPage({ instances: instancesThen(OWNED, malformed('an instance named ""')) });
	const el2 = await openDevices(unnamed.ctx);
	assert.match(text(el2), /could not be read \(the router sent an instance it could not describe\)/);
});

test('right before removing, the ownership is asked again: a device an instance took meanwhile stays', async () => {
	const NOW_OWNED = { instances: OWNED.instances.concat([ { instance: 'media', provider: 'mullvad',
		registration: { present: true, provider: 'mullvad', id: 'dev-phone' } } ]) };
	let n = 0;
	const { ctx, L } = await devicesPage({ instances: () => (n++ < 2 ? OWNED : NOW_OWNED),
		remove_device: { ok: true } });
	const el = await openDevices(ctx);
	await findAllClass(findAllClass(el, 'bw-mullvad-device')[1], 'cbi-button-remove')[0].attrs.click({});
	assert.equal(L.rpcCalls.filter((c) => c.method === 'remove_device').length, 0, 'a device in use here was removed');
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /"happy seagull" was not removed: instance media/.test(n.text)),
		JSON.stringify(ctx._notices));
});

test('a removal whose ownership re-check fails is not sent', async () => {
	let n = 0;
	const { ctx, L } = await devicesPage({ instances: () => (n++ < 2 ? OWNED : Promise.reject(new Error('gone'))),
		remove_device: { ok: true } });
	const el = await openDevices(ctx);
	await findAllClass(findAllClass(el, 'bw-mullvad-device')[1], 'cbi-button-remove')[0].attrs.click({});
	assert.equal(L.rpcCalls.filter((c) => c.method === 'remove_device').length, 0);
	assert.ok(ctx._notices.some((n) => n.kind === 'error' && /was not removed: which devices this router uses could not be read \(gone\)/.test(n.text)),
		JSON.stringify(ctx._notices));
});

// The same records, this time arriving at the re-check after a good listing
// had offered Remove: the confirmation is not enough, nothing is sent.
for (const [ what, answer ] of MALFORMED) {
	test('when the ownership re-check answers ' + what + ', the removal is not sent', async () => {
		let n = 0;
		const { ctx, L } = await devicesPage({ instances: () => (n++ < 2 ? OWNED : answer), remove_device: { ok: true } });
		const el = await openDevices(ctx);
		const btn = findAllClass(findAllClass(el, 'bw-mullvad-device')[1], 'cbi-button-remove')[0];
		assert.ok(btn, 'the device was not offered on a whole record');
		await btn.attrs.click({});
		assert.equal(L.rpcCalls.filter((c) => c.method === 'remove_device').length, 0, 'a removal was sent on an unknown ownership');
		assert.ok(ctx._notices.some((n) => n.kind === 'error' &&
			/was not removed: which devices this router uses could not be read \(.+\)/.test(n.text)), JSON.stringify(ctx._notices));
		assert.equal(findAllClass(el, 'cbi-button-remove').length, 0, 'the list still offers Remove: ' + text(el));
	});
}

// ── whose device: the account each registration was made on ──────────────
// The status says which account an instance's device was registered on.
// Only a valid account other than the one shown excuses a record; a record
// without one, with a malformed one, or any record while the account shown
// is not known, keeps its device protected.

function ownedOn(account) {
	const reg = { present: true, provider: 'mullvad', id: 'dev-main' };
	if (account !== undefined)
		reg.account = account;
	return { instances: [ { instance: 'main', provider: 'mullvad', state: 'connected', configured: true,
		enabled: true, registration: reg } ] };
}

async function devicesOf(account, instances) {
	const { ctx, L } = await devicesPage({ instances, remove_device: { ok: true } });
	ctx.accountPlugin('mullvad1').api.account = account;
	const el = await openDevices(ctx);
	return { el, L, rows: findAllClass(el, 'bw-mullvad-device') };
}

test('a device registered on another Mullvad account is not this account\'s: it can be removed', async () => {
	const { el, rows } = await devicesOf({ id: 'mullvad1' }, ownedOn('mullvad2'));
	assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 1, 'a device of another account was protected: ' + text(el));
	assert.doesNotMatch(text(rows[0]), /instance main on this router/);
});

test('a device registered on this account stays protected', async () => {
	const { el, rows } = await devicesOf({ id: 'mullvad1' }, ownedOn('mullvad1'));
	assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 0, 'this router\'s device was offered: ' + text(el));
	assert.match(text(rows[0]), /instance main on this router/);
});

for (const [ what, account, instances ] of [
	[ 'a record without an account', { id: 'mullvad1' }, ownedOn(undefined) ],
	[ 'a record whose account is malformed', { id: 'mullvad1' }, ownedOn('Mullvad 2') ],
	[ 'a record whose account is not text', { id: 'mullvad1' }, ownedOn(2) ],
	[ 'any record while the account shown is not known', null, ownedOn('mullvad2') ],
	[ 'any record while the account shown is malformed', { id: '../x' }, ownedOn('mullvad2') ]
]) {
	test(what + ' keeps its device protected', async () => {
		const { el, rows } = await devicesOf(account, instances);
		assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 0, 'the device was offered: ' + text(el));
		assert.match(text(rows[0]), /instance main on this router/);
	});
}

// ── the page binds the plugin to its account ──────────────────────────────

test('the page hands the plugin its account, so another account\'s device is told apart without help', async () => {
	const { ctx, L } = await mullvadPage({ status: { registration: { present: true, provider: 'mullvad', id: 'dev-main' } },
		rpc: { devices: { ok: true, devices: [
			{ id: 'dev-main', name: 'quick otter', created: 1 }, { id: 'dev-other', name: 'calm heron', created: 2 } ] },
		instances: { instances: [
			{ instance: 'main', provider: 'mullvad', account: 'mullvad1', state: 'connected', configured: true, enabled: true,
				registration: { present: true, provider: 'mullvad', account: 'mullvad1', id: 'dev-main' } },
			{ instance: 'kids', provider: 'mullvad', account: 'mullvad2', state: 'connected', configured: true, enabled: true,
				registration: { present: true, provider: 'mullvad', account: 'mullvad2', id: 'dev-other' } } ] },
		remove_device: { ok: true } } });
	const pl = ctx.accountPlugin('mullvad1');
	assert.deepEqual(pl.api.account, { id: 'mullvad1', label: 'Mullvad VPN' });
	pl.devicesBox.open = true;
	(pl.devicesBox.listeners.toggle || []).forEach((fn) => fn());
	await new Promise((r) => setTimeout(r, 0));
	await new Promise((r) => setTimeout(r, 0));
	const rows = findAllClass(pl.devicesEl, 'bw-mullvad-device');
	assert.equal(rows.length, 2);
	assert.equal(findAllClass(rows[0], 'cbi-button-remove').length, 0, 'this account\'s device was offered');
	assert.equal(findAllClass(rows[1], 'cbi-button-remove').length, 1,
		'a device registered on the other Mullvad account was protected as this one\'s');
	assert.deepEqual(L.rpcCalls.filter((c) => c.method === 'devices').map((c) => c.args), [ [ 'mullvad1' ] ]);
});

test('the plugin as it shipped for contract 1 is refused, not run with its port in the wrong place', async () => {
	const { mkdtempSync, readFileSync, writeFileSync, rmSync } = await import('node:fs');
	const { tmpdir } = await import('node:os');
	const { join } = await import('node:path');
	const { PLUGIN } = await import('./page.mjs');
	const dir = mkdtempSync(join(tmpdir(), 'bw-v1-'));
	try {
		const v1 = join(dir, 'mullvad.js');
		const src = readFileSync(PLUGIN, 'utf8');
		writeFileSync(v1, src.replace('contract_version: 2,', 'contract_version: 1,'));
		const { ctx } = await mullvadPage({ plugin: v1 });
		assert.equal(ctx.usable('mullvad'), false);
		assert.equal(ctx.prov('mullvad').pluginProblem, 'version');
		assert.equal(ctx.accountUsable('mullvad1'), false);
		assert.match(text(ctx.provListEl), /written for another version of burrow/);
		assert.equal(findAllClass(ctx.formNode, 'bw-inst-settings').length, 0, 'the v1 plugin rendered the port');
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

// ── the transport over TCP ───────────────────────────────────────────────

const transportSelect = (ctx) => ctx.transportSel;
const transportWhy = (ctx) => ctx.transportWhy.classList.contains('hidden') ? '' : text(ctx.transportWhy);

test('TCP is offered by name for standard connections', async () => {
	const { ctx } = await mullvadPage();
	const options = transportSelect(ctx).children.map((o) => [ o.attrs.value, text(o), o.disabled === true ]);
	assert.deepEqual(options, [ [ 'udp', 'UDP', false ], [ 'tcp', 'TCP', false ] ]);
	ctx.setHopMode('multihop');
	assert.equal(transportSelect(ctx).children[1].disabled, true);
});

test('TCP kept under multihop says why in Mullvad\'s terms', async () => {
	const { ctx } = await mullvadPage({ instance: { transport: 'tcp', hop_mode: 'multihop' } });
	assert.equal(transportSelect(ctx).value, 'tcp');
	assert.equal(transportWhy(ctx),
		'Multihop picks the exit relay by its UDP port, which TCP does not carry: choose UDP, or the Standard hop mode.');
	assert.equal(ctx.saveProblem(), transportWhy(ctx));
});

test('the port says it has no effect over TCP', async () => {
	const { ctx } = await mullvadPage();
	assert.match(text(findAllClass(ctx.formNode, 'bw-inst-settings')[0]), /It has no effect over TCP\./);
});
