// SPDX-License-Identifier: MIT
// The AdGuard VPN plugin inside the real page: loaded for an adguard
// account, its hop mode, resolvers and free tag by name, the account line
// from the provider's own account_info answers, the sign-out note, and the
// connection settings of an instance (the protocol, post-quantum key
// exchange and the TLS fingerprint), with their defaults and their way into the instance's options.
//
// Run: node --test providers/adguard/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { text, findAllClass, htmlAssignments } from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import { adguardPage, answer, PLUGIN, CAPS } from './page.mjs';

function options(sel) {
	return sel.children.filter((o) => o && o.tag === 'option').map((o) => [ o.attrs.value, text(o) ]);
}

test('the plugin loads in the page for an adguard account and the provider is usable', async () => {
	const { ctx, page } = await adguardPage();
	assert.ok(ctx.usable('adguard'), 'the plugin was refused: ' + ctx.prov('adguard').pluginProblem);
	assert.equal(ctx.accountProvider('adguard1'), 'adguard');
	assert.ok(ctx.accountPlugin('adguard1'), 'the account has no plugin object');
	assert.match(text(ctx.provListEl), /AdGuard VPN/);
	assert.deepEqual(htmlAssignments(page), [], 'nothing on the page may go through innerHTML');
});

test('the plugin is written for the page\'s contract; one for another is refused, not run', async () => {
	const { L } = await adguardPage();
	const pl = L.loadPlugin(PLUGIN);
	assert.equal(pl.contract_version, 2);
	assert.equal(pl.id, 'adguard');
	const { ctx } = await adguardPage({ plugin: Object.assign(Object.create(pl), { contract_version: 1 }) });
	assert.equal(ctx.usable('adguard'), false);
	assert.equal(ctx.prov('adguard').pluginProblem, 'version');
});

test('the hop mode, the resolvers and the free tag are named', async () => {
	const { ctx } = await adguardPage();
	const pl = ctx.accountPlugin('adguard1');
	assert.equal(pl.hopModes.standard.label, 'Standard');
	assert.equal(pl.dns.adguard, 'AdGuard DNS, blocking ads and trackers');
	assert.equal(pl.dns.adguard_unfiltered, 'AdGuard DNS, without filtering');
	assert.equal(pl.features.free.badge, 'free');
});

// ── the account line ──────────────────────────────────────────────────────

async function accountLine(recorded) {
	const { ctx } = await adguardPage({ rpc: { account: answer(recorded) } });
	await ctx.loadAccount('adguard1');
	return ctx.accountFact('adguard1');
}

test('a premium account: the plan, the license\'s expiry and the devices it allows', async () => {
	const line = await accountLine('account_premium');
	assert.match(line, /^Premium, license until .+, up to 10 devices$/);
});

test('a free account: the plan, said as such', async () => {
	const line = await accountLine('account_free');
	assert.match(line, /^Free plan, license until .+, up to 10 devices$/);
});

test('a license over its device limit says the service may refuse new devices', async () => {
	const line = await accountLine('account_limit');
	assert.match(line, /^Premium, license until .+, device limit reached, so AdGuard may refuse new devices, up to 3 devices$/);
});

test('no device limit known: no devices part, and never a guess', async () => {
	const a = answer('account_premium');
	a.account.max_devices = null;
	const { ctx } = await adguardPage({ rpc: { account: a } });
	await ctx.loadAccount('adguard1');
	const line = ctx.accountFact('adguard1');
	assert.match(line, /^Premium, license until /);
	assert.doesNotMatch(line, /device|\?/);
});

test('no count of devices in use and no traffic figures are claimed', async () => {
	for (const rec of [ 'account_premium', 'account_free', 'account_limit' ]) {
		const line = await accountLine(rec);
		assert.doesNotMatch(line, /\d+ of \d+|in use|traffic|GB|MB/i, rec + ': ' + line);
	}
});

test('the account line is on the status card', async () => {
	const { ctx } = await adguardPage({ rpc: { account: answer('account_premium') } });
	await ctx.loadAccount('adguard1');
	const fact = findAllClass(ctx.stateEl, 'bw-fact').map(text).find((f) => /^Plan/.test(f));
	assert.ok(fact, 'no account line on the status card');
	assert.match(fact, /Premium, license until/);
});

// ── signing out ───────────────────────────────────────────────────────────

test('the sign-out note is on the signed-in account and in the question before signing out', async () => {
	const { L, ctx } = await adguardPage();
	const card = findAllClass(ctx.provListEl, 'bw-prov').find((c) => c.attrs['data-provider'] === 'adguard');
	const note = 'Signing out stops this account\'s tunnels and forgets its tokens. Networks routed through them stay blocked until you sign in again or disable the instance.';
	assert.ok(text(card).includes(note), 'the note is not on the account');
	ctx.confirmLogout('adguard1');
	assert.ok(text(L.modals[L.modals.length - 1].children).includes(note), 'the note is not in the question');
});

test('Show code is offered only for a sign-in in progress', async () => {
	const { ctx } = await adguardPage();
	const pl = ctx.accountPlugin('adguard1');
	const api = ctx.accountApi('adguard1');
	assert.equal(pl.statusAction('login', api), null);
	assert.equal(pl.statusAction('account_expired', api), null);
	assert.equal(pl.statusAction('device_pending', api).label, 'Show code');
});

// ── settings of an instance ───────────────────────────────────────────────

function els(ctx) {
	const pl = ctx.accountPlugin('adguard1');
	return { proto: pl.protoSel, pq: pl.pqBox, tls: pl.tlsSel };
}

test('with nothing set: HTTP/2, post-quantum key exchange on, the Chrome fingerprint', async () => {
	const { ctx } = await adguardPage();
	const { proto, pq, tls } = els(ctx);
	assert.deepEqual(options(proto), [ [ 'http2', 'HTTP/2' ], [ 'http3', 'HTTP/3 (QUIC)' ] ]);
	assert.equal(proto.value, 'http2');
	assert.equal(pq.checked, true);
	assert.deepEqual(options(tls), [ [ 'chrome', 'Chrome' ], [ 'firefox', 'Firefox' ], [ 'safari', 'Safari' ],
		[ 'okhttp', 'OkHttp (Android apps)' ] ]);
	assert.equal(tls.value, 'chrome');
});

test('the fingerprints offered are the ones the router declares, the default first', async () => {
	const { ctx } = await adguardPage();
	const decl = CAPS.options.find((o) => o.name === 'tls_profile');
	const offered = options(els(ctx).tls).map((o) => o[0]);
	assert.deepEqual(offered, decl.values);
	assert.equal(offered[0], decl.default, 'the default is not first');
});

test('the fingerprint shows what the instance has, read as the router reads it', async () => {
	for (const [ uci, shown ] of [ [ 'firefox', 'firefox' ], [ 'safari', 'safari' ], [ 'okhttp', 'okhttp' ],
		[ 'chrome', 'chrome' ], [ 'Firefox', 'chrome' ], [ 'edge', 'chrome' ], [ '', 'chrome' ] ]) {
		const { ctx } = await adguardPage({ instance: { adguard_tls_profile: uci } });
		assert.equal(els(ctx).tls.value, shown, 'tls_profile ' + JSON.stringify(uci));
	}
});

test('the settings show what the instance has, read as the router reads it', async () => {
	for (const [ uciPq, on ] of [ [ '0', false ], [ 'off', false ], [ 'false', false ], [ 'no', false ],
		[ '1', true ], [ 'on', true ], [ 'garbage', true ] ]) {
		const { ctx } = await adguardPage({ instance: { adguard_protocol: 'http3', adguard_post_quantum: uciPq } });
		const { proto, pq } = els(ctx);
		assert.equal(proto.value, 'http3');
		assert.equal(pq.checked, on, 'post_quantum ' + uciPq);
	}
	const { ctx } = await adguardPage({ instance: { adguard_protocol: 'http1' } });
	assert.equal(els(ctx).proto.value, 'http2', 'a protocol the router does not take is shown as its default');
});

test('they follow the selected instance', async () => {
	const { ctx } = await adguardPage({ instance: { adguard_protocol: 'http3' },
		media: { adguard_post_quantum: '0', adguard_tls_profile: 'safari' } });
	assert.equal(els(ctx).proto.value, 'http3');
	assert.equal(els(ctx).pq.checked, true);
	assert.equal(els(ctx).tls.value, 'chrome');
	await ctx.selectInstance('media');
	assert.equal(els(ctx).proto.value, 'http2', 'the protocol of the instance just left stayed');
	assert.equal(els(ctx).pq.checked, false);
	assert.equal(els(ctx).tls.value, 'safari');
});

test('saved into the instance: a choice as the option, a default as its absence', async () => {
	const { ctx, L } = await adguardPage();
	const { proto, pq, tls } = els(ctx);
	proto.value = 'http3';
	(proto.listeners.change || []).forEach((fn) => fn());
	pq.checked = false;
	(pq.listeners.change || []).forEach((fn) => fn());
	assert.equal(ctx._dirty, true, 'an edit did not mark the instance form');
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.adguard_protocol, 'http3');
	assert.equal(L.uciData.burrow.main.adguard_post_quantum, '0');
	proto.value = 'http2';
	pq.checked = true;
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.adguard_protocol, undefined, 'the default protocol was written');
	assert.equal(L.uciData.burrow.main.adguard_post_quantum, undefined, 'the default key exchange was written');
	assert.equal(L.uciData.burrow.adguard1.adguard_protocol, undefined, 'an instance option reached the account');
});

test('the fingerprint is saved into the instance: a choice as the option, Chrome as its absence', async () => {
	const { ctx, L } = await adguardPage();
	const { tls } = els(ctx);
	tls.value = 'okhttp';
	(tls.listeners.change || []).forEach((fn) => fn());
	assert.equal(ctx._dirty, true, 'choosing a fingerprint did not mark the instance form');
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.adguard_tls_profile, 'okhttp');
	assert.equal(L.uciData.burrow.adguard1.adguard_tls_profile, undefined, 'an instance option reached the account');
	tls.value = 'chrome';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.adguard_tls_profile, undefined, 'the default fingerprint was written');
	assert.equal(L.uciData.burrow.adguard1.adguard_tls_profile, undefined, 'an instance option reached the account');
});

test('the settings sit in the instance form as LuCI rows, titled for their fields', async () => {
	const { ctx } = await adguardPage();
	const sec = findAllClass(ctx.formNode, 'bw-inst-settings');
	assert.equal(sec.length, 1, 'no AdGuard VPN section in the instance form');
	const { proto, pq, tls } = els(ctx);
	assert.ok(sec[0].contains(proto) && sec[0].contains(pq) && sec[0].contains(tls));
	assert.match(text(sec[0]), /AdGuard VPN settings/);
	const titles = findAllClass(sec[0], 'cbi-value-title');
	assert.deepEqual(titles.map(text), [ 'Protocol', 'Post-quantum key exchange', 'TLS fingerprint' ]);
	assert.deepEqual(titles.map((t) => t.attrs.for), [ 'bw-adguard-protocol', 'bw-adguard-pq', 'bw-adguard-tls' ]);
	assert.ok(!findAllClass(ctx.provListEl, 'bw-prov-detail').some((d) => d.contains(proto)),
		'an instance setting is on the Providers tab');
});
