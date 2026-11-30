// SPDX-License-Identifier: MIT
// The page with accounts of more than one provider, or with an instance that
// has no account yet: what the form starts from, what a late answer may
// still change, what a filter of one provider does to another's servers,
// and where an account's settings live and write.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, El, text, findAllClass, findOneClass } from './luci-harness.mjs';
import * as F from './fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const ACME_TREE = F.tree([ F.row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]);
const ZETA_TREE = Object.assign(F.tree([ F.row('jp', 'JP', { standard: { count: 2, load: 10 } }, 0) ]),
	{ provider: 'zeta' });

function zetaRecord(over) {
	return F.record(Object.assign({ id: 'zeta', name: 'Zeta',
		caps: F.caps({ features: [ 'streaming' ] }),
		plugin: F.plugin({ id: 'zeta', label: 'Zeta',
			features: { streaming: { label: 'Streaming', badge: 'streaming' } } }) }, over || {}));
}

// LuCI's createHandlerFn binds the method name and its arguments; the
// harness's stub hands back the name, which is enough for most tests but
// not for one that clicks.
function clickable(L) {
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
}

// ── a fresh install with one provider ─────────────────────────────────────

function freshBackend() {
	return {
		providers: { providers: [ { id: 'acme', name: 'Acme VPN', contract_version: 2,
			capabilities: F.caps(), rpc: [] } ] },
		instances: { instances: [ { instance: 'main', provider: null, account: null, state: 'not_configured',
			configured: false, action_required: 'set_account' } ] },
		session_state: { logged_in: true },
		locations: (aid) => (aid === 'acme1' ? ACME_TREE : { available: false }),
		servers: { relays: [], available: true },
		account: { ok: false, error: 'no' }
	};
}

test('with one usable account, an accountless instance starts on it and can be saved', async () => {
	const L = loadView({ uci: { burrow: Object.assign(F.uciAccounts([ 'acme' ]),
		{ main: { '.type': 'instance', account: '' } }) },
	rpc: freshBackend(), plugins: { 'burrow.provider.acme': F.plugin() } });
	const ctx = Object.create(L.spec);
	ctx.render(await ctx.load());
	assert.equal(ctx.formAccount, 'acme1', 'the select shows Acme, the form state must say so too');
	assert.equal(ctx.accountSel.value, 'acme1');
	assert.equal(ctx.locationsFor, 'acme1', 'the locations of the only account were not loaded');
	assert.ok(ctx.poolChips, 'the locations are hidden until an account that is already chosen is chosen again');
	ctx.poolSetWhole('nl');
	assert.equal(ctx.saveProblem(), null);
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.main.account, 'acme1');
	assert.deepEqual(L.uciData.burrow.main.locations, [ 'nl' ]);
});

test('with two usable accounts, even of one provider, an accountless instance still asks', async () => {
	for (const second of [ [ 'zeta1', 'zeta', 'Zeta' ], [ 'acme2', 'acme', 'Family' ] ]) {
		const be = freshBackend();
		be.providers.providers.push({ id: 'zeta', name: 'Zeta', contract_version: 2, capabilities: F.caps(), rpc: [] });
		const L = loadView({ uci: { burrow: Object.assign(F.uciAccounts([ 'acme' ]), {
			[second[0]]: { '.type': 'account', provider: second[1], label: second[2] },
			main: { '.type': 'instance', account: '' } }) },
		rpc: be, plugins: { 'burrow.provider.acme': F.plugin(), 'burrow.provider.zeta': F.plugin({ id: 'zeta', label: 'Zeta' }) } });
		const ctx = Object.create(L.spec);
		ctx.render(await ctx.load());
		assert.equal(ctx.formAccount, '', second[0]);
		assert.equal(ctx.accountSel.value, '', second[0]);
		assert.match(ctx.saveProblem(), /Choose the account/);
	}
});

test('a provider installed but no account added: the form offers to add one', async () => {
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: '' } } },
		rpc: freshBackend(), plugins: { 'burrow.provider.acme': F.plugin() } });
	const ctx = Object.create(L.spec);
	ctx.render(await ctx.load());
	assert.equal(ctx.accountSel, null);
	assert.match(text(ctx.formNode), /Add a provider account first/);
	assert.ok(findAllClass(ctx.formNode, 'cbi-button-add').some((b) => text(b) === 'Add account'));
	assert.match(text(ctx.attnEl), /No provider account has been added yet/);
});

test('every rebuild from uci starts an accountless instance on the only account', async () => {
	const L = loadView({ uci: { burrow: Object.assign(F.uciAccounts([ 'acme' ]), {
		main: { '.type': 'instance', account: 'acme1' },
		spare: { '.type': 'instance', account: '' }
	}) }, rpc: { locations: ACME_TREE, servers: { relays: [], available: true } } });
	const ctx = F.ctxWith(L.spec, { instances: [ { instance: 'main' }, { instance: 'spare' } ],
		locations: ACME_TREE, locationsFor: 'acme1' });
	ctx.formNode = El('div', {});
	await ctx.selectInstance('spare');
	assert.equal(ctx.formAccount, 'acme1');
	ctx.formAccount = '';
	await ctx.discard();
	assert.equal(ctx.formAccount, 'acme1', 'a discard lost the only account');
	await ctx.selectInstance('main');
	assert.equal(ctx.formAccount, '', 'an instance with a saved account has no form choice');
});

// ── answers that arrive late ──────────────────────────────────────────────

test('a late locations answer for another provider does not land in the current form', async () => {
	let release;
	const L = loadView({ uci: { burrow: { ...F.uciAccounts([ 'acme', 'zeta' ]),
		main: { '.type': 'instance', account: 'acme1', locations: [ 'nl' ] },
		media: { '.type': 'instance', account: 'zeta1' }
	} }, rpc: {
		locations: (aid) => (aid === 'zeta1'
			? new Promise((r) => { release = () => r(ZETA_TREE); }) : ACME_TREE),
		servers: { relays: [], available: true }
	} });
	const provs = { acme: F.record(), zeta: zetaRecord() };
	const ctx = F.ctxWith(L.spec, { providers: provs, providerIds: [ 'acme', 'zeta' ],
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'media', provider: 'zeta', account: 'zeta1' } ],
		status: { provider: 'acme', account: 'acme1' }, locations: ACME_TREE, locationsFor: 'acme1' });
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();

	const toB = ctx.selectInstance('media');        // asks for Zeta's tree; it hangs
	await ctx.selectInstance('main');               // back to Acme before it answers
	const built = ctx.formNode.children;
	release();
	await toB;
	assert.equal(ctx.locationsFor, 'acme1', 'Zeta\'s answer replaced the tree of an Acme form');
	assert.equal(ctx.locations, ACME_TREE);
	assert.equal(ctx.formNode.children, built, 'the late answer rebuilt the form');
	assert.deepEqual(ctx.poolEntries.map((e) => [ e.code, e.count ]), [ [ 'nl', 3 ] ]);
});

test('a late answer for the form still on screen is used', async () => {
	let release;
	const L = loadView({ uci: { burrow: { ...F.uciAccounts([ 'acme', 'zeta' ]),
		main: { '.type': 'instance', account: 'acme1' },
		media: { '.type': 'instance', account: 'zeta1', locations: [ 'jp' ] }
	} }, rpc: {
		locations: (aid) => (aid === 'zeta1' ? new Promise((r) => { release = () => r(ZETA_TREE); }) : ACME_TREE),
		servers: { relays: [], available: true }
	} });
	const ctx = F.ctxWith(L.spec, { providers: { acme: F.record(), zeta: zetaRecord() },
		providerIds: [ 'acme', 'zeta' ],
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'media', provider: 'zeta', account: 'zeta1' } ],
		status: { provider: 'acme', account: 'acme1' }, locations: ACME_TREE, locationsFor: 'acme1' });
	ctx.formNode = El('div', {});
	const p = ctx.selectInstance('media');
	release();
	await p;
	assert.equal(ctx.locationsFor, 'zeta1');
	assert.deepEqual(ctx.poolEntries.map((e) => [ e.code, e.count ]), [ [ 'jp', 2 ] ]);
});

test('a second request for the same form supersedes the first', async () => {
	const pending = [];
	const L = loadView({ uci: { burrow: { media: { '.type': 'instance', account: 'zeta1' } } }, rpc: {
		locations: () => new Promise((r) => pending.push(r))
	} });
	const ctx = F.ctxWith(L.spec, { instance: 'media', providers: { acme: F.record(), zeta: zetaRecord() },
		providerIds: [ 'acme', 'zeta' ], status: { provider: 'zeta', account: 'zeta1' }, locations: ACME_TREE, locationsFor: 'acme1' });
	const first = ctx.ensureLocations();
	const second = ctx.ensureLocations();
	pending[1](ZETA_TREE);
	pending[0]({ available: false });
	assert.equal(await second, true);
	assert.equal(await first, false);
	assert.equal(ctx.locations, ZETA_TREE, 'the older answer overwrote the newer one');
});

// ── feature filters ───────────────────────────────────────────────────────

test('a feature filter stays with its provider and never narrows another provider\'s list', async () => {
	const L = loadView({ uci: { burrow: { ...F.uciAccounts([ 'acme', 'zeta' ]),
		main: { '.type': 'instance', account: 'acme1' },
		media: { '.type': 'instance', account: 'zeta1' }
	} }, rpc: { locations: (aid) => (aid === 'zeta1' ? ZETA_TREE : ACME_TREE), servers: { relays: [], available: true } } });
	const ctx = F.ctxWith(L.spec, { providers: { acme: F.record(), zeta: zetaRecord() },
		providerIds: [ 'acme', 'zeta' ],
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'media', provider: 'zeta', account: 'zeta1' } ],
		status: { provider: 'acme', account: 'acme1' }, locations: ACME_TREE, locationsFor: 'acme1' });
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();
	ctx.srvOpenPanel();
	const p2p = findAllClass(ctx.srvPanel, 'bw-feat').find((l) => /P2P/.test(text(l)));
	const box = p2p.children.find((c) => c && c.tag === 'input');
	box.checked = true;
	box.attrs.change();
	assert.equal(ctx.srvOffered({ id: 'a', features: [] }), false, 'the P2P filter did not narrow Acme\'s list');
	ctx.srvClosePanel();

	await ctx.selectInstance('media');
	const plain = { id: 'z', features: [] };
	assert.equal(ctx.srvOffered(plain), true, 'Acme\'s P2P filter rejected a Zeta server');
	ctx.srvOpenPanel();
	const labels = findAllClass(ctx.srvPanel, 'bw-feat').map(text);
	assert.deepEqual(labels, [ 'Streaming only' ]);
	ctx.srvClosePanel();

	await ctx.selectInstance('main');
	ctx.srvOpenPanel();
	const again = findAllClass(ctx.srvPanel, 'bw-feat').find((l) => /P2P/.test(text(l)));
	assert.equal(again.children.find((c) => c && c.tag === 'input').checked, true,
		'Acme\'s filter was lost on the way back');
});

test('two providers that declare the same feature keep separate filters', async () => {
	const L = loadView({ uci: { burrow: { ...F.uciAccounts([ 'acme', 'zeta' ]),
		main: { '.type': 'instance', account: 'acme1' },
		media: { '.type': 'instance', account: 'zeta1' }
	} }, rpc: { locations: (aid) => (aid === 'zeta1' ? ZETA_TREE : ACME_TREE), servers: { relays: [], available: true } } });
	// Zeta declares P2P too, so only the per-provider keeping tells them apart.
	const zeta = zetaRecord({ caps: F.caps({ features: [ 'p2p' ] }), plugin: F.plugin({ id: 'zeta', label: 'Zeta' }) });
	const ctx = F.ctxWith(L.spec, { providers: { acme: F.record(), zeta },
		providerIds: [ 'acme', 'zeta' ],
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'media', provider: 'zeta', account: 'zeta1' } ],
		status: { provider: 'acme', account: 'acme1' }, locations: ACME_TREE, locationsFor: 'acme1' });
	ctx.formNode = El('div', {});
	ctx.formNode.children = ctx.buildFormSections();
	ctx.featureFilters().p2p = true;
	await ctx.selectInstance('media');
	assert.equal(ctx.srvOffered({ id: 'z', features: [] }), true,
		'Acme\'s P2P filter narrowed Zeta\'s list');
	ctx.srvOpenPanel();
	const box = findAllClass(ctx.srvPanel, 'bw-feat')[0].children.find((c) => c && c.tag === 'input');
	assert.equal(box.checked, false, 'Zeta\'s P2P box showed Acme\'s filter');
});

test('a filter for a feature the provider does not declare narrows nothing', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(L.spec);
	ctx.featureFilters().streaming = true;   // not declared by this provider
	assert.equal(ctx.srvOffered({ id: 'a', features: [ 'p2p' ] }), true);
	ctx.featureFilters().p2p = true;
	assert.equal(ctx.srvOffered({ id: 'a', features: [] }), false);
	assert.equal(ctx.srvOffered({ id: 'b', features: [ 'p2p' ] }), true);
});

// ── settings of an account without a sign-in ─────────────────────────────

function settingsPlugin(log, over) {
	return F.plugin(Object.assign({
		renderSettings(api) {
			log.calls = (log.calls || 0) + 1;
			const input = El('input', { type: 'text', class: 'acme-region' });
			input.value = api.get('region') || '';
			log.input = input;
			return {
				node: El('div', { class: 'acme-settings' }, [ 'Region', input ]),
				validate: () => (api.valid('region', input.value) ? null : 'The region is not valid.'),
				collect: () => api.set('region', input.value),
				reset: () => { input.value = api.get('region') || ''; }
			};
		}
	}, over || {}));
}

test('a provider without a sign-in shows its settings in its row\'s detail', () => {
	const log = {};
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: 'acme1' },
		globals: { '.type': 'globals' }, acme1: { '.type': 'account', provider: 'acme', label: 'Acme VPN', acme_region: 'north' } } } });
	const rec = F.record({ caps: F.caps({ login: 'none' }), plugin: settingsPlugin(log) });
	const ctx = F.ctxWith(L.spec, {}, rec);
	ctx.provListEl = El('div', {});
	ctx.renderBand();
	ctx.renderBand();
	assert.equal(log.calls, 1, 'the settings block is built once and kept');
	const sec = findAllClass(ctx.provListEl, 'bw-prov-settings');
	assert.equal(sec.length, 1);
	assert.ok(findOneClass(ctx.provListEl, 'bw-prov-detail').contains(sec[0]), 'the block is in the detail');
	assert.ok(sec[0].contains(log.input));
	assert.doesNotMatch(text(ctx.provListEl), /Sign in/, 'no sign-in without a sign-in');
	assert.equal(log.input.value, 'north');
});

test('those settings are validated and written by the row\'s own Save, not by the instance form', async () => {
	const log = {};
	const L = loadView({ uci: { burrow: { main: { '.type': 'instance', account: 'acme1' },
		globals: { '.type': 'globals' }, acme1: { '.type': 'account', provider: 'acme', label: 'Acme VPN' } } } });
	const rec = F.record({ caps: F.caps({ login: 'none' }), plugin: settingsPlugin(log) });
	const ctx = F.ctxWith(L.spec, {}, rec);
	ctx.provListEl = El('div', {});
	ctx.notice = () => ({});
	ctx.renderBand();
	log.input.value = 'North 1';
	assert.equal(ctx.saveProblem(), null, 'the instance form validates a provider setting');
	await ctx.saveProviderSettings('acme1');
	assert.equal(L.uciData.burrow.acme1.acme_region, undefined, 'a refused value was saved');
	log.input.value = 'south';
	ctx.collectIntoUci();
	assert.equal(L.uciData.burrow.acme1.acme_region, undefined, 'the instance form collected a provider setting');
	await ctx.saveProviderSettings('acme1');
	assert.equal(L.uciData.burrow.acme1.acme_region, 'south');
});

test('a provider without a sign-in and without settings shows nothing', () => {
	const L = loadView({ uci: F.uciWith() });
	const ctx = F.ctxWith(L.spec, {}, F.record({ caps: F.caps({ login: 'none' }) }));
	ctx.provListEl = El('div', {});
	ctx.renderBand();
	assert.equal(findAllClass(ctx.provListEl, 'bw-prov-settings').length, 0);
});

// ── instance-scoped settings ──────────────────────────────────────────────

function portCaps() {
	return F.caps({ options: [
		{ name: 'region', scope: 'account', type: 'string', default: '', pattern: '/^[a-z]+$/' },
		{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 }
	] });
}

// The account option on the account's row, the instance option in the
// instance's form, each through its own hook.
function portPlugin(log) {
	return F.plugin({
		renderSettings(api) {
			const region = El('input', { type: 'text', class: 'acme-region' });
			const fill = () => { region.value = api.get('region') || ''; };
			fill();
			log.region = region;
			return { node: El('div', {}, [ region ]), collect: () => api.set('region', region.value), reset: fill };
		},
		renderInstanceSettings(api) {
			const port = El('input', { type: 'number', class: 'acme-port' });
			port.value = api.get('port') || '';
			log.port = port;
			return {
				node: El('div', {}, [ port ]),
				validate: () => (api.valid('port', port.value) ? null : 'bad port'),
				collect: () => api.set('port', port.value)
			};
		}
	});
}

function portView() {
	const L = loadView({ uci: { burrow: { ...F.uciAccounts([ 'acme', 'zeta' ]),
		main: { '.type': 'instance', account: 'acme1', acme_port: '1000', locations: [ 'nl' ] },
		media: { '.type': 'instance', account: 'acme1', acme_port: '2000' },
		other: { '.type': 'instance', account: 'zeta1' },
		globals: { '.type': 'globals' },
		acme1: { '.type': 'account', provider: 'acme', label: 'Acme VPN', acme_region: 'north' },
		zeta1: { '.type': 'account', provider: 'zeta', label: 'Zeta' }
	} }, rpc: { locations: ACME_TREE, servers: { relays: [], available: true } } });
	const log = {};
	const ctx = F.ctxWith(L.spec, {
		providers: { acme: F.record({ caps: portCaps(), plugin: portPlugin(log) }), zeta: zetaRecord() },
		providerIds: [ 'acme', 'zeta' ],
		instances: [ { instance: 'main', provider: 'acme', account: 'acme1' }, { instance: 'media', provider: 'acme', account: 'acme1' },
			{ instance: 'other', provider: 'zeta', account: 'zeta1' } ],
		status: { provider: 'acme', account: 'acme1' }, locations: ACME_TREE, locationsFor: 'acme1'
	});
	ctx.provListEl = El('div', {});
	ctx.formNode = El('div', {});
	ctx.renderBand();
	ctx.formNode.children = ctx.buildFormSections();
	return { L, ctx, log };
}

test('an instance-scoped option is read from the selected instance', () => {
	const { log } = portView();
	assert.equal(log.port.value, '1000');
	assert.equal(log.region.value, 'north');
});

test('switching instances puts an instance-scoped option on the new instance\'s value', async () => {
	const { ctx, log } = portView();
	await ctx.selectInstance('media');
	assert.equal(log.port.value, '2000', 'the control still shows the previous instance\'s value');
	assert.equal(log.region.value, 'north', 'an account option does not change with the instance');
});

test('an instance-scoped option is written to the selected instance only', async () => {
	const { L, ctx, log } = portView();
	await ctx.selectInstance('media');
	log.port.value = '3000';
	ctx.collectIntoUci();
	const b = L.uciData.burrow;
	assert.equal(b.media.acme_port, '3000');
	assert.equal(b.main.acme_port, '1000', 'another instance of the provider was written');
	assert.equal(b.globals.acme_port, undefined, 'an instance option landed in the globals section');
	assert.equal(b.acme1.acme_port, undefined, 'an instance option landed in the account section');
	assert.equal(b.acme1.acme_region, 'north');
});

test('an instance of another provider neither shows nor receives the option', async () => {
	const { L, ctx, log } = portView();
	await ctx.selectInstance('other');
	assert.equal(findAllClass(ctx.formNode.children, 'bw-inst-settings').length, 0,
		'another provider\'s instance showed this provider\'s option');
	log.port.value = '4000';
	ctx.collectIntoUci();
	const b = L.uciData.burrow;
	assert.equal(b.other.acme_port, undefined, 'the option was written on an instance that never reads it');
	assert.equal(b.main.acme_port, '1000');
	assert.equal(b.media.acme_port, '2000');
	assert.equal(b.globals.acme_port, undefined);
});

test('the instance option is validated against its declaration', () => {
	const { ctx, log } = portView();
	log.port.value = '70000';
	assert.equal(ctx.saveProblem(), 'bad port');
	log.port.value = '51820';
	assert.equal(ctx.saveProblem(), null);
});

test('clickable handlers reach the method with its arguments', () => {
	// The helper the renewal tests rely on, checked once here.
	const L = loadView({ uci: F.uciWith() });
	clickable(L);
	const seen = [];
	const fn = L.globals.ui.createHandlerFn({ m: (...a) => seen.push(a) }, 'm', 'x');
	fn('ev');
	assert.deepEqual(seen, [ [ 'x', 'ev' ] ]);
});
