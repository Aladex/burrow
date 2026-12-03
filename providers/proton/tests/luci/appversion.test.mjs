// SPDX-License-Identifier: MIT
// The Proton client version: the plugin's settings block in the detail of
// the Proton row on the Providers tab, with the select itself and the button
// that asks upstream which versions exist.
//
// `proton_app_version` is the header Proton gates sign-ins on: the one
// setting a user needs precisely when they cannot sign in. It sits in the
// same row as the sign-in, and it is a select, so the only
// values that can be chosen are ones that exist. The button that fills it
// stays help: it fetches a list, the user picks, the user saves. A page that
// quietly changed the version would break sign-ins for a reason its owner
// cannot see, and a page that dropped a value already in force would do it
// silently.
//
// The block is the plugin's renderSettings(api) -> { node, validate,
// collect, reset }; the app shows it on the card, validates it before a
// save, collects it into uci and resets it whenever the form is rebuilt.
//
// Run: node --test providers/proton/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, makeCtx, findClass, findOneClass, findAllClass, text, El }
	from '../../../../luci-app-burrow/tests/luci-harness.mjs';
import * as F from '../../../../luci-app-burrow/tests/fixtures.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const EV = { preventDefault: () => {}, stopPropagation: () => {} };
const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '../../../..');
const PLUGIN = join(ROOT, 'providers/proton/htdocs/luci-static/resources/burrow/provider/proton.js');

const BUILTIN = 'linux-vpn-gtk@4.18.2';

const LIST = {
	ok: true,
	versions: [ 'linux-vpn-gtk@4.18.2', 'linux-vpn-gtk@4.17.0', 'linux-vpn-gtk@4.9.0' ],
	current: 'linux-vpn-gtk@4.18.2',
	configured: 'linux-vpn-gtk@4.18.2',
	builtin: BUILTIN,
	message: null
};

// The option declaration as rpcd's `providers` method hands it over: the
// pattern is the ucode regexp turned into a string, which is how
// public_caps() sends it and doubles every backslash of the source.
const PATTERN_WIRE = '/^linux-vpn-[a-z0-9-]+@[0-9]+\\\\.[0-9]+\\\\.[0-9]+$/';

const CAPS = {
	login: 'browser_srp',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true },
		{ id: 'secure_core', entry: 'fixed', ipv6: false },
		{ id: 'tor', entry: 'none', ipv6: false } ],
	ipv6: 'per_server',
	dns: [ { id: 'standard', v4: [ '10.2.0.1' ] } ],
	device_limit: null, key_source: 'provider', servers_need_login: true,
	features: [ 'p2p', 'streaming', 'free' ],
	options: [ { name: 'app_version', scope: 'account', type: 'string', default: '',
		pattern: PATTERN_WIRE } ]
};

const MAIN = { burrow: { main: { '.type': 'instance', provider: 'proton' } } };

// A tree written the short way (an instance naming its provider, the client
// version wherever it is given) as burrow keeps it: each provider's account
// `<id>1`, the instance on it, and Proton's option on the Proton account's
// section, the only place the core reads it from.
function acctTree(uci) {
	const b = structuredClone(uci.burrow);
	b.proton1 = b.proton1 || { '.type': 'account', provider: 'proton', label: 'Proton VPN' };
	for (const [ name, sec ] of Object.entries(b)) {
		if (sec['.type'] === 'instance' && sec.provider) {
			const aid = sec.provider + '1';
			b[aid] = b[aid] || { '.type': 'account', provider: sec.provider, label: sec.provider };
			sec.account = aid;
			delete sec.provider;
		}
		if (name !== 'proton1' && sec.proton_app_version !== undefined && b.proton1.proton_app_version === undefined) {
			b.proton1.proton_app_version = sec.proton_app_version;
			delete sec.proton_app_version;
		}
	}
	return { burrow: b };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

function horizon() {
	return Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
}

// The provider_rpc relay as rpcd answers it: app_version is local, and
// client_versions is whatever the test says. `builtin: null` stands for a
// router that cannot answer app_version.
function relay(opts) {
	return (pid, method, args) => {
		if (method === 'app_version')
			return opts.builtin === null
				? { ok: false, error: 'proton has no method "app_version"', code: 'unsupported' }
				: { ok: true, builtin: opts.builtin || BUILTIN, configured: opts.builtin || BUILTIN };
		if (method === 'client_versions') {
			const v = opts.versions === undefined ? LIST : opts.versions;
			return typeof v === 'function' ? v(args) : v;
		}
		return { ok: false, error: 'unknown method', code: 'unsupported' };
	};
}

// The Providers tab row of the Proton provider, rendered against a config and a
// session the test supplies, with the real plugin. The card is what the page
// repaints on every status poll, so every test here builds through it.
async function card(opts) {
	opts = opts || {};
	// A copy: collecting writes into the tree, and the next test must start
	// from the config it names.
	const view = loadView({ uci: acctTree(opts.uci || MAIN),
		rpc: Object.assign({ provider_rpc: relay(opts) }, opts.rpc || {}) });
	const plugin = view.loadPlugin(PLUGIN);
	const rec = { id: 'proton', name: 'Proton VPN', caps: CAPS, rpc: [], contract_version: 2,
		unavailable: false, problems: [], plugin, pluginProblem: null,
		session: opts.session || { logged_in: true, expires_at: horizon() } };
	const ctx = makeCtx(view.spec, {
		providers: { proton: rec }, providerIds: [ 'proton' ], formAccount: '',
		accts: { proton1: { id: 'proton1', label: 'Proton VPN', provider: 'proton', available: true, held: false,
			instances: [ 'main' ], session: rec.session } },
		accountIds: [ 'proton1' ],
		status: { provider: 'proton', account: 'proton1' }, _serversReq: 0, refs: {}, dirty: 0, instDirty: 0,
		provListEl: El('div', { class: 'bw-accounts' })
	});
	// What an edit marks: the Proton row (dirty), or the instance form.
	const own = ctx.markProviderDirty;
	ctx.markProviderDirty = function (pid, name) {
		this.dirty = (this.dirty || 0) + 1;
		return own.call(this, pid, name);
	};
	ctx.markDirty = function () { this.instDirty = (this.instDirty || 0) + 1; };
	ctx.notice = function (t, kind) { (this._notices = this._notices || []).push({ kind, text: String(t) }); return {}; };
	ctx.clearChangeIndicator = () => {};
	ctx.renderBand();
	// The built-in version arrives from a local rpc after the block is built.
	await tick();
	// The plugin object of the Proton account's row, where the block keeps
	// its controls.
	const mine = ctx.accountPlugin('proton1');
	return { view, ctx, plugin: mine, band: ctx.provListEl, sel: mine.appVerSel };
}

const fire = (el, ev) => (el.listeners[ev] || []).forEach((fn) => fn(EV));
const fetchBtn = (band) => findOneClass(band, 'bw-appver-fetch');
const versionCalls = (view) => view.rpcCalls.filter((c) =>
	c.method === 'provider_rpc' && c.args[1] === 'client_versions');

// The values the select offers, in order, and the labels next to them.
function options(sel) {
	return (sel.children || []).map((o) => String((o.attrs && o.attrs.value) || ''));
}
function labels(sel) {
	return (sel.children || []).map((o) => text(o));
}

// ── where it lives ───────────────────────────────────────────────────────

test('the client version sits in the Proton row\'s detail on the Providers tab', async () => {
	const { band, sel } = await card();
	assert.ok(sel, 'no client-version control was built');
	assert.equal(findOneClass(band, 'bw-appver-list'), sel,
		'the Proton row does not show the plugin\'s control');
	assert.match(text(band), /client version/i,
		'the control is there but nothing labels it');
	assert.match(text(band), /Proton VPN/);
	assert.ok(findOneClass(band, 'bw-prov-detail').contains(sel), 'the control is not in the detail');
});

test('it is not in Advanced settings', async () => {
	const { ctx } = await card();
	const panel = ctx.buildAdvanced();
	assert.equal(findOneClass(panel, 'bw-appver-list'), null,
		'the version control is in Advanced settings');
	assert.equal(findOneClass(panel, 'bw-appver-fetch'), null,
		'the fetch button is in Advanced settings');
	assert.doesNotMatch(text(panel), /client version/i,
		'Advanced settings talks about the client version');
});

// It is the setting somebody needs while staring at a failed sign-in, so it
// cannot be hidden behind the state the sign-in happens to be in.
const STATES = {
	'signed in': () => ({ logged_in: true, expires_at: horizon() }),
	'expired': () => ({ logged_in: false, action: 'login', expires_at: Math.floor(Date.now() / 1000) - 60 }),
	'second factor pending': () => ({ logged_in: false, action: 'second_factor' }),
	'not signed in': () => ({ logged_in: false, action: 'login' })
};
Object.keys(STATES).forEach((state) => {
	test('the control is on the card in session state ' + state, async () => {
		const { band } = await card({ session: STATES[state]() });
		assert.ok(findOneClass(band, 'bw-appver-list'),
			'the version control disappears in this state');
		assert.ok(fetchBtn(band), 'the fetch button disappears in this state');
	});
});

test('the card is repainted on every poll and keeps the control', async () => {
	const { ctx, band, sel } = await card();
	ctx.renderBand();
	ctx.renderBand();
	assert.equal(findAllClass(band, 'bw-appver-list').length, 1,
		'a repaint duplicated or dropped the version control');
	assert.equal(findOneClass(band, 'bw-appver-list'), sel,
		'a repaint replaced the control instead of keeping it');
});

// ── no hand typing ───────────────────────────────────────────────────────

test('the control is a select, not a text box', async () => {
	const { sel } = await card();
	assert.equal(sel.tag, 'select', 'the version is typed by hand');
});

// ── what it offers when nothing has been fetched ─────────────────────────

test('the built-in version is always reachable', async () => {
	const { sel } = await card();
	assert.ok(options(sel).includes(''),
		'there is no way back to the version built into the package');
	assert.match(labels(sel).join(' '), /built into the package/i,
		'the empty option does not say what it means');
});

test('with nothing fetched the list is exactly the built-in option', async () => {
	const { sel } = await card();
	// Anything else would be invented: the page has not asked upstream what
	// exists.
	assert.deepEqual(options(sel), [ '' ]);
});

test('a value already saved in uci is offered and selected', async () => {
	const { sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' }
	} } });
	assert.ok(options(sel).includes('linux-vpn-gtk@4.9.0'),
		'opening the page dropped the version that is in force');
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0',
		'the control does not show what the router is sending today');
});

test('the saved value survives even when it is not a shape the router accepts', async () => {
	// uci is editable by hand and the backend ignores anything malformed. The
	// page must still show what is stored: dropping it from the list would
	// change the stored value the next time anybody presses Save.
	const { sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton', proton_app_version: 'nonsense' }
	} } });
	assert.ok(options(sel).includes('nonsense'),
		'a hand-edited value was silently dropped by opening the page');
	assert.equal(sel.value, 'nonsense');
});

// The de-duplication must not mistake an object's inherited property names
// for entries it has already added: `toString` is an ordinary uci string.
[ 'toString', 'constructor', 'valueOf', '__proto__', 'hasOwnProperty' ].forEach((name) => {
	test('a saved value of "' + name + '" is still offered', async () => {
		const { sel } = await card({ uci: { burrow: {
			main: { '.type': 'instance', provider: 'proton', proton_app_version: name }
		} } });
		assert.ok(options(sel).includes(name),
			'the stored value was swallowed by the de-duplication map');
		assert.equal(sel.value, name,
			'the control shows something other than the value in force');
	});
});

test('a fetched list is not thinned by inherited property names', async () => {
	const { band, sel } = await card({ versions: { ok: true,
		versions: [ 'toString', 'linux-vpn-gtk@4.17.0', 'constructor' ], current: '', message: null } });
	await fetchBtn(band).attrs.click(EV);
	assert.deepEqual(options(sel), [ '', 'toString', 'linux-vpn-gtk@4.17.0', 'constructor' ]);
});

test('the value is the account\'s: one left in a shared section is not read', async () => {
	// A tree from before accounts may still hold the option in globals; the
	// core reads the account's section only, so the page shows that.
	const { sel } = await card({ uci: { burrow: {
		proton1: { '.type': 'account', provider: 'proton', label: 'Proton VPN', proton_app_version: 'linux-vpn-gtk@4.17.0' },
		main: { '.type': 'instance', account: 'proton1' },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@1.1.1' }
	} } });
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0');
});

test('building the page fetches no version list', async () => {
	const { view } = await card();
	assert.equal(versionCalls(view).length, 0,
		'the page reached out to the upstream repository just by being opened');
});

test('the only call building the page makes is the local app_version one', async () => {
	const { view } = await card();
	const calls = view.rpcCalls.filter((c) => c.method === 'provider_rpc');
	assert.deepEqual(calls.map((c) => [ c.args[0], c.args[1] ]), [ [ 'proton1', 'app_version' ] ]);
});

// ── the fetch ────────────────────────────────────────────────────────────

test('the button asks the backend once and shows that it is working', async () => {
	let resolve;
	const { view, band } = await card({ versions: () => new Promise((r) => { resolve = r; }) });
	const btn = fetchBtn(band);
	assert.ok(btn, 'no fetch button was built');
	const running = btn.attrs.click(EV);
	assert.equal(versionCalls(view).length, 1);
	assert.deepEqual(versionCalls(view)[0].args.slice(0, 2), [ 'proton1', 'client_versions' ]);
	assert.ok(btn.disabled, 'the button stays pressable while the fetch runs');
	assert.equal(findAllClass(btn, 'spinning').length, 1, 'nothing says it is working');
	btn.attrs.click(EV);
	assert.equal(versionCalls(view).length, 1, 'a second press started a second fetch');
	resolve(LIST);
	await running;
	assert.ok(!btn.disabled, 'the button never came back');
	assert.equal(findAllClass(btn, 'spinning').length, 0);
});

test('a fetched list fills the select, and the selection is left alone', async () => {
	const { ctx, band, sel } = await card();
	const before = sel.value;
	await fetchBtn(band).attrs.click(EV);
	LIST.versions.forEach((v) => assert.ok(options(sel).includes(v), v + ' is missing from the list'));
	assert.match(labels(sel).join(' '), /current/i,
		'nothing marks which release upstream ships now');
	assert.equal(sel.value, before, 'fetching the list changed the setting by itself');
	assert.equal(ctx.dirty, 0, 'fetching alone marked the form dirty');
});

test('the built-in option stays reachable after a fetch', async () => {
	const { band, sel } = await card();
	await fetchBtn(band).attrs.click(EV);
	assert.ok(options(sel).includes(''),
		'a fetch removed the way back to the built-in version');
});

test('a saved value the fetch does not know about is still offered', async () => {
	const { band, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@3.0.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	assert.ok(options(sel).includes('linux-vpn-gtk@3.0.0'),
		'a fetch dropped the value that is actually in force');
	assert.equal(sel.value, 'linux-vpn-gtk@3.0.0',
		'a fetch moved the selection off the value in force');
});

test('a saved value the fetch DOES know about is offered once', async () => {
	const { band, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.17.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	assert.equal(options(sel).filter((v) => v === 'linux-vpn-gtk@4.17.0').length, 1,
		'the value in force is listed twice');
});

test('picking an entry marks the Proton row, and not the instance form', async () => {
	const { ctx, band, sel } = await card();
	await fetchBtn(band).attrs.click(EV);
	assert.equal(ctx.dirty, 0);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0');
	assert.ok(ctx.dirty > 0, 'the pick left the row looking saved');
	assert.equal(ctx.instDirty, 0, 'the pick marked the instance form');
	assert.ok(!ctx._provRows.proton1.saveEl.classList.contains('hidden'), 'the row offers no Save');
});

test('a second fetch keeps the choice the user already made', async () => {
	const { band, sel } = await card();
	const btn = fetchBtn(band);
	await btn.attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.9.0';
	fire(sel, 'change');
	await btn.attrs.click(EV);
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0',
		'refilling the list threw away an unsaved choice');
});

test('a repaint keeps a fetched list and an unsaved choice', async () => {
	const { ctx, band, sel } = await card();
	await fetchBtn(band).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.9.0';
	fire(sel, 'change');
	// The status poll repaints this card. Rebuilding the control there would
	// wipe both the fetched list and the user's pick, on a timer.
	ctx.renderBand();
	const after = findOneClass(band, 'bw-appver-list');
	assert.equal(after.value, 'linux-vpn-gtk@4.9.0', 'the poll threw away an unsaved choice');
	assert.ok(options(after).includes('linux-vpn-gtk@4.17.0'), 'the poll threw away the fetched list');
	assert.equal(after, sel, 'the card shows a control the plugin no longer holds');
});

// The control is on the Providers tab with its own Save and Discard. The
// instance form is neither what saves it nor what resets it.
test('the instance form neither collects nor resets the control', async () => {
	const { ctx, band, sel, view } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	sel.value = 'linux-vpn-gtk@4.17.0';
	ctx.buildFormSections();
	assert.equal(findOneClass(band, 'bw-appver-list'), sel, 'a form rebuild stranded the control');
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'a form rebuild reset a provider setting');
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.9.0',
		'the instance save wrote a provider setting');
});

test('the row\'s Discard puts the control back on what uci holds', async () => {
	const { ctx, band, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.18.2';
	fire(sel, 'change');
	ctx.discardProviderSettings('proton1');
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0', 'a discard left the abandoned choice on the card');
	assert.ok(options(sel).includes('linux-vpn-gtk@4.17.0'),
		'a discard threw away the fetched list as well');
	assert.ok(ctx._provRows.proton1.saveEl.classList.contains('hidden'));
	assert.equal(ctx.instDirty, 0, 'the reset marked the instance form');
});

// ── degrading honestly ───────────────────────────────────────────────────

test('a fetch that fails says so and leaves the choices standing', async () => {
	const { band, sel } = await card({
		uci: { burrow: { main: { '.type': 'instance', provider: 'proton',
			proton_app_version: 'linux-vpn-gtk@4.9.0' } } },
		versions: { ok: false, code: 'provider',
			error: 'the released versions could not be fetched (tags: HTTP 403)' }
	});
	await fetchBtn(band).attrs.click(EV);
	assert.ok(/HTTP 403/.test(findClass(band, 'bw-appver-note') || ''),
		'the reason the list is missing never reached the page');
	// A failed fetch must not turn the control into a dead end.
	assert.deepEqual(options(sel).slice().sort(), [ '', 'linux-vpn-gtk@4.9.0' ]);
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0', 'a failed fetch changed the setting');
});

test('a fetch that fails after one that worked keeps the list it had', async () => {
	let answer = LIST;
	const { band, sel } = await card({ versions: () => Promise.resolve(answer) });
	const btn = fetchBtn(band);
	await btn.attrs.click(EV);
	// Upstream goes down between the two presses.
	answer = { ok: false, code: 'network', error: 'tags: HTTP 503' };
	await btn.attrs.click(EV);
	LIST.versions.forEach((v) => assert.ok(options(sel).includes(v),
		'a failed second fetch threw away ' + v));
	assert.match(findClass(band, 'bw-appver-note') || '', /HTTP 503/,
		'the second failure was not reported');
});

test('an rpc that rejects does not take the page down', async () => {
	const { band, sel } = await card({ versions: () => Promise.reject(new Error('ubus call failed')) });
	const btn = fetchBtn(band);
	await btn.attrs.click(EV);
	assert.ok(/could not/i.test(findClass(band, 'bw-appver-note') || ''),
		'the failure is swallowed and the user is told nothing');
	assert.match(findClass(band, 'bw-appver-note') || '', /ubus call failed/);
	assert.ok(!btn.disabled, 'the button is left dead after a rejected call');
	assert.ok(options(sel).includes(''), 'a rejected call left no choice at all');
});

test('a partly retrieved list is offered with the problem named', async () => {
	const { band, sel } = await card({ versions: { ok: true, versions: [ 'linux-vpn-gtk@4.17.0' ],
		current: '', message: 'the current release could not be fetched (versions.yml: HTTP 500)' } });
	await fetchBtn(band).attrs.click(EV);
	assert.ok(options(sel).includes('linux-vpn-gtk@4.17.0'),
		'what was retrieved is thrown away because the rest failed');
	assert.match(findClass(band, 'bw-appver-note') || '', /HTTP 500/);
});

// ── saving ───────────────────────────────────────────────────────────────

test('the row\'s Save writes the chosen value', async () => {
	const { ctx, view, sel } = await card();
	sel.value = 'linux-vpn-gtk@4.17.0';
	await ctx.saveProviderSettings('proton1');
	assert.equal(view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.17.0');
});

test('the value is saved into the account\'s section, and nowhere else', async () => {
	const { ctx, view, sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton' },
		globals: { '.type': 'globals' }
	} } });
	sel.value = 'linux-vpn-gtk@4.17.0';
	await ctx.saveProviderSettings('proton1');
	assert.deepEqual(view.rpcCalls.filter((c) => c.method === 'set_provider_options').map((c) => c.args),
		[ [ 'proton1', { app_version: 'linux-vpn-gtk@4.17.0' } ] ]);
	assert.equal(view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.17.0');
	assert.equal(view.uciData.burrow.globals.proton_app_version, undefined);
	assert.equal(view.uciData.burrow.main.proton_app_version, undefined);
});

test('choosing the built-in option drops the override', async () => {
	const { ctx, view, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	sel.value = '';
	await ctx.saveProviderSettings('proton1');
	assert.equal(view.uciData.burrow.proton1.proton_app_version, undefined,
		'the built-in option leaves the old override in force');
});

test('rpcd read access covers the provider relay the picker calls', () => {
	const acl = JSON.parse(readFileSync(
		join(ROOT, 'luci-app-burrow/root/usr/share/rpcd/acl.d/luci-app-burrow.json'), 'utf8'));
	const app = acl['luci-app-burrow'];
	// A method the page may call but the ACL does not list is a button that
	// works for root in a shell and for nobody in LuCI.
	assert.ok((app.read.ubus.burrow || []).includes('provider_rpc'),
		'the page calls provider_rpc and the read ACL does not allow it');
	// And both methods the plugin calls are read methods of the provider, so
	// the read half of the ACL reaches them.
	const src = readFileSync(join(ROOT,
		'providers/proton/files/usr/share/ucode/burrow/provider/proton.uc'), 'utf8');
	assert.match(src, /client_versions:\s*\{\s*access:\s*'read'/);
	assert.match(src, /app_version:\s*\{\s*access:\s*'read'/);
});

// ── saving a value the router would ignore ───────────────────────────────
//
// The select can only offer '', the values the provider's own reader
// produced, and whatever is already in uci, so the only way a malformed value
// reaches Save is a config edited by hand. The router silently drops it and
// sends the built-in version instead, so storing it would leave the page
// showing an override that is not in force. The save refuses, against the
// option's own declaration.

const REJECTED = [
	'garbage',
	'linux-vpn@4.9.0',
	'linux-vpn-gtk@4.18',
	'linux-vpn-gtk@4.18.2-beta',
	'xxlinux-vpn-gtk@4.18.2',
	'linux-vpn-gtk@4.18.2\nheader = "Injected: yes"',
	'LINUX-VPN-GTK@4.18.2',
	'linux-vpn-gtk@a.b.c',
	'linux-vpn-gtk@4\\x18\\x2'
];
// Surrounding whitespace is accepted because the block trims before storing.
// An interior newline stays rejected: the router refuses CR/LF outright.
const ACCEPTED = [ '', '   ', 'linux-vpn-gtk@4.18.2 ', '\tlinux-vpn-gtk@4.18.2\n',
	'linux-vpn-gtk@4.18.2', 'linux-vpn-cli@1.0.0', 'linux-vpn-gtk@10.2.30' ];

// The row's Save with `value` in the control, and what it did.
async function saveWith(value, opts) {
	const c = await card(opts);
	c.sel.value = value;
	c.applied = [];
	c.ctx.applyAsync = (inst) => { c.applied.push(inst); return Promise.resolve({ state: 'success' }); };
	await c.ctx.saveProviderSettings('proton1');
	c.err = text(c.ctx._provRows.proton1.saveErr);
	return c;
}

REJECTED.forEach((bad) => {
	test('the row\'s Save refuses the malformed client version ' + JSON.stringify(bad), async () => {
		const { view, err } = await saveWith(bad);
		assert.equal(view.uciData.burrow.proton1.proton_app_version, undefined,
			'a value the router will ignore was saved');
		assert.equal(view.uciData.burrow.globals, undefined);
		assert.ok(err, 'the user was not told why nothing was saved');
		assert.ok(!view.rpcCalls.some((c) => c.method === 'apply'), 'something was committed');
	});
});

ACCEPTED.forEach((good) => {
	test('the row\'s Save accepts the client version ' + JSON.stringify(good), async () => {
		const { view, err } = await saveWith(good);
		assert.equal(err, '', 'a value the router accepts was refused: ' + err);
		assert.equal(view.uciData.burrow.proton1.proton_app_version, good.trim() || undefined);
	});
});

test('the refusal names the value that was refused', async () => {
	const { err } = await saveWith('linux-vpn@4.9.0');
	assert.match(err, /linux-vpn@4\.9\.0/, 'the message does not say which value is wrong');
	assert.match(err, /linux-vpn-gui@/, 'the message does not show an acceptable shape');
});

test('the refusal also lands next to the control', async () => {
	const { band } = await saveWith('garbage', { uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'garbage' } } } });
	assert.match(text(findOneClass(band, 'bw-appver-note')) || '', /garbage/);
});

test('the row\'s Save is not held up by the instance, and reconnects nothing', async () => {
	// The selected instance has no location with servers: its own Save is
	// refused. The client version is saved all the same.
	const c = await card();
	c.ctx.poolChips = El('div', {});
	c.ctx.poolEntries = [];
	assert.match(c.ctx.saveProblem() || '', /at least one location/, 'precondition: the instance is not savable');
	c.sel.value = 'linux-vpn-gtk@4.18.2';
	const applied = [];
	c.ctx.applyAsync = (inst) => { applied.push(inst); return Promise.resolve({}); };
	await c.ctx.saveProviderSettings('proton1');
	assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.18.2');
	assert.deepEqual(applied, [], 'a provider setting reconnected an instance');
});

// ── naming the built-in version without a network round trip ──────────────
//
// The label on the "no override" option is the version the package sends.
// It comes from the provider's local app_version rpc, made when the block is
// built, so the option names it before anybody presses anything.

test('the built-in option names the version, from the local app_version call', async () => {
	const { sel } = await card();
	assert.equal(text(sel.children[0]), 'Built into the package (' + BUILTIN + ')');
});

test('and the disclosure summary names it too, unopened', async () => {
	const { band } = await card();
	assert.match(text(findOneClass(band, 'bw-more-summary')),
		/Built into the package \(linux-vpn-gtk@4\.18\.2\)/);
});

test('a router that cannot say still gives a usable label', async () => {
	// Degrade honestly: the option is still the right one to pick, it just
	// cannot say which version it is.
	const { sel } = await card({ builtin: null });
	assert.equal(text(sel.children[0]), 'Built into the package');
});

test('an override in force does not make the built-in label lie', async () => {
	// The empty option names the built-in; the summary follows the selection.
	const { sel, band } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.18.1' } } } });
	assert.equal(text(sel.children[0]), 'Built into the package (' + BUILTIN + ')');
	assert.match(text(findOneClass(band, 'bw-more-summary')), /4\.18\.1/);
});

// ── the whole round trip through the real page ───────────────────────────
//
// Load the page the way LuCI does (rpcd's providers answer, the plugin
// required by name), fetch the list, pick a version, save: the value lands in
// the account's section. Then a discard puts the control back on what uci
// holds. The pattern comes over the wire exactly as rpcd sends it.

async function realPage(uci) {
	const view = loadView({
		uci: acctTree(uci),
		plugins: { 'burrow.provider.proton': PLUGIN },
		rpc: {
			providers: { providers: [ { id: 'proton', name: 'Proton VPN', contract_version: 2,
				capabilities: CAPS, rpc: [ { name: 'client_versions', access: 'read' },
					{ name: 'app_version', access: 'read' } ] } ] },
			instances: { instances: [ { instance: 'main', provider: 'proton', configured: true,
				enabled: true, state: 'connected' } ] },
			session_state: { logged_in: true, expires_at: horizon() },
			locations: { available: true, state: 'ready', provider: 'proton', stats: { gateways: 4 },
				countries: [ { code: 'de', name: 'DE', modes: { standard: { count: 4, load: 30 } },
					ipv6_count: 0, gateway_count: 4, cities: [] } ] },
			servers: { relays: [], available: true },
			account: { ok: false, error: 'no' },
			provider_rpc: relay({}),
			status: { instance: 'main', provider: 'proton', configured: true, enabled: true }
		}
	});
	const ctx = Object.create(view.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	ctx.applyAsync = () => Promise.resolve({ state: 'success', gateway: 'DE#1' });
	const data = await ctx.load();
	ctx.render(data);
	await tick();
	const plugin = ctx.accountPlugin('proton1');
	return { view, ctx, plugin, sel: plugin.appVerSel };
}

const rowButton = (ctx, key) => findAllClass(ctx._provRows.proton1.saveEl, 'cbi-button')
	.find((b) => b.attrs['data-bw-focus'] === key);

test('a fetched version, picked and saved with the row\'s Save, lands in the account\'s section', async () => {
	const { view, ctx, sel } = await realPage({ burrow: {
		main: { '.type': 'instance', provider: 'proton', locations: [ 'de' ] },
		globals: { '.type': 'globals' }
	} });
	const applied = [];
	ctx.applyAsync = (inst) => { applied.push(inst); return Promise.resolve({}); };
	await fetchBtn(ctx.provListEl).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	assert.ok(!ctx._dirty, 'the pick marked the instance form');
	const save = rowButton(ctx, 'prov-save');
	assert.equal(text(save), 'Save settings of Proton VPN');
	await save.attrs.click(EV);
	assert.equal(view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.17.0',
		'the saved version did not reach uci');
	assert.equal(view.uciData.burrow.globals.proton_app_version, undefined);
	assert.equal(view.uciData.burrow.main.proton_app_version, undefined);
	assert.deepEqual(applied, [], 'the save reconnected an instance');
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0');
});

test('the instance\'s Discard leaves the control alone; the row\'s Discard puts it back', async () => {
	const { ctx, sel } = await realPage({ burrow: {
		main: { '.type': 'instance', provider: 'proton', locations: [ 'de' ] },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.9.0' }
	} });
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0');
	await fetchBtn(ctx.provListEl).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	await ctx.discard();
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'the instance discard took a provider edit');
	rowButton(ctx, 'prov-discard').attrs.click(EV);
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0', 'the row\'s discard left the abandoned choice');
	assert.ok(options(sel).includes('linux-vpn-gtk@4.17.0'), 'a discard threw away the fetched list');
});

// On the real page, the selected instance is another provider's, with no
// location that has servers. A Proton client version changed on Providers is
// saved, alone, and nothing reconnects.
test('a Proton setting saves while an unrelated instance could not be', async () => {
	const acme = F.plugin();
	const view = loadView({
		uci: acctTree({ burrow: {
			main: { '.type': 'instance', provider: 'acme', locations: [] },
			globals: { '.type': 'globals' }
		} }),
		plugins: { 'burrow.provider.proton': PLUGIN, 'burrow.provider.acme': acme },
		rpc: {
			providers: { providers: [
				{ id: 'acme', name: 'Acme VPN', contract_version: 2, capabilities: F.caps(), rpc: [] },
				{ id: 'proton', name: 'Proton VPN', contract_version: 2, capabilities: CAPS,
					rpc: [ { name: 'client_versions', access: 'read' }, { name: 'app_version', access: 'read' } ] } ] },
			instances: { instances: [ { instance: 'main', provider: 'acme', configured: true, enabled: true,
				state: 'connected' } ] },
			session_state: { logged_in: true, expires_at: horizon() },
			locations: F.tree([]),
			servers: { relays: [], available: true },
			account: { ok: false, error: 'no' },
			provider_rpc: relay({}),
			status: { instance: 'main', provider: 'acme', configured: true, enabled: true }
		}
	});
	const ctx = Object.create(view.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	const applied = [];
	ctx.applyAsync = (inst) => { applied.push(inst); return Promise.resolve({}); };
	ctx.render(await ctx.load());
	await tick();
	assert.match(ctx.saveProblem() || '', /at least one location/, 'precondition: main cannot be saved');
	const sel = ctx.accountPlugin('proton1').appVerSel;
	sel.value = 'linux-vpn-gtk@4.18.2';
	fire(sel, 'change');
	await rowButton(ctx, 'prov-save').attrs.click(EV);
	assert.equal(view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.18.2');
	assert.deepEqual(view.uciData.burrow.main, { '.type': 'instance', account: 'acme1', locations: [] },
		'the unrelated instance was written');
	assert.deepEqual(applied, [], 'the unrelated instance was reconnected');
	assert.equal(text(ctx._provRows.proton1.saveErr), '');
});

// ── the plugin's reset ───────────────────────────────────────────────────
//
// The control reports its edits by option name, and its reset(keep) leaves
// a kept option alone (contract §13.5); the page's row Discard calls it with
// nothing kept.

test('picking an entry names the option it edited', async () => {
	const { ctx, sel } = await card();
	const named = [];
	ctx.markProviderDirty = (pid, name) => named.push([ pid, name ]);
	sel.value = '';
	fire(sel, 'change');
	assert.deepEqual(named, [ [ 'proton1', 'app_version' ] ]);
});

test('reset keeps the choice when the page keeps app_version, and reloads it otherwise', async () => {
	const { band, ctx, sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton' },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.17.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	const block = ctx.accountSettings('proton1');
	sel.value = 'linux-vpn-gtk@4.18.2';
	block.reset([ 'app_version' ]);
	assert.equal(sel.value, 'linux-vpn-gtk@4.18.2', 'a kept edit was reset from uci');
	block.reset([]);
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'the control did not go back to uci');
	sel.value = 'linux-vpn-gtk@4.18.2';
	block.reset();
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'a reset without a list must reload too');
});

// ── the row's Save and Discard against what is saved ─────────────────────
//
// The row's Save sends what the control held when it was pressed. An edit
// made while it runs is newer: it stays on the control and the row stays
// unsaved. A save that fails leaves nothing behind, so the row's Discard
// really goes back to what is saved and no other save can send the refused
// value later. A save that succeeds is the new saved value, which the list
// keeps offering whatever a later fetch returns.

function pending() {
	let release, fail;
	const p = new Promise((res, rej) => { release = res; fail = rej; });
	return { p, release, fail };
}

const G417 = { uci: { burrow: { main: { '.type': 'instance', provider: 'proton' },
	globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.17.0' } } } };

function pick(sel, v) {
	sel.value = v;
	fire(sel, 'change');
}

test('an edit made while the row\'s Save runs stays on the control, unsaved', async () => {
	const gate = pending();
	// burrow's write, held until the test lets it through.
	const c = await card(Object.assign({}, G417, { rpc: {
		set_provider_options: (...a) => gate.p.then(() => c.view.burrowRpc.set_provider_options(...a)) } }));
	pick(c.sel, 'linux-vpn-gtk@4.18.0');
	const saving = c.ctx.saveProviderSettings('proton1');
	await tick();
	// While it runs, the row's buttons are out of reach and a second press
	// sends nothing.
	assert.ok(c.ctx._provRows.proton1.saveBtns.every((b) => b.disabled), 'Save and Discard stay pressable');
	await c.ctx.saveProviderSettings('proton1');
	c.ctx.discardProviderSettings('proton1');
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.18.0', 'Discard acted while the save ran');
	pick(c.sel, 'linux-vpn-gtk@4.19.1');
	gate.release();
	await saving;
	assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.18.0');
	assert.equal(c.plugin.appVerSaved, 'linux-vpn-gtk@4.18.0', 'the saved value is not the new baseline');
	assert.ok(options(c.sel).includes('linux-vpn-gtk@4.18.0'), 'the saved value is no longer offered');
	assert.equal(c.view.rpcCalls.filter((x) => x.method === 'set_provider_options').length, 1,
		'the second press sent again');
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.19.1', 'the newer edit was put back on the saved value');
	assert.ok(!c.ctx._provRows.proton1.saveEl.classList.contains('hidden'), 'the newer edit looks saved');
	assert.ok(c.ctx._provRows.proton1.saveBtns.every((b) => !b.disabled));
	await c.ctx.saveProviderSettings('proton1');
	assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.19.1');
	assert.ok(c.ctx._provRows.proton1.saveEl.classList.contains('hidden'));
});

// What the row's Save may meet, and what it must leave behind: a call rpcd
// refuses outright (a bare status, such as 6 for no permission), a write
// burrow refuses, and a transport failure. None of them is saved, the row
// says why and stays unsaved, Discard goes back to the saved value, and the
// browser's uci session is never used: a change somebody staged there is
// neither sent, committed nor reverted by it.
for (const [ name, answer, said ] of [
	[ 'rpcd refuses the call', () => 6, /refused the call \(status 6\)/ ],
	[ 'burrow refuses the value', () => ({ ok: false, error: 'linux-vpn-gtk@4.18.0 is not served', code: 'invalid_input',
		option: 'app_version' }), /is not served/ ],
	[ 'the call fails', () => Promise.reject(new Error('offline')), /offline/ ]
]) {
	test('a Save where ' + name + ' saves nothing and leaves the session alone', async () => {
		const c = await card(Object.assign({}, G417, { rpc: { set_provider_options: answer } }));
		// A change of somebody else's, staged in the session before.
		c.view.uciStaged.push([ 'set', 'burrow', 'main', { mtu: '1400' } ]);
		const model = [];
		const uciApi = c.view.globals.uci;
		const origSet = uciApi.set, origUnset = uciApi.unset;
		uciApi.set = (...a) => { model.push(a); return origSet(...a); };
		uciApi.unset = (...a) => { model.push(a); return origUnset(...a); };
		pick(c.sel, 'linux-vpn-gtk@4.18.0');
		await c.ctx.saveProviderSettings('proton1');
		uciApi.set = origSet;
		uciApi.unset = origUnset;
		assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.17.0', 'a refused value was saved');
		assert.match(text(c.ctx._provRows.proton1.saveErr), said);
		assert.ok(!c.ctx._provRows.proton1.saveEl.classList.contains('hidden'), 'a failed save looks done');
		assert.deepEqual(model, [], 'the provider save wrote into the uci model');
		assert.deepEqual(c.view.rpcCalls.filter((x) => [ 'set', 'delete', 'apply', 'revert' ].includes(x.method)), [],
			'the provider save used the uci session');
		assert.deepEqual(c.view.uciStaged, [ [ 'set', 'burrow', 'main', { mtu: '1400' } ] ],
			'the change staged by somebody else was touched');
		c.ctx.discardProviderSettings('proton1');
		assert.equal(c.sel.value, 'linux-vpn-gtk@4.17.0', 'Discard kept the refused value');
		assert.ok(c.ctx._provRows.proton1.saveEl.classList.contains('hidden'));
	});
}

test('a Save that succeeds leaves a change staged by somebody else where it was', async () => {
	const c = await card(G417);
	c.view.uciStaged.push([ 'set', 'burrow', 'main', { mtu: '1400' } ]);
	pick(c.sel, 'linux-vpn-gtk@4.18.0');
	await c.ctx.saveProviderSettings('proton1');
	assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.18.0');
	assert.deepEqual(c.view.uciStaged, [ [ 'set', 'burrow', 'main', { mtu: '1400' } ] ]);
	assert.equal(c.view.uciData.burrow.main.mtu, undefined, 'somebody else\'s staged change was committed');
	assert.deepEqual(c.view.rpcCalls.filter((x) => x.method === 'set_provider_options').map((x) => x.args),
		[ [ 'proton1', { app_version: 'linux-vpn-gtk@4.18.0' } ] ]);
});

test('a saved version stays offered after a fetch that does not list it', async () => {
	const c = await card(Object.assign({}, G417, { versions: { ok: true, versions: [ 'linux-vpn-gtk@4.19.1' ],
		current: 'linux-vpn-gtk@4.19.1' } }));
	pick(c.sel, 'linux-vpn-gtk@4.18.0');
	await c.ctx.saveProviderSettings('proton1');
	assert.equal(c.plugin.appVerSaved, 'linux-vpn-gtk@4.18.0', 'the saved value is not the new baseline');
	await fetchBtn(c.band).attrs.click(EV);
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.18.0', 'the control silently fell back to the built-in');
	assert.ok(options(c.sel).includes('linux-vpn-gtk@4.18.0'));
	assert.ok(c.ctx._provRows.proton1.saveEl.classList.contains('hidden'), 'the saved value reads as unsaved');
});

test('an unsaved choice stays on the control after a fetch that does not list it', async () => {
	const c = await card(Object.assign({}, G417, { versions: () => Promise.resolve(answers.shift()) }));
	const answers = [ LIST, { ok: true, versions: [ 'linux-vpn-gtk@4.19.1' ], current: '' } ];
	await fetchBtn(c.band).attrs.click(EV);
	pick(c.sel, 'linux-vpn-gtk@4.9.0');
	await fetchBtn(c.band).attrs.click(EV);
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.9.0', 'a refetch dropped the unsaved choice');
	assert.ok(options(c.sel).includes('linux-vpn-gtk@4.17.0'), 'the saved value is no longer offered');
});

// LuCI's uci model in the page keeps what it loaded: burrow commits the
// saved value without this page's model hearing of it. What the page saved
// is what the row goes back to and what the list keeps offering.
test('the saved value is the row\'s baseline even though the page\'s uci model never heard of it', async () => {
	const c = await card(Object.assign({}, G417, {
		versions: { ok: true, versions: [ 'linux-vpn-gtk@4.19.1' ], current: '' },
		// Committed by burrow; the model the page reads is not reloaded.
		rpc: { set_provider_options: (provider, values) => ({ ok: true, options: values }) }
	}));
	pick(c.sel, 'linux-vpn-gtk@4.18.0');
	await c.ctx.saveProviderSettings('proton1');
	assert.equal(c.view.uciData.burrow.proton1.proton_app_version, 'linux-vpn-gtk@4.17.0',
		'precondition: the page\'s model still holds the old value');
	assert.equal(c.plugin.appVerSaved, 'linux-vpn-gtk@4.18.0', 'the baseline is the model\'s stale value');
	await fetchBtn(c.band).attrs.click(EV);
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.18.0');
	pick(c.sel, 'linux-vpn-gtk@4.19.1');
	c.ctx.discardProviderSettings('proton1');
	assert.equal(c.sel.value, 'linux-vpn-gtk@4.18.0', 'Discard went back to a value that is no longer saved');
});
