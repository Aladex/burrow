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
	options: [ { name: 'app_version', scope: 'globals', type: 'string', default: '',
		pattern: PATTERN_WIRE } ]
};

const MAIN = { burrow: { main: { '.type': 'instance', provider: 'proton' } } };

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
	const view = loadView({ uci: structuredClone(opts.uci || MAIN),
		rpc: Object.assign({ provider_rpc: relay(opts) }, opts.rpc || {}) });
	const plugin = view.loadPlugin(PLUGIN);
	const rec = { id: 'proton', name: 'Proton VPN', caps: CAPS, rpc: [], contract_version: 1,
		unavailable: false, problems: [], plugin, pluginProblem: null,
		session: opts.session || { logged_in: true, expires_at: horizon() } };
	const ctx = makeCtx(view.spec, {
		providers: { proton: rec }, providerIds: [ 'proton' ], formProvider: '',
		status: { provider: 'proton' }, _serversReq: 0, refs: {}, dirty: 0,
		provListEl: El('div', { class: 'bw-accounts' })
	});
	ctx.markDirty = function () { this.dirty = (this.dirty || 0) + 1; };
	ctx.renderBand();
	// The built-in version arrives from a local rpc after the block is built.
	await tick();
	return { view, ctx, plugin, band: ctx.provListEl, sel: plugin.appVerSel };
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

test('the value is read from the globals section when the config has one', async () => {
	const { sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton', proton_app_version: 'linux-vpn-gtk@1.1.1' },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.17.0' }
	} } });
	// The backend reads globals when it exists, so the page shows the value
	// the router actually sends, not a stale one from main.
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
	assert.deepEqual(calls.map((c) => [ c.args[0], c.args[1] ]), [ [ 'proton', 'app_version' ] ]);
});

// ── the fetch ────────────────────────────────────────────────────────────

test('the button asks the backend once and shows that it is working', async () => {
	let resolve;
	const { view, band } = await card({ versions: () => new Promise((r) => { resolve = r; }) });
	const btn = fetchBtn(band);
	assert.ok(btn, 'no fetch button was built');
	const running = btn.attrs.click(EV);
	assert.equal(versionCalls(view).length, 1);
	assert.deepEqual(versionCalls(view)[0].args.slice(0, 2), [ 'proton', 'client_versions' ]);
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

test('picking an entry marks the form dirty and nothing else does', async () => {
	const { ctx, band, sel } = await card();
	await fetchBtn(band).attrs.click(EV);
	assert.equal(ctx.dirty, 0);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0');
	assert.ok(ctx.dirty > 0, 'the pick left the form looking saved');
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

// The control is on the Providers tab, but it is collected and validated
// with the form, and the form is rebuilt from uci on every discard.
test('rebuilding the form keeps the control wired to it', async () => {
	const { ctx, band, sel, view } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	ctx.buildFormSections();
	assert.equal(findOneClass(band, 'bw-appver-list'), sel,
		'a form rebuild stranded the client-version control');
	// And the save still sees it: collect writes what the control holds.
	sel.value = 'linux-vpn-gtk@4.17.0';
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.main.proton_app_version, 'linux-vpn-gtk@4.17.0');
});

test('a form rebuild puts the control back on what uci holds', async () => {
	const { ctx, band, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.18.2';
	// Discard rebuilds the form from uci; the card is not rebuilt with it, so
	// an unsaved choice would otherwise survive a discard.
	ctx.buildFormSections();
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0', 'a discard left the abandoned choice on the card');
	assert.ok(options(sel).includes('linux-vpn-gtk@4.17.0'),
		'a discard threw away the fetched list as well');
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

test('the chosen value is collected like any other setting', async () => {
	const { ctx, view, sel } = await card();
	sel.value = 'linux-vpn-gtk@4.17.0';
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.main.proton_app_version, 'linux-vpn-gtk@4.17.0');
});

test('the value is saved into the globals section when there is one', async () => {
	const { ctx, view, sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton' },
		globals: { '.type': 'globals' }
	} } });
	sel.value = 'linux-vpn-gtk@4.17.0';
	ctx.collectIntoUci();
	// The backend reads globals when it exists; writing to main would store a
	// value the router never sends.
	assert.equal(view.uciData.burrow.globals.proton_app_version, 'linux-vpn-gtk@4.17.0');
	assert.equal(view.uciData.burrow.main.proton_app_version, undefined);
});

test('choosing the built-in option drops the override', async () => {
	const { ctx, view, sel } = await card({ uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'linux-vpn-gtk@4.9.0' } } } });
	sel.value = '';
	ctx.collectIntoUci();
	assert.equal(view.uciData.burrow.main.proton_app_version, undefined,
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

// A card far enough into save() to reach, or be stopped before, collecting.
async function saveCtx(value, opts) {
	const c = await card(opts);
	const ctx = c.ctx;
	c.sel.value = value;
	ctx.poolChips = El('div', {});
	ctx.poolEntries = [ { code: 'de', count: 4 } ];
	ctx.saveBtn = El('button', {});
	ctx.discardBtn = El('button', {});
	ctx.collected = 0;
	ctx.collectIntoUci = function () { this.collected++; };
	ctx.applyAsync = () => Promise.resolve({ state: 'success', gateway: 'DE#1' });
	ctx.forgetExternalIp = () => {};
	ctx.clearChangeIndicator = () => {};
	ctx.refreshStatus = () => Promise.resolve();
	ctx.buildFormSections = () => [];
	ctx.formNode = El('div', {});
	return c;
}

REJECTED.forEach((bad) => {
	test('save refuses the malformed client version ' + JSON.stringify(bad), async () => {
		const { ctx, view } = await saveCtx(bad);
		ctx.save();
		assert.equal(ctx.collected, 0, 'a value the router will ignore was collected for saving');
		assert.ok((ctx._notices || []).length > 0, 'the user was not told why nothing was saved');
		assert.equal(view.uciData.burrow.main.proton_app_version, undefined);
		assert.equal(view.uciData.burrow.globals, undefined);
	});
});

ACCEPTED.forEach((good) => {
	test('save accepts the client version ' + JSON.stringify(good), async () => {
		const { ctx } = await saveCtx(good);
		ctx.save();
		assert.equal(ctx.collected, 1, 'a value the router accepts was refused');
	});
});

test('the refusal names the value that was refused', async () => {
	const { ctx } = await saveCtx('linux-vpn@4.9.0');
	ctx.save();
	const said = (ctx._notices || []).map((n) => n.text).join(' ');
	assert.match(said, /linux-vpn@4\.9\.0/, 'the message does not say which value is wrong');
	assert.match(said, /linux-vpn-gtk@/, 'the message does not show an acceptable shape');
});

test('the refusal also lands next to the control', async () => {
	const { ctx, band } = await saveCtx('garbage', { uci: { burrow: { main: { '.type': 'instance',
		provider: 'proton', proton_app_version: 'garbage' } } } });
	ctx.collectIntoUci = () => assert.fail('a malformed value reached collectIntoUci');
	ctx.save();
	// The notice at the top of the page is not necessarily where the user is
	// looking; the control that has to change is on the card.
	assert.match(text(findOneClass(band, 'bw-appver-note')) || '', /garbage/);
});

test('a save the control does not block is still stopped by the location check', async () => {
	const { ctx } = await saveCtx('linux-vpn-gtk@4.18.2');
	ctx.poolEntries = [];
	ctx.save();
	assert.equal(ctx.collected, 0, 'the location check was lost');
	assert.match((ctx._notices || []).map((n) => n.text).join(' '), /at least one location/);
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
// the globals section. Then a discard puts the control back on what uci
// holds. The pattern comes over the wire exactly as rpcd sends it.

async function realPage(uci) {
	const view = loadView({
		uci,
		plugins: { 'burrow.provider.proton': PLUGIN },
		rpc: {
			providers: { providers: [ { id: 'proton', name: 'Proton VPN', contract_version: 1,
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
	const plugin = ctx.plugin('proton');
	return { view, ctx, plugin, sel: plugin.appVerSel };
}

test('a fetched version, picked and saved, lands in the globals section', async () => {
	const { view, ctx, sel } = await realPage({ burrow: {
		main: { '.type': 'instance', provider: 'proton', locations: [ 'de' ] },
		globals: { '.type': 'globals' }
	} });
	await fetchBtn(ctx.provListEl).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	assert.ok(ctx._dirty, 'the pick did not mark the page dirty');
	await ctx.save();
	assert.equal(view.uciData.burrow.globals.proton_app_version, 'linux-vpn-gtk@4.17.0',
		'the saved version did not reach uci');
	assert.equal(view.uciData.burrow.main.proton_app_version, undefined);
	assert.ok(!view.notices.some((n) => n.kind === 'warning' && /client version/.test(n.text)),
		'a valid version was refused on save');
	// The rebuild after the save shows what was stored.
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0');
});

test('a discard puts the control back on what uci holds', async () => {
	const { ctx, sel } = await realPage({ burrow: {
		main: { '.type': 'instance', provider: 'proton', locations: [ 'de' ] },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.9.0' }
	} });
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0');
	await fetchBtn(ctx.provListEl).attrs.click(EV);
	sel.value = 'linux-vpn-gtk@4.17.0';
	fire(sel, 'change');
	await ctx.discard();
	assert.equal(sel.value, 'linux-vpn-gtk@4.9.0', 'a discard left the abandoned choice');
	assert.ok(options(sel).includes('linux-vpn-gtk@4.17.0'), 'a discard threw away the fetched list');
});

// ── a rebuild after a transition (switching instance, picking a provider) ─
//
// The control reports its edits by option name, and its reset(keep) leaves
// a kept option alone: the page keeps a globals option the user changed
// while another instance's form was loading, and reloads everything else.

test('picking an entry names the option it edited', async () => {
	const { view, ctx, sel } = await card();
	ctx.markDirty = view.spec.markDirty;   // the page's own revision keeping
	const rev = ctx._editRev || 0;
	sel.value = '';
	fire(sel, 'change');
	assert.deepEqual(ctx.keptOptions('proton', rev), [ 'app_version' ]);
});

test('reset keeps the choice when the page keeps app_version, and reloads it otherwise', async () => {
	const { band, ctx, sel } = await card({ uci: { burrow: {
		main: { '.type': 'instance', provider: 'proton' },
		globals: { '.type': 'globals', proton_app_version: 'linux-vpn-gtk@4.17.0' } } } });
	await fetchBtn(band).attrs.click(EV);
	const block = ctx.providerSettings('proton');
	sel.value = 'linux-vpn-gtk@4.18.2';
	block.reset([ 'app_version' ]);
	assert.equal(sel.value, 'linux-vpn-gtk@4.18.2', 'a kept edit was reset from uci');
	block.reset([]);
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'the control did not go back to uci');
	sel.value = 'linux-vpn-gtk@4.18.2';
	block.reset();
	assert.equal(sel.value, 'linux-vpn-gtk@4.17.0', 'a reset without a list must reload too');
});
