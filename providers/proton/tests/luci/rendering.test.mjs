// SPDX-License-Identifier: MIT
// How the Proton plugin's messages reach the screen: as text, never as
// markup. The app's own sinks are covered in luci-app-burrow/tests; these
// are the ones the plugin builds: its sign-in steps (whose errors are
// Proton's own remote text), the client-version notes and the version list.
//
// LuCI's DOM.append() assigns a scalar child to innerHTML, so a bare string
// handed to E() or dom.content() is parsed as HTML. Proton's 5003 hint
// contains a literal `linux-vpn-gui@<version>`, and an `Error` from the API
// is remote text: both must arrive verbatim.
//
// Run: node --test providers/proton/tests/luci/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView, makeCtx, findOneClass, text, htmlAssignments, El }
	from '../../../../luci-app-burrow/tests/luci-harness.mjs';

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const EV = { preventDefault: () => {}, stopPropagation: () => {} };
const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/proton.js');

// Remote text, straight from the API response body.
const MSG_INJECT = 'Bad credentials <img src=x onerror="alert(1)"> and <b>bold</b>.';

// What the provider builds for Code 5003: Proton's sentence, the code and
// status, then the advice, which contains a literal <version>.
const MSG_5003 = 'This version of the app is no longer supported. (Code 5003, HTTP 422) — ' +
	'the client version this package stamps is what Proton rejects here. ' +
	"Update the Proton provider package; if no update is available yet, set the " +
	"current official client string in the provider settings (option proton_app_version " +
	"'linux-vpn-gui@<version>' in the Proton account's section of /etc/config/burrow). It takes effect immediately.";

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
		pattern: '/^linux-vpn-[a-z0-9-]+@[0-9]+\\\\.[0-9]+\\\\.[0-9]+$/' } ]
};

const tick = (ms) => new Promise((r) => setTimeout(r, ms || 10));

function horizon() {
	return Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
}

// A page with the real plugin and the backend answers a test supplies.
function proton(opts) {
	opts = opts || {};
	const view = loadView({
		uci: { burrow: { proton1: { '.type': 'account', provider: 'proton', label: 'Proton VPN' },
			main: { '.type': 'instance', account: 'proton1' } } },
		rpc: Object.assign({
			provider_rpc: (pid, method) => method === 'client_versions'
				? (opts.versions || { ok: true, versions: [], current: '' })
				: { ok: true, builtin: 'linux-vpn-gtk@4.18.2', configured: 'linux-vpn-gtk@4.18.2' }
		}, opts.rpc || {})
	});
	const plugin = view.loadPlugin(PLUGIN);
	const rec = { id: 'proton', name: 'Proton VPN', caps: CAPS, rpc: [], contract_version: 2,
		unavailable: false, problems: [], plugin, pluginProblem: null,
		session: opts.session || { logged_in: true, expires_at: horizon() } };
	const ctx = makeCtx(view.spec, {
		providers: { proton: rec }, providerIds: [ 'proton' ], accts: { proton1: { id: 'proton1', label: 'Proton VPN', provider: 'proton', available: true, held: false,
			instances: [ 'main' ], session: rec.session } }, accountIds: [ 'proton1' ], formAccount: '',
		status: { provider: 'proton', account: 'proton1' }, _serversReq: 0, refs: {},
		provListEl: El('div', { class: 'bw-accounts' })
	});
	ctx.LOGIN_RETRY_PAUSE_MS = 400;
	ctx.afterLogin = () => Promise.resolve();
	return { view, ctx, plugin: ctx.accountPlugin('proton1') };
}

function button(view) {
	return findOneClass(view.modals[view.modals.length - 1].children, 'bw-login-go');
}

// ── the sign-in steps ────────────────────────────────────────────────────

test('a refused password step renders Proton\'s error as text', async () => {
	// The crypto is never reached: the first relayed step is refused.
	globalThis.window.ProtonSRP = {};
	const { view, ctx, plugin } = proton({ rpc: {
		login: { ok: false, error: MSG_INJECT, code: 'bad_credentials' } } });
	ctx.showLoginModal('proton1', '');
	plugin.userEl.value = 'user@proton.me';
	plugin.passEl.value = 'secret';
	button(view).attrs.click(EV);
	await tick();
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /<img src=x/);
	delete globalThis.window.ProtonSRP;
});

test('a refused code renders Proton\'s error as text', async () => {
	const { view, ctx, plugin } = proton({ rpc: {
		login: { ok: false, error: MSG_INJECT, code: 'second_factor' } } });
	ctx.showLoginModal('proton1', 'totp');
	plugin.totpEl.value = '123456';
	button(view).attrs.click(EV);
	await tick();
	assert.equal(htmlAssignments(ctx.loginErr).length, 0);
	assert.match(text(ctx.loginErr), /<img src=x/);
});

test('the 5003 advice keeps the literal <version> it asks the user to type', async () => {
	globalThis.window.ProtonSRP = {};
	const { view, ctx, plugin } = proton({ rpc: {
		login: { ok: false, error: MSG_5003, code: 'client_rejected' } } });
	ctx.showLoginModal('proton1', '');
	plugin.userEl.value = 'user@proton.me';
	plugin.passEl.value = 'secret';
	button(view).attrs.click(EV);
	await tick();
	assert.match(text(ctx.loginErr), /linux-vpn-gui@<version>/,
		'<version> was eaten as a tag');
	delete globalThis.window.ProtonSRP;
});

test('nothing in either sign-in step\'s form goes through innerHTML', () => {
	const { view, ctx } = proton();
	ctx.showLoginModal('proton1', '');
	// A remembered username goes back into the field as a value, not markup.
	ctx.loginRec('proton1').scratch.user = 'me <b>x</b>';
	ctx.showLoginModal('proton1', 'totp');
	ctx.showLoginModal('proton1', 'second_factor');
	assert.deepEqual(htmlAssignments(view.modals.map((m) => m.children)), []);
	assert.match(text(ctx.loginBody), /me <b>x<\/b>/);

});

// ── the client-version notes ─────────────────────────────────────────────

async function versionCard(versions) {
	const p = proton({ versions });
	p.ctx.renderBand();
	await tick(0);
	await findOneClass(p.ctx.provListEl, 'bw-appver-fetch').attrs.click(EV);
	return p;
}

test('the version-list failure note is rendered as text', async () => {
	const { ctx } = await versionCard({ ok: false, code: 'provider',
		error: 'could not fetch <tags>: ' + MSG_INJECT });
	const note = findOneClass(ctx.provListEl, 'bw-appver-note');
	assert.equal(htmlAssignments(note).length, 0, 'a backend error string is assigned to innerHTML');
	assert.match(text(note), /<img src=x/);
	assert.match(text(note), /<tags>/);
});

test('the version-list success note is rendered as text', async () => {
	const { ctx } = await versionCard({ ok: true, versions: [ 'linux-vpn-gtk@4.17.0' ],
		current: 'linux-vpn-gtk@4.17.0', message: 'partial: <b>tags</b> missing' });
	const note = findOneClass(ctx.provListEl, 'bw-appver-note');
	assert.equal(htmlAssignments(note).length, 0);
	assert.match(text(note), /<b>tags<\/b>/);
});

// A version string out of the backend's list reaches the select as an
// option, a second place a remote string lands on this page.
test('the fetched version list is rendered as text', async () => {
	const { ctx } = await versionCard({ ok: true, versions: [ 'linux-vpn-gtk@4.17.0 <v>' ],
		current: '', message: null });
	const sel = findOneClass(ctx.provListEl, 'bw-appver-list');
	assert.deepEqual(htmlAssignments(sel), []);
	assert.match(text(sel), /<v>/);
});

test('nothing in the Proton row goes through innerHTML, fetched list and all', async () => {
	const { ctx } = await versionCard({ ok: true, versions: [ 'linux-vpn-gtk@4.18.2' ],
		current: 'linux-vpn-gtk@4.18.2', message: 'partial <err>' });
	assert.deepEqual(htmlAssignments(ctx.provListEl), []);
	assert.match(text(ctx.provListEl), /partial <err>/);
});

// ── the whole page with the real plugin ──────────────────────────────────

test('the whole page with the Proton plugin puts nothing through innerHTML', async () => {
	const view = loadView({
		uci: { burrow: {
			proton1: { '.type': 'account', provider: 'proton', label: 'Work <label>', proton_app_version: 'linux-vpn-gtk@4.18.2' },
			main: { '.type': 'instance', account: 'proton1', locations: [ 'de' ] },
			globals: { '.type': 'globals' } } },
		plugins: { 'burrow.provider.proton': PLUGIN },
		rpc: {
			providers: { providers: [ { id: 'proton', name: 'Proton VPN', contract_version: 2,
				capabilities: CAPS, rpc: [] } ] },
			instances: { instances: [ { instance: 'main', provider: 'proton', account: 'proton1', configured: true,
				enabled: true, state: 'connected', gateway: 'DE#7 <gw>', hop_mode: 'tor' } ] },
			session_state: { logged_in: false, action: 'login' },
			locations: { available: true, state: 'ready', provider: 'proton', stats: { gateways: 4 },
				cached_at: 'stamp <x>',
				countries: [ { code: 'de', name: 'DE', modes: { standard: { count: 4, load: 30 } },
					ipv6_count: 1, gateway_count: 4,
					cities: [ { code: 'de-berlin', name: 'Berlin <b>', modes: { standard: { count: 4 } },
						ipv6_count: 1 } ] } ] },
			servers: { relays: [ { id: 'DE#7', name: 'DE#7 <gw>', country: 'de', city: 'Berlin <b>',
				load: 20, hop_modes: [ 'secure_core' ], ipv6: false, features: [ 'free' ],
				entry_country: 'ch' } ], available: true },
			account: { ok: true, account: { plan: 'Plus <plan>', devices_max: 10, devices_used: 2 } },
			provider_rpc: { ok: true, builtin: 'linux-vpn-gtk@4.18.2', configured: 'linux-vpn-gtk@4.18.2' }
		}
	});
	const ctx = Object.create(view.spec);
	ctx.maybeFetchExternalIp = () => {};
	ctx.bindOutsideClose = () => {};
	const data = await ctx.load();
	const body = ctx.render(data);
	await tick();
	ctx.srvOpenPanel();
	ctx.showLoginModal('proton1', '');
	assert.deepEqual(htmlAssignments(body), []);
	assert.deepEqual(htmlAssignments(ctx.srvPanel), []);
	assert.deepEqual(htmlAssignments(view.modals.map((m) => m.children)), []);
	assert.match(text(body), /stamp <x>/, 'a backend value did not reach the page intact');
});
