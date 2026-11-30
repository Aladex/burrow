// SPDX-License-Identifier: MIT
// The real page with the NordVPN plugin, for this package's tests: loaded
// the way LuCI loads it (rpcd providers, L.require of the plugin), with the
// capabilities the provider module declares and a small server list.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView } from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/nord.js');

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

// The capabilities of providers/nord/files/.../nord.uc, as rpcd sends them.
export const CAPS = {
	login: 'token',
	hop_modes: [
		{ id: 'single', entry: 'none', ipv6: false },
		{ id: 'multihop', entry: 'fixed', ipv6: false },
		{ id: 'onion', entry: 'none', ipv6: false }
	],
	ipv6: 'none',
	dns: [
		{ id: 'standard', v4: [ '103.86.96.100', '103.86.99.100' ] },
		{ id: 'threat', v4: [ '103.86.96.96', '103.86.99.99' ] }
	],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	options: []
};

const TREE = { available: true, state: 'ready', provider: 'nord', stats: { gateways: 3 },
	cached_at: new Date(Date.now() - 3600 * 1000).toISOString(),
	countries: [ { code: 'nl', name: 'NL', ipv6_count: 0, gateway_count: 3,
		modes: { single: { count: 2, load: 30 }, multihop: { count: 1, load: 20 }, onion: { count: 0, load: null } },
		cities: [ { code: 'nl-amsterdam', name: 'Amsterdam', ipv6_count: 0,
			modes: { single: { count: 2, load: 30 }, multihop: { count: 1, load: 20 } } } ] } ] };

export const RELAYS = [
	{ id: 'nl900.nordvpn.com', name: 'Netherlands #900', country: 'nl', city: 'Amsterdam', load: 30,
		hop_modes: [ 'single' ], ipv6: false, features: [] },
	{ id: 'se-nl3.nordvpn.com', name: 'Sweden - Netherlands #3', country: 'nl', entry_country: 'se',
		city: 'Amsterdam', load: 20, hop_modes: [ 'multihop' ], ipv6: false, features: [] }
];

export async function nordPage(opts) {
	opts = opts || {};
	const L = loadView({
		uci: { burrow: { nord1: { '.type': 'account', provider: 'nord', label: 'NordVPN' },
			main: Object.assign({ '.type': 'instance', account: 'nord1', locations: [ 'nl' ] },
				opts.instance || {}) } },
		plugins: { 'burrow.provider.nord': PLUGIN },
		rpc: Object.assign({
			providers: { providers: [ { id: 'nord', name: 'NordVPN', contract_version: 2, capabilities: CAPS, rpc: [] } ] },
			instances: { instances: [ { instance: 'main', provider: 'nord', account: 'nord1', state: 'connected', configured: true,
				enabled: true, gateway: 'nl900.nordvpn.com', hop_mode: opts.hop || 'single' } ] },
			session_state: opts.session || { logged_in: true, provider: 'nord' },
			locations: TREE,
			servers: { relays: RELAYS, available: true }
		}, opts.rpc || {})
	});
	// LuCI binds the method name and its arguments; so does this.
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	const ctx = Object.create(L.spec);
	const page = ctx.render(await ctx.load());
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	await new Promise((r) => setTimeout(r, 0));
	return { L, ctx, page };
}
