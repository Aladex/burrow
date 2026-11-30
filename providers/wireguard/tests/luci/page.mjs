// SPDX-License-Identifier: MIT
// The real page with the generic WireGuard plugin, for this package's tests:
// loaded the way LuCI loads it (rpcd providers, L.require of the plugin),
// with the capabilities the provider module declares, and the provider's
// rpc methods answered by a small in-memory stand-in that records what the
// plugin sent.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView } from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/wireguard.js');

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

// The capabilities of providers/wireguard/files/.../wireguard.uc, as rpcd
// sends them.
export const CAPS = {
	login: 'none',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ],
	ipv6: 'per_server',
	dns: [ { id: 'config', from_registration: true } ],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	options: []
};

export const PRIVATE = '+D36NmyQciYdBGx4TI0Rbepx2PZkyP3m+pPu9Z8H7Fw=';
export const CONF = '[Interface]\nPrivateKey = ' + PRIVATE + '\nAddress = 10.66.66.2/32\n\n' +
	'[Peer]\nPublicKey = io98vmZVb1QLPTUFkd+GmSWFDNu6NCYe2VXLF1TOrnw=\nEndpoint = 198.51.100.20:51820\n' +
	'AllowedIPs = 0.0.0.0/0\n';

const TREE = { available: true, state: 'ready', provider: 'wireguard', stats: { gateways: 1 },
	cached_at: new Date(Date.now() - 3600 * 1000).toISOString(),
	countries: [ { code: 'de', name: 'DE', ipv6_count: 1, gateway_count: 1,
		modes: { standard: { count: 1, load: null } },
		cities: [ { code: 'de-berlin', name: 'Berlin', ipv6_count: 1, modes: { standard: { count: 1, load: null } } } ] } ] };

// The provider's import methods over a list the test controls.
// `answers` overrides one method's answer (an object, or a function of args).
export function backend(configs, answers) {
	const state = { configs: configs || [], writes: [] };
	state.read = function (pid, method, args) {
		if (answers && answers[method] !== undefined)
			return typeof answers[method] === 'function' ? answers[method](args) : answers[method];
		if (method === 'list')
			return { ok: true, configs: state.configs, max: 32,
				addresses: state.configs.length ? [ '10.66.66.2/32' ] : [], dns: null };
		return { ok: false, error: 'method "' + method + '" needs write access', code: 'invalid_input' };
	};
	state.write = function (pid, method, args) {
		state.writes.push({ pid, method, args });
		if (answers && answers[method] !== undefined)
			return typeof answers[method] === 'function' ? answers[method](args) : answers[method];
		if (method === 'import') {
			state.configs = state.configs.filter((c) => c.name !== args.name).concat([ { name: args.name,
				country: args.country, city: args.city, peers: 1, ipv6: 0, preshared: 0 } ]);
			return { ok: true, name: args.name, peers: 1, replaced: false, ignored: [] };
		}
		if (method === 'remove') {
			state.configs = state.configs.filter((c) => c.name !== args.name);
			return { ok: true, name: args.name, left: state.configs.length };
		}
		return { ok: false, error: 'no such method', code: 'unsupported' };
	};
	return state;
}

export async function wgPage(opts) {
	opts = opts || {};
	const be = opts.backend || backend(opts.configs);
	const L = loadView({
		uci: { burrow: { wireguard1: { '.type': 'account', provider: 'wireguard', label: 'WireGuard' },
			main: Object.assign({ '.type': 'instance', account: 'wireguard1', locations: [ 'de' ] },
			opts.instance || {}) } },
		plugins: { 'burrow.provider.wireguard': PLUGIN },
		rpc: Object.assign({
			providers: { providers: [ { id: 'wireguard', name: 'WireGuard', contract_version: 2, capabilities: CAPS,
				rpc: [ 'import', 'list', 'remove' ] } ] },
			instances: { instances: [ { instance: 'main', provider: 'wireguard', account: 'wireguard1', state: 'connected', configured: true,
				enabled: true, gateway: 'home.1', hop_mode: 'standard' } ] },
			session_state: { logged_in: true, provider: 'wireguard' },
			locations: TREE,
			servers: { relays: [ { id: 'home.1', name: 'home', country: 'de', city: 'Berlin', load: null,
				hop_modes: [ 'standard' ], ipv6: true, features: [] } ], available: true },
			provider_rpc: be.read,
			provider_rpc_write: be.write
		}, opts.rpc || {})
	});
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	const ctx = Object.create(L.spec);
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	const page = ctx.render(await ctx.load());
	await settle();
	// The plugin object of the account's row: what the plugin keeps on
	// `this` is that account's.
	return { L, ctx, page, be, plugin: ctx.accountPlugin('wireguard1') };
}

export function settle() {
	return new Promise((r) => setTimeout(r, 0)).then(() => new Promise((r) => setTimeout(r, 0)));
}
