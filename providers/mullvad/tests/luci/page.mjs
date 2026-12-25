// SPDX-License-Identifier: MIT
// The real page with the Mullvad plugin, for this package's tests: loaded
// the way LuCI loads it (rpcd providers, L.require of the plugin), with the
// capabilities the provider module declares, the locations tree and server
// rows the core builds from the real relay sample.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView } from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
export const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/mullvad.js');

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const BLOCK = [ [ 'block_ads', 1 ], [ 'block_trackers', 2 ], [ 'block_malware', 4 ],
	[ 'block_ads_trackers', 3 ], [ 'block_ads_trackers_malware', 7 ], [ 'block_adult', 8 ],
	[ 'block_gambling', 16 ], [ 'block_social', 32 ], [ 'block_all', 63 ] ];

// The capabilities of providers/mullvad/files/.../mullvad.uc, as rpcd sends them.
export const CAPS = {
	login: 'account_number',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true }, { id: 'multihop', entry: 'select', ipv6: true } ],
	transports: [ { id: 'tcp', mode: 'udp2tcp', hop_modes: [ 'standard' ] } ],
	ipv6: 'all',
	dns: [ { id: 'standard', v4: [ '10.64.0.1' ], v6: [ 'fc00:bbbb:bbbb:bb01::1' ] } ]
		.concat(BLOCK.map((b) => ({ id: b[0], v4: [ '100.64.0.' + b[1] ] }))),
	device_limit: 5,
	key_source: 'core',
	servers_need_login: false,
	features: [ 'owned' ],
	options: [ { name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 } ]
};

function row(code, n, cities) {
	return { code, name: code.toUpperCase(), ipv6_count: n, gateway_count: n,
		modes: { standard: { count: n, load: null }, multihop: { count: n, load: null } },
		cities: cities.map((c) => ({ code: c[0], name: c[1], ipv6_count: c[2],
			modes: { standard: { count: c[2], load: null }, multihop: { count: c[2], load: null } } })) };
}

// The tree burrow.cache builds from the relay sample (four countries).
export const TREE = { available: true, state: 'ready', provider: 'mullvad', stats: { gateways: 5 },
	cached_at: new Date(Date.now() - 3600 * 1000).toISOString(),
	countries: [ row('al', 1, [ [ 'al-tia', 'Tirana', 1 ] ]), row('de', 1, [ [ 'de-dus', 'Dusseldorf', 1 ] ]),
		row('fr', 1, [ [ 'fr-par', 'Paris', 1 ] ]),
		row('se', 2, [ [ 'se-got', 'Gothenburg', 1 ], [ 'se-mma', 'Malmö', 1 ] ]) ] };

export const RELAYS = [
	{ id: 'se-got-wg-001', name: 'se-got-wg-001', country: 'se', city: 'Gothenburg', city_code: 'se-got', load: null,
		hop_modes: [ 'standard', 'multihop' ], ipv6: true, features: [ 'owned' ] },
	{ id: 'se-mma-wg-001', name: 'se-mma-wg-001', country: 'se', city: 'Malmö', city_code: 'se-mma', load: null,
		hop_modes: [ 'standard', 'multihop' ], ipv6: true, features: [ 'owned' ] }
];

// opts: { instance (uci of main), media (uci of a second instance),
// session, rpc, status, plugin (another plugin file) }.
export async function mullvadPage(opts) {
	opts = opts || {};
	const burrow = { mullvad1: { '.type': 'account', provider: 'mullvad', label: 'Mullvad VPN' },
		main: Object.assign({ '.type': 'instance', account: 'mullvad1', locations: [ 'se' ] }, opts.instance || {}) };
	if (opts.media)
		burrow.media = Object.assign({ '.type': 'instance', account: 'mullvad1', locations: [ 'se' ] }, opts.media);
	const instances = [ Object.assign({ instance: 'main', provider: 'mullvad', account: 'mullvad1', state: 'connected',
		configured: true, enabled: true, gateway: 'se-got-wg-001', hop_mode: 'standard' }, opts.status || {}) ];
	if (opts.media)
		instances.push({ instance: 'media', provider: 'mullvad', account: 'mullvad1', state: 'connected',
			configured: true, enabled: true });
	const L = loadView({
		uci: { burrow },
		plugins: { 'burrow.provider.mullvad': opts.plugin || PLUGIN },
		rpc: Object.assign({
			providers: { providers: [ { id: 'mullvad', name: 'Mullvad VPN', contract_version: 2, capabilities: CAPS, rpc: [] } ] },
			instances: { instances },
			session_state: opts.session || { logged_in: true, provider: 'mullvad' },
			locations: TREE,
			servers: { relays: RELAYS, available: true },
			account: { ok: false, error: 'not asked' }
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
