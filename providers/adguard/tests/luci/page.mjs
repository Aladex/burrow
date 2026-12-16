// SPDX-License-Identifier: MIT
// The real page with the AdGuard VPN plugin, for this package's tests:
// loaded the way LuCI loads it (rpcd providers, L.require of the plugin),
// with the capabilities the provider module declares, and the provider's
// own answers (fixtures/answers.json, made by the provider module against
// its fixture service; tests/test_luci_answers.uc keeps the two equal).

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView } from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
export const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/adguard.js');

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

const RECORDED = JSON.parse(readFileSync(join(here, 'fixtures/answers.json'), 'utf8'));

// A recorded answer with its times put onto this clock: { from_now: n }
// becomes now + n, in seconds.
function onClock(v, now) {
	if (Array.isArray(v))
		return v.map((x) => onClock(x, now));
	if (!v || typeof v !== 'object')
		return v;
	if (Object.keys(v).length === 1 && typeof v.from_now === 'number')
		return now + v.from_now;
	const out = {};
	for (const k of Object.keys(v))
		out[k] = onClock(v[k], now);
	return out;
}

// The provider's answer `name`, as rpcd relays it, timed from now.
export function answer(name) {
	if (!Object.prototype.hasOwnProperty.call(RECORDED, name))
		throw new Error('no recorded answer ' + name);
	return onClock(RECORDED[name], Math.floor(Date.now() / 1000));
}

// The capabilities of providers/adguard/files/.../adguard.uc, as rpcd sends
// them (an option's pattern as its source text).
export const CAPS = {
	login: 'device_code',
	tunnel: { kind: 'process', engine: 'trusttunnel' },
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: false } ],
	ipv6: 'none',
	dns: [ { id: 'adguard', v4: [ '94.140.14.14', '94.140.15.15' ] },
		{ id: 'adguard_unfiltered', v4: [ '94.140.14.140', '94.140.14.141' ] } ],
	device_limit: null,
	servers_need_login: true,
	servers_scope: 'provider',
	tiered: true,
	pooled: true,
	features: [ 'free' ],
	options: [
		{ name: 'protocol', scope: 'instance', type: 'enum', values: [ 'http2', 'http3' ], default: 'http2' },
		{ name: 'post_quantum', scope: 'instance', type: 'bool', default: true },
		{ name: 'tls_profile', scope: 'instance', type: 'enum', values: [ 'chrome', 'firefox', 'safari', 'okhttp' ],
		  default: 'chrome' },
		{ name: 'app_version', scope: 'account', type: 'string', default: '2.12.0.3', pattern: '/^[0-9][0-9.]{0,31}$/' }
	]
};

function row(code, name, city, cityCode) {
	return { code, name, ipv6_count: 0, gateway_count: 1,
		modes: { standard: { count: 1, load: null } },
		cities: [ { code: cityCode, name: city, ipv6_count: 0, modes: { standard: { count: 1, load: null } } } ] };
}

// The tree burrow.cache builds from the provider's locations (two of them).
export const TREE = { available: true, state: 'ready', provider: 'adguard', stats: { gateways: 2 },
	cached_at: new Date(Date.now() - 3600 * 1000).toISOString(),
	countries: [ row('de', 'Germany', 'Frankfurt', 'de-frankfurt'), row('nl', 'Netherlands', 'Amsterdam', 'nl-amsterdam') ] };

// Two of the provider's server rows, as fetch_servers answers them.
export const SERVERS = [
	{ id: 'REUtRlJBLTAx', name: 'Frankfurt', country: 'de', city: 'Frankfurt', city_code: 'de-frankfurt', tier: 0,
		ipv6: false, hop_modes: [ 'standard' ], features: [ 'free' ], load: null,
		endpoints: [ { host: '192.0.2.10', port: 443, server_name: 'de-fra-01.example-vpn.invalid' } ] },
	{ id: 'TkwtQU1TLTAx', name: 'Amsterdam', country: 'nl', city: 'Amsterdam', city_code: 'nl-amsterdam', tier: 0,
		ipv6: false, hop_modes: [ 'standard' ], features: [ 'free' ], load: null,
		endpoints: [ { host: '192.0.2.20', port: 443, server_name: 'nl-ams-01.example-vpn.invalid' } ] }
];

// opts: { instance (uci of main), media (uci of a second instance),
// session (a recorded name or an answer), rpc, plugin (another plugin file) }.
export async function adguardPage(opts) {
	opts = opts || {};
	const burrow = { adguard1: { '.type': 'account', provider: 'adguard', label: 'AdGuard VPN' },
		main: Object.assign({ '.type': 'instance', account: 'adguard1', locations: [ 'de' ] }, opts.instance || {}) };
	if (opts.media)
		burrow.media = Object.assign({ '.type': 'instance', account: 'adguard1', locations: [ 'nl' ] }, opts.media);
	const instances = [ { instance: 'main', provider: 'adguard', account: 'adguard1', state: 'connected',
		configured: true, enabled: true, gateway: 'REUtRlJBLTAx', hop_mode: 'standard' } ];
	if (opts.media)
		instances.push({ instance: 'media', provider: 'adguard', account: 'adguard1', state: 'connected',
			configured: true, enabled: true });
	const session = (typeof opts.session === 'string') ? answer(opts.session) : (opts.session || answer('session_signed_in'));
	const L = loadView({
		uci: { burrow },
		plugins: { 'burrow.provider.adguard': opts.plugin || PLUGIN },
		rpc: Object.assign({
			providers: { providers: [ { id: 'adguard', name: 'AdGuard VPN', contract_version: 2, capabilities: CAPS, rpc: [] } ] },
			instances: { instances },
			session_state: session,
			locations: TREE,
			servers: { relays: SERVERS, available: true },
			account: { ok: false, error: 'not asked' }
		}, opts.rpc || {})
	});
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	const ctx = Object.create(L.spec);
	const page = ctx.render(await ctx.load());
	ctx._notices = [];
	ctx.notice = function (t, kind) { this._notices.push({ kind: kind || 'info', text: String(t) }); return {}; };
	await new Promise((r) => setTimeout(r, 0));
	return { L, ctx, page };
}
