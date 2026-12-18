// SPDX-License-Identifier: MIT
// The real page with the AirVPN plugin, for this package's tests: loaded
// the way LuCI loads it (rpcd providers, L.require of the plugin), with the
// capabilities the provider module declares and the answers its rpc methods
// give (providers/airvpn/files/.../airvpn/devices.uc), relayed as rpcd
// relays them: a result as it is, a refusal as { ok: false, error, code,
// retry_after }.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadView } from '../../../../luci-app-burrow/tests/luci-harness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
export const PLUGIN = join(here, '../../htdocs/luci-static/resources/burrow/provider/airvpn.js');

globalThis.window = globalThis.window || { navigator: { language: 'en' }, confirm: () => true };
globalThis.document = globalThis.document || { addEventListener() {} };

// The window's listeners, so a test can leave the page (pagehide) and come
// back to it (pageshow) the way a browser does.
const winListeners = {};
globalThis.window.addEventListener = (ev, fn) => { (winListeners[ev] = winListeners[ev] || []).push(fn); };
export function fireWindow(ev, extra) {
	(winListeners[ev] || []).forEach((fn) => fn(Object.assign({ type: ev }, extra || {})));
}

// The capabilities of providers/airvpn/files/.../airvpn.uc, as rpcd sends
// them (an option's pattern as its source text).
export const CAPS = {
	login: 'token',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ],
	ipv6: 'all',
	dns: [ { id: 'standard', from_registration: true },
		{ id: 'fixed', v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] } ],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	mtu: 1320,
	exclusive_devices: true,
	options: [
		{ name: 'device', scope: 'instance', type: 'string', pattern: '/^[A-Za-z0-9_-]{1,64}$/', default: '' },
		{ name: 'device_made', scope: 'instance', type: 'string', pattern: '/^[A-Za-z0-9_-]{1,64}$/', default: '' },
		{ name: 'entry', scope: 'instance', type: 'enum', values: [ '1', '3' ], default: '1' },
		{ name: 'port', scope: 'instance', type: 'enum', values: [ '1637', '47107', '51820' ], default: '1637' }
	]
};

export const RPC = [ 'devices_detail', 'create_device', 'rename_device', 'restore_device' ];

// A device as devices_detail answers it.
export function dev(id, name, more) {
	return Object.assign({ id, name, status: 'ready', name_unique: true, used_by: null,
		removing: false, restorable: false }, more || {});
}

// The account's devices: one each of the states the panel and the form
// tell apart.
export function devices() {
	return [
		dev('dev_main', 'Home router', { used_by: 'main' }),
		dev('dev_free', 'Spare'),
		dev('dev_media', 'Media box', { used_by: 'media' }),
		dev('dev_new', 'burrow-1a2b3c', { status: 'create' }),
		dev('dev_rm', 'burrow-removing-dev_rm', { removing: true, restorable: true }),
		dev('dev_gone', 'burrow-removing-dev_gone', { removing: true, restorable: false }),
		dev('dev_dup1', 'New device', { name_unique: false }),
		dev('dev_dup2', 'New device', { name_unique: false })
	];
}

function registration(id, account) {
	return id ? { present: true, provider: 'airvpn', account: account || 'airvpn1', id, expires_at: 0 }
		: { present: false, expires_at: 0 };
}

const SERVERS = [
	{ id: 'Achernar', name: 'Achernar', country: 'ch', city: 'Zurich', city_code: 'ch-zurich', tier: 0,
		ipv6: true, hop_modes: [ 'standard' ], features: [], load: 20,
		endpoints: [ { host: '192.0.2.10', port: 1637 } ] }
];

const TREE = { available: true, state: 'ready', provider: 'airvpn', stats: { servers: 1 },
	cached_at: new Date(Date.now() - 3600 * 1000).toISOString(),
	countries: [ { code: 'ch', name: 'Switzerland', ipv6_count: 1, server_count: 1,
		modes: { standard: { count: 1, load: 20 } },
		cities: [ { code: 'ch-zurich', name: 'Zurich', ipv6_count: 1, modes: { standard: { count: 1, load: 20 } } } ] } ] };

// The provider's own calls, by method, as a test scripts them: each a
// function (args, account) or an answer. Every call is recorded with the
// account it was sent for.
function relay(log, table, access) {
	return (account, method, args) => {
		log.push({ access, account, method, args });
		const own = table[method];
		if (own === undefined)
			return { ok: false, error: 'AirVPN has no method "' + method + '"', code: 'unsupported' };
		return (typeof own === 'function') ? own(args || {}, account) : own;
	};
}

// opts: { instance (uci of main), media (uci of media, which is always
// there), registered (device id of main's registration, null for none),
// devices (the list devices_detail answers), read / write (provider calls
// by method), rpc (core methods), session, account, plugin }.
export async function airvpnPage(opts) {
	opts = opts || {};
	const burrow = {
		airvpn1: { '.type': 'account', provider: 'airvpn', label: 'AirVPN' },
		main: Object.assign({ '.type': 'instance', account: 'airvpn1', enabled: '1', locations: [ 'ch' ],
			airvpn_device: 'dev_main' }, opts.instance || {}),
		media: Object.assign({ '.type': 'instance', account: 'airvpn1', enabled: '1', locations: [ 'ch' ],
			airvpn_device: 'dev_media' }, opts.media || {})
	};
	if (opts.second)
		burrow.airvpn2 = { '.type': 'account', provider: 'airvpn', label: 'AirVPN work' };
	const reg = Object.prototype.hasOwnProperty.call(opts, 'registered') ? opts.registered : 'dev_main';
	// The place the core's status gives a connected instance (the server
	// list's country and city of its server).
	const at = { country: 'ch', city: 'ch-zurich' };
	const instances = [
		{ instance: 'main', provider: 'airvpn', account: 'airvpn1', state: reg ? 'connected' : 'not_configured',
			configured: !!reg, enabled: true, gateway: reg ? 'Achernar' : null, hop_mode: 'standard',
			location: reg ? at : { country: null, city: null }, registration: registration(reg) },
		{ instance: 'media', provider: 'airvpn', account: 'airvpn1', state: 'connected', configured: true,
			enabled: true, gateway: 'Achernar', hop_mode: 'standard', location: at,
			registration: registration('dev_media') }
	];
	const calls = [];
	let list = opts.devices || devices();
	const read = Object.assign({
		devices_detail: () => ({ ok: true, devices: list.map((d) => Object.assign({}, d)) })
	}, opts.read || {});
	const write = Object.assign({}, opts.write || {});
	const L = loadView({
		uci: { burrow },
		plugins: { 'burrow.provider.airvpn': opts.plugin || PLUGIN },
		rpc: Object.assign({
			providers: { providers: [ { id: 'airvpn', name: 'AirVPN', contract_version: 2, capabilities: CAPS, rpc: RPC } ] },
			instances: () => ({ instances }),
			status: (name) => instances.find((x) => x.instance === name) || { error: 'no such instance' },
			session_state: opts.session || { logged_in: true, account: 'user123' },
			locations: TREE,
			servers: { relays: SERVERS, available: true },
			account: opts.account || { ok: false, error: 'not asked' },
			// The core's delete: the instance and its section go.
			delete_instance: (name) => {
				const i = instances.findIndex((x) => x.instance === name);
				if (i >= 0)
					instances.splice(i, 1);
				delete burrow[name];
				return { ok: true, deleted: name };
			},
			clear_credentials: { ok: true },
			apply_start: { started: true },
			apply_status: { state: 'done', result: { state: 'success', gateway: 'Achernar' } },
			provider_rpc: relay(calls, read, 'read'),
			provider_rpc_write: relay(calls, write, 'write'),
			remove_device: (account, id) => {
				calls.push({ access: 'core', account, method: 'remove_device', args: { id } });
				const own = (opts.rpc || {}).remove_device_answer;
				return own ? own(account, id) : { ok: true, removed: true, message: 'AirVPN removes the device shortly' };
			}
		}, opts.rpc || {})
	});
	L.globals.ui.createHandlerFn = (ctx, fn, ...args) => (ev) => ctx[fn](...args, ev);
	// ui.showModal() as LuCI's ui.js has it: the heading is
	// dom.create('h4', {}, title), so a title string is assigned to innerHTML.
	L.globals.ui.showModal = (title, children) => {
		const heading = L.globals.dom.create('h4', {}, title);
		L.modals.push({ title, children, heading, open: true });
		return children;
	};
	const ctx = Object.create(L.spec);
	const page = ctx.render(await ctx.load());
	ctx._notices = [];
	ctx.notice = function (t, kind) {
		this._notices.push({ kind: kind || 'info', text: Array.isArray(t) ? t.map(String).join('') : String(t) });
		return {};
	};
	await settle();
	return {
		L, ctx, page, calls, instances, burrow,
		setDevices(d) { list = d; },
		registerMain(id) {
			instances[0].registration = registration(id);
			instances[0].configured = !!id;
		}
	};
}

// Lets every promise the page has started run to its end (no timers).
export async function settle() {
	for (let i = 0; i < 20; i++)
		await new Promise((r) => setImmediate(r));
}

// The provider calls of one method.
export function callsOf(calls, method) {
	return calls.filter((c) => c.method === method);
}

// Fire an element's listeners for `ev`, the way a browser would.
export function fire(el, ev) {
	(el.listeners && el.listeners[ev] || []).forEach((fn) => fn({ preventDefault() {}, stopPropagation() {} }));
	if (ev === 'click' && el.attrs && typeof el.attrs.click === 'function')
		el.attrs.click({ preventDefault() {}, stopPropagation() {} });
}
