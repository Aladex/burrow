// SPDX-License-Identifier: MIT
// A made-up provider for the view's own tests, so they exercise the page
// against capabilities rather than against any real service. It declares
// three hop modes (one with IPv6, a fixed-entry one and a plain one without),
// per-server IPv6, two features, one resolver and an option; its plugin has a
// two-step sign-in (a token, then a code when the service asks for one).
//
// The provider's own package tests run the real plugin through the same
// harness (providers/<id>/tests/luci).

import { El, makeCtx } from './luci-harness.mjs';

export const PID = 'acme';

export function caps(over) {
	return Object.assign({
		login: 'token',
		hop_modes: [
			{ id: 'standard', entry: 'none', ipv6: true },
			{ id: 'double', entry: 'fixed', ipv6: false },
			{ id: 'onion', entry: 'none', ipv6: false }
		],
		ipv6: 'per_server',
		dns: [ { id: 'plain', v4: [ '10.9.0.1' ], v6: [ 'fd00::1' ] } ],
		device_limit: null,
		key_source: 'provider',
		servers_need_login: true,
		features: [ 'p2p', 'free' ],
		options: [ { name: 'region', scope: 'account', type: 'string', default: '',
			pattern: '/^[a-z]+$/' } ]
	}, over || {});
}

// The plugin: labels, and a sign-in whose steps are a token and, when the
// service answers `next: { step: 'code' }`, a code. Every relayed payload is
// recorded on the instance for the tests to read.
export function plugin(over) {
	const spec = {
		contract_version: 2,
		id: PID,
		label: 'Acme VPN',
		hopModes: {
			standard: { label: 'Standard' },
			double: { label: 'Double', description: 'Through two countries.' },
			onion: { label: 'Onion', description: 'Through the onion network.', statusNote: 'Onion routing is on.' }
		},
		features: { p2p: { label: 'P2P', badge: 'P2P' }, free: { label: 'Free', badge: 'free' } },
		dns: { plain: 'Acme resolver' },
		renderLogin(api) {
			this.payloads = this.payloads || [];
			this.rendered = (this.rendered || 0) + 1;
			if (api.step === 'code' || api.step === 'second_factor') {
				this.codeEl = El('input', { type: 'text', 'data-step': 'code' });
				return El('div', { class: 'acme-code' }, [ 'Code', this.codeEl ]);
			}
			this.tokenEl = El('input', { type: 'text', 'data-step': 'token' });
			return El('div', { class: 'acme-token' }, [ 'Token', this.tokenEl ]);
		},
		submitLogin(api) {
			this.payloads = this.payloads || [];
			const code = api.step === 'code' || api.step === 'second_factor';
			const el = code ? this.codeEl : this.tokenEl;
			const v = (el && el.value) || '';
			if (!v)
				return Promise.resolve({ error: 'Enter it first.', local: true });
			const payload = code ? { step: 'code', code: v } : { token: v };
			this.payloads.push(payload);
			return api.login(payload).then((res) => {
				if (res.ok === true)
					return { ok: true };
				if (res.next)
					return { next: res.next };
				return { error: res.error || 'no response', retry_after: res.retry_after };
			});
		}
	};
	return Object.assign(Object.create(spec), over || {});
}

// The view's record of one installed provider, the shape load() builds.
export function record(over) {
	const p = Object.assign({
		id: PID, name: 'Acme VPN', caps: caps(), rpc: [], contract_version: 2,
		unavailable: false, problems: [], plugin: plugin(), pluginProblem: null,
		session: { logged_in: true, expires_at: Math.floor(Date.now() / 1000) + 86400 * 20 }
	}, over || {});
	return p;
}

// A view context with one installed provider and the instance on it.
export function ctxWith(spec, state, rec) {
	const r = rec || record();
	const ctx = makeCtx(spec, Object.assign({
		providers: { [r.id]: r },
		providerIds: [ r.id ],
		formProvider: '',
		status: { provider: r.id },
		_serversReq: 0,
		refs: {}
	}, state || {}));
	return ctx;
}

// The uci tree of one instance on the provider.
export function uciWith(opts, name) {
	return { burrow: { [name || 'main']: Object.assign({ '.type': 'instance', provider: PID }, opts || {}) } };
}

// A locations tree in the backend's shape (burrow.cache locations_tree):
// per-mode counts and average loads, the IPv6 count per row.
export function tree(countries) {
	return { available: true, state: 'ready', provider: PID, stats: { gateways: 10 },
		cached_at: new Date(Date.now() - 3600 * 1000).toISOString(), countries };
}

export function row(code, name, modes, ipv6, cities) {
	return { code, name, modes, ipv6_count: ipv6 || 0, gateway_count: 0, cities: cities || [] };
}

// Eight made-up providers, the Providers tab's design case: signed in or
// not, used by instances or not, one waiting for a second factor, one with
// an expired session, one without a sign-in (files, like WireGuard) and one
// with a long name. Each is a plain plugin: nothing in the page may know any
// of them. `fleet()` answers the page's rpc calls per provider.
export const FLEET = [
	{ id: 'acme', label: 'Acme VPN', session: 'in', users: [ 'main' ] },
	{ id: 'boreal', label: 'Boreal', session: 'in', users: [] },
	{ id: 'cirrus', label: 'Cirrus Secure Networks International', session: 'out', users: [] },
	{ id: 'delta', label: 'Delta', session: 'code', users: [ 'media' ] },
	{ id: 'ember', label: 'Ember', session: 'out', users: [ 'travel', 'kids' ] },
	{ id: 'fjord', label: 'Fjord files', session: 'none', users: [ 'office' ] },
	{ id: 'gale', label: 'Gale', session: 'expired', users: [] },
	{ id: 'hollow', label: 'Hollow', session: 'out', users: [] }
];

export function fleetSession(kind) {
	const now = Math.floor(Date.now() / 1000);
	if (kind === 'in')
		return { logged_in: true, expires_at: now + 86400 * 24 };
	if (kind === 'code')
		return { logged_in: false, action: 'second_factor' };
	if (kind === 'expired')
		return { logged_in: false, action: 'login', expires_at: now - 86400 };
	if (kind === 'none')
		return { logged_in: false };
	return { logged_in: false, action: 'login' };
}

// The plugins of the fleet. The one without a sign-in has a settings block
// with an import field, a summary and an Import action, as WireGuard does.
export function fleetPlugins(make) {
	const out = {};
	for (const f of FLEET) {
		const over = { id: f.id, label: f.label };
		if (f.session === 'none') {
			over.summary = () => '2 files imported';
			over.renderSettings = function () {
				this.fileEl = (make || El)('input', { type: 'file', class: 'fjord-file' });
				return { node: (make || El)('div', { class: 'fjord-settings' }, [ 'Import a file', this.fileEl ]) };
			};
			over.rowAction = function (api) {
				return { label: 'Import', handler: () => { api.openDetails(); this.fileEl.focus(); } };
			};
		}
		if (f.id === 'acme')
			over.signOutNote = 'Signing out leaves the devices on the account.';
		out['burrow.provider.' + f.id] = plugin(over);
	}
	return out;
}

// The rpc answers of a page with the fleet installed.
export function fleetRpc(over) {
	const sessions = {};
	const instances = [];
	for (const f of FLEET) {
		sessions[f.id] = fleetSession(f.session);
		for (const name of f.users)
			instances.push({ instance: name, provider: f.id, state: f.session === 'in' || f.session === 'none'
				? 'connected' : 'disconnected', configured: true, enabled: true });
	}
	return Object.assign({
		providers: { providers: FLEET.map((f) => ({ id: f.id, name: f.label, contract_version: 2,
			capabilities: caps(f.session === 'none' ? { login: 'none', servers_need_login: false } : {}), rpc: [] })) },
		instances: { instances },
		status: Object.assign({ provider: 'acme' }, instances[0]),
		session_state: (pid) => sessions[pid] || { logged_in: false, action: 'login' },
		locations: tree([ row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: (pid) => (pid === 'acme' ? { ok: true, account: { plan: 'Acme Plus', devices_max: 10 } }
			: { ok: false, error: 'no' })
	}, over || {});
}

// The uci tree of the fleet's instances.
export function fleetUci() {
	const burrow = {};
	for (const f of FLEET)
		for (const name of f.users)
			burrow[name] = { '.type': 'instance', provider: f.id, locations: [ 'nl' ] };
	return { burrow };
}
