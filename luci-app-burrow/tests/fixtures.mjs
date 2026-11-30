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
// The one account of it that the single-provider tests use.
export const AID = 'acme1';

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
// `session` is the session of its account in ctxWith().
export function record(over) {
	const p = Object.assign({
		id: PID, name: 'Acme VPN', caps: caps(), rpc: [], contract_version: 2,
		unavailable: false, problems: [], plugin: plugin(), pluginProblem: null,
		session: { logged_in: true, expires_at: Math.floor(Date.now() / 1000) + 86400 * 20 }
	}, over || {});
	return p;
}

// The view's record of one account, the shape the `accounts` method answers
// with its session added.
export function account(over) {
	return Object.assign({ id: AID, label: 'Acme VPN', provider: PID, provider_name: 'Acme VPN',
		available: true, held: false, instances: [], login: 'token', servers_scope: 'provider',
		session: { logged_in: true, expires_at: Math.floor(Date.now() / 1000) + 86400 * 20 } }, over || {});
}

// A view context with one installed provider, one account of it and the
// instance on that account. With `state.providers` (several), one account
// of each (`<id>1`, labelled with the provider's name), unless `state.accts`
// says which.
export function ctxWith(spec, state, rec) {
	const r = rec || record();
	const provs = (state && state.providers) || { [r.id]: r };
	const accts = {};
	for (const p of Object.values(provs))
		accts[p.id + '1'] = account({ id: p.id + '1', provider: p.id, label: p.name, provider_name: p.name,
			session: p.session });
	const ctx = makeCtx(spec, Object.assign({
		providers: provs,
		providerIds: Object.keys(provs),
		accts,
		accountIds: Object.keys(accts),
		formAccount: '',
		status: { provider: r.id, account: r.id + '1' },
		_serversReq: 0,
		refs: {}
	}, state || {}));
	if (state && state.accts && !state.accountIds)
		ctx.accountIds = Object.keys(state.accts);
	return ctx;
}

// The uci tree of one instance on the account, and that account.
export function uciWith(opts, name) {
	return { burrow: {
		[AID]: { '.type': 'account', provider: PID, label: 'Acme VPN' },
		[name || 'main']: Object.assign({ '.type': 'instance', account: AID }, opts || {})
	} };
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

// Nine accounts of eight made-up providers, the Providers tab's design case:
// signed in or not, used by instances or not, one waiting for a second
// factor, one with an expired session, one without a sign-in (files, like
// WireGuard), one with a long name, and two accounts of one provider. Each
// is a plain plugin: nothing in the page may know any of them. `fleetRpc()`
// answers the page's rpc calls per account.
export const FLEET = [
	{ aid: 'acme1', id: 'acme', label: 'Acme VPN', name: 'Acme VPN', session: 'in', users: [ 'main' ] },
	{ aid: 'acme2', id: 'acme', label: 'Family', name: 'Acme VPN', session: 'out', users: [ 'kids' ] },
	{ aid: 'boreal1', id: 'boreal', label: 'Boreal', name: 'Boreal', session: 'in', users: [] },
	{ aid: 'cirrus1', id: 'cirrus', label: 'Cirrus Secure Networks International', name: 'Cirrus Secure Networks International', session: 'out', users: [] },
	{ aid: 'delta1', id: 'delta', label: 'Delta', name: 'Delta', session: 'code', users: [ 'media' ] },
	{ aid: 'ember1', id: 'ember', label: 'Ember', name: 'Ember', session: 'out', users: [ 'travel' ] },
	{ aid: 'fjord1', id: 'fjord', label: 'Fjord files', name: 'Fjord files', session: 'none', users: [ 'office' ] },
	{ aid: 'gale1', id: 'gale', label: 'Gale', name: 'Gale', session: 'expired', users: [] },
	{ aid: 'hollow1', id: 'hollow', label: 'Hollow', name: 'Hollow', session: 'out', users: [] }
];

// The providers of the fleet, each once.
export const FLEET_PROVIDERS = FLEET.filter((f, i) => FLEET.findIndex((g) => g.id === f.id) === i);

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
	for (const f of FLEET_PROVIDERS) {
		const over = { id: f.id, label: f.name };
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

// The rpc answers of a page with the fleet added.
export function fleetRpc(over) {
	const sessions = {};
	const instances = [];
	for (const f of FLEET) {
		sessions[f.aid] = fleetSession(f.session);
		for (const name of f.users)
			instances.push({ instance: name, provider: f.id, account: f.aid, account_label: f.label,
				state: f.session === 'in' || f.session === 'none' ? 'connected' : 'disconnected',
				configured: true, enabled: true });
	}
	return Object.assign({
		providers: { providers: FLEET_PROVIDERS.map((f) => ({ id: f.id, name: f.name, contract_version: 2,
			capabilities: caps(f.session === 'none' ? { login: 'none', servers_need_login: false } : {}), rpc: [] })) },
		accounts: { accounts: FLEET.map((f) => ({ id: f.aid, label: f.label, provider: f.id, provider_name: f.name,
			available: true, held: false, instances: f.users.slice(), login: f.session === 'none' ? 'none' : 'token' })) },
		instances: { instances },
		status: Object.assign({ provider: 'acme', account: 'acme1' }, instances[0]),
		session_state: (aid) => sessions[aid] || { logged_in: false, action: 'login' },
		locations: tree([ row('nl', 'NL', { standard: { count: 3, load: 40 } }, 1) ]),
		servers: { relays: [], available: true },
		account: (aid) => (aid === 'acme1' ? { ok: true, account: { plan: 'Acme Plus', devices_max: 10 } }
			: { ok: false, error: 'no' })
	}, over || {});
}

// The uci tree of the fleet's accounts and instances.
export function fleetUci() {
	const burrow = {};
	for (const f of FLEET) {
		burrow[f.aid] = { '.type': 'account', provider: f.id, label: f.label };
		for (const name of f.users)
			burrow[name] = { '.type': 'instance', account: f.aid, locations: [ 'nl' ] };
	}
	return { burrow };
}

// A view context with several installed providers, one account of each.
export function ctxMulti(spec, recs, state) {
	const providers = {};
	for (const r of recs)
		providers[r.id] = r;
	return ctxWith(spec, Object.assign({ providers }, state || {}), recs[0]);
}

// The uci account sections of providers `ids`, one each (`<id>1`).
export function uciAccounts(ids) {
	const out = {};
	for (const id of ids)
		out[id + '1'] = { '.type': 'account', provider: id, label: id === PID ? 'Acme VPN' : id[0].toUpperCase() + id.slice(1) };
	return out;
}
