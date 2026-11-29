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
		options: [ { name: 'region', scope: 'globals', type: 'string', default: '',
			pattern: '/^[a-z]+$/' } ]
	}, over || {});
}

// The plugin: labels, and a sign-in whose steps are a token and, when the
// service answers `next: { step: 'code' }`, a code. Every relayed payload is
// recorded on the instance for the tests to read.
export function plugin(over) {
	const spec = {
		contract_version: 1,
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
		id: PID, name: 'Acme VPN', caps: caps(), rpc: [], contract_version: 1,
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
