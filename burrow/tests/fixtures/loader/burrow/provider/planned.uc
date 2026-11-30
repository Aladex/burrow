// SPDX-License-Identifier: MIT
// An offline provider whose plans differ (capabilities.tiered): one list for
// all its accounts, each server with the plan tier it needs, and each
// account's tier read from account_info. For the accounts tests; nothing
// reaches the network.
//
//   login { token }     → signed in on the plan the token names:
//                         free 0, basic 1, plus 2; 'odd' answers the tier as
//                         text, 'huge' as 150, 'none' without one
//   account_info        → { account: { tier } } as signed in; not_logged_in
//                         without a session, network while rpc.outage is on
//   fetch_servers       → NL#1 (tier 0), NL#9 (2, alias 'nl-fast'), SE#0 (0),
//                         SE#1 (1), DE#1 (2), and XX#1 without a tier (no
//                         use to any plan); the account it ran in counts the
//                         call in its own store
//   hop modes           → 'standard', and 'multi', entered through another
//                         server the core picks
//   rpc.outage (write)  → { on } turns account_info's network failure on/off

'use strict';

const LIFETIME = 30 * 86400;
const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
const PLANS = { free: 0, basic: 1, plus: 2, odd: '2', huge: 150 };

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function count(ctx, what) {
	let n = ctx.secrets.get('calls') || {};
	n[what] = (n[what] || 0) + 1;
	ctx.secrets.set('calls', n);
	return n[what];
}

function session(ctx) {
	let s = ctx.secrets.get('session');
	return (type(s) == 'object') ? s : null;
}

function session_status(ctx) {
	let s = session(ctx);
	if (!s)
		return { logged_in: false, action: 'login' };
	return { logged_in: true, expires_at: s.expires_at, account: s.user };
}

function login(ctx, payload) {
	if (type(payload) != 'object' || type(payload.token) != 'string')
		return fail('invalid_input', 'a token is required');
	if (payload.token != 'none' && !exists(PLANS, payload.token))
		return fail('bad_credentials', 'token refused');
	ctx.secrets.set('session', { user: payload.token + '-user', plan: payload.token,
		expires_at: ctx.now() + LIFETIME });
	return { ok: true };
}

function logout(ctx) {
	ctx.secrets.delete('session');
	return { ok: true };
}

function account_info(ctx) {
	let s = session(ctx);
	if (!s)
		return fail('not_logged_in', 'not logged in');
	if (ctx.secrets.get('outage'))
		return fail('network', 'the account service did not answer');
	let acct = { plan: s.plan };
	if (exists(PLANS, s.plan))
		acct.tier = PLANS[s.plan];
	return { ok: true, account: acct };
}

function server(id, country, city, tier, n) {
	let s = { id: id, name: id, country: country, city: city, city_code: country + '-' + lc(city),
		load: 10 + n, score: 1.0 + n, hop_modes: [ 'standard', 'multi' ], ipv6: false, features: [],
		endpoints: [ { host: sprintf('192.0.2.%d', 10 + n), port: 51820, hop_port: 51821, public_key: KEY } ] };
	if (tier != null)
		s.tier = tier;
	return s;
}

function fetch_servers(ctx) {
	if (!session(ctx))
		return fail('not_logged_in', 'not logged in');
	count(ctx, 'fetch_servers');
	let fast = server('NL#9', 'nl', 'Amsterdam', 2, 2);
	fast.aliases = [ 'nl-fast' ];
	return { ok: true, servers: [
		server('NL#1', 'nl', 'Amsterdam', 0, 1),
		fast,
		server('SE#0', 'se', 'Stockholm', 0, 3),
		server('SE#1', 'se', 'Stockholm', 1, 4),
		server('DE#1', 'de', 'Berlin', 2, 5),
		server('XX#1', 'fr', 'Paris', null, 6)
	] };
}

function register_key(ctx, key, prev) {
	if (!session(ctx))
		return fail('not_logged_in', 'not logged in');
	if (type(key) != 'object' || type(key.public_key) != 'string')
		return fail('invalid_input', 'the core makes the key; its public half is required');
	let n = count(ctx, prev ? 'renew' : 'register');
	return { ok: true, registration: { public_key: key.public_key, addresses: [ sprintf('10.66.%d.2/32', n) ],
		id: sprintf('dev-%d', n), expires_at: ctx.now() + LIFETIME } };
}

function unregister_key(ctx, registration) {
	count(ctx, 'unregister');
	return { ok: true };
}

function peer(ctx, server, hop_mode, entry) {
	if ((hop_mode != 'standard' && hop_mode != 'multi') || type(server) != 'object')
		return fail('invalid_input', 'this server does not serve hop mode ' + hop_mode);
	let ep = server.endpoints[0];
	if (hop_mode == 'multi') {
		if (type(entry) != 'object' || entry.id == server.id)
			return fail('invalid_input', 'hop mode multi needs another server to enter through');
		return { ok: true, peer: { endpoint_host: entry.endpoints[0].host, endpoint_port: ep.hop_port,
			public_key: ep.public_key, allowed_ips: [ '0.0.0.0/0' ] } };
	}
	return { ok: true, peer: { endpoint_host: ep.host, endpoint_port: ep.port,
		public_key: ep.public_key, allowed_ips: [ '0.0.0.0/0' ] } };
}

return {
	contract_version: 2,
	id: 'planned',
	name: 'Plan test provider',
	capabilities: {
		login: 'token',
		hop_modes: [ { id: 'standard', entry: 'none', ipv6: false }, { id: 'multi', entry: 'select', ipv6: false } ],
		ipv6: 'none',
		dns: [],
		device_limit: null,
		key_source: 'core',
		servers_need_login: true,
		tiered: true,
		features: [],
		options: []
	},
	session_status, login, logout, account_info, fetch_servers, register_key, unregister_key, peer,
	rpc: {
		outage: { access: 'write', call: function(ctx, args) {
			if (type(args) == 'object' && args.on === true)
				ctx.secrets.set('outage', true);
			else
				ctx.secrets.delete('outage');
			return { ok: true };
		} }
	}
};
