// SPDX-License-Identifier: MIT
// An offline provider for the core's own tests: everything the core asks of
// a provider, answered without an account or a scripted API, so apply,
// rotation, registration, status and rpcd can be driven through the real
// provider path on a machine with no network.
//
//   * no sign-in (login 'none'), keys made by the core (key_source 'core')
//   * three hop modes: 'standard' (one hop, IPv6), 'double' (a fixed-entry
//     server record, no IPv6) and 'multi' (the core selects the entry
//     server; the peer enters there and is forwarded on the exit's hop_port)
//   * register_key answers from a counter: addresses 10.64.<n>.2/32 and
//     fd64::<n>:2/128, resolver 10.64.<n>.1 (the 'assigned' DNS variant),
//     id 'dev-<instance>-<n>', expiring LIFETIME from the clock;
//     unregister_key counts the call
//   * fetch_servers reads `{ servers: [Server…] }` through ctx.http (tests
//     put the body in tests/stubs/curl's response file), in large mode
//   * the provider-scope store counts calls, so a test can see what ran
//
// It has no state of its own between calls: everything goes through ctx.

'use strict';

const LIFETIME = 30 * 86400;
const MODES = { standard: 'none', double: 'fixed', multi: 'select' };

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function count(ctx, what) {
	let n = ctx.secrets.get('calls') || {};
	n[what] = (n[what] || 0) + 1;
	ctx.secrets.set('calls', n);
}

function session_status(ctx) {
	return { logged_in: true };
}

function login(ctx, payload) {
	return { ok: true };
}

function logout(ctx) {
	ctx.secrets.delete('calls');
	return { ok: true };
}

function maintain(ctx, opts) {
	count(ctx, (type(opts) == 'object' && opts.force) ? 'maintain_forced' : 'maintain');
	return { ok: true };
}

function fetch_servers(ctx) {
	count(ctx, 'fetch_servers');
	// A provider that computes with a tool first (Proton's key derivation
	// does): a test that sets BURROW_LOCAL_EXEC_FIRST finds the job in it.
	if (getenv('BURROW_LOCAL_EXEC_FIRST'))
		ctx.exec([ 'openssl', 'dgst', '-sha512', '-binary' ], 'input');
	let res = ctx.http({ method: 'GET', url: 'https://servers.local.invalid/list', large: true });
	if (res.status == 0 || res.status >= 500)
		return fail('network', res.error || ('HTTP ' + res.status));
	if (res.status != 200)
		return fail('provider', 'HTTP ' + res.status);
	let doc = null;
	try {
		doc = json(res.body);
	} catch (e) {
		doc = null;
	}
	if (type(doc) != 'object' || type(doc.servers) != 'array')
		return fail('provider', 'unexpected server list');
	return { ok: true, servers: doc.servers };
}

function register_key(ctx, key, prev) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (type(key) != 'object' || type(key.public_key) != 'string')
		return fail('invalid_input', 'the core makes the key; its public half is required');
	count(ctx, prev ? 'renew' : 'register');
	let n = prev ? +(split(prev.id, '-')[2] || 0) : ((ctx.secrets.get('seq') || 0) + 1);
	if (!prev)
		ctx.secrets.set('seq', n);
	return { ok: true, registration: {
		public_key: key.public_key,
		addresses: [ sprintf('10.64.%d.2/32', n % 250), sprintf('fd64::%d:2/128', n) ],
		dns: { v4: [ sprintf('10.64.%d.1', n % 250) ] },
		id: sprintf('dev-%s-%d', ctx.instance, n),
		name: 'router ' + ctx.instance,
		expires_at: ctx.now() + LIFETIME
	} };
}

function unregister_key(ctx, registration) {
	count(ctx, 'unregister');
	return { ok: true };
}

function peer(ctx, server, hop_mode, entry) {
	if (!exists(MODES, hop_mode))
		return fail('invalid_input', 'unknown hop mode ' + hop_mode);
	if (type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return fail('invalid_input', 'this server does not serve hop mode ' + hop_mode);
	let ep = server.endpoints[0];
	if (MODES[hop_mode] == 'select') {
		if (type(entry) != 'object' || entry.id == server.id)
			return fail('invalid_input', 'hop mode ' + hop_mode + ' needs another server to enter through');
		if (!ep.hop_port)
			return fail('invalid_input', 'this server cannot be reached through another one');
		return { ok: true, peer: { endpoint_host: entry.endpoints[0].host, endpoint_port: ep.hop_port,
			public_key: ep.public_key, allowed_ips: [ '0.0.0.0/0', '::/0' ] } };
	}
	if (entry != null)
		return fail('invalid_input', 'hop mode ' + hop_mode + ' takes no entry server');
	return { ok: true, peer: { endpoint_host: ep.host, endpoint_port: ep.port,
		public_key: ep.public_key, allowed_ips: [ '0.0.0.0/0', '::/0' ], persistent_keepalive: 25 } };
}

return {
	contract_version: 2,
	id: 'local',
	name: 'Local test provider',
	capabilities: {
		login: 'none',
		hop_modes: [
			{ id: 'standard', entry: 'none', ipv6: true },
			{ id: 'double', entry: 'fixed', ipv6: false },
			{ id: 'multi', entry: 'select', ipv6: true }
		],
		ipv6: 'per_server',
		dns: [
			{ id: 'standard', v4: [ '10.64.0.1' ], v6: [ 'fd64::1' ] },
			{ id: 'filtered', v4: [ '10.64.0.3' ] },
			// Resolvers the registration assigns, one per device.
			{ id: 'assigned', from_registration: true }
		],
		device_limit: null,
		key_source: 'core',
		servers_need_login: false,
		features: [ 'p2p', 'streaming', 'free' ],
		options: []
	},
	session_status, login, logout, maintain, fetch_servers,
	register_key, unregister_key, peer
};
