// SPDX-License-Identifier: MIT
// The NordVPN provider for burrow (unofficial; NordVPN is a trademark of Nord
// Security). It translates between the provider contract
// (docs/provider-contract.md) and NordVPN's API; everything else — UCI, the
// interface, routing, selection, storage — is the core's.
//
// Sign-in is the access token from the NordVPN dashboard (64 hex
// characters). It is checked against the credentials call and kept in the
// provider's root-only secret store: it is the session, so new instances and
// key refreshes work without asking for it again. Nord's tokens do not
// expire on a schedule; one the API stops accepting is forgotten and the
// user is asked again.
//
// The key is assigned: the credentials call answers the account's NordLynx
// private key, the same for every device and server, with the fixed tunnel
// address 10.5.0.2/16. So registering an instance is fetching that key, and a
// renewal fetches it again; there is nothing to unregister.
//
// Three hop modes, each a separate fleet (a server serves exactly one):
//   single    one server
//   multihop  Double VPN: the server record is both hops (entry: fixed),
//             entering in Server.entry_country
//   onion     Onion over VPN: the exit leads into Tor
// No IPv6 in any of them: Nord tunnels carry IPv4 only. The peer still routes
// ::/0 into the tunnel, so IPv6 cannot leak around it.

'use strict';

const API = require('burrow.provider.nord.api');
const SERVERS = require('burrow.provider.nord.servers');

const fail = API.fail;

// The address every NordLynx client gets.
const ADDRESS = '10.5.0.2/16';
const KEEPALIVE = 25;
// A pagination guard: Nord's whole WireGuard fleet is a few dozen pages.
const MAX_PAGES = 200;
const TOKEN_RE = /^[0-9a-fA-F]{64}$/;

const HOP_MODES = [
	{ id: 'single', entry: 'none', ipv6: false },
	{ id: 'multihop', entry: 'fixed', ipv6: false },
	{ id: 'onion', entry: 'none', ipv6: false }
];

const capabilities = {
	login: 'token',
	hop_modes: HOP_MODES,
	ipv6: 'none',
	dns: [
		{ id: 'standard', v4: [ '103.86.96.100', '103.86.99.100' ] },
		// Threat Protection: the same resolvers, blocking ads and malware.
		{ id: 'threat', v4: [ '103.86.96.96', '103.86.99.99' ] }
	],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	options: []
};

function stored_token(ctx) {
	let t = ctx.secrets.get('token');
	return (API.plain(t) && match(t, TOKEN_RE)) ? t : null;
}

// Local only: a stored token is the session.
function session_status(ctx) {
	return stored_token(ctx) ? { logged_in: true } : { logged_in: false, action: 'login' };
}

function login(ctx, payload) {
	let token = (type(payload) == 'object' && type(payload.token) == 'string') ? trim(payload.token) : '';
	if (!API.plain(token) || !match(token, TOKEN_RE))
		return fail('bad_credentials', 'a NordVPN access token is 64 hexadecimal characters');
	let r = API.credentials(ctx, token, 'bad_credentials');
	if (!r.ok)
		return r;
	if (!ctx.secrets.set('token', token))
		return fail('provider', 'the access token was accepted but could not be stored');
	return { ok: true };
}

// Nothing to revoke on the service: the token is the dashboard's, and it
// stays valid until the user revokes it there. The sign-out is the delete:
// a token the store keeps (its file cannot be read or written, or it is
// locked) is a session that is not over, and saying so is better than a
// sign-out session_status() contradicts.
function logout(ctx) {
	if (!ctx.secrets.delete('token'))
		return fail('provider', 'the access token could not be deleted from the secret store; it is still stored, so the session is not over');
	return { ok: true };
}

function fetch_servers(ctx) {
	let servers = [], names = {}, seen = 0;
	for (let page = 0; page < MAX_PAGES; page++) {
		let r = API.servers_page(ctx, page * API.PAGE_SIZE);
		if (!r.ok)
			return r;
		let n = length(r.servers);
		for (let raw in r.servers) {
			seen++;
			SERVERS.note_country(names, raw);
			let s = SERVERS.normalize(raw);
			if (s)
				push(servers, s);
		}
		r = null;
		ctx.progress({ stage: 'download', pages: page + 1, loaded: seen, servers: length(servers) });
		if (n < API.PAGE_SIZE)
			return { ok: true, servers: SERVERS.resolve_entries(servers, names) };
	}
	return fail('provider', 'the NordVPN server list did not end within ' + MAX_PAGES + ' pages');
}

// The account's NordLynx key. With `prev` it is a renewal: the key is
// fetched again (the same, unless the account's key was reset).
function register_key(ctx, key, prev) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (key != null)
		return fail('invalid_input', 'NordVPN assigns the key itself; none is taken from the core');
	let token = stored_token(ctx);
	if (!token)
		return fail('not_logged_in', 'sign in to NordVPN first');
	let r = API.credentials(ctx, token, 'session_expired');
	if (!r.ok) {
		// A token the API no longer accepts is no session any more. When the
		// store keeps it all the same, the expiry stands and the message says
		// what is left behind: session_status() goes on saying signed in.
		if (r.error.code == 'session_expired' && !ctx.secrets.delete('token')) {
			ctx.log('the refused token could not be deleted from the secret store; it is still stored');
			r.error.message += '; the stored token could not be deleted, so the session still shows as signed in';
		}
		return r;
	}
	return { ok: true, registration: { private_key: r.private_key, addresses: [ ADDRESS ] } };
}

// The key belongs to the account, not to the device: nothing to give back.
function unregister_key(ctx, registration) {
	return { ok: true };
}

// Offline: the server's own address, port and key.
function peer(ctx, server, hop_mode, entry) {
	let mode = null;
	for (let m in HOP_MODES)
		if (m.id == hop_mode)
			mode = m;
	if (!mode)
		return fail('invalid_input', sprintf('hop mode %J is not a NordVPN hop mode', hop_mode));
	if (entry != null)
		return fail('invalid_input', 'NordVPN hop modes take no entry server');
	if (type(server) != 'object' || type(server.hop_modes) != 'array' || index(server.hop_modes, hop_mode) < 0)
		return fail('invalid_input', sprintf('this server does not carry hop mode "%s"', hop_mode));
	let e = (type(server.endpoints) == 'array') ? server.endpoints[0] : null;
	if (type(e) != 'object' || e.host == null || e.public_key == null)
		return fail('invalid_input', 'the server record has no endpoint');
	return { ok: true, peer: {
		endpoint_host: e.host,
		endpoint_port: e.port || SERVERS.PORT,
		public_key: e.public_key,
		allowed_ips: [ '0.0.0.0/0', '::/0' ],
		persistent_keepalive: KEEPALIVE
	} };
}

return {
	contract_version: 2,
	id: 'nord',
	name: 'NordVPN',
	capabilities: capabilities,
	session_status, login, logout, fetch_servers, register_key, unregister_key, peer
};
