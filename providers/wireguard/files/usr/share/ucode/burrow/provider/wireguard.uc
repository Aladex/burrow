// SPDX-License-Identifier: MIT
// The generic WireGuard provider for burrow: it turns standard WireGuard
// configuration files (the `.conf` any VPN service or self-hosted server
// hands out) into a server list, so the core's routing, kill switch,
// rotation, watchdog and handshake check work for any WireGuard endpoint.
//
// There is no service behind it and no sign-in. The user imports files
// through this provider's rpc methods (the LuCI plugin calls them with the
// file's text):
//
//   import  (write)  { name, country, city?, text }: read, checked and stored
//   remove  (write)  { name }: forgets one imported configuration
//   list    (read)   what is imported, without any key
//
// Where they live: the provider's root-only secret store (ctx.secrets, the
// provider scope of /etc/burrow/wireguard.json), never UCI — a file carries
// a private key and possibly preshared keys. The import and the server list
// run in account-wide contexts, which have no instance scope. Sign-out (the
// contract's logout) forgets every import, since logout empties the account
// scope.
//
// One identity per account. The core keeps a server list of each WireGuard
// account's own (capabilities.servers_scope 'account') and selects from it by
// hop mode, location, pins and IPv6 only, so a server imported with another
// key would be chosen for an instance and fail. Every file imported into one
// account must therefore carry the same [Interface] PrivateKey, Address and
// DNS: that identity is the registration of every instance of the account
// (key_source 'provider'), and rotation spans the peers of all its imported
// files. A second identity is a second WireGuard account.
//
// Changing the identity. The core keeps an instance's registration as long
// as the interface holds its key; it asks the provider again only for a
// renewal. So a new identity is refused while any file of the current one is
// imported, and also while any instance still holds a registration of it:
// the provider records which instances it gave the identity to
// (register_key) and forgets one when the core gives its registration back
// (unregister_key, on deleting or resetting the instance). The identity stays
// in the store after its last file is removed, until no instance uses it. A
// sign-out has to empty the provider scope, that record included; for that
// case every registration asks to be renewed after a day, and a renewal
// returns the identity that is imported then — a changed key, addresses and
// resolvers the core puts on the interface.
//
// The record can outlive what it records: an instance deleted while the
// provider could not be loaded, or reset while the record was busy, never
// gives its registration back. So the guard is the default, not a dead end:
// an import with `replace_identity: true` forgets every such record and
// takes the new identity. The instances that still hold the old one get the
// new one at their next renewal (within a day), or at once when reset or
// deleted and set up again. Files of the old identity still have to be
// removed first: two identities are never imported side by side.
//
// Servers: one per [Peer], `<name>.<n>`. The exit country comes from the
// import form, since a file does not say it; without a city the
// configuration's name stands in, so each file is a location of its own.
// IPv6 is per server: a peer whose AllowedIPs take all of IPv6, on an
// identity with an IPv6 address. The peer always routes both families
// (0.0.0.0/0 and ::/0), whatever the file's AllowedIPs say: burrow decides
// what goes into the tunnel, and ::/0 keeps IPv6 from leaking around it.
// A peer's PresharedKey stays in the secret store; peer() reads it there,
// offline.

'use strict';

const CONF = require('burrow.provider.wireguard.conf');
const math = require('math');

const KEY = 'imports';
// How long a registration runs before the daemon renews it: the backstop
// that carries an identity change to instances the record lost track of.
const RECHECK = 86400;
const MAX_CONFIGS = 32;
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,23}$/;
const COUNTRY_RE = /^[a-z]{2}$/;
const MODE = 'standard';
const ALL_V4 = '0.0.0.0/0';
const ALL_V6 = '::/0';

const capabilities = {
	login: 'none',
	hop_modes: [ { id: MODE, entry: 'none', ipv6: true } ],
	ipv6: 'per_server',
	dns: [ { id: 'config', from_registration: true } ],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	// The list is the account's imports, bound to its identity.
	servers_scope: 'account',
	features: [],
	options: []
};

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function one_line(v, max) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0 && length(v) <= max;
}

// What is imported: { identity, configs, issued }. `issued` maps each
// instance the identity was handed to onto that identity's id. A store that
// holds nothing (or nothing of this shape) is no import at all.
function load(ctx) {
	let st = ctx.secrets.get(KEY);
	if (type(st) != 'object' || type(st.identity) != 'object')
		return { identity: null, configs: [], issued: {} };
	if (type(st.configs) != 'array')
		st.configs = [];
	if (type(st.issued) != 'object')
		st.issued = {};
	return st;
}

// Writes the store back, or deletes it once it holds nothing worth keeping:
// no file imported and no instance holding the identity.
function save(ctx, st) {
	if (!length(st.configs) && !length(keys(st.issued)))
		return (ctx.secrets.get(KEY) == null) || ctx.secrets.delete(KEY);
	return ctx.secrets.set(KEY, st);
}

function slug(v) {
	let s = replace(lc(v || ''), /[^a-z0-9]+/g, '-');
	s = replace(s, /^-+/, '');
	return replace(s, /-+$/, '');
}

// Whether a peer's AllowedIPs take all of IPv6: ::/0, or its two halves.
function routes_all_v6(allowed) {
	return index(allowed, ALL_V6) >= 0 || (index(allowed, '::/1') >= 0 && index(allowed, '8000::/1') >= 0);
}

function has_v6(identity) {
	return length(filter(identity.addresses, (a) => index(a, ':') >= 0)) > 0;
}

function server_id(cfg, i) {
	return cfg.name + '.' + (i + 1);
}

function servers_of(st) {
	let out = [];
	for (let cfg in st.configs) {
		let n = length(cfg.peers);
		let place = slug(cfg.city) || slug(cfg.name);
		for (let i, p in cfg.peers)
			push(out, {
				id: server_id(cfg, i),
				name: (n > 1) ? sprintf('%s #%d', cfg.name, i + 1) : cfg.name,
				country: cfg.country,
				city: (cfg.city != null && cfg.city != '') ? cfg.city : cfg.name,
				city_code: cfg.country + '-' + place,
				load: null,
				hop_modes: [ MODE ],
				ipv6: has_v6(st.identity) && routes_all_v6(p.allowed_ips),
				endpoints: [ { host: p.host, port: p.port, public_key: p.public_key } ]
			});
	}
	return out;
}

// The imported peer a server stands for, or null when it is no longer
// imported (a list refreshed before a removal still names it).
function stored_peer(st, server) {
	for (let cfg in st.configs)
		for (let i, p in cfg.peers)
			if (server_id(cfg, i) == server.id)
				return p;
	return null;
}

function same_addresses(a, b) {
	return sprintf('%J', sort([ ...a ])) == sprintf('%J', sort([ ...b ]));
}

// Whether a file's [Interface] is the stored identity: key, addresses and
// resolvers.
function same_identity(identity, iface) {
	return iface.private_key == identity.private_key && same_addresses(iface.addresses, identity.addresses) &&
		sprintf('%J', iface.dns) == sprintf('%J', identity.dns);
}

// ── session: there is none ───────────────────────────────────────────────

function session_status(ctx) {
	return { logged_in: true };
}

function login(ctx, payload) {
	return { ok: true };
}

// Sign-out forgets every imported configuration: the contract leaves the
// provider scope empty after a logout.
function logout(ctx) {
	// Under the imports lock, like every other change to them: a removal
	// running meanwhile would otherwise write its remainder back after this.
	return ctx.lock(KEY, 30, function() {
		if (ctx.secrets.get(KEY) != null && !ctx.secrets.delete(KEY))
			return fail('provider', 'the imported configurations could not be removed from the secret store');
		return { ok: true };
	});
}

// ── servers ──────────────────────────────────────────────────────────────

// The imported peers, from the secret store; no network.
function fetch_servers(ctx) {
	return { ok: true, servers: servers_of(load(ctx)) };
}

// ── keys ─────────────────────────────────────────────────────────────────

// The imported identity. A renewal returns it again.
function register_key(ctx, key, prev) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	if (key != null)
		return fail('invalid_input', 'the key comes from the imported configuration; none is taken from the core');
	return ctx.lock(KEY, 30, function() {
		let st = load(ctx);
		if (!st.identity)
			return fail('provider', 'no WireGuard configuration is imported yet; import one first');
		// Recorded so the identity cannot be swapped under this instance; a
		// record that cannot be written only loses that protection (the
		// renewal below still carries a change), so it does not fail the key.
		if (st.issued[ctx.instance] != st.identity.id) {
			st.issued[ctx.instance] = st.identity.id;
			if (!save(ctx, st))
				ctx.log('could not record that ' + ctx.instance + ' uses the imported identity');
		}
		let reg = { private_key: st.identity.private_key, addresses: st.identity.addresses,
			refresh_at: ctx.now() + RECHECK };
		if (st.identity.dns)
			reg.dns = st.identity.dns;
		return { ok: true, registration: reg };
	});
}

// The key belongs to the imported file: nothing to give back at a service.
// The instance no longer holds the identity, which may let another one be
// imported.
function unregister_key(ctx, registration) {
	if (ctx.instance == null)
		return fail('invalid_input', 'unregister_key() needs an instance context');
	return ctx.lock(KEY, 30, function() {
		let st = load(ctx);
		if (!st.identity || !exists(st.issued, ctx.instance))
			return { ok: true };
		delete st.issued[ctx.instance];
		if (!save(ctx, st))
			return fail('provider', 'the secret store could not be written; the identity is still recorded as in use');
		return { ok: true };
	});
}

// ── peer ─────────────────────────────────────────────────────────────────

function peer(ctx, server, hop_mode, entry) {
	if (hop_mode != MODE)
		return fail('invalid_input', sprintf('hop mode %J is not this provider\'s', hop_mode));
	if (entry != null)
		return fail('invalid_input', 'this provider takes no entry server');
	if (type(server) != 'object' || type(server.hop_modes) != 'array' || index(server.hop_modes, hop_mode) < 0)
		return fail('invalid_input', sprintf('this server does not carry hop mode "%s"', hop_mode));
	let e = (type(server.endpoints) == 'array') ? server.endpoints[0] : null;
	if (type(e) != 'object' || e.host == null || e.public_key == null)
		return fail('invalid_input', 'the server record has no endpoint');
	let p = stored_peer(load(ctx), server);
	if (!p || p.public_key != e.public_key)
		return fail('invalid_input', sprintf('server "%s" is no longer among the imported configurations; ' +
			'refresh the server list', server.id));
	let out = {
		endpoint_host: e.host,
		endpoint_port: e.port,
		public_key: e.public_key,
		allowed_ips: [ ALL_V4, ALL_V6 ]
	};
	if (p.preshared_key)
		out.preshared_key = p.preshared_key;
	if (p.keepalive != null)
		out.persistent_keepalive = p.keepalive;
	return { ok: true, peer: out };
}

// ── rpc: import, remove, list ────────────────────────────────────────────

function import_config(ctx, args) {
	if (type(args) != 'object')
		return fail('invalid_input', 'import needs { name, country, city, text }');
	let name = args.name;
	// Only an explicit true overrides the guard below.
	let replace_identity = (args.replace_identity === true);
	if (type(name) != 'string' || !match(name, NAME_RE) || !one_line(name, 24))
		return fail('invalid_input', 'the name must be 1 to 24 lower-case letters, digits, "-" or "_", starting with a letter or digit');
	let country = one_line(args.country, 64) ? lc(trim(args.country)) : '';
	// The ISO code of the United Kingdom is gb; uk is what people type.
	if (country == 'uk')
		country = 'gb';
	if (!match(country, COUNTRY_RE) || length(country) != 2)
		return fail('invalid_input', 'the country must be a two-letter code (de, nl, us, …): where the server\'s exit is');
	let city = (args.city == null) ? '' : args.city;
	if (type(city) != 'string' || !one_line(city, 64))
		return fail('invalid_input', 'the city must be a single line of at most 64 characters');
	city = trim(city);
	let p = CONF.parse(args.text);
	if (p.error)
		return fail('invalid_input', p.error);

	return ctx.lock(KEY, 30, function() {
		let st = load(ctx);
		let others = filter(st.configs, (c) => c.name != name);
		let replacing = length(others) != length(st.configs);
		if (!replacing && length(st.configs) >= MAX_CONFIGS)
			return fail('invalid_input', sprintf('at most %d configurations can be imported; remove one first', MAX_CONFIGS));
		let identity = st.identity;
		if (identity && !same_identity(identity, p.iface)) {
			let users = sort(keys(st.issued));
			if (length(others))
				return fail('invalid_input', 'this file has another [Interface] (PrivateKey, Address or DNS) than the ' +
					'configurations already imported, and a WireGuard account holds one identity. Import it into another WireGuard ' +
					'account, or remove the existing imported configurations first; instances using them must be reset or deleted');
			// Instances are the only obstacle: the one case the override
			// clears, and the one the message names them in (the plugin
			// offers the override on it).
			if (length(users) && !replace_identity)
				return fail('invalid_input', 'this file has another [Interface] (PrivateKey, Address or DNS) than the ' +
					'identity instances still hold, and a WireGuard account holds one identity. Import it into another WireGuard ' +
					'account, or reset or delete them first, or replace the identity: they then get the new one at their next key renewal' +
					sprintf(' (in use by: %s)', join(', ', users)));
			if (length(users))
				ctx.log('replaced the identity still recorded for ' + join(', ', users));
			identity = null;
		}
		if (!identity)
			identity = { id: sprintf('%x%04x', ctx.now(), math.rand() % 65536), private_key: p.iface.private_key,
				addresses: p.iface.addresses, dns: p.iface.dns };
		let cfg = { name: name, country: country, city: city, peers: p.peers };
		let configs = [];
		let placed = false;
		for (let c in st.configs) {
			if (c.name == name) {
				push(configs, cfg);
				placed = true;
			} else {
				push(configs, c);
			}
		}
		if (!placed)
			push(configs, cfg);
		let issued = (identity === st.identity) ? st.issued : {};
		if (!ctx.secrets.set(KEY, { identity: identity, configs: configs, issued: issued }))
			return fail('provider', 'the configuration could not be stored in the secret store');
		ctx.log(sprintf('%s configuration %s: %d peer(s)', replacing ? 'replaced' : 'imported', name, length(p.peers)));
		return { ok: true, name: name, peers: length(p.peers), replaced: replacing, ignored: p.ignored };
	});
}

function remove_config(ctx, args) {
	let name = (type(args) == 'object') ? args.name : null;
	if (!one_line(name, 24) || !match(name, NAME_RE))
		return fail('invalid_input', 'remove needs the name of an imported configuration');
	return ctx.lock(KEY, 30, function() {
		let st = load(ctx);
		let left = filter(st.configs, (c) => c.name != name);
		if (length(left) == length(st.configs))
			return fail('invalid_input', sprintf('no configuration named "%s" is imported', name));
		st.configs = left;
		if (!save(ctx, st))
			return fail('provider', 'the secret store could not be written; the configuration is still imported');
		ctx.log('removed configuration ' + name);
		return { ok: true, name: name, left: length(left) };
	});
}

// What is imported, for the plugin's list: names, places, peer counts,
// the interface addresses. Never a key.
function list_configs(ctx, args) {
	let st = load(ctx);
	let configs = map(st.configs, function(c) {
		return {
			name: c.name, country: c.country, city: c.city, peers: length(c.peers),
			ipv6: length(filter(c.peers, (p) => st.identity && has_v6(st.identity) && routes_all_v6(p.allowed_ips))),
			preshared: length(filter(c.peers, (p) => p.preshared_key != null))
		};
	});
	return { ok: true, configs: configs, max: MAX_CONFIGS,
		instances: sort(keys(st.issued)),
		addresses: st.identity ? st.identity.addresses : [],
		dns: (st.identity && st.identity.dns) ? st.identity.dns : null };
}

return {
	contract_version: 2,
	id: 'wireguard',
	name: 'WireGuard',
	capabilities: capabilities,
	session_status, login, logout, fetch_servers, register_key, unregister_key, peer,
	rpc: {
		'import': { access: 'write', call: import_config },
		'remove': { access: 'write', call: remove_config },
		'list': { access: 'read', call: list_configs }
	}
};
