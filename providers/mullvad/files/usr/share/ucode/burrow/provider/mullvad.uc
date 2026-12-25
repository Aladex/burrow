// SPDX-License-Identifier: MIT
// The Mullvad VPN provider for burrow (unofficial; Mullvad VPN is a trademark
// of Mullvad VPN AB). It translates between the provider contract
// (docs/provider-contract.md) and Mullvad's API; everything else — UCI, the
// interface, routing, selection, storage — is the core's.
//
// Sign-in is the 16-digit account number. It is exchanged for an access
// token (POST /auth/v1/token) and kept, with the token, in the provider's
// root-only secret store: the account number is the session, and the token
// is fetched again whenever it runs out. The account's paid time is not the
// session: when the stored expiry has passed, session_status says
// 'account_expired' and the plugin says what to do about it.
//
// Keys are the core's (key_source 'core'): the core makes the WireGuard
// keypair and hands the public half to register_key, which registers it as
// a device of the account (POST /accounts/v1/devices) and answers the
// device's tunnel addresses. An account holds five devices; a full one is
// device_limit. A renewal keeps the device: the same key is only checked to
// be still the device's (and put back with PUT …/pubkey when the device
// holds another), a rotated key replaces the device's key (PUT …/pubkey).
// Deleting an instance deletes its device.
//
// Two hop modes over one fleet (every relay serves both):
//   standard  one relay: its IPv4 ingress, the port of the `port` option
//             (51820 by default; any port of Mullvad's ranges), its key
//   multihop  entry: 'select' — the core picks a second relay as the entry.
//             One peer: the entry relay's address, the exit relay's
//             multihop_port, the exit relay's key; Mullvad forwards from the
//             entry to the exit on that port (Mullvad's WireGuard guide).
// IPv6 on every relay and in both modes (capabilities.ipv6 'all').
//
// Beside UDP, a standard connection can go over TCP: the core's relay frames
// the packets as UDP-over-TCP and connects to port 443 of the relay's own
// address. Multihop cannot: that framing carries no port, and the port is what
// picks the exit.
//
// Not supported: DAITA, quantum-resistant tunnels and the obfuscation modes
// (Shadowsocks, QUIC, LWO) need Mullvad's own client. Device keys are not
// rotated (out of scope for now): Mullvad's app rotates them every 30 days
// by its own policy, the core renews a registration with the key it already
// has, and this provider never makes a key of its own.

'use strict';

const API = require('burrow.provider.mullvad.api');
const RELAYS = require('burrow.provider.mullvad.relays');
const C = require('burrow.contract');

const fail = API.fail;

const KEEPALIVE = 25;
const DEVICE_LIMIT = 5;
// How often maintain() reads the account's paid time when nothing else asks.
const ACCOUNT_CHECK_EVERY = 6 * 3600;

const HOP_MODES = [
	{ id: 'standard', entry: 'none', ipv6: true },
	{ id: 'multihop', entry: 'select', ipv6: true }
];

// The transport beside UDP, the hop modes it can carry, and its port.
const TRANSPORTS = [ { id: 'tcp', mode: 'udp2tcp', hop_modes: [ 'standard' ] } ];
const TCP_PORT = 443;

// The in-tunnel resolver is the relay's gateway. The content-blocking
// resolvers are 100.64.0.<mask>, the mask ORed from ads 1, trackers 2,
// malware 4, adult 8, gambling 16, social media 32 (mullvad-daemon dns.rs);
// they answer IPv4 only.
const BLOCK = [
	[ 'block_ads', 1 ], [ 'block_trackers', 2 ], [ 'block_malware', 4 ],
	[ 'block_ads_trackers', 3 ], [ 'block_ads_trackers_malware', 7 ],
	[ 'block_adult', 8 ], [ 'block_gambling', 16 ], [ 'block_social', 32 ], [ 'block_all', 63 ]
];

function dns_variants() {
	let out = [ { id: 'standard', v4: [ '10.64.0.1' ], v6: [ 'fc00:bbbb:bbbb:bb01::1' ] } ];
	for (let b in BLOCK)
		push(out, { id: b[0], v4: [ '100.64.0.' + b[1] ] });
	return out;
}

const capabilities = {
	login: 'account_number',
	hop_modes: HOP_MODES,
	transports: TRANSPORTS,
	ipv6: 'all',
	dns: dns_variants(),
	device_limit: DEVICE_LIMIT,
	key_source: 'core',
	servers_need_login: false,
	features: [ 'owned' ],
	options: [
		// The UDP port a single-hop peer uses; any port of Mullvad's WireGuard
		// ranges (validate_options checks the ranges the declaration cannot).
		// It has no effect over TCP, which connects to TCP_PORT.
		{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 }
	]
};

// ── session ──────────────────────────────────────────────────────────────

// Local only. The account number is the session; a paid time that ran out
// is reported as 'account_expired' rather than as a signed-out session.
function session_status(ctx) {
	if (!API.session(ctx))
		return { logged_in: false, action: 'login' };
	let exp = ctx.secrets.get('account_expires_at');
	if (type(exp) == 'int' && exp > 0 && exp <= ctx.now())
		return { logged_in: false, action: 'account_expired' };
	return { logged_in: true };
}

// The account's paid time: { ok, expires_at } or a failure. Stored, so
// session_status can tell an account that ran out without asking — but only
// for the account that authorized the request (store_paid_time).
function account_data(ctx) {
	let a = API.authed(ctx, { method: 'GET', url: API.ACCOUNT_URL });
	if (a.failed)
		return a.failed;
	if (a.res.status != 200)
		return API.failure(a.res, 'the account request failed');
	let exp = (type(a.res.json) == 'object') ? API.epoch(a.res.json.expiry) : null;
	if (exp == null)
		return fail('provider', 'Mullvad sent an account without an expiry');
	return API.store_paid_time(ctx, a.number, exp);
}

function login(ctx, payload) {
	let number = API.account_number((type(payload) == 'object') ? payload.account_number : null);
	if (!number)
		return fail('bad_credentials', 'a Mullvad account number is 16 digits');
	let r = API.new_token(ctx, number, 'bad_credentials');
	if (!r.ok)
		return r;
	let st = API.replace_session(ctx, number, r);
	if (!st.ok)
		return st;
	// The paid time, for the status; a failure here does not undo a sign-in.
	let a = account_data(ctx);
	if (!a.ok)
		ctx.log('signed in; the account\'s paid time could not be read: ' + a.error.message);
	return { ok: true };
}

// Nothing to revoke: the account number stays the account's. The devices
// this router registered stay on the account; deleting their instances
// removes them.
function logout(ctx) {
	return API.clear_session(ctx);
}

// The token is refreshed by token() whenever a call needs it; here it is
// renewed ahead of time, and the paid time read every few hours. Cheap when
// nothing is due: no request at all.
function maintain(ctx, opts) {
	let force = (type(opts) == 'object' && opts.force === true);
	if (!API.session(ctx))
		return force ? fail('not_logged_in', 'there is no Mullvad session to refresh') : { ok: true };
	let exp = ctx.secrets.get('token_expires_at');
	if (force || type(exp) != 'int' || exp - API.TOKEN_MARGIN <= ctx.now()) {
		let t = API.token(ctx, force);
		if (!t.ok)
			return t;
	}
	let checked = ctx.secrets.get('account_checked_at');
	if (force || type(checked) != 'int' || checked + ACCOUNT_CHECK_EVERY <= ctx.now()) {
		let a = account_data(ctx);
		if (!a.ok)
			return a;
	}
	return { ok: true };
}

// ── servers ──────────────────────────────────────────────────────────────

function get_list(ctx, url, what) {
	let res = ctx.http({ method: 'GET', url: url, large: true, max_size: RELAYS.LIST_MAX, timeout: 90,
		headers: { Accept: 'application/json' } });
	if (res.status != 200)
		return API.failure(res, 'the ' + what + ' request failed');
	let doc = null;
	try {
		doc = json(res.body);
	} catch (e) {
		doc = null;
	}
	res = null;
	return { ok: true, doc: doc };
}

function fetch_servers(ctx) {
	ctx.progress({ stage: 'download' });
	let r = get_list(ctx, RELAYS.RELAYS_URL, 'relay list');
	if (!r.ok)
		return r;
	let doc = r.doc;
	r = null;
	let wg = (type(doc) == 'object' && type(doc.wireguard) == 'object') ? doc.wireguard : null;
	if (!wg || type(wg.relays) != 'array')
		return fail('provider', 'Mullvad sent a relay list without WireGuard relays');
	let locations = (type(doc.locations) == 'object') ? doc.locations : {};

	// The multihop ports. Without them the relays still connect directly;
	// the multihop mode is what goes missing, and the log says so.
	let ports = {};
	let w = get_list(ctx, RELAYS.WWW_URL, 'multihop port list');
	if (w.ok && type(w.doc) == 'array')
		ports = RELAYS.hop_ports(w.doc);
	else
		ctx.log('the multihop ports could not be read (' + (w.ok ? 'not a list' : w.error.message) +
			'); multihop is unavailable until the next refresh');
	w = null;

	let servers = [], seen = 0;
	for (let relay in wg.relays) {
		seen++;
		let s = RELAYS.normalize(relay, locations, ports);
		if (s)
			push(servers, s);
	}
	ctx.progress({ stage: 'parse', loaded: seen, servers: length(servers) });
	if (!length(servers))
		return fail('provider', 'Mullvad\'s relay list holds no usable WireGuard relay');
	return { ok: true, servers: servers };
}

// ── keys ─────────────────────────────────────────────────────────────────

// A device answer of the API as a registration.
function registration_of(d, public_key) {
	if (type(d) != 'object' || type(d.id) != 'string' || !length(d.id) || length(d.id) > 128)
		return null;
	let addrs = [];
	for (let pair in [ [ d.ipv4_address, 32 ], [ d.ipv6_address, 128 ] ]) {
		let a = pair[0];
		if (type(a) != 'string')
			continue;
		if (index(a, '/') < 0)
			a = a + '/' + pair[1];
		if (C.is_cidr(a))
			push(addrs, a);
	}
	if (!length(addrs) || index(addrs[0], ':') >= 0)
		return null;
	let reg = { id: d.id, public_key: public_key, addresses: addrs };
	if (type(d.name) == 'string' && length(d.name) && length(d.name) <= C.MAX_TEXT)
		reg.name = d.name;
	return reg;
}

function create_device(ctx, public_key) {
	let a = API.authed(ctx, { method: 'POST', url: API.DEVICES_URL,
		body: { pubkey: public_key, hijack_dns: false } });
	if (a.failed)
		return a.failed;
	if (a.res.status != 201 && a.res.status != 200)
		return API.failure(a.res, 'registering the device failed');
	let reg = registration_of(a.res.json, public_key);
	if (!reg)
		return fail('provider', 'Mullvad registered the device but sent no usable tunnel address');
	return { ok: true, registration: reg };
}

function register_key(ctx, key, prev) {
	if (ctx.instance == null)
		return fail('invalid_input', 'register_key() needs an instance context');
	let pub = (type(key) == 'object') ? key.public_key : null;
	if (!C.is_wg_key(pub))
		return fail('invalid_input', 'Mullvad registers the core\'s public key; none was given');
	if (!API.session(ctx))
		return fail('not_logged_in', 'sign in to Mullvad first');

	let id = (type(prev) == 'object' && type(prev.id) == 'string') ? prev.id : null;
	if (id) {
		let url = API.DEVICES_URL + '/' + id;
		let upload = (prev.public_key != pub);
		if (!upload) {
			// The same key: nothing to upload while the device is still there
			// and still holds it. The registration then stands as it was.
			let a = API.authed(ctx, { method: 'GET', url: url });
			if (a.failed)
				return a.failed;
			if (a.res.status == 200) {
				let held = (type(a.res.json) == 'object') ? a.res.json.pubkey : null;
				if (held == pub)
					return { ok: true, registration: prev };
				// The device holds another key (replaced elsewhere, or this
				// router came back from an old backup): the key here is not
				// authorized. It is put back on the same device.
				ctx.log(sprintf('the device of instance %s holds another key; putting this router\'s key back',
					ctx.instance));
				upload = true;
			} else if (a.res.status != 404 && API.code_of(a.res) != 'DEVICE_NOT_FOUND')
				return API.failure(a.res, 'checking the device failed');
		}
		if (upload) {
			// A new key (rotated, or put back) on the same device: the slot
			// stays the same.
			let a = API.authed(ctx, { method: 'PUT', url: url + '/pubkey', body: { pubkey: pub } });
			if (a.failed)
				return a.failed;
			if (a.res.status == 200) {
				let reg = registration_of(a.res.json, pub);
				if (!reg)
					return fail('provider', 'Mullvad replaced the key but sent no usable tunnel address');
				reg.id = id;
				return { ok: true, registration: reg };
			}
			if (a.res.status != 404 && API.code_of(a.res) != 'DEVICE_NOT_FOUND')
				return API.failure(a.res, 'replacing the device key failed');
		}
		// The device was removed from the account (on another router, on
		// the website): the slot it held is free, and the key is registered
		// anew.
		ctx.log(sprintf('the device of instance %s is no longer on the account; registering it again',
			ctx.instance));
	}
	return create_device(ctx, pub);
}

function delete_device(ctx, id) {
	if (!API.plain(id) || !length(id) || length(id) > 128 || !match(id, /^[A-Za-z0-9._:-]+$/))
		return fail('invalid_input', 'not a Mullvad device id');
	let a = API.authed(ctx, { method: 'DELETE', url: API.DEVICES_URL + '/' + id });
	if (a.failed)
		return a.failed;
	if (a.res.status == 204 || a.res.status == 200 || a.res.status == 404 ||
	    API.code_of(a.res) == 'DEVICE_NOT_FOUND')
		return { ok: true };
	return API.failure(a.res, 'removing the device failed');
}

// Deletes the instance's device, freeing its slot. Idempotent: a device
// that is already gone is fine.
function unregister_key(ctx, registration) {
	let id = (type(registration) == 'object') ? registration.id : null;
	if (id == null)
		return { ok: true };
	if (!API.session(ctx))
		return fail('not_logged_in', 'sign in to Mullvad to remove the device from the account');
	return delete_device(ctx, '' + id);
}

// The account's devices, this router's and every other one's.
function list_devices(ctx) {
	if (!API.session(ctx))
		return fail('not_logged_in', 'sign in to Mullvad first');
	let a = API.authed(ctx, { method: 'GET', url: API.DEVICES_URL });
	if (a.failed)
		return a.failed;
	if (a.res.status != 200)
		return API.failure(a.res, 'listing the devices failed');
	if (type(a.res.json) != 'array')
		return fail('provider', 'Mullvad sent a device list that is not a list');
	let out = [];
	for (let d in a.res.json) {
		if (type(d) != 'object' || type(d.id) != 'string' || !length(d.id))
			continue;
		let dev = { id: d.id, name: (type(d.name) == 'string' && length(d.name)) ? substr(d.name, 0, C.MAX_TEXT) : d.id };
		let c = API.epoch(d.created);
		if (c != null)
			dev.created_at = c;
		push(out, dev);
	}
	return { ok: true, devices: out };
}

function remove_device(ctx, id) {
	if (!API.session(ctx))
		return fail('not_logged_in', 'sign in to Mullvad first');
	return delete_device(ctx, id);
}

// The account card: paid time and devices.
function account_info(ctx) {
	if (!API.session(ctx))
		return fail('not_logged_in', 'sign in to Mullvad first');
	let a = account_data(ctx);
	if (!a.ok)
		return a;
	let account = { expires_at: a.expires_at, devices_max: DEVICE_LIMIT };
	let d = list_devices(ctx);
	if (d.ok)
		account.devices_used = length(d.devices);
	return { ok: true, account: account };
}

// ── peer ─────────────────────────────────────────────────────────────────

// Offline. standard: the relay's IPv4 ingress, the configured port, its
// key. multihop: the entry relay's IPv4 ingress, the exit relay's
// multihop_port, the exit relay's key. `transport` is passed only for one of
// TRANSPORTS; the answer then says where the core's relay connects to.
function peer(ctx, server, hop_mode, entry, transport) {
	if (hop_mode != 'standard' && hop_mode != 'multihop')
		return fail('invalid_input', sprintf('hop mode %J is not a Mullvad hop mode', hop_mode));
	if (type(server) != 'object' || type(server.hop_modes) != 'array' || index(server.hop_modes, hop_mode) < 0)
		return fail('invalid_input', sprintf('this relay does not carry hop mode "%s"', hop_mode));
	let over = null;
	if (transport != null) {
		over = filter(TRANSPORTS, (t) => t.id == transport)[0];
		if (!over)
			return fail('invalid_input', sprintf('transport %J is not a Mullvad transport', transport));
		if (index(over.hop_modes, hop_mode) < 0)
			return fail('invalid_input', 'Mullvad multihop does not work over TCP: the port picks the exit relay, ' +
				'and TCP carries no port');
	}
	let exit = (type(server.endpoints) == 'array') ? server.endpoints[0] : null;
	if (type(exit) != 'object' || !C.is_ip(exit.host) || !C.is_wg_key(exit.public_key))
		return fail('invalid_input', 'the relay record has no endpoint');
	let p = { allowed_ips: [ '0.0.0.0/0', '::/0' ], persistent_keepalive: KEEPALIVE, public_key: exit.public_key };
	if (hop_mode == 'standard') {
		if (entry != null)
			return fail('invalid_input', 'the standard mode takes no entry relay');
		let port = (type(ctx.options) == 'object') ? ctx.options.port : null;
		p.endpoint_host = exit.host;
		p.endpoint_port = RELAYS.in_port_ranges(port) ? port : (exit.port || RELAYS.PORT);
		if (over) {
			if (!C.is_relay_host(exit.host))
				return fail('invalid_input', 'this relay has no IPv4 address to connect to over TCP');
			p.relay = { host: exit.host, port: TCP_PORT };
		}
		return { ok: true, peer: p };
	}
	if (type(entry) != 'object')
		return fail('invalid_input', 'multihop needs an entry relay');
	if (entry.id == server.id)
		return fail('invalid_input', 'the entry relay must be another relay than the exit');
	if (type(entry.hop_modes) != 'array' || index(entry.hop_modes, 'multihop') < 0)
		return fail('invalid_input', 'the entry relay does not carry multihop');
	let in_ep = (type(entry.endpoints) == 'array') ? entry.endpoints[0] : null;
	if (type(in_ep) != 'object' || !C.is_ip(in_ep.host))
		return fail('invalid_input', 'the entry relay record has no endpoint');
	if (type(exit.hop_port) != 'int' || exit.hop_port < 1 || exit.hop_port > 65535)
		return fail('invalid_input', 'the exit relay has no multihop port');
	p.endpoint_host = in_ep.host;
	p.endpoint_port = exit.hop_port;
	return { ok: true, peer: p };
}

// The port must be one of Mullvad's WireGuard ranges, which the declaration's
// min/max cannot say.
function validate_options(opts) {
	let out = [];
	let p = (type(opts) == 'object') ? opts.port : null;
	if (p != null && !RELAYS.in_port_ranges(p))
		push(out, sprintf('port %J is outside Mullvad\'s WireGuard port ranges (53, 123, 4000-33433, ' +
			'33565-51820, 52001-60000)', p));
	return out;
}

return {
	contract_version: 2,
	id: 'mullvad',
	name: 'Mullvad VPN',
	capabilities: capabilities,
	session_status, login, logout, maintain, account_info,
	fetch_servers, register_key, unregister_key, list_devices, remove_device,
	peer, validate_options
};
