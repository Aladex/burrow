// SPDX-License-Identifier: MIT
// The AirVPN provider for burrow (unofficial). The core owns UCI, the
// interface, routing, selection and storage; this module declares the
// provider's surface and keeps service operations behind the context boundary.
//
// Sign-in is an API key of the Client Area. The server list is the public
// status answer. An instance's key is the key of one device of the account,
// the user's choice: the Config Generator hands out that device's
// configuration for any server, burrow proves it is that device's and
// binds the instance to the device. Nothing is created or deleted on the
// account by a registration, a renewal or their removal; devices are
// managed one by one, at the user's request (bind.uc).

'use strict';

const API = require('burrow.provider.airvpn.api');
const ACCOUNT = require('burrow.provider.airvpn.account');
const SERVERS = require('burrow.provider.airvpn.servers');
const BIND = require('burrow.provider.airvpn.bind');
const DEVICES = require('burrow.provider.airvpn.devices');
const SHAPES = require('burrow.provider.airvpn.shapes');

const CORE_MIN_VERSION = '0.4.0';
const SESSION_LOCK_AGE = 90;
const ACCOUNT_CHECK_EVERY = 6 * 3600;
const SESSION_KEYS = [ 'token', 'login', 'expires_at', 'checked_at', 'cooldown_until' ];
const ACCOUNT_KEYS = [ 'token', 'login', 'expires_at', 'checked_at' ];

const capabilities = {
	login: 'token',
	hop_modes: [ { id: 'standard', entry: 'none', ipv6: true } ],
	ipv6: 'all',
	dns: [
		{ id: 'standard', from_registration: true },
		{ id: 'fixed', v4: [ '10.4.0.1' ], v6: [ 'fde6:7a:7d20:4::1' ] }
	],
	device_limit: null,
	key_source: 'provider',
	servers_need_login: false,
	features: [],
	mtu: 1320,
	exclusive_devices: true,
	options: [
		{ name: 'device', scope: 'instance', type: 'string', pattern: /^[A-Za-z0-9_-]{1,64}$/, default: '' },
		{ name: 'device_made', scope: 'instance', type: 'string', pattern: /^[A-Za-z0-9_-]{1,64}$/, default: '' },
		{ name: 'entry', scope: 'instance', type: 'enum', values: [ '1', '3' ], default: '1' },
		{ name: 'port', scope: 'instance', type: 'enum', values: [ '1637', '47107', '51820' ], default: '1637' }
	]
};

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

function unsupported(what) {
	return fail('unsupported', what + ' is not implemented yet');
}

// Device ownership is part of every binding, of the peer (built from the
// committed registration) and of every device-changing operation. A
// hand-copied module on an older core must refuse before reaching the API.
function needs_core(ctx) {
	if (type(ctx.account_registrations) != 'function')
		return fail('unsupported', 'needs burrow core >= ' + CORE_MIN_VERSION + ' (account_registrations)');
	return null;
}

// A call which needs the registration reader: refused on a core without
// it, otherwise the panel's own.
function with_core(ctx, fn, args) {
	let missing = needs_core(ctx);
	return missing ? missing : fn(ctx, args);
}

function forget(ctx, names) {
	let ok = true;
	for (let k in names)
		if (!ctx.secrets.delete(k))
			ok = false;
	return ok;
}

function store_session(ctx, key, account) {
	if (key != null && !ctx.secrets.set('token', key)) {
		forget(ctx, ACCOUNT_KEYS);
		return false;
	}
	if (!ctx.secrets.set('login', account.name) || !ctx.secrets.set('expires_at', account.expires_at) ||
	    !ctx.secrets.set('checked_at', ctx.now())) {
		forget(ctx, ACCOUNT_KEYS);
		return false;
	}
	return true;
}

function session_status(ctx) {
	if (API.session(ctx) == null)
		return { logged_in: false, action: 'login' };
	let exp = ctx.secrets.get('expires_at');
	if (type(exp) == 'int' && exp <= ctx.now())
		return { logged_in: false, action: 'account_expired' };
	let out = { logged_in: true };
	let login = ctx.secrets.get('login');
	if (API.plain(login) && length(login))
		out.account = login;
	if (type(exp) == 'int')
		out.expires_at = exp;
	return out;
}

function login(ctx, payload) {
	let token = (type(payload) == 'object' && API.plain(payload.token)) ? trim(payload.token) : null;
	if (token == null || match(token, API.KEY_RE) == null)
		return fail('bad_credentials', 'an API key is 16 to 128 letters or digits');
	return ctx.lock('session', SESSION_LOCK_AGE, function() {
		let r = ACCOUNT.fetch(ctx, token, true);
		if (!r.ok)
			return r;
		if (!store_session(ctx, token, r.account))
			return fail('provider', 'the API key was accepted but the session could not be stored');
		return { ok: true, account: r.account.name };
	});
}

// The account scope is left empty, as the contract asks: the session and
// the panel's hints alike. A hint which is lost only disables a Restore.
function logout(ctx) {
	return ctx.lock('session', SESSION_LOCK_AGE, function() {
		let gone = forget(ctx, SESSION_KEYS);
		if (!forget(ctx, DEVICES.HINTS))
			gone = false;
		if (!gone)
			return fail('provider', 'signing out did not complete: the secret store refused the change');
		return { ok: true };
	});
}

function maintain(ctx, opts) {
	let force = (type(opts) == 'object' && opts.force === true);
	let key = API.session(ctx);
	if (key == null)
		return force ? fail('not_logged_in', 'there is no session to refresh') : { ok: true };
	let checked = ctx.secrets.get('checked_at');
	if (!force && type(checked) == 'int' && checked + ACCOUNT_CHECK_EVERY > ctx.now())
		return { ok: true };
	// The transport invalidates a refused key itself. Do not hold the session
	// lock across that call; a successful answer is stored only if the session
	// is still the one which was checked.
	let r = ACCOUNT.fetch(ctx, key, false);
	if (!r.ok)
		return r;
	return ctx.lock('session', SESSION_LOCK_AGE, function() {
		if (API.session(ctx) != key)
			return fail('busy', 'the session changed while the account was being read; try again');
		if (!store_session(ctx, null, r.account))
			return fail('provider', 'the account was read but its session facts could not be stored');
		return { ok: true };
	});
}

function account_info(ctx) {
	let key = API.session(ctx);
	if (key == null)
		return fail('not_logged_in', 'sign in first');
	let r = ACCOUNT.fetch(ctx, key, false);
	if (!r.ok)
		return r;
	let account = r.account, d = ACCOUNT.devices(ctx);
	if (d.ok && type(d.json) == 'object' && type(d.json.devices) == 'array') {
		let used = 0;
		for (let device in d.json.devices)
			if (type(device) == 'object' && device.status != SHAPES.STATUSES.deleted)
				used++;
		account.devices_used = used;
		account.devices_max = SHAPES.CAP;
	}
	return { ok: true, account: account };
}

function fetch_servers(ctx) {
	let r = API.get(ctx, 'status', {}, null);
	if (!r.ok)
		return r;
	let normalized = SERVERS.normalize(r.json);
	r = null;
	if (normalized == null)
		return fail('provider', 'the public status answer holds no server array');
	if (normalized.dropped > 0)
		ctx.log(sprintf('the public status dropped %d unusable server rows%s', normalized.dropped,
			(normalized.collision_locations > 0) ? sprintf(', including %d locations with colliding codes',
			normalized.collision_locations) : ''));
	return { ok: true, servers: normalized.servers };
}

function register_key(ctx, key, prev, opts) {
	let missing = needs_core(ctx);
	if (missing)
		return missing;
	return BIND.register_key(ctx, key, prev, opts);
}

function unregister_key(ctx, registration) {
	return BIND.unregister_key(ctx, registration);
}

function list_devices(ctx) {
	return DEVICES.list_devices(ctx);
}

function remove_device(ctx, id) {
	return with_core(ctx, DEVICES.remove_device, id);
}

function peer(ctx, server, hop_mode, entry) {
	let missing = needs_core(ctx);
	if (missing)
		return missing;
	return BIND.peer(ctx, server, hop_mode, entry);
}

// Port 51820 exists only on entry 3. The declaration checks each value on its
// own; this is the one rule that joins two of them.
function validate_options(opts) {
	let out = [];
	if (type(opts) == 'object' && opts.entry == '1' && opts.port == '51820')
		push(out, 'port 51820 is available on entry 3 only');
	return out;
}

const rpc = {
	devices_detail: { access: 'read', call: function(ctx, args) { return with_core(ctx, DEVICES.devices_detail); } },
	create_device: { access: 'write', call: function(ctx, args) { return with_core(ctx, DEVICES.create_device, args); } },
	rename_device: { access: 'write', call: function(ctx, args) { return with_core(ctx, DEVICES.rename_device, args); } },
	// Restore makes a device usable again, as a Remove takes it out of use: it
	// asks for the apply lock, which the core's relay takes for it.
	restore_device: { access: 'write', apply_lock: true,
		call: function(ctx, args) { return with_core(ctx, DEVICES.restore_device, args); } }
};

return {
	contract_version: 2,
	id: 'airvpn',
	name: 'AirVPN',
	capabilities: capabilities,
	session_status, login, logout, maintain, account_info, fetch_servers,
	register_key, unregister_key, list_devices, remove_device,
	peer, validate_options, rpc
};
