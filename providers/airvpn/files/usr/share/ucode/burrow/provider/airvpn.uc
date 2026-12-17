// SPDX-License-Identifier: MIT
// The AirVPN provider for burrow (unofficial). The core owns UCI, the
// interface, routing, selection and storage; this module declares the
// provider's surface and keeps service operations behind the context boundary.

'use strict';

const CORE_MIN_VERSION = '0.4.0';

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

// Device ownership is part of every binding and device-changing operation.
// A hand-copied module on an older core must refuse before reaching the API.
function guarded(ctx, what) {
	if (type(ctx.account_registrations) != 'function')
		return fail('unsupported', 'needs burrow core >= ' + CORE_MIN_VERSION + ' (account_registrations)');
	return unsupported(what);
}

function session_status(ctx) {
	return { logged_in: false, action: 'login' };
}

function login(ctx, payload) {
	return unsupported('login');
}

function logout(ctx) {
	return unsupported('logout');
}

function fetch_servers(ctx) {
	return unsupported('fetch_servers');
}

function register_key(ctx, key, prev, opts) {
	return guarded(ctx, 'register_key');
}

function unregister_key(ctx, registration) {
	return unsupported('unregister_key');
}

function list_devices(ctx) {
	return unsupported('list_devices');
}

function remove_device(ctx, id) {
	return guarded(ctx, 'remove_device');
}

function peer(ctx, server, hop_mode, entry) {
	return unsupported('peer');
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
	devices_detail: { access: 'read', call: function(ctx, args) { return guarded(ctx, 'devices_detail'); } },
	create_device: { access: 'write', call: function(ctx, args) { return guarded(ctx, 'create_device'); } },
	rename_device: { access: 'write', call: function(ctx, args) { return guarded(ctx, 'rename_device'); } },
	restore_device: { access: 'write', call: function(ctx, args) { return guarded(ctx, 'restore_device'); } }
};

return {
	contract_version: 2,
	id: 'airvpn',
	name: 'AirVPN',
	capabilities: capabilities,
	session_status, login, logout, fetch_servers,
	register_key, unregister_key, list_devices, remove_device,
	peer, validate_options, rpc
};
