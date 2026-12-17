// SPDX-License-Identifier: MIT
// A scripted service for the provider tests. Every answer is built here;
// request headers are compared without regard to their case.

'use strict';

const BASE = 'https://airvpn.org/api';
// Deliberately fake values which still have the accepted input shape.
const KEY = 'fakeAPIkey0000000';
const OTHER_KEY = 'wrongAPIkey00000';
const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
const KEYPAIRS = [
	{ private_key: 'IAV+vdUEREpBa/sViBB1cfXkVwdZZtDiPKGo5rUloFk=', public_key: '+xN6gbxdI19lCt+FJ6pqZU3HJBO1Hb0tUXhYjB1apis=',
	  psk: 'gK9FS93XF9j3xrQQkONPHmt9xk1qDwhVhbpjfVXzSnM=', ipv4: '10.128.0.2', ipv6: 'fd7d:76ee:e68f:a993::2' },
	{ private_key: 'eOYih82Rz+uPkUyqae31h1fu5vyqAH5mls8xtz8qK3s=', public_key: 'a0EZP6LIchkmowEcMh6+0mm9LisB0e8sLZLyOw9vpRo=',
	  psk: '+IqPWDwcsVpnUY3GvNuVVn5NgK//m9soteSrV6F/8Hg=', ipv4: '10.128.0.3', ipv6: 'fd7d:76ee:e68f:a993::3' },
	{ private_key: 'mDF+E/muqQMSivT5uWxDCwSc1p1BvRNA6CFk9MV6Qn4=', public_key: 'Mvr+g0hprKFG5j5qgAyuRWIrAhCMel3OuLNVxDjYsCg=',
	  psk: 'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=', ipv4: '10.128.1.2', ipv6: 'fd7d:76ee:e68f:a993::1:2' },
	{ private_key: 'aJ/Pv5BObVjbDbAX/1X1Fc+N37YHro7IIe5ya6bo70w=', public_key: 'VpKnhMYX8GfYzOZZWZiLPZqbG8Wt5Zwrg2o6e79m3AY=',
	  psk: 'AfsrsQLrC1W7T+m4ruy/jtcHD8L3lCtF3lnr4+XEPww=', ipv4: '10.128.1.3', ipv6: 'fd7d:76ee:e68f:a993::1:3' }
];

function device(id, name, n) {
	let k = KEYPAIRS[n];
	return { id: id, name: name, description: '', status: 'ready', version: 'sha512', renew_counter: 0,
		renew_first_unix: 0, renew_last_unix: 0, vpn_attempt_unix: 0, vpn_attempt_message: '',
		vpn_last_from_unix: 0, vpn_last_to_unix: 0, wireguard_ipv4: k.ipv4, wireguard_ipv6: k.ipv6,
		wireguard_public_key: k.public_key };
}

function configuration(d, n) {
	let k = KEYPAIRS[n];
	return '[Interface]\n' +
		'Address = ' + k.ipv4 + '/32,' + k.ipv6 + '/128\n' +
		'PrivateKey = ' + k.private_key + '\n' +
		'MTU = 1320\n' +
		'DNS = 10.4.0.1, fde6:7a:7d20:4::1\n\n' +
		'[Peer]\n' +
		'PublicKey = ' + SERVER_KEY + '\n' +
		'PresharedKey = ' + k.psk + '\n' +
		'Endpoint = 185.156.175.170:1637\n' +
		'AllowedIPs = 0.0.0.0/0,::/0\n' +
		'PersistentKeepalive = 15\n';
}

// wg pubkey as this fixture knows it: the public key of the private key it
// reads on stdin, an error for any other.
function pubkey_exec(argv, stdin) {
	if (length(argv) == 2 && argv[0] == 'wg' && argv[1] == 'pubkey') {
		for (let k in KEYPAIRS)
			if (k.private_key == stdin)
				return { code: 0, stdout: k.public_key + '\n' };
		return { code: 1, stdout: '', error: 'unknown test key' };
	}
	return { code: 126, stdout: '', error: 'unsupported test command' };
}

function make(env, opts) {
	env = env || { now: time };
	opts = opts || {};
	let now = () => env.now();
	let world = {
		scenario: 'ok',
		log: [],
		key: KEY,
		login: 'fixture-user',
		premium: true,
		user_expiry: now() + 30 * 86400,
		sessions: [ { server_name: 'Achernar' }, { server_name: 'Alrami' } ],
		retry_after: 120,
		error: null,
		result: null,
		devices_error: null,
		status_doc: null,
		generator_doc: null,
		devices: [
			device('Default', 'Default', 0),
			device('F1', 'phone', 1),
			device('D1', 'burrow-a1b2c3', 2),
			device('D2', 'burrow-d4e5f6', 3)
		]
	};
	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let key_of = function(req) {
		for (let k, v in (req.headers || {}))
			if (lc(k) == 'api-key')
				return v;
		return null;
	};
	let authorized = function(req) {
		return key_of(req) == world.key && world.scenario != 'session_expired';
	};
	let user_doc = function() {
		return { result: 'ok', user: { login: world.login, premium: world.premium,
			expiration_unix: world.user_expiry }, sessions: world.sessions };
	};
	let devices_doc = function() {
		return { result: 'ok', devices: world.devices };
	};
	world.conf = function(name) {
		for (let i = 0; i < length(world.devices); i++)
			if (world.devices[i].name == name)
				return configuration(world.devices[i], i);
		// The service silently returns Default's configuration for an unknown
		// device name, with HTTP 200 rather than an error.
		return configuration(world.devices[0], 0);
	};
	world.exec = pubkey_exec;

	world.respond = function(req) {
		push(world.log, req);
		if (world.scenario == 'network_down')
			return null;
		if (world.scenario == 'rate_limited')
			return reply(429, { error: 'Too many requests' },
				{ 'retry-after': '' + world.retry_after, 'content-type': 'application/json' });
		if (world.scenario == 'server_error')
			return reply(503, '<html>Service unavailable</html>', { 'content-type': 'text/html' });
		if (world.error != null)
			return reply(200, { error: world.error });
		if (world.result != null)
			return reply(200, { result: world.result });

		if (index(req.url, BASE + '/status/') == 0)
			return reply(200, (world.status_doc != null) ? world.status_doc : { result: 'ok', servers: [] });
		if (index(req.url, BASE + '/userinfo/') == 0) {
			if (!authorized(req))
				return reply(200, { error: 'Not authorized' });
			return reply(200, user_doc());
		}
		if (index(req.url, BASE + '/devices/') == 0) {
			if (!authorized(req))
				return reply(200, { error: 'Not authorized' });
			if (world.devices_error != null)
				return world.devices_error;
			if (req.method == 'GET')
				return reply(200, devices_doc());
			if (req.method == 'POST' && type(req.form) == 'object') {
				let action = req.form.action;
				if (action == 'add')
					return reply(200, { result: 'ok', id: 'D3' });
				if (action == 'modify' || action == 'delete')
					return reply(200, { result: 'ok' });
			}
			return reply(200, { error: 'Unknown device action' });
		}
		if (index(req.url, BASE + '/generator/') == 0) {
			if (!authorized(req))
				return reply(200, { result: 'No user' });
			if (world.generator_doc != null)
				return reply(200, world.generator_doc, { 'content-type': 'application/json' });
			let name = match(req.url, /[?&]device=([^&]*)/);
			return reply(200, world.conf(name ? name[1] : 'Default'), {
				'content-type': 'application/octetstream',
				'content-disposition': 'attachment; filename="AirVPN_CH-Zurich_Achernar_UDP-1637.conf"' });
		}
		return reply(200, { error: 'Not found' });
	};
	return world;
}

return { make, KEY, OTHER_KEY, BASE, KEYPAIRS, pubkey_exec };
