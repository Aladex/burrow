// SPDX-License-Identifier: MIT
// A scripted service for the provider tests. Every answer is built here;
// request headers are compared without regard to their case.

'use strict';

const BASE = 'https://airvpn.org/api';
const KEY = 'fakeAPIkey0000000';
const OTHER_KEY = 'wrongAPIkey00000';
const SERVER_KEY = 'PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=';
// The device actions as the provider sends them and as the third-party
// clients describe the service's answers; none of them is confirmed live.
const ACTIONS = { add: 'add', modify: 'modify', delete: 'delete' };
const NEW_NAME = 'New device';
const READY_AFTER = 20;
const CAP = 10;
// The longest name the service is assumed to take, and the name which marks
// a device as being removed from the account: burrow's prefix and as much of
// the device's id as fits. Two devices whose ids begin alike share it, so
// nothing may tell a device by it.
const NAME_MAX = 64;
const REMOVING = 'burrow-removing-';

function removing(id) {
	return REMOVING + substr(id, 0, NAME_MAX - length(REMOVING));
}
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

// A device of the account. It carries the number of its keypair, which the
// script reads back from the device itself (a test may change a device's
// id) and keeps out of the list.
function device(id, name, n) {
	let k = KEYPAIRS[n];
	return { id: id, name: name, description: '', status: 'ready', version: 'sha512', renew_counter: 0,
		renew_first_unix: 0, renew_last_unix: 0, vpn_attempt_unix: 0, vpn_attempt_message: '',
		vpn_last_from_unix: 0, vpn_last_to_unix: 0, wireguard_ipv4: k.ipv4, wireguard_ipv6: k.ipv6,
		wireguard_public_key: k.public_key, keypair: n };
}

// The device as the list shows it: what the service publishes, and none of
// what the script keeps to itself.
function listed(d) {
	return { id: d.id, name: d.name, description: d.description, status: d.status, version: d.version,
		renew_counter: d.renew_counter, renew_first_unix: d.renew_first_unix, renew_last_unix: d.renew_last_unix,
		vpn_attempt_unix: d.vpn_attempt_unix, vpn_attempt_message: d.vpn_attempt_message,
		vpn_last_from_unix: d.vpn_last_from_unix, vpn_last_to_unix: d.vpn_last_to_unix,
		wireguard_ipv4: d.wireguard_ipv4, wireguard_ipv6: d.wireguard_ipv6, wireguard_public_key: d.wireguard_public_key };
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
		],
		made: 0,
		// Every device action the service received, in order.
		actions: [],
		// An action answered with this instead (status, body, headers).
		action_reply: {},
		// An action the service answers but does not perform.
		silent: {},
		// An action the service performs and then answers with this instead.
		done_reply: {},
		// What a read of the device list answers instead of the list.
		list_shape: null,
		// An action which is performed and whose answer is then lost.
		lose: null,
		// What `add` answers instead of the new id.
		add_answer: null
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
	// A device created 20 seconds ago is ready and has its keys; one whose
	// deletion was requested 20 seconds ago is gone. Until then the latter
	// is still listed, as the service works its queue.
	let settle = function() {
		for (let d in world.devices) {
			if (d.status == 'create' && d.created_at != null && now() >= d.created_at + READY_AFTER) {
				let k = KEYPAIRS[d.keypair % length(KEYPAIRS)];
				d.status = 'ready';
				d.wireguard_ipv4 = k.ipv4;
				d.wireguard_ipv6 = k.ipv6;
				d.wireguard_public_key = k.public_key;
			}
			if (d.delete_at != null && d.status != 'deleted' && now() >= d.delete_at + READY_AFTER)
				d.status = 'deleted';
		}
	};
	let devices_doc = function() {
		settle();
		return { result: 'ok', devices: map(world.devices, listed) };
	};
	let find = function(id) {
		for (let d in world.devices)
			if (d.id == id)
				return d;
		return null;
	};
	// What the service does with a device action: the action is performed as
	// the request arrives, then answered, so an answer which is lost leaves
	// the action done all the same. A deletion requested while the device is
	// still being created is accepted and undone; one requested of a ready
	// device takes the same twenty seconds its creation did.
	let device_action = function(form) {
		let action = form.action;
		push(world.actions, form);
		settle();
		if (world.action_reply[action] != null)
			return world.action_reply[action];
		let answer = null;
		if (action == ACTIONS.add) {
			let live = filter(world.devices, function(d) { return d.status != 'deleted'; });
			if (length(live) >= CAP)
				return reply(200, { error: 'Maximum number of devices reached' });
			world.made++;
			let n = world.made;
			push(world.devices, device('N' + n, NEW_NAME, n % length(KEYPAIRS)));
			let d = world.devices[length(world.devices) - 1];
			d.status = 'create';
			d.created_at = now();
			d.wireguard_ipv4 = null;
			d.wireguard_ipv6 = null;
			d.wireguard_public_key = null;
			answer = (world.add_answer != null) ? world.add_answer : { id: d.id };
		} else {
			let d = (type(form.id) == 'string') ? find(form.id) : null;
			if (d == null)
				answer = { error: 'Device not found' };
			else if (action == ACTIONS.modify) {
				if (length(form.name) > NAME_MAX)
					answer = { error: 'Name too long' };
				else {
					if (world.silent[action] != true)
						d.name = form.name;
					answer = { result: 'ok' };
				}
			} else if (action == ACTIONS.delete) {
				if (d.status != 'create' && world.silent[action] != true)
					d.delete_at = now();
				answer = { result: 'ok' };
			}
		}
		if (world.done_reply[action] != null)
			return world.done_reply[action];
		if (world.lose == action)
			return null;
		return reply(200, answer);
	};
	world.conf = function(name) {
		for (let i = 0; i < length(world.devices); i++)
			if (world.devices[i].name == name)
				return configuration(world.devices[i], (type(world.devices[i].keypair) == 'int') ? world.devices[i].keypair : i);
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
			if (req.method == 'GET') {
				settle();
				return reply(200, (world.list_shape != null) ? world.list_shape : devices_doc());
			}
			if (req.method == 'POST' && type(req.form) == 'object' && index(values(ACTIONS), req.form.action) >= 0)
				return device_action(req.form);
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

return { make, KEY, OTHER_KEY, BASE, KEYPAIRS, ACTIONS, NEW_NAME, READY_AFTER, CAP, NAME_MAX, REMOVING,
	removing, pubkey_exec };
