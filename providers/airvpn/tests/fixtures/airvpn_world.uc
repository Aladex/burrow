// SPDX-License-Identifier: MIT
// A scripted service for the provider tests. Every answer is built here;
// request headers are compared without regard to their case.

'use strict';

const BASE = 'https://airvpn.org/api';
// Deliberately fake values which still have the accepted input shape.
const KEY = 'fakeAPIkey0000000';
const OTHER_KEY = 'wrongAPIkey00000';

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
		devices: [
			{ id: 'Default', name: 'Default', status: 'ready' },
			{ id: 'F1', name: 'phone', status: 'ready' },
			{ id: 'D1', name: 'burrow-a1b2c3', status: 'ready' },
			{ id: 'D2', name: 'burrow-d4e5f6', status: 'ready' }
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
		if (index(req.url, BASE + '/generator/') == 0)
			return authorized(req) ? reply(200, '[Interface]\n') : reply(200, { result: 'No user' });
		return reply(200, { error: 'Not found' });
	};
	return world;
}

return { make, KEY, OTHER_KEY, BASE };
