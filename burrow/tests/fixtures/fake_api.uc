// SPDX-License-Identifier: MIT
// The scripted HTTP API behind the fake provider. A test asks for a fresh
// "world" (make(env), env.now() being the test's clock), points the ctx test
// double's responder at it, and sets world.scenario to make the API misbehave
// the way a real one does:
//
//   'ok'              — everything works
//   'network_down'    — no response at all (status 0)
//   'rate_limited'    — 429 with Retry-After on every call
//   'server_error'    — 503 on every call
//   'session_expired' — every authenticated call answers 401
//   'device_limit'    — creating a device answers 409 MAX_DEVICES
//
// Independently of the scenario, the account holds at most DEVICE_LIMIT
// devices (or opts.device_limit), so filling it is something a test can
// actually do. opts.devices are devices the account starts with, the user's
// own (id -> { id, name, pubkey, created }): a provider that registers a key
// on a device that exists, instead of creating one, finds them there.
//
// The world keeps its own state (issued sessions, registered devices), so a
// provider that forgets what the API told it shows up as a wrong answer, not
// as a coincidence of fixtures.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const BASE = 'https://api.fake.invalid';

// Credentials the world accepts. Long and unique, so that the suite's search
// for leaked secrets cannot match anything by accident.
const GOOD_TOKEN = 'fake-token-7Qm2Lw9Xp4Rt6Yv8Zs1Nb3Kd5Hf0Jg';
const TWOFA_TOKEN = 'fake-token-2fa-Aq7Wn3Ex9Rc5Tv1Yb8Uz4Im6Ok0';
const GOOD_CODE = '424242';
const DEVICE_LIMIT = 3;

// The list the API serves: the file, or the one a test puts in its place.
function servers() {
	return global.FAKE_SERVERS || json(readfile(HERE + '/fake_servers.json')).servers;
}

function make(env, opts) {
	let now = (env && env.now) ? env.now : time;
	let limit = (opts && opts.device_limit) ? opts.device_limit : DEVICE_LIMIT;
	let seq = 0;
	let world = {
		scenario: 'ok',
		sessions: {},          // session token -> { needs_code }
		// id -> { id, name, pubkey, created }; the user's devices, when the
		// test gives some.
		devices: (opts && type(opts.devices) == 'object') ? opts.devices : {},
		calls: 0
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};

	// The session a request carries, or null.
	let session_of = function(req) {
		let auth = req.headers ? (req.headers['Authorization'] || req.headers['authorization']) : null;
		let m = auth ? match(auth, /^Bearer (.+)$/) : null;
		return (m && world.sessions[m[1]]) ? m[1] : null;
	};

	world.respond = function(req) {
		world.calls++;
		let sc = world.scenario;
		if (sc == 'network_down')
			return null;
		if (sc == 'rate_limited')
			return reply(429, { error: 'slow down' }, { 'Retry-After': '30' });
		if (sc == 'server_error')
			return reply(503, '<html>unavailable</html>');
		if (index(req.url, BASE + '/') != 0)
			return reply(404, { error: 'no such host in this world' });

		let path = substr(req.url, length(BASE));
		let m = req.method;

		if (m == 'GET' && path == '/v1/servers')
			return reply(200, { servers: servers() });

		if (m == 'POST' && path == '/v1/session') {
			let t = req.body ? req.body.token : null;
			if (t != GOOD_TOKEN && t != TWOFA_TOKEN)
				return reply(401, { error: 'unknown token' });
			let s = sprintf('S-%d-Hx8Ke2Lr5Mv7Pq3Wt9', ++seq);
			world.sessions[s] = { needs_code: (t == TWOFA_TOKEN) };
			return reply(200, { session: s, expires_in: 30 * 86400,
				needs_code: (t == TWOFA_TOKEN) });
		}

		// Everything below needs a session.
		let s = session_of(req);
		if (sc == 'session_expired' || !s)
			return reply(401, { error: 'session not valid' });

		if (m == 'POST' && path == '/v1/session/code') {
			if (!req.body || req.body.code != GOOD_CODE)
				return reply(403, { error: 'wrong code' });
			world.sessions[s].needs_code = false;
			return reply(200, { ok: true });
		}
		if (world.sessions[s].needs_code)
			return reply(403, { error: 'second factor required' });

		if (m == 'DELETE' && path == '/v1/session') {
			delete world.sessions[s];
			return reply(204, '');
		}
		if (m == 'GET' && path == '/v1/account')
			return reply(200, { name: 'fake account', plan: 'test' });
		if (m == 'GET' && path == '/v1/devices') {
			let out = [];
			for (let id, d in world.devices)
				push(out, d);
			return reply(200, { devices: out });
		}
		if (m == 'POST' && path == '/v1/devices') {
			if (sc == 'device_limit' || length(keys(world.devices)) >= limit)
				return reply(409, { error: 'MAX_DEVICES' });
			let id = sprintf('dev%d', ++seq);
			world.devices[id] = { id: id, name: (req.body && req.body.name) || 'device',
				pubkey: req.body ? req.body.pubkey : null, created: now() - 60 };
			return reply(201, { id: id, name: world.devices[id].name, created: world.devices[id].created,
				ipv4: sprintf('10.99.1.%d/32', seq), ipv6: sprintf('fd99::1:%d/128', seq) });
		}
		let dm = match(path, /^\/v1\/devices\/([a-z0-9]+)$/);
		if (dm && m == 'PUT') {
			if (!world.devices[dm[1]])
				return reply(404, { error: 'no such device' });
			world.devices[dm[1]].pubkey = req.body ? req.body.pubkey : null;
			return reply(200, { id: dm[1], name: world.devices[dm[1]].name,
				ipv4: '10.99.1.200/32', ipv6: 'fd99::1:200/128' });
		}
		if (dm && m == 'DELETE') {
			if (!world.devices[dm[1]])
				return reply(404, { error: 'no such device' });
			delete world.devices[dm[1]];
			return reply(204, '');
		}
		return reply(404, { error: 'no such endpoint' });
	};

	return world;
}

return { make, BASE, GOOD_TOKEN, TWOFA_TOKEN, GOOD_CODE, DEVICE_LIMIT };
