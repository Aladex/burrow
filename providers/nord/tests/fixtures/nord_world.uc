// SPDX-License-Identifier: MIT
// A scripted NordVPN API for the provider's tests: the two endpoints the
// provider uses, answering with the shapes the live API uses. A test asks for
// a fresh world (make(env, opts)) and sets world.scenario to make it
// misbehave:
//
//   'ok'              — everything works
//   'network_down'    — no response at all (status 0)
//   'rate_limited'    — Cloudflare's 429 page with Retry-After on every call
//   'server_error'    — 503 on every call
//   'session_expired' — the credentials call refuses every token (revoked)
//
// opts.servers replaces the server list (default: servers_sample.json, a
// trimmed real response). The list is served in pages the way the API pages
// it (limit/offset), and only when the request asks for WireGuard servers.
// Every request is recorded in world.log.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const SAMPLE = HERE + '/servers_sample.json';
const BASE = 'https://api.nordvpn.com/v1';

// The account. Long, unique values, so the suite's search for leaked secrets
// cannot match anything by accident.
const TOKEN = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const OTHER_TOKEN = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
const PRIVATE_KEY = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=';
// The OpenVPN service credentials the same call answers; the provider must
// never keep or show them.
const SERVICE_USER = 'svc-user-Qm3Rt8Wz1Yx6';
const SERVICE_PASSWORD = 'svc-pass-Hk7Nd2Lp5Vb9';
const CLOUDFLARE_429 = '<!DOCTYPE html><html><head><title>Access denied | api.nordvpn.com used Cloudflare to restrict access</title></head><body><h1>Error 1015</h1><p>You are being rate limited</p></body></html>';

function sample() {
	return json(readfile(SAMPLE));
}

function query_of(url) {
	let q = {};
	let i = index(url, '?');
	if (i < 0)
		return q;
	for (let part in split(substr(url, i + 1), '&')) {
		let eq = index(part, '=');
		if (eq > 0)
			q[substr(part, 0, eq)] = substr(part, eq + 1);
	}
	return q;
}

function make(env, opts) {
	let world = {
		scenario: 'ok',
		log: [],
		servers: (opts && opts.servers) ? opts.servers : sample(),
		// Tokens the account accepts; a test may revoke one.
		tokens: { [TOKEN]: true }
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let header = function(req, name) {
		for (let k, v in (req.headers || {}))
			if (lc(k) == lc(name))
				return v;
		return null;
	};

	world.respond = function(req) {
		push(world.log, req);
		let sc = world.scenario;
		if (sc == 'network_down')
			return null;
		if (sc == 'rate_limited')
			return reply(429, CLOUDFLARE_429, { 'retry-after': '60', 'content-type': 'text/html' });
		if (sc == 'server_error')
			return reply(503, '<html><body>503 Service Unavailable</body></html>');
		let url = req.url;
		if (url == BASE + '/users/services/credentials') {
			if (req.method != 'GET')
				return reply(405, { errors: { message: 'Method Not Allowed' } });
			let m = match('' + (header(req, 'Authorization') || ''), /^Basic (.+)$/);
			let creds = m ? b64dec(m[1]) : null;
			let tm = (type(creds) == 'string') ? match(creds, /^token:(.*)$/) : null;
			if (sc == 'session_expired' || !tm || !world.tokens[tm[1]])
				return reply(401, { errors: { code: 101301, message: 'Unauthorized' } });
			return reply(200, { id: 312, created_at: '', updated_at: '', username: SERVICE_USER,
				password: SERVICE_PASSWORD, nordlynx_private_key: PRIVATE_KEY });
		}
		if (index(url, BASE + '/servers?') == 0) {
			let q = query_of(url);
			if (q['filters[servers_technologies][identifier]'] != 'wireguard_udp')
				return reply(400, { errors: { message: 'the test API only serves the WireGuard list' } });
			let limit = int(q.limit || 0), offset = int(q.offset || 0);
			if (limit <= 0)
				return reply(400, { errors: { message: 'limit required' } });
			return reply(200, slice(world.servers, offset, offset + limit));
		}
		return reply(404, { errors: { message: 'Not Found' } });
	};
	return world;
}

return { make, sample, TOKEN, OTHER_TOKEN, PRIVATE_KEY, SERVICE_USER, SERVICE_PASSWORD, BASE };
