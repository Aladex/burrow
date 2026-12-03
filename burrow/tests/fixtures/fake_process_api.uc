// SPDX-License-Identifier: MIT
// The scripted HTTP API behind the fake process provider: an OAuth device
// authorization (RFC 8628) answered over form-encoded requests, a location
// list and short-lived proxy credentials, the shape of a service whose tunnel
// is a userspace engine rather than a WireGuard peer. Scenarios as in
// fake_api.uc:
//
//   'ok', 'network_down', 'rate_limited', 'server_error', 'session_expired'
//
// The device flow is scripted per device code: the first poll answers
// authorization_pending, the next one issues the token, as a user who
// confirms the code in the browser between two polls. A code a test marks
// expired (world.expire(code)) answers expired_token. Every issue of
// credentials hands out a new password, so the suite can see the revision
// follow it; with world.same_credentials set it hands out the same one,
// unless the request asks for a new app id.
//
// Polling speed is enforced as RFC 8628 §3.5 describes: a poll that comes
// sooner than the current interval after the previous one answers slow_down,
// and every slow_down adds five seconds to the interval. With
// opts.slow_down_first the first poll of every code answers slow_down too, so
// a client must take the longer interval to finish at all.

'use strict';

const BASE = 'https://api.fakeproc.invalid';
const AUTH = 'https://auth.fakeproc.invalid';
const CLIENT_ID = 'fakeproc-cli';

// The Basic header the token endpoint requires: the client id and an empty
// secret, base64("fakeproc-cli:").
const CLIENT_BASIC = 'Basic ' + b64enc(CLIENT_ID + ':');

function make(env, opts) {
	let now = (env && env.now) ? env.now : time;
	let slow_first = (type(opts) == 'object' && opts.slow_down_first === true);
	let seq = 0;
	let world = {
		scenario: 'ok',
		codes: {},            // device_code -> { user_code, polls, expired, confirmed }
		tokens: {},           // access token -> true
		issued: 0,            // credentials handed out
		cred_requests: [],    // the body of every credentials request
		same_credentials: false,   // set: the same password again, unless a new app id is asked for
		calls: 0,
		forms: []             // every form body the API received, for the tests
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let bearer = function(req) {
		let a = req.headers ? (req.headers['Authorization'] || req.headers['authorization']) : null;
		let m = a ? match(a, /^Bearer (.+)$/) : null;
		return (m && world.tokens[m[1]]) ? m[1] : null;
	};

	world.expire = function(code) {
		if (world.codes[code])
			world.codes[code].expired = true;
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
		if (req.form != null)
			push(world.forms, req.form);

		if (req.method == 'POST' && req.url == AUTH + '/oauth/device_authorization') {
			let f = req.form || {};
			if (f.client_id != CLIENT_ID || f.response_type != 'device_code')
				return reply(400, { error: 'invalid_client' });
			let code = sprintf('dc-%d-Vy52Kq19Lw77Rt30', ++seq);
			world.codes[code] = { user_code: sprintf('WXYZ-%04d', seq), polls: 0, expired: false,
				interval: 10, last_poll: null, slowed: false };
			return reply(200, { device_code: code, user_code: world.codes[code].user_code,
				verification_uri: AUTH + '/device',
				verification_uri_complete: AUTH + '/device?user_code=' + world.codes[code].user_code,
				expires_in: 1799, interval: 10 });
		}
		if (req.method == 'POST' && req.url == AUTH + '/oauth/token') {
			let a = req.headers ? (req.headers['Authorization'] || req.headers['authorization']) : null;
			if (a != CLIENT_BASIC)
				return reply(401, { error: 'invalid_client' });
			let f = req.form || {};
			let c = world.codes[f.device_code];
			if (f.grant_type != 'device_code' || !c)
				return reply(400, { error: 'invalid_grant' });
			if (c.expired)
				return reply(400, { error: 'expired_token' });
			let t_now = now();
			let early = (c.last_poll != null && t_now - c.last_poll < c.interval);
			if (early || (slow_first && !c.slowed)) {
				c.slowed = true;
				c.interval += 5;
				c.last_poll = t_now;
				return reply(400, { error: 'slow_down' });
			}
			c.last_poll = t_now;
			c.polls++;
			if (c.polls < 2)
				return reply(400, { error: 'authorization_pending' });
			delete world.codes[f.device_code];
			let t = sprintf('at-%d-Pc63Hs28Mx45Ud17', ++seq);
			world.tokens[t] = true;
			return reply(200, { access_token: t, token_type: 'bearer', expires_in: 30 * 86400, scope: 'trust' });
		}

		// Everything below needs the access token.
		let t = bearer(req);
		if (sc == 'session_expired' || !t)
			return reply(401, { error: 'unauthorized' });
		if (req.method == 'GET' && req.url == BASE + '/v1/locations')
			return reply(200, { locations: [
				{ id: 'de-fra', city: 'Frankfurt', cc: 'DE', ip: '192.0.2.10', host: 'de-fra-01.vpn.fakeproc.invalid' },
				{ id: 'nl-ams', city: 'Amsterdam', cc: 'NL', ip: '192.0.2.20', host: 'nl-ams-01.vpn.fakeproc.invalid' },
				{ id: 'se-sto', city: 'Stockholm', cc: 'SE', ip: '192.0.2.30', host: 'se-sto-01.vpn.fakeproc.invalid' }
			] });
		if (req.method == 'POST' && req.url == BASE + '/v1/credentials') {
			world.issued++;
			push(world.cred_requests, req.body);
			let fresh_app = (type(req.body) == 'object' && req.body.new_app_id === true);
			if (world.same_credentials && !fresh_app)
				return reply(200, { credentials: 'pw-same-Gb84Fn26Ej53Zk91', expires_in: 7 * 86400 });
			return reply(200, { credentials: sprintf('pw-%d-Gb84Fn26Ej53Zk91', world.issued),
				expires_in: 7 * 86400 });
		}
		return reply(404, { error: 'no such endpoint' });
	};

	return world;
}

return { make, BASE, AUTH, CLIENT_ID, CLIENT_BASIC };
