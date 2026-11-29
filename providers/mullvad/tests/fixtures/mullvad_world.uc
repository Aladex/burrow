// SPDX-License-Identifier: MIT
// A scripted Mullvad API for the provider's tests. The relay lists are the
// trimmed real responses in burrow/tests/fixtures/mullvad_*_sample.json; the
// account endpoints answer with the shapes of the official app's API code
// (mullvad/mullvadvpn-app at a28986ad: mullvad-api/src/{access,device,lib}.rs)
// and the error bodies seen live ({ code, error } and { code, detail }).
//
// A test asks for a fresh world (make(env, opts)) and sets world.scenario:
//
//   'ok'              — everything works; the account holds at most five
//                       devices and refuses a sixth with MAX_DEVICES_REACHED
//   'network_down'    — no response at all (status 0)
//   'server_error'    — 503 on every call
//   'rate_limited'    — 429 with Retry-After on every call
//   'session_expired' — the account number is refused (INVALID_ACCOUNT) and
//                       every access token with it (INVALID_ACCESS_TOKEN)
//   'device_limit'    — a new device is refused with MAX_DEVICES_REACHED
//   'no_www'          — the www relay list (multihop ports) answers 404
//
// opts: { account_expiry: epoch (default now + 30 days), token_ttl: seconds
// (default 3600), bare_addresses: answer device addresses without a prefix }.
// Every request is recorded in world.log.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const SAMPLES = HERE + '/../../../../burrow/tests/fixtures';
const BASE = 'https://api.mullvad.net';

// The account. Long, unique values, so the suite's search for leaked secrets
// cannot match anything by accident.
const ACCOUNT = '7362918450627319';
const OTHER_ACCOUNT = '9081726354637281';
const DEVICE_LIMIT = 5;

function relays() {
	return json(readfile(SAMPLES + '/mullvad_relays_sample.json'));
}

function www() {
	return json(readfile(SAMPLES + '/mullvad_www_relays_sample.json'));
}

// RFC 3339 for an epoch, the way the API writes timestamps.
function rfc3339(t) {
	let z = int(t / 86400) + 719468;
	let era = int((z >= 0 ? z : z - 146096) / 146097);
	let doe = z - era * 146097;
	let yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365);
	let y = yoe + era * 400;
	let doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100));
	let mp = int((5 * doy + 2) / 153);
	let d = doy - int((153 * mp + 2) / 5) + 1;
	let m = mp + (mp < 10 ? 3 : -9);
	if (m <= 2)
		y++;
	let s = t % 86400;
	return sprintf('%04d-%02d-%02dT%02d:%02d:%02d+00:00', y, m, d, int(s / 3600), int((s % 3600) / 60), s % 60);
}

function make(env, opts) {
	opts = opts || {};
	let now = function() { return env.now(); };
	let world = {
		scenario: 'ok',
		log: [],
		account_expiry: (opts.account_expiry != null) ? opts.account_expiry : now() + 30 * 86400,
		token_ttl: opts.token_ttl || 3600,
		tokens: {},
		devices: [],
		serial: 0,
		relays: relays(),
		www: www()
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let err = function(status, code, text, key) {
		let b = { code: code };
		b[key || 'error'] = text;
		return reply(status, b, { 'content-type': 'application/json' });
	};
	let bearer = function(req) {
		for (let k, v in (req.headers || {}))
			if (lc(k) == 'authorization') {
				let m = match('' + v, /^Bearer (.+)$/);
				return m ? m[1] : null;
			}
		return null;
	};
	let device_answer = function(d, with_addresses) {
		let out = { id: d.id, name: d.name, pubkey: d.pubkey, hijack_dns: false, created: d.created };
		if (with_addresses) {
			out.ipv4_address = d.ipv4;
			out.ipv6_address = d.ipv6;
		}
		return out;
	};
	let find = function(id) {
		for (let i = 0; i < length(world.devices); i++)
			if (world.devices[i].id == id)
				return i;
		return -1;
	};

	world.respond = function(req) {
		push(world.log, req);
		let sc = world.scenario;
		if (sc == 'network_down')
			return null;
		if (sc == 'rate_limited')
			return reply(429, { code: 'THROTTLED', detail: 'Request was throttled.' },
				{ 'retry-after': '30', 'content-type': 'application/json' });
		if (sc == 'server_error')
			return reply(503, '<html><body>503 Service Unavailable</body></html>', { 'content-type': 'text/html' });
		let url = req.url, m = req.method;

		// The public relay lists.
		if (url == BASE + '/app/v1/relays' && m == 'GET')
			return reply(200, sprintf('%J', world.relays), { 'content-type': 'application/json' });
		if (url == BASE + '/www/relays/wireguard/' && m == 'GET')
			return (sc == 'no_www') ? reply(404, '<html>Not Found</html>')
				: reply(200, sprintf('%J', world.www), { 'content-type': 'application/json' });

		// The access token.
		if (url == BASE + '/auth/v1/token') {
			if (m != 'POST')
				return err(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.', 'detail');
			let n = (type(req.body) == 'object') ? req.body.account_number : null;
			if (sc == 'session_expired' || n != ACCOUNT)
				return err(400, 'INVALID_ACCOUNT', 'Bad account number');
			world.serial++;
			let t = sprintf('mva_%d_9f3c1e7b5a2d4806', world.serial);
			world.tokens[t] = now() + world.token_ttl;
			return reply(200, { access_token: t, expiry: rfc3339(world.tokens[t]) });
		}

		// Everything below is the account's, behind its access token.
		if (index(url, BASE + '/accounts/v1/') != 0)
			return err(404, 'NOT_FOUND', 'Not found.', 'detail');
		let t = bearer(req);
		if (t == null)
			return err(401, 'NOT_AUTHENTICATED', 'Authentication credentials were not provided.', 'detail');
		if (sc == 'session_expired' || world.tokens[t] == null || world.tokens[t] <= now())
			return err(401, 'INVALID_ACCESS_TOKEN', 'Incorrect authentication credentials.', 'detail');

		if (url == BASE + '/accounts/v1/accounts/me' && m == 'GET')
			return reply(200, { id: 'b8e1f8a6-4c1d-4a8e-9f0e-3d2c1b0a9f8e', expiry: rfc3339(world.account_expiry) });

		let path = substr(url, length(BASE + '/accounts/v1/devices'));
		if (index(url, BASE + '/accounts/v1/devices') != 0)
			return err(404, 'NOT_FOUND', 'Not found.', 'detail');
		if (path == '') {
			if (m == 'GET')
				return reply(200, map(world.devices, (d) => device_answer(d, false)));
			if (m != 'POST')
				return err(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.', 'detail');
			let pk = (type(req.body) == 'object') ? req.body.pubkey : null;
			if (type(pk) != 'string' || !match(pk, /^[A-Za-z0-9+\/]{43}=$/))
				return err(400, 'INVALID_PUBKEY', 'Invalid public key.');
			for (let d in world.devices)
				if (d.pubkey == pk)
					return err(400, 'PUBKEY_IN_USE', 'The public key is already registered to a device.');
			if (sc == 'device_limit' || length(world.devices) >= DEVICE_LIMIT)
				return err(400, 'MAX_DEVICES_REACHED', 'Maximum number of devices reached.');
			world.serial++;
			let n = world.serial;
			let d = { id: sprintf('e3a1c07d-%04d-4f5b-8a9c-1d2e3f4a5b6c', n),
				name: [ 'happy seagull', 'brave otter', 'quiet lynx', 'calm heron', 'swift fox', 'bold crane' ][n % 6],
				pubkey: pk, created: rfc3339(now()),
				ipv4: sprintf('10.66.%d.%d/32', int(n / 250), n % 250 + 2),
				ipv6: sprintf('fc00:bbbb:bbbb:bb01::3:%x/128', n) };
			if (opts.bare_addresses) {
				d.ipv4 = split(d.ipv4, '/')[0];
				d.ipv6 = split(d.ipv6, '/')[0];
			}
			push(world.devices, d);
			return reply(201, device_answer(d, true));
		}
		let pm = match(path, /^\/([^\/]+)(\/pubkey)?$/);
		if (!pm)
			return err(404, 'NOT_FOUND', 'Not found.', 'detail');
		let i = find(pm[1]);
		if (i < 0)
			return err(404, 'DEVICE_NOT_FOUND', 'The device was not found.');
		if (pm[2]) {
			if (m != 'PUT')
				return err(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.', 'detail');
			let pk = (type(req.body) == 'object') ? req.body.pubkey : null;
			if (type(pk) != 'string' || !match(pk, /^[A-Za-z0-9+\/]{43}=$/))
				return err(400, 'INVALID_PUBKEY', 'Invalid public key.');
			world.devices[i].pubkey = pk;
			return reply(200, device_answer(world.devices[i], true));
		}
		if (m == 'GET')
			return reply(200, device_answer(world.devices[i], false));
		if (m == 'DELETE') {
			splice(world.devices, i, 1);
			return reply(204, '');
		}
		return err(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.', 'detail');
	};
	return world;
}

return { make, relays, www, rfc3339, ACCOUNT, OTHER_ACCOUNT, DEVICE_LIMIT, BASE };
