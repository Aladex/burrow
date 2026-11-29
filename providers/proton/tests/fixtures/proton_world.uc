// SPDX-License-Identifier: MIT
// A scripted Proton VPN API for the provider's tests: the endpoints the
// provider uses, answering with the shapes and codes the live API was
// measured to use. A test asks for a fresh world (make(env), env.now() being
// the test's clock) and sets world.scenario to make it misbehave:
//
//   'ok'              — everything works
//   'network_down'    — no response at all (status 0)
//   'rate_limited'    — 429 with Retry-After on every call
//   'server_error'    — 503 on every call
//   'session_expired' — every authenticated call and the refresh answer 401
//
// SRP itself is the browser's business; the world only checks that the proof
// it is sent is the one it expects for the SRP session it handed out, which is
// what the real server's check amounts to from the provider's side.
//
// The world keeps its own state (sessions, certificates) and records every
// request in world.log, so a test can assert on what was actually sent.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const BASE = 'https://api.protonvpn.ch';
// The server list is the trimmed real /vpn/logicals response the core's
// cache tests use.
const LOGICALS_FILE = HERE + '/../../../../burrow/tests/fixtures/logicals_sample.json';

// Accounts. Long and unique values, so the suite's search for leaked
// secrets cannot match anything by accident.
const USER = 'router-owner@example.invalid';
const USER_2FA = 'router-owner-2fa@example.invalid';
const GOOD_PROOF = 'Q2xpZW50UHJvb2ZGb3JUaGVTY3JpcHRlZFdvcmxkMDE=';
const EPHEMERAL = 'Q2xpZW50RXBoZW1lcmFsRm9yVGhlU2NyaXB0ZWRXb3JsZA==';
const SERVER_PROOF = 'U2VydmVyUHJvb2ZGcm9tVGhlU2NyaXB0ZWRXb3JsZA==';
const GOOD_CODE = '271828';
const MODULUS = '-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nbW9kdWx1cw==\n-----END PGP SIGNATURE-----';

const BADCREDS = 'Incorrect login credentials. Please try again.';
const WRONGCODE = 'Incorrect code. Please try again.';

function make(env, opts) {
	let now = (env && env.now) ? env.now : time;
	let seq = 0;
	let world = {
		scenario: 'ok',
		srp: {},            // SRPSession -> username
		sessions: {},       // access token -> { uid, refresh, twofa }
		refresh: {},        // refresh token -> access token
		certs: {},          // serial -> { serial, key, expires, device, superseded }
		pages: [],          // the query of every certificate-listing request
		log: [],
		access_ttl: (opts && opts.access_ttl) ? opts.access_ttl : 30 * 86400,
		logicals: (opts && opts.logicals) ? opts.logicals : null
	};

	let reply = function(status, body, headers) {
		return { status: status, body: body, headers: headers || {} };
	};
	let proton_error = function(status, code, error) {
		return reply(status, { Code: code, Error: error });
	};
	let header = function(req, name) {
		for (let k, v in (req.headers || {}))
			if (lc(k) == lc(name))
				return v;
		return null;
	};
	let session_of = function(req) {
		let m = match('' + (header(req, 'Authorization') || ''), /^Bearer (.+)$/);
		let s = m ? world.sessions[m[1]] : null;
		return (s && header(req, 'x-pm-uid') == s.uid) ? m[1] : null;
	};
	let new_session = function(twofa) {
		seq++;
		let access = sprintf('access-%d-Kq7Wn2Rt9Yv4Lp6Zs3Xb', seq);
		let refresh = sprintf('refresh-%d-Hm5Jd8Gf1Cs0Vn7Qa2Ew', seq);
		let uid = sprintf('uid-%d-Tz4Ux6Pk9Oi3', seq);
		world.sessions[access] = { uid: uid, refresh: refresh, twofa: twofa };
		world.refresh[refresh] = access;
		return { UID: uid, AccessToken: access, RefreshToken: refresh };
	};
	let cert_record = function(c) {
		return { SerialNumber: c.serial, DeviceName: c.device, ExpirationTime: c.expires,
			ClientKey: c.key, Mode: 'persistent' };
	};
	let days_of = function(d) {
		let m = match('' + d, /^([0-9]+) (days|minutes)$/);
		if (!m)
			return null;
		return (m[2] == 'days') ? int(m[1]) * 86400 : int(m[1]) * 60;
	};

	world.respond = function(req) {
		push(world.log, req);
		let sc = world.scenario;
		if (sc == 'network_down')
			return null;
		if (sc == 'rate_limited')
			return reply(429, { Error: 'Too many recent requests. Please wait a while.' },
				{ 'Retry-After': '45' });
		if (sc == 'server_error')
			return reply(503, '<html>Service unavailable</html>');

		// The client-version sources, off Proton's API.
		if (index(req.url, 'versions.yml') >= 0)
			return reply(200, 'version: 4.19.0\nstability: stable\n---\nversion: 4.18.2\n');
		if (index(req.url, 'api.github.com') >= 0)
			return reply(200, [ { name: 'v4.18.2' }, { name: 'v4.9.0' }, { name: 'v4.19.0' },
				{ name: 'v4.18.2' }, { name: 'v4.20.0-rc1' } ]);

		if (index(req.url, BASE + '/') != 0)
			return reply(404, { Code: 404, Error: 'no such host in this world' });
		// Proton refuses a request without a well-formed client version.
		let av = header(req, 'x-pm-appversion');
		if (av == null)
			return proton_error(400, 5002, 'Missing app version');
		if (!match(av, /^linux-vpn-[a-z0-9-]+@[0-9]+\.[0-9]+\.[0-9]+$/))
			return proton_error(400, 2064, 'Invalid app version');

		let path = substr(req.url, length(BASE));
		let m = req.method;
		let b = req.body || {};

		if (m == 'POST' && path == '/auth/info') {
			if (b.Username != USER && b.Username != USER_2FA)
				return proton_error(422, 8002, 'This username does not exist. Please try again.');
			let srp = sprintf('srp-session-%d', ++seq);
			world.srp[srp] = b.Username;
			return reply(200, { Code: 1000, Version: 4, Modulus: MODULUS,
				ServerEphemeral: 'c2VydmVyLWVwaGVtZXJhbA==', Salt: 'c2FsdA==', SRPSession: srp });
		}
		if (m == 'POST' && path == '/auth') {
			let user = world.srp[b.SRPSession];
			if (!user || user != b.Username || b.ClientProof != GOOD_PROOF || b.ClientEphemeral != EPHEMERAL)
				return proton_error(422, 8002, BADCREDS);
			delete world.srp[b.SRPSession];
			let twofa = (user == USER_2FA);
			let s = new_session(twofa);
			s.Code = 1000;
			s.ExpiresIn = world.access_ttl;
			s.Scope = twofa ? 'twofactor' : 'full';
			s.ServerProof = SERVER_PROOF;
			s['2FA'] = { Enabled: twofa ? 1 : 0 };
			return reply(200, s);
		}
		if (m == 'POST' && path == '/auth/refresh') {
			if (sc == 'session_expired')
				return proton_error(401, 10013, 'Invalid refresh token');
			let access = world.refresh[b.RefreshToken];
			if (!access || !world.sessions[access] || world.sessions[access].uid != b.UID)
				return proton_error(422, 10013, 'Invalid refresh token');
			let old = world.sessions[access];
			delete world.refresh[b.RefreshToken];
			delete world.sessions[access];
			let s = new_session(old.twofa);
			world.sessions[s.AccessToken].uid = old.uid;
			s.UID = old.uid;
			s.Code = 1000;
			s.ExpiresIn = world.access_ttl;
			s.Scope = 'full';
			return reply(200, s);
		}

		// Everything below needs a session.
		let token = session_of(req);
		if (sc == 'session_expired' || !token)
			return proton_error(401, 401, 'Invalid access token');
		let sess = world.sessions[token];

		if (m == 'POST' && path == '/auth/2fa') {
			if (b.TwoFactorCode != GOOD_CODE)
				return proton_error(422, 8002, WRONGCODE);
			sess.twofa = false;
			return reply(200, { Code: 1000, Scope: 'full' });
		}
		if (m == 'DELETE' && path == '/auth') {
			delete world.refresh[sess.refresh];
			delete world.sessions[token];
			return reply(200, { Code: 1000 });
		}
		if (sess.twofa)
			return proton_error(403, 9101, 'Two-factor authentication required');

		if (m == 'GET' && path == '/vpn/logicals')
			return reply(200, world.logicals || readfile(LOGICALS_FILE));
		if (m == 'GET' && path == '/vpn')
			return reply(200, { Code: 1000, VPN: { PlanTitle: 'VPN Plus', PlanName: 'vpnplus',
				MaxTier: 2, MaxConnect: 10, Name: 'legacy-openvpn-user-Zx81',
				Password: 'legacy-openvpn-password-Yw72' } });
		if (m == 'POST' && path == '/vpn/v1/certificate') {
			let key = b.ClientPublicKey;
			if (type(key) != 'string' || !match(key, /^-----BEGIN PUBLIC KEY-----/))
				return proton_error(400, 2001, 'Invalid public key');
			let life = days_of(b.Duration);
			if (life == null)
				return proton_error(400, 2001, 'Invalid duration');
			let held = null;
			for (let s, c in world.certs)
				if (c.key == key && !c.superseded)
					held = c;
			if (held && !b.Renew)
				return proton_error(409, 2500, 'ClientPublicKey conflict');
			if (held)
				held.superseded = true;
			let serial = sprintf('%d', 900000 + (++seq));
			let t = now();
			world.certs[serial] = { serial: serial, key: key, expires: t + life,
				device: b.DeviceName || '', superseded: false };
			return reply(200, { Code: 1000, SerialNumber: serial, ExpirationTime: t + life,
				RefreshTime: t + int(life * 3 / 4), Mode: b.Mode || 'session',
				ClientKey: key, ServerPublicKey: 'unused' });
		}
		if (m == 'DELETE' && path == '/vpn/v1/certificate')
			return proton_error(403, 9100, 'The access token has no access to this resource');
		// Paged like the API: newest first, at most Limit per page, and a
		// page that starts after BeginID, the last serial of the one before.
		if (m == 'GET' && index(path, '/vpn/v1/certificate/all?') == 0) {
			let q = {};
			for (let kv in split(substr(path, length('/vpn/v1/certificate/all?')), '&')) {
				let p = split(kv, '=');
				q[p[0]] = p[1];
			}
			push(world.pages, q);
			let all = [];
			for (let s, c in world.certs)
				if (!c.superseded)
					push(all, c);
			sort(all, function(a, b) { return int(b.serial) - int(a.serial); });
			let start = 0;
			if (q.BeginID != null) {
				start = length(all);
				for (let i, c in all)
					if (c.serial == q.BeginID)
						start = i + 1;
			}
			let limit = int(q.Limit || 50);
			let out = [];
			for (let i = start; i < length(all) && length(out) < limit; i++)
				push(out, cert_record(all[i]));
			return reply(200, { Code: 1000, Certificates: out });
		}
		return proton_error(404, 404, 'no such endpoint');
	};

	return world;
}

return { make, BASE, USER, USER_2FA, GOOD_PROOF, EPHEMERAL, SERVER_PROOF, GOOD_CODE,
	MODULUS, BADCREDS, WRONGCODE, LOGICALS_FILE };
