// SPDX-License-Identifier: MIT
// Account and device-list response shapes, kept apart from session policy.

'use strict';

const API = require('burrow.provider.airvpn.api');

function parse_userinfo(doc) {
	let u = (type(doc) == 'object' && type(doc.user) == 'object') ? doc.user : null;
	if (u == null || !API.plain(u.login) || !length(u.login) || length(u.login) > 128)
		return API.fail('provider', 'the service sent an account without a usable login');
	if (type(u.expiration_unix) != 'int' || u.expiration_unix <= 0)
		return API.fail('provider', 'the service sent an account without a usable expiry');
	if (type(doc.sessions) != 'array')
		return API.fail('provider', 'the service sent an account without a session list');
	return { ok: true, account: {
		name: u.login,
		plan: (u.premium === true) ? 'Premium' : 'Free',
		expires_at: u.expiration_unix,
		session_count: sprintf('%d of 5', length(doc.sessions))
	} };
}

function fetch(ctx, key, during_login) {
	let r = API.get(ctx, 'userinfo', {}, key, { login: during_login === true });
	if (!r.ok)
		return r;
	return parse_userinfo(r.json);
}

function devices(ctx) {
	let key = API.session(ctx);
	if (key == null)
		return API.fail('not_logged_in', 'sign in first');
	return API.get(ctx, 'devices', {}, key);
}

return { parse_userinfo, fetch, devices };
