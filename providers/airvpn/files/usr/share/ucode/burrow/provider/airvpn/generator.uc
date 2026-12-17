// SPDX-License-Identifier: MIT
// Fetch one device's WireGuard configuration through the common transport.
// format=json is only an envelope option: a single profile is plain text.

'use strict';

const API = require('burrow.provider.airvpn.api');
const CONF = require('burrow.provider.airvpn.conf');

// The generator's answer carries key material, and the error it returns for
// a refused profile may quote parts of it. So none of the service's text
// leaves this module: an error keeps its class and its retry hint, and its
// message is one of these.
const ERROR_TEXT = {
	network: 'the generator request failed',
	rate_limited: 'the generator is rate limiting requests; wait before trying again',
	session_expired: 'the session is no longer valid; sign in again',
	busy: 'the session changed while the generator was answering; try again',
	invalid_input: 'the generator request is not valid',
	provider: 'the generator returned an error'
};

function refused(r) {
	// An answer without an error envelope, such as not found, has no text.
	if (type(r) != 'object' || type(r.error) != 'object')
		return r;
	let code = (type(r.error.code) == 'string') ? r.error.code : 'provider';
	let e = { code: code, message: (code in ERROR_TEXT) ? ERROR_TEXT[code] : 'the generator request failed' };
	if (type(r.error.retry_after) == 'int' && r.error.retry_after > 0)
		e.retry_after = r.error.retry_after;
	return { ok: false, error: e };
}

function fetch(ctx, key, device_name, server_name) {
	let params = {
		protocols: 'wireguard_1_udp_1637',
		servers: server_name,
		device: device_name,
		system: 'other',
		wireguard_mtu: '1320',
		wireguard_persistent_keepalive: '15'
	};
	let r = API.get(ctx, 'generator', params, key, { format_last: true });
	if (!r.ok)
		return refused(r);
	if (r.json != null)
		return API.fail('provider', 'the generator returned JSON or several files, not one configuration');
	let body = (type(r.response) == 'object') ? r.response.body : null;
	// One configuration opens exactly an [Interface] and then a [Peer], by
	// the parser's own reading of section headers.
	let opened = CONF.sections(body);
	if (type(body) != 'string' || length(opened) != 2 || opened[0] != 'Interface' || opened[1] != 'Peer')
		return API.fail('provider', 'the generator did not return one WireGuard configuration');
	return { ok: true, text: body, headers: r.response.headers };
}

return { fetch };
