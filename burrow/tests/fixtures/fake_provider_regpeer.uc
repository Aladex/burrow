// SPDX-License-Identifier: MIT
// The fake provider with its peer bound to the instance's registration, the
// way a service's peer is whose devices carry a preshared key of their own:
// peer() carries the key of the device the instance holds, read from the
// registrations the core holds for the account (ctx.account_registrations()),
// and is refused, offline, while the instance holds none. Registration,
// servers, sessions and everything else are the fake provider's own.
//
// With global.FAKE_PEER_ONLINE set, peer() also makes a request of its own:
// on every call when it is true, or only on the calls one refusal kind
// names: 'undeclared' (a hop mode the provider does not offer), 'uncarried'
// (a server that does not carry the mode), 'no-entry' (a mode whose entry
// the core selects, asked without one) and 'has-entry' (an entry server for
// a mode that takes none). With global.FAKE_PEER_PREREFUSAL set, the
// refusal before any registration carries that error code instead of
// invalid_input. The contract suite must let none of them through, and a
// run with each set is how that is checked.

'use strict';

const base = require('fake_provider');

const BASE = 'https://api.fake.invalid';

function fail(code, message) {
	return { ok: false, error: { code: code, message: message } };
}

// The preshared key of a device: its name, padded to the 32 bytes a
// WireGuard key holds. Test-only, and the key of no other device.
function psk_of(device) {
	return b64enc(substr(sprintf('%-32s', 'psk of device ' + device), 0, 32));
}

// The device the instance holds a registration for: its id, or a refusal.
function device_of(ctx) {
	if (type(ctx.account_registrations) != 'function')
		return fail('provider', 'this core does not say which devices the account holds');
	let held = ctx.account_registrations();
	if (held == null)
		return fail('provider', 'the registration store cannot be read');
	for (let h in held)
		if (h.instance == ctx.instance && h.id != null)
			return h.id;
	return fail(global.FAKE_PEER_PREREFUSAL || 'invalid_input', 'this instance holds no device; register one first');
}

// The hop modes of the fake provider and how each reaches its exit.
const MODES = { standard: 'none', double: 'fixed', multi: 'select' };

// Whether this peer() call reaches the network, as global.FAKE_PEER_ONLINE
// says: judged the way the fake provider refuses a call, in its order.
function online(server, hop_mode, entry) {
	let when = global.FAKE_PEER_ONLINE;
	if (when === true)
		return true;
	if (!exists(MODES, hop_mode))
		return when == 'undeclared';
	if (type(server) != 'object' || index(server.hop_modes || [], hop_mode) < 0)
		return when == 'uncarried';
	if (MODES[hop_mode] == 'select')
		return (entry == null) ? (when == 'no-entry') : false;
	return (entry != null) ? (when == 'has-entry') : false;
}

function peer(ctx, server, hop_mode, entry) {
	if (!(type(ctx.instance) == 'string' && length(ctx.instance)))
		return fail('invalid_input', 'this call is about an instance and got an account-wide context');
	if (online(server, hop_mode, entry))
		ctx.http({ method: 'GET', url: BASE + '/v1/devices' });
	let device = device_of(ctx);
	if (type(device) != 'string')
		return device;
	let res = base.peer(ctx, server, hop_mode, entry);
	if (res.ok === true)
		res.peer.preshared_key = psk_of(device);
	return res;
}

return {
	...base,
	id: 'regpeer',
	name: 'Fake VPN (peer bound to its device)',
	peer
};
