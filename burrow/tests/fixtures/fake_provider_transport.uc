// SPDX-License-Identifier: MIT
// The fake provider with a transport beside plain UDP: 'wrapped', the same
// service answered over TCP at port 8443 of the address the peer enters at.
//
// With global.FAKE_TRANSPORT_BREAKS set, peer() breaks one rule, and the
// contract suite must say which: 'unasked' (a relay answered to a call that
// asked for no transport), 'missing' (none answered to one that did), 'name'
// (its host a name), 'online' (a request of its own when a transport is
// asked for), 'undeclared' (a transport the provider does not offer is
// answered as plain UDP), 'other-key' (a key that is not the server's),
// 'other-host' or 'other-port' (an endpoint that is not its key's).
//
// With global.FAKE_TRANSPORT_MODES the transport carries only those hop modes
// and says so; 'uncarried' then answers the others all the same, and
// 'uncarried-code' refuses them with another error.

'use strict';

const base = require('fake_provider');

function peer(ctx, server, hop_mode, entry, transport) {
	let breaks = global.FAKE_TRANSPORT_BREAKS;
	if (transport != null && transport != 'wrapped')
		return (breaks == 'undeclared') ? base.peer(ctx, server, hop_mode, entry)
			: { ok: false, error: { code: 'invalid_input', message: 'unknown transport ' + transport } };
	let only = global.FAKE_TRANSPORT_MODES;
	if (transport != null && only != null && index(only, hop_mode) < 0 && breaks != 'uncarried')
		return { ok: false, error: { code: (breaks == 'uncarried-code') ? 'unsupported' : 'invalid_input',
			message: transport + ' does not carry hop mode ' + hop_mode } };
	if (transport != null && breaks == 'online')
		ctx.http({ method: 'GET', url: 'https://api.fake.invalid/v1/relays' });
	let res = base.peer(ctx, server, hop_mode, entry);
	if (!res.ok || (transport == null && breaks != 'unasked') || breaks == 'missing')
		return res;
	res.peer.relay = { host: (breaks == 'name') ? 'relay.fake.invalid' : res.peer.endpoint_host, port: 8443 };
	if (breaks == 'other-key')
		res.peer.public_key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
	if (breaks == 'other-host')
		res.peer.endpoint_host = '203.0.113.254';
	if (breaks == 'other-port')
		res.peer.endpoint_port = 1;
	return res;
}

return {
	...base,
	id: 'transport',
	name: 'Fake VPN (with a transport)',
	capabilities: { ...base.capabilities, transports: [ { id: 'wrapped', mode: 'udp2tcp',
		...(global.FAKE_TRANSPORT_MODES ? { hop_modes: global.FAKE_TRANSPORT_MODES } : {}) } ] },
	peer
};
