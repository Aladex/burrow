// SPDX-License-Identifier: MIT
// The offline 'local' provider with transports (capabilities.transports):
// 'stealth' over proton-tls and 'wrapped' over udp2tcp, both answered at port
// 443 of the address the peer enters at. For the core's own tests.
//
// Every peer() call is recorded in global.RELAYED_CALLS as the list of its
// arguments after the server: [ hop_mode, entry id or null, transport… ], so
// a test sees whether a transport was passed at all. global.RELAYED_ANSWER
// replaces the `relay` of the answer; null in it leaves the field out.

'use strict';

const base = require('burrow.provider.local');

function peer(ctx, server, hop_mode, ...rest) {
	if (type(global.RELAYED_CALLS) == 'array')
		push(global.RELAYED_CALLS, [ hop_mode, rest[0] ? rest[0].id : null, ...slice(rest, 1) ]);
	let res = base.peer(ctx, server, hop_mode, rest[0]);
	if (!res.ok || length(rest) < 2)
		return res;
	let relay = { host: res.peer.endpoint_host, port: 443 };
	if (exists(global, 'RELAYED_ANSWER'))
		relay = global.RELAYED_ANSWER;
	if (relay != null)
		res.peer.relay = relay;
	return res;
}

return {
	...base,
	id: 'relayed',
	name: 'Local test provider with transports',
	capabilities: { ...base.capabilities,
		transports: [ { id: 'stealth', mode: 'proton-tls' }, { id: 'wrapped', mode: 'udp2tcp' } ] },
	peer
};
