// SPDX-License-Identifier: MIT
// The MTU a connect writes on the tunnel's interface, for tests/netns/mtu.sh:
// the automatic one, or -D mtu=N as the instance's own.

'use strict';

import { cursor } from 'uci';
const A = require('burrow.apply');

global.MOCK_UCI = {
	burrow: { a: { '.type': 'instance', account: 'x', interface: 'pv_a', enabled: '1', ...(global.mtu ? { mtu: global.mtu } : {}) } },
	network: { pv_a: { '.type': 'interface', proto: 'wireguard' }, wan: { '.type': 'interface', proto: 'static' } },
	firewall: { z: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1' } }
};
let uci = cursor();
A.write_relay(uci, 'pv_a', { id: 'S#1' }, { public_key: 'x', endpoint_host: '192.0.2.1', endpoint_port: 51820, allowed_ips: [ '0.0.0.0/0' ] },
	require('burrow.common').load_settings(uci, 'a'), null);
print(uci.get('network', 'pv_a', 'mtu') || 1420, '\n');
