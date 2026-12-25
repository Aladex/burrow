// SPDX-License-Identifier: MIT
// One call into burrow.source for tests/netns/source.sh: the table is loaded
// for one tunnel, or the flows that were refused begin anew.
//
//   -D cmd=sync [-D masq=0] [-D open=1]
//   -D cmd=release   prints the addresses that would be given to the kernel
//   -D cmd=release -D real=1   gives them to it

'use strict';

import { cursor } from 'uci';
const S = require('burrow.source');

S.io.open = () => global.open != null;
let on = (global.masq == null) ? '1' : '0';
global.MOCK_UCI = {
	burrow: { a: { '.type': 'instance', '.name': 'a', account: 'x', interface: 'pv_a', enabled: '1' } },
	network: { pv_a: { '.type': 'interface', '.name': 'pv_a', proto: 'wireguard', vpn_type: 'burrow',
		addresses: [ '10.2.0.2/32', '2001:db8:a::2/128' ] } },
	firewall: { z: { '.type': 'zone', '.name': 'z', name: 'pv_a', network: [ 'pv_a' ], masq: on, masq6: on } }
};
if (global.cmd == 'sync')
	exit(S.sync() ? 0 : 1);
let l = [];
let real = S.io.forget;
S.io.forget = function(a) { push(l, a); return (global.real == null) || real(a); };
S.release();
print(join(' ', sort(l)), '\n');
