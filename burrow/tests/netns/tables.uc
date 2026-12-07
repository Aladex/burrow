// SPDX-License-Identifier: MIT
// The guard tables burrow.guards renders, written for tests/netns/tables.sh
// to load with each nft it is given: the full and the minimal batch, for a
// model that fills every set (IPv4 and IPv6, engines, local networks, a
// claim not committed, one with its VPN DNS off) and for one that leaves
// every set it can empty (a cold boot).
//
//   -D dir=<directory>   one file per table: <name>.nft

'use strict';

import { writefile } from 'fs';

const G = require('burrow.guards');

const FULL = {
	epoch: 11,
	uid: 427,
	claims: [
		{ instance: 'main', dev: 'br-guest', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
		{ instance: 'main', dev: 'br-iot', tun: 'pv_main', dns4: '94.140.14.14', committed: false },
		{ instance: 'kids', dev: 'br-kids', tun: 'pv_kids', dns4: null, dns_off: true, committed: true }
	],
	engines: [
		{ instance: 'main', bound_if: 'ds-wan', endpoints: [ { addr: '185.199.0.10', port: 443 } ],
			envelope: [ { dev: 'eth1', family: 'ipv6', addr: '2001:db8::af7', proto: 4 } ] },
		{ instance: 'kids', bound_if: 'eth2', endpoints: [ { addr: '198.51.100.20', port: 443 } ],
			envelope: [ { dev: 'eth2', family: 'ipv4', addr: '198.51.100.99', proto: 4 } ] }
	],
	locals: [ { dev: 'br-lan', net: '192.168.1.0/24' }, { dev: 'eth1', net: '192.168.100.0/24' } ],
	nets: [ { dev: 'br-guest', net: '192.168.3.0/24' }, { dev: 'br-guest', net: 'fd00:3::/64' },
		{ dev: 'br-guest', net: '2001:db8:0:3::/64' }, { dev: 'br-iot', net: '192.168.4.0/24' },
		{ dev: 'br-iot', net: '172.16.9.0/28' }, { dev: 'br-kids', net: '10.20.0.0/16' }, { dev: 'br-kids', net: 'fd00:20::/60' } ]
};
const COLD = { epoch: 12, uid: 427, claims: FULL.claims, engines: [] };
const BARE = { epoch: 13, uid: null, claims: [ FULL.claims[0] ], engines: [] };

let n = 0;
for (let t in [
	[ 'full', G.render(FULL), FULL ],
	[ 'minimal', G.render_fallback(FULL), FULL ],
	[ 'full-bare', G.render(BARE), BARE ],
	[ 'minimal-cold', G.render_fallback(COLD), COLD ]
]) {
	let p = G.check(t[1], t[2]);
	if (length(p)) {
		warn(sprintf('%s: the check refuses it: %J\n', t[0], p));
		exit(1);
	}
	writefile(dir + '/' + t[0] + '.nft', t[1]);
	n++;
}
print(n + ' tables\n');
