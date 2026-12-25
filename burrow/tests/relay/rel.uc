// SPDX-License-Identifier: MIT
// One call into burrow.relay for tests/relay/run.sh, its answer as JSON.
// netifd's dump is a file; procd is procd.uc through `ubus`; everything else is
// the namespace's own: /proc, the processes, `ip` and the kernel's routes.
//
//   -D cmd=ready|dry|running  the question, with
//      server=ADDR [uplink=NAME] [mode=M] [port=N]
//   -D cmd=stop|state|status|tend|leak, stop with [up=1] for a tunnel that
//      does not go down
//   -D cmd=keep|give  the router's own default route: kept in front of an ifup
//      over a relay that leaves by [uplink=NAME], put back after the ifdown
//   -D cmd=table  the guard table of a process tunnel beside it, for nft

'use strict';

import { readfile } from 'fs';
const _cmn = require('burrow.common');
const _routing = require('burrow.routing');
const _transport = require('burrow.transport');
const _underlay = require('burrow.underlay');
const _relay = require('burrow.relay');

let down = global.cmd == 'stop' && !global.up;
_routing.netifd_dump = function() {
	let d = json(readfile('/tmp/dump.json'));
	if (down)
		d.interface[0].up = false;
	return d;
};
_cmn.log = (m) => warn(m + '\n');
_relay.io.ifdown = function(iface) { down = true; return true; };

const IFACE = 'pv_a', c = global.cmd;
let ask = { instance: 'a', interface: IFACE, transport: 'wrapped', mode: global.mode || 'udp2tcp',
	server: { host: global.server, port: 443 }, listen: { host: '127.0.0.1', port: int(global.port || 28460) },
	uplink: global.uplink, dry: c != 'ready', running: c == 'running' };
let out;
if (index([ 'ready', 'dry', 'running' ], c) >= 0)
	out = _transport.relay_ready(ask);
else if (c == 'stop')
	out = { stopped: _relay.stop(IFACE, true, null, '127.0.0.1:28460') };
else if (c == 'state')
	out = { state: _transport.relay_state(IFACE) };
else if (c == 'status')
	out = _relay.status(IFACE);
else if (c == 'tend')
	out = { done: _transport.relay_tend(ask) };
else if (c == 'keep' || c == 'give') {
	let _apply = require('burrow.apply');
	(c == 'keep') ? _apply.keep_wan_default(IFACE, global.uplink) : _apply.return_wan_default(IFACE);
	out = { kept: !!readfile(_cmn.PRIVATE_DIR + '/burrow_default_' + IFACE + '.json') };
} else if (c == 'leak')
	out = { relay: _underlay.leak(_routing.netifd_dump(), global.server, IFACE),
		plain: _underlay.leak(_routing.netifd_dump(), global.server) };
if (c == 'table')
	print(require('burrow.guards').render({
		epoch: 7,
		uid: 427,
		claims: [
			{ instance: 'main', dev: 'br-guest', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
			{ instance: 'main', dev: 'br-iot', tun: 'pv_main', dns4: '94.140.14.14', committed: true },
			{ instance: 'kids', dev: 'br-kids', tun: 'pv_kids', dns4: null, committed: true }
		],
		engines: [
			{ instance: 'main', bound_if: 'ds-wan_4', endpoints: [ { addr: '185.199.0.10', port: 443 } ],
				envelope: [ { dev: 'eth1', family: 'ipv6', addr: '2001:db8::af7', proto: 4 } ] },
			{ instance: 'kids', bound_if: 'eth2', endpoints: [ { addr: '198.51.100.20', port: 443 } ],
				envelope: [ { dev: 'eth2', family: 'ipv4', addr: '198.51.100.99', proto: 4 } ] }
		],
		nets: [ { dev: 'br-guest', net: '192.168.3.0/24' }, { dev: 'br-guest', net: 'fd00:3::/64' },
			{ dev: 'br-iot', net: '192.168.4.0/24' }, { dev: 'br-iot', net: '2001:db8:4::/64' },
			{ dev: 'br-kids', net: '10.20.0.0/16' } ]
	}));
else
	printf('%J\n', out);
