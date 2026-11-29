// SPDX-License-Identifier: MIT
// The WAN default-route heal run once its operation's deadline has passed,
// in a child process so the caller can put a recording `ip` first on PATH
// (test_instance.uc): it must stop without reading anything. Prints the
// heal's result.

'use strict';

const _common = require('burrow.common');
const _apply = require('burrow.apply');

let snap = [ { dev: 'wan0', gw: '192.0.2.1', proto: 'dhcp', metric: 0 } ];
printf('%J\n', _common.with_deadline(_common.clock.now() - 1, function() {
	return _apply.restore_wan_default(snap);
}));
