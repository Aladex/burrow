// SPDX-License-Identifier: MIT
// A test provider whose account holds a single device (device_limit 1), on
// top of the offline local provider.
//
// Its account_info reports the account's devices as global.LIMITED_DEVICES
// says ({ used, max }), counting every call in global.LIMITED_ASKED; with
// nothing set it cannot say, as a provider that is offline or signed out.
// global.LIMITED_DURING, when set, runs while the provider is being asked
// (whatever else happens on the router meanwhile). By default the answer was
// made before it ran, so what it changes is in the next answer; with
// global.LIMITED_COUNT_AFTER the answer is made after it, and already has it.
// After global.LIMITED_ASK_LIMIT answers it cannot say any more (a bound on a
// test whose bound broke).

'use strict';

const local = require('burrow.provider.local');

return {
	...local,
	id: 'limited',
	name: 'Limited test provider',
	capabilities: { ...local.capabilities, device_limit: 1 },
	account_info: function(ctx) {
		global.LIMITED_ASKED = (global.LIMITED_ASKED || 0) + 1;
		let d = global.LIMITED_DEVICES;
		if (type(global.LIMITED_DURING) == 'function')
			global.LIMITED_DURING();
		if (global.LIMITED_COUNT_AFTER)
			d = global.LIMITED_DEVICES;
		if (type(global.LIMITED_ASK_LIMIT) == 'int' && global.LIMITED_ASKED > global.LIMITED_ASK_LIMIT)
			d = null;
		if (type(d) != 'object')
			return { ok: false, error: { code: 'network', message: 'the account could not be reached' } };
		return { ok: true, account: { devices_used: d.used, devices_max: d.max } };
	},
	list_devices: function(ctx) { return { ok: true, devices: [] }; },
	remove_device: function(ctx, id) { return { ok: true }; }
};
