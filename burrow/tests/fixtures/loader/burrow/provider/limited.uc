// SPDX-License-Identifier: MIT
// A test provider whose account holds a single device (device_limit 1), on
// top of the offline local provider.

'use strict';

const local = require('burrow.provider.local');

return {
	...local,
	id: 'limited',
	name: 'Limited test provider',
	capabilities: { ...local.capabilities, device_limit: 1 },
	list_devices: function(ctx) { return { ok: true, devices: [] }; },
	remove_device: function(ctx, id) { return { ok: true }; }
};
