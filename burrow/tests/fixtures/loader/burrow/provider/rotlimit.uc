// SPDX-License-Identifier: MIT
// The offline test provider on an account with a single device slot. The
// core counts its own instances against capabilities.device_limit, so a
// second instance of this provider is refused with code 'device_limit'.
// Everything except the limit and the device list it requires is 'local'.

'use strict';

const base = require('burrow.provider.local');

function list_devices(ctx) {
	return { ok: true, devices: [] };
}

function remove_device(ctx, id) {
	return { ok: true };
}

return { ...base, id: 'rotlimit', name: 'Single-slot test provider',
	capabilities: { ...base.capabilities, device_limit: 1 },
	list_devices, remove_device };
