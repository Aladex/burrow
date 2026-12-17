// SPDX-License-Identifier: MIT
// The fake provider declaring exclusive devices and nothing else: it makes
// a device for every first registration and deletes it on unregister, as the
// base fake does. For the contract suite's check of what releasing a device
// means: the next instance gets a device of its own, a new one here, never
// one the instance before it held.

'use strict';

const base = require('fake_provider');

return { ...base, capabilities: { ...base.capabilities, exclusive_devices: true } };
