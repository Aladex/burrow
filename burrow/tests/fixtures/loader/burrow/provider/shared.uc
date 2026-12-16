// SPDX-License-Identifier: MIT
// The exclusive-device test provider without the capability: its devices are
// chosen and answered the same way, and the core treats them as any
// provider's, so two instances may hold one. Its peer is the local
// provider's, with no preshared key.
'use strict';

const base = require('burrow.provider.exclusive');
const local = require('burrow.provider.local');

let caps = { ...base.capabilities };
delete caps.exclusive_devices;
return { ...base, id: 'shared', name: 'Shared-device test provider', capabilities: caps, peer: local.peer };
