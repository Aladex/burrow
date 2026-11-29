// SPDX-License-Identifier: MIT
// The fake provider with a one-device account. device_limit 1 is a valid
// capability, and the suite's device checks have to cope with it: a second
// instance must be refused with device_limit rather than make the suite
// trip over a registration that cannot exist. Everything except the limit is
// the fake provider itself, found on the search path the test file sets.

'use strict';

const base = require('fake_provider');

let caps = { ...base.capabilities, device_limit: 1 };
return { ...base, capabilities: caps };
