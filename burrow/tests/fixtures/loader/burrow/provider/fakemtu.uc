// SPDX-License-Identifier: MIT
// The fake provider declaring the MTU its service expects (capabilities.mtu),
// installed under its own id so the core's apply and rotation reach it the
// way they reach any provider: an instance without an MTU of its own runs
// with it. Everything else is the fake provider itself, found on the search
// path the test file sets.
//
// The hint is read when the module is loaded: 1320, or the value of
// global.FAKE_MTU when a test sets one. A test that sets it to null before
// the module is loaded again (burrow.provider reset forgets a module, as a
// long-lived process does then) has the same package after an upgrade that
// dropped the hint.

'use strict';

const base = require('fake_provider');

let hint = exists(global, 'FAKE_MTU') ? global.FAKE_MTU : 1320;
let caps = { ...base.capabilities };
if (hint != null)
	caps.mtu = hint;
return { ...base, id: 'fakemtu', name: 'Fake VPN (MTU hint)', capabilities: caps };
