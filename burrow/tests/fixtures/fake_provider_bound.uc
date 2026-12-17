// SPDX-License-Identifier: MIT
// The fake provider of a service whose devices are the user's to pick and
// carry a preshared key of their own: the devices of
// fake_provider_devices.uc with the peer of fake_provider_regpeer.uc. A
// provider of this shape needs a device even for the registration the
// contract suite makes before it asks for the peer.

'use strict';

const devices = require('fake_provider_devices');
const regpeer = require('fake_provider_regpeer');

return {
	...devices,
	id: 'bound',
	name: 'Fake VPN (a device of each instance\'s own, peer bound to the device)',
	peer: regpeer.peer
};
