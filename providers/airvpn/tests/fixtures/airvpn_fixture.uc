// SPDX-License-Identifier: MIT
// The contract-suite fixture for the provider: the scripted service, token
// sign-in, a device per instance (the device is the user's choice, so the
// options are given per instance) and the strings which must never escape
// the secret store.

'use strict';

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/airvpn_world.uc')();
const STATUS = json(readfile(HERE + '/status_sample.json'));

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'ch' ] };
	},
	// The device each instance uses. `third` registers after `main` released
	// its device, and takes that same one.
	options: function(instance) {
		return { device: (instance == 'second') ? 'D2' : 'D1', device_made: '', entry: '1', port: '1637' };
	},
	peer_needs_registration: true,
	registration_options: function(defaults) {
		return { ...defaults, device: 'D1' };
	},
	world: function(env) {
		let world = W.make(env);
		world.status_doc = STATUS;
		return world;
	},
	exec: W.pubkey_exec,
	login: {
		start: { token: W.KEY },
		answer: function(next) { return null; },
		invalid: { token: W.OTHER_KEY }
	},
	keys: [],
	secrets: [ W.KEY, W.OTHER_KEY ]
};
