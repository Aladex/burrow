// SPDX-License-Identifier: MIT
// The contract-suite fixture for the fake process-tunnel provider: the
// scripted API it talks to and the sign-in payloads of its device-code flow.
// The shape is described at the top of tests/contract/suite.uc. The provider
// takes no key from the core, so there are no keypairs.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const API = loadfile(HERE + '/fake_process_api.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'de' ] };
	},
	options: { speed: 'fast' },
	world: API.make,
	login: {
		// The device flow: start shows a code, the first poll finds it not yet
		// confirmed, the next one signs in.
		start: { step: 'start' },
		answer: function(next) {
			return { step: 'poll' };
		},
		// A poll with no sign-in in progress.
		invalid: { step: 'poll' }
	},
	keys: [],
	secrets: []
};
