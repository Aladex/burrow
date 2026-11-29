// SPDX-License-Identifier: MIT
// The contract-suite fixture for the NordVPN provider (the shape is described
// at the top of burrow/tests/contract/suite.uc): the scripted API, the token
// sign-in, and the strings that must never reach UCI or the log.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/nord_world.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'single', locations: [ 'nl' ] };
	},
	options: {},
	world: W.make,
	login: {
		start: { token: W.TOKEN },
		answer: function(next) { return null; },
		// Well-formed, and refused by the API.
		invalid: { token: W.OTHER_TOKEN }
	},
	keys: [],
	// Nord hands the account's one key to every instance.
	shared_key: true,
	secrets: [ W.TOKEN, W.OTHER_TOKEN, W.SERVICE_USER, W.SERVICE_PASSWORD ]
};
