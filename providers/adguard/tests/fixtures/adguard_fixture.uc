// SPDX-License-Identifier: MIT
// The contract-suite fixture for the AdGuard VPN provider (the shape is
// described at the top of burrow/tests/contract/suite.uc): the scripted API
// and the device-code sign-in as the page and the daemon drive it. The
// provider takes no key from the core and runs no command, so there are no
// keypairs and no exec.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/adguard_world.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'de' ] };
	},
	options: { protocol: 'http2', post_quantum: true, tls_profile: 'chrome', app_version: '2.12.0.3' },
	world: W.make,
	login: {
		// The device flow: start shows a code, the first poll finds it not
		// yet confirmed, the next one signs in.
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
