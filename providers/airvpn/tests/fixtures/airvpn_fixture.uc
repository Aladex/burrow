// SPDX-License-Identifier: MIT
// The provider's contract-fixture starting point: a scripted service, token
// sign-in and the strings which must never escape the secret store.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/airvpn_world.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'de' ] };
	},
	options: function(instance) {
		return { device: (instance == 'second') ? 'D2' : 'D1', device_made: '', entry: '1', port: '1637' };
	},
	world: W.make,
	login: {
		start: { token: W.KEY },
		answer: function(next) { return null; },
		invalid: { token: W.OTHER_KEY }
	},
	keys: [],
	secrets: [ W.KEY, W.OTHER_KEY ]
};
