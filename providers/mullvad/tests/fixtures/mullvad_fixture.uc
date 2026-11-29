// SPDX-License-Identifier: MIT
// The contract-suite fixture for the Mullvad provider (the shape is described
// at the top of burrow/tests/contract/suite.uc): the scripted API, the
// account-number sign-in, keypairs as the core makes them (one more than the
// account's five devices), and the strings that must never reach UCI or the
// log.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/mullvad_world.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'se' ] };
	},
	options: { port: 51820 },
	world: W.make,
	login: {
		start: { account_number: W.ACCOUNT },
		answer: function(next) { return null; },
		// Well-formed, and refused by the API (INVALID_ACCOUNT).
		invalid: { account_number: W.OTHER_ACCOUNT }
	},
	keys: [
		{ private_key: 'IAV+vdUEREpBa/sViBB1cfXkVwdZZtDiPKGo5rUloFk=', public_key: '+xN6gbxdI19lCt+FJ6pqZU3HJBO1Hb0tUXhYjB1apis=' },
		{ private_key: 'eOYih82Rz+uPkUyqae31h1fu5vyqAH5mls8xtz8qK3s=', public_key: 'a0EZP6LIchkmowEcMh6+0mm9LisB0e8sLZLyOw9vpRo=' },
		{ private_key: 'mDF+E/muqQMSivT5uWxDCwSc1p1BvRNA6CFk9MV6Qn4=', public_key: 'Mvr+g0hprKFG5j5qgAyuRWIrAhCMel3OuLNVxDjYsCg=' },
		{ private_key: 'aJ/Pv5BObVjbDbAX/1X1Fc+N37YHro7IIe5ya6bo70w=', public_key: 'VpKnhMYX8GfYzOZZWZiLPZqbG8Wt5Zwrg2o6e79m3AY=' },
		{ private_key: 'gK9FS93XF9j3xrQQkONPHmt9xk1qDwhVhbpjfVXzSnM=', public_key: 'hxv17nBsJcYYevQOTxisLp8MYnp+nf8ju+FG308dPCg=' },
		{ private_key: '+IqPWDwcsVpnUY3GvNuVVn5NgK//m9soteSrV6F/8Hg=', public_key: 'AfsrsQLrC1W7T+m4ruy/jtcHD8L3lCtF3lnr4+XEPww=' }
	],
	secrets: [ W.ACCOUNT, W.OTHER_ACCOUNT ]
};
