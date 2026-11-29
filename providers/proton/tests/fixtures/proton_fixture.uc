// SPDX-License-Identifier: MIT
// The contract-suite fixture for the Proton VPN provider (the shape is
// described at the top of burrow/tests/contract/suite.uc): the scripted API,
// the SRP login as the browser would drive it, and the strings that must never
// reach UCI or the log.
//
// ctx.exec runs the real tools through the core's own runner, so the key
// chain (genpkey, the DER seed, the rebuilt public key, the SHA-512 scalar) is
// exercised for real rather than answered from a script.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/proton_world.uc')();
const run_tool = require('burrow.ctx').run_tool;

// The proof step as the plugin sends it, for the SRP session the API handed
// out in the first step.
function proof(next, client_proof) {
	return { step: 'proof', username: W.USER_2FA, srp_session: next.data.srp_session,
		client_ephemeral: W.EPHEMERAL, client_proof: client_proof };
}

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'nl' ] };
	},
	options: { app_version: '' },
	world: W.make,
	login: {
		// The account with 2FA, so the suite walks the SRP proof and the
		// TOTP step.
		start: { step: 'info', username: W.USER_2FA },
		answer: function(next) {
			if (next.step == 'proof')
				return proof(next, W.GOOD_PROOF);
			return { step: next.step, code: W.GOOD_CODE };
		},
		wrong: [
			// A wrong proof is a refused sign-in; a wrong code keeps the
			// pending session so the user can retype it.
			{ step: 'proof', code: 'bad_credentials',
			  payload: function(next) { return proof(next, 'V3JvbmdQcm9vZkZvclRoZVNjcmlwdGVkV29ybGQ='); } },
			{ step: 'totp', code: 'second_factor',
			  payload: function(next) { return { step: 'totp', code: '000000' }; } }
		],
		invalid: { step: 'info', username: 'nobody-here@example.invalid' }
	},
	keys: [],
	shared_key: false,
	exec: function(argv, stdin) {
		return run_tool(argv, stdin);
	},
	secrets: [ W.GOOD_PROOF, W.EPHEMERAL, 'legacy-openvpn-user-Zx81', 'legacy-openvpn-password-Yw72' ]
};
