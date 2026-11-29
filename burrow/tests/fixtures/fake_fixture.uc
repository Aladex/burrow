// SPDX-License-Identifier: MIT
// The contract-suite fixture for the fake provider: the scripted API it talks
// to, the login payloads that API accepts and refuses, a keypair as the core
// would generate it, and the strings that must never reach UCI or the log.
// The shape is described at the top of tests/contract/suite.uc; every real
// provider supplies the same shape from its own recorded API traffic.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const API = loadfile(HERE + '/fake_api.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [ 'xf' ] };
	},
	options: { port: '51820' },
	world: API.make,
	login: {
		// The token that needs a second factor, so the suite walks a `next`
		// step as well as a single-shot login.
		start: { token: API.TWOFA_TOKEN },
		answer: function(next) {
			return { step: next.step, code: API.GOOD_CODE };
		},
		// A mistyped code is a second-factor failure: the pending login stays.
		wrong: [
			{ step: 'code', code: 'second_factor',
			  payload: function(next) { return { step: next.step, code: '000000' }; } }
		],
		invalid: { token: 'fake-token-that-the-world-never-issued-1234' }
	},
	// One more keypair than the fake account has device slots.
	keys: [
		{ private_key: 'Tn8aS+jTfCEZzvG0134Lh0T2My51+0G9LQFjc1rawOY=',
		  public_key: '1LlKykRSsuRg1BIekS4fzUl5QdUAOHqQP8gJmo4nBtY=' },
		{ private_key: 'xYKoCKPu3PpE7UBvNlKY6Quob8piOmre1JWDYnf6dnc=',
		  public_key: 'S3hDFMXJSpd9B7E67elrGoOGMJpW0ZUp8VTebZtayBQ=' },
		{ private_key: '8XpiF5S9GfcnZ7NASKlthf8+2MJpZ9klbVtULu3TJ70=',
		  public_key: 'AbuLjaJ1090zeGKLywHklfwgdfBd2zzMf73pxAfxOOk=' },
		{ private_key: 'yE8eNYjsVldbvAwv3ZTDm1hSE9wKIhAGBzKUmUeDr+Y=',
		  public_key: 'yt3ntUCNj3gJ/12RQ7HZZKh4YGZzTiTHp3IBqdpBlHk=' }
	],
	secrets: [ API.GOOD_TOKEN, API.TWOFA_TOKEN ]
};
