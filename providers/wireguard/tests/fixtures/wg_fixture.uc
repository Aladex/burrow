// SPDX-License-Identifier: MIT
// The contract-suite fixture for the generic WireGuard provider (the shape is
// described at the top of burrow/tests/contract/suite.uc). There is no
// service behind this provider: every section starts from two imported
// files, put in place through the provider's own import method, and the
// server list is local.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const W = loadfile(HERE + '/wg_confs.uc')();

return {
	settings: function(instance) {
		return { name: instance, hop_mode: 'standard', locations: [] };
	},
	options: {},
	// No API: any request is a bug of the provider, and the suite counts it.
	world: function(env) {
		return { scenario: 'ok', respond: function(req) { return { status: 0, error: 'no network for this provider' }; } };
	},
	prepare: function(api) {
		api.rpcWrite('import', { name: 'home', country: 'de', city: 'Berlin', text: W.HOME });
		api.rpcWrite('import', { name: 'service', country: 'nl', text: W.SERVICE });
	},
	local_servers: true,
	login: {},
	keys: [],
	// Every instance gets the one imported identity.
	shared_key: true,
	secrets: [ W.K.PRIVATE, W.K.PSK, W.K.OTHER_PRIVATE ]
};
