// SPDX-License-Identifier: MIT
// The offline test provider signed out: register_key refuses with
// not_logged_in, so a test can see that a refused registration leaves no
// key behind and that apply reports the provider's reason. Everything else
// is 'local'.

'use strict';

const base = require('burrow.provider.local');

function register_key(ctx, key, prev) {
	return { ok: false, error: { code: 'not_logged_in', message: 'not logged in' } };
}

return { ...base, id: 'rotdeny', name: 'Signed-out test provider', register_key };
