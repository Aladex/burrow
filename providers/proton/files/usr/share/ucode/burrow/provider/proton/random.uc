// SPDX-License-Identifier: MIT
// The provider's one source of chance: a uniform index below n, from math's
// generator. It is an object of its own so the provider's tests can replace
// below() and reach every choice deterministically; nothing else changes it.

'use strict';

import { rand } from 'math';

const source = {
	below: function(n) {
		return rand() % n;
	}
};

return source;
