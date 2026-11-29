// SPDX-License-Identifier: MIT
// A clean entry module whose helper is not clean: refused for the helper.
'use strict';
const base = require('fake_provider');
return { ...base, id: 'badhelper' };
