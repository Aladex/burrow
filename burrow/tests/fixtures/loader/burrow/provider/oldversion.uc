// SPDX-License-Identifier: MIT
// A provider written for another contract version: refused.
'use strict';
const base = require('fake_provider');
return { ...base, id: 'oldversion', contract_version: 2 };
