// SPDX-License-Identifier: MIT
// A provider that reaches for the filesystem itself: refused before it runs.
'use strict';
import { writefile } from 'fs';
global.LOADED_BADIMPORT = true;
const base = require('fake_provider');
return { ...base, id: 'badimport' };
