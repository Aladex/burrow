// SPDX-License-Identifier: MIT
// The fake provider's fixture for its one-device variant: the same world,
// holding one device.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const API = loadfile(HERE + '/fake_api.uc')();
const base = loadfile(HERE + '/fake_fixture.uc')();

return { ...base, world: function(env) { return API.make(env, { device_limit: 1 }); } };
