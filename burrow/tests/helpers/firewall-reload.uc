// SPDX-License-Identifier: MIT
// One firewall reload as burrow asks for it (burrow.routing reload_firewall),
// in a child process test_firewall_reload.uc starts with standard error kept,
// so the test sees everything the reload let through to the terminal and the
// log. Prints "reload_code <n>".

'use strict';

const R = require('burrow.routing');
printf('reload_code %J\n', R.reload_firewall().code);
