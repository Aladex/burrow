#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider contract suite against the generic WireGuard provider, with
// two imported configuration files. The suite is the core's
// (burrow/tests/contract/suite.uc); the provider passes it as it stands,
// with nothing waived.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const suite = loadfile(ROOT + '/burrow/tests/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/wg_fixture.uc')();

let res = suite.run(HERE + '/../files/usr/share/ucode/burrow/provider/wireguard.uc', fixture);
printf('\n%s\n', res.fails ? ('FAILURES: ' + res.fails) : 'ALL WIREGUARD CONTRACT TESTS PASSED');
exit(res.fails ? 1 : 0);
