#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The contract suite against the fake provider on a one-device account
// (fixtures/fake_provider_limit1.uc). The smallest legal device_limit is the
// edge case of every capacity check — a second instance, filling the
// account, freeing a slot — so it is run, not just reasoned about.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
// The variant requires the fake by name.
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const suite = loadfile(HERE + '/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/fake_fixture_limit1.uc')();

let res = suite.run(HERE + '/fixtures/fake_provider_limit1.uc', fixture);
printf('\n%s\n', res.fails ? ('FAILURES: ' + res.fails) : 'ALL CONTRACT TESTS PASSED (device limit 1)');
exit(res.fails ? 1 : 0);
