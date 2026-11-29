#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The contract suite against the fake provider. The fake is deliberately
// small but complete (tests/fixtures/fake_provider.uc), so this file is what
// proves the suite bites: when the fake breaks a rule, a check here fails.
// Real providers run the same suite from their own test files.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
// The fake provider requires its helper modules by name, as a real one does.
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const suite = loadfile(HERE + '/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/fake_fixture.uc')();

// By path, so the suite also watches what loading the module does.
let res = suite.run(HERE + '/fixtures/fake_provider.uc', fixture);
printf('\n%s\n', res.fails ? ('FAILURES: ' + res.fails) : 'ALL CONTRACT TESTS PASSED');
exit(res.fails ? 1 : 0);
