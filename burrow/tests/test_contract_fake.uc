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
let fails = res.fails;

// The same fake, with two servers of one city in different places: the one
// rule it breaks is one the suite holds, so the run fails on that check alone.
import { readfile } from 'fs';
let moved = json(readfile(HERE + '/fixtures/fake_servers.json')).servers;
moved[2].lat += 1;
global.FAKE_SERVERS = moved;
let apart = suite.run(HERE + '/fixtures/fake_provider.uc', loadfile(HERE + '/fixtures/fake_fixture.uc')(),
	{ quiet: true });
delete global.FAKE_SERVERS;
if (sprintf('%J', apart.failed) != sprintf('%J', [ 'the servers of one city give one position' ])) {
	printf('FAIL the suite holds the servers of one city to one position (failed: %J)\n', apart.failed);
	fails++;
} else {
	printf('ok   the suite holds the servers of one city to one position\n');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CONTRACT TESTS PASSED');
exit(fails ? 1 : 0);
