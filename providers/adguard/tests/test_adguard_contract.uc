#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The provider contract suite against the AdGuard VPN provider, with its
// scripted API. The suite is the core's (burrow/tests/contract/suite.uc); the
// provider passes it as it stands, with nothing waived, as a process-tunnel
// provider.

'use strict';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const C = require('burrow.contract');
const suite = loadfile(ROOT + '/burrow/tests/contract/suite.uc')();
const fixture = loadfile(HERE + '/fixtures/adguard_fixture.uc')();

const MODULE = HERE + '/../files/usr/share/ucode/burrow/provider/adguard.uc';
let res = suite.run(MODULE, fixture);

// The suite walks a process provider only when it is one: make sure it did.
let fails = res.fails;
let p = loadfile(MODULE)();
if (C.tunnel_kind(p.capabilities) != 'process' || p.capabilities.tunnel.engine != 'trusttunnel' ||
    p.capabilities.login != 'device_code') {
	fails++;
	printf('FAIL the provider is walked as a device-code, process-tunnel provider on the trusttunnel engine\n');
} else
	printf('ok   the provider is walked as a device-code, process-tunnel provider on the trusttunnel engine\n');

// A city of AdGuard VPN is one address with a pool behind it: the page
// counts locations, not servers, for it.
if (p.capabilities.pooled !== true) {
	fails++;
	printf('FAIL the provider says that each of its servers is a pool standing for its location\n');
} else
	printf('ok   the provider says that each of its servers is a pool standing for its location\n');

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ADGUARD CONTRACT TESTS PASSED');
exit(fails ? 1 : 0);
