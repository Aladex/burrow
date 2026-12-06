// SPDX-License-Identifier: MIT
// One provider API call through the production context (burrow.ctx), with
// the real curl, for tests/netns/api-tunnel.sh.
//
//   -D url=<https URL> [-D prov=<provider id>] [-D timeout=<s>] [-D method=POST]
//       makes the call as provider `prov` (default fakeprov), a GET or a
//       POST of { "op": "make" }; prints
//       { status, error, json } and then, one per line, what the context
//       logged.
//
// The configuration is the uci mock's (BURROW_MOCK_UCI). Whether a process
// tunnel is up is said by APIT_PROC_DEV (its TUN), standing in for the
// engine's published state and its probe record, which nothing here runs;
// whether a WireGuard tunnel is up is read from the kernel with the real wg.

'use strict';

const CTX = require('burrow.ctx');

let AP = null;
try {
	AP = require('burrow.apipath');
} catch (e) {
	AP = null;
}
if (AP != null)
	AP.io.process_dev = function(name, iface) {
		let d = getenv('APIT_PROC_DEV');
		return (d != null && d != '') ? d : null;
	};

let lines = [];
let ctx = CTX.make({
	provider: { id: (type(global.prov) == 'string') ? global.prov : 'fakeprov', capabilities: {} },
	instance: null,
	options: {},
	sink: function(l) { push(lines, l); },
	info_sink: function(l) { push(lines, l); }
});
let req = { url: global.url, timeout: (global.timeout != null) ? int(global.timeout) : 30 };
if (global.method == 'POST') {
	req.method = 'POST';
	req.body = { op: 'make' };
}
let r = ctx.http(req);
printf('%J\n', { status: r.status, error: r.error, json: r.json });
for (let l in lines)
	printf('%s\n', l);
