#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// A router that only has WireGuard instances, as release 0.2.2 left it,
// sees no change from the process-tunnel runtime this core adds.
//
// The router is the one release 0.2.2's own removal test builds with its
// own enforcement code (fixtures/compat-0.2.2/uci-before.json and
// rt_tables-before, written by that release's code): an automatic instance
// with the kill switch and the IPv6 block, two steered ones, an orphaned
// interface and the owner's hand-made objects beside them. What release
// 0.2.2's removal made of exactly that router is beside it (uci-after.json,
// rt_tables-after, uninstall-result.json, uninstall-log.json).
//
// On that router, with this core installed over it:
//
// - the guard publication at boot, on an interface event and in the
//   daemon's tick runs no nft command, asks procd nothing, writes no state
//   and logs nothing; the tick has no job;
// - the removal (burrow-uplink --uninstall: the process tunnels' part, then
//   the configuration's) asks the same of nobody new, and leaves the router,
//   the routing tables file, its answer and its log line exactly as release
//   0.2.2's removal left them.
//
// Run: part of tests/run.sh.

'use strict';

import { readfile, writefile, mkdir, popen, lsdir, stat } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');

// The publisher's run directory and the kernel's view are fixed when its
// module loads: this file runs again as a child with them relocated.
if (getenv('PVT_COMPAT_CHILD') != '1') {
	let root = RUN + '/compat-root';
	system('rm -rf ' + RUN + '/compat-tunnel ' + root + ' ' + RUN + '/compat-proc');
	mkdir(root);
	mkdir(root + '/etc');
	// The engine user exists: the package manager adds it with this core.
	writefile(root + '/etc/passwd', 'root:x:0:0:root:/root:/bin/ash\n' +
		'burrowtun:x:32768:32768:burrowtun:/var/run/burrowtun:/bin/false\n');
	writefile(root + '/etc/group', 'root:x:0:\nburrowtun:x:32768:burrowtun\n');
	let p = popen('PVT_COMPAT_CHILD=1 BURROW_TUNNEL_DIR=' + RUN + '/compat-tunnel BURROW_TEST_ROOT=' + root +
		' BURROW_PROC_ROOT=' + RUN + '/compat-proc ' + getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') +
		' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const C = require('burrow.common');
const RT = require('burrow.routing');
const A = require('burrow.apply');
const PUB = require('burrow.publish');
const PR = require('burrow.process');
const RC = require('burrow.reconcile');

const FIX = HERE + '/fixtures/compat-0.2.2';
const RT_TABLES = getenv('BURROW_RT_TABLES');
const TUNNEL_DIR = getenv('BURROW_TUNNEL_DIR');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}

// The same value with every object's keys in order: the comparison is of
// content, not of the order a config's sections were walked in.
function canon(v) {
	if (type(v) == 'array')
		return map(v, canon);
	if (type(v) != 'object')
		return v;
	let o = {};
	for (let k in sort(keys(v)))
		o[k] = canon(v[k]);
	return o;
}
function same(a, b) {
	return sprintf('%J', canon(a)) == sprintf('%J', canon(b));
}

let LOG = [];
C.log = function(m) { push(LOG, '' + m); };

// What reaches the kernel and procd: recorded, and refused, so that
// nothing offline ever runs the real nft. netifd's reload succeeds (the
// removal reloads it once, as release 0.2.2's did).
let NFT = [], PROCD = [], RELOADS = 0;
const real_run = C.run;
C.run = function(argv) {
	if (argv[0] == 'nft') {
		push(NFT, join(' ', argv));
		return { code: 1, stdout: '', stderr: 'no nft offline' };
	}
	if (argv[0] == 'ubus' && index(argv, 'service') >= 0) {
		push(PROCD, join(' ', argv));
		return { code: 1, stdout: '' };
	}
	if (argv[0] == 'ubus' && join(' ', slice(argv, -3)) == 'call network reload') {
		RELOADS++;
		return { code: 0, stdout: '' };
	}
	return real_run(argv);
};
PUB.io.nft = function(args) { push(NFT, 'nft ' + join(' ', args)); return { code: 1, stdout: '' }; };
PUB.io.service_list = function() { push(PROCD, 'list'); return null; };
PUB.io.service_set = function(p) { push(PROCD, 'set'); return false; };
PUB.io.service_delete = function() { push(PROCD, 'delete'); return false; };
PUB.io.kill = function(pid, sig) { push(PROCD, 'kill ' + pid); return false; };
PUB.io.delete_tun = function(dev) { push(PROCD, 'delete_tun ' + dev); return false; };
RT.netifd_dump = function() { return null; };

function fixture(name) {
	let raw = readfile(FIX + '/' + name);
	ok('fixture ' + name + ' is there', raw != null);
	return raw;
}
const BEFORE = json(fixture('uci-before.json') || '{}');
const AFTER = json(fixture('uci-after.json') || '{}');
const RESULT = json(fixture('uninstall-result.json') || '{}');
const RES_LOG = json(fixture('uninstall-log.json') || '[]');
const RT_BEFORE = fixture('rt_tables-before');
const RT_AFTER = fixture('rt_tables-after');

function router() {
	global.MOCK_UCI = json(sprintf('%J', BEFORE));
	writefile(RT_TABLES, RT_BEFORE);
	NFT = [];
	PROCD = [];
	LOG = [];
	RELOADS = 0;
}

function nothing_written(label) {
	ok(label + ': nothing is written', stat(TUNNEL_DIR) == null || !length(lsdir(TUNNEL_DIR) || []),
		lsdir(TUNNEL_DIR));
}

// ── 1. the router has WireGuard instances only ────────────────────────────
router();
{
	let insts = 0, wg = 0;
	for (let n, s in global.MOCK_UCI.burrow)
		if (s['.type'] == 'instance')
			insts++;
	for (let n, s in global.MOCK_UCI.network)
		if (s['.type'] == 'interface' && s.proto == 'wireguard' && s.vpn_type == 'burrow')
			wg++;
	ok('setup: three instances, each on a WireGuard interface of the package', insts == 3 && wg == 4,
		{ instances: insts, wireguard: wg });
}

// ── 2. the publication: boot, an interface event, the daemon's tick ───────
for (let mode in [ 'boot', 'update' ]) {
	router();
	let r = PUB.publish(mode, { caller: 'compat' });
	ok(sprintf('%s: the publication succeeds and loads nothing', mode), r.ok === true && r.loaded == 'none' &&
		r.engines == null, r);
	ok(sprintf('%s: no nft command', mode), !length(NFT), NFT);
	ok(sprintf('%s: procd is asked nothing', mode), !length(PROCD), PROCD);
	ok(sprintf('%s: nothing is logged', mode), !length(LOG), LOG);
	nothing_written(mode);
	ok(sprintf('%s: the configuration is untouched', mode), same(global.MOCK_UCI, BEFORE));
}
router();
{
	let jobs = RC.tick_jobs(cursor());
	ok('the daemon\'s tick has no job', length(jobs) == 0, length(jobs));
	ok('and asks nothing of nft or procd, and logs nothing', !length(NFT) && !length(PROCD) && !length(LOG),
		[ NFT, PROCD, LOG ]);
	ok('nothing of an engine is recorded', PUB.engines_recorded() === false);
	nothing_written('the tick');
}

// ── 3. the removal ────────────────────────────────────────────────────────
// As burrow-uplink --uninstall runs it, once the service is stopped and
// the hold is set: the process tunnels first, then the configuration.
router();
{
	let pr = PR.uninstall(cursor());
	ok('removal: the process tunnels\' part succeeds', pr.ok === true, pr);
	ok('removal: and runs no nft command', !length(NFT), NFT);
	ok('removal: and asks procd nothing', !length(PROCD), PROCD);
	ok('removal: and logs nothing', !length(LOG), LOG);
	nothing_written('removal');
	ok('removal: and changes nothing of the configuration', same(global.MOCK_UCI, BEFORE));

	let res = A.uninstall(cursor());
	ok('removal: the configuration\'s part answers as release 0.2.2\'s did', same(res, RESULT),
		{ got: res, want: RESULT });
	ok('removal: the router is left as release 0.2.2\'s removal left it', same(global.MOCK_UCI, AFTER),
		{ got: canon(global.MOCK_UCI), want: canon(AFTER) });
	ok('removal: so is the routing tables file', readfile(RT_TABLES) == RT_AFTER, readfile(RT_TABLES));
	ok('removal: and the log says what release 0.2.2\'s said, and nothing else', same(LOG, RES_LOG),
		{ got: LOG, want: RES_LOG });
	ok('removal: netifd is reloaded once, as by release 0.2.2', RELOADS == 1, RELOADS);
	ok('removal: still no nft command and nothing asked of procd', !length(NFT) && !length(PROCD),
		[ NFT, PROCD ]);
	nothing_written('the whole removal');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL 0.2.2 COMPATIBILITY TESTS PASSED');
exit(fails ? 1 : 0);
