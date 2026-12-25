// SPDX-License-Identifier: MIT
// The router's kernel tools for a test that drives the core end to end:
// `ip` and `nft` are found in helpers/kernel/ before the host's, so the
// host's routing tables and firewall are never read or changed, whatever
// the core asks. A test calls modelled(sourcepath()) first: in the process
// run.sh started it reruns the file in a child whose PATH has the models
// first (then the suite's stubs, ahead of everything else), prints what the
// child printed and exits with its status; in the child it returns. calls()
// is what the core asked of them, in order ("ip …", "nft …").
//
//   env: more assignments for the child's environment, as shell words
//   before: a function the parent runs before the child starts
//   after: a function the parent runs once it has ended

'use strict';

import { popen, readfile, unlink } from 'fs';

const DIR = replace(sourcepath(), /\/[^\/]+$/, '') + '/kernel';

function log_path() {
	return (getenv('BURROW_RUN_DIR') || '/tmp') + '/kernel-calls';
}

function q(v) {
	return "'" + replace('' + v, "'", "'\\''") + "'";
}

function modelled(src, opts) {
	if (getenv('PVT_KERNEL_MODELLED') == '1')
		return;
	opts = opts || {};
	unlink(log_path());
	if (type(opts.before) == 'function')
		opts.before();
	// A provider's test runs with its package's modules, as run.sh gives them.
	let lib = (index(src, '/providers/') >= 0) ? replace(src, /\/tests\/[^\/]+$/, '') + '/files/usr/share/ucode/*.uc' : null;
	let stubs = replace(DIR, /\/helpers\/kernel$/, '') + '/stubs';
	let cmd = 'PVT_KERNEL_MODELLED=1 PATH=' + q(DIR + ':' + stubs) + ':"$PATH" ' + (opts.env || '') + ' ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ((lib != null) ? ' -L ' + q(lib) : '') +
		' -D RPCD=' + q(global.RPCD) + ((global.KEY != null) ? ' -D KEY=' + q(global.KEY) : '') +
		((global.MIGRATE != null) ? ' -D MIGRATE=' + q(global.MIGRATE) : '') + ' -S ' + q(src) + ' 2>&1; echo "rc=$?"';
	let p = popen(cmd, 'r');
	let out = p.read('all');
	p.close();
	unlink(log_path());
	if (type(opts.after) == 'function')
		opts.after();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

// Whether `ip` and `nft` on this process's PATH are the models.
function active() {
	let p = popen('command -v ip; command -v nft', 'r');
	let out = p.read('all');
	p.close();
	return out == DIR + '/ip\n' + DIR + '/nft\n';
}

function calls() {
	return filter(split(readfile(log_path()) || '', '\n'), (l) => length(l) > 0);
}

// The calls other than the reads the model answers: the main table's IPv4
// default route; and the source address rules of the WireGuard tunnels, which
// the core loads for every one of them (burrow.source).
const ANSWERED = [ 'ip -j -4 route show default', 'ip -4 route show default' ];
function unanswered() {
	return filter(calls(), (l) => index(ANSWERED, l) < 0 &&
		!match(l, /^nft .*(inet burrow_source|list tables inet|\/burrow_source\.nft)( |$)/));
}

return { DIR, modelled, active, calls, unanswered, log_path };
